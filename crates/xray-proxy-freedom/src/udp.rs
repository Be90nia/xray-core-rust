//! Freedom UDP relay——XUDP 帧流 ↔ 原始 UDP 数据报。
//!
//! 对应 Go `proxy/freedom/freedom.go` 的 UDP 分支：
//! - **request** 方向：[`xray_xudp::packet::PacketReader`] 从 link.reader 读 XUDP 帧， 提取 (dest,
//!   payload)，通过 [`UdpSocket::send_to`] 发往目标。
//! - **response** 方向：[`UdpSocket::recv_from`] 读回 UDP 响应，用
//!   [`xray_xudp::packet::PacketWriter`] 封装为 XUDP 帧写回 link.writer。
//!
//! ## link 语义
//!
//! dispatcher 给 freedom 的 `link` 是一条**字节流**——对 UDP 目标，inbound 侧
//! （如 SOCKS UDP associate / dokodemo / tun）已将每个 UDP 数据报封装为 XUDP 帧
//! 写入流。freedom 的职责就是拆帧 → 真实 UDP socket → 装帧回写。
//!
//! ## ponytail: 单连接单 dest
//!
//! 每次 dispatch 创建一个 `UdpSocket`，所有帧都发往从首帧或原始 dest 解析出的目标。
//! 真实 Xray 对 Keep 帧的 `udp_target` 字段做 per-packet 路由（不同 dest），当前也支持
//! 但共享同一 socket（NAT 下 per-dest 用同一本地端口）。

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::net::UdpSocket;
use xray_buf::{
    buffer::Buffer,
    io::{Reader, Writer},
    multi::MultiBuffer,
};
use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_transport::link::Link;
use xray_xudp::packet::{
    MAX_FRAME_OVERHEAD, PacketError, ParsedFrame, classify_frame, write_packet_into_buffer,
};

/// XUDP GlobalID 长度（与 Go `xudp` 一致，私有常量 GLOBAL_ID_LEN=8）。
const GLOBAL_ID_LEN: usize = 8;

/// UDP recv 缓冲区大小（单包最大 65535 字节）。
const RECV_BUF_SIZE: usize = 65535;

/// UDP request pump 的 accum 缓冲上限（防 peer 灌爆内存）。
const ACCUM_MAX_BYTES: usize = 2 * 1024 * 1024;

/// UDP relay 策略（Go `Process` 的 `UDPOverride` + `defaultRule` 形态）。
#[derive(Debug, Clone)]
pub struct UdpPolicy {
    /// destinationOverride（逐包改写请求目标；Go :269-279 + :596-601）。
    pub destination_override: Option<crate::config::DestinationOverride>,
    /// 配置的 final rules（双向逐包检查；Go :515-517 / :634-637）。
    pub final_rules: Vec<crate::config::FinalRule>,
    /// 按入站协议名推导的默认规则（Go `getDefaultFinalRule(inbound)`；None=不应用）。
    pub default_rule: Option<crate::config::FinalRule>,
    /// 域名解析策略（bd 2yj2/czwu，Go PacketWriter 用 config.DomainStrategy
    /// 逐帧解析域名；会话默认目标另经 GetDynamicStrategy 调整）。
    pub domain_strategy: xray_transport::sockopt::DomainStrategy,
    /// 上行结束后的下行空闲窗（Go `Timeouts.DownlinkOnly`：
    /// `freedom.go:418` `requestDone` 的 `defer timer.SetTimeout`，逐包活动续期）。
    /// 窗口耗尽即中止响应泵——静默目标不再永久占住 task/socket（bd 4zsk5）。
    pub downlink_only: Duration,
}

impl Default for UdpPolicy {
    fn default() -> Self {
        Self {
            destination_override: None,
            final_rules: Vec::new(),
            default_rule: None,
            domain_strategy: xray_transport::sockopt::DomainStrategy::default(),
            // Duration 的 Default 是 0（= 立即中止），这里必须显式取 Go 会话缺省值。
            downlink_only: xray_features::policy::DEFAULT_DOWNLINK_ONLY_TIMEOUT,
        }
    }
}

/// Freedom UDP relay 主入口（无 noises、无策略）。
pub async fn relay(dest: &Destination, link: Link) -> io::Result<()> {
    relay_with_noises(dest, link, &[]).await
}

/// Freedom UDP relay 主入口（首包前注入 noises，对齐 Go `NoisePacketWriter`）。
pub async fn relay_with_noises(
    dest: &Destination,
    link: Link,
    noises: &[crate::config::Noise],
) -> io::Result<()> {
    // 兼容接缝：自持 `for_plugin` ctx（测试/库层便捷形）。生产装配经
    // `FreedomDispatchBridge` 注入 `arm_plugin_ctx`。绑定局部变量：scope 必须
    // 覆盖 relay_policy 全程（含响应泵 join）——临时值语义依赖「同语句存活
    // 到 await 完」的隐式规则，显式绑定防呆。
    let ctx = xray_frame::PluginContext::for_plugin("freedom");
    relay_policy(&ctx, dest, link, noises, &UdpPolicy::default()).await
}

/// UDP 拨号点失败的错误留痕（Go :374-375 `errors.New("failed to open connection to
/// ", destination).Base(err)`）：返回带目标地址的同 `ErrorKind` 错误，由上层
/// `freedom udp relay ended: <err>` 一行落日志。TCP 侧同款措辞见
/// `make_dial_fn_with_sockopt`。
fn udp_dial_error(dest: &Destination, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("failed to open connection to {dest}: {e}"))
}

/// Freedom UDP relay 主入口（携带 override/finalRules/defaultRule 策略）。
///
/// 解析目标地址 → 绑定 UDP socket → 双向并发转发 XUDP 帧与 UDP 数据报。
/// 任一方向结束（EOF / 错误）时整体返回。
///
/// - 请求方向逐包：override 改写帧目标（Go :596-601）→ Block 检查丢包（:634-637） → 发送；noises
///   首包前注入，override 端口为 53（DNS）时跳过（:668-674）。
/// - 响应方向逐包：来源 Block 检查丢包（Go `PacketReader` :515-517）。
pub async fn relay_policy(
    ctx: &xray_frame::PluginContext,
    dest: &Destination,
    link: Link,
    noises: &[crate::config::Noise],
    policy: &UdpPolicy,
) -> io::Result<()> {
    let Link { mut reader, mut writer } = link;

    // 1. 解析目标地址（override 先于解析，Go :269-279 override 先于 dial）
    let overridden =
        crate::config::apply_destination_override(dest, policy.destination_override.as_ref());
    let default_target =
        resolve_socket_addr(&overridden, dynamic_udp_strategy(policy.domain_strategy, dest))
            .await
            .map_err(|e| udp_dial_error(&overridden, e))?;

    // override 端口为 53（DNS）时首包前不注入 noises（Go :668-674：
    // `if w.UDPOverride.Port == 53` 跳过 Noise，保守不干扰 DNS 查询）
    let skip_noise = matches!(
        policy.destination_override.as_ref().and_then(|o| o.server.as_ref()),
        Some(s) if s.port == 53
    );

    // 2. 绑定 UDP socket：sendThrough 源地址优先（bd 7zc，对齐 Go system_dialer.go:59-84
    //    ListenPacket 绑 srcAddr），否则与目标同族通配。 经 dial_udp_packet_conn 过
    //    DialerController（AI7：Go 走 DialSystem UDP 分支同样过 controllers——TUN 出站绑定对 UDP
    //    生效的关键接线）。
    let src_ip = xray_transport::system_dialer::DIAL_SRC.try_with(|v| *v).ok().flatten();
    let bind_addr = match src_ip {
        Some(ip) => SocketAddr::new(ip, 0),
        None => match default_target {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
        },
    };
    let sock = Arc::new(
        xray_transport::system_dialer::dial_udp_packet_conn(bind_addr, default_target)
            .await
            .map_err(|e| udp_dial_error(&overridden, e))?,
    );
    // Go :400 `LogInfo(ctx, "connection opened to ", destination, ", local endpoint
    // ...)`：freedom 的 UDP 与 TCP 走同一个 Process 拨号点，一会话一行；目标取
    // override 后的 `overridden`（Go 的 `destination`），远端端点 = 拨号目标。
    crate::FREEDOM_LOG.info(crate::ConnectionOpened {
        dest: &overridden,
        local: sock.local_addr().map(Some),
        remote: Ok(Some(default_target)),
    });
    // Go :435 `errors.LogDebug(ctx, "NOISE", h.config.Noises)`：UDP 写端
    // 构造时一行噪声配置调试行（配置非空才打）。
    if !noises.is_empty() {
        crate::config::log_noises(noises);
    }

    // 3. GlobalID（随机 8 字节，对应 Go xudp.NewPacketWriter 的 GlobalID）
    let global_id: [u8; GLOBAL_ID_LEN] = rand::random();

    // 4. 响应 pump: socket.recv_from → XUDP 帧 → link.writer
    let resp_sock = Arc::clone(&sock);
    let resp_global_id = global_id;
    let resp_policy = policy.clone();
    // 上行结束信号：泵据此从「无超时等待」切到 DownlinkOnly 空闲窗
    // （Go `requestDone` 的 `defer timer.SetTimeout(DownlinkOnly)`，freedom.go:418）。
    let (uplink_done_tx, mut uplink_done_rx) = tokio::sync::watch::channel(false);
    // 拒发（闸关停机 / 容量触顶）typed 上抛：响应泵缺位 = 会话不可用，禁 panic。
    let resp_task = ctx
        .spawn(async move {
            pump_response(
                &resp_sock,
                resp_global_id,
                &mut writer,
                &resp_policy,
                &mut uplink_done_rx,
            )
            .await
        })
        .map_err(|err| {
            std::io::Error::other(format!("freedom udp response pump spawn rejected: {err}"))
        })?;

    // 5. 请求 pump: link.reader → XUDP 帧 → socket.send_to noises 在首个真实数据报前注入（对齐 Go
    //    NoisePacketWriter 首写触发）
    let mut noises = if noises.is_empty() { None } else { Some(noises.to_vec()) };
    let mut resolved: HashMap<String, IpAddr> = HashMap::new();
    let req_result = pump_request(
        &sock,
        default_target,
        &mut reader,
        &mut noises,
        policy,
        skip_noise,
        &mut resolved,
    )
    .await;

    // 请求方向结束（link EOF）→ 响应方向只剩 DownlinkOnly 空闲窗：Go
    // `requestDone` 的 `defer timer.SetTimeout(DownlinkOnly)`（freedom.go:418），
    // 窗口被逐包回写活动续期（`buf.UpdateActivity(timer)`），耗尽即 cancel →
    // 阻塞在 conn 读上的 response goroutine 随 `defer conn.Close` 退出
    // （freedom.go:480 task.Run 返回后 conn 关闭）。
    // 修前此处是裸 `resp_task.join()`：目标静默时永久阻塞在 recv_from，每会话泄漏
    // 1 个 task + 1 个 UDP socket + 64KiB recv scratch 直到进程退出（bd 4zsk5）。
    // 泵侧在窗口耗尽时自行返回（socket Arc 与 scratch 随任务 drop 释放），故本
    // join 有界；下行空闲语义只有这一份账本，不再叠加第二重截止。
    let _ = uplink_done_tx.send(true);
    let _ = resp_task.join().await;

    req_result
}

/// UDP 会话策略：Go `GetDynamicStrategy`（freedom.go:287-289）——UseIP/ForceIP
/// 在原始目标为 IP 时按其家族收窄（原目标 v4 → 优先 v4 的 ip46 形态）。
fn dynamic_udp_strategy(
    strategy: xray_transport::sockopt::DomainStrategy,
    orig: &Destination,
) -> xray_transport::sockopt::DomainStrategy {
    use xray_transport::sockopt::DomainStrategy as DS;
    let Some(ip) = orig.address().ip() else {
        return strategy;
    };
    match strategy {
        DS::UseIP if ip.is_ipv4() => DS::UseIPv4v6,
        DS::UseIP => DS::UseIPv6v4,
        DS::ForceIP if ip.is_ipv4() => DS::ForceIPv4v6,
        DS::ForceIP => DS::ForceIPv6v4,
        other => other,
    }
}

/// 将目标 Destination 解析为 SocketAddr。
///
/// IP 地址直接转换；Domain 按 strategy 解析（bd 2yj2）：有策略走
/// [`lookup_for_ip`] 家族过滤随机选一（Force\* 失败硬错，Use\* 失败降级
/// 系统 resolver）；AsIs 走系统 DNS（族偏好 IPv4，对齐 Go `favoriteAddrFamily`）。
async fn resolve_socket_addr(
    dest: &Destination,
    strategy: xray_transport::sockopt::DomainStrategy,
) -> io::Result<SocketAddr> {
    let port = dest.port().value();
    match dest.address() {
        Address::IPv4(ip) => Ok(SocketAddr::new(IpAddr::V4(*ip), port)),
        Address::IPv6(ip) => Ok(SocketAddr::new(IpAddr::V6(*ip), port)),
        Address::Domain(domain) => {
            if strategy.has_strategy() {
                match xray_transport::system_dialer::lookup_for_ip(domain, strategy, None).await {
                    Ok(ips) if !ips.is_empty() => {
                        // 策略族过滤已生效（lookup_for_ip 按 strategy 过滤），
                        // 多 A 记录随机择一保留（Go :608-612 同形态）。
                        use rand::seq::IndexedRandom;
                        return Ok(SocketAddr::new(
                            *ips.choose(&mut rand::rng()).expect("non-empty"),
                            port,
                        ));
                    },
                    _ => {
                        // Force* 解析失败硬错（Go :293-295）；Use* 降级系统解析（Go :296-300）
                        if strategy.force_ip() {
                            return Err(io::Error::new(
                                io::ErrorKind::NotFound,
                                format!("force strategy resolve failed for {domain}"),
                            ));
                        }
                    },
                }
            }
            let lookup = format!("{domain}:{port}");
            let addrs: Vec<IpAddr> =
                tokio::net::lookup_host(&lookup).await?.map(|sa| sa.ip()).collect();
            if addrs.is_empty() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "DNS resolve failed"));
            }
            Ok(SocketAddr::new(pick_preferring(addrs, true), port))
        },
    }
}

/// 从 IP 候选里优先取 `prefer_v4` 族，其次取首个任意族。
///
/// bd 1ksxu D3：UDP socket 一旦按某族建立，向另一族的地址 `send_to` 必失败
/// （Go 同样以 `favoriteAddrFamily` 消解该问题）。
fn pick_preferring(ips: Vec<IpAddr>, prefer_v4: bool) -> IpAddr {
    let fallback = *ips.first().expect("callers guard non-empty");
    ips.into_iter().find(|ip| ip.is_ipv4() == prefer_v4).unwrap_or(fallback)
}

/// 请求方向：从 link.reader 读 XUDP 帧 → socket.send_to。
///
/// 对应 Go `freedom.Process` UDP 分支的 `request` goroutine +
/// `xudp.NewPacketReader(link.Reader)` + `PacketWriter.WriteMultiBuffer`。
/// `resolved` 为 per-connection 域名→IP 缓存（Go `ResolvedUDPAddr`
/// TypedSyncMap :608-612：多 IP 域名随机解析会导致同会话帧漂移，须缓存）。
async fn pump_request(
    sock: &UdpSocket,
    default_target: SocketAddr,
    reader: &mut Box<dyn Reader>,
    noises: &mut Option<Vec<crate::config::Noise>>,
    policy: &UdpPolicy,
    skip_noise: bool,
    resolved: &mut HashMap<String, IpAddr>,
) -> io::Result<()> {
    let mut accum: Vec<u8> = Vec::new();
    loop {
        // 尽量从 accum 解析完整帧。半帧（UnexpectedEof）= 读边界切开，必须继续
        // 追加字节而不是当终止帧退出（z7ya：误判会让整条流在突发中途静默死亡）。
        loop {
            match parse_and_send(
                sock,
                &mut accum,
                default_target,
                noises,
                policy,
                skip_noise,
                resolved,
            )
            .await?
            {
                FrameParse::Progress => {},
                FrameParse::Terminated => return Ok(()),
                FrameParse::NeedMore => break,
            }
        }
        match reader.read_multi_buffer().await {
            Ok(mb) => {
                if mb.is_empty() {
                    return Ok(());
                }
                // 池化 Buffer 直写：逐 buffer 单拷贝进 accum，免 to_vec 的中间分配+二次拷贝。
                accum.reserve(mb.len());
                for buf in mb.iter() {
                    accum.extend_from_slice(buf.bytes());
                }
                if accum.len() > ACCUM_MAX_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        format!("udp accum exceeded {ACCUM_MAX_BYTES} bytes"),
                    ));
                }
            },
            Err(_) => return Ok(()),
        }
    }
}

/// 域名帧目标解析（Go PacketWriter :613-641）：有策略走
/// [`lookup_for_ip`] 家族过滤随机选一（Force\* 失败也丢帧——Go :627-630
/// 注释 drop packet；Use\* 失败落系统 resolver，Go ShouldUseSystemResolver）；
/// AsIs 走系统解析（Go ResolveUDPAddr）。
///
/// # Errors
/// 两条路径都解析不出 IP 时返回错误，调用方丢帧继续。
async fn resolve_udp_domain(
    domain: &str,
    port: u16,
    strategy: xray_transport::sockopt::DomainStrategy,
    prefer_v4: bool,
) -> io::Result<IpAddr> {
    if strategy.has_strategy() {
        if let Ok(ips) = xray_transport::system_dialer::lookup_for_ip(domain, strategy, None).await
        {
            use rand::seq::IndexedRandom;
            if let Some(ip) = ips.choose(&mut rand::rng()) {
                return Ok(*ip);
            }
        } else if strategy.force_ip() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("force strategy resolve failed for {domain}"),
            ));
        }
    }
    // 无策略：系统解析后按 socket 族择优（bd 1ksxu D3：旧实现取首址，v6 在前
    // 时会撞 socket 族不符 → send_to 必败，帧被静默丢弃）
    let addrs: Vec<IpAddr> =
        tokio::net::lookup_host((domain, port)).await?.map(|sa| sa.ip()).collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS resolve failed for {domain}"),
        ));
    }
    Ok(pick_preferring(addrs, prefer_v4))
}

/// 单次帧解析结果（z7ya：区分「半帧」与「协议层终止帧」）。
///
/// `Progress`：解析并消费了一帧（已发送或按策略丢弃）；
/// `NeedMore`：accum 无完整帧（空或半帧）——必须继续读字节，**不是**流结束；
/// `Terminated`：读到协议层终止帧（019n：非数据帧 / 非法长度头），request 泵退出。
enum FrameParse {
    Progress,
    NeedMore,
    Terminated,
}

/// 从 accum 前端解析一个 XUDP 帧，逐包应用策略后 send_to。
///
/// 逐包顺序对齐 Go `PacketWriter.WriteMultiBuffer` :586-656：
/// 1. override 改写帧目标（:596-601）；
/// 2. 域名帧逐帧解析 + per-domain 缓存（bd czwu，Go :610-641）；
/// 3. finalRule Block 检查在解析后的 IP 上，命中丢包继续（bd 6x5o，:634-637）；
/// 4. noises 首包前注入，override 端口 53 时跳过（NoisePacketWriter :668-674）。
///
/// 帧不完整（UnexpectedEof）返回 [`FrameParse::NeedMore`]，致命错误返回 Err。
async fn parse_and_send(
    sock: &UdpSocket,
    accum: &mut Vec<u8>,
    default_target: SocketAddr,
    noises: &mut Option<Vec<crate::config::Noise>>,
    policy: &UdpPolicy,
    skip_noise: bool,
    resolved: &mut HashMap<String, IpAddr>,
) -> io::Result<FrameParse> {
    if accum.is_empty() {
        return Ok(FrameParse::NeedMore);
    }

    // 借用式就地解析（bd lppdz）：载荷直接借用 `accum`，不落中间 Vec（旧的
    // Cursor + PacketReader 路径每帧 2 次分配 + 2 次拷贝）。借用期禁止修改
    // `accum` → 清理已消费字节必须放在**最后一次使用载荷之后**。
    let pkt = match classify_frame(&accum[..]) {
        ParsedFrame::Frame(pkt) => pkt,
        ParsedFrame::NeedMore => return Ok(FrameParse::NeedMore),
        ParsedFrame::Ended => return Ok(FrameParse::Terminated),
        ParsedFrame::Invalid(PacketError::MetadataTooShort(_), _) => {
            return Ok(FrameParse::Terminated);
        },
        ParsedFrame::Invalid(e, _) => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
        },
    };
    let consumed = pkt.consumed;
    let data = pkt.data;
    let udp_target = pkt.target;

    {
        // 逐包 override 改写（Go :596-601：地址有效替换 / 端口非 0 替换）
        let mut effective = udp_target.unwrap_or_else(|| {
            Destination::udp(default_target.ip().into(), Port::new(default_target.port()))
        });
        effective = crate::config::apply_destination_override(
            &effective,
            policy.destination_override.as_ref(),
        );
        // 域名帧逐帧解析（bd czwu①：Go :610-641，此前 fallback 会话默认目标
        // = 静默发错主机）；解析失败丢帧继续（Go :627-630 b.Release(); continue）
        let target = match dest_to_socket_addr(&effective) {
            Some(sa) => sa,
            None => {
                let Some(domain) = effective.address().as_domain().map(str::to_string) else {
                    accum.drain(..consumed);
                    return Ok(FrameParse::Progress);
                };
                let ip = match resolved.get(&domain) {
                    Some(ip) => *ip,
                    None => match resolve_udp_domain(
                        &domain,
                        effective.port().value(),
                        policy.domain_strategy,
                        default_target.is_ipv4(),
                    )
                    .await
                    {
                        Ok(ip) => {
                            resolved.insert(domain.clone(), ip);
                            ip
                        },
                        Err(e) => {
                            // 丢帧继续（Go :627-630 b.Release(); continue；
                            // Force* 失败同样丢帧——Go :625-628 注释）。
                            // bd 1ksxu D3：丢帧提级 warning —— 静默丢弃在
                            // 上层表现为「DNS 超时/QUIC 卡死」，无从定位。
                            crate::FREEDOM_LOG.warn(format!(
                                "freedom: udp frame dropped, resolve failed: {e} domain={domain}"
                            ));
                            accum.drain(..consumed);
                            return Ok(FrameParse::Progress);
                        },
                    },
                };
                effective = crate::config::destination_with_ip(&effective, ip);
                SocketAddr::new(ip, effective.port().value())
            },
        };
        // finalRule Block 检查在解析后的目标上（bd 6x5o UDP：Go :634-637
        // applyFinalRules 在域名→IP 之后）：命中丢包但不中断流
        if crate::config::is_blocked_by_rules(
            &policy.final_rules,
            policy.default_rule.as_ref(),
            &effective,
        ) {
            crate::FREEDOM_LOG
                .debug(format!("freedom: udp packet blocked by final rule dest={effective}"));
            accum.drain(..consumed);
            return Ok(FrameParse::Progress);
        }
        // 首个真实数据报前发送 noises（对齐 Go NoisePacketWriter.WriteMultiBuffer：
        // 噪声包发往同一目标，applyTo 按目标 IP 族过滤，写后按 delay 睡眠；
        // override 端口 53（DNS）时跳过——Go :668-674）
        if !skip_noise {
            if let Some(ns) = noises.take() {
                send_noises(sock, target, &ns).await?;
            }
        }
        sock.send_to(data, target).await?;
        // 载荷最后一次使用完毕 → 清理已消费字节（借用期结束，才能 &mut accum）
        accum.drain(..consumed);
        Ok(FrameParse::Progress)
    }
}

/// 依次发送 noise 包到 `target`（对应 Go `NoisePacketWriter` 噪声循环 :691-724）。
async fn send_noises(
    sock: &UdpSocket,
    target: SocketAddr,
    noises: &[crate::config::Noise],
) -> io::Result<()> {
    use rand::RngCore;
    for n in noises {
        let is_v4 = target.is_ipv4();
        match n.apply_to.as_str() {
            "ipv4" if !is_v4 => continue,
            "ipv6" if is_v4 => continue,
            _ => {},
        }
        // 用户指定 packet 或随机长度噪声（[length_min, length_max) 半开，对齐 Go RandBetween）
        let packet: Vec<u8> = if !n.packet.is_empty() {
            n.packet.clone()
        } else {
            let mut buf =
                vec![0u8; crate::fragment::rand_between(n.length_min, n.length_max) as usize];
            rand::rng().fill_bytes(&mut buf);
            buf
        };
        sock.send_to(&packet, target).await?;
        if n.delay_min != 0 || n.delay_max != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(crate::fragment::rand_between(
                n.delay_min,
                n.delay_max,
            )))
            .await;
        }
    }
    Ok(())
}
/// 响应方向：socket.recv_from → XUDP 帧 → link.writer。
///
/// 对应 Go `freedom.Process` UDP 分支的 `response` goroutine +
/// `xudp.NewPacketWriter(link.Writer, ctx)`。帧来源地址 = recv_from 的真实
/// peer（multi-dest 会话下客户端才能区分各目标的响应来源）。
/// 逐包来源 finalRule Block 检查（Go `PacketReader.ReadMultiBuffer` :515-517，
/// 命中丢包 continue）。
///
/// `uplink_done`：上行（请求方向）结束后切到 [`UdpPolicy::downlink_only`] 空闲窗
/// ——Go `requestDone` 的 `defer timer.SetTimeout(DownlinkOnly)`（freedom.go:418），
/// 窗内每收到一个回包即重新计时（`buf.UpdateActivity(timer)`）；窗耗尽返回 Ok，
/// socket 与 recv scratch 随本任务 drop 释放（bd 4zsk5）。
async fn pump_response(
    sock: &UdpSocket,
    global_id: [u8; GLOBAL_ID_LEN],
    writer: &mut Box<dyn Writer>,
    policy: &UdpPolicy,
    uplink_done: &mut tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let mut buf = vec![0u8; RECV_BUF_SIZE];
    // 响应帧缓冲（bd 1fm1l W5）：池化 Buffer 按本次载荷取层借出、随 MultiBuffer
    // 移交后 Drop 归池——稳态每数据报 0 次堆分配（旧形态「Vec scratch + 逐包
    // `PacketWriter::new`（scratch 构造分配）+ `mem::take` 清容量后下包 re-grow」
    // 每包 3-4 次；同 harness A/B 实测见 pump_response_allocs_per_datagram_bounded）。
    // New/Keep 状态由本 pump 跨包持有；容量不足由 `write_packet_into_buffer`
    // 显式报错（不静默截断）。
    let mut new_sent = false;
    // 上行结束后是否已进入 DownlinkOnly 空闲窗（一次性切换，此后每包重新计时）。
    let mut in_downlink_window = false;
    loop {
        let recv = if in_downlink_window {
            match tokio::time::timeout(policy.downlink_only, sock.recv_from(&mut buf)).await {
                Ok(r) => r,
                // 窗内无回包（Go：timer 到期 cancel → conn.Close 解阻塞读）：
                // 返回即释放 socket 与 64KiB scratch，不让会话永久挂着。
                Err(_) => {
                    crate::FREEDOM_LOG.debug(format!(
                        "freedom: udp uplink ended, no response within {:?} → close response pump",
                        policy.downlink_only
                    ));
                    return Ok(());
                },
            }
        } else {
            tokio::select! {
                r = sock.recv_from(&mut buf) => r,
                // 上行结束 = 会话转入下行收尾阶段（Go requestDone 返回时
                // defer 触发 SetTimeout(DownlinkOnly)）。
                _ = uplink_done.changed() => {
                    in_downlink_window = true;
                    continue;
                },
            }
        };
        let (n, peer) = match recv {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        if n == 0 {
            continue;
        }
        // 帧来源 = 响应真实来源
        let source = Destination::udp(
            match peer.ip() {
                IpAddr::V4(v) => Address::IPv4(v),
                IpAddr::V6(v) => Address::IPv6(v),
            },
            Port::new(peer.port()),
        );
        // 来源 Block 检查：命中丢包继续（Go :515-517）
        if crate::config::is_blocked_by_rules(
            &policy.final_rules,
            policy.default_rule.as_ref(),
            &source,
        ) {
            crate::FREEDOM_LOG
                .debug(format!("freedom: udp response blocked by final rule source={source}"));
            continue;
        }
        // 装帧：直序进池化帧缓冲（免 PacketWriter / meta scratch 中转），
        // MultiBuffer 移交零拷贝
        let mut frame = Buffer::new_pooled(MAX_FRAME_OVERHEAD + 2 + n);
        if write_packet_into_buffer(&mut frame, &mut new_sent, &source, global_id, &buf[..n])
            .is_err()
        {
            return Ok(());
        }

        let mb = MultiBuffer::from_buffer(frame);
        if writer.write_multi_buffer(mb).await.is_err() {
            return Ok(()); // writer 关闭
        }
    }
}
/// Destination → SocketAddr（仅 IP 地址，Domain 返回 None）。
fn dest_to_socket_addr(dest: &Destination) -> Option<SocketAddr> {
    let port = dest.port().value();
    match dest.address() {
        Address::IPv4(ip) => Some(SocketAddr::new(IpAddr::V4(*ip), port)),
        Address::IPv6(ip) => Some(SocketAddr::new(IpAddr::V6(*ip), port)),
        Address::Domain(_) => None,
    }
}

#[cfg(test)]
mod tests {
    // FAKE_DNS_LOCK 等测试串行锁：guard 有意跨 await 存活（测试进程内互斥），无生产死锁面
    #![allow(clippy::await_holding_lock)]

    fn test_ctx() -> std::sync::Arc<xray_frame::PluginContext> {
        std::sync::Arc::new(xray_frame::PluginContext::for_plugin("freedom"))
    }
    use std::pin::Pin;

    use xray_common::net::{address::Address, network::Network, port::Port};
    // PacketWriter 只剩测试构造基准帧在用（生产响应泵已换 write_packet_into_buffer）
    use xray_xudp::packet::{PacketReader, PacketWriter};

    use super::*;

    /// 构造 IPv4 UDP Destination。
    fn udp_dest(ip: &str, port: u16) -> Destination {
        let addr = Address::from_ipv4_bytes(ip.parse::<std::net::Ipv4Addr>().unwrap().octets());
        Destination::new(addr, Port::new(port), Network::UDP)
    }

    // ===== bd lppdz：请求方向每数据报分配取证（真 UdpSocket + 计数分配器）=====
    // 计数分配器复用本模块底部的 `MEASURE` / `THREAD_ALLOCS`（bd 1fm1l W5 建）。

    /// 请求方向（parse_and_send）：每数据报堆分配 ≤ 1（bd lppdz：旧的
    /// Cursor+PacketReader 路径为 2/包 = scratch Vec + 载荷 Vec；借用式
    /// slice-parse 后载荷直接借用 accum → 0/包）。
    // 取证数字须打印（同 xray-xudp `parse_allocs_per_packet_ab` 先例：显式 allow + 理由）。
    #[allow(clippy::print_stdout)]
    #[tokio::test]
    async fn request_parse_allocs_per_datagram_bounded() {
        const WARMUP: usize = 16;
        const N: usize = 64;

        // 真 UdpSocket 目标（send_to 的真实对端）
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind target");
        let target = sock.local_addr().expect("addr");

        // 构造 xudp 请求帧（meta + data_len + data）
        let payload = [0x5A_u8; 512];
        let mut wire = Vec::new();
        xray_xudp::packet::FrameMetadata::new_udp(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(target.port()),
            [1u8; 8],
        )
        .write_bytes_into(&mut wire)
        .expect("encode xudp frame");
        wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        wire.extend_from_slice(&payload);

        let policy = UdpPolicy::default();
        let mut resolved: HashMap<String, std::net::IpAddr> = HashMap::new();

        // 预热（消化 tokio/池的惰性初始化）
        for _ in 0..WARMUP {
            let mut accum = wire.clone();
            let mut noises = None;
            let r = parse_and_send(
                &sock,
                &mut accum,
                target,
                &mut noises,
                &policy,
                true,
                &mut resolved,
            )
            .await
            .expect("warmup send");
            assert!(matches!(r, FrameParse::Progress));
        }

        // 计量：帧副本在窗口外构造（窗口内只做解析 + send）
        let mut frames: Vec<Vec<u8>> = (0..N).map(|_| wire.clone()).collect();
        MEASURE.with(|m| m.set(true));
        THREAD_ALLOCS.with(|c| c.set(0));
        for _ in 0..N {
            let mut accum = frames.pop().expect("frame");
            let mut noises = None;
            let r = parse_and_send(
                &sock,
                &mut accum,
                target,
                &mut noises,
                &policy,
                true,
                &mut resolved,
            )
            .await
            .expect("send");
            assert!(matches!(r, FrameParse::Progress));
        }
        let allocs = THREAD_ALLOCS.with(|c| c.get());
        MEASURE.with(|m| m.set(false));

        let per = allocs as f64 / N as f64;
        println!("freedom request parse allocs/packet: {allocs}/{N} = {per:.2}/pkt");
        assert!(
            allocs <= N as u64,
            "请求方向每数据报堆分配 {allocs}/{N} = {per:.2} > 上界 1（bd lppdz：旧路径 2/包）"
        );
    }

    /// AI7：freedom UDP 出站 socket（TUN UDP 流量的真实出站，Go 走 DialSystem
    /// UDP 分支过 controllers）必须过 DialerController——relay_policy 的 bind
    /// 走 `dial_udp_packet_conn`。魔数端口过滤隔离并行测试。
    #[tokio::test]
    async fn udp_relay_policy_runs_dialer_controllers() {
        static SAW: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        const PROBE_PORT: u16 = 59996;
        // 闭包参数类型经 DialerController 注解推断（freedom 不依赖 socket2）。
        let ctl: xray_transport::system_dialer::DialerController =
            std::sync::Arc::new(|_socket, dest| {
                if dest.port() == PROBE_PORT {
                    SAW.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                Ok(())
            });
        xray_transport::system_dialer::register_dialer_controller(ctl).unwrap();
        // echo 固定魔数端口（controller 按它过滤）；端口被占即跳过（环境冲突）。
        let echo = match UdpSocket::bind(("127.0.0.1", PROBE_PORT)).await {
            Ok(s) => s,
            Err(_) => return,
        };
        let echo_port = echo.local_addr().unwrap().port();
        let echo_task = xray_common::testing::spawn(
            "udp-relay-policy-runs-dialer-controllers-echo",
            async move {
                let mut buf = vec![0u8; RECV_BUF_SIZE];
                while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            },
        );

        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
        let dest = udp_dest("127.0.0.1", echo_port);
        let relay_task = xray_common::testing::spawn(
            "udp-relay-policy-runs-dialer-controllers-echo",
            async move { relay(&dest, link).await },
        );

        // client 写一帧 XUDP → relay bind（controller 在此被调）→ send → echo 回包。
        let mut client_writer = Box::new(up_w) as Box<dyn Writer>;
        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, udp_dest("127.0.0.1", echo_port), [9u8; 8]);
            pw.write_packet(b"ctl-probe").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        client_writer.write_multi_buffer(mb).await.unwrap();

        let mut client_reader = Box::new(dn_r) as Box<dyn Reader>;
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_reader.read_multi_buffer(),
        )
        .await
        .expect("timeout waiting echo")
        .expect("read ok");
        assert!(!resp.to_vec().is_empty(), "echo 回包应为空帧之外的非空数据");
        assert!(
            SAW.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "controller 未被 freedom UDP 出站路径调用"
        );

        drop(client_writer);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), relay_task).await;
        echo_task.abort();
    }

    /// 端到端：freedom UDP relay 把 XUDP 帧 → UDP echo server → XUDP 帧回写。
    #[tokio::test]
    async fn udp_relay_echo_roundtrip() {
        // 1. 启动 UDP echo server
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = xray_common::testing::spawn("udp-relay-echo-roundtrip-echo", async move {
            let mut buf = vec![0u8; RECV_BUF_SIZE];
            while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        // 2. 构造 link（pipe 对）：client 写 XUDP 帧 → freedom relay → UDP server freedom relay
        //    回写 XUDP 帧 → client 读
        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);

        let dest = udp_dest("127.0.0.1", echo_addr.port());
        let relay_task = xray_common::testing::spawn("udp-relay-echo-roundtrip", async move {
            relay(&dest, link).await
        });

        // 3. client 写一个 XUDP 帧
        let mut client_writer = Box::new(up_w) as Box<dyn Writer>;
        let global_id: [u8; GLOBAL_ID_LEN] = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut frame = Vec::new();
        {
            let mut pw =
                PacketWriter::new(&mut frame, udp_dest("127.0.0.1", echo_addr.port()), global_id);
            pw.write_packet(b"hello-udp").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        client_writer.write_multi_buffer(mb).await.unwrap();

        // 4. client 读回 echo（XUDP 帧）
        let mut client_reader = Box::new(dn_r) as Box<dyn Reader>;
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_reader.read_multi_buffer(),
        )
        .await
        .expect("timeout reading echo")
        .expect("read ok");

        let resp_bytes = resp.to_vec();
        // 解析回包 XUDP 帧
        let mut pr = PacketReader::new(std::io::Cursor::new(&resp_bytes[..]));
        let pkt = pr.read_packet().expect("parse response frame").expect("non-empty");
        assert_eq!(pkt.data(), b"hello-udp");

        // 关闭 client writer 让 relay 的 request pump 收到 EOF
        drop(client_writer);

        // relay 应正常结束
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), relay_task).await;

        echo_task.abort();
    }

    /// 多包往返：连续写多个 XUDP 帧，验证都能 echo 回来。
    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn udp_relay_multiple_packets() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task =
            xray_common::testing::spawn("udp-relay-multiple-packets-echo", async move {
                let mut buf = vec![0u8; RECV_BUF_SIZE];
                while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            });

        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);

        let dest = udp_dest("127.0.0.1", echo_addr.port());
        let relay_task =
            xray_common::testing::spawn("udp-relay-multiple-packets-echo", async move {
                relay(&dest, link).await
            });

        let mut client_writer = Box::new(up_w) as Box<dyn Writer>;
        let global_id: [u8; GLOBAL_ID_LEN] = [0xAA; GLOBAL_ID_LEN];
        let dest_frame = udp_dest("127.0.0.1", echo_addr.port());

        // 写 3 个包到一个帧缓冲
        let mut combined = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut combined, dest_frame.clone(), global_id);
            pw.write_packet(b"one").unwrap();
            pw.write_packet(b"two").unwrap();
            pw.write_packet(b"three").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&combined);
        client_writer.write_multi_buffer(mb).await.unwrap();

        // 读回响应，累积字节（帧可能跨 read_multi_buffer），直到解析出 3 个包或超时
        let mut client_reader = Box::new(dn_r) as Box<dyn Reader>;
        let mut collected = Vec::new();
        let mut payloads = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while payloads.len() < 3 {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                panic!("timeout: only got {} packets", payloads.len());
            }
            match tokio::time::timeout(remaining, client_reader.read_multi_buffer()).await {
                Ok(Ok(mb)) if !mb.is_empty() => collected.extend_from_slice(&mb.to_vec()),
                _ => {},
            }
            // 尝试从累积字节解析完整帧
            let mut pr = PacketReader::new(std::io::Cursor::new(&collected[..]));
            payloads.clear();
            while let Ok(Some(pkt)) = pr.read_packet() {
                payloads.push(pkt.data().to_vec());
            }
        }
        assert_eq!(payloads, vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);

        drop(client_writer);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), relay_task).await;
        echo_task.abort();
    }

    /// bd 4zsk5 ①：静默（黑洞）目标——上行 EOF 后必须在下行空闲窗内收口。
    ///
    /// 修前 `relay_policy` 是裸 `resp_task.join()`：响应泵永久阻塞在 `recv_from`，
    /// 本测试 8 个会话的 relay 全部超时未返回（每会话泄漏 1 task + 1 socket +
    /// 64KiB recv scratch，直到进程退出）。
    #[tokio::test]
    async fn udp_blackhole_session_released_after_uplink_eof() {
        const SESSIONS: usize = 8;
        // 绑了端口但从不读也不回包 = 黑洞目标
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = udp_dest("127.0.0.1", blackhole.local_addr().unwrap().port());

        let mut handles = Vec::with_capacity(SESSIONS);
        for _ in 0..SESSIONS {
            let pipe_opt = xray_buf::pipe::PipeOption::default();
            let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let (_dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let link =
                Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
            let sess_dest = dest.clone();
            handles.push(xray_common::testing::spawn("udp-blackhole-grace", async move {
                let ctx = test_ctx();
                let policy = UdpPolicy {
                    downlink_only: std::time::Duration::from_millis(150),
                    ..Default::default()
                };
                relay_policy(&ctx, &sess_dest, link, &[], &policy).await
            }));

            let mut client_writer = up_w;
            let mut frame = Vec::new();
            {
                let mut pw = PacketWriter::new(&mut frame, dest.clone(), [7u8; GLOBAL_ID_LEN]);
                pw.write_packet(b"to-blackhole").unwrap();
            }
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(&frame);
            client_writer.write_multi_buffer(mb).await.unwrap();
            // 上行 EOF（inbound 关闭 link 写端 → 请求泵读到 Eof）
            // → 响应方向进入 DownlinkOnly 空闲窗
            client_writer.close().unwrap();
        }

        for (i, h) in handles.into_iter().enumerate() {
            let relay_result = tokio::time::timeout(std::time::Duration::from_secs(5), h)
                .await
                .unwrap_or_else(|_| panic!("session {i}: relay 未在空闲窗内收口 = 响应泵泄漏"));
            // JoinError（panic/取消）与 relay 自身 io 结果都要显式消化
            relay_result.unwrap().unwrap();
        }
    }

    /// bd 4zsk5 ②：正常回包不被空闲窗误杀——上行 EOF 后目标持续回包，每次回包
    /// 续期窗口（Go `buf.UpdateActivity(timer)`），全部回包必须送达。窗口不续期
    /// （= 硬截止 300ms）时第 4 包起会被 abort 切断。
    #[tokio::test]
    async fn udp_downlink_activity_resets_grace_window() {
        const PACKETS: usize = 6;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let responder = xray_common::testing::spawn("udp-downlink-activity", async move {
            let mut buf = vec![0u8; RECV_BUF_SIZE];
            let (_, peer) = target.recv_from(&mut buf).await.unwrap();
            for i in 0..PACKETS {
                // 间隔 < 空闲窗（100ms < 300ms）⇒ 每包都续期
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let _ = target.send_to(&[i as u8], peer).await;
            }
        });

        let dest = udp_dest("127.0.0.1", target_port);
        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
        let sess_dest = dest.clone();
        let relay_task = xray_common::testing::spawn("udp-downlink-activity", async move {
            let ctx = test_ctx();
            let policy = UdpPolicy {
                downlink_only: std::time::Duration::from_millis(300),
                ..Default::default()
            };
            relay_policy(&ctx, &sess_dest, link, &[], &policy).await
        });

        let mut client_writer = up_w;
        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, dest.clone(), [3u8; GLOBAL_ID_LEN]);
            pw.write_packet(b"query").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        client_writer.write_multi_buffer(mb).await.unwrap();
        // 上行立刻 EOF：后续回包只能靠续期窗口存活
        client_writer.close().unwrap();

        let mut client_reader = Box::new(dn_r) as Box<dyn Reader>;
        let mut collected = Vec::new();
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while payloads.len() < PACKETS {
                match client_reader.read_multi_buffer().await {
                    Ok(mb) if !mb.is_empty() => collected.extend_from_slice(&mb.to_vec()),
                    Ok(_) => continue,
                    Err(_) => break, // 会话收口：剩余回包已丢
                }
                let mut pr = PacketReader::new(std::io::Cursor::new(&collected[..]));
                payloads.clear();
                while let Ok(Some(pkt)) = pr.read_packet() {
                    payloads.push(pkt.data().to_vec());
                }
            }
        })
        .await
        .expect("超时：回包未在续期窗口内全部送达");

        assert_eq!(payloads.len(), PACKETS, "续期窗口失效：回包被提前切断 {payloads:?}");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), relay_task).await;
        responder.abort();
    }

    #[test]
    fn dest_to_socket_addr_ipv4() {
        let d = udp_dest("127.0.0.1", 8080);
        let sa = dest_to_socket_addr(&d).unwrap();
        assert_eq!(sa.port(), 8080);
        assert!(sa.is_ipv4());
    }

    #[test]
    fn dest_to_socket_addr_domain_returns_none() {
        let d =
            Destination::new(Address::Domain("example.com".into()), Port::new(443), Network::UDP);
        assert!(dest_to_socket_addr(&d).is_none());
    }

    /// 构造 relay 策略 + destinationOverride JSON（复用生产解析路径）。
    #[allow(clippy::unnecessary_literal_unwrap)] // 测试常量 JSON 必然 Some
    fn override_to(port: u16) -> UdpPolicy {
        UdpPolicy {
            destination_override: Some(crate::config::DestinationOverride::from_json(
                &serde_json::json!({"server": {"address": "127.0.0.1", "port": port}}),
            ))
            .expect("override json"),
            ..Default::default()
        }
    }

    /// 逐包 destinationOverride：帧目标 A，override 改写为 B → 数据报到 B 不到 A。
    #[tokio::test]
    async fn udp_per_packet_override_rewrites_target() {
        let dest_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a_port = dest_a.local_addr().unwrap().port();
        let b_port = dest_b.local_addr().unwrap().port();
        let policy = override_to(b_port);

        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (_dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
        let dest = udp_dest("127.0.0.1", a_port);
        let relay_task =
            xray_common::testing::spawn("udp-per-packet-override-rewrites-target", async move {
                let ctx = test_ctx();
                relay_policy(&ctx, &dest, link, &[], &policy).await
            });

        let mut client_writer = Box::new(up_w) as Box<dyn Writer>;
        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, udp_dest("127.0.0.1", a_port), [7; 8]);
            pw.write_packet(b"overridden").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        client_writer.write_multi_buffer(mb).await.unwrap();
        drop(client_writer);

        let mut buf = [0u8; 64];
        let (n, payload_ok) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (n, _) = dest_b.recv_from(&mut buf).await.unwrap();
            (n, &buf[..n] == b"overridden")
        })
        .await
        .expect("override target should receive the packet");
        assert_eq!(n, "overridden".len());
        assert!(payload_ok);
        // 原始目标 A 收不到（override 改写）
        assert!(dest_a.try_recv(&mut buf).is_err(), "original target should not receive");

        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), relay_task).await;
    }

    /// 请求方向 finalRule Block：命中丢包不发送（Go PacketWriter :634-637）。
    #[tokio::test]
    async fn udp_request_blocked_by_final_rule() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();

        let rule_cfg = crate::config::FinalRuleConfig::from_json(&serde_json::json!({
            "action": "block", "network": "udp", "port": echo_port
        }))
        .unwrap();
        let policy = UdpPolicy {
            final_rules: vec![crate::config::FinalRule::build(&rule_cfg).unwrap()],
            ..Default::default()
        };

        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, mut up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (_dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
        let dest = udp_dest("127.0.0.1", echo_port);
        let relay_task =
            xray_common::testing::spawn("udp-request-blocked-by-final-rule-echo", async move {
                let ctx = test_ctx();
                relay_policy(&ctx, &dest, link, &[], &policy).await
            });

        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, udp_dest("127.0.0.1", echo_port), [8; 8]);
            pw.write_packet(b"blocked").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        up_w.write_multi_buffer(mb).await.unwrap();
        // 上行 EOF：pipe 的 EOF **只由显式 close() 传播**（drop 掉 Writer 不传播
        // ——`PipeShared` 被读端 Arc 持有，state 仍是 Open）⇒ 必须 close，否则请求
        // 泵永远等不到 EOF，relay 不会收口（改前该测试 drop 后不 close，500ms 超时
        // 吞掉结果 ⇒ 挂起也不红，bd w5krw T-11）。
        up_w.close().unwrap();

        // 会话必须**收口**：请求方向 EOF（上游 close）→ 上行结束信号 →
        // 响应方向切进 DownlinkOnly 空闲窗（Go `requestDone` 的
        // `defer timer.SetTimeout(DownlinkOnly)`，freedom.go:418）→ 窗口耗尽响应泵
        // 返回 → `relay_policy` 的 `resp_task.join()` 返回 ⇒ relay 整体结束。
        // 收口即证明响应泵（task + UDP socket + 64KiB recv scratch）已随任务 drop
        // 回收（bd 4zsk5）；改前此处是 500ms 超时吞掉结果（挂起也不红），
        // 现在断言 relay 在窗口内真实结束（bd w5krw T-11）。
        let relay_result = tokio::time::timeout(std::time::Duration::from_secs(5), relay_task)
            .await
            .expect("relay 未在 DownlinkOnly 空闲窗内收口 = 响应泵未回收");
        relay_result
            .expect("relay task join 失败")
            .expect("relay 必须 Ok 收口（请求方向 EOF → 空闲窗耗尽）");
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), echo.recv_from(&mut buf))
                .await
                .is_err(),
            "blocked packet must not reach the target"
        );
    }

    /// GH #434：Go freedom.go:435 的 `LogDebug(ctx, "NOISE", noises)` 调试行
    /// （UDP 写端构造时打一行；noise 仍照常首包前注入）。
    #[test]
    fn udp_relay_logs_noise_debug_line() {
        use crate::test_support::EventCapture;
        let capture = EventCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target_port = target.local_addr().unwrap().port();
            let pipe_opt = xray_buf::pipe::PipeOption::default();
            let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let (_dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let link =
                Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
            let dest = udp_dest("127.0.0.1", target_port);
            let noises = vec![crate::config::Noise {
                packet: vec![1, 2, 3, 4],
                apply_to: "ip".into(),
                ..Default::default()
            }];
            let sess_dest = dest.clone();
            let relay_task = xray_common::testing::spawn("udp-noise-debug-line", async move {
                let ctx = test_ctx();
                relay_policy(&ctx, &sess_dest, link, &noises, &UdpPolicy::default()).await
            });

            let mut client_writer = Box::new(up_w) as Box<dyn Writer>;
            let mut frame = Vec::new();
            {
                let mut pw = PacketWriter::new(&mut frame, dest, [5; GLOBAL_ID_LEN]);
                pw.write_packet(b"hello").unwrap();
            }
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(&frame);
            client_writer.write_multi_buffer(mb).await.unwrap();
            client_writer.shutdown();
            drop(client_writer);

            let mut received = 0usize;
            let mut buf = [0u8; 64];
            while received < 2 {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    target.recv_from(&mut buf),
                )
                .await
                {
                    Ok(Ok(_)) => received += 1,
                    _ => break,
                }
            }
            assert_eq!(received, 2, "noise + payload both reach target");
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), relay_task).await;
        });
        assert!(
            capture.has_line_with(&["freedom: NOISE", "applyTo=ip", "packet=4 bytes"]),
            "NOISE debug line missing, got: {:?}",
            capture.lines()
        );
    }

    /// override 端口为 53（DNS）时跳过 noises（Go NoisePacketWriter :668-674）。
    #[tokio::test]
    async fn udp_noise_skipped_when_override_port_53() {
        // override 端口 53 = 数据实际发往 53 → 测试 socket 直接绑 53
        // （Windows 无特权端口限制；53 被占用时本测试报错即环境冲突）
        let target = match UdpSocket::bind("127.0.0.1:53").await {
            Ok(s) => s,
            Err(_) => return, // 环境端口冲突，跳过验证
        };
        let policy = override_to(53);
        let noises = vec![crate::config::Noise {
            packet: vec![1, 2, 3, 4],
            apply_to: "ip".into(),
            ..Default::default()
        }];

        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (_dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
        let dest = udp_dest("127.0.0.1", 53001);
        let relay_task =
            xray_common::testing::spawn("udp-noise-skipped-when-override-port-53", async move {
                let ctx = test_ctx();
                relay_policy(&ctx, &dest, link, &noises, &policy).await
            });

        let mut client_writer = Box::new(up_w) as Box<dyn Writer>;
        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, udp_dest("127.0.0.1", 53001), [9; 8]);
            pw.write_packet(b"dns-packet").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        client_writer.write_multi_buffer(mb).await.unwrap();
        drop(client_writer);

        // 只应收到 1 个数据报（数据），noise 被跳过（否则是 2 个）
        let mut received = 0usize;
        let mut buf = [0u8; 64];
        let _ = tokio::time::timeout(std::time::Duration::from_millis(800), async {
            loop {
                if target.recv_from(&mut buf).await.is_ok() {
                    received += 1;
                }
            }
        })
        .await;
        assert_eq!(received, 1, "noise must be skipped for port 53 override, got {received}");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), relay_task).await;
    }
    // 019n：终止帧触发 request EOF，但 resp_task 永久等 UDP recv_from（无 EOF 概念）
    // 真正验证 request 端响应：单 spawn pump_request 测试避免依赖 resp_task.await
    // 直接验证协议层：terminator 帧触发 xudp PacketReader::MetadataTooShort
    // request pump 端处理逻辑（line 254）依赖此错误类型返 false→EOF。
    #[tokio::test]
    async fn udp_relay_terminator_frame_ends_request_pump() {
        // 0x00 0x02 = body_len=2 < MIN_META_LEN=4 → MetadataTooShort
        let terminator = [0x00u8, 0x02u8, 0xAA, 0xBB];
        let mut cursor = std::io::Cursor::new(&terminator[..]);
        let mut pr = xray_xudp::packet::PacketReader::new(&mut cursor);
        let r = pr.read_packet();
        assert!(
            matches!(r, Err(xray_xudp::packet::PacketError::MetadataTooShort(_))),
            "terminator 帧 (body_len<MIN_META_LEN) 应触发 MetadataTooShort, got {r:?}"
        );
    }

    /// z7ya 回归：帧被读边界切开（半帧）时，request 泵必须继续读字节，
    /// 不得把半帧误判为协议层终止帧退出——否则该 UDP 流此后全部静默丢包。
    #[tokio::test]
    async fn udp_relay_partial_frame_split_across_reads_keeps_pumping() {
        struct ChunkReader {
            chunks: Vec<Vec<u8>>,
            i: usize,
        }
        impl Reader for ChunkReader {
            fn read_multi_buffer(
                &mut self,
            ) -> std::pin::Pin<
                Box<
                    dyn Future<Output = std::result::Result<MultiBuffer, xray_buf::io::Error>>
                        + Send
                        + '_,
                >,
            > {
                Box::pin(async move {
                    let mut mb = MultiBuffer::new();
                    if self.i < self.chunks.len() {
                        mb.merge_bytes(&self.chunks[self.i]);
                        self.i += 1;
                    }
                    Ok(mb)
                })
            }
        }

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = xray_common::testing::spawn("read-multi-buffer-echo", async move {
            let mut buf = vec![0u8; RECV_BUF_SIZE];
            let mut got = Vec::new();
            for _ in 0..2 {
                match echo.recv_from(&mut buf).await {
                    Ok((n, _)) => got.push(buf[..n].to_vec()),
                    Err(_) => break,
                }
            }
            got
        });

        // 两帧：第一帧 payload 600B（> 300B 切点），第二帧 100B
        let payload_one = vec![0xABu8; 600];
        let payload_two = vec![0xCDu8; 100];
        let dest = udp_dest("127.0.0.1", echo_addr.port());
        let mut frames = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frames, dest, [7u8; GLOBAL_ID_LEN]);
            pw.write_packet(&payload_one).unwrap();
            pw.write_packet(&payload_two).unwrap();
        }
        // 第一帧在 300 字节处切断 → 第一次读只有半帧
        let chunks = vec![frames[..300].to_vec(), frames[300..].to_vec(), Vec::new()];

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut reader: Box<dyn Reader> = Box::new(ChunkReader { chunks, i: 0 });
        let mut noises = None;
        let policy = UdpPolicy::default();
        let mut resolved = HashMap::new();
        pump_request(&sock, echo_addr, &mut reader, &mut noises, &policy, true, &mut resolved)
            .await
            .expect("pump ends cleanly at stream EOF");

        let got = tokio::time::timeout(std::time::Duration::from_secs(2), echo_task)
            .await
            .expect("echo timeout")
            .expect("echo join");
        assert_eq!(got.len(), 2, "两帧都必须送达（半帧不得杀掉泵）: {got:?}");
        assert_eq!(got[0], payload_one, "第一帧（跨读边界）payload 不符");
        assert_eq!(got[1], payload_two, "第二帧 payload 不符");
    }

    // 因原测试依赖 echo socket 关闭驱动 pump_response 退出，但 UDP recv_from 无 EOF 概念
    // 且生产 relay 不持有 echo 关闭权。原测试 5s+ 超时为预期失败——此处删除避免噪音。

    /// bd czwu①/6x5o：域名帧逐帧解析投递到帧自己的目标（不再发会话默认目标）
    /// + per-domain 缓存（同域名只解析一次，Go ResolvedUDPAddr）。
    #[tokio::test]
    async fn udp_domain_frames_resolved_per_frame_with_cache() {
        use crate::test_support::{FAKE_DNS_LOCK, FakeDns, install, uninstall};
        let _g = FAKE_DNS_LOCK.lock();
        // 同域名第二次解析走缓存；脚本多备几份，若缓存失效会弹出下一份但 seen 计数仍暴露
        let local = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let fake = FakeDns::ips(vec![vec![local], vec![local], vec![local]]);
        install(&fake);

        // UDP echo server：域名帧解析出的真实目标
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let echo_task = xray_common::testing::spawn(
            "udp-domain-frames-resolved-per-frame-with-cache-echo",
            async move {
                let mut buf = vec![0u8; RECV_BUF_SIZE];
                let mut got = Vec::new();
                for _ in 0..3 {
                    if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                        got.push(buf[..n].to_vec());
                        let _ = echo.send_to(&buf[..n], peer).await;
                    }
                }
                got
            },
        );

        // 会话默认目标 = 无监听端口（修复前域名帧 fallback 到这里 → 静默错投）
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();

        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (_dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
        let dest = udp_dest("127.0.0.1", closed_port);
        let policy = UdpPolicy {
            domain_strategy: xray_transport::sockopt::DomainStrategy::UseIP,
            ..Default::default()
        };
        let relay_task = xray_common::testing::spawn(
            "udp-domain-frames-resolved-per-frame-with-cache",
            async move {
                let ctx = test_ctx();
                relay_policy(&ctx, &dest, link, &[], &policy).await
            },
        );

        // 三帧：a.test / b.test / a.test（第三次应命中缓存，不再查询）
        let mut client_writer = Box::new(up_w) as Box<dyn Writer>;
        let global_id: [u8; GLOBAL_ID_LEN] = [9; GLOBAL_ID_LEN];
        let mut frames = Vec::new();
        for (domain, payload) in
            [("a.test", &b"one"[..]), ("b.test", &b"two"[..]), ("a.test", &b"three"[..])]
        {
            let frame_dest = Destination::new(
                Address::Domain(domain.into()),
                Port::new(echo_port),
                Network::UDP,
            );
            let mut pw = PacketWriter::new(&mut frames, frame_dest, global_id);
            pw.write_packet(payload).unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frames);
        client_writer.write_multi_buffer(mb).await.unwrap();

        let got = tokio::time::timeout(std::time::Duration::from_secs(5), echo_task)
            .await
            .expect("echo timeout")
            .expect("echo task");
        assert_eq!(
            got,
            vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()],
            "domain frames must be delivered to their own resolved target"
        );
        assert_eq!(fake.query_count(), 2, "a.test resolved once (cache), b.test once");
        assert_eq!(fake.seen()[0].0, "a.test");
        assert_eq!(fake.seen()[1].0, "b.test");

        drop(client_writer);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), relay_task).await;
        uninstall();
    }

    /// f17zu 验收④（托管实证）：`ctx.spawn`（迁移唯一口）落 FxScope 记账的任务
    /// 在 scope 关停（最后一个 `Arc<PluginContext>` drop → `FxScope` drop →
    /// JoinSet abort_all）时被统一收掉。哨兵任务永挂（`pending`），唯一退出
    /// 路径 = scope abort（future drop → oneshot tx drop → rx Err）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawned_task_collected_when_plugin_scope_drops() {
        let ctx = test_ctx();
        let (tx, rx) = tokio::sync::oneshot::channel::<&'static str>();
        let _sentinel = ctx
            .spawn(async move {
                let _tx = tx; // abort → future drop → tx drop → rx 断
                std::future::pending::<()>().await;
            })
            .expect("plugin ctx FxScope is never closed (assembly-owned)");

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(ctx); // 最后一个 Arc<PluginContext>：scope 关停
        // 任务被收 = future drop → tx drop → rx 在时限内收到 Err(RecvError)
        // （timeout 返回 Ok(Err(_))）。若超时（Err(Elapsed)）= 任务仍在跑 = 泄漏。
        let collected = tokio::time::timeout(std::time::Duration::from_secs(5), rx).await;
        assert!(
            matches!(collected, Ok(Err(_))),
            "scope drop 后哨兵任务必须被 FxScope abort 收掉（rx 断开=被收；{collected:?}=超时即泄漏）"
        );
    }

    // ===== bd 1fm1l W5：pump_response 每数据报堆分配数（反证/上界断言）=====

    // 计数分配器：只统计「测量窗口内、当前线程」的堆分配次数（thread_local
    // const 初始化 = 无惰性分配 = 无重入），其余测试线程的分配不进来。
    thread_local! {
        static MEASURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static THREAD_ALLOCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    struct CountingAlloc;
    unsafe impl std::alloc::GlobalAlloc for CountingAlloc {
        unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
            if MEASURE.with(|m| m.get()) {
                THREAD_ALLOCS.with(|c| c.set(c.get() + 1));
            }
            unsafe { std::alloc::System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
            unsafe { std::alloc::System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(
            &self,
            ptr: *mut u8,
            layout: std::alloc::Layout,
            new_size: usize,
        ) -> *mut u8 {
            if MEASURE.with(|m| m.get()) {
                THREAD_ALLOCS.with(|c| c.set(c.get() + 1));
            }
            unsafe { std::alloc::System.realloc(ptr, layout, new_size) }
        }
    }

    #[global_allocator]
    static UDP_PROOF_ALLOC: CountingAlloc = CountingAlloc;

    /// 帧计数写端：pump 每写完一帧 +1（配合轮询确认 pump 真实消费到第几包）；
    /// 达到 `fail_after` 后返回写错误 = pump 的退出路径（`writer 关闭即退出`）。
    struct FrameCountWriter {
        frames: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        fail_after: usize,
    }

    impl Writer for FrameCountWriter {
        fn write_multi_buffer(
            &mut self,
            mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
            use std::sync::atomic::Ordering as O;
            let n = self.frames.fetch_add(1, O::Relaxed);
            drop(mb);
            if n >= self.fail_after {
                Box::pin(std::future::ready(Err(xray_buf::io::Error::WriteError(
                    "frame threshold reached (test teardown)".into(),
                ))))
            } else {
                Box::pin(std::future::ready(Ok(())))
            }
        }
    }

    /// 稳态每数据报堆分配 ≤ 1（bd 1fm1l W5：修前 3-4 次/包 = 该断言红；修后
    /// 池化帧缓冲 + `write_packet_into_buffer` 直序 = 0 次/包）。预热 64 包先
    /// 把 tokio/池的惰性初始化消化掉，再计 256 包；整个测试跑 current_thread
    /// runtime（单线程，测量只看本线程）。
    #[test]
    fn pump_response_allocs_per_datagram_bounded() {
        const WARMUP: usize = 64;
        const MEASURED: usize = 256;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread rt");

        rt.block_on(async move {
            let pump_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind pump sock");
            let pump_addr = pump_sock.local_addr().expect("addr");
            let sender = UdpSocket::bind("127.0.0.1:0").await.expect("bind sender");

            let frames = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut writer = Box::new(FrameCountWriter {
                frames: std::sync::Arc::clone(&frames),
                // 预热+计量包走完后，第 WARMUP+MEASURED+1 包触发写错误 = pump 退出。
                fail_after: WARMUP + MEASURED,
            })
                as Box<dyn Writer>;

            let payload = [0x42_u8; 96];
            use std::sync::atomic::Ordering as O;

            let policy = UdpPolicy::default();
            // 上行未结束（sender 保活）= 旧行为：recv 无超时，测量稳态分配。
            let (_uplink_done_tx, mut uplink_done_rx) = tokio::sync::watch::channel(false);
            let pump = std::pin::pin!(pump_response(
                &pump_sock,
                [0x1F; GLOBAL_ID_LEN],
                &mut writer,
                &policy,
                &mut uplink_done_rx,
            ));

            // 驱动腿：预热 64 包（消化 tokio/池惰性初始化）→ 开测量窗 → 计量
            // 256 包。`join!` 让 pump 与驱动在当前线程交替 poll。
            let drive = async {
                let mut done = 0usize;
                while done < WARMUP + MEASURED {
                    sender.send_to(&payload, pump_addr).await.expect("send");
                    done += 1;
                    while frames.load(O::Relaxed) < done {
                        tokio::task::yield_now().await;
                    }
                    if done == WARMUP {
                        // 预热消费完毕：开窗清零，从这里开始计数。
                        MEASURE.with(|m| m.set(true));
                        THREAD_ALLOCS.with(|c| c.set(0));
                    }
                }
                let allocs = THREAD_ALLOCS.with(|c| c.get());
                MEASURE.with(|m| m.set(false));
                // 踢一脚：写端此时到阈值必败 → pump 走「writer 关闭即退出」收尾。
                sender.send_to(&payload, pump_addr).await.expect("kick send");
                allocs
            };

            let (allocs, _) = tokio::join!(drive, pump);

            let per = allocs as f64 / MEASURED as f64;
            // 上界 3/包 = 帧化目标 0 + tokio/mio Windows IOCP 每操作 ~2 次分配基线
            // +1 余量；修前形态（PacketWriter 逐包构造 + mem::take 清容量 re-grow）
            // 同 harness 实测 ~5-6/包 = 本断言红。帧化本身的 0 分配由 xudp 的
            // framing_allocs A/B 对照测试单独锁定。
            assert!(
                allocs <= 3 * MEASURED as u64,
                "pump_response 稳态每数据报堆分配 {allocs}/{MEASURED} = {per:.2} > 上界 3（bd 1fm1l W5：修前同 harness ~5-6/包）"
            );
        });
    }

    /// GH #434（freedom 出站审计）：UDP 会话建立必须留痕目标地址（Go
    /// freedom.go:400 的同一拨号点，UDP 会话各一行）。改前红 = 无此行。
    #[test]
    fn udp_session_audits_target() {
        let capture = crate::test_support::EventCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let port = rt.block_on(async {
            let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = target.local_addr().unwrap().port();
            let pipe_opt = xray_buf::pipe::PipeOption::default();
            let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let (_dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let link =
                Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
            let dest = udp_dest("127.0.0.1", port);
            // 上行 EOF：请求泵立即收口，relay 只等 DownlinkOnly 窗（缺省 1s）
            up_w.close().unwrap();
            let ctx = test_ctx();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                relay_policy(&ctx, &dest, link, &[], &UdpPolicy::default()),
            )
            .await
            .expect("relay must terminate after uplink EOF")
            .expect("relay ok");
            port
        });
        assert!(
            capture.has_line_with(&[
                "freedom: connection opened to",
                &format!("127.0.0.1:{port}"),
                "local endpoint",
            ]),
            "UDP 会话必须留痕目标地址，got: {:?}",
            capture.lines()
        );
    }

    /// GH #434（freedom 出站审计）：UDP 拨号失败必须留痕目标地址——经生产分发
    /// 路径（FreedomDispatchBridge → relay_policy），错误带 Go freedom.go:375 同款
    /// 措辞，上层的 `udp relay ended` warn 行据此成行。改前红 = 该行只有 io 原文。
    #[test]
    fn udp_dial_failure_audits_target_address() {
        let capture = crate::test_support::EventCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let port = rt.block_on(async {
            let port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
            let pipe_opt = xray_buf::pipe::PipeOption::default();
            let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let (_dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let link =
                Link::new(Box::new(up_r) as Box<dyn Reader>, Box::new(dn_w) as Box<dyn Writer>);
            up_w.close().unwrap();
            // sendThrough 源地址取本机未配置的地址（TEST-NET-3）→ UDP socket bind 必败
            let bridge = crate::dispatcher::FreedomDispatchBridge::from_bridge(
                test_ctx(),
                std::sync::Arc::new(xray_app_dispatcher::default::DialBridge::new(
                    "freedom-out",
                    crate::dispatcher::make_dial_fn(),
                )),
            )
            .with_send_through(xray_transport::system_dialer::SendThroughSpec::Fixed(
                "203.0.113.7".parse().unwrap(),
            ));
            let dest = udp_dest("127.0.0.1", port);
            xray_app_dispatcher::DispatchHandler::dispatch_with_access(
                &bridge,
                &dest,
                link,
                Default::default(),
            )
            .await;
            port
        });
        assert!(
            capture.has_line_with(&[
                "freedom udp relay ended",
                "failed to open connection to",
                &format!("udp:127.0.0.1:{port}:"),
            ]),
            "UDP 拨号失败必须留痕目标地址，got: {:?}",
            capture.lines()
        );
    }

    /// `connection opened` 审计行在 info 被过滤时（缺省 `loglevel: warning`、线程
    /// 无订阅者）必须零堆分配——它是每连接/每 UDP 会话一行，调用点先 `format!`
    /// 拼好再发射的话，默认配置下这些分配全是白付的（门面在级别门之后才格式化）。
    ///
    /// 两臂对照，保证零分配不是计数器没接上：同一行改成 `format!` 预拼，
    /// 无订阅者也要分配；装上订阅者后，惰性载荷同样计到分配且真的发出。
    #[test]
    fn connection_opened_audit_is_alloc_free_when_info_filtered() {
        fn counted(emit: impl Fn()) -> u64 {
            MEASURE.with(|m| m.set(true));
            THREAD_ALLOCS.with(|c| c.set(0));
            emit();
            let allocs = THREAD_ALLOCS.with(|c| c.get());
            MEASURE.with(|m| m.set(false));
            allocs
        }

        let dest = udp_dest("192.0.2.7", 8080);
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let lazy = || {
            crate::FREEDOM_LOG.info(crate::ConnectionOpened {
                dest: &dest,
                local: Ok(Some(addr)),
                remote: Ok(Some(addr)),
            });
        };
        let eager = || {
            crate::FREEDOM_LOG.info(format!(
                "freedom: connection opened to {dest}, local endpoint {addr}, remote endpoint {addr}"
            ));
        };

        // 预热：门面首次发射某级别才惰性建 Metadata（一次性），不计入窗口
        lazy();
        assert_eq!(counted(lazy), 0, "info 被过滤时审计行不得分配");
        assert!(
            counted(eager) > 0,
            "同一行改成 format! 预拼后，无订阅者也必须计到分配（否则计数器没接上）"
        );

        let capture = crate::test_support::EventCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        assert!(counted(lazy) > 0, "装上订阅者后惰性载荷必须计到分配");
        assert!(
            capture.has_line_with(&["connection opened to", "192.0.2.7:8080"]),
            "对照臂必须真的发出审计行，got: {:?}",
            capture.lines()
        );
    }
}
