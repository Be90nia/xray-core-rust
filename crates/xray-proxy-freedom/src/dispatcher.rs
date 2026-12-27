//! Freedom outbound → DialBridge 适配器（阶段 1 切片 1e）。
//!
//! Freedom 是直连代理——直接拨号到目标，无中间服务器。所以 DialFn 闭包不需要
//! 捕获任何 client 配置，直接调 [`dial_system_with_retry_budget`] 返回 [`Connection`]。
//!
//! `dial_system_with_retry_budget` 已返回 `Box<dyn Connection>`（deadline 锚一次、
//! 整链共享重试预算），无需 wrapper。
//!
//! [`DialBridge`]: xray_app_dispatcher::default::DialBridge
//! [`DialFn`]: xray_app_dispatcher::default::DialFn
//! [`Connection`]: xray_transport::connection::Connection

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use xray_app_dispatcher::default::DialFn;
use xray_buf::io::{new_reader, new_reader_with_capacity, new_readv_reader_whole, new_writer};
use xray_common::net::destination::Destination;
use xray_transport::{
    connection::Connection, sockopt::SocketOptions, system_dialer::dial_system_with_retry_budget,
};

use crate::config::Config;

/// bd r5j96：TCP 出站**不设置** SO_RCVBUF（字节，0 = 不设置）。见
/// make_dial_fn_with_sockopt 内注释。
///
/// 显式 `setsockopt(SO_RCVBUF)` 在两平台都是「关掉接收窗 autotune 并把窗钉在
/// 请求值」而非「抬上限」：Windows 关掉 Winsock autotune（吞吐=窗/RTT）；Linux
/// 受 `net.core.rmem_max` 静默钳制（stock 208KB）+ 锁 autotune → 窗钉 208KB
/// （WSL netem RTT 300ms 实测 ours 0.80 vs Go/sing-box 7.43MB/s，9 倍差）。
/// Go xray / sing-box 均从不设此项 → 本缺省与之对齐。
const OUTBOUND_TCP_RCVBUF: i32 = 0;

/// freedom 出站 sockopt 构造（bd r5j96）。
///
/// 独立成 fn 是为了**可测**：`receive_buffer_size` 的 TCP / UDP 取值差异只能从
/// 实际流向 socket 的产出值上断言（常量改了但接线没改、或反之，都要抓得到）。
///
/// `receive_buffer_size` 分两支的原因：TCP 缺省 = 0（不设置，交 OS autotune）；
/// UDP 必须恒为 0——QUIC 端点走 Go quic-go `wrapConn` 的 8MB floor 语义
/// （见 `xray_transport::sockopt::bind_udp_endpoint`），非 0 会顶掉那个下限。
fn outbound_sockopt(
    domain_strategy: xray_transport::sockopt::DomainStrategy,
    dialer_proxy: String,
    network: Network,
) -> SocketOptions {
    SocketOptions {
        domain_strategy,
        dialer_proxy,
        receive_buffer_size: if network == Network::TCP { OUTBOUND_TCP_RCVBUF } else { 0 },
        ..SocketOptions::default()
    }
}

/// 构造 Freedom 的 DialFn 闭包（默认配置）。
///
/// 等价 [`make_dial_fn_with_config`] 传入 `Config::default()`。保留无参签名以兼容既有调用方。
#[must_use]
pub fn make_dial_fn() -> DialFn {
    make_dial_fn_with_config(Config::default())
}

/// dial 路径消费：SocketOptions、`fragment`（TCP 分片包装，对齐 Go :410-418）、
/// `destinationOverride`（拨号前改写目标，对齐 Go :269-279；UDP 逐包改写见
/// [`crate::udp`]）。旧 `proxyProtocol` 自 D8 起废弃且不生效（改用
/// `streamSettings.finalmask.tcp` 的 `proxy-protocol` 掩码）。
/// domainStrategy 注入 sockopt（dial_system 预解析 + ForceIP 硬错，bd 2yj2，
/// 对齐 Go :282-296 LookupForIP）。dial 经 `retry.ExponentialBackoff(5,100)`
/// 等价重试吸收瞬时失败（bd czwu，Go :281）。noises 由
/// [`FreedomDispatchBridge::with_noises`] 接入 UDP 路径。finalRules 的 Block
/// 检查在 [`FreedomDispatchBridge`]（需要 link 做黑洞，dial_fn 无 link）。
///
/// # Panics
///
/// 不会 panic；错误以 `Err(String)` 返回。
pub fn make_dial_fn_with_config(config: Config) -> DialFn {
    make_dial_fn_with_sockopt(config, String::new())
}

/// 同 [`make_dial_fn_with_config`]，另将 `sockopt.dialerProxy` 注入拨号层
/// `SocketOptions`（Go freedom.go:58 + dialer.go:270-279 redirect：freedom 经
/// 指定出站拨号，非最终出站）。仅 xray-core 装配路径使用。
pub fn make_dial_fn_with_sockopt(config: Config, dialer_proxy: String) -> DialFn {
    let fragment = config.fragment;
    let destination_override = config.destination_override;
    // freedom DomainStrategy 与 transport sockopt 的 proto i32 值域一致
    // （Go 两者同源自 config.proto，转换后写入 SocketConfig.DomainStrategy 进拨号层）
    let domain_strategy = xray_transport::sockopt::DomainStrategy::from_i32(config.domain_strategy);
    Arc::new(move |dest: &Destination| {
        let dest = dest.clone();
        let fragment = fragment.clone();
        let destination_override = destination_override.clone();
        let dialer_proxy = dialer_proxy.clone();
        Box::pin(async move {
            // destinationOverride 改写（Go :269-279；isValidAddress 排除 AnyIP）
            let dial_dest =
                crate::config::apply_destination_override(&dest, destination_override.as_ref());
            // bd r5j96：TCP 出站**不设置** SO_RCVBUF（0 = 不设置），接收窗交 OS
            // autotune——显式 setsockopt 在两平台都是「关掉 autotune 并把窗钉在
            // 请求值」：Windows 关 Winsock autotune（吞吐=窗/RTT，4MB → 24.8MB/s
            // 天花板 vs sing-box autotune 57MB/s）；Linux 受 net.core.rmem_max
            // 静默钳制（stock 208KB）+ 锁 autotune → 窗钉 208KB（WSL netem
            // RTT 300ms 实测 ours 0.80 vs Go/sing-box 7.43MB/s，9 倍差）。
            // 先前的 4MB 缺省（bd 7p1m/88m0）是为治内核 DRS 钉死 64KB 接收窗，
            // 但它自身即锁窗源、比不设更差；该症状根因是读循环排水模式，
            // 另立 bd cna1g 处理，不在本票解决。0 时下游 `dial_system` 同样
            // 退回平台缺省，两平台语义一致。
            let sockopt = outbound_sockopt(domain_strategy, dialer_proxy, dial_dest.network());
            // Go :281 retry.ExponentialBackoff(5, 100)：dial 瞬时失败指数退避重试。
            // bd n8abk：整条重试链共享一份 16s 拨号预算——每次尝试只拿剩余预算，
            // 消除旧形态（每次尝试各自 16s）最坏 5×16s≈80.6s 的墙钟叠加。
            let conn: Box<dyn Connection> = dial_system_with_retry_budget(
                &dial_dest,
                &sockopt,
                5,
                100,
                std::time::Duration::from_secs(16),
            )
            .await
            // Go :374-375 `errors.New("failed to open connection to ", destination)`：
            // 失败审计带目标地址（上层 DialBridge 以 dest 字段记 error，行文用 Go 措辞）。
            .map_err(|e| format!("failed to open connection to {dial_dest}: {e}"))?;
            // Go freedom.go:380-386：域名拨号后按实际远端地址再查一次 final rule
            // （预检可能解析失败或拨号层选了另一个 IP）——命中 Block 关真实连接并黑洞。
            let conn = apply_post_dial_block(&dial_dest, conn);
            // Go :400 `LogInfo(ctx, "connection opened to ", destination, ", local
            // endpoint ", conn.LocalAddr(), ", remote endpoint ", conn.RemoteAddr())`：
            // 拨号结果 + 目标地址留痕（惰性载荷，见 [`crate::ConnectionOpened`]）。
            crate::FREEDOM_LOG.info(crate::ConnectionOpened {
                dest: &dial_dest,
                local: conn.local_addr(),
                remote: conn.remote_addr(),
            });
            // fragment 配置存在时 dial 后包 writer（对齐 Go :410-418）；Go :423
            // `LogDebug(ctx, "FRAGMENT", ...)` 调试行同点发射。
            let conn: Box<dyn Connection> = match fragment {
                Some(f) => {
                    crate::config::log_fragment(&f);
                    Box::new(crate::fragment::FragmentConnection::new(conn, f))
                },
                None => conn,
            };
            Ok(conn)
        })
    })
}

/// 拨号后二次 final rule 快照（Go freedom.go:380-386）。
///
/// `DialFn` 签名只带 dest、拿不到入站默认规则与 link，故规则快照与
/// `PROXY_PROTO_SRC` 同走 task-local（由 `FreedomDispatchBridge` 在域名目标
/// 且有规则时 scope）。
#[derive(Clone)]
struct PostDialRules {
    rules: Arc<Vec<crate::config::FinalRule>>,
    default_rule: Option<crate::config::FinalRule>,
}

tokio::task_local! {
    static POST_DIAL_RULES: PostDialRules;
}

/// 域名拨号后按实际远端地址再匹配 final rule（Go freedom.go:380-386）。
///
/// 命中 Block → 关闭真实连接并返回黑洞连接（等价 Go `conn.Close()` +
/// `h.blackhole`）；未命中/非域名/无快照 → 原样返回连接。
fn apply_post_dial_block(
    dial_dest: &Destination,
    conn: Box<dyn Connection>,
) -> Box<dyn Connection> {
    if !dial_dest.address().is_domain() {
        return conn;
    }
    let Ok(snapshot) = POST_DIAL_RULES.try_with(Clone::clone) else {
        return conn;
    };
    let Ok(Some(remote)) = conn.remote_addr() else {
        return conn;
    };
    let remote_addr = match remote.ip() {
        std::net::IpAddr::V4(v4) => xray_common::net::address::Address::IPv4(v4),
        std::net::IpAddr::V6(v6) => xray_common::net::address::Address::IPv6(v6),
    };
    let remote_dest = Destination::new(
        remote_addr,
        xray_common::net::port::Port::new(remote.port()),
        dial_dest.network(),
    );
    let Some(rule) = crate::config::match_final_rules(
        &snapshot.rules,
        snapshot.default_rule.as_ref(),
        &remote_dest,
    )
    .filter(|r| r.action == crate::config::RuleAction::Block) else {
        return conn;
    };
    // Go :383 `conn.Close()`：真实连接立即关闭，业务数据只进黑洞。
    drop(conn);
    // reply 随规则带入 BlackholeConnection，由读侧先回写（Go `blackhole` reply 分支）。
    let delay = crate::config::block_delay(&rule);
    crate::config::log_blocked(
        &rule,
        format!(
            "freedom: target blocked by final rule: {remote_dest}, blackholing connection for {delay:?}"
        ),
    );
    Box::new(BlackholeConnection::new(remote, &rule, delay))
}

/// 拨号后 final rule 命中 Block 时的黑洞连接（Go `Handler.blackhole` :252-267）。
///
/// `DialFn` 拿不到 link、无法直接 drain `link.reader`，故把黑洞语义做成连接：
/// 上行写入全部丢弃（等价 Go `buf.Copy(input, buf.Discard)`），到 `delay` 或
/// 对端先关写（上行 EOF，等价 `<-done`）后下行返回 EOF，桥接层随即
/// `shutdown_flush` link.writer（Go `defer common.Close(output)`）。
struct BlackholeConnection {
    remote: SocketAddr,
    rule: crate::config::FinalRule,
    /// 待回写的 firewall reply 字节（Go `Firewall.reply`）；空 = 无回复。
    reply: Vec<u8>,
    /// 已回写的 reply 字节数。
    reply_sent: usize,
    /// `delay` 定时器（Go `time.After(delay)`）。
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
    /// 对端已关写（桥接层 `s_write.shutdown()` 落到 `poll_shutdown`）。
    client_done: bool,
    /// 已到 `delay`（一次性收尾日志用）。
    expired: bool,
    /// 读侧等待者：`client_done` 置位来自另一任务（split 共享同一实例），需唤醒来发 EOF。
    read_waker: Option<std::task::Waker>,
}

impl BlackholeConnection {
    fn new(remote: SocketAddr, rule: &crate::config::FinalRule, delay: Duration) -> Self {
        Self {
            remote,
            rule: rule.clone(),
            reply: rule.reply.clone(),
            reply_sent: 0,
            sleep: Box::pin(tokio::time::sleep(delay)),
            client_done: false,
            expired: false,
            read_waker: None,
        }
    }

    /// `delay` 到点 → 一次性记 Go :265 收尾日志。
    fn expire(&mut self) {
        if !self.expired {
            self.expired = true;
            crate::config::log_blocked(
                &self.rule,
                format!("freedom: closed blackholed connection to blocked target: {}", self.remote),
            );
        }
    }

    /// 轮询定时器：到点置 `expired`。
    fn deadline_reached(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        use std::future::Future as _;
        if !self.expired && self.sleep.as_mut().poll(cx).is_ready() {
            self.expire();
        }
        self.expired
    }
}

impl tokio::io::AsyncRead for BlackholeConnection {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.reply_sent < this.reply.len() {
            let remaining = &this.reply[this.reply_sent..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            this.reply_sent += n;
            return std::task::Poll::Ready(Ok(()));
        }
        if this.client_done {
            // 输入先结束（Go `<-done`）：立即关下行。
            return std::task::Poll::Ready(Ok(()));
        }
        this.read_waker = Some(cx.waker().clone());
        if this.deadline_reached(cx) {
            return std::task::Poll::Ready(Ok(()));
        }
        std::task::Poll::Pending
    }
}

impl tokio::io::AsyncWrite for BlackholeConnection {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.client_done || this.deadline_reached(cx) {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "freedom: blackholed connection closed",
            )));
        }
        // drain：丢弃上行数据（Go `buf.Copy(input, buf.Discard)`）。
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.client_done = true;
        if let Some(waker) = this.read_waker.take() {
            waker.wake();
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl Connection for BlackholeConnection {
    fn remote_addr(&self) -> std::io::Result<Option<SocketAddr>> {
        Ok(Some(self.remote))
    }

    fn local_addr(&self) -> std::io::Result<Option<SocketAddr>> {
        Ok(None)
    }
}

use xray_app_dispatcher::{
    DispatchHandler,
    default::{DialBridge, PinFuture},
};
use xray_common::net::network::Network;
use xray_transport::link::Link;

/// Freedom dispatch handler——在 TCP DialBridge 之上增加 UDP relay。
///
/// 对应 Go `proxy/freedom/freedom.go::Handler`：TCP 走 `dial_system` 流桥接
/// （委托内部 [`DialBridge`]，fragment/destinationOverride 配置经
/// [`make_dial_fn_with_config`] 消费）；UDP 走 [`crate::udp::relay_policy`]
/// （XUDP 帧 ↔ 原始数据报，noises 首包前注入 + 逐包 override/Block 检查，
/// 对齐 Go `PacketWriter`/`NoisePacketWriter`）。
///
/// finalRules：TCP dial 前 Block 检查 → 黑洞（Go :335-366）；UDP 请求/响应
/// 双向逐包检查（Go :515-517 / :634-637）。默认规则按入站协议名推导
/// （Go `getDefaultFinalRule(inbound.Name)` :154-169）——入站 tag → 协议名
/// 映射由 xray-core 装配时经 [`Self::with_inbound_default_rules`] 注入，
/// 无映射（入站未注册/无 access 上下文）= 无默认规则（对应 Go `inbound == nil`）。
///
/// **代理链**：仅 TCP 支持代理链（通过内部 DialBridge）；UDP 直连目标，
/// 不支持代理链（与 Go freedom 一致——freedom 是直连出口）。
pub struct FreedomDispatchBridge {
    tag: String,
    tcp: Arc<DialBridge>,
    noises: Vec<crate::config::Noise>,
    /// sendThrough 源地址规格（bd 7zc）。UDP 分支拨号前解析并设 DIAL_SRC
    /// （TCP 分支的源 bind 由 outbound 侧 dial_fn 包装层处理）。
    send_through: Option<xray_transport::system_dialer::SendThroughSpec>,
    /// destinationOverride（TCP Block 检查 + UDP 逐包改写；拨号改写在 dial_fn 内）。
    destination_override: Option<crate::config::DestinationOverride>,
    /// 预构建的 final rules（`FinalRule::build` 失败的项跳过，与 Handler 口径一致）。
    final_rules: Arc<Vec<crate::config::FinalRule>>,
    /// 入站 tag → 默认规则类型（xray-core 装配注入）。
    inbound_rules: Arc<HashMap<String, crate::config::DefaultRuleType>>,
    /// domainStrategy（proto i32， freedom Config 平行值域）。TCP finalRule
    /// Block 预检解析（#6058）+ UDP 逐帧域名解析（bd czwu）共用。
    domain_strategy: i32,
    /// 托管句柄（坑约束 5）：UDP 响应泵经 `ctx.spawn` 落 FxScope 记账。
    ctx: Arc<xray_frame::PluginContext>,
    /// UDP 上行结束后的下行空闲窗（Go `Timeouts.DownlinkOnly`，freedom.go:418
    /// `requestDone` 的 `defer timer.SetTimeout`）。由装配层按 userLevel 档位注入，
    /// 缺省 SessionDefault 1s。
    downlink_only: Duration,
}

impl FreedomDispatchBridge {
    /// 从已构造的 TCP [`DialBridge`] 包装。保留 `dial_bridge` 的 Arc 以便代理链 Phase 2 注入。
    #[must_use]
    pub fn from_bridge(ctx: Arc<xray_frame::PluginContext>, dial_bridge: Arc<DialBridge>) -> Self {
        let tag = dial_bridge.tag().to_string();
        Self {
            tag,
            tcp: dial_bridge,
            noises: Vec::new(),
            send_through: None,
            destination_override: None,
            final_rules: Arc::new(Vec::new()),
            inbound_rules: Arc::new(HashMap::new()),
            domain_strategy: 0,
            ctx,
            downlink_only: xray_features::policy::DEFAULT_DOWNLINK_ONLY_TIMEOUT,
        }
    }

    /// 设置 UDP 路径首包前注入的 noises（对齐 Go `NoisePacketWriter` 写入时机）。
    #[must_use]
    pub fn with_noises(mut self, noises: Vec<crate::config::Noise>) -> Self {
        self.noises = noises;
        self
    }

    /// 设置 sendThrough 源地址（对齐 Go SenderConfig.Via 的 UDP 分支：
    /// system_dialer.go:59-84 ListenPacket 绑源地址）。
    #[must_use]
    pub fn with_send_through(
        mut self,
        spec: xray_transport::system_dialer::SendThroughSpec,
    ) -> Self {
        self.send_through = Some(spec);
        self
    }

    /// 设置 destinationOverride（TCP dial 改写在 dial_fn；此处供 Block 检查
    /// 与 UDP 逐包改写——Go :269-279 override 先于 finalRule 匹配）。
    #[must_use]
    pub fn with_destination_override(
        mut self,
        ov: Option<crate::config::DestinationOverride>,
    ) -> Self {
        self.destination_override = ov;
        self
    }

    /// 设置预构建的 final rules（TCP dial 前 + UDP 双向逐包 Block 检查）。
    #[must_use]
    pub fn with_final_rules(mut self, rules: Vec<crate::config::FinalRule>) -> Self {
        self.final_rules = Arc::new(rules);
        self
    }

    /// 设置入站 tag → 默认规则类型映射（对应 Go `getDefaultFinalRule(inbound)`，
    /// 由 xray-core 装配时从 inbound (tag, protocol) 清单构建）。
    #[must_use]
    pub fn with_inbound_default_rules(
        mut self,
        rules: HashMap<String, crate::config::DefaultRuleType>,
    ) -> Self {
        self.inbound_rules = Arc::new(rules);
        self
    }

    /// 设置 domainStrategy（freedom Config proto i32；Go freedom.go:282-296）。
    #[must_use]
    pub fn with_domain_strategy(mut self, strategy: i32) -> Self {
        self.domain_strategy = strategy;
        self
    }

    /// 设置 UDP 上行结束后的下行空闲窗（Go `Timeouts.DownlinkOnly`，
    /// freedom.go:418；装配层按 settings.userLevel 档位传入）。
    #[must_use]
    pub fn with_downlink_only(mut self, downlink_only: Duration) -> Self {
        self.downlink_only = downlink_only;
        self
    }
}
impl std::fmt::Debug for FreedomDispatchBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreedomDispatchBridge")
            .field("tag", &self.tag)
            .field("final_rules", &self.final_rules.len())
            .field("has_override", &self.destination_override.is_some())
            .finish_non_exhaustive()
    }
}

impl FreedomDispatchBridge {
    /// 组装 UDP relay 策略（Go `Process` 的 UDPOverride + defaultRule 形态）。
    fn udp_policy(&self, default_rule: Option<crate::config::FinalRule>) -> crate::udp::UdpPolicy {
        crate::udp::UdpPolicy {
            destination_override: self.destination_override.clone(),
            final_rules: (*self.final_rules).clone(),
            default_rule,
            domain_strategy: xray_transport::sockopt::DomainStrategy::from_i32(
                self.domain_strategy,
            ),
            downlink_only: self.downlink_only,
        }
    }
}

impl FreedomDispatchBridge {
    /// A1 mux 子流直派拨号（bd 5nzi5）：TCP 目标 Block 预检通过后直接拨号，
    /// 返回裸连接双半部（读腿 readv dup / TLS 读缓冲选择与
    /// `bridge_link_with_stream_full` 同款优先级，写腿经 writeagg 聚合壳）。
    ///
    /// 与管道路径 [`DispatchHandler::dispatch_with_access`] TCP 分支的语义对齐：
    /// - destinationOverride / finalRules Block 预检 / 入站默认规则：预检命中 Block → `None`
    ///   回退管道（黑洞 drain+EOF 语义由管道完整重做，红线 5）；
    /// - 拨号复用 [`DialBridge::dial_fn`]（targetStrategy/sendThrough/sockopt/ fragment/retry
    ///   预算全在闭包内），域名目标 + 有规则时 POST_DIAL_RULES scope 包裹（post-dial 按实际远端 IP
    ///   复查，黑洞连接直派成立）；
    /// - UDP 目标 `None`（relay/XUDP 语义无裸 conn 形态）。
    fn dial_raw_direct(
        &self,
        dest: &Destination,
        inbound_tag: &str,
    ) -> Option<PinFuture<Option<Link>>> {
        if dest.network() != Network::TCP {
            return None;
        }
        let default_rule = self
            .inbound_rules
            .get(inbound_tag)
            .copied()
            .map(crate::config::FinalRule::build_default_rule);
        let check_dest =
            crate::config::apply_destination_override(dest, self.destination_override.as_ref());
        let domain_strategy =
            xray_transport::sockopt::DomainStrategy::from_i32(self.domain_strategy);
        let has_precheck_rules = default_rule.is_some() || !self.final_rules.is_empty();
        let tcp_dial = self.tcp.dial_fn();
        let final_rules = Arc::clone(&self.final_rules);
        let dial_dest = dest.clone();
        Some(Box::pin(async move {
            // Block 预检（与 dispatch_with_access TCP 分支同判据；Go :294-337）：
            // 直派无 link 可黑洞 → 命中即 None 回退管道。
            let blocked = if check_dest.address().is_domain() {
                if has_precheck_rules {
                    // 无 DNS 上游查询身份（mux 子流非 DNS 链路）：预检解析照常。
                    let domain = check_dest.address().as_domain().unwrap_or_default().to_string();
                    match crate::config::resolve_ips_for_rules(
                        &domain,
                        check_dest.port().value(),
                        domain_strategy,
                    )
                    .await
                    {
                        Ok(ips) => ips.iter().find_map(|ip| {
                            let ip_dest = crate::config::destination_with_ip(&check_dest, *ip);
                            crate::config::match_final_rules(
                                final_rules.as_slice(),
                                default_rule.as_ref(),
                                &ip_dest,
                            )
                            .filter(|r| r.action == crate::config::RuleAction::Block)
                        }),
                        Err(_) => None,
                    }
                } else {
                    None
                }
            } else {
                crate::config::match_final_rules(
                    final_rules.as_slice(),
                    default_rule.as_ref(),
                    &check_dest,
                )
                .filter(|r| r.action == crate::config::RuleAction::Block)
            };
            if blocked.is_some() {
                return None;
            }
            // 拨号（域名 + 有规则时 scope 快照：dial 闭包内 post-dial 复查消费）。
            let dial_fut = tcp_dial(&dial_dest);
            let conn = if check_dest.address().is_domain() && has_precheck_rules {
                let snapshot = PostDialRules {
                    rules: Arc::clone(&final_rules),
                    default_rule: default_rule.clone(),
                };
                POST_DIAL_RULES.scope(snapshot, dial_fut).await
            } else {
                dial_fut.await
            };
            // dial 失败 → None 回退；管道路径重 dial 再失败时走既有 error 日志
            // + rejected access 语义（此处不产生新错误面，红线 5）。
            let Ok(remote) = conn else {
                crate::FREEDOM_LOG.debug(format!(
                    "freedom: mux direct dial failed, falling back to pipe path dest={dial_dest}"
                ));
                return None;
            };
            // 写聚合壳（bd lqvkk 装配点，与 DialBridge::dispatch 同款；mux carrier
            // 排除不适用——直派目标是真实业务地址）。flush 由消费方逐批推净。
            let mut remote = xray_transport::writeagg::wrap_conn(remote);
            // 读腿选择（bridge_link_with_stream_full 同款优先级）：frozen > readv
            // dup > split 读半。dup/frozen 必须在 split 前取。
            let frozen = remote.frozen_reader();
            let s_read_dup = (remote.is_raw_tcp() && xray_buf::readv::use_readv())
                .then(|| remote.raw_tcp_clone())
                .flatten()
                .map(new_readv_reader_whole);
            let tls_readbuf = remote.tls_readbuf_size();
            let (s_read_half, s_write) = tokio::io::split(remote);
            let reader: Box<dyn xray_buf::io::Reader> = match (frozen, s_read_dup, tls_readbuf) {
                (Some(r), _, _) => r,
                (None, Some(r), _) => r,
                (None, None, 0) => new_reader(s_read_half),
                (None, None, cap) => new_reader_with_capacity(s_read_half, cap),
            };
            Some(Link::new(reader, new_writer(s_write)))
        }))
    }
}

impl DispatchHandler for FreedomDispatchBridge {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn handler_kind(&self) -> &'static str {
        "freedom-bridge"
    }

    fn dispatch_direct_raw(
        &self,
        dest: &Destination,
        inbound_tag: &str,
    ) -> Option<PinFuture<Option<Link>>> {
        self.dial_raw_direct(dest, inbound_tag)
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        // 无 access 上下文：无默认规则（Go `getDefaultFinalRule(nil)` 返回 nil）、
        // 无 PROXY protocol 源（warn + 跳过）。
        self.dispatch_with_access(dest, link, xray_app_dispatcher::AccessContext::default())
    }

    fn dispatch_with_access(
        &self,
        dest: &Destination,
        link: Link,
        access: xray_app_dispatcher::AccessContext,
    ) -> PinFuture<()> {
        // 默认规则：入站 tag → 协议名映射推导（Go getDefaultFinalRule(inbound.Name)）
        let default_rule = self
            .inbound_rules
            .get(access.inbound_tag.as_str())
            .copied()
            .map(crate::config::FinalRule::build_default_rule);

        if dest.network() == Network::UDP {
            let tag = self.tag.clone();
            let dest = dest.clone();
            let send_through = self.send_through.clone();
            let noises = self.noises.clone();
            let policy = self.udp_policy(default_rule);
            let ctx = Arc::clone(&self.ctx);
            Box::pin(async move {
                // bd 7zc：sendThrough → DIAL_SRC scope → relay bind 源地址
                // （对应 Go DialSystem UDP 分支 src 传递）。
                let result = match send_through.as_ref().and_then(|s| s.resolve()) {
                    Some(ip) => {
                        let ctx = Arc::clone(&ctx);
                        xray_transport::system_dialer::DIAL_SRC
                            .scope(
                                Some(ip),
                                crate::udp::relay_policy(&ctx, &dest, link, &noises, &policy),
                            )
                            .await
                    },
                    None => crate::udp::relay_policy(&ctx, &dest, link, &noises, &policy).await,
                };
                if let Err(e) = result {
                    crate::FREEDOM_LOG.warn(format!("freedom udp relay ended: {e} tag={tag}"));
                }
            })
        } else {
            // TCP（#6058，Go v26.9.9 freedom.go:282-346）：拨号恒用原始目标
            // （域名保留），域名解析只服务 finalRules Block 预检，解析出的 IP
            // 不改写拨号目标；目标域名的实际解析下沉拨号层（dial_fn 注入
            // SocketOptions.domain_strategy → dial_system）。预检条件
            // defaultRule!=nil || len(finalRules)>0（Go :294-295）。
            let tag = self.tag.clone();
            let final_rules = Arc::clone(&self.final_rules);
            let check_dest =
                crate::config::apply_destination_override(dest, self.destination_override.as_ref());
            let domain_strategy =
                xray_transport::sockopt::DomainStrategy::from_i32(self.domain_strategy);
            let has_precheck_rules = default_rule.is_some() || !final_rules.is_empty();
            // DNS 上游查询自身不做 finalRules 预检解析：预检只为 Block 判定，而解析
            // 会再走 dispatcher → 再次进本出站 → 再解析，成无界递归（Go handler.go:182
            // 在 targetStrategy 面门控；Go freedom 自身未门控，同链在 Go 侧同样递归）。
            let skip_dns_resolve = access.skip_dns_resolve;
            let tcp = Arc::clone(&self.tcp);
            Box::pin(async move {
                let blocked = if check_dest.address().is_domain() {
                    if has_precheck_rules && !skip_dns_resolve {
                        // Go :294-329：解析全部候选 IP，任一命中 Block → 黑洞
                        let domain =
                            check_dest.address().as_domain().unwrap_or_default().to_string();
                        match crate::config::resolve_ips_for_rules(
                            &domain,
                            check_dest.port().value(),
                            domain_strategy,
                        )
                        .await
                        {
                            Ok(ips) => ips.iter().find_map(|ip| {
                                let ip_dest = crate::config::destination_with_ip(&check_dest, *ip);
                                crate::config::match_final_rules(
                                    final_rules.as_slice(),
                                    default_rule.as_ref(),
                                    &ip_dest,
                                )
                                .filter(|r| r.action == crate::config::RuleAction::Block)
                            }),
                            Err(e) => {
                                // Go :300-302：仅 ForceIP 解析失败到达此处 → 断链
                                crate::FREEDOM_LOG.warn(format!(
                                    "freedom: ForceIP domain resolve failed, aborting: {e} tag={tag} domain={domain}"
                                ));
                                link.writer.shutdown();
                                return;
                            },
                        }
                    } else {
                        None
                    }
                } else {
                    // IP 目标直接匹配（Go :331-337，不受预检条件门控）
                    crate::config::match_final_rules(
                        final_rules.as_slice(),
                        default_rule.as_ref(),
                        &check_dest,
                    )
                    .filter(|r| r.action == crate::config::RuleAction::Block)
                };
                if let Some(rule) = blocked {
                    crate::config::blackhole_link(link, &tag, &rule, &check_dest).await;
                    return;
                }
                // txno-splice：入站 splice 元数据作用域（Go `session.Inbound.Conn`
                // 经 ctx 抵达 CopyRawConnIfExist，freedom.go:431-435）。零值
                // Default（can=0/raw=None）= 准入恒 false，对现状零影响；
                // DialBridge 桥接判定处经 [`INBOUND_SPLICE::try_with`] 消费。
                let splice_meta = xray_app_dispatcher::InboundSpliceMeta {
                    can_splice_copy: access.can_splice_copy,
                    raw: access.conn,
                    down_out: access.splice_down_out.clone(),
                    down_in: access.splice_down_in.clone(),
                };
                let dispatch_fut = xray_app_dispatcher::INBOUND_SPLICE
                    .scope(splice_meta, tcp.dispatch(&check_dest, link));
                // Go freedom.go:380-386：域名目标拨号后按实际远端地址二次复查
                // final rule——规则快照经 task-local 抵达 dial_fn（DialFn 无 ctx）。
                if check_dest.address().is_domain() && has_precheck_rules {
                    let snapshot = PostDialRules {
                        rules: Arc::clone(&final_rules),
                        default_rule: default_rule.clone(),
                    };
                    POST_DIAL_RULES.scope(snapshot, dispatch_fut).await;
                } else {
                    dispatch_fut.await;
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    // FAKE_DNS_LOCK 等测试串行锁：guard 有意跨 await 存活（测试进程内互斥），无生产死锁面
    #![allow(clippy::await_holding_lock)]

    fn test_ctx() -> std::sync::Arc<xray_frame::PluginContext> {
        std::sync::Arc::new(xray_frame::PluginContext::for_plugin("freedom"))
    }
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use xray_app_dispatcher::default::{DefaultDispatcher, DialBridge, SimpleOhm, SniffingRequest};
    use xray_buf::{
        io::{Reader, Writer},
        multi::MultiBuffer,
    };
    use xray_common::net::{address::Address, network::Network, port::Port};

    use super::*;

    #[tokio::test]
    async fn dispatcher_e2e_freedom_to_echo() {
        // echo server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("dispatcher-e2e-freedom-to-echo-accept", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // dispatcher + DialBridge(freedom)
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(DialBridge::new("freedom-out", make_dial_fn())));
        let mut dispatcher = DefaultDispatcher::new();
        dispatcher.ohm = Some(Arc::new(ohm));

        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_addr.port()),
            Network::TCP,
        );
        let inbound = dispatcher
            .dispatch(&dest, &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");

        let mut w = inbound.writer;
        let mut r = inbound.reader;

        let payload = b"hello freedom via dispatcher";
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(payload);
        w.write_multi_buffer(mb).await.unwrap();

        let resp = tokio::time::timeout(std::time::Duration::from_secs(10), r.read_multi_buffer())
            .await
            .expect("timeout")
            .unwrap();

        assert_eq!(resp.to_vec(), payload);
        w.shutdown();
    }

    /// 行为层：Go 键 `redirect` 改写后，发往未监听目标端口的流量实际到达改写地址。
    #[tokio::test]
    async fn dispatcher_e2e_redirect_rewrites_target() {
        // 改写目标 = 本地 echo server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("dispatcher-e2e-redirect-echo-accept", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // Go 配置形态：settings 里的 `redirect` 字符串（infra/conf/freedom.go:23）
        let ov = crate::config::DestinationOverride::from_settings(&serde_json::json!({
            "redirect": format!("127.0.0.1:{}", echo_addr.port()),
        }))
        .expect("redirect parses")
        .expect("override set");
        let config = Config { destination_override: Some(ov), ..Default::default() };

        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(DialBridge::new(
            "freedom-redirect",
            make_dial_fn_with_config(config),
        )));
        let mut dispatcher = DefaultDispatcher::new();
        dispatcher.ohm = Some(Arc::new(ohm));

        // 原始目标 = 未监听的 127.0.0.1:1：不改写则拨号必失败
        let dest =
            Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1), Network::TCP);
        let inbound = dispatcher
            .dispatch(&dest, &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");

        let mut w = inbound.writer;
        let mut r = inbound.reader;
        let payload = b"redirect rewrote the target";
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(payload);
        w.write_multi_buffer(mb).await.unwrap();

        let resp = tokio::time::timeout(std::time::Duration::from_secs(10), r.read_multi_buffer())
            .await
            .expect("timeout")
            .unwrap();
        assert_eq!(resp.to_vec(), payload, "echo 回包只可能来自 redirect 改写后的地址");
        w.shutdown();
    }

    /// bd g35 验收 3：UDP dest 经 DefaultDispatcher → FreedomDispatchBridge →
    /// freedom udp relay（XUDP 帧 ↔ UDP 数据报）直发语义回归（b2e）。
    #[tokio::test]
    async fn dispatcher_e2e_freedom_udp_direct() {
        use tokio::net::UdpSocket;
        use xray_xudp::packet::{PacketReader, PacketWriter};

        // 1. UDP echo server
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task =
            xray_common::testing::spawn("dispatcher-e2e-freedom-udp-direct-echo", async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            });

        // 2. dispatcher + FreedomDispatchBridge（TCP DialBridge + UDP relay）
        let tcp_bridge = Arc::new(DialBridge::new("freedom-out", make_dial_fn()));
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(FreedomDispatchBridge::from_bridge(test_ctx(), tcp_bridge)));
        let mut dispatcher = DefaultDispatcher::new();
        dispatcher.ohm = Some(Arc::new(ohm));

        // 3. dispatch UDP dest → inbound Link
        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_addr.port()),
            Network::UDP,
        );
        let inbound = dispatcher
            .dispatch(&dest, &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");
        let mut w = inbound.writer;
        let mut r = inbound.reader;

        // 4. 写 XUDP New 帧 → freedom 拆帧 send_to → echo → 回帧
        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, dest.clone(), [0x22; 8]);
            pw.write_packet(b"udp-direct").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        w.write_multi_buffer(mb).await.unwrap();

        let resp = tokio::time::timeout(std::time::Duration::from_secs(10), r.read_multi_buffer())
            .await
            .expect("timeout reading udp echo");

        // 读错误（EOF）也算失败——必须拿到回帧
        let resp = resp.expect("read ok");
        let resp_bytes = resp.to_vec();
        let mut pr = PacketReader::new(std::io::Cursor::new(&resp_bytes[..]));
        let pkt = pr.read_packet().unwrap().expect("echo frame");
        assert_eq!(pkt.data(), b"udp-direct");
        w.shutdown();
        echo_task.abort();
    }

    /// bd 7zc：sendThrough → freedom UDP relay 以指定源 IP bind（对齐 Go
    /// system_dialer.go:59-84 UDP ListenPacket 绑 srcAddr）。echo server 记录
    /// recv_from 的 peer，断言源 IP 为 127.0.0.2（loopback /8 内非默认源）。
    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn dispatcher_e2e_freedom_udp_send_through_binds_source() {
        use std::net::IpAddr;

        use tokio::net::UdpSocket;
        use xray_transport::system_dialer::SendThroughSpec;
        use xray_xudp::packet::PacketWriter;

        // 1. UDP echo server：记录首个 peer 源 IP
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let peer_ip = Arc::new(parking_lot::Mutex::new(None::<IpAddr>));
        let recorder = Arc::clone(&peer_ip);
        let echo_task = xray_common::testing::spawn(
            "dispatcher-e2e-freedom-udp-send-through-binds-source-echo",
            async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    if recorder.lock().is_none() {
                        *recorder.lock() = Some(peer.ip());
                    }
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            },
        );

        // 2. FreedomDispatchBridge + sendThrough 指定源。127.0.0.2 仅 Linux
        // 隐式可用（macOS/FreeBSD lo0 默认只配 127.0.0.1，bind 报
        // AddrNotAvailable → 源 None，CI macos 首跑实证），退化 127.0.0.1，
        // 断言跟随（测的是 sendThrough bind 生效，不测特定地址）。
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let send_through: IpAddr = "127.0.0.1".parse().unwrap();
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        let send_through: IpAddr = "127.0.0.2".parse().unwrap();
        let tcp_bridge = Arc::new(DialBridge::new("freedom-via", make_dial_fn()));
        let bridge = FreedomDispatchBridge::from_bridge(test_ctx(), tcp_bridge)
            .with_send_through(SendThroughSpec::Fixed(send_through));
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(bridge));
        let mut dispatcher = DefaultDispatcher::new();
        dispatcher.ohm = Some(Arc::new(ohm));

        // 3. dispatch UDP dest → 写 XUDP 帧 → relay 以 127.0.0.2 bind 后 send_to
        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_addr.port()),
            Network::UDP,
        );
        let inbound = dispatcher
            .dispatch(&dest, &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");
        let mut w = inbound.writer;

        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, dest.clone(), [0x33; 8]);
            pw.write_packet(b"via-send-through").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        w.write_multi_buffer(mb).await.unwrap();

        // 等 echo 记录 peer（轮询 3s）
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while peer_ip.lock().is_none() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            *peer_ip.lock(),
            Some(send_through),
            "UDP 源 IP 应为 sendThrough 指定的 {send_through}"
        );
        echo_task.abort();
    }

    /// bd v2q：fragment 配置经 make_dial_fn_with_config → DialBridge TCP 路径端到端。
    /// tlshello 模式：客户端发一条 TLS record，服务端字节级解析应看到多条重组
    /// record（分片发生在 wire 上，与 TCP 分段无关），payload 重组 == 原文，
    /// 且回程（读路径透传）不受分片影响。
    #[tokio::test]
    async fn dispatcher_tcp_fragment_tlshello_e2e() {
        use crate::config::Fragment;

        // echo server：全量回显并保留收到的原始字节
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = xray_common::testing::spawn(
            "dispatcher-tcp-fragment-tlshello-e2e-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut all = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            all.extend_from_slice(&buf[..n]);
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                    }
                }
                all
            },
        );

        let config = Config {
            fragment: Some(Fragment {
                packets_from: 0,
                packets_to: 1,
                length_min: 4,
                length_max: 4,
                interval_min: 0,
                interval_max: 0,
                max_split_min: 0,
                max_split_max: 0,
            }),
            ..Config::default()
        };
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(DialBridge::new(
            "freedom-frag",
            make_dial_fn_with_config(config),
        )));
        let mut dispatcher = DefaultDispatcher::new();
        dispatcher.ohm = Some(Arc::new(ohm));

        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(addr.port()),
            Network::TCP,
        );
        let inbound = dispatcher
            .dispatch(&dest, &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");
        let mut w = inbound.writer;
        let mut r = inbound.reader;

        // 一条完整 TLS handshake record：type=22 + version 3,1 + len=12 + payload
        let payload: Vec<u8> = (0..12u8).collect();
        let mut record = vec![22u8, 3, 1, 0, payload.len() as u8];
        record.extend_from_slice(&payload);
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&record);
        w.write_multi_buffer(mb).await.unwrap();

        // 回程透传：echo 回来的字节 == 服务端收到的字节
        let resp = tokio::time::timeout(std::time::Duration::from_secs(10), r.read_multi_buffer())
            .await
            .expect("timeout")
            .expect("read ok");

        w.shutdown();
        let received = server.await.unwrap();
        assert_eq!(resp.to_vec(), received, "down path transparent to fragmentation");

        // 字节级解析：单条 record 被重组为多条小 record
        let mut records = Vec::new();
        let mut i = 0;
        while i + 5 <= received.len() {
            let l = ((received[i + 3] as usize) << 8) | received[i + 4] as usize;
            assert!(i + 5 + l <= received.len(), "truncated record at {i}");
            records.push((received[i], received[i + 5..i + 5 + l].to_vec()));
            i += 5 + l;
        }
        assert_eq!(i, received.len(), "no trailing garbage");
        assert!(records.len() >= 3, "fragmented on the wire: {} records", records.len());
        assert!(records.iter().all(|(t, _)| *t == 22), "record type preserved");
        let data: Vec<u8> = records.iter().flat_map(|(_, p)| p.clone()).collect();
        assert_eq!(data, payload, "reassembled handshake == original");
    }
    /// TCP finalRule Block：命中黑洞不拨号（对端连接计数为 0）。
    #[tokio::test]
    async fn tcp_block_rule_blackholes_without_dialing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let conns_srv = Arc::clone(&conns);
        xray_common::testing::spawn(
            "tcp-block-rule-blackholes-without-dialing-accept",
            async move {
                while let Ok((_, _)) = listener.accept().await {
                    conns_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            },
        );

        let rule_cfg = crate::config::FinalRuleConfig::from_json(&serde_json::json!({
            "action": "block", "ip": ["127.0.0.0/8"], "blockDelay": {"from": 0, "to": 0}
        }))
        .unwrap();
        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("freedom-out", make_dial_fn())),
        )
        .with_final_rules(vec![crate::config::FinalRule::build(&rule_cfg).unwrap()]);

        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_addr.port()),
            Network::TCP,
        );
        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn Reader>,
            Box::new(dn_w) as Box<dyn Writer>,
        );
        let task =
            xray_common::testing::spawn("tcp-block-rule-blackholes-without-dialing", async move {
                bridge.dispatch(&dest, link).await
            });

        // 客户端写数据后关闭 → blackhole drain 读到 EOF 提前返回
        let mut w = Box::new(up_w) as Box<dyn Writer>;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"probe");
        w.write_multi_buffer(mb).await.unwrap();
        drop(w);
        tokio::time::timeout(std::time::Duration::from_secs(5), task).await.unwrap().ok(); // 内层 relay Result 按原 .ok().expect 语义丢弃
        assert_eq!(
            conns.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "blocked target must never be dialed"
        );
        let _ = dn_r;
    }

    /// 入站 tag → 协议名默认规则：vless 入站 → BlockPrivate（127.0.0.0/8 被阻）；
    /// 未注册 tag（socks）→ 无默认规则正常拨号。
    #[tokio::test]
    async fn inbound_default_rule_map_derives_block_private() {
        // echo server（记录连接数）
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        xray_common::testing::spawn(
            "inbound-default-rule-map-derives-block-private-accept",
            async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                        }
                    }
                }
            },
        );

        let make_bridge = || {
            FreedomDispatchBridge::from_bridge(
                test_ctx(),
                Arc::new(DialBridge::new("freedom-out", make_dial_fn())),
            )
            .with_inbound_default_rules(std::collections::HashMap::from([(
                "vless-in".to_string(),
                crate::config::DefaultRuleType::BlockPrivate,
            )]))
        };
        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_addr.port()),
            Network::TCP,
        );
        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let new_link = || {
            let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
            (
                xray_transport::link::Link::new(
                    Box::new(up_r) as Box<dyn Reader>,
                    Box::new(dn_w) as Box<dyn Writer>,
                ),
                up_w,
                dn_r,
            )
        };

        // 阶段 1：vless-in → BlockPrivate（127.0.0.0/8）→ 黑洞，写后关 up 触发 drain EOF
        {
            let (link, mut up_w, _dn_r) = new_link();
            let access = xray_app_dispatcher::AccessContext {
                inbound_tag: "vless-in".into(),
                ..Default::default()
            };
            let bridge = make_bridge();
            let task = xray_common::testing::spawn(
                "inbound-default-rule-map-derives-block-private",
                bridge.dispatch_with_access(&dest, link, access),
            );
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(b"probe");
            up_w.write_multi_buffer(mb).await.unwrap();
            up_w.shutdown(); // xray-buf pipe 无 Drop 关闭——显式 shutdown 才有 EOF
            tokio::time::timeout(std::time::Duration::from_secs(5), task).await.unwrap().ok();
        }

        // 阶段 2：socks-in（不在映射 → 无默认规则）→ 正常拨号 echo
        {
            let (link, mut up_w, mut dn_r) = new_link();
            let access = xray_app_dispatcher::AccessContext {
                inbound_tag: "socks-in".into(),
                ..Default::default()
            };
            let bridge = make_bridge();
            let task = xray_common::testing::spawn(
                "inbound-default-rule-map-derives-block-private-echo",
                bridge.dispatch_with_access(&dest, link, access),
            );
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(b"echo-me");
            up_w.write_multi_buffer(mb).await.unwrap();
            let resp =
                tokio::time::timeout(std::time::Duration::from_secs(5), dn_r.read_multi_buffer())
                    .await
                    .expect("timeout")
                    .expect("read ok");
            assert_eq!(resp.to_vec(), b"echo-me");
            up_w.shutdown();
            task.abort();
        }
    }

    /// D8：`proxyProtocol` 废弃且不生效——config 带 proxy_protocol=1 且 access.from
    /// 有源时，拨号连接首字节仍是业务 payload（绝非 PROXY 头）；迁移路径是
    /// `streamSettings.finalmask.tcp` 的 `proxy-protocol`。
    #[tokio::test]
    async fn proxy_protocol_setting_is_ignored_without_header() {
        const PAYLOAD: &[u8] = b"payload-no-proxy";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        let first_bytes = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        let seen = Arc::clone(&first_bytes);
        let server =
            xray_common::testing::spawn("proxy-protocol-setting-ignored-accept", async move {
                use tokio::io::AsyncWriteExt;
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut payload = [0u8; PAYLOAD.len()];
                if tokio::io::AsyncReadExt::read_exact(&mut sock, &mut payload).await.is_ok() {
                    seen.lock().extend_from_slice(&payload);
                    let _ = sock.write_all(&payload).await;
                }
            });

        let config = Config { proxy_protocol: 1, ..Default::default() };
        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("freedom-out", make_dial_fn_with_config(config))),
        );

        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_addr.port()),
            Network::TCP,
        );
        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn Reader>,
            Box::new(dn_w) as Box<dyn Writer>,
        );
        let access = xray_app_dispatcher::AccessContext {
            from: "198.51.100.7:4444".into(),
            ..Default::default()
        };
        let task = xray_common::testing::spawn(
            "proxy-protocol-setting-ignored-without-header",
            bridge.dispatch_with_access(&dest, link, access),
        );

        let mut w = Box::new(up_w) as Box<dyn Writer>;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(PAYLOAD);
        w.write_multi_buffer(mb).await.unwrap();

        let mut r = Box::new(dn_r) as Box<dyn Reader>;
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .expect("read ok");
        assert_eq!(resp.to_vec(), PAYLOAD);
        w.shutdown();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
        let _ = server.await;
        let seen = first_bytes.lock().clone();
        assert_eq!(seen.as_slice(), PAYLOAD, "旧 proxyProtocol 不得再写 PROXY 头");
        assert!(!seen.starts_with(b"PROXY "), "首字节不得是 PROXY 头");
    }

    /// bd 2yj2：domainStrategy=UseIPv4 注入 sockopt → dial_system 经
    /// LookupForIP 预解析，双栈应答下仅查询 IPv4（Go freedom.go:282-296）。
    #[tokio::test]
    async fn dial_fn_useipv4_resolves_only_ipv4() {
        use crate::test_support::{FAKE_DNS_LOCK, FakeDns, install, uninstall};
        let _g = FAKE_DNS_LOCK.lock();
        let fake = FakeDns::ips(vec![vec![
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ]]);
        install(&fake);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("dial-fn-useipv4-resolves-only-ipv4-accept", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf).await;
        });

        let config = Config {
            domain_strategy: crate::config::DomainStrategy::UseIPv4 as i32,
            ..Default::default()
        };
        let dial = make_dial_fn_with_config(config);
        let dest = Destination::new(
            Address::Domain("dualstack.test".into()),
            Port::new(echo_addr.port()),
            Network::TCP,
        );
        let conn = dial(&dest).await.expect("dial via strategy-resolved IP");
        drop(conn);

        assert_eq!(
            fake.seen(),
            vec![("dualstack.test".to_string(), true, false)],
            "UseIPv4 must query with ipv4_enable=true, ipv6_enable=false"
        );
        uninstall();
    }

    /// bd 6x5o：域名先解析为 IP 再匹配 finalRule——解析到 10.0.0.0/8 的域名
    /// 被 Block 规则黑洞（不拨号），对齐 Go shouldResolveDomainBeforeFinalRules。
    #[tokio::test]
    async fn domain_resolving_to_private_ip_blocked() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::test_support::{FAKE_DNS_LOCK, FakeDns, install, uninstall};
        let _g = FAKE_DNS_LOCK.lock();
        let fake = FakeDns::ips(vec![vec![std::net::IpAddr::V4("10.0.0.1".parse().unwrap())]]);
        install(&fake);

        let listener = std::sync::Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let echo_port = listener.local_addr().unwrap().port();
        let conn_count = std::sync::Arc::new(AtomicUsize::new(0));
        let accept_task = {
            let (listener, count) = (listener, std::sync::Arc::clone(&conn_count));
            xray_common::testing::spawn(
                "domain-resolving-to-private-ip-blocked-accept",
                async move {
                    loop {
                        if listener.accept().await.is_ok() {
                            count.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                },
            )
        };

        // 生产解析路径：block + 10.0.0.0/8 + blockDelay 0s（黑洞即刻放行 EOF）
        let rule = crate::config::FinalRuleConfig::from_json(&serde_json::json!({
            "action": "block",
            "ip": ["10.0.0.0/8"],
            "blockDelay": {"from": 0, "to": 0},
        }))
        .unwrap();
        let config = Config {
            domain_strategy: crate::config::DomainStrategy::UseIPv4 as i32,
            final_rules: vec![rule.clone()],
            ..Default::default()
        };
        // 生产装配口径（outbound.rs freedom 分支）：bridge 侧 finalRules（Block
        // 检查）与 domainStrategy 经 builder 注入；dial_fn 侧 config 消费 sockopt。
        let built_rule = crate::config::FinalRule::build(&rule).unwrap();
        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("direct", make_dial_fn_with_config(config))),
        )
        .with_domain_strategy(crate::config::DomainStrategy::UseIPv4 as i32)
        .with_final_rules(vec![built_rule]);
        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn Reader>,
            Box::new(dn_w) as Box<dyn Writer>,
        );
        let dest = Destination::new(
            Address::Domain("intranet.test".into()),
            Port::new(echo_port),
            Network::TCP,
        );
        let task = xray_common::testing::spawn(
            "domain-resolving-to-private-ip-blocked",
            bridge.dispatch_with_access(&dest, link, xray_app_dispatcher::AccessContext::default()),
        );

        // 上行写一点数据后关闭 → 黑洞 drain 见 EOF → 即刻关下行
        // （xray-buf pipe 无 Drop 关闭——显式 shutdown 才有 EOF）
        let mut w = Box::new(up_w) as Box<dyn Writer>;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"payload");
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();
        let mut r = Box::new(dn_r) as Box<dyn Reader>;
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            // EOF 语义与 blackhole drain 一致：Err 或 Ok(空) 都视为对端关闭
            loop {
                match r.read_multi_buffer().await {
                    Ok(mb) if !mb.is_empty() => continue,
                    _ => break,
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "blackholed connection must close downstream");
        assert_eq!(conn_count.load(Ordering::SeqCst), 0, "blocked target must not be dialed");
        accept_task.abort();
        let _ = task.await;
        uninstall();
    }

    /// P1-4：DNS 上游查询自身（`skip_dns_resolve`）不做 finalRules 预检解析——
    /// 否则「解析 → dispatcher → 本出站 → 再解析」成无界递归。
    ///
    /// 反向自检锚点：删掉 `has_precheck_rules && !skip_dns_resolve` 里的
    /// `!skip_dns_resolve` ⇒ 第一段 `fake.seen()` 非空，断言必红。
    #[tokio::test]
    async fn precheck_resolve_skipped_for_dns_query_dispatch() {
        use crate::test_support::{FAKE_DNS_LOCK, FakeDns, install, uninstall};

        let _g = FAKE_DNS_LOCK.lock();
        let fake = FakeDns::ips(vec![vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]]);
        install(&fake);

        let rule = crate::config::FinalRuleConfig::from_json(&serde_json::json!({
            "action": "block",
            "ip": ["10.0.0.0/8"],
            "blockDelay": {"from": 0, "to": 0},
        }))
        .unwrap();
        // 拨号即刻失败：本测试只关心预检解析是否发生，不建立真实连接。
        let stub_dial: xray_app_dispatcher::default::DialFn =
            Arc::new(|_: &Destination| Box::pin(async { Err("stub dial".to_string()) }));
        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("direct", stub_dial)),
        )
        .with_domain_strategy(crate::config::DomainStrategy::UseIPv4 as i32)
        .with_final_rules(vec![crate::config::FinalRule::build(&rule).unwrap()]);

        let dest = Destination::new(
            Address::Domain("ns-domain.test".into()),
            Port::new(443),
            Network::TCP,
        );
        let link = || {
            let pipe_opt = xray_buf::pipe::PipeOption::default();
            let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
            // 对端不进 link（拨号/黑屏判定只读本端），显式丢弃以免误以为还在用。
            drop((up_w, dn_r));
            xray_transport::link::Link::new(
                Box::new(up_r) as Box<dyn Reader>,
                Box::new(dn_w) as Box<dyn Writer>,
            )
        };

        // ① DNS 上游查询自身：不解析
        let access = xray_app_dispatcher::AccessContext {
            skip_dns_resolve: true,
            ..xray_app_dispatcher::AccessContext::default()
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            bridge.dispatch_with_access(&dest, link(), access),
        )
        .await
        .expect("skip dispatch must finish");
        assert!(
            fake.seen().is_empty(),
            "skip_dns_resolve must not run the finalRule pre-check resolve"
        );

        // ② 对照组（普通出站）：必须解析
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            bridge.dispatch_with_access(
                &dest,
                link(),
                xray_app_dispatcher::AccessContext::default(),
            ),
        )
        .await
        .expect("control dispatch must finish");
        assert_eq!(
            fake.seen(),
            vec![("ns-domain.test".to_string(), true, false)],
            "对照组：域名目标必须经预检解析（Go freedom.go:294-295）"
        );

        uninstall();
    }

    /// bd czwu②：dial 失败走 retry.ExponentialBackoff(5,100)——对已关闭端口
    /// 连续 5 次尝试（线性退避 0+100+200+300ms），总耗时 ≥500ms 而非立即失败。
    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn dial_fn_retries_transient_failures() {
        let dial = make_dial_fn();
        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(1), // 本机回环端口 1 无监听 → ECONNREFUSED
            Network::TCP,
        );
        let start = std::time::Instant::now();
        let result = dial(&dest).await;
        let elapsed = start.elapsed();
        assert!(result.is_err(), "closed port must fail eventually");
        assert!(
            elapsed >= std::time::Duration::from_millis(500),
            "expected retry backoff >=500ms, got {elapsed:?}"
        );
        // dial_system 单次连接尝试自身可耗 ~2s（Happy Eyeballs/连接选项），5 次上界放宽
        assert!(elapsed < std::time::Duration::from_secs(30), "{elapsed:?}");
    }

    /// #6058 验收：域名目标 + finalRules 非 Block → 拨号目标保持域名
    /// （mock dialer 捕获），预检解析发生（FakeDns 1 次）但不改写拨号目标。
    #[tokio::test]
    async fn tcp_domain_dest_dials_original_domain_when_not_blocked() {
        use crate::test_support::{FAKE_DNS_LOCK, FakeDns, install, uninstall};
        let _g = FAKE_DNS_LOCK.lock();
        let fake = FakeDns::ips(vec![vec![std::net::IpAddr::V4("93.184.216.34".parse().unwrap())]]);
        install(&fake);

        let captured: Arc<parking_lot::Mutex<Vec<Destination>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let captured_dial = Arc::clone(&captured);
        let dial: DialFn = Arc::new(move |dest: &Destination| {
            let d = dest.clone();
            let cap = Arc::clone(&captured_dial);
            Box::pin(async move {
                cap.lock().push(d);
                Err("mock dial: capture only".to_string())
            })
        });
        // 非 Block 规则（allow 53 端口，不命中测试目标）→ 预检照跑、不改写、放行拨号
        let rule = crate::config::FinalRuleConfig::from_json(
            &serde_json::json!({"action": "allow", "port": "53"}),
        )
        .unwrap();
        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("freedom-out", dial)),
        )
        // 策略路径让预检解析走 FakeDns（AsIs 走系统 resolver，FakeDns 不可见）
        .with_domain_strategy(crate::config::DomainStrategy::UseIP as i32)
        .with_final_rules(vec![crate::config::FinalRule::build(&rule).unwrap()]);

        let dest =
            Destination::new(Address::Domain("example.test".into()), Port::new(8080), Network::TCP);
        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn Reader>,
            Box::new(dn_w) as Box<dyn Writer>,
        );
        let _ = bridge.dispatch(&dest, link).await;

        let g = captured.lock();
        assert_eq!(g.len(), 1, "mock dialer must be invoked exactly once");
        let dialed = &g[0];
        assert!(
            dialed.address().is_domain(),
            "dial target must keep the domain, got {:?}",
            dialed.address()
        );
        assert_eq!(dialed.address().as_domain(), Some("example.test"));
        assert_eq!(dialed.port().value(), 8080);
        assert_eq!(fake.query_count(), 1, "pre-check resolution must run exactly once");
        drop(g);
        uninstall();
        drop((up_w, dn_r));
    }

    /// #6058：无规则（defaultRule=nil + finalRules 空）→ 域名不做预检解析
    /// （FakeDns 0 次），拨号目标保持域名（Go :294-295 条件门控）。
    #[tokio::test]
    async fn tcp_domain_dest_without_rules_skips_precheck_resolution() {
        use crate::test_support::{FAKE_DNS_LOCK, FakeDns, install, uninstall};
        let _g = FAKE_DNS_LOCK.lock();
        let fake = FakeDns::ips(vec![]);
        install(&fake);

        let captured: Arc<parking_lot::Mutex<Vec<Destination>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let captured_dial = Arc::clone(&captured);
        let dial: DialFn = Arc::new(move |dest: &Destination| {
            let d = dest.clone();
            let cap = Arc::clone(&captured_dial);
            Box::pin(async move {
                cap.lock().push(d);
                Err("mock dial: capture only".to_string())
            })
        });
        // 无 final_rules、无 inbound_rules → 无预检（Go :294-295）
        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("freedom-out", dial)),
        );

        let dest =
            Destination::new(Address::Domain("noregex.test".into()), Port::new(9090), Network::TCP);
        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn Reader>,
            Box::new(dn_w) as Box<dyn Writer>,
        );
        let _ = bridge.dispatch(&dest, link).await;

        let g = captured.lock();
        assert_eq!(g.len(), 1, "mock dialer must be invoked");
        assert!(g[0].address().is_domain(), "dial target must keep the domain");
        assert_eq!(g[0].address().as_domain(), Some("noregex.test"));
        assert_eq!(fake.query_count(), 0, "no resolution without rules");
        drop(g);
        uninstall();
        drop((up_w, dn_r));
    }

    /// GH #434（freedom 出站审计）：经生产分发路径连到真实 echo，载荷原样回环
    /// （正常路径行为不变），且拨号成功留痕「目标地址 + 两端点」（Go
    /// freedom.go:400 `LogInfo`）。改前红 = 拨号成功路径零日志。
    #[test]
    fn dispatcher_e2e_dial_success_audits_target_and_endpoints() {
        let capture = crate::test_support::EventCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (port, echoed) = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            xray_common::testing::spawn("dispatcher-e2e-dial-audit-echo", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            });

            // 生产分发路径：DefaultDispatcher → FreedomDispatchBridge → DialBridge
            // → freedom dial_fn（与 dispatcher_e2e_freedom_to_echo 同一条链）
            let ohm = SimpleOhm::new();
            ohm.set_default(Arc::new(FreedomDispatchBridge::from_bridge(
                test_ctx(),
                Arc::new(DialBridge::new("freedom-out", make_dial_fn())),
            )));
            let mut dispatcher = DefaultDispatcher::new();
            dispatcher.ohm = Some(Arc::new(ohm));

            let dest = Destination::new(
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(port),
                Network::TCP,
            );
            let inbound = dispatcher
                .dispatch(&dest, &SniffingRequest::default(), None, None)
                .expect("dispatch returns inbound Link");
            let mut w = inbound.writer;
            let mut r = inbound.reader;

            let payload = b"freedom dial audit round trip";
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(payload);
            w.write_multi_buffer(mb).await.unwrap();
            let resp =
                tokio::time::timeout(std::time::Duration::from_secs(10), r.read_multi_buffer())
                    .await
                    .expect("timeout")
                    .unwrap();
            w.shutdown();
            (port, resp.to_vec() == payload)
        });
        assert!(echoed, "echo 载荷必须原样回环（审计行不得改变正常路径行为）");
        assert!(
            capture.has_line_with(&[
                "freedom: connection opened to",
                &format!("tcp:127.0.0.1:{port}"),
                "local endpoint 127.0.0.1:",
                &format!("remote endpoint 127.0.0.1:{port}"),
            ]),
            "拨号成功必须留痕目标地址与两端点，got: {:?}",
            capture.lines()
        );
    }

    /// GH #434：拨号失败的错误必须带目标地址（Go freedom.go:375
    /// `errors.New("failed to open connection to ", destination)`），上层
    /// DialBridge 以 `dial failed: <err>` 记 error 行。
    #[test]
    fn dial_failure_reports_target_address() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        // 占用后释放的端口 = 无监听者（连接必被拒）
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(port),
            Network::TCP,
        );
        let err = rt.block_on(async {
            match make_dial_fn()(&dest).await {
                Ok(_) => panic!("dial to a closed port must fail"),
                Err(e) => e,
            }
        });
        assert!(
            err.contains(&format!("failed to open connection to tcp:127.0.0.1:{port}")),
            "失败错误必须带目标地址，got: {err}"
        );
    }

    /// GH #434：Go freedom.go:380-386 拨号后二次 final rule 复查——预检解析出的
    /// 公网 IP 放行，但拨号层实际连到 Block 规则内的地址（127.0.0.1）时必须关
    /// 真实连接并黑洞（数据不进目标、下行按 blockDelay 关）。
    ///
    /// 改前红：无二次复查 → 真实连接把 echo payload 回环给客户端。
    #[tokio::test]
    async fn post_dial_remote_addr_blocked_by_final_rule() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::test_support::{FAKE_DNS_LOCK, FakeDns, install, uninstall};

        let _g = FAKE_DNS_LOCK.lock();
        // 预检（第一问）→ 公网 IP 放行；拨号层（第二问）→ 127.0.0.1（本地 echo）
        let fake = FakeDns::ips(vec![
            vec![std::net::IpAddr::V4("93.184.216.34".parse().unwrap())],
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        ]);
        install(&fake);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = listener.local_addr().unwrap().port();
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let received = std::sync::Arc::new(AtomicUsize::new(0));
        let accept_task = {
            let accepted = std::sync::Arc::clone(&accepted);
            let received = std::sync::Arc::clone(&received);
            xray_common::testing::spawn("post-dial-rule-blocked-echo", async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let received = std::sync::Arc::clone(&received);
                    xray_common::testing::spawn("post-dial-rule-blocked-echo-conn", async move {
                        let mut buf = [0u8; 1024];
                        loop {
                            match sock.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    received.fetch_add(n, Ordering::SeqCst);
                                    if sock.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                },
                            }
                        }
                    });
                }
            })
        };

        let rule = crate::config::FinalRuleConfig::from_json(&serde_json::json!({
            "action": "block",
            "ip": ["127.0.0.1/32"],
            "blockDelay": {"from": 0, "to": 0},
        }))
        .unwrap();
        let config = Config {
            domain_strategy: crate::config::DomainStrategy::UseIPv4 as i32,
            final_rules: vec![rule.clone()],
            ..Default::default()
        };
        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("direct", make_dial_fn_with_config(config))),
        )
        .with_domain_strategy(crate::config::DomainStrategy::UseIPv4 as i32)
        .with_final_rules(vec![crate::config::FinalRule::build(&rule).unwrap()]);

        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn Reader>,
            Box::new(dn_w) as Box<dyn Writer>,
        );
        let dest = Destination::new(
            Address::Domain("rebind-at-dial.test".into()),
            Port::new(echo_port),
            Network::TCP,
        );
        let task = xray_common::testing::spawn(
            "post-dial-remote-addr-blocked",
            bridge.dispatch(&dest, link),
        );

        let mut w = Box::new(up_w) as Box<dyn Writer>;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"must-not-reach-origin");
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();
        let mut r = Box::new(dn_r) as Box<dyn Reader>;
        let mut echoed = 0usize;
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match r.read_multi_buffer().await {
                    Ok(mb) if !mb.is_empty() => echoed += mb.len(),
                    _ => break,
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "blackholed post-dial connection must close downstream");
        assert_eq!(echoed, 0, "blocked post-dial target must not echo data back");
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "dial layer did reach an address");
        assert_eq!(
            received.load(Ordering::SeqCst),
            0,
            "nothing may be sent to the blocked post-dial remote"
        );
        accept_task.abort();
        let _ = task.await;
        uninstall();
    }

    /// GH #434：Go freedom.go:423 的 `LogDebug(ctx, "FRAGMENT", ...)` 调试行。
    #[test]
    fn dial_fn_logs_fragment_debug_line() {
        use crate::test_support::EventCapture;
        let capture = EventCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            xray_common::testing::spawn("fragment-debug-log-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 64];
                let _ = sock.read(&mut buf).await;
            });
            let config = Config {
                fragment: Some(crate::config::Fragment {
                    packets_from: 0,
                    packets_to: 1,
                    length_min: 100,
                    length_max: 200,
                    interval_min: 10,
                    interval_max: 20,
                    max_split_min: 0,
                    max_split_max: 0,
                }),
                ..Default::default()
            };
            let dest = Destination::new(
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(port),
                Network::TCP,
            );
            let conn = make_dial_fn_with_config(config)(&dest).await.expect("dial");
            drop(conn);
        });
        assert!(
            capture.has_line_with(&[
                "freedom: FRAGMENT",
                "packets=0-1",
                "length=100-200",
                "interval=10-20",
                "maxSplit=0-0",
            ]),
            "FRAGMENT debug line missing, got: {:?}",
            capture.lines()
        );
    }

    /// bd r5j96：freedom 出站的 `receive_buffer_size` 必须是 **0**（= 不设置）——
    /// 非 0 会让 `apply_outbound_socket_options` 下发 `setsockopt(SO_RCVBUF)`，
    /// 把接收窗钉死在请求值（Windows 关 autotune → 吞吐 = 窗/RTT）。
    ///
    /// 断言**实际流向 socket 的产出值**（[`outbound_sockopt`]）而非常量字面量：
    /// 常量改了但接线没改（或反之）都要被抓到。
    #[test]
    fn outbound_sockopt_does_not_request_so_rcvbuf() {
        let strategy = xray_transport::sockopt::DomainStrategy::AsIs;
        let tcp = outbound_sockopt(strategy, String::new(), Network::TCP);
        assert_eq!(
            tcp.receive_buffer_size, 0,
            "bd r5j96：TCP 出站不得请求 SO_RCVBUF（0 = 不设置，交 OS autotune）"
        );
        // UDP 必须恒 0：QUIC 端点走 Go quic-go wrapConn 的 8MB floor 语义
        // （bind_udp_endpoint），非 0 会顶掉那个下限。
        let udp = outbound_sockopt(strategy, String::new(), Network::UDP);
        assert_eq!(
            udp.receive_buffer_size, 0,
            "bd r5j96：UDP 出站 receive_buffer_size 必须恒 0（保留 QUIC 8MB floor 语义）"
        );
    }

    // ---- A1 mux 子流直派（bd 5nzi5）----

    /// 验收：UDP 目标同步门 → None（relay/XUDP 语义无裸 conn 形态，红线 4）。
    #[test]
    fn direct_raw_udp_dest_returns_none_sync() {
        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("freedom-out", make_dial_fn())),
        );
        let dest =
            Destination::new(Address::from_ipv4_bytes([8, 8, 8, 8]), Port::new(53), Network::UDP);
        assert!(
            bridge.dispatch_direct_raw(&dest, "in-tag").is_none(),
            "UDP destination must gate direct dispatch off synchronously"
        );
    }

    /// 验收：Block 预检命中 → future None（回退管道，黑洞 drain 语义由管道
    /// 完整重做，红线 5）；目标永不被拨号。
    #[tokio::test]
    async fn direct_raw_block_rule_falls_back_without_dialing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let conns_srv = Arc::clone(&conns);
        xray_common::testing::spawn("direct-raw-block-rule-falls-back-accept", async move {
            while let Ok((_, _)) = listener.accept().await {
                conns_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let rule_cfg = crate::config::FinalRuleConfig::from_json(&serde_json::json!({
            "action": "block", "ip": ["127.0.0.0/8"], "blockDelay": {"from": 0, "to": 0}
        }))
        .unwrap();
        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("freedom-out", make_dial_fn())),
        )
        .with_final_rules(vec![crate::config::FinalRule::build(&rule_cfg).unwrap()]);

        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_addr.port()),
            Network::TCP,
        );
        let fut = bridge
            .dispatch_direct_raw(&dest, "in-tag")
            .expect("TCP destination must enter async direct path");
        assert!(fut.await.is_none(), "Block precheck hit must fall back to pipe path");
        assert_eq!(
            conns.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "blocked target must never be dialed on the direct path"
        );
    }

    /// 验收：直派 dial 真连接 → Some(Link)，写腿写出的字节到达 echo 且回显从
    /// 读腿读回（数据面往返无损；写腿聚合壳由 flush 推净）。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn direct_raw_dials_target_and_round_trips() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("direct-raw-dials-target-echo", async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                xray_common::testing::spawn("direct-raw-dials-target-echo-conn", async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                        }
                    }
                });
            }
        });

        let bridge = FreedomDispatchBridge::from_bridge(
            test_ctx(),
            Arc::new(DialBridge::new("freedom-out", make_dial_fn())),
        );
        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_addr.port()),
            Network::TCP,
        );
        let fut = bridge
            .dispatch_direct_raw(&dest, "in-tag")
            .expect("TCP destination must enter async direct path");
        let link = fut.await.expect("direct dial must succeed for non-blocked target");

        // 去程：写腿 → echo；回程：echo 回显 → 读腿。
        let mut writer = link.writer;
        let mut reader = link.reader;
        let mut up = MultiBuffer::new();
        up.merge_bytes(b"ping-direct");
        writer.write_multi_buffer(up).await.expect("uplink write");
        writer.flush_pending().await.expect("agg flush pushes through");

        let mut got = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < b"ping-direct".len() {
            assert!(
                std::time::Instant::now() < deadline,
                "echo must return within deadline, got {got:?}"
            );
            let mb =
                tokio::time::timeout(std::time::Duration::from_secs(2), reader.read_multi_buffer())
                    .await
                    .expect("read must not hang")
                    .expect("read ok");
            if mb.is_empty() {
                break;
            }
            for b in mb.iter() {
                got.extend_from_slice(b.bytes());
            }
        }
        assert_eq!(got, b"ping-direct", "echo round trip must be byte-exact");
        writer.shutdown();
    }
}
