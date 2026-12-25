//! Shadowsocks outbound → DialBridge 适配器。
//!
//! 把 SS 协议接入 dispatcher 的 [`DialBridge`]：提供
//! [`make_ss_dial_fn`] 闭包，内部拨号到 SS 服务器 →
//! 写 SS 加密首帧（addr+port）→ 返回 SS 加密连接。
//!
//! ## Connection wrapper
//!
//! **TCP**：出站连接 = [`crate::conn::SsStreamConn`]——`AsyncRead`/`AsyncWrite` 两半各自
//! 直挂 SS chunk 流（无 `tokio::io::duplex` 环、无泵任务、无双向 `select!` 串行推进）。
//!
//! **UDP**：[`SsConnection`] 包装 `tokio::io::duplex` + XUDP↔数据报泵（UDP 无按字节
//! `AsyncRead`/`AsyncWrite` 语义可直挂）。
//!
//! [`DialBridge`]: xray_app_dispatcher::default::DialBridge
//! [`DialFn`]: xray_app_dispatcher::default::DialFn

use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
};

use skeleton_infra::fx::Spawned;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    net::UdpSocket,
};
use xray_app_dispatcher::default::DialFn;
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_frame::{LogFacade, PluginContext};
use xray_transport::connection::Connection;
use xray_xudp::packet::{PacketWriter, ParsedFrame, classify_frame};

use crate::{
    client::Client,
    config::MemoryAccount,
    protocol::{decode_udp_packet_into, encode_udp_packet_into},
    validator::{MemoryUser, Validator},
};

/// 泵诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "ss"，target `xray_frame::ss` +
/// mask_secrets。只在 pump 错误分支发射；pump 函数循环外取一次引用（坑约束⑫
/// 热路径零每包开销）。
static SS_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("ss", vec![]));

/// SS duplex 缓冲（与 hysteria/tuic 一致：64 KiB）。
const DUPLEX_BUF_SIZE: usize = 64 * 1024;

/// XUDP GlobalID 长度（与 Go `xudp` / hysteria dispatcher 一致）。
const GLOBAL_ID_LEN: usize = 8;

/// SS **UDP** 出站连接：duplex + pump → Connection trait。
///
/// TCP 面不再有中转层——出站 TCP 直接返回 [`crate::conn::SsStreamConn`]
/// （读写两半直挂 SS wire，无 duplex 环、无泵任务）。
///
/// UDP 面仍是 `[XUDP 帧流] ↔ duplex ↔ [SS 数据报泵]`：UDP 无按字节的
/// `AsyncRead/AsyncWrite` 语义可直挂，泵保留。
///
/// `_ctx` 字段让连接自持 `Arc<PluginContext>`：泵记在 ctx 的 FxScope 账上，
/// scope drop（JoinSet drop → abort_all）会杀泵——若连接不持引用，直接构造
/// 路径（如测试传临时 ctx）会在语句结束即断 scope，泵刚 spawn 就被收。
/// `_pump` 仅保留 Spawned 句柄，drop 不 abort（契约见 skeleton-infra fx）；
/// 连接 drop → duplex 对端断 → 泵自然退出，无泄漏。
pub struct SsConnection {
    inner: DuplexStream,
    _pump: Spawned<()>,
    _ctx: Arc<PluginContext>,
}

impl SsConnection {
    /// UDP 变体：从已 connect 到 SS 服务器 UDP 端口的 socket 构造，
    /// spawn XUDP 帧 ↔ SS UDP 数据报 pump（[`pump_ss_udp`]）。
    fn new_udp(
        ctx: &Arc<PluginContext>,
        sock: UdpSocket,
        account: MemoryAccount,
        default_dest: Destination,
    ) -> Result<Self, String> {
        let (client_io, server_io) = tokio::io::duplex(DUPLEX_BUF_SIZE);
        // 拒发（闸关停机 / 容量触顶）typed 上抛：泵缺位 = 连接不可用，禁 panic。
        let pump = ctx
            .spawn(pump_ss_udp(sock, account, server_io, default_dest))
            .map_err(|err| format!("ss udp pump spawn rejected: {err}"))?;
        Ok(Self { inner: client_io, _pump: pump, _ctx: Arc::clone(ctx) })
    }
}

impl SsConnection {
    /// UDP 变体（SS-2022）：从已 connect 到 SS 服务器 UDP 端口的 socket 构造，
    /// spawn XUDP 帧 ↔ SS-2022 UDP 会话帧 pump（[`pump_ss2022_udp`]）。
    fn new_udp_2022(
        ctx: &Arc<PluginContext>,
        sock: UdpSocket,
        params: Ss2022DialParams,
        default_dest: Destination,
    ) -> Result<Self, String> {
        let (client_io, server_io) = tokio::io::duplex(DUPLEX_BUF_SIZE);
        // 拒发（闸关停机 / 容量触顶）typed 上抛：泵缺位 = 连接不可用，禁 panic。
        let pump = ctx
            .spawn(pump_ss2022_udp(sock, params, server_io, default_dest))
            .map_err(|err| format!("ss2022 udp pump spawn rejected: {err}"))?;
        Ok(Self { inner: client_io, _pump: pump, _ctx: Arc::clone(ctx) })
    }
}

impl AsyncRead for SsConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SsConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Connection for SsConnection {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }
}

/// SS outbound 配置。
#[derive(Debug, Clone)]
pub struct SsOutboundConfig {
    /// SS 账户（cipher + key + password）。
    pub account: MemoryAccount,
    /// SS 服务器地址。
    pub server_address: Address,
    /// SS 服务器端口。
    pub server_port: u16,
    /// 用户 level（policy/stats 系统用）。
    pub level: u32,
    /// 用户 email（stats 系统标识用）。
    pub email: String,
    /// SS-2022 出站参数（method 命中 2022-blake3-* 时 Some，account 字段不用于该路径）。
    pub ss2022: Option<Ss2022DialParams>,
    /// 可选 streamSettings（TLS/WS/...）。None 走 raw TCP（与 trojan/vmess dispatcher 一致）。
    pub stream_settings: Option<xray_transport::dialer::StreamSettings>,
}

/// SS-2022 出站拨号参数（对应 Go `shadowsocks_2022.ClientConfig{Method, Key}`）。
#[derive(Debug, Clone)]
pub struct Ss2022DialParams {
    /// cipher method 名（"2022-blake3-aes-128-gcm" 等）。
    pub method: String,
    /// PSK 链（base64 段，有序："iPSK:...:uPSK" 冒号拆分；chacha 恒单段，
    /// 多 PSK + chacha 在 parse 处硬错，Go outbound.go:48-50）。
    pub psk_list_b64: Vec<String>,
}
impl SsOutboundConfig {
    /// 构造配置。
    #[must_use]
    pub fn new(account: MemoryAccount, server_address: Address, server_port: u16) -> Self {
        Self {
            account,
            server_address,
            server_port,
            level: 0,
            email: String::new(),
            ss2022: None,
            stream_settings: None,
        }
    }

    /// 设置 streamSettings（builder 风格）。
    #[must_use]
    pub fn with_stream_settings(
        mut self,
        settings: Option<xray_transport::dialer::StreamSettings>,
    ) -> Self {
        self.stream_settings = settings;
        self
    }

    /// 设置用户 level（builder 风格）。
    #[must_use]
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    /// 设置用户 email（builder 风格）。
    #[must_use]
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = email.into();
        self
    }

    /// 设置 SS-2022 出站参数（builder 风格）。
    #[must_use]
    pub fn with_ss2022(mut self, params: Ss2022DialParams) -> Self {
        self.ss2022 = Some(params);
        self
    }
}

/// 解析 SS outbound settings JSON → `SsOutboundConfig`。
///
/// JSON 格式（Go 扁平形态）：`{ "address": "...", "port": 8388, "method": "aes-256-gcm",
/// "password": "..." }`。嵌套 `servers` 已在 Go 5780f0df / 4bcc8d55 移除 → 键在场
/// 即明确硬错。
///
/// SS-2022 的 `uot`/`uotVersion` 扩展不受支持（UoT 传输未实现）：任一键出现
/// 即配置拒绝，不再保留「已解析但运行期忽略」的假生效状态（GH #11）。
pub fn parse_ss_config(data: &[u8]) -> Result<SsOutboundConfig, String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    if v.get("servers").is_some() {
        return Err(xray_common::errors::removed_feature_message(
            r#"Shadowsocks outbound "settings.servers""#,
            r#"flat "settings" ("address", "port", ... directly in "settings")"#,
        ));
    }
    let first = &v;
    // Go 5d3b40fc 后缺 address 走 AnyIP 兜底；本仓维持 fail-visible 硬错（Go 同文）。
    let address = first
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Shadowsocks server address is not set.".to_string())?;
    let port =
        first.get("port").and_then(|v| v.as_u64()).ok_or_else(|| "missing port".to_string())?;
    let method =
        first.get("method").and_then(|v| v.as_str()).ok_or_else(|| "missing method".to_string())?;
    let password = first
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing password".to_string())?;
    // SS-2022 分支（Go infra/conf/shadowsocks.go：method 命中 shadowaead_2022.List
    // 时转 shadowsocks_2022.ClientConfig；密码为 base64 PSK，多用户 "iPSK:uPSK"）。
    if crate::ss2022::key::CipherKind2022::from_name(method).is_ok() {
        let port = u16::try_from(port).map_err(|_| "port out of range")?;
        let level = first.get("level").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let email = first.get("email").and_then(|v| v.as_str()).unwrap_or("").to_string();
        // uot/uotVersion 是 Rust 侧扩展（Go 无此字段），UoT 传输未实现：静默忽略
        // 会让 uot:true 假装生效（GH #11），故这两个键一出现就配置即拒。
        // shortcut: 只支持原生 UDP；实现真实 UoT 传输后再放开该键。
        if first.get("uot").is_some_and(|v| v != &serde_json::Value::Bool(false))
            || first.get("uotVersion").is_some()
        {
            return Err(
                "ss2022 uot (UDP-over-TCP) is not implemented; remove \"uot\"/\"uotVersion\" to use native UDP"
                    .to_string(),
            );
        }
        // Go ParsePSKList：密码按 ':' 拆 PSK 链（收全段）；chacha + 多 PSK
        // 硬错（Go outbound.go:48-50，NewClient 构造期错误 → 配置即拒）。
        let psk_list_b64: Vec<String> = password.split(':').map(str::to_string).collect();
        if psk_list_b64.is_empty() {
            return Err("empty password".to_string());
        }
        let kind =
            crate::ss2022::key::CipherKind2022::from_name(method).map_err(|e| e.to_string())?;
        if kind == crate::ss2022::key::CipherKind2022::ChaCha20Poly1305 && psk_list_b64.len() > 1 {
            return Err("multi-key is not supported for chacha20-poly1305".to_string());
        }
        let psk_b64 = psk_list_b64[psk_list_b64.len() - 1].clone();
        // account 占位：2022 拨号路径读 ss2022 参数，不读 account；cipher 字段用
        // 任意 AEAD（None 已被 Go 上游 v26.7.28 删除）。
        let placeholder =
            MemoryAccount::from_proto(&xray_proto::xray::proxy::shadowsocks::Account {
                password: psk_b64.clone(),
                cipher_type: crate::config::CipherType::Aes128Gcm.as_i32(),
                iv_check: false,
            })
            .map_err(|e| format!("ss2022 account placeholder: {e}"))?;
        return Ok(SsOutboundConfig::new(placeholder, Address::Domain(address.to_string()), port)
            .with_level(level)
            .with_email(email)
            .with_ss2022(Ss2022DialParams { method: method.to_string(), psk_list_b64 }));
    }
    let cipher_type = crate::config::CipherType::from_name(method)
        .ok_or_else(|| format!("unsupported cipher: {method}"))?;
    let port = u16::try_from(port).map_err(|_| "port out of range")?;
    let proto_account = xray_proto::xray::proxy::shadowsocks::Account {
        password: password.to_string(),
        cipher_type: cipher_type.as_i32(),
        iv_check: false,
    };
    let account =
        MemoryAccount::from_proto(&proto_account).map_err(|e| format!("ss account: {e}"))?;
    // 可选字段：level / email（对应 Go infra/conf outbound server）。
    let level = first.get("level").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let email = first.get("email").and_then(|v| v.as_str()).unwrap_or("").to_string();
    Ok(SsOutboundConfig::new(account, Address::Domain(address.to_string()), port)
        .with_level(level)
        .with_email(email))
}

/// 构造 SS 的 DialFn 闭包。
///
/// 闭包捕获 `Arc<SsOutboundConfig>`，每次调用：
/// 1. `Client::dial_target` 拨号到 SS 服务器 + 写首帧
/// 2. 包装为 [`SsConnection`]（impl [`Connection`]）
/// 3. 返回连接
///
/// # Panics
///
/// 不会 panic；任何错误以 `Err(String)` 返回。
/// 构造 SS outbound DialFn（自持 ctx 便捷形）。
///
/// 兼容接缝：`xray-core` 既有测试（`inbound.rs` tests，非本代理面）与
/// `xray-cli` framework 族仍以本名构造。生产装配走
/// [`make_ss_dial_fn_with_ctx`]（`arm_builders` 注入 `arm_plugin_ctx`）。
pub fn make_ss_dial_fn(config: Arc<SsOutboundConfig>) -> DialFn {
    make_ss_dial_fn_with_ctx(config, Arc::new(PluginContext::for_plugin("shadowsocks")))
}

/// 构造 SS outbound DialFn（ctx 注入版；坑约束 5 异步托管唯一口）。
///
/// 闭包捕获 `Arc<SsOutboundConfig>` + 装配注入的 [`PluginContext`]，泵任务
/// 全部经 `ctx.spawn` 托管。
pub fn make_ss_dial_fn_with_ctx(config: Arc<SsOutboundConfig>, ctx: Arc<PluginContext>) -> DialFn {
    Arc::new(move |dest: &Destination| {
        let config = Arc::clone(&config);
        let ctx = Arc::clone(&ctx);
        let target_addr = dest.address().clone();
        let target_port = dest.port().value();
        let network = dest.network();
        Box::pin(async move {
            match network {
                // TCP：先建到 SS 服务器的传输连接（streamSettings 走 transport
                // dialer（ws+tls/...），否则 dial_system），再在其上跑 SS 协议握手
                Network::TCP => {
                    let host = match &config.server_address {
                        Address::Domain(d) => d.clone(),
                        Address::IPv4(ip) => ip.to_string(),
                        Address::IPv6(ip) => ip.to_string(),
                    };
                    let target_str = match &target_addr {
                        Address::Domain(d) => d.clone(),
                        Address::IPv4(ip) => ip.to_string(),
                        Address::IPv6(ip) => ip.to_string(),
                    };
                    // 1. 到 SS 服务器的连接（与 trojan dispatcher 同模式）
                    let server_dest = Destination::tcp(
                        config.server_address.clone(),
                        Port::new(config.server_port),
                    );
                    let sockopt = config
                        .stream_settings
                        .as_ref()
                        .map(|s| s.socket_options())
                        .unwrap_or_default();
                    // bd cjwc G6（Go proxy/shadowsocks/client.go:64 与
                    // shadowsocks_2022/outbound.go:90，同为 (5, 100)）：连接级退避。
                    // 请求首帧在 dial 成功后才落线，环内无协议字节；classic 与 2022
                    // 共用本拨号环（协议分支在其后）。
                    let conn: Box<dyn Connection> =
                        xray_transport::retry::exponential_backoff(5, 100, || async {
                            match &config.stream_settings {
                                Some(s) => xray_transport::dialer::dial(&server_dest, s, &sockopt)
                                    .await
                                    .map_err(|e| format!("ss dial server ({}): {e}", s.protocol)),
                                // bd 81ed NF-3：与 vmess/trojan 同位置一致走 dial_system
                                // （多地址回退 + Happy Eyeballs + dialer controllers/DNS
                                // 语义），不再本地 lookup_host().next() 后裸连。
                                None => xray_transport::system_dialer::dial_system(
                                    &server_dest,
                                    &sockopt,
                                )
                                .await
                                .map_err(|e| format!("ss dial server (tcp): {e}")),
                            }
                        })
                        .await
                        .map_err(|e| format!("failed to find an available destination: {e}"))?;
                    // 写聚合（bd lqvkk）：帧 head+body 逐段 poll_write 进积压攒批
                    // （预算 32KiB，2 write/帧 → 1 send/多帧），读腿回合边界
                    // 非阻塞推积压。env 门 XRAY_WRITE_AGG=0 关闭（对照测量）。
                    // **mux carrier（v1.mux.cool）排除**：carrier 不聚合（vless_mux
                    // 死锁缺口；mux 走自身帧批 #1093）。
                    let conn = if matches!(&target_addr, Address::Domain(d) if d == "v1.mux.cool") {
                        conn
                    } else {
                        xray_transport::writeagg::wrap_conn(conn)
                    };

                    // 2. 在该连接上跑 SS 协议握手 + 拨 target
                    let stream = if let Some(p) = &config.ss2022 {
                        // SS-2022：Client2022（PSK 链；chacha 多 PSK 已在 parse 硬错）
                        let client = crate::ss2022::client::Client2022::new(
                            &p.method,
                            &p.psk_list_b64,
                            &host,
                            config.server_port,
                        )
                        .map_err(|e| format!("ss2022 client: {e}"))?;
                        // dial_target_on 已 mark_response_rekey_2022 设响应 rekey 状态机；
                        // 请求头登记为首写待发状态，直挂连接首写时与首段 body 合并落线
                        // （Go WriteTCPRequest(payload)）。响应读侧在首个
                        // try_open_chunk 时经 drive_2022_rekey 解 salt+fixed+var
                        // （payload=0 时只读 salt+fixed）。

                        client
                            .dial_target_on(conn, &target_str, target_port)
                            .await
                            .map_err(|e| format!("ss2022 dial: {e}"))?
                    } else {
                        let client = Client::new(config.account.clone(), host, config.server_port);
                        client
                            .dial_target_for_proxy_on(conn, &target_addr, target_port)
                            .await
                            .map_err(|e| format!("ss dial: {e}"))?
                    };
                    // 3. 直挂 wire：TCP 出站不再经 duplex + 单任务泵中转
                    //    （[`crate::conn::SsStreamConn`] 读写两半各自直挂 SS chunk 流）。
                    // SS-2022 请求头登记为首写待发，直挂连接在首写时与首段 body
                    // 合并落线（Go WriteTCPRequest(payload)）。
                    Ok(Box::new(crate::conn::SsStreamConn::new(stream)) as Box<dyn Connection>)
                },
                // UDP：dial SS 服务器的 UDP 端口（Go internet dialer 的 network
                // 跟随 dest）。legacy：每数据报独立 [salt][AEAD(addr+port+payload)]；
                // 2022：per-connection 会话帧（sessionId/packetId + EIH），均非
                // XUDP-over-TCP
                Network::UDP => {
                    let server = resolve_server(&config.server_address, config.server_port)
                        .await
                        .map_err(|e| format!("ss udp dial: {e}"))?;
                    let local = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                    let sock = xray_transport::udp::bind_udp_no_connreset(local)
                        .await
                        .map_err(|e| format!("ss udp bind: {e}"))?;
                    sock.connect(server).await.map_err(|e| format!("ss udp connect: {e}"))?;
                    let default_dest = Destination::udp(target_addr, Port::new(target_port));
                    if let Some(p) = &config.ss2022 {
                        Ok(Box::new(SsConnection::new_udp_2022(
                            &ctx,
                            sock,
                            p.clone(),
                            default_dest,
                        )?) as Box<dyn Connection>)
                    } else {
                        Ok(Box::new(SsConnection::new_udp(
                            &ctx,
                            sock,
                            config.account.clone(),
                            default_dest,
                        )?) as Box<dyn Connection>)
                    }
                },
                Network::Unix => Err("ss outbound does not support unix network".to_string()),
            }
        })
    })
}

/// 解析 SS 服务器地址 → SocketAddr（Domain 走系统 DNS）。
async fn resolve_server(addr: &Address, port: u16) -> io::Result<SocketAddr> {
    match addr {
        Address::IPv4(ip) => Ok(SocketAddr::new(IpAddr::V4(*ip), port)),
        Address::IPv6(ip) => Ok(SocketAddr::new(IpAddr::V6(*ip), port)),
        Address::Domain(d) => tokio::net::lookup_host((d.as_str(), port))
            .await?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "ss server dns: no address")),
    }
}

/// SS outbound UDP 双向 pump：duplex 内的 XUDP 帧流 ↔ SS 服务器 UDP 数据报。
///
/// 对应 Go `shadowsocks` outbound UDP 分支（与 hysteria `pump_hysteria_udp` /
/// freedom `pump_request`/`pump_response` 同构）：
///
/// - up：XUDP 帧 → [`encode_udp_packet`]（每数据报独立 salt + AEAD addr+port+payload）→
///   `sock.send`（已 connect SS 服务器）。帧内 per-packet target 缺省用 `default_dest`。
/// - down：`sock.recv` → [`decode_udp_packet`]（单用户 validator）→ 解出 (来源, payload) → XUDP
///   帧写回 duplex。
async fn pump_ss_udp(
    sock: UdpSocket,
    account: MemoryAccount,
    server_io: DuplexStream,
    default_dest: Destination,
) {
    let log = &*SS_LOG;
    let sock = Arc::new(sock);
    let (mut rd, mut wr) = tokio::io::split(server_io);
    // 回包解码 validator：单用户（出站只有一个 account）
    let validator = Validator::new();
    let _ = validator.add(MemoryUser::new("ss-udp-outbound", account.clone()));

    // up: duplex → XUDP 帧解析 → SS UDP 数据报
    let up_sock = Arc::clone(&sock);
    let up = async move {
        let mut accum: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 8 * 1024];
        let mut enc = Vec::with_capacity(2048);
        loop {
            // 先把 accum 里能切的帧消费完；流结束帧（End）与 link EOF 同路径收尾
            loop {
                match parse_and_send(&up_sock, &account, &mut accum, &default_dest, &mut enc).await
                {
                    Ok(UplinkStep::Frame) => {},
                    Ok(UplinkStep::NeedMore) => break,
                    Ok(UplinkStep::Ended) => return,
                    Err(e) => {
                        log.debug(format!("ss udp up forward error: {e}"));
                        return;
                    },
                }
            }
            match rd.read(&mut buf).await {
                Ok(0) => return, // link EOF
                Ok(n) => accum.extend_from_slice(&buf[..n]),
                Err(e) => {
                    log.debug(format!("ss udp up read error: {e}"));
                    return;
                },
            }
        }
    };

    // down: SS 服务器回包 → decode → XUDP 帧 → duplex
    let down = async move {
        let global_id: [u8; GLOBAL_ID_LEN] = rand::random();
        let mut rbuf = vec![0u8; 65_535];
        // 每包复用 scratch（payload 解码 + XUDP 帧组装，稳态零每包分配）
        let mut data = Vec::with_capacity(2048);
        let mut frame = Vec::with_capacity(2048);
        loop {
            let n = match sock.recv(&mut rbuf).await {
                Ok(n) => n,
                Err(e) => {
                    log.debug(format!("ss udp down recv error: {e}"));
                    break;
                },
            };
            // 解码失败跳过（Go DecodeUDPPacket 失败丢弃该包）
            let Ok(header) = decode_udp_packet_into(&validator, &rbuf[..n], &mut data) else {
                continue;
            };
            // 回包帧来源 = SS 解出的响应来源地址
            let source = Destination::udp(header.address, Port::new(header.port));
            frame.clear();
            let mut pw = PacketWriter::new(&mut frame, source, global_id);
            if pw.write_packet(&data).is_err() {
                break;
            }
            drop(pw);
            if wr.write_all(&frame).await.is_err() {
                break; // client 侧已关闭
            }
        }
        let _ = wr.shutdown().await;
    };

    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
}

/// SS-2022 outbound UDP 双向 pump：duplex 内的 XUDP 帧流 ↔ SS 服务器 2022 UDP 数据报。
///
/// 对应 Go `shadowsocks_2022` outbound 的 `DialPacketConn` + `CopyPacketConn`
/// （非 UoT 时 connection 是 connected UDP socket，per-packet 会话帧）：
///
/// - up：XUDP 帧 → [`ClientUdpSession2022::encode`]（单会话 sessionId + 递增 packetId + EIH +
///   session subkey AEAD）→ `sock.send`。
/// - down：`sock.recv` → [`ClientUdpSession2022::decode`] → (来源, payload) → XUDP 帧写回 duplex。
async fn pump_ss2022_udp(
    sock: UdpSocket,
    params: Ss2022DialParams,
    server_io: DuplexStream,
    default_dest: Destination,
) {
    use crate::ss2022::{
        key::{CipherKind2022, psk_from_base64},
        packet::ClientUdpSession2022,
    };

    let log = &*SS_LOG;
    let kind = CipherKind2022::from_name(&params.method);
    let session = match kind.map_err(|e| e.to_string()).and_then(|kind| {
        // PSK 链（Go ParsePSKList 顺序：iPSK…:uPSK；chacha 多 PSK 已在 parse 硬错）
        let psk_list: Vec<Vec<u8>> = params
            .psk_list_b64
            .iter()
            .map(|b| psk_from_base64(b).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, String>>()?;
        ClientUdpSession2022::new(kind, psk_list).map_err(|e| e.to_string())
    }) {
        Ok(s) => std::sync::Arc::new(s),
        Err(e) => {
            log.debug(format!("ss2022 udp session init: {e}"));
            return;
        },
    };

    let sock = Arc::new(sock);
    let (mut rd, mut wr) = tokio::io::split(server_io);

    // up: duplex → XUDP 帧解析 → 2022 UDP 数据报
    let up_sock = Arc::clone(&sock);
    let up_session = Arc::clone(&session);
    let up = async move {
        let mut accum: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 8 * 1024];
        let mut enc = Vec::with_capacity(2048);
        let mut plain = Vec::with_capacity(2048);
        loop {
            // 先把 accum 里能切的帧消费完；流结束帧（End）与 link EOF 同路径收尾
            loop {
                match parse_and_send_2022(
                    &up_sock,
                    &up_session,
                    &mut accum,
                    &default_dest,
                    &mut enc,
                    &mut plain,
                )
                .await
                {
                    Ok(UplinkStep::Frame) => {},
                    Ok(UplinkStep::NeedMore) => break,
                    Ok(UplinkStep::Ended) => return,
                    Err(e) => {
                        log.debug(format!("ss2022 udp up forward error: {e}"));
                        return;
                    },
                }
            }
            match rd.read(&mut buf).await {
                Ok(0) => return, // link EOF
                Ok(n) => accum.extend_from_slice(&buf[..n]),
                Err(e) => {
                    log.debug(format!("ss2022 udp up read error: {e}"));
                    return;
                },
            }
        }
    };

    // down: SS 服务器回包 → decode → XUDP 帧 → duplex
    let down = async move {
        let global_id: [u8; GLOBAL_ID_LEN] = rand::random();
        let mut rbuf = vec![0u8; 65_535];
        // 每包复用 scratch（payload 解码 + XUDP 帧组装，稳态零每包分配）
        let mut data = Vec::with_capacity(2048);
        let mut frame = Vec::with_capacity(2048);
        loop {
            let n = match sock.recv(&mut rbuf).await {
                Ok(n) => n,
                Err(e) => {
                    log.debug(format!("ss2022 udp down recv error: {e}"));
                    break;
                },
            };
            // 解码失败跳过（Go ReadPacket 失败丢弃该包）
            let Ok((addr, port)) = session.decode_into(&rbuf[..n], &mut data) else {
                continue;
            };
            let source = Destination::udp(addr, Port::new(port));
            frame.clear();
            let mut pw = PacketWriter::new(&mut frame, source, global_id);
            if pw.write_packet(&data).is_err() {
                break;
            }
            drop(pw);
            if wr.write_all(&frame).await.is_err() {
                break; // client 侧已关闭
            }
        }
        let _ = wr.shutdown().await;
    };

    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
}

/// 上行拆帧结论（parse_and_send_2022 / parse_and_send 的返回值）。
#[derive(Debug, PartialEq, Eq)]
enum UplinkStep {
    /// 消费了一帧，`accum` 里可能还有完整帧
    Frame,
    /// `accum` 为空或帧不完整：等更多字节
    NeedMore,
    /// 读到流结束帧（XUDP End）：上行 EOF 收尾，不再等承载
    Ended,
}

/// 从 accum 前端解析一个 XUDP 帧 → 2022 帧编码（`enc`/`plain` scratch 复用）→ `sock.send`。
///
/// 致命错误返回 `Err`。
async fn parse_and_send_2022(
    sock: &Arc<UdpSocket>,
    session: &std::sync::Arc<crate::ss2022::packet::ClientUdpSession2022>,
    accum: &mut Vec<u8>,
    default_dest: &Destination,
    enc: &mut Vec<u8>,
    plain: &mut Vec<u8>,
) -> io::Result<UplinkStep> {
    if accum.is_empty() {
        return Ok(UplinkStep::NeedMore);
    }
    let pkt = match classify_frame(&accum[..]) {
        ParsedFrame::Frame(pkt) => pkt,
        // 流结束帧（XUDP End）：与 link EOF 同路径收尾，不得继续等更多字节
        ParsedFrame::Ended => return Ok(UplinkStep::Ended),
        // 半帧：等更多字节
        ParsedFrame::NeedMore => return Ok(UplinkStep::NeedMore),
        ParsedFrame::Invalid(e, _) => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
        },
    };
    let consumed = pkt.consumed;
    // 载荷借用 accum：最后一次使用之后再清理已消费字节
    let dest = pkt.target.clone().unwrap_or_else(|| default_dest.clone());
    session
        .encode_into(dest.address(), dest.port().value(), pkt.data, enc, plain)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    accum.drain(..consumed);
    sock.send(&enc[..]).await?;
    Ok(UplinkStep::Frame)
}

/// 从 accum 前端解析一个 XUDP 帧 → `encode_udp_packet_into`（`enc` scratch 复用）→ `sock.send`。
///
/// 致命错误返回 `Err`。
async fn parse_and_send(
    sock: &Arc<UdpSocket>,
    account: &MemoryAccount,
    accum: &mut Vec<u8>,
    default_dest: &Destination,
    enc: &mut Vec<u8>,
) -> io::Result<UplinkStep> {
    if accum.is_empty() {
        return Ok(UplinkStep::NeedMore);
    }
    let pkt = match classify_frame(&accum[..]) {
        ParsedFrame::Frame(pkt) => pkt,
        // 流结束帧（XUDP End）：与 link EOF 同路径收尾，不得继续等更多字节
        ParsedFrame::Ended => return Ok(UplinkStep::Ended),
        // 半帧：等更多字节
        ParsedFrame::NeedMore => return Ok(UplinkStep::NeedMore),
        ParsedFrame::Invalid(e, _) => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
        },
    };
    let consumed = pkt.consumed;
    // 载荷借用 accum：最后一次使用之后再清理已消费字节
    let dest = pkt.target.clone().unwrap_or_else(|| default_dest.clone());
    encode_udp_packet_into(account, dest.address(), dest.port().value(), pkt.data, enc)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    accum.drain(..consumed);
    sock.send(&enc[..]).await?;
    Ok(UplinkStep::Frame)
}

#[cfg(test)]
mod tests {
    use xray_proto::xray::proxy::shadowsocks::Account as ProtoAccount;

    use super::*;
    use crate::config::CipherType;

    fn make_account() -> MemoryAccount {
        let p = ProtoAccount {
            password: "test".to_string(),
            cipher_type: CipherType::Aes128Gcm.as_i32(),
            iv_check: false,
        };
        MemoryAccount::from_proto(&p).expect("account")
    }

    #[test]
    fn config_construction() {
        let cfg = SsOutboundConfig::new(make_account(), Address::new_domain("example.com"), 8388);
        assert_eq!(cfg.server_port, 8388);
    }

    /// GH #721：上行拆帧对 End / 半帧 / 跨批半帧 的结论。
    #[tokio::test]
    async fn uplink_pump_ends_at_end_frame_and_waits_for_split_frames() {
        let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(peer.local_addr().unwrap()).await.unwrap();
        let account = make_account();
        let dest = Destination::new(
            Address::IPv4(std::net::Ipv4Addr::new(8, 8, 4, 4)),
            xray_common::net::port::Port::new(53),
            xray_common::net::network::Network::UDP,
        );
        let mut enc = Vec::new();

        // 一帧分两次到达：第一次只报「等更多字节」且保留半帧，补齐后才发出
        let mut frame = Vec::new();
        PacketWriter::new(&mut frame, dest.clone(), [0x42; 8]).write_packet(b"split").unwrap();
        let (head, tail) = frame.split_at(frame.len() - 2);
        let mut accum = head.to_vec();
        let step = parse_and_send(&sock, &account, &mut accum, &dest, &mut enc).await.unwrap();
        assert_eq!(step, UplinkStep::NeedMore);
        assert_eq!(accum.len(), head.len(), "半帧必须保留");
        accum.extend_from_slice(tail);
        let step = parse_and_send(&sock, &account, &mut accum, &dest, &mut enc).await.unwrap();
        assert_eq!(step, UplinkStep::Frame);
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(std::time::Duration::from_secs(1), peer.recv(&mut buf))
            .await
            .expect("补齐后应发出一个 SS UDP 数据报")
            .unwrap();
        assert!(n > b"split".len(), "数据报含头部与载荷");

        // End 帧：上行 EOF 收尾，不再等承载
        accum.extend_from_slice(&[0x00, 0x04, 0x00, 0x00, 0x03, 0x00]);
        let step = parse_and_send(&sock, &account, &mut accum, &dest, &mut enc).await.unwrap();
        assert_eq!(step, UplinkStep::Ended);
    }

    /// bd cjwc G6（Go client.go:64 / ss2022 outbound.go:90 共用环）：dial 拒绝退避
    /// 5 次。None 分支自 bd 81ed NF-3 起走 dial_system，其环路带内部定时器
    /// （16s connect timeout）污染虚拟时钟 → 真实时钟断言 sleep 阶梯下界
    /// （末次失败不再延迟：0+100+200+300=600ms；单次尝试零 sleep 立即失败，
    /// ≥600ms 只可能来自跑满 5 次环）+ 最终错误。
    #[tokio::test]
    async fn dial_to_closed_server_backs_off_five_times() {
        let dest = Destination::tcp(Address::new_domain("example.com"), Port::new(80));
        // 死端口探针（bd m5o6o）：端口被并发用例抢到监听则 dial 意外 Ok 或跳过退避阶梯；
        // 换新死端口重试，错误与阶梯断言不变。
        let mut last = String::new();
        for _ in 0..5 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener); // 立即关闭 → connect 全拒

            let cfg = Arc::new(SsOutboundConfig::new(
                make_account(),
                Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
                port,
            ));
            let dial_fn = make_ss_dial_fn(cfg);

            let start = xray_frame::compat::clock().now_instant();
            let r = dial_fn(&dest).await;
            let elapsed = start.elapsed();
            if r.is_err()
                && elapsed >= std::time::Duration::from_millis(600)
                // 上界对齐既有 vmess/freedom 重试测试的 30s 宽限（dial_system 单次可耗 ~2s）。
                && elapsed < std::time::Duration::from_secs(30)
            {
                return;
            }
            last = format!("is_ok={} elapsed={elapsed:?}", r.is_ok());
        }
        panic!("连续 5 次探针未得到「失败 + 600ms 退避阶梯」（端口被抢占或回归）：{last}");
    }

    /// bd 81ed NF-3 契约：TCP 拨号经 `dial_system`，不再是本地
    /// `lookup_host().next()` + 裸 `TcpStream::connect`。
    ///
    /// 断言面：注入探针 `SystemDialer` 截获 `dial_system` 下发的目标。服务器
    /// 地址用域名 `localhost`——若 ss 仍本地解析后裸连，探针一条记录都不会有；
    /// 探针收到 `Address::Domain("localhost")` 即证明解析/多地址回退语义已下沉到
    /// dial_system（vmess/trojan 同位置形态），随后的 SS 握手 + 加解密 echo 往返
    /// 证明这条拨号出来的连接真实可用。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_routes_through_dial_system() {
        use std::{future::Future, net::SocketAddr, pin::Pin};

        use tokio::net::TcpListener;
        use xray_transport::{
            sockopt::SocketOptions,
            system_dialer::{DefaultSystemDialer, SystemDialer, use_alternative_system_dialer},
        };

        use crate::inbound::SsInbound;

        /// 探针拨号器：记录目标后委托默认实现（真实建链不变）。
        struct ProbeDialer {
            seen: Arc<std::sync::Mutex<Vec<Destination>>>,
            inner: DefaultSystemDialer,
        }

        impl SystemDialer for ProbeDialer {
            fn dial<'a>(
                &'a self,
                src: Option<SocketAddr>,
                destination: &'a Destination,
                sockopt: &'a SocketOptions,
            ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn Connection>>> + Send + 'a>>
            {
                self.seen.lock().unwrap().push(destination.clone());
                self.inner.dial(src, destination, sockopt)
            }
        }

        // 1. SS 服务器端：握手 → 读一段 body → 原样回声
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind inbound");
        let inbound_addr = listener.local_addr().unwrap();
        let ib = Arc::new(SsInbound::new(make_account(), "u@dial.local"));
        let server = xray_common::testing::spawn("dial-accept", async move {
            let (conn, _) = listener.accept().await.expect("inbound accept");
            let (_header, mut ss) = ib.handle_conn(conn).await.expect("handshake");
            let body = ss.read_chunk().await.expect("read body").expect("non-empty");
            ss.write_chunk(&body).await.expect("echo back");
            ss.flush().await.expect("flush echo");
        });

        // 2. 客户端：服务器地址是域名 → 解析只可能发生在 dial_system 内
        let seen: Arc<std::sync::Mutex<Vec<Destination>>> = Arc::default();
        use_alternative_system_dialer(Some(Box::new(ProbeDialer {
            seen: Arc::clone(&seen),
            inner: DefaultSystemDialer::new(),
        })));
        let dial_result = async {
            let cfg = Arc::new(SsOutboundConfig::new(
                make_account(),
                Address::new_domain("localhost"),
                inbound_addr.port(),
            ));
            let dial_fn = make_ss_dial_fn(cfg);
            let dest = Destination::tcp(Address::new_domain("example.com"), Port::new(80));
            let mut conn = dial_fn(&dest).await?;

            let payload = b"hello dial_system!";
            conn.write_all(payload).await.map_err(|e| e.to_string())?;
            conn.flush().await.map_err(|e| e.to_string())?;
            let mut got = vec![0u8; payload.len()];
            conn.read_exact(&mut got).await.map_err(|e| e.to_string())?;
            Ok::<_, String>(got == payload)
        }
        .await;
        use_alternative_system_dialer(None); // 复原全局拨号器

        assert!(dial_result.expect("ss dial + echo roundtrip"), "echo payload mismatch");
        server.await.expect("server task join");

        // 3. 契约断言：dial_system 收到未解析的服务器域名 + 端口
        let seen = seen.lock().unwrap().clone();
        assert!(
            seen.iter().any(|d| d.address() == &Address::new_domain("localhost")
                && d.port().value() == inbound_addr.port()),
            "ss TCP dial must route through dial_system with the unresolved server domain, \
             seen: {seen:?}"
        );
    }

    /// half-close 专项（client→server）：客户端只关写方向后，服务端仍能读完客户端
    /// 已发出的全部字节（EOF 只结束读，不丢已到数据）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ss_pump_half_close_client_to_server_delivers_all_bytes() {
        use tokio::net::TcpListener;

        use crate::inbound::SsInbound;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let inbound_addr = listener.local_addr().unwrap();
        let ib = Arc::new(SsInbound::new(make_account(), "u@halfclose.c2s"));
        let server = xray_common::testing::spawn("ss-halfclose-c2s", async move {
            let (conn, _) = listener.accept().await.expect("accept");
            let (_header, mut ss) = ib.handle_conn(conn).await.expect("handshake");
            let mut got = Vec::new();
            while let Some(chunk) = ss.read_chunk().await.expect("server read") {
                got.extend_from_slice(&chunk);
            }
            got
        });

        let cfg = Arc::new(SsOutboundConfig::new(
            make_account(),
            Address::new_domain("127.0.0.1"),
            inbound_addr.port(),
        ));
        let dial_fn = make_ss_dial_fn(cfg);
        let dest = Destination::tcp(Address::new_domain("example.com"), Port::new(80));
        let mut conn = dial_fn(&dest).await.expect("dial");

        let payload: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        conn.write_all(&payload).await.expect("write 64KiB");
        conn.flush().await.expect("flush");
        // 半关闭：只关写方向，读方向仍可用
        conn.shutdown().await.expect("half close");

        let got = server.await.expect("server join");
        assert_eq!(got.len(), payload.len(), "half-close 后服务端必须收到全部 64KiB");
        assert!(got == payload, "字节内容必须一致");
    }

    /// half-close 专项（server→client）：服务端写完即关写方向，客户端仍要读完
    /// 全部 64 KiB（不是提前 EOF）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ss_pump_half_close_server_to_client_delivers_all_bytes() {
        use tokio::net::TcpListener;

        use crate::inbound::SsInbound;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let inbound_addr = listener.local_addr().unwrap();
        let ib = Arc::new(SsInbound::new(make_account(), "u@halfclose.s2c"));
        let payload: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        let server_payload = payload.clone();
        let server = xray_common::testing::spawn("ss-halfclose-s2c", async move {
            let (conn, _) = listener.accept().await.expect("accept");
            let (_header, mut ss) = ib.handle_conn(conn).await.expect("handshake");
            ss.write_chunk(&server_payload).await.expect("write 64KiB");
            ss.flush().await.expect("flush");
            ss.shutdown().await.expect("half close write side");
        });

        let cfg = Arc::new(SsOutboundConfig::new(
            make_account(),
            Address::new_domain("127.0.0.1"),
            inbound_addr.port(),
        ));
        let dial_fn = make_ss_dial_fn(cfg);
        let dest = Destination::tcp(Address::new_domain("example.com"), Port::new(80));
        let mut conn = dial_fn(&dest).await.expect("dial");

        let mut got = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = conn.read(&mut buf).await.expect("client read");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        server.await.expect("server join");

        assert_eq!(got.len(), payload.len(), "半关闭只结束流，不得截断已发数据");
        assert!(got == payload, "字节内容必须一致");
    }

    #[test]
    fn parse_ss_config_2022_single_user() {
        let data = br#"{"address":"ss.example.com","port":8388,
            "method":"2022-blake3-aes-256-gcm",
            "password":"aGkgZnJvbSBzczIwMjIgc2VydmVyIHByaW1hcnkga2V5IQ=="}"#;
        let cfg = parse_ss_config(data).expect("parse 2022");
        let p = cfg.ss2022.expect("ss2022 params");
        assert_eq!(p.method, "2022-blake3-aes-256-gcm");
        assert_eq!(p.psk_list_b64, vec!["aGkgZnJvbSBzczIwMjIgc2VydmVyIHByaW1hcnkga2V5IQ=="]);
        assert_eq!(cfg.server_port, 8388);
    }

    #[test]
    fn parse_ss_config_2022_multi_user() {
        // base64(32B server PSK) : base64(32B user PSK)
        let ipsk = "serverpskserverpskserverpskserver".to_string();
        let upsk = "userpskuserpskuserpskuserpskuser".to_string();
        let data = format!(
            r#"{{"address":"ss.example.com","port":8388,
            "method":"2022-blake3-aes-128-gcm",
            "password":"{ipsk}:{upsk}"}}"#
        );
        // 长度不匹配（非 16/32B 解码）会报 InvalidPassword——这里只验证解析分流
        let r = parse_ss_config(data.as_bytes());
        // 非法 PSK 长度：dial 时才校验，parse 阶段只要 method 命中就通过
        if let Ok(cfg) = r {
            let p = cfg.ss2022.expect("ss2022 params");
            assert_eq!(p.psk_list_b64, vec![ipsk, upsk], "PSK 链必须收全冒号分段");
        }
    }

    /// chacha + 多 PSK 出站密码：parse 即硬错（Go outbound.go:48-50，
    /// NewClient 构造期错误 → 配置装载即拒）。
    #[test]
    fn parse_ss_config_2022_chacha_multi_psk_rejected() {
        let data = br#"{"address":"ss.example.com","port":8388,
            "method":"2022-blake3-chacha20-poly1305",
            "password":"cHNrMQ==:cHNyMg=="}"#;
        let err = parse_ss_config(data).unwrap_err();
        assert!(err.contains("multi-key is not supported for chacha20-poly1305"));
    }

    #[test]
    fn make_dial_fn_returns_arc_closure() {
        let cfg = Arc::new(SsOutboundConfig::new(
            make_account(),
            Address::new_domain("example.com"),
            443,
        ));
        let _dial = make_ss_dial_fn(Arc::clone(&cfg));
        assert_eq!(Arc::strong_count(&cfg), 2);
    }

    #[test]
    fn parse_ss_config_extracts_fields() {
        let data = r#"{
            "address": "ss.example.com",
            "port": 8388,
            "method": "aes-128-gcm",
            "password": "test-password"
        }"#;
        let config = parse_ss_config(data.as_bytes()).unwrap();
        assert_eq!(config.server_port, 8388);
        match &config.server_address {
            Address::Domain(d) => assert_eq!(d, "ss.example.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
    }

    #[test]
    fn parse_ss_config_missing_address_fails() {
        // Go 5d3b40fc 后缺 address 走 AnyIP 兜底；本仓维持 fail-visible 硬错（Go 同文）。
        assert_eq!(parse_ss_config(b"{}").unwrap_err(), "Shadowsocks server address is not set.");
        assert_eq!(
            parse_ss_config(br#"{"address":null,"port":8388}"#).unwrap_err(),
            "Shadowsocks server address is not set."
        );
    }

    /// GH #11：UoT 未实现 → `uot`（非 false）/`uotVersion` 任一出现即配置拒绝，
    /// 不再保留「已解析但运行期忽略」的假生效状态；缺省/false 保持原生 UDP 路径。
    #[test]
    fn parse_ss_config_rejects_uot() {
        let base = |extra: &str| {
            format!(
                r#"{{"address":"ss.example.com","port":8388,
                "method":"2022-blake3-aes-256-gcm",
                "password":"aGkgZnJvbSBzczIwMjIgc2VydmVyIHByaW1hcnkga2V5IQ=="{extra}}}"#
            )
        };
        for extra in [
            r#","uot":true"#,
            r#","uot":true,"uotVersion":1"#,
            r#","uot":true,"uotVersion":99"#,
            r#","uot":"true""#,
            r#","uot":false,"uotVersion":1"#,
            r#","uotVersion":1"#,
        ] {
            let err = parse_ss_config(base(extra).as_bytes()).unwrap_err();
            assert!(
                err.contains("uot (UDP-over-TCP) is not implemented"),
                "extra={extra}, got {err}"
            );
        }
        // 缺省 / 显式 false：原生 UDP 路径不变。
        for extra in ["", r#","uot":false"#] {
            let cfg =
                parse_ss_config(base(extra).as_bytes()).expect("native UDP config must parse");
            assert!(cfg.ss2022.is_some());
        }
    }

    /// `SsStreamConn`（直挂 wire）端到端：客户端 AsyncRead/AsyncWrite → 加密 chunk →
    /// SS inbound 解密 → echo → 加密回响 → 客户端读回。
    ///
    /// 直接证明直挂连接走 SS 加密层：若退化为明文透传，inbound 的 `read_chunk`
    /// 会 AEAD open 失败而 panic。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ss_stream_conn_roundtrips_through_inbound_echo() {
        use std::net::{IpAddr, SocketAddr};

        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };
        use xray_common::net::address::Address;

        use crate::inbound::SsInbound;

        // 1. echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_addr = echo_listener.local_addr().unwrap();
        xray_common::testing::spawn(
            "ss-stream-conn-roundtrips-through-inbound-echo-accept",
            async move {
                let (sock, _) = echo_listener.accept().await.expect("echo accept");
                let (mut rd, mut wr) = tokio::io::split(sock);
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            },
        );

        // 2. SS inbound：handle_conn 握手 → read_chunk body → echo → write_chunk 回响
        let inbound_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind inbound");
        let inbound_addr = inbound_listener.local_addr().unwrap();
        let account = make_account();
        let ib = std::sync::Arc::new(SsInbound::new(account.clone(), "u@pump.local"));
        let echo_v4 = match echo_addr.ip() {
            IpAddr::V4(v4) => v4,
            _ => panic!("expected IPv4 echo addr"),
        };
        let echo_socket = SocketAddr::new(IpAddr::V4(echo_v4), echo_addr.port());

        let server_handle =
            xray_common::testing::spawn("ss-stream-conn-roundtrips-through-inbound-echo-accept", {
                let ib = std::sync::Arc::clone(&ib);
                async move {
                    let (conn, _) = inbound_listener.accept().await.expect("inbound accept");
                    let (_header, mut ss_stream) = ib.handle_conn(conn).await.expect("handshake");
                    let body = ss_stream.read_chunk().await.expect("read body").expect("non-empty");
                    let mut ec = TcpStream::connect(echo_socket).await.expect("connect echo");
                    ec.write_all(&body).await.expect("fwd echo");
                    ec.flush().await.expect("flush echo");
                    let mut echoed = vec![0u8; body.len()];
                    ec.read_exact(&mut echoed).await.expect("read echo back");
                    ss_stream.write_chunk(&echoed).await.expect("write resp chunk");
                    ss_stream.flush().await.expect("flush resp");
                }
            });

        // 3. client：dial_target（写 IV + 首帧）→ SsStreamConn 直挂 → AsyncRead/Write
        let client = Client::new(account, inbound_addr.ip().to_string(), inbound_addr.port());
        let tcp = TcpStream::connect((inbound_addr.ip(), inbound_addr.port()))
            .await
            .expect("connect inbound");
        let stream = client
            .dial_target_for_proxy_on(
                Box::new(xray_transport::connection::TcpConnection::new(tcp))
                    as Box<dyn Connection>,
                &Address::IPv4(echo_v4),
                echo_addr.port(),
            )
            .await
            .expect("dial_target_for_proxy_on");
        let mut conn = crate::conn::SsStreamConn::new(stream);

        let payload = b"hello ss direct wire!";
        conn.write_all(payload).await.expect("ss write");
        conn.flush().await.expect("ss flush");

        let mut got = vec![0u8; payload.len()];
        conn.read_exact(&mut got).await.expect("ss read");

        assert_eq!(&got[..], payload, "echo through SsStreamConn");
        server_handle.await.expect("server task join");
    }

    /// SS-2022 走直挂连接：首写合并（salt+EIH+fixed+var 单块）+ 暂存余量续封
    /// 两条路径同测——70 KB 单次写先撞 65520 满块（首写并 header），余量再封第二块。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ss_stream_conn_ss2022_first_write_and_leftover() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };

        use crate::ss2022::{Ss2022Inbound, client::Client2022};

        const METHOD: &str = "2022-blake3-aes-128-gcm";
        let psk_b64 = {
            use base64::Engine as _;
            let psk: Vec<u8> = (0..16).map(|_| rand::random::<u8>()).collect();
            base64::engine::general_purpose::STANDARD.encode(psk)
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind inbound");
        let inbound_addr = listener.local_addr().unwrap();
        let ib = Ss2022Inbound::new(METHOD, &psk_b64, "u@ss2022.local").expect("inbound");

        let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let expect = payload.clone();
        let server = xray_common::testing::spawn("ss2022-direct-conn-echo", async move {
            let (conn, _) = listener.accept().await.expect("inbound accept");
            let result = ib.handle_conn(conn).await.expect("handshake");
            let mut s = result.stream;
            let mut body = Vec::new();
            while body.len() < expect.len() {
                let part = s.read_chunk().await.expect("read chunk").expect("non-empty");
                body.extend_from_slice(&part);
            }
            assert_eq!(body, expect, "服务端解出的 2022 请求体逐字节一致");
            s.write_chunk(&body).await.expect("write resp");
            s.flush().await.expect("flush resp");
        });

        let client = Client2022::new(
            METHOD,
            &[psk_b64],
            &inbound_addr.ip().to_string(),
            inbound_addr.port(),
        )
        .expect("client2022");
        let tcp = TcpStream::connect(inbound_addr).await.expect("connect inbound");
        let stream = client
            .dial_target_on(
                Box::new(xray_transport::connection::TcpConnection::new(tcp))
                    as Box<dyn Connection>,
                "1.2.3.4",
                80,
            )
            .await
            .expect("dial_target_on");
        let mut conn = crate::conn::SsStreamConn::new(stream);

        conn.write_all(&payload).await.expect("write 70KB");
        conn.flush().await.expect("flush");
        let mut got = vec![0u8; payload.len()];
        conn.read_exact(&mut got).await.expect("read echo");
        assert_eq!(got, payload, "SS-2022 直挂连接回环逐字节一致");
        server.await.expect("server task join");
    }

    /// UDP 分支 e2e：`make_ss_dial_fn`(UDP dest) → dial SS 服务器 UDP 端口 →
    /// 每数据报 `[salt][AEAD(addr+port+payload)]` 编解码 → fake SS 服务器
    /// echo 回包 → XUDP 帧经 dispatch 会话收回。
    ///
    /// MarkerUdp 式 raw 透传给不出回包（UDP echo 服务器与 SS 语义不同），
    /// 只有 UDP 分支真实编解码 + XUDP 装拆帧才能 roundtrip。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ss_udp_dial_fn_roundtrips_through_udp_echo() {
        use std::time::Duration;

        use xray_app_dispatcher::UdpDispatchSession;

        use crate::protocol::{decode_udp_packet, encode_udp_packet};

        // 1. fake SS UDP 服务器：decode（匹配用户）→ echo → encode 回来源
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind server");
        let server_addr = server.local_addr().unwrap();
        let srv_account = make_account();
        let validator = Validator::new();
        validator.add(MemoryUser::new("srv", srv_account.clone())).expect("add user");
        xray_common::testing::spawn("ss-udp-dial-fn-roundtrips-through-udp-echo-udp", async move {
            let mut b = [0u8; 65_535];
            while let Ok((n, from)) = server.recv_from(&mut b).await {
                let Ok((header, payload)) = decode_udp_packet(&validator, &b[..n]) else {
                    continue;
                };
                let Ok(enc) =
                    encode_udp_packet(&srv_account, &header.address, header.port, &payload)
                else {
                    continue;
                };
                let _ = server.send_to(&enc, from).await;
            }
        });

        // 2. outbound：DialBridge(make_ss_dial_fn) + UdpDispatchSession（XUDP 帧）
        let cfg = Arc::new(SsOutboundConfig::new(
            make_account(),
            Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
            server_addr.port(),
        ));
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(xray_app_dispatcher::default::DialBridge::new(
                "ss-udp-out",
                make_ss_dial_fn(Arc::clone(&cfg)),
            ));
        let mut session = UdpDispatchSession::new(handler);

        // 3. 经 dispatch 会话发 UDP 包，收回包（来源 = 请求目标）
        let dest = Destination::udp(Address::IPv4(std::net::Ipv4Addr::LOCALHOST), Port::new(9));
        let payload = b"ss-udp-outbound-e2e";
        session.send_packet(&dest, payload).await.expect("send");

        let (source, got) = tokio::time::timeout(Duration::from_secs(5), session.recv_packet())
            .await
            .expect("echo within 5s")
            .expect("recv ok")
            .expect("session alive");
        assert_eq!(&got[..], payload);
        assert_eq!(source.address(), dest.address());
        assert_eq!(source.port(), dest.port());
    }

    /// Go 5780f0df + 4bcc8d55：嵌套 `servers` 形态已移除 → 明确硬错。
    #[test]
    fn parse_ss_config_servers_array_rejected() {
        let data = br#"{"servers":[{"address":"a.com","port":8388,"method":"aes-256-gcm","password":"pw"}]}"#;
        let err = parse_ss_config(data).unwrap_err();
        assert!(err.contains(r#"Shadowsocks outbound "settings.servers""#), "got: {err}");
        assert!(err.contains("has been removed and migrated to"), "got: {err}");
    }

    /// 裸字段形态（v2rayN / 旧 v2ray-core 测速 config）→ 也应解析成功。
    #[test]
    fn parse_ss_config_bare_fields_form() {
        let data = br#"{"address":"a.com","port":8388,"method":"aes-256-gcm","password":"pw"}"#;
        let cfg = parse_ss_config(data).expect("bare-fields form");
        assert_eq!(cfg.server_port, 8388);
    }

    /// 用户 v2rayN 测速 SS-2022 节点形态（v2rayN 写真实配置）→ 解析成功 + ss2022 参数绑定。
    #[test]
    fn parse_ss_config_v2rayn_2022_bare_form() {
        let data = br#"{
            "address": "home.begonia92.top",
            "port": 443,
            "level": 1,
            "method": "2022-blake3-aes-256-gcm",
            "ota": false,
            "password": "kuCcn1ZLDQcesaQRAYNQexYQjbESH19odLuB4UbuCmU="
        }"#;
        let cfg = parse_ss_config(data).expect("v2rayN 2022 bare form");
        assert_eq!(cfg.server_port, 443);
        assert_eq!(cfg.level, 1);
        let s2022 = cfg.ss2022.as_ref().expect("ss2022 bound");
        assert_eq!(s2022.method, "2022-blake3-aes-256-gcm");
        assert_eq!(s2022.psk_list_b64.len(), 1);
    }

    /// 全空 settings 仍应硬错（保护性回归测试）。
    #[test]
    fn parse_ss_config_empty_settings_still_errors() {
        let data = b"{}";
        assert!(parse_ss_config(data).is_err());
    }

    /// Go 4bcc8d55：`servers` 数组（多条目/空数组）统一按已移除形态拒启。
    #[test]
    fn parse_ss_config_multi_servers_rejected() {
        let one = r#"{"address":"a.com","port":8388,"method":"aes-256-gcm","password":"pw"}"#;
        let psk22 = "aGkgZnJvbSBzczIwMjIgc2VydmVyIHByaW1hcnkga2V5IQ==";
        let one22 = format!(
            r#"{{"address":"a.com","port":8388,"method":"2022-blake3-aes-256-gcm","password":"{psk22}"}}"#
        );
        for arr in [
            // legacy 两条目
            format!(r#"{{"servers":[{one},{one}]}}"#),
            // ss2022 两条目
            format!(r#"{{"servers":[{one22},{one22}]}}"#),
            // 空数组（Go len != 1 同一条文案）
            r#"{"servers":[]}"#.to_string(),
        ] {
            let err = parse_ss_config(arr.as_bytes()).unwrap_err();
            assert!(
                err.contains(r#"Shadowsocks outbound "settings.servers""#)
                    && err.contains("has been removed"),
                "servers shape must be rejected as removed, got {err}"
            );
        }
    }
}
