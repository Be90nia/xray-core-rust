//! Trojan 入站处理器（server），对应 Go `proxy/trojan/server.go`。
//!
//! ## 切片2（当前）
//!
//! 实现 [`TrojanServer`] impl `InboundListener` + [`trojan_server_handshake`] 端到端验证。
//! Trojan 协议无握手响应——客户端发完 header 后直接发 payload，服务端验证 hash 后
//! 直接开始转发（切片2 仅验证 header 解析 + 用户校验，不转发）。
//!
//! ## 切片3 待实现
//!
//! - fallback（不合法用户重定向到 fallback dest）
//! - dispatch to outbound handler
//! - UDP ASSOCIATE
//! - TLS 包装层

use std::{
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
};

use skeleton_infra::fx::Spawned;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpListener,
    sync::Mutex,
};
use xray_app_dispatcher::{OutboundHandlerManager, default::SimpleOhm};
use xray_buf::io::{new_reader_with_capacity, new_writer};
use xray_common::net::{
    address::Address, destination::Destination, network::Network as CommonNetwork, port::Port,
};
use xray_features::inbound::{InboundError, InboundListener};
use xray_frame::{LogFacade, deadline::Budget};
use xray_transport::{
    link::Link,
    system_listener::InboundTcpListener,
    tls_handshake_gate::{TLS_HANDSHAKE_TIMEOUT, accept_stream_with_timeout},
};

use crate::{
    fallback::FallbackPolicy,
    protocol::{CRLF, Network, addr_type, parse_udp_packet_stream, write_udp_packet},
    validator::{MemoryUser, Validator},
};

/// 入站诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "trojan"，target `xray_frame::trojan` +
/// mask_secrets。只在 accept/握手/fallback 控制面与 UDP relay 错误分支发射；
/// udp relay 泵循环外取一次引用（坑约束⑫热路径零每包开销）。
static SERVER_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("trojan", vec![]));

/// 包装流，记录所有读取字节用于 fallback 回放。
struct RecordingStream<S> {
    inner: S,
    buf: Vec<u8>,
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = dst.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, dst);
        let after = dst.filled().len();
        if after > before {
            this.buf.extend_from_slice(&dst.filled()[before..after]);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Trojan 入站服务器。
///
/// `listener` 用 `tokio::sync::Mutex`（可跨 await 点持锁），与 socks 切片2 模式一致。
pub struct TrojanServer {
    /// Handler 标签（用于路由匹配）。
    tag: String,
    /// 用户验证器（共享）。
    validator: Arc<Validator>,
    /// Fallback 决策树（可选）。
    fallbacks: Option<Arc<FallbackPolicy>>,
    /// 监听器 + accept loop 任务句柄。close 时 abort 任务取消 accept().
    /// 任务经 ComponentScope 托管（component 域，bd 34nb2）；scope 随 handler
    /// drop 兜底 abort 在途任务。
    slot: Mutex<Option<(Arc<TcpListener>, Spawned<()>)>>,
    /// 组件自有账本（component 域三轴上限）。
    fx: xray_frame::scope::ComponentScope,
}

impl TrojanServer {
    /// 创建新 Trojan 服务器。
    #[must_use]
    pub fn new(tag: impl Into<String>, validator: Arc<Validator>) -> Self {
        Self {
            tag: tag.into(),
            validator,
            fallbacks: None,
            slot: Mutex::new(None),
            fx: xray_frame::scope::ComponentScope::new("trojan"),
        }
    }

    /// 设置 fallback 决策树。
    #[must_use]
    pub fn with_fallbacks(mut self, fallbacks: Arc<FallbackPolicy>) -> Self {
        self.fallbacks = Some(fallbacks);
        self
    }

    /// Handler 标签。
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// 用户验证器引用（用于 `add_user`/`remove_user`）。
    #[must_use]
    pub fn validator(&self) -> &Arc<Validator> {
        &self.validator
    }
}

#[async_trait::async_trait]
impl InboundListener for TrojanServer {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> std::result::Result<(), InboundError> {
        let listener = Arc::new(
            TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| InboundError::ListenError(format!("bind failed: {e}")))?,
        );
        let bound = listener
            .local_addr()
            .map_err(|e| InboundError::ListenError(format!("local_addr: {e}")))?;
        SERVER_LOG.info(format!("Trojan server started tag={} addr={bound}", self.tag));

        let tag = self.tag.clone();
        let validator = self.validator.clone();
        let fallbacks = self.fallbacks.clone();
        // sm80④：独立 Handler 路径无装配层注入，SessionDefault 60s 兜底。
        let handshake_timeout = xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT;
        let listener_clone = Arc::clone(&listener);
        let conns = self.fx.downgrade();
        let Ok(handle) = self.fx.spawn(async move {
            loop {
                match listener_clone.accept().await {
                    Ok((stream, peer)) => {
                        let tag = tag.clone();
                        let validator = validator.clone();
                        let fallbacks = fallbacks.clone();
                        // 每连接任务归 component 域（ScopeRef 弱句柄）。
                        if conns
                            .spawn(async move {
                                let mut recorder = RecordingStream {
                                    inner: stream,
                                    buf: Vec::with_capacity(256),
                                };
                                match trojan_server_handshake(
                                    &mut recorder,
                                    &validator,
                                    handshake_timeout,
                                )
                                .await
                                {
                                Ok((network, addr, port, user)) => {
                                    SERVER_LOG.debug(format!(
                                        "Trojan handshake succeeded tag={tag} peer={peer} \
                                         network={network:?} dest_addr={addr:?} dest_port={port} \
                                         user={}",
                                        user.email
                                    ));
                                },
                                Err(e) => {
                                    SERVER_LOG.warn(format!(
                                        "Trojan handshake failed tag={tag} peer={peer} error={e}"
                                    ));
                                    if let Some(fb_policy) = &fallbacks {
                                        // ponytail: SNI/ALPN/path 来自 TLS
                                        // 层，当前未接线，用空字符串通配匹配
                                        if let Some(fb) = fb_policy.decide("", "", "") {
                                            if let Err(e) = do_fallback(
                                                recorder,
                                                &fb.dest,
                                                0,
                                                peer,
                                                std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                                            )
                                            .await
                                            {
                                                SERVER_LOG.warn(format!(
                                                    "fallback failed tag={tag} peer={peer} error={e}"
                                                ));
                                            }
                                        }
                                    }
                                },
                            }
                            })
                            .is_err()
                        {
                            continue;
                        }
                        },
                        Err(e) => {
                            SERVER_LOG.warn(format!("accept failed tag={tag} error={e}"));
                            break;
                        },
                    }
                }
        }) else {
            return Err(InboundError::ListenError("trojan accept loop spawn rejected".to_string()));
        };

        *self.slot.lock().await = Some((listener, handle));
        Ok(())
    }

    async fn close(&self) -> std::result::Result<(), InboundError> {
        if let Some((_listener, handle)) = self.slot.lock().await.take() {
            handle.abort();
            SERVER_LOG.info(format!("Trojan server closed tag={}", self.tag));
        }
        Ok(())
    }

    fn port(&self) -> u16 {
        // 同步方法无法读 async Mutex; 返回 0
        0
    }
}

/// Trojan 服务端握手——读取并校验 Trojan 请求头。
///
/// 流程（首字节必须是 v1 的 hex key 起始字节）：
///
/// 1. 读 56 字节 hex key（首字节已读）
/// 2. `Validator::get_by_key` 校验用户
/// 3. 读 2 字节 CRLF
/// 4. 读 1 字节 CMD (`Network`)
/// 5. 读 addr+port（SOCKS5 格式: ATYP + addr + 2 字节 BE port）
/// 6. 读 2 字节 CRLF
///
/// 验证成功返回 `(network, addr, port, user)`，失败返回 `TrojanError`。
/// Trojan 协议无握手响应——调用方验证通过后直接开始双向转发。
///
/// # Errors
///
/// - `TrojanError::ReadUserHash`: 读 hex key 失败
/// - `TrojanError::UserNotFound`: 用户 hash 不在 validator 中
/// - `TrojanError::ReadCrlf`: CRLF 不匹配
/// - `TrojanError::ReadCommand`: CMD 非法
/// - `TrojanError::ReadAddressPort`: addr/port 解析失败
/// - `TrojanError::HandshakeTimeout`: 整段握手读超时（60s）
/// - `TrojanError::InvalidVersionPrefix`: 首字节非 v1 hex（Go 同位置走 fallback）
pub async fn trojan_server_handshake<S>(
    stream: &mut S,
    validator: &Validator,
    // sm80④：policy Timeouts.Handshake（Go server.go::Process SetReadDeadline）
    handshake_timeout: std::time::Duration,
) -> crate::Result<(Network, Address, u16, MemoryUser)>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin + Send,
{
    // Go `server.go::Process`：SetReadDeadline(Timeouts.Handshake) 限制整段握手
    // 读取；超时按握手失败处理（防静默连接占位，对齐 nginx client_header_timeout
    // 语义，见 features/policy/policy.go:125-133）。sm80④ 起由装配层注入。
    tokio::time::timeout(handshake_timeout, trojan_server_handshake_inner(stream, validator))
        .await
        .map_err(|_| crate::TrojanError::HandshakeTimeout)?
}

/// 从流中读取 SOCKS5 格式 addr+port（先读 ATYP 确定后续长度）。
///
/// v1 / v2 草案握手共用；对应 Go `addrParser.ReadAddressPort`。
async fn read_addr_port_from_stream<S>(stream: &mut S) -> crate::Result<(Address, u16)>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin + Send,
{
    let mut atyp_buf = [0u8; 1];
    stream
        .read_exact(&mut atyp_buf)
        .await
        .map_err(|e| crate::TrojanError::ReadAddressPort(format!("read atyp: {e}")))?;
    let atyp = atyp_buf[0];

    // 根据 ATYP 读取剩余 addr+port 字节
    let (addr, port) = match atyp {
        addr_type::IPV4 => {
            let mut buf = [0u8; 6]; // 4 IP + 2 port
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| crate::TrojanError::ReadAddressPort(format!("read ipv4+port: {e}")))?;
            let mut ip = [0u8; 4];
            ip.copy_from_slice(&buf[0..4]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            (Address::IPv4(std::net::Ipv4Addr::from(ip)), port)
        },
        addr_type::DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await.map_err(|e| {
                crate::TrojanError::ReadAddressPort(format!("read domain len: {e}"))
            })?;
            let len = len_buf[0] as usize;
            let mut buf = vec![0u8; len + 2]; // domain + 2 port
            stream.read_exact(&mut buf).await.map_err(|e| {
                crate::TrojanError::ReadAddressPort(format!("read domain+port: {e}"))
            })?;
            let domain = String::from_utf8(buf[0..len].to_vec())
                .map_err(|_| crate::TrojanError::InvalidRemoteAddress)?;
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            (Address::Domain(domain), port)
        },
        addr_type::IPV6 => {
            let mut buf = [0u8; 18]; // 16 IP + 2 port
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| crate::TrojanError::ReadAddressPort(format!("read ipv6+port: {e}")))?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&buf[0..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            (Address::IPv6(std::net::Ipv6Addr::from(ip)), port)
        },
        _ => {
            return Err(crate::TrojanError::ReadAddressPort(format!("unknown atyp: {atyp:#x}")));
        },
    };
    Ok((addr, port))
}

/// 握手协议本体（无超时；超时由 [`trojan_server_handshake`] 统一包裹）。
async fn trojan_server_handshake_inner<S>(
    stream: &mut S,
    validator: &Validator,
) -> crate::Result<(Network, Address, u16, MemoryUser)>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin + Send,
{
    // 1. 读首字节判协议：v1 hex key 起始（小写 hex）/ 其余拒绝（→ fallback）。 trojan 只有 v1
    //    一种握手形态（Go `proxy/trojan` 无 0x02/md5 分支）。
    let mut first = [0u8; 1];
    stream
        .read_exact(&mut first)
        .await
        .map_err(|e| crate::TrojanError::ReadUserHash(format!("read version: {e}")))?;

    if !crate::protocol::is_v1_hex_prefix(first[0]) {
        return Err(crate::TrojanError::InvalidVersionPrefix(first[0]));
    }

    // 2. v1：首字节即 56 字节 hex key 的第 1 字节，补读剩余 55 字节
    let mut key_buf = [0u8; 56];
    key_buf[0] = first[0];
    stream
        .read_exact(&mut key_buf[1..])
        .await
        .map_err(|e| crate::TrojanError::ReadUserHash(format!("read key: {e}")))?;

    // 3. 校验 key via Validator
    let user = validator.get_by_key(&key_buf).ok_or(crate::TrojanError::UserNotFound)?;

    // 4. 读 CRLF
    let mut crlf = [0u8; 2];
    stream
        .read_exact(&mut crlf)
        .await
        .map_err(|e| crate::TrojanError::ReadCrlf(format!("read header crlf: {e}")))?;
    if crlf != CRLF {
        return Err(crate::TrojanError::ReadCrlf(format!("expected CRLF, got {crlf:?}")));
    }

    // 5. 读 1 字节 CMD
    let mut cmd_buf = [0u8; 1];
    stream
        .read_exact(&mut cmd_buf)
        .await
        .map_err(|e| crate::TrojanError::ReadCommand(format!("read cmd: {e}")))?;
    let network = Network::from_command(cmd_buf[0]);
    // 6. 读 addr+port（SOCKS5 格式，v1/v2 共用）
    let (addr, port) = read_addr_port_from_stream(stream).await?;

    // 7. 读结尾 CRLF
    stream
        .read_exact(&mut crlf)
        .await
        .map_err(|e| crate::TrojanError::ReadCrlf(format!("read tail crlf: {e}")))?;
    if crlf != CRLF {
        return Err(crate::TrojanError::ReadCrlf(format!("expected tail CRLF, got {crlf:?}")));
    }

    Ok((network, addr, port, user))
}

// ============================================================================
// do_fallback: handshake failure redirect
// ============================================================================

/// Replay recorded bytes + pipe remaining stream to fallback destination.
///
/// Corresponds to Go `proxy/trojan/server.go` fallback dial + `io.Copy` bridge.
async fn do_fallback<S>(
    recorder: RecordingStream<S>,
    dest: &str,
    xver: u8,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // PROXY header + 录制首字节回放 + 双向 pipe（xray_transport::fallback 公共实现）
    xray_transport::fallback::fallback_to_dest(
        recorder.inner,
        &recorder.buf,
        dest,
        peer,
        local,
        xver,
    )
    .await
}

// ============================================================================
// serve_trojan
// ============================================================================

/// Trojan inbound entry point (aligns with `xray_core::inbound::serve_mixed`).
///
/// bd hl8q6：`validator` 由装配层构造并共享（用户热更 gRPC 句柄）；用户集合与
/// add 顺序仍由装配层按配置决定，serve 不再自建 validator。
#[allow(clippy::too_many_arguments)] // 与装配层 inbound 参数集一一对应（policy 为 GH #582 新增）
pub async fn serve_trojan(
    ctx: std::sync::Arc<xray_frame::PluginContext>,
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    validator: Arc<Validator>,
    fallbacks: Option<Arc<FallbackPolicy>>,
    tls: Option<Arc<xray_tls::inbound_acceptor::InboundTlsAcceptor>>,
    // sm80④：装配层传 policy_for_level(level).timeout.handshake；测试可传短值。
    handshake_timeout: std::time::Duration,
    // GH #582：policy manager（Go `s.policyManager`）——UDP relay 按**认证用户**
    // level 取 ConnectionIdle（Go server.go:229 `ForLevel(user.Level)`）。
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
) -> std::io::Result<()> {
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;

    SERVER_LOG.info(format!(
        "trojan inbound listening addr={} users={}",
        listener.local_addr()?,
        validator.get_key_count()
    ));

    let local = listener.local_addr()?;
    // tcpSettings.header 伪装头（Go hub.go:85-95 authConfig；TLS 解包后应用）。
    let header = listener.header_auth().cloned();
    loop {
        // finalmask.tcp 在 accept 后立即套上（wire 最外层，TLS 握手在其内）。
        let (stream, peer) = match listener.accept_masked().await {
            Ok(v) => v,
            Err(e) => {
                SERVER_LOG.warn(format!("trojan accept failed error={e}"));
                continue;
            },
        };

        let handler = Arc::clone(&handler);
        let validator = Arc::clone(&validator);
        let fb_policy = fallbacks.clone();
        let tls = tls.clone();
        let header = header.clone();
        // GH #582：policy 每连接克隆（两条分支各自消费）。
        let policy = policy.clone();
        // 每连接任务归 conn 域（ConnScope::child_of(arm)，bd 34nb2）：不占 arm
        // 并发许可；拒发 typed 由 ConnScope 分流件留痕，连接随闭包 drop。
        let _ = ctx.spawn_conn(async move {
            if let Some(acc) = tls {
                match accept_stream_with_timeout(acc.accept(stream), TLS_HANDSHAKE_TIMEOUT).await {
                    Ok(tls_stream) => {
                        // fallback 路由需要 TLS 层 SNI/ALPN（Go：connectionState.ServerName /
                        // NegotiatedProtocol）
                        let name = tls_stream.server_name().unwrap_or("").to_string();
                        let alpn = tls_stream
                            .alpn_protocol()
                            .map(|p| String::from_utf8_lossy(p).into_owned())
                            .unwrap_or_default();
                        // bd 2bw8f：读批窗口随 TLS 后端（rustls 64K / btls 16K）。
                        let readbuf = tls_stream.readbuf_size();
                        // Go hub.go:106-113：TLS 解包后 authConfig.Server（recorder 在其内，
                        // 只见解伪装后的字节——对齐 Go transport 层先解、proxy 后读）。
                        let recorder = RecordingStream {
                            inner: xray_transport::headers::conn::maybe_wrap_server(
                                tls_stream,
                                header.as_deref(),
                            ),
                            buf: Vec::with_capacity(256),
                        };
                        handle_trojan_connection(
                            recorder,
                            validator,
                            handler,
                            fb_policy,
                            peer,
                            local,
                            name,
                            alpn,
                            handshake_timeout,
                            readbuf,
                            policy,
                        )
                        .await;
                    },
                    // 半开连接在窗尾被清：预期丢弃走 debug（R-1，audit 2026-11-15）。
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        SERVER_LOG.debug(format!(
                            "trojan TLS handshake timeout after {TLS_HANDSHAKE_TIMEOUT:?}, \
                         closing silent connection peer={peer}"
                        ))
                    },
                    Err(e) => SERVER_LOG.warn(format!("trojan TLS accept failed error={e}")),
                }
            } else {
                let recorder = RecordingStream {
                    inner: xray_transport::headers::conn::maybe_wrap_server(
                        stream,
                        header.as_deref(),
                    ),
                    buf: Vec::with_capacity(256),
                };
                handle_trojan_connection(
                    recorder,
                    validator,
                    handler,
                    fb_policy,
                    peer,
                    local,
                    String::new(),
                    String::new(),
                    handshake_timeout,
                    0,
                    policy,
                )
                .await;
            }
        });
    }
}

/// 处理单个已解包 Trojan 连接（transport listener 路径）。
///
/// 与 [`serve_trojan`] 每 conn 逻辑相同，但连接来自 transport 层
/// （ws/grpc/kcp 解包后），TLS 已在 transport hub 内终结——`tls_name`/
/// `tls_alpn` 传空（Go：非 `*tls.Conn` 同为空）。
#[allow(clippy::too_many_arguments)] // 与 serve_trojan 装配参数集一一对应
pub async fn serve_trojan_conn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    validator: Arc<Validator>,
    handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
    fb_policy: Option<Arc<FallbackPolicy>>,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    tls_name: String,
    tls_alpn: String,
    // sm80④：policy Timeouts.Handshake
    handshake_timeout: std::time::Duration,
    // GH #582：同 serve_trojan——UDP relay 按认证用户 level 取 ConnectionIdle。
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    // 入站 TLS 读批窗口（bd 7prg4）：reality 分支传 `RealityTlsStream::readbuf_size()`
    // （rustls 64K / btls 16K，对齐 serve_reality_vless）；transport/UDS 分支
    // TLS 已由 transport 层终结（读批由 transport hub 决定）⇒ 0 = 池化 8KiB。
    readbuf: usize,
) {
    let recorder = RecordingStream { inner: stream, buf: Vec::with_capacity(256) };
    handle_trojan_connection(
        recorder,
        validator,
        handler,
        fb_policy,
        peer,
        local,
        tls_name,
        tls_alpn,
        handshake_timeout,
        readbuf,
        policy,
    )
    .await;
}

/// 处理单个 Trojan 连接：handshake → dispatch / fallback。
#[allow(clippy::too_many_arguments)] // handshake+fallback 装配参数集
async fn handle_trojan_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut recorder: RecordingStream<S>,
    validator: Arc<Validator>,
    handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
    fb_policy: Option<Arc<FallbackPolicy>>,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    tls_name: String,
    tls_alpn: String,
    handshake_timeout: std::time::Duration,
    // 入站 TLS 读批窗口（bd 2bw8f）：16KiB record 一批交付；0 = 池化 8KiB。
    readbuf: usize,
    // GH #582：policy manager（UDP relay 按认证用户 level 取 ConnectionIdle）。
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
) {
    match trojan_server_handshake(&mut recorder, &validator, handshake_timeout).await {
        Ok((network, addr, port, user)) => {
            // 用户删除关在途连接（Go 760df396：ctx 派生自 account.Ctx）：令牌
            // 随连接全程观察，取消即 drop 本连接处理 future（UDP/TCP 同口）。
            let user_cancel = user.account.cancel.token();
            if user_cancel.is_cancelled() {
                return;
            }
            let fut = async {
                if matches!(network, Network::Udp) {
                    SERVER_LOG
                        .debug(format!("trojan UDP relay start peer={peer} user={}", user.email));
                    // GH #582：认证后的 access 上下文随 UDP relay 下传（此前只有 TCP
                    // 路径携带）——Go server.go:226-232：inbound.Name/Source/User 进
                    // ctx，access msg `From: inbound.Source / Email: user.Email`。
                    let access = xray_app_dispatcher::AccessContext {
                        from: peer.to_string(),
                        email: user.email.clone(),
                        level: user.level,
                        inbound_name: "trojan".to_string(),
                        user_cancel: Some(user_cancel.clone()),
                        ..Default::default()
                    };
                    let idle = udp_idle_for_level(&policy, user.level);
                    handle_trojan_udp_relay(recorder.inner, handler, access, idle).await;
                    return;
                }
                let dest = Destination::new(addr, Port::new(port), CommonNetwork::TCP);
                let (read_half, write_half) = tokio::io::split(recorder.inner);
                let link = Link::new(
                    // bd 2bw8f：按入站 TLS 报告容量建读器（0 = 池化 8KiB 不变）。
                    new_reader_with_capacity(read_half, readbuf),
                    new_writer(write_half),
                );
                SERVER_LOG.debug(format!(
                    "trojan dispatching peer={peer} user={} dest={dest}",
                    user.email
                ));
                // per-user stats（Go trojan/inbound 认证后 ctx 带 user 语义）：
                // from=客户端源地址，email/level=认证用户。
                let access = xray_app_dispatcher::AccessContext {
                    from: peer.to_string(),
                    email: user.email.clone(),
                    level: user.level,
                    user_cancel: Some(user_cancel.clone()),
                    ..Default::default()
                };
                let _ = handler.dispatch_with_access(&dest, link, access).await;
            };
            let _ = user_cancel.run_until_cancelled(fut).await;
        },
        Err(e) => {
            SERVER_LOG.warn(format!("trojan handshake failed peer={peer} error={e}"));
            if let Some(fb_policy) = &fb_policy {
                let path = xray_transport::fallback::extract_path_from_first_bytes(&recorder.buf)
                    .unwrap_or("");
                if let Some(fb) = fb_policy.decide(&tls_name, &tls_alpn, path) {
                    SERVER_LOG.info(format!(
                        "trojan fallback peer={peer} dest={} xver={} name={tls_name} \
                         alpn={tls_alpn} path={path}",
                        fb.dest, fb.xver
                    ));
                    if let Err(e) = do_fallback(recorder, &fb.dest, fb.xver, peer, local).await {
                        SERVER_LOG.warn(format!("fallback failed peer={peer} error={e}"));
                    }
                }
            }
        },
    }
}
// ============================================================================
// UDP relay（UDP-over-TCP，经中央 dispatcher）
// ============================================================================

/// Trojan 入站 UDP relay（UDP-over-TCP），对应 Go `proxy/trojan/server.go::handleUDPPayload`。
///
/// 客户端握手后 TCP 流承载连续的 UDP 帧 `[addr+port][2B len][CRLF][payload]`。
/// 所有数据报经 [`UdpDispatchSession`] 走 dispatcher routing（域名目标原样
/// 交给 outbound 解析，freedom 会解析），不再 raw socket 直连：
/// - TCP 读分支：`parse_udp_packet_stream` 拆帧 → `Destination::udp` → `send_packet`
/// - dispatch 读分支：`recv_packet` → `write_udp_packet` 编码 → 回写客户端流
async fn handle_trojan_udp_relay<S>(
    stream: S,
    handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
    // GH #582：认证后的 access 上下文（from/email/level/inbound_name）——首包
    // establish 前装填，随 dispatch link 下传 dispatcher。
    access: xray_app_dispatcher::AccessContext,
    // Go server.go:250 `CancelAfterInactivity(ConnectionIdle)`。
    idle: std::time::Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let log = &*SERVER_LOG;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let mut session = xray_app_dispatcher::UdpDispatchSession::new(handler).with_access(access);
    let mut buf: Vec<u8> = Vec::with_capacity(16_384);
    let mut chunk = [0u8; 8192];
    // GH #455：响应帧 scratch 按会话复用（relay 循环顺序处理，单所有者）——
    // 每包一次 `Vec::with_capacity` 已删；离群大包写完后按保留策略回收。
    let mut response = Vec::new();
    // GH #582：单窗双向空闲超时（Go handleUDPPayload：请求报文被接受
    // `timer.Update()` / 响应包成功写出 `timer.Update()`，超时 cancel 会话）。
    // W4 面 3：取时统一走 Budget::tokio()（与 socks udp associate 同款）。
    let mut idle_deadline = Budget::tokio().deadline(idle);

    loop {
        tokio::select! {
            _ = xray_frame::deadline::timeout(
                std::future::pending::<()>(),
                idle_deadline.remaining(),
            ) => {
                log.debug(format!("trojan udp relay idle timeout ({idle:?})"));
                break;
            }
            r = read_half.read(&mut chunk) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
                let mut consumed = 0usize;
                let mut fatal = false;
                loop {
                    match parse_udp_packet_stream(&buf[consumed..]) {
                        Ok(Some((addr, port, payload, used))) => {
                            consumed += used;
                            // 被接受的请求报文续期（Go `timer.Update()`，只在
                            // 成功读到报文时；不完整帧/解析失败不续）。
                            idle_deadline = Budget::tokio().deadline(idle);
                            let dest = Destination::new(addr, Port::new(port), CommonNetwork::UDP);
                            if let Err(e) = session.send_packet(&dest, payload).await {
                                log.warn(format!(
                                    "trojan udp send_packet failed error={e} dest={dest}"
                                ));
                            }
                        }
                        Ok(None) => break, // 数据不足，继续读
                        Err(e) => {
                            log.warn(format!("trojan udp parse fatal, aborting relay error={e}"));
                            fatal = true;
                            break;
                        }
                    }
                }
                if consumed > 0 {
                    buf.drain(..consumed);
                }
                if fatal {
                    break;
                }
            }
            r = session.recv_packet() => {
                match r {
                    Ok(Some((source, payload))) => {
                        if write_udp_packet(
                            &mut response,
                            source.address(),
                            source.port().value(),
                            &payload,
                        )
                        .is_err()
                        {
                            break;
                        }
                        if write_half.write_all(&response).await.is_err() {
                            break;
                        }
                        // 写完整帧后清空复用；容量超出本帧 4×（离群大包）才回收。
                        let used = response.len();
                        xray_app_dispatcher::udp_session::recycle_frame_buf(&mut response, used);
                        // 响应包成功送达客户端续期（Go `timer.Update()`）。
                        idle_deadline = Budget::tokio().deadline(idle);
                    }
                    Ok(None) | Err(_) => break, // outbound 关闭 / 错误
                }
            }
        }
    }
}

/// GH #582：UDP relay 空闲时限（Go server.go:229
/// `s.policyManager.ForLevel(user.Level).Timeouts.ConnectionIdle`）——按
/// **认证用户** level 查档；无 policy manager 回退 SessionDefault（300s）。
fn udp_idle_for_level(
    policy: &Option<Arc<dyn xray_features::policy::PolicyManager>>,
    level: u32,
) -> std::time::Duration {
    policy
        .as_ref()
        .map(|pm| pm.policy_for_level(level).timeout.connection_idle)
        .unwrap_or(xray_features::policy::TimeoutPolicy::default().connection_idle)
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };
    use xray_app_dispatcher::{
        DispatchHandler,
        default::{DialBridge, SimpleOhm},
    };
    use xray_common::net::address::Address;
    use xray_proxy_freedom::{FreedomDispatchBridge, make_freedom_dial_fn};

    use super::*;
    use crate::{
        config::{MemoryAccount, hex_sha224},
        protocol::{COMMAND_TCP, Network as TrojanNetwork, write_request_header},
    };

    fn make_validator_with_user(password: &str) -> Arc<Validator> {
        let validator = Arc::new(Validator::new());
        let account = MemoryAccount::new(password.to_string());
        let user = MemoryUser::new("user@example.com", 0, account);
        validator.add(user).unwrap();
        validator
    }

    #[tokio::test]
    async fn handshake_valid_user_ipv4_succeeds() {
        let validator = make_validator_with_user("password");
        let server = TrojanServer::new("test", validator.clone());
        server.start().await.unwrap();

        // 客户端构造完整 Trojan header
        let key = hex_sha224("password");
        let mut header = Vec::new();
        header.extend_from_slice(&key); // 56 字节 hex
        header.extend_from_slice(&CRLF);
        header.push(COMMAND_TCP);
        header.push(addr_type::IPV4);
        header.extend_from_slice(&[127, 0, 0, 1]); // 127.0.0.1
        header.extend_from_slice(&80u16.to_be_bytes());
        header.extend_from_slice(&CRLF);

        // 连接并发送 header
        // 注意：TrojanServer start 绑定到随机端口，但我们不知道具体端口
        // 直接测试 trojan_server_handshake 函数
        let mut buf = header.clone();
        buf.extend_from_slice(b"payload data");
        let mut cursor = std::io::Cursor::new(buf);
        let result = trojan_server_handshake(
            &mut cursor,
            &validator,
            xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await;
        assert!(result.is_ok());
        let (network, addr, port, user) = result.unwrap();
        assert_eq!(network, Network::Tcp);
        match addr {
            Address::IPv4(v4) => assert_eq!(v4.octets(), [127, 0, 0, 1]),
            _ => panic!("expected IPv4"),
        }
        assert_eq!(port, 80);
        assert_eq!(user.email, "user@example.com");

        server.close().await.unwrap();
    }

    #[tokio::test]
    async fn handshake_invalid_user_fails() {
        let validator = make_validator_with_user("password");
        let bad_key = hex_sha224("wrong-password");
        let mut header = Vec::new();
        header.extend_from_slice(&bad_key);
        header.extend_from_slice(&CRLF);
        header.push(COMMAND_TCP);
        header.push(addr_type::IPV4);
        header.extend_from_slice(&[127, 0, 0, 1]);
        header.extend_from_slice(&80u16.to_be_bytes());
        header.extend_from_slice(&CRLF);

        let mut cursor = std::io::Cursor::new(header);
        let result = trojan_server_handshake(
            &mut cursor,
            &validator,
            xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await;
        assert!(result.is_err());
    }

    /// 静默客户端（握手半途不发数据）→ 整段握手读 60s 超时终止
    /// （Go SessionDefault().Timeouts.Handshake=60s；start_paused 自动推进挂钟）。
    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test(start_paused = true)]
    async fn handshake_read_timeout_terminates() {
        let validator = make_validator_with_user("password");
        // client 端存活但不写任何字节 → read_exact 永等 → 60s deadline 触发
        let (_silent_client, mut server) = tokio::io::duplex(64);

        let started = std::time::Instant::now();
        let result = trojan_server_handshake(
            &mut server,
            &validator,
            xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await;
        assert!(
            matches!(result, Err(crate::TrojanError::HandshakeTimeout)),
            "silent client must hit handshake timeout, got {result:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "paused clock must auto-advance past the 60s deadline"
        );
    }

    #[tokio::test]
    async fn handshake_valid_user_domain_succeeds() {
        let validator = make_validator_with_user("password");
        let key = hex_sha224("password");
        let mut header = Vec::new();
        header.extend_from_slice(&key);
        header.extend_from_slice(&CRLF);
        header.push(COMMAND_TCP);
        header.push(addr_type::DOMAIN);
        let domain = b"example.com";
        header.push(domain.len() as u8);
        header.extend_from_slice(domain);
        header.extend_from_slice(&443u16.to_be_bytes());
        header.extend_from_slice(&CRLF);

        let mut cursor = std::io::Cursor::new(header);
        let result = trojan_server_handshake(
            &mut cursor,
            &validator,
            xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await;
        assert!(result.is_ok());
        let (_, addr, port, _) = result.unwrap();
        match addr {
            Address::Domain(d) => assert_eq!(d, "example.com"),
            _ => panic!("expected Domain"),
        }
        assert_eq!(port, 443);
    }

    #[tokio::test]
    async fn handshake_valid_user_ipv6_succeeds() {
        let validator = make_validator_with_user("password");
        let key = hex_sha224("password");
        let mut header = Vec::new();
        header.extend_from_slice(&key);
        header.extend_from_slice(&CRLF);
        header.push(COMMAND_TCP);
        header.push(addr_type::IPV6);
        let v6 = std::net::Ipv6Addr::LOCALHOST;
        header.extend_from_slice(&v6.octets());
        header.extend_from_slice(&443u16.to_be_bytes());
        header.extend_from_slice(&CRLF);

        let mut cursor = std::io::Cursor::new(header);
        let result = trojan_server_handshake(
            &mut cursor,
            &validator,
            xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await;
        assert!(result.is_ok());
        let (_, addr, _, _) = result.unwrap();
        match addr {
            Address::IPv6(v6) => assert_eq!(v6, std::net::Ipv6Addr::LOCALHOST),
            _ => panic!("expected IPv6"),
        }
    }

    #[tokio::test]
    async fn handshake_truncated_key_fails() {
        let validator = make_validator_with_user("password");
        // 只提供 10 字节（不够 56）
        let short = vec![0u8; 10];
        let mut cursor = std::io::Cursor::new(short);
        let result = trojan_server_handshake(
            &mut cursor,
            &validator,
            xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn handshake_truncated_header_after_valid_key_fails() {
        let validator = make_validator_with_user("password");
        let key = hex_sha224("password");
        let mut header = Vec::new();
        header.extend_from_slice(&key);
        // 缺少 CRLF + CMD + addr
        let mut cursor = std::io::Cursor::new(header);
        let result = trojan_server_handshake(
            &mut cursor,
            &validator,
            xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn handshake_invalid_crlf_after_key_fails() {
        let validator = make_validator_with_user("password");
        let key = hex_sha224("password");
        let mut header = Vec::new();
        header.extend_from_slice(&key);
        header.extend_from_slice(b"XX"); // 不是 CRLF
        let mut cursor = std::io::Cursor::new(header);
        let result = trojan_server_handshake(
            &mut cursor,
            &validator,
            xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn handshake_unknown_atyp_fails() {
        let validator = make_validator_with_user("password");
        let key = hex_sha224("password");
        let mut header = Vec::new();
        header.extend_from_slice(&key);
        header.extend_from_slice(&CRLF);
        header.push(COMMAND_TCP);
        header.push(0x05); // 未知 ATYP
        let mut cursor = std::io::Cursor::new(header);
        let result = trojan_server_handshake(
            &mut cursor,
            &validator,
            xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn start_close_releases_listener_port() {
        // 回归测试 68n: close 后 accept loop abort，端口释放
        let validator = make_validator_with_user("password");
        let server = TrojanServer::new("test-close", validator);
        server.start().await.unwrap();
        let port = server
            .slot
            .lock()
            .await
            .as_ref()
            .and_then(|(l, _)| l.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);
        assert!(port > 0, "server should bind to a port");

        server.close().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let addr = format!("127.0.0.1:{port}");
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(1), TcpStream::connect(&addr))
                .await;
        if let Ok(Ok(_)) = result {
            panic!("listener should be closed after close()");
        }
    }

    /// 端到端：trojan client → trojan inbound (serve_trojan) → freedom outbound → echo server。
    ///
    /// 与 socks5 e2e 同模式：验证 accept → handshake → dispatch → echo 回环。
    #[tokio::test]
    async fn serve_trojan_dispatches_to_echo_via_freedom() {
        // 1. 起 echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        xray_common::testing::spawn(
            "serve-trojan-dispatches-to-echo-via-freedom-accept",
            async move {
                let (mut sock, _) = echo_listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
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
            },
        );

        // 2. 配置 dispatcher：freedom outbound → SimpleOhm default
        let ohm = Arc::new(SimpleOhm::new());
        let dial_fn = make_freedom_dial_fn();
        let bridge = Arc::new(DialBridge::new("freedom", dial_fn)) as Arc<dyn DispatchHandler>;
        ohm.set_default(bridge);

        // 3. 构造用户表：password → MemoryUser → 共享 validator（bd hl8q6 形态）
        let account = MemoryAccount::new("password");
        let user = MemoryUser::new("echo-test@example.com", 0, account.clone());
        let validator = Arc::new(Validator::new());
        validator.add(user).unwrap();

        // 4. 起 trojan inbound
        let trojan_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let trojan_addr = trojan_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        xray_common::testing::spawn("serve-trojan-dispatches-to-echo-via-freedom", async move {
            let _ = serve_trojan(
                std::sync::Arc::new(xray_frame::PluginContext::for_plugin("trojan")),
                trojan_listener,
                ohm_clone,
                validator,
                None,
                None,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
                // 测试无 policy 配置：UDP idle 走 SessionDefault 兜底。
                None,
            )
            .await;
        });

        // 5. trojan client：构造 header + payload
        let mut client = TcpStream::connect(trojan_addr).await.unwrap();
        let dest_addr = Address::IPv4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        let mut header = Vec::new();
        write_request_header(
            &mut header,
            &account,
            TrojanNetwork::Tcp,
            &dest_addr,
            echo_addr.port(),
        )
        .unwrap();
        let payload = b"hello trojan proxy!";
        header.extend_from_slice(payload);
        client.write_all(&header).await.unwrap();

        // 6. 读 echo（跳过可能的 0 字节，读到 payload 长度）
        let mut got = vec![0u8; payload.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "should receive echo through trojan proxy");
    }

    /// 计数装饰器：证明 UDP 帧经 DispatchHandler 走 routing 而非 raw socket 直连。
    #[derive(Debug)]
    struct CountingDispatch {
        inner: Arc<dyn DispatchHandler>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl DispatchHandler for CountingDispatch {
        fn tag(&self) -> &str {
            "counting-freedom"
        }

        fn dispatch(
            &self,
            dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let inner = Arc::clone(&self.inner);
            let calls = Arc::clone(&self.calls);
            let dest = dest.clone();
            Box::pin(async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                inner.dispatch(&dest, link).await;
            })
        }
    }

    /// 端到端：trojan UDP relay → 中央 dispatcher → freedom → UDP echo server。
    ///
    /// 验证 bd b2e：UDP 帧不再 raw socket 直连，而是经 `DispatchHandler`
    /// 走 routing（calls 计数断言 dispatch link 真实建立）。
    #[tokio::test]
    async fn serve_trojan_udp_relay_dispatches_via_freedom() {
        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        xray_common::testing::spawn(
            "serve-trojan-udp-relay-dispatches-via-freedom-echo",
            async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, src)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], src).await;
                }
            },
        );

        // 2. dispatcher：freedom（TCP+UDP dispatch）外裹计数器
        let ohm = Arc::new(SimpleOhm::new());
        let freedom = Arc::new(FreedomDispatchBridge::from_bridge(
            std::sync::Arc::new(xray_frame::PluginContext::for_plugin("freedom")),
            Arc::new(DialBridge::new("freedom", make_freedom_dial_fn())),
        ));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counting = Arc::new(CountingDispatch { inner: freedom, calls: Arc::clone(&calls) })
            as Arc<dyn DispatchHandler>;
        ohm.set_default(counting);

        // 3. trojan inbound（共享 validator，bd hl8q6 形态）
        let account = MemoryAccount::new("password");
        let user = MemoryUser::new("udp-test@example.com", 0, account.clone());
        let validator = Arc::new(Validator::new());
        validator.add(user).unwrap();
        let trojan_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let trojan_addr = trojan_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        xray_common::testing::spawn("serve-trojan-udp-relay-dispatches-via-freedom", async move {
            let _ = serve_trojan(
                std::sync::Arc::new(xray_frame::PluginContext::for_plugin("trojan")),
                trojan_listener,
                ohm_clone,
                validator,
                None,
                None,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
                // 测试无 policy 配置：UDP idle 走 SessionDefault 兜底。
                None,
            )
            .await;
        });

        // 4. client：UDP 模式 header + 一帧指向 echo server
        let mut client = TcpStream::connect(trojan_addr).await.unwrap();
        let dest_addr = Address::IPv4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        let mut req = Vec::new();
        write_request_header(&mut req, &account, TrojanNetwork::Udp, &dest_addr, echo_addr.port())
            .unwrap();
        let payload = b"udp via dispatch";
        write_udp_packet(&mut req, &dest_addr, echo_addr.port(), payload).unwrap();
        client.write_all(&req).await.unwrap();

        // 5. 读回包帧（echo 经 freedom XUDP 回来）
        let (raddr, rport, rpayload) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    if let Ok(Some((a, p, pl, _))) = crate::protocol::parse_udp_packet_stream(&buf)
                    {
                        return (a, p, pl.to_vec());
                    }
                    let n = client.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "client stream closed before udp response");
                    buf.extend_from_slice(&chunk[..n]);
                }
            })
            .await
            .expect("udp response within 5s");

        assert_eq!(rpayload, payload);
        assert_eq!(raddr, dest_addr);
        assert_eq!(rport, echo_addr.port());
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "udp relay must go through dispatcher"
        );
    }
    // ========================================================================
    // 非法版本前缀
    // ========================================================================

    /// 非法版本前缀（非 v1 hex，含已删除的 v2 草案 `0x02`）→ InvalidVersionPrefix
    /// 拒绝（Go 同位置 hex 解码失败 → fallback）。
    #[tokio::test]
    async fn handshake_invalid_version_prefix_rejected() {
        let validator = make_validator_with_user("password");
        for first in [0x00u8, 0x01, 0x02, 0x03, 0x07, 0x20, 0xFF, b'g', b'G'] {
            let mut header = vec![first];
            header.extend_from_slice(&[1, 127, 0, 0, 1, 0, 80]);
            let mut cursor = std::io::Cursor::new(header);
            let result = trojan_server_handshake(
                &mut cursor,
                &validator,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await;
            assert!(
                matches!(result, Err(crate::TrojanError::InvalidVersionPrefix(_))),
                "prefix {first:#04x} must be rejected as invalid version"
            );
        }
    }

    /// R-1 回归（audit 2026-11-15）：半开连接（TCP 建连后不发 ClientHello）在
    /// `TLS_HANDSHAKE_TIMEOUT` 窗尾被清（改前 `acc.accept` 裸等 = 任务 + fd 永久占用）。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn trojan_tls_handshake_half_open_peer_is_closed_within_window() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap();
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap(),
            )
            .unwrap();
        let acceptor = Arc::new(xray_tls::inbound_acceptor::InboundTlsAcceptor::Rustls(
            Arc::new(server_config).into(),
        ));

        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("trojan-tls-half-open-serve", async move {
            let _ = serve_trojan(
                Arc::new(xray_frame::PluginContext::for_plugin("trojan")),
                listener,
                ohm,
                make_validator_with_user("password"),
                None,
                Some(acceptor),
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
                // 测试无 policy 配置：UDP idle 走 SessionDefault 兜底。
                None,
            )
            .await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let started = std::time::Instant::now();
        let mut probe = [0u8; 1];
        let read = tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT + std::time::Duration::from_secs(5),
            async { client.read(&mut probe).await },
        )
        .await
        .expect("半开连接必须在窗尾被清（改前 = 无界等待）");
        let elapsed = started.elapsed();
        assert!(matches!(read, Ok(0) | Err(_)), "窗尾必须关闭连接: {read:?}");
        assert!(
            elapsed >= TLS_HANDSHAKE_TIMEOUT - std::time::Duration::from_millis(500),
            "窗未生效（清得太早，改前无界等待形态）: {elapsed:?}"
        );
    }

    /// bd 2bw8f：入站泵按 TLS 层报告的读批窗口建读器——握手后余量一批交付；
    /// 缺省 0 仍是池化 8KiB（同余量劈两批）。
    ///
    /// 负向对照：把 `handle_trojan_connection` 的 `readbuf` 传 0（= 改回
    /// `new_reader`）第一条断言必红（8192 ≠ 16384）。
    #[tokio::test]
    async fn inbound_tls_readbuf_size_sets_first_batch() {
        /// 记录下发给 outbound 的**首批**字节数（一批 = 一次 poll_read 的产物）。
        #[derive(Debug)]
        struct FirstBatch(Arc<std::sync::atomic::AtomicUsize>);

        impl DispatchHandler for FirstBatch {
            fn tag(&self) -> &str {
                "first-batch"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                mut link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                let slot = Arc::clone(&self.0);
                Box::pin(async move {
                    let mb = link.reader.read_multi_buffer().await.expect("读首批");
                    slot.store(mb.len(), std::sync::atomic::Ordering::SeqCst);
                })
            }
        }

        /// 握手后余量 16KiB（= 一条 TLS record）：窗口 ≥ 16KiB ⇒ 一批交付。
        async fn first_batch(readbuf: usize) -> usize {
            const RECORD: usize = 16 * 1024;
            let slot = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let handler: Arc<dyn DispatchHandler> = Arc::new(FirstBatch(Arc::clone(&slot)));
            let (mut client, server_io) = tokio::io::duplex(RECORD * 8);
            let mut req = Vec::new();
            write_request_header(
                &mut req,
                &MemoryAccount::new("password"),
                TrojanNetwork::Tcp,
                &Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
                443,
            )
            .unwrap();
            req.extend(std::iter::repeat_n(0x5Au8, RECORD));
            client.write_all(&req).await.unwrap();

            handle_trojan_connection(
                RecordingStream { inner: server_io, buf: Vec::with_capacity(256) },
                make_validator_with_user("password"),
                handler,
                None,
                "127.0.0.1:12345".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
                String::new(),
                String::new(),
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
                readbuf,
                None,
            )
            .await;
            drop(client);
            slot.load(std::sync::atomic::Ordering::SeqCst)
        }

        assert_eq!(
            first_batch(64 * 1024).await,
            16 * 1024,
            "64KiB 窗口下 16KiB record 必须一批交付（回退 8KiB 则 8192）"
        );
        assert_eq!(first_batch(0).await, 8 * 1024, "缺省 0 必须保持池化 8KiB 批粒度");
    }

    // ========================================================================
    // GH #582：UDP relay 认证上下文 + ConnectionIdle
    // ========================================================================

    /// 测试桩 policy manager：level → 自定义 ConnectionIdle（其余 SessionDefault）。
    struct LevelIdlePolicy {
        /// level 7 的 ConnectionIdle（测试观测档）。
        level7_idle: std::time::Duration,
    }

    impl std::fmt::Debug for LevelIdlePolicy {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("LevelIdlePolicy")
        }
    }

    impl xray_features::policy::PolicyManager for LevelIdlePolicy {
        fn policy_for_level(&self, level: u32) -> xray_features::policy::Policy {
            let mut p = xray_features::policy::Policy::default();
            if level == 7 {
                p.timeout.connection_idle = self.level7_idle;
            }
            p
        }

        fn for_system(&self) -> xray_features::policy::SystemStats {
            xray_features::policy::SystemStats::default()
        }
    }

    /// GH #582 回归 2：ConnectionIdle 按**认证用户** level 查档（Go
    /// server.go:229 `ForLevel(user.Level)`）；无 manager 回退 SessionDefault。
    #[test]
    fn udp_idle_for_level_resolves_per_user_level() {
        let pm: Option<Arc<dyn xray_features::policy::PolicyManager>> =
            Some(Arc::new(LevelIdlePolicy { level7_idle: std::time::Duration::from_secs(9) }));
        assert_eq!(
            udp_idle_for_level(&pm, 7),
            std::time::Duration::from_secs(9),
            "level 7 必须取到该档的 ConnectionIdle"
        );
        assert_eq!(
            udp_idle_for_level(&pm, 0),
            xray_features::policy::TimeoutPolicy::default().connection_idle,
            "未配置档回退 SessionDefault"
        );
        assert_eq!(
            udp_idle_for_level(&None, 7),
            xray_features::policy::TimeoutPolicy::default().connection_idle,
            "无 policy manager 回退 SessionDefault"
        );
    }

    /// 捕获 dispatch_with_access 的 AccessContext（GH #582 回归 1）。
    #[derive(Debug)]
    struct AccessCapture {
        seen: parking_lot::Mutex<Option<xray_app_dispatcher::AccessContext>>,
    }

    impl DispatchHandler for AccessCapture {
        fn tag(&self) -> &str {
            "access-capture"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            // 旧路径不得再被 trojan UDP 走：漏 access 即测试红。
            Box::pin(async move {
                panic!("trojan udp relay must dispatch via dispatch_with_access");
            })
        }

        fn dispatch_with_access(
            &self,
            _dest: &Destination,
            _link: Link,
            access: xray_app_dispatcher::AccessContext,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            *self.seen.lock() = Some(access);
            Box::pin(std::future::pending())
        }
    }

    /// GH #455：入站响应帧 scratch 按会话复用——混合尺寸连续回写逐帧精确、
    /// 不串前一帧残留（改前每包新建 Vec 亦应通过；本测试锁复用后的语义）。
    #[tokio::test]
    async fn trojan_udp_relay_reuses_response_buffer_across_mixed_sizes() {
        /// 收齐首条完整请求帧后一次性回 3 包（小/近 MTU/中），随后保持 link。
        #[derive(Debug)]
        struct FixedResponder;

        impl DispatchHandler for FixedResponder {
            fn tag(&self) -> &str {
                "fixed-responder"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                mut link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async move {
                    use xray_buf::io::{Reader, Writer};
                    // 请求帧头与载荷分两次写（session.send_packet），需跨读累积到整帧。
                    let mut accum = Vec::new();
                    while complete_frame_len(&accum).is_none() {
                        let mb = match link.reader.read_multi_buffer().await {
                            Ok(mb) => mb,
                            Err(_) => return,
                        };
                        if mb.is_empty() {
                            continue;
                        }
                        accum.extend_from_slice(&mb.to_vec());
                    }
                    let big = vec![0x42u8; 1200];
                    let mut out = xray_buf::multi::MultiBuffer::new();
                    for payload in [b"a".as_slice(), &big[..], b"tail".as_slice()] {
                        out.merge_bytes(&xudp_data_frame(payload));
                    }
                    let _ = link.writer.write_multi_buffer(out).await;
                    std::future::pending::<()>().await;
                })
            }
        }

        /// XUDP 数据帧（trojan crate 不依赖 xray-xudp，按线格式手拼）：
        /// `[2B meta_len][meta][2B data_len][payload]`，meta 目标 = 请求头目标。
        fn xudp_data_frame(payload: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&0u16.to_be_bytes()); // session id
            body.push(2); // status = Keep（非首帧）
            body.push(1); // opt = Data
            body.push(2); // network = UDP
            body.extend_from_slice(&53u16.to_be_bytes()); // port
            body.push(1); // atyp = IPv4
            body.extend_from_slice(&[1, 2, 3, 4]);
            body.extend_from_slice(&[3u8; 8]); // GlobalID
            let mut f = Vec::new();
            f.extend_from_slice(&(body.len() as u16).to_be_bytes());
            f.extend_from_slice(&body);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            f.extend_from_slice(payload);
            f
        }

        /// 缓冲里第一条完整 XUDP 帧的总长（数据不足返回 None）。
        fn complete_frame_len(buf: &[u8]) -> Option<usize> {
            if buf.len() < 2 {
                return None;
            }
            let meta_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            let data_off = 2 + meta_len;
            if buf.len() < data_off + 2 {
                return None;
            }
            let data_len = u16::from_be_bytes([buf[data_off], buf[data_off + 1]]) as usize;
            Some(data_off + 2 + data_len)
        }

        let (mut client, server_io) = tokio::io::duplex(65_536);
        let handler: Arc<dyn DispatchHandler> = Arc::new(FixedResponder);
        let access = xray_app_dispatcher::AccessContext {
            from: "127.0.0.1:3".to_string(),
            email: "mix@example.com".to_string(),
            level: 0,
            inbound_name: "trojan".to_string(),
            ..Default::default()
        };
        xray_common::testing::spawn("trojan-udp-mixed-sizes", async move {
            handle_trojan_udp_relay(server_io, handler, access, std::time::Duration::from_secs(30))
                .await;
        });

        let mut req = Vec::new();
        write_udp_packet(&mut req, &Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)), 53, b"q")
            .unwrap();
        client.write_all(&req).await.unwrap();

        let mut got = Vec::new();
        let mut chunk = [0u8; 4096];
        let deadline = std::time::Duration::from_secs(5);
        let payloads = tokio::time::timeout(deadline, async {
            let mut consumed = 0usize;
            let mut payloads: Vec<Vec<u8>> = Vec::new();
            while payloads.len() < 3 {
                match parse_udp_packet_stream(&got[consumed..]) {
                    Ok(Some((_addr, _port, payload, used))) => {
                        consumed += used;
                        payloads.push(payload.to_vec());
                    },
                    Ok(None) => {
                        let n = client.read(&mut chunk).await.expect("client read");
                        assert!(n > 0, "client stream closed before 3 responses");
                        got.extend_from_slice(&chunk[..n]);
                    },
                    Err(e) => panic!("wire 帧解析失败: {e}"),
                }
            }
            payloads
        })
        .await
        .expect("3 个响应帧未在 5s 内送达");

        assert_eq!(payloads[0], b"a");
        assert_eq!(payloads[1], vec![0x42u8; 1200], "中包载荷必须逐字节精确（残帧会串尾）");
        assert_eq!(payloads[2], b"tail");
    }

    /// GH #582 回归 1：认证用户的 email/level/源地址/inbound 名随 UDP dispatch
    /// 下传（此前 TCP 路径专有）。
    #[tokio::test]
    async fn serve_trojan_udp_carries_authenticated_access() {
        let ohm = Arc::new(SimpleOhm::new());
        let capture = Arc::new(AccessCapture { seen: parking_lot::Mutex::new(None) });
        ohm.set_default(capture.clone() as Arc<dyn DispatchHandler>);

        let account = MemoryAccount::new("password");
        let user = MemoryUser::new("udp-ctx@example.com", 7, account.clone());
        let validator = Arc::new(Validator::new());
        validator.add(user).unwrap();

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let trojan_addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("trojan-udp-auth-access-ctx", async move {
            let _ = serve_trojan(
                Arc::new(xray_frame::PluginContext::for_plugin("trojan")),
                listener,
                ohm,
                validator,
                None,
                None,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
                None,
            )
            .await;
        });

        let mut client = TcpStream::connect(trojan_addr).await.unwrap();
        let mut req = Vec::new();
        write_request_header(
            &mut req,
            &account,
            TrojanNetwork::Udp,
            &Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
            53,
        )
        .unwrap();
        write_udp_packet(&mut req, &Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)), 53, b"q")
            .unwrap();
        client.write_all(&req).await.unwrap();

        let access = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Some(access) = capture.seen.lock().clone() {
                    return access;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("UDP dispatch 未在 5s 内携带 access 上下文");
        assert_eq!(access.email, "udp-ctx@example.com", "认证 email 必须下传");
        assert_eq!(access.level, 7, "认证用户 level 必须下传");
        assert_eq!(
            access.from,
            format!("127.0.0.1:{}", client.local_addr().unwrap().port()),
            "源地址必须是对端 accept 地址"
        );
        assert_eq!(access.inbound_name, "trojan", "入站协议名必须下传");
    }

    /// 持链接的 dispatch 探针：会话存活期间保持 link（req/resp 管道）打开，
    /// 记录 access、并在会话 scope 释放（任务被 abort）时置位 `task_dropped`。
    #[derive(Debug, Default)]
    struct LiveSessionProbe {
        seen: parking_lot::Mutex<Option<xray_app_dispatcher::AccessContext>>,
        task_dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl DispatchHandler for LiveSessionProbe {
        fn tag(&self) -> &str {
            "live-session-probe"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Box::pin(async move {
                panic!("trojan udp relay must dispatch via dispatch_with_access");
            })
        }

        fn dispatch_with_access(
            &self,
            _dest: &Destination,
            link: Link,
            access: xray_app_dispatcher::AccessContext,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            *self.seen.lock() = Some(access);
            let dropped = std::sync::Arc::clone(&self.task_dropped);
            Box::pin(async move {
                struct Guard(std::sync::Arc<std::sync::atomic::AtomicBool>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                // 保持 link 存活 = 会话 link 打开（send/recv 均正常工作）。
                let _link = link;
                let _guard = Guard(dropped);
                std::future::pending::<()>().await;
            })
        }
    }

    /// 轮询等到 `cond` 为真（超时即断言失败）。
    async fn wait_until(mut cond: impl FnMut() -> bool, what: &str) {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !cond() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}（2s 未达成）"));
    }

    /// GH #582 回归 3 + 5：空闲超时关会话——TCP 客户端保持打开、无任何报文时
    /// relay 自退（旧实现永久挂起），且会话释放连带终止 dispatch 任务。
    #[tokio::test]
    async fn trojan_udp_relay_idle_timeout_closes_session() {
        let (mut client, server_io) = tokio::io::duplex(65_536);
        let probe = Arc::new(LiveSessionProbe::default());
        let handler: Arc<dyn DispatchHandler> = Arc::clone(&probe) as Arc<dyn DispatchHandler>;
        let access = xray_app_dispatcher::AccessContext {
            from: "127.0.0.1:1".to_string(),
            email: "idle@example.com".to_string(),
            level: 0,
            inbound_name: "trojan".to_string(),
            ..Default::default()
        };
        let idle = std::time::Duration::from_millis(200);
        let relay = xray_common::testing::spawn("trojan-udp-idle-timeout", async move {
            handle_trojan_udp_relay(server_io, handler, access, idle).await;
        });

        // 首包建立 dispatch link（access 被装填到 link）。
        let mut frame = Vec::new();
        write_udp_packet(
            &mut frame,
            &Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
            53,
            b"probe",
        )
        .unwrap();
        client.write_all(&frame).await.unwrap();
        wait_until(|| probe.seen.lock().is_some(), "dispatch 会话未建立").await;

        // TCP 保持打开、无任何报文：idle 窗尾 relay 必须自退。
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), relay)
            .await
            .expect("空闲超时必须关会话（2s 内未退出）");
        // 会话释放 ⇒ 自持 scope 终止 dispatch 任务（§3.5.6 ①类托管）。
        wait_until(
            || probe.task_dropped.load(std::sync::atomic::Ordering::SeqCst),
            "会话释放后 dispatch 任务未终止",
        )
        .await;
    }

    /// GH #582 回归 4：任一方向的活动都续期——仅入站报文持续到达时，会话存活
    /// 远超单个 idle 窗；停止活动后才超时退出。
    #[tokio::test]
    async fn trojan_udp_relay_inbound_activity_refreshes_idle_window() {
        let (mut client, server_io) = tokio::io::duplex(65_536);
        let probe = Arc::new(LiveSessionProbe::default());
        let handler: Arc<dyn DispatchHandler> = Arc::clone(&probe) as Arc<dyn DispatchHandler>;
        let access = xray_app_dispatcher::AccessContext {
            from: "127.0.0.1:2".to_string(),
            email: "active@example.com".to_string(),
            level: 0,
            inbound_name: "trojan".to_string(),
            ..Default::default()
        };
        let idle = std::time::Duration::from_millis(300);
        let relay = xray_common::testing::spawn("trojan-udp-idle-refresh", async move {
            handle_trojan_udp_relay(server_io, handler, access, idle).await;
        });

        let mut frame = Vec::new();
        write_udp_packet(
            &mut frame,
            &Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
            53,
            b"probe",
        )
        .unwrap();
        // 每 150ms 一帧（< idle 窗），共 4 帧 = 600ms > idle(300ms)：纯入站活动
        // 必须把会话续命过单个窗。
        for _ in 0..4 {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            client.write_all(&frame).await.unwrap();
        }
        // 活动期内 relay 不得退出
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!relay.is_finished(), "持续入站活动必须续期（会话不得超时退出）");

        // 停止活动：≤ idle + 余量内退出
        drop(client);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), relay)
            .await
            .expect("停止活动后必须超时退出（1s 内未退出）");
    }
}
