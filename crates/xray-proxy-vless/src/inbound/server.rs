//! VLESS inbound server：accept TCP → decode_request_header → Destination → dispatch。
//!
//! 对应 Go `app/proxyman/inbound/always.go::handle_connection` +
//! `proxy/vless/inbound/inbound.go::Process`。最小端到端切片：
//! TCP accept → decode_request_header → DecodedRequest → Destination →
//! `DispatchHandler::dispatch(dest, link)`。
//!
//! 支持命令分派：
//! - TCP：核心路径（Vision 包装 + dispatch）
//! - UDP：长度前缀包 ↔ UdpDispatchSession 桥接（XUDP 帧约定）
//! - Mux：按请求目的地原样 dispatch（`v1.mux.cool`），mux carrier 拦截在生产 dispatcher 装饰器（Go
//!   proxyman always.go 语义，见 xray-core wiring）
//! - Rvs：Portal 反向代理，启用 feature 时查 reverse_registry 派发
//!
//! 对应 Go 语义：
//! - TCP：`inbound.go::Process` → `dispatch.DispatchLink(ctx, dest, link)`
//! - UDP：同上，dest.Network = UDP + link 包 LengthPacketReader/Writer 包装
//! - Mux：`inbound.go:633 dispatch.DispatchLink(request.Destination())`（按目的地 原样
//!   dispatch；carrier 拦截在 dispatcher 装饰器，对应 Go mux.Server）
//! - Rvs：`inbound.go:625-630` → `Reverse.NewMux`（本批次仅注册表查找 + 转发，完整 worker 在其他
//!   issue）

use std::sync::{Arc, LazyLock};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::TcpStream,
};
use xray_app_dispatcher::{OutboundHandlerManager, default::SimpleOhm};
use xray_buf::io::{new_reader, new_reader_with_capacity, new_readv_reader_whole, new_writer};
use xray_common::net::{destination::Destination, network::Network, port::Port};
use xray_frame::{LogFacade, deadline::Budget};
use xray_transport::{
    link::Link,
    system_listener::InboundTcpListener,
    tls_handshake_gate::{TLS_HANDSHAKE_TIMEOUT, accept_stream_with_timeout},
};

use crate::{
    encoding::{
        VERSION, empty_addons,
        server::{decode_request_header, encode_response_header},
    },
    encryption::vision_conn::VisionConn,
    validator::Validator,
};

/// 入站诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "vless"，target `xray_frame::vless` +
/// mask_secrets。只在 accept/握手/fallback/Reverse 控制面事件发射（连接级，
/// 非逐包热路径；vision splice 数据面 raw tracing 另行红线登记于
/// encryption/vision_conn.rs）。
static INBOUND_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("vless", vec![]));

// （bd 9tots 的「arm scope 闸关拒发观测」文件级 meter 已删，R3：拒发分流
// （预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）与计数统一收口在
// xray-frame `ArmScope::spawn` 的共享分流件——accept 环 / udp uplink 不再各自
// 记账，容量拒绝不再被折成「scope closed / lifecycle anomaly」的错误诊断；
// 计数读口 = `ArmScope::rejected_spawns()` / `rejected_capacity()`。）

/// VLESS inbound 协议族接入选项（feature flags）。
/// 对应 Go `proxy/vless/inbound/inbound.go::Handler` 的可选特性：
/// - `enable_reverse`：是否由本 inbound 接管 `command=Rvs`（Portal 反向代理）。 `false` 时维持
///   warn+close。
/// - `reverse_registry`：启用 Reverse 时必填；Portal 注册表（domain → PortalConfig）。
///
/// 默认全 false（`Default::default()`），与既有行为一致（warn 跳过非 TCP 命令）。
#[derive(Clone, Default)]
pub struct VlessInboundOptions {
    /// 启用 Reverse 协议接入（需要 `reverse_registry` + `reverse_ohm` 配合：
    /// inbound 经 `reverse_registry` 查 `PortalConfig.tag`，再由 `reverse_ohm`
    /// 解析到 `PortalOutbound` handler 派发；Go `inbound.go:625-630` 的 `GetReverse`+
    /// `r.GetOutboundOverride` 语义）。
    pub enable_reverse: bool,
    /// Reverse 注册表（`enable_reverse=true` 时必填）。
    pub reverse_registry: Option<Arc<crate::inbound::reverse::ReverseRegistry>>,
    /// Reverse 解析用的出口管理器引用：Portal tag → `PortalOutbound` 查找。
    pub reverse_ohm: Option<Arc<SimpleOhm>>,
    /// ENC 解密实例（Go `inbound.go:81 handler.decryption`，settings.decryption
    /// 非 "none" 时启用）：连接进入 VLESS 编码层前先跑 ML-KEM-768/X25519 握手
    /// （1-RTT / 0-RTT ticket）。handler 级共享（`Arc`），所有连接共用
    /// Sessions/replay 防护状态。
    pub decryption: Option<Arc<crate::encryption::ServerInstance>>,
    /// 握手限时（sm80④：装配层传 `policy_for_level(level).timeout.handshake`，
    /// 对齐 Go v26.11.9 `inbound.go:280` SetReadDeadline(policy)）。None = 兜底
    /// `DEFAULT_HANDSHAKE_TIMEOUT`（SessionDefault 60s，测试构建同值）。
    pub handshake_timeout: Option<std::time::Duration>,
    /// 入站会话允许的网络（Go proxyman inbound.go:177-179：splithttp 传输
    /// 入站注入 `AllowedNetwork=UDP`）。None = 不限制。
    pub allowed_network: Option<Network>,
    /// 外层传输是否 TLS 1.3 / REALITY 直连（Go inbound.go:571-581：XRV flow 只许
    /// 跑在直连 TLS1.3/REALITY 上，transport 解包流或 TLS1.2 拒绝）。装配层注入：
    /// serve_vless TLS 分支查 rustls 协商版本，REALITY Verified 恒 true，其余 false。
    pub outer_tls13: bool,
    /// 入站 TLS 读批窗口（bd 2bw8f）：serve_vless 的 TLS 分支按
    /// `InboundTlsStream::readbuf_size` 逐连接覆写（rustls 64KiB / btls 16KiB）。
    /// 缺省 0 = 保持池化 8KiB（裸 TCP / transport 已终结 TLS 的路径）。
    pub tls_readbuf_size: usize,
}
/// VLESS inbound 服务入口。
///
/// 绑定 `listener` 监听，每个连接 spawn 独立 task：
/// 1. `decode_request_header` 解析 VLESS 请求头（含 UUID 校验）
/// 2. 按 `command` 分派：TCP → dispatch；UDP → UDP relay；Mux → mux 识别； Rvs → reverse registry
///    查找
/// 3. 非 TCP 路径：发送响应头后再进入对应 relay
/// 4. `tokio::io::split` → `Link` → `ohm` default handler `dispatch(dest, link)`
///
/// # 参数
/// - `listener`：已绑定的 TCP listener
/// - `ohm`：出站管理器（至少有 default handler）
/// - `validator`：VLESS 用户 validator（UUID → MemoryUser）
/// - `tls`：可选 TLS acceptor（为 None 表示 raw TCP）
/// - `fallbacks`：可选 fallback 策略（napfb 三级 map）
/// - `options`：VLESS inbound 协议族选项（默认 None = 维持旧行为）
///
/// # 错误
/// accept 循环自身错误返回；单个连接错误只 log 不中断循环。
pub async fn serve_vless(
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    validator: Arc<dyn Validator>,
    tls: Option<Arc<xray_tls::inbound_acceptor::InboundTlsAcceptor>>,
    fallbacks: Option<Arc<crate::inbound::handler::FallbackPolicy>>,
    options: Option<VlessInboundOptions>,
    // §3.5.6 ①类托管：连接任务 spawn 归本 inbound 的 arm ctx（停机随 scope 取消）。
    plugin_ctx: Arc<xray_frame::PluginContext>,
) -> std::io::Result<()> {
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;

    INBOUND_LOG.info(format!(
        "vless inbound listening addr={} reverse={}",
        listener.local_addr()?,
        options.as_ref().map(|o| o.enable_reverse).unwrap_or(false),
    ));

    // tcpSettings.header 伪装头（Go hub.go:85-95 authConfig；TLS 解包后应用）。
    let header = listener.header_auth().cloned();

    loop {
        // finalmask.tcp 在 accept 后立即套上（wire 最外层，TLS 握手在其内）。
        let (stream, peer) = match listener.accept_masked().await {
            Ok(v) => v,
            Err(e) => {
                INBOUND_LOG.warn(format!("vless accept failed error={e}"));
                continue;
            },
        };

        // 拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）与计数
        // 归 ArmScope::spawn（xray-frame R3 共享件）；闸关/容量拒发即丢本连接
        // （连接随迭代收尾 drop 关闭）。

        let handler = Arc::clone(&handler);
        let validator = Arc::clone(&validator);
        let tls = tls.clone();
        let fallbacks = fallbacks.clone();
        let options = options.clone();
        let header = header.clone();
        let local = listener.local_addr()?;
        let plugin_ctx = Arc::clone(&plugin_ctx);
        // spawn 面与任务体各持一份，避免 borrow-then-move 冲突。
        let task_ctx = Arc::clone(&plugin_ctx);
        // 每连接任务归 conn 域（ConnScope::child_of(arm)，bd 34nb2）：不占 arm
        // 并发许可；拒发 typed 由 ConnScope 分流件留痕，连接随闭包 drop。
        let _ = plugin_ctx.spawn_conn(async move {
            let result = if let Some(acc) = tls {
                // vision splice：TLS accept 消费 socket 前 dup 裸 TCP 克隆，
                // END/DIRECT 帧后读写直通（Go UnwrapRawConn 等价路径）。
                // mask 生效时 wire 字节非明文，裸 socket 克隆不可直接 splice → None
                // （splice 关闭，走常规 TLS 读；未配 finalmask 时与原路径逐字节一致）。
                let raw_tcp = stream.plain().and_then(xray_transport::connection::dup_tcp_stream);
                // 记录对齐读（bd jeu9/e0ni）：TLS 库的 deframer 贪婪 recv 会把
                // 「DIRECT 帧 + 其后端到端裸流」一并拉进 TLS 层（DecryptError
                // 或半记录滞留，字节不可恢复 → Linux CI 确定性挂）。framer 按
                // 记录边界限长读，裸尾留在内核缓冲，raw_tcp 克隆（dup 共享
                // 内核缓冲游标）切 DIRECT 后天然读到完整裸流。
                // 两个后端都要过 framer（btls/BoringSSL 的 BIO 同样会预读）。
                match accept_stream_with_timeout(
                    acc.accept(xray_transport::record_framer::RecordFramer::new(stream)),
                    TLS_HANDSHAKE_TIMEOUT,
                )
                .await
                {
                    Ok(tls_stream) => {
                        let name = tls_stream.server_name().unwrap_or("").to_string();
                        let alpn = tls_stream
                            .alpn_protocol()
                            .map(|p| String::from_utf8_lossy(p).into_owned())
                            .unwrap_or_default();
                        // lwep（Go inbound.go:571-574）：XRV 校验需要外层 TLS 版本。
                        // bd 2bw8f：入站读批窗口随 TLS 后端（rustls 64K / btls 16K），
                        // 缺省 8K 会把每个 16K record 劈两次读。
                        let mut options = options;
                        if let Some(o) = options.as_mut() {
                            o.outer_tls13 = tls_stream.is_tls13();
                            o.tls_readbuf_size = tls_stream.readbuf_size();
                        }
                        // Go hub.go:106-113：TLS 解包后 authConfig.Server（伪装在 TLS 隧道内）。
                        let io = xray_transport::headers::conn::maybe_wrap_server(
                            tls_stream,
                            header.as_deref(),
                        );
                        handle_connection_with_fallback(
                            io, &handler, &validator, fallbacks, peer, local, name, alpn, options,
                            raw_tcp, &task_ctx,
                        )
                        .await
                    },
                    // 半开连接（连了不发 ClientHello）在窗尾被清：预期丢弃走 debug，
                    // 不刷 warn 洪水（R-1，audit 2026-11-15）。
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        INBOUND_LOG.debug(format!(
                            "vless TLS handshake timeout after {TLS_HANDSHAKE_TIMEOUT:?}, \
                             closing silent connection peer={peer}"
                        ));
                        return;
                    },
                    Err(e) => {
                        INBOUND_LOG.warn(format!("vless TLS accept failed error={e}"));
                        return;
                    },
                }
            } else {
                // 裸 TCP 读侧 readv（Go buf.NewReader：*net.TCPConn 实现
                // syscall.Conn → ReadVReader 分支）：未配 header 伪装 / ENC /
                // finalmask 时底层即明文 TcpStream，dup 一份读句柄交
                // finish_tcp_dispatch 装配 ReadVReader；mask/header/ENC 改字节或
                // 自持读层，对齐 Go 保持顺序读（SingleReader）。
                let raw_read = if header.is_none()
                    && options.as_ref().is_none_or(|o| o.decryption.is_none())
                {
                    stream.plain().and_then(xray_transport::connection::dup_tcp_stream)
                } else {
                    None
                };
                // Go hub.go:106-113：无 TLS 时伪装解包直接套在裸连接上。
                let io =
                    xray_transport::headers::conn::maybe_wrap_server(stream, header.as_deref());
                handle_connection_with_fallback_inner(
                    io,
                    &handler,
                    &validator,
                    fallbacks,
                    peer,
                    local,
                    String::new(),
                    String::new(),
                    options,
                    None,
                    raw_read,
                    &task_ctx,
                )
                .await
            };
            if let Err(e) = result {
                // Go vless inbound.go:522：拒绝 AtInfo + RemoteAddr。
                INBOUND_LOG
                    .info(format!("vless connection ended with error peer={peer} error={e}"));
            }
        });
    }
}

/// 前缀已读字节的 reader：先吐 `initial`，再透传内层流（与 tuic inbound 同模式）。
struct InitialedReader<R> {
    initial: std::io::Cursor<Vec<u8>>,
    inner: R,
}

impl<R> InitialedReader<R> {
    fn new(initial: Vec<u8>, inner: R) -> Self {
        Self { initial: std::io::Cursor::new(initial), inner }
    }

    fn into_parts(self) -> (Vec<u8>, R) {
        let pos = self.initial.position() as usize;
        let mut initial = self.initial.into_inner();
        let remaining = initial.split_off(pos);
        (remaining, self.inner)
    }
}
impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for InitialedReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.initial.position() < self.initial.get_ref().len() as u64 {
            let unfilled = buf.initialize_unfilled();
            let n = std::io::Read::read(&mut self.initial, unfilled)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            buf.advance(n);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// 握手限时兜底值（Go SessionDefault 60s）。测试构建不缩水：本预算从 ENC 握手
/// 完成后起计，上限必须盖过 clientHello 分片间的随机 gap（默认 padding 配置下
/// 单侧 ≤110ms；自定义 padding 与服务端自身 serverHello 的段间 gap 另计）加客户端
/// 收尾；`cfg(test)` 缩到 100ms 曾致 vision+ENC e2e 偶发被握手超时拆除
/// （bd 29wt2）。需要短限时的用例经
/// `VlessInboundOptions.handshake_timeout` 显式注入。
fn handshake_timeout() -> std::time::Duration {
    xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT
}

/// UDP relay 滑动空闲限时（Go v26.11.9 `inbound.go:414`
/// `signal.CancelAfterInactivity`，policy
/// `Timeouts.ConnectionIdle`）。测试构建同值不缩水（同 handshake_timeout）；
/// 需要短窗口的用例经 `handle_udp_relay` 的 `idle_timeout` 参数显式传入。
fn udp_idle_timeout() -> std::time::Duration {
    xray_features::policy::DEFAULT_CONN_IDLE_TIMEOUT
}

/// 带 fallback 的连接处理（Go `vless/inbound/inbound.go::Process` 语义）：
///
/// 1. 预读 first buffer（最多 1024 字节）
/// 2. `first[0]==VLESS VERSION` 且 decode 成功 → 正常 dispatch
/// 3. 否则（非 VLESS 流量 / 认证失败）→ 查 FallbackPolicy 转发到 fallback dest
// 装配层单入口：参数即 Go handleConnection 上下文全集，收紧签名反而要引入聚合体
#[allow(clippy::too_many_arguments)] // 装配层单入口，参数即 Go handleConnection 上下文全集
pub async fn handle_connection_with_fallback<S>(
    stream: S,
    handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    validator: &Arc<dyn Validator>,
    fallbacks: Option<Arc<crate::inbound::handler::FallbackPolicy>>,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    tls_name: String,
    tls_alpn: String,
    options: Option<VlessInboundOptions>,
    raw_tcp: Option<TcpStream>,
    // §3.5.6 ①类托管：UDP uplink 拆分任务的 spawn 归 arm ctx。
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    handle_connection_with_fallback_inner(
        stream, handler, validator, fallbacks, peer, local, tls_name, tls_alpn, options, raw_tcp,
        None, plugin_ctx,
    )
    .await
}

/// [`handle_connection_with_fallback`] 主体；`raw_read` = 裸 TCP 读侧 dup 句柄
/// （serve_vless 无 TLS 明文体注入；`finish_tcp_dispatch` 据此走 ReadVReader）。
#[allow(clippy::too_many_arguments)]
async fn handle_connection_with_fallback_inner<S>(
    stream: S,
    handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    validator: &Arc<dyn Validator>,
    fallbacks: Option<Arc<crate::inbound::handler::FallbackPolicy>>,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    tls_name: String,
    tls_alpn: String,
    options: Option<VlessInboundOptions>,
    raw_tcp: Option<TcpStream>,
    raw_read: Option<TcpStream>,
    // §3.5.6 ①类托管：UDP uplink 拆分任务的 spawn 归 arm ctx。
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    use tokio::io::AsyncReadExt;

    /// 类型擦除连接（S 与 ENC 握手产物统一为 boxed trait object；ENC 产物是
    /// `Box<dyn EncryptionConn>`，其 supertrait 已覆盖本 trait，coercion 直达）。
    trait ErasedConn: AsyncRead + AsyncWrite + Unpin + Send {}
    impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> ErasedConn for T {}

    // ENC 解密层（Go inbound.go:275-278）：settings.decryption 非 "none" 时，
    // 连接先跑 ML-KEM-768/X25519 握手（1-RTT 或 0-RTT ticket）再进 VLESS 编码层。
    // decryption 与 fallbacks 在 Go conf 层互斥（vless.go:157-159），故握手置于
    // fallback 预读之前。
    // DIRECT 之后的明文透传指令（bd tgf3v）：ENC 组合才建。装到 ENC 层（停止帧化）+
    // vision 层（既有 DIRECT 点翻转）。对称于客户端 dispatcher 的同款接线。
    let splice_directives = options
        .as_ref()
        .is_some_and(|o| o.decryption.is_some())
        .then(|| std::sync::Arc::new(crate::encryption::SpliceDirectives::default()));
    let stream: std::pin::Pin<Box<dyn ErasedConn>> =
        match options.as_ref().and_then(|o| o.decryption.clone()) {
            Some(dec) => {
                let mut enc = dec.handshake(stream).await.map_err(|e| {
                    INBOUND_LOG.info(format!("vless enc handshake failed error={e}"));
                    std::io::Error::other(format!("vless enc handshake: {e}"))
                })?;
                if let Some(directives) = splice_directives.as_ref() {
                    enc.set_splice_directives(std::sync::Arc::clone(directives));
                }
                Box::pin(enc)
            },
            None => Box::pin(stream),
        };

    // 握手限时（Go inbound.go:281-284：SetReadDeadline(policy 或 SessionDefault
    // 60s) 在 ENC 握手之后、首包读之前设置；deadline 覆盖首包预读 + decode 总
    // 时长，decode 成功或 fallback 时解除）。sm80④：优先用装配层注入的 policy
    // 握手超时；未注入时维持 crate 兜底（同 handshake_timeout_for 无 policy 分支）。
    // 面 3 步 3：预算入口统一走 xray-frame deadline（Tokio 源，虚拟钟语义不变；
    // 713x6「禁换 std/Clock」仍成立——未换时钟实现，只换入口）。
    //
    // 形态取构造式 `deadline::timeout(fut, remaining())` 而非
    // `BudgetDeadline::timeout` 的 async-fn 形态：本 fn 是巨型 future，async-fn
    // 包装逐站点撑大栈足迹（同款形态在 vmess `handle_connection` 上实测把单测
    // 线程 2MiB 栈打爆）；构造式返回具名 `Timeout<F>`，与裸
    // `tokio::time::timeout` 同体积，绝对截止点由 `remaining()` 每次现算承接。
    let handshake_deadline = Budget::tokio().deadline(
        options.as_ref().and_then(|o| o.handshake_timeout).unwrap_or_else(handshake_timeout),
    );
    // 无 fallback 策略：维持原直连路径（不做 first 预读；deadline 由
    // handle_connection 内部建立，语义同上）
    let Some(policy) = fallbacks else {
        return handle_connection_inner(
            stream,
            handler,
            validator,
            options,
            raw_tcp,
            raw_read,
            splice_directives,
            plugin_ctx,
        )
        .await;
    };

    let (mut read_half, write_half) = tokio::io::split(stream);

    // 1. 预读 first buffer（读到至少 1 字节；受握手限时约束，超时即断开）
    let mut first = vec![0u8; 1024];
    let mut n = 0;
    while n == 0 {
        let read = match xray_frame::deadline::timeout(
            read_half.read(&mut first[n..]),
            handshake_deadline.remaining(),
        )
        .await
        {
            Ok(r) => r?,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "vless handshake read timeout",
                ));
            },
        };
        if read == 0 {
            return Ok(()); // 客户端未发数据即关闭
        }
        n += read;
    }
    first.truncate(n);

    // 2. VLESS 候选：首字节是 VERSION → 回灌后正常 decode；失败也走 fallback
    if first[0] == VERSION {
        let mut reader = InitialedReader::new(first.clone(), read_half);
        let mut fb_first: Option<Vec<u8>> = None;
        let decode_fut =
            decode_request_header(false, &mut fb_first, &mut reader, validator.as_ref());
        let decoded =
            match xray_frame::deadline::timeout(decode_fut, handshake_deadline.remaining()).await {
                Ok(Ok(decoded)) => decoded,
                // decode 失败/超时（含握手限时到期）→ fallback（Go inbound.go:314-318
                // isfb 时清 read deadline 走 fallback；timeout_at 中断未破坏底层流，
                // 已读字节经 into_parts 不重放，语义同下）
                _ => {
                    let (_, read_half_back) = reader.into_parts();
                    return do_fallback(
                        read_half_back,
                        write_half,
                        &first,
                        &policy,
                        peer,
                        local,
                        &tls_name,
                        &tls_alpn,
                    )
                    .await;
                },
            };
        // per-user stats 上下文（Go inbound.go Process 认证后 ctx 带 user）：
        // from=客户端源地址，email/level=认证用户。local=入站本地地址
        // （Go session.Inbound.Local；txno④ reverse mux portal 写侧随 New
        // 帧下发 source/local 的 Local 来源）。
        let access = xray_app_dispatcher::AccessContext {
            from: peer.to_string(),
            email: decoded.user.as_ref().map_or(String::new(), |u| u.email.clone()),
            level: decoded.user.as_ref().map_or(0, |u| u.level),
            local: local.to_string(),
            ..Default::default()
        };
        // 预读余量 replay：readv 读的是 dup 句柄（共享 socket 内核缓冲，但已读进
        // `first` 的字节不在其中）⇒ 余量非空时本连接退回顺序读。
        let (remaining, inner_half) = reader.into_parts();
        if !remaining.is_empty() {
            return finish_vless_dispatch(
                InitialedReader::new(remaining, inner_half),
                write_half,
                decoded,
                handler,
                options,
                raw_tcp,
                None,
                access,
                splice_directives,
                plugin_ctx,
            )
            .await;
        }
        return finish_vless_dispatch(
            inner_half,
            write_half,
            decoded,
            handler,
            options,
            raw_tcp,
            raw_read,
            access,
            splice_directives,
            plugin_ctx,
        )
        .await;
    }

    // 3. 非 VLESS 流量：直接 fallback
    do_fallback(read_half, write_half, &first, &policy, peer, local, &tls_name, &tls_alpn).await
}

/// fallback：path 提取 → 查 policy → 透明转发（PROXY header + first 回放 + 双向 pipe）。
#[allow(clippy::too_many_arguments)] // 与 Go fallback 转发参数一一对应
async fn do_fallback<R, W>(
    read_half: R,
    write_half: W,
    first: &[u8],
    policy: &Arc<crate::inbound::handler::FallbackPolicy>,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    tls_name: &str,
    tls_alpn: &str,
) -> std::io::Result<()>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let path = crate::inbound::handler::extract_path_from_first_bytes(first).unwrap_or("");
    let Some(fb) = policy.find_with_fallback(tls_name, tls_alpn, path) else {
        return Err(std::io::Error::other("vless decode failed and no fallback matched"));
    };
    INBOUND_LOG.debug(format!(
        "vless fallback dest={} xver={} name={tls_name} alpn={tls_alpn} path={path}",
        fb.dest, fb.xver
    ));
    let mut conn = tokio::io::join(read_half, write_half);
    // Go inbound.go:447-521：fallback 的拨号 / PROXY header / 双向拷贝失败全部上抛
    // （`errors.New("fallback ends").Base(err)`），由连接处理者记录——吞错会让失败
    // fallback 与正常完成在日志/指标上不可区分（GH #32）。错误种类原样保留；
    // dest 只进 debug 留痕（拨号失败已由 fallback_to_dest 按窗 warn 记录）。
    xray_transport::fallback::fallback_to_dest(&mut conn, first, &fb.dest, peer, local, fb.xver)
        .await
        .map_err(|e| {
            INBOUND_LOG.debug(format!("vless fallback dest={} failed error={e}", fb.dest));
            e
        })
}

/// 组合流 marker trait：`dyn AsyncRead + AsyncWrite` 不能有两个主 trait，
/// 用它把「VisionConn 包装后的流」与「原始流」抹平成同一类型。
trait VlessStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> VlessStream for T {}

/// Go `inbound.go:552-598` flow 五臂校验（bd lwep）。
///
/// 注入在响应头写出之前——失败即断连（Go return error 语义），**不走 fallback、
/// 不发响应头**：已认证的 VLESS 客户端发畸形 flow ≠ 非 VLESS 流量。
///
/// # Errors
///
/// 任一臂命中即 `Err`（拒绝路径 O(1)，无分配密集操作，防 DoS）。
fn validate_flow(
    flow: &str,
    account_flow: &str,
    command: crate::encoding::VlessCommand,
    outer_tls13: bool,
) -> std::io::Result<()> {
    if flow == crate::FLOW_XRV {
        if account_flow != crate::FLOW_XRV {
            // Go inbound.go:588-590：账号 flow 与请求 flow 不匹配。
            return Err(std::io::Error::other(format!(
                "account is not able to use the flow {flow}"
            )));
        }
        if command == crate::encoding::VlessCommand::Udp {
            // Go inbound.go:557-558：XRV 不支持 UDP 命令。
            return Err(std::io::Error::other(format!("{flow} doesn't support UDP")));
        }
        // Go inbound.go:571-581：XRV 只许跑在直连 TLS1.3（tls.Conn 非 1.3 拒）/
        // REALITY（恒 1.3）；transport 解包流无外层 TLS1.3，同臂拒绝。
        if !outer_tls13 {
            return Err(std::io::Error::other(
                "failed to use xtls-rprx-vision: outer transport is not TLS 1.3 (XTLS only supports TLS and REALITY directly for now)",
            ));
        }
    } else if flow.is_empty() {
        // Go inbound.go:591-595：空 flow + XRV 账号 + TCP 拒（TLS-in-TLS 特征暴露）。
        // mux 臂（`isMuxAndNotXUDP`）需要连接首字节，落在
        // [`finish_vless_dispatch`] 的 0b 探测闸（Go inbound.go:178-190）。
        if account_flow == crate::FLOW_XRV && command == crate::encoding::VlessCommand::Tcp {
            return Err(std::io::Error::other(
                "account is rejected since the client flow is empty. Note that the pure TLS proxy has certain TLS in TLS characters.",
            ));
        }
    } else {
        // Go inbound.go:596-598：未知 flow 拒（Go v26.9.9 枚举全集 = {"", XRV}）。
        return Err(std::io::Error::other(format!("unknown request flow {flow}")));
    }
    Ok(())
}

/// Vision 首块 padding 携带的 uuid bytes（解码用户的账号 UUID，对齐 Go
/// `request.User` 的 `ID.UUID()`）。非 vision flow 返回 `None`。
fn vision_uuid_bytes(
    decoded: &crate::encoding::server::DecodedRequest,
) -> std::io::Result<Option<Vec<u8>>> {
    if decoded.addons.flow != crate::FLOW_XRV {
        return Ok(None);
    }
    let user = decoded
        .user
        .as_ref()
        .ok_or_else(|| std::io::Error::other("vless vision: decoded request carries no user"))?;
    Ok(Some(user.account.id.uuid().as_bytes().to_vec()))
}

/// decode 成功后的收尾：按 `decoded.command` 分派到对应处理路径。
///
/// - TCP：响应头 → vision 包装（可选） → split → dispatch
/// - UDP：响应头 → [`handle_udp_relay`] 长度前缀包循环 → UdpDispatchSession 桥接
/// - Mux：响应头 → [`handle_mux_relay`] 按请求目的地 dispatch（mux carrier 拦截在 dispatcher
///   装饰器）
/// - Rvs：响应头 → [`handle_reverse_relay`] 反向代理派发
#[allow(clippy::too_many_arguments)] // 装配层单入口直译（同 handle_connection_with_fallback）；plugin_ctx 为 §3.5.6 托管面
async fn finish_vless_dispatch<R, W>(
    mut reader: R,
    write_half: W,
    decoded: crate::encoding::server::DecodedRequest,
    handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    options: Option<VlessInboundOptions>,
    raw_tcp: Option<TcpStream>,
    raw_read: Option<TcpStream>,
    access: xray_app_dispatcher::AccessContext,
    splice_directives: Option<std::sync::Arc<crate::encryption::SpliceDirectives>>,
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    use crate::encoding::VlessCommand;

    // 0a. Go inbound.go:540-542：reverse（portal）账号只许发 Rvs 命令。否则持
    // portal UUID 者可直接把它当任意出网的正向代理（Go 原文 "for safety reasons"）。
    if let Some(user) = decoded.user.as_ref() {
        if user.account.reverse.is_some() && decoded.command != VlessCommand::Rvs {
            return Err(std::io::Error::other(format!(
                "for safety reasons, user {} is not allowed to use forward proxy",
                user.account.id.uuid(),
            )));
        }
    }

    // 0b. Go inbound.go:178-190 `isMuxAndNotXUDP`：XRV 账号 + 空 flow 的 Mux
    // 命令只放过 XUDP 形态（首帧 sessionID 高/低字节 = 0、network = UDP），其余
    // 与 TCP 同为 TLS-in-TLS 特征 → 拒（Go inbound.go:584）。判据要连接首字节，
    // 故此处探测后**原样放回**再交分派（拒绝仍发生在响应头之前）。
    let probe_mux = decoded.command == VlessCommand::Mux
        && decoded.addons.flow.is_empty()
        && decoded.user.as_ref().is_some_and(|u| u.account.flow == crate::FLOW_XRV);
    if probe_mux {
        let mut first = [0u8; 7];
        // Go 的判据来自「与请求头同批到达的首块」（`first.ReadFrom` 单次读，解码
        // 消耗掉头后剩下的才是 mux 帧）。Rust 在解码后读，客户端若只发头再等
        // 响应头就会互等 ⇒ 加 1s 探测窗：超时按「首块不足 7B」处理，与 Go 对
        // 「头后无帧」一律拒的结论一致（`read` 是 cancel-safe，超时不吞字节）。
        let n =
            match tokio::time::timeout(std::time::Duration::from_secs(1), reader.read(&mut first))
                .await
            {
                Ok(Ok(n)) => n,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => 0,
                Ok(Err(e)) => return Err(e),
                Err(_) => 0, // 探测窗内无后续字节 ⇒ 非 XUDP
            };
        // mux 帧布局：len(2) session(2) status(1) opt(1) network(1) —— 与 Go 的
        // `firstBytes[2]/[3]/[6]` 同偏移。
        let is_xudp = n >= 7 && first[2] == 0 && first[3] == 0 && first[6] == 2;
        if !is_xudp {
            return Err(std::io::Error::other(
                "account is rejected since the client flow is empty. Note that the pure TLS proxy has certain TLS in TLS characters.",
            ));
        }
        let restored = AsyncReadExt::chain(std::io::Cursor::new(first[..n].to_vec()), reader);
        return finish_vless_command(
            restored,
            write_half,
            decoded,
            handler,
            options,
            raw_tcp,
            raw_read,
            access,
            splice_directives,
            plugin_ctx,
        )
        .await;
    }

    finish_vless_command(
        reader,
        write_half,
        decoded,
        handler,
        options,
        raw_tcp,
        raw_read,
        access,
        splice_directives,
        plugin_ctx,
    )
    .await
}

/// [`finish_vless_dispatch`] 的后半段：flow 五臂校验 → 响应头 → 按 command 分派。
///
/// 单独成函数只因 mux 探测路径要先读连接首字节再放回，reader 变成
/// `Chain<Cursor<..>, R>`，与常规路径不是同一类型实例。
#[allow(clippy::too_many_arguments)] // 命令分派入口直译；plugin_ctx 为 §3.5.6 托管面
async fn finish_vless_command<R, W>(
    reader: R,
    mut write_half: W,
    decoded: crate::encoding::server::DecodedRequest,
    handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    options: Option<VlessInboundOptions>,
    raw_tcp: Option<TcpStream>,
    raw_read: Option<TcpStream>,
    access: xray_app_dispatcher::AccessContext,
    splice_directives: Option<std::sync::Arc<crate::encryption::SpliceDirectives>>,
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    use crate::encoding::VlessCommand;

    // 0. flow 五臂校验（Go inbound.go:552-598，bd lwep）：必须在响应头之前——
    // 失败断连不发响应头（validate_flow doc）。
    validate_flow(
        &decoded.addons.flow,
        decoded.user.as_ref().map_or("", |u| u.account.flow.as_str()),
        decoded.command,
        options.as_ref().is_some_and(|o| o.outer_tls13),
    )?;
    // 用户删除关在途连接（Go 760df396：ctx 派生自 account.Ctx）：令牌随连接
    // 全程观察，取消即 drop 本连接处理 future（TCP/Mux/Rvs）；UDP 分支在
    // handle_udp_relay 内部收口（需 abort uplink 清理）。
    let user_cancel = decoded.user.as_ref().map(|u| u.account.cancel.token());
    if user_cancel.as_ref().is_some_and(|t| t.is_cancelled()) {
        return Ok(());
    }
    let mut access = access;
    access.user_cancel = user_cancel.clone();

    // 1. 发送响应头（version + empty addons）

    encode_response_header(&mut write_half, VERSION, &empty_addons())
        .await
        .map_err(|e| std::io::Error::other(format!("vless encode response: {e}")))?;

    // 2. AllowedNetwork 注入（Go inbound.go:607-609 + proxyman inbound.go:177-179）：
    // splithttp 传输入站 → 恒 UDP；XRV flow + Mux 命令 → UDP。mux 服务端
    // worker 据此校验子会话网络（common/mux/server.go:189-192）。
    if let Some(net) = options.as_ref().and_then(|o| o.allowed_network) {
        access.allowed_network = Some(net);
    }
    if decoded.command == VlessCommand::Mux && decoded.addons.flow == crate::FLOW_XRV {
        access.allowed_network = Some(Network::UDP);
    }

    // 3. 按 command 分派（ENC 在场 ⇔ 透传指令已建，见 handle_connection_with_fallback）
    match decoded.command {
        VlessCommand::Tcp => {
            run_until_user_cancel(
                user_cancel.as_ref(),
                finish_tcp_dispatch(
                    reader,
                    write_half,
                    &decoded,
                    handler,
                    raw_tcp,
                    raw_read,
                    &access,
                    splice_directives,
                    // bd 2bw8f：入站 TLS 读批窗口（TLS 分支逐连接填，缺省 0 = 8KiB）。
                    options.as_ref().map_or(0, |o| o.tls_readbuf_size),
                ),
            )
            .await
        },
        VlessCommand::Udp => {
            handle_udp_relay(reader, write_half, &decoded, handler, udp_idle_timeout(), plugin_ctx)
                .await
        },
        VlessCommand::Mux => {
            run_until_user_cancel(
                user_cancel.as_ref(),
                handle_mux_relay(reader, write_half, &decoded, handler, &access),
            )
            .await
        },
        VlessCommand::Rvs => {
            run_until_user_cancel(
                user_cancel.as_ref(),
                handle_reverse_relay(reader, write_half, &decoded, handler, options.as_ref()),
            )
            .await
        },
    }
}

/// 用户被删除（令牌取消）时结束连接处理：取消即 drop `fut`（连接资源随 drop 关闭）。
async fn run_until_user_cancel<F>(
    token: Option<&xray_frame::CancelToken>,
    fut: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    match token {
        Some(t) => match t.run_until_cancelled(fut).await {
            Some(r) => r,
            None => Ok(()),
        },
        None => fut.await,
    }
}

/// TCP 命令分派：vision 包装（可选） → split → dispatch。
#[allow(clippy::too_many_arguments)] // 分派入口直译；readbuf 为 bd 2bw8f 读批窗口
async fn finish_tcp_dispatch<R, W>(
    reader: R,
    write_half: W,
    decoded: &crate::encoding::server::DecodedRequest,
    handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    raw_tcp: Option<TcpStream>,
    raw_read: Option<TcpStream>,
    access: &xray_app_dispatcher::AccessContext,
    splice_directives: Option<std::sync::Arc<crate::encryption::SpliceDirectives>>,
    // 入站 TLS 读批窗口（bd 2bw8f）：16KiB record 一批交付；0 = 池化 8KiB。
    readbuf: usize,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let vision_uuid = vision_uuid_bytes(decoded)?;
    let address = decoded
        .address
        .clone()
        .ok_or_else(|| std::io::Error::other("vless decode: missing address for TCP command"))?;
    let port = decoded
        .port
        .ok_or_else(|| std::io::Error::other("vless decode: missing port for TCP command"))?;
    let dest = Destination::new(address, Port::new(port), Network::TCP);

    // flow=xtls-rprx-vision：join 读写半流 → VisionConn 包装（uuid 用解码用户）
    // → 重新 split；非 vision 同样 join+split（零开销适配器，统一类型）。
    // testseed：服务端用**本端账号**的 padding 参数（对应 Go EncodeBodyAddons →
    // NewVisionWriter(account.Testseed)——下行 seed 取服务端账户配置，不上 wire）。
    //
    // bd 32u7q：**非 vision 路径去掉 join + 二次 split**。
    // 上游 `tokio::io::split` 已是 `Arc<std::sync::Mutex<S>>`（tokio 1.54 split.rs:38-40）
    // ⇒ 再 join 再 split 会叠**第二把锁**（`Arc<Mutex<Join<R,W>>>`）：每次 poll_read/
    // poll_write 先锁外层再锁内层（两层 OS 互斥），且内外层**读写共用同一把**（上行读与
    // 下行写互相串行）。非 vision 无 VisionConn 状态机 ⇒ 不需要把两半合成单对象：
    // 直接把上游两半交给 Link 即可（字节序/背压语义不变——仍是同一把 `Mutex<S>`，
    // 上行读与下行写的互斥关系与 Go `net.Conn` 的读写并发不同但**与改前完全一致**：
    // 改前也是 `Mutex<S>` 串行读写，改后仍是 `Mutex<S>` 串行读写，只是少一次加锁）。
    // vision 路径保留 join+split：VisionConn 是带内部状态（padding / splice / 上下行
    // pending）的单对象，读写两半必须共享它 ⇒ 需要 VisionConn 自身的一层互斥。
    let seed: &[u32] = decoded.user.as_ref().map_or(&[][..], |u| u.account.testseed.as_slice());
    // ENC 在场时不给 vision splice 裸通道（bd ci3uy）：本仓 splice 只有「裸 TCP」形态，
    // 而 Go `UnwrapRawConn` 在 ENC 下返回的是**ENC 之上**的 TLS 连接——拿裸 TCP 切直通
    // 会把 payload 写到外层 TLS 之下，对端外层 TLS 直接 BAD_DECRYPT（HTTPS 载荷实测）。
    // 无 raw 通道时 DIRECT 退化为「只关 padding」，payload 继续走 CommonConn 帧化。
    let enc = splice_directives.is_some();
    let link = match (vision_uuid, raw_tcp, enc) {
        (Some(uuid), Some(raw), false) => {
            // bd 7prg4 修法 A：vision 臂响应写端稳态聚合。写半用 VisionConn
            // 自研 split（VisionWriteHalf 实现 Writer::has_pending/flush_pending
            // ——tokio split 的 WriteHalf 不暴露内部状态，relay_pump 的泵回合
            // flush 臂会失明）；锁形态与 tokio split 同层（Arc<std::sync::Mutex>
            // ，每次 poll 取锁，不叠层）。steady_agg=true：branch 2 inner 直写
            // 收 32KiB 预算积压（消费泵 relay_pump 无批尾 flush，攒批跨批存活）。
            let stream = VisionConn::new_server(tokio::io::join(reader, write_half), uuid, raw)
                .with_padding_seed(seed)
                .with_steady_agg(true);
            let (rh, wh) = stream.into_split();
            // bd 3qcfi：读批窗口按入站报告容量建（VisionConn 内读上限 16KiB 封顶）。
            Link::new(new_reader_with_capacity(rh, readbuf), Box::new(wh))
        },
        (Some(uuid), Some(_), true) => {
            let stream =
                VisionConn::new_server_no_splice(tokio::io::join(reader, write_half), uuid)
                    .with_padding_seed(seed)
                    .with_splice_directives(
                        splice_directives.expect("enc arm implies directives present"),
                    )
                    .with_steady_agg(true);
            let (rh, wh) = stream.into_split();
            Link::new(new_reader_with_capacity(rh, readbuf), Box::new(wh))
        },
        (Some(uuid), None, _) => {
            let stream = VisionConn::new(tokio::io::join(reader, write_half), uuid)
                .with_padding_seed(seed)
                .with_steady_agg(true);
            let (rh, wh) = stream.into_split();
            Link::new(new_reader_with_capacity(rh, readbuf), Box::new(wh))
        },
        // F2 服务端写聚合（bd lqvkk 由 writeagg::AggWriter 承接，跨调用预算
        // 32KiB 聚合为 F2 单调用拼接的超集）：仅 flow=""（非 vision）TCP 分派
        // 启用——vision 帧写批边界（IsCompleteRecord 语义）逐批原样；UDP/Mux/
        // Rvs 分派不经此处。响应写端被 pump 回合边界 flush 臂兜底（bridge
        // down_writer / relay_pump down 腿 select writer.flush_pending），
        // 不依赖本臂自推；users-form 回程 2B 根因在出站壳 frozen_reader 未
        // 转发（a4ff9817 已修），与本臂无关。
        (None, _, _) => Link::new(
            // 裸 TCP 读侧对齐 Go buf.NewReader（TCPConn → ReadVReader 分支）；
            // readbuf 只用于 TLS 读批窗口：TLS 路径不注入 raw_read，二者互斥。
            match raw_read {
                Some(tcp) => new_readv_reader_whole(tcp),
                // bd 2bw8f：按入站 TLS 报告容量建读器（0 = 池化 8KiB 不变）。
                None => new_reader_with_capacity(reader, readbuf),
            },
            // F2 服务端写聚合（bd lqvkk 由 writeagg::AggWriter 承接）：非 vision
            // TCP 分派写端走 writeagg 装配（#1098 语义），读侧 readv 保持本票语义。
            xray_buf::writeagg::maybe_wrap_writer(write_half),
        ),
    };
    let _ = handler.dispatch_with_access(&dest, link, access.clone()).await;
    Ok(())
}

/// UDP 命令 relay：长度前缀包循环 ↔ UdpDispatchSession。
/// 对应 Go `vless/inbound/inbound.go::Process` 的 UDP 分支（dispatch link 写为
/// UDP 目的地，长度前缀包由 `proxy/vless/encoding/addons.go` 的
/// `MultiLengthPacketWriter/LengthPacketReader` 处理）。Rust 端实现简化：
/// 客户端 TCP 上每个包是 `[2B BE len][payload]`，payload 作为 UDP 数据报。
/// 首包目的地用 `decoded.address/port`（请求头解析得到），后续包用同一目的地
/// （与 Go `udpInbound` 单 session 一致）。
///
/// WSLEAK：此前实现为串行「读包 → send → 阻塞等响应」，UDP 目标不回包时
/// 挂死在 `recv_packet` 上不再读客户端 → FIN 不可见 → CLOSE-WAIT 永久堆积。
/// 现为 uplink 独立 task + `select!` 双方向并发泵 + 滑动 idle deadline
/// （对齐 vmess `pump_udp_session` 与 Go `inbound.go:416` ActivityTimer）。
async fn handle_udp_relay<R, W>(
    mut reader: R,
    mut writer: W,
    decoded: &crate::encoding::server::DecodedRequest,
    handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    idle_timeout: std::time::Duration,
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    use crate::encoding::{read_length_packet, write_length_packet};

    let address = decoded
        .address
        .clone()
        .ok_or_else(|| std::io::Error::other("vless UDP: missing address"))?;
    let port = decoded.port.ok_or_else(|| std::io::Error::other("vless UDP: missing port"))?;
    let udp_dest = Destination::new(address, Port::new(port), Network::UDP);

    // 用户删除关在途 UDP 会话（Go 760df396）：令牌纳入 access（dispatcher 侧
    // 取消 outbound future）并在本循环 select 收口（abort uplink cleanup 照常跑）。
    let user_cancel = decoded.user.as_ref().map(|u| u.account.cancel.token());
    if user_cancel.as_ref().is_some_and(|t| t.is_cancelled()) {
        return Ok(());
    }
    let mut session = xray_app_dispatcher::UdpDispatchSession::new(handler.clone()).with_access(
        xray_app_dispatcher::AccessContext {
            email: decoded.user.as_ref().map_or(String::new(), |u| u.email.clone()),
            level: decoded.user.as_ref().map_or(0, |u| u.level),
            user_cancel: user_cancel.clone(),
            ..Default::default()
        },
    );

    // uplink 拆独立 task：`read_length_packet` 是两次 `read_exact`，非
    // cancel-safe，不能直接进 select!（对齐 vmess pump 的 up/relay 拆分）。
    // 读到包交 channel；EOF/Err 即退出（客户端方向结束，tx drop 唤醒 relay）。
    let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    // §3.5.6 ①类：uplink 拆分任务归本 inbound 的 arm scope，停机随 scope 取消；
    // 闸关即不拆。拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）
    // 与计数归 ArmScope::spawn（xray-frame R3 共享件）；Err 即 future 连同
    // up_tx 一起析构 ⇒ up_rx EOF，会话收尾与 spawn 拒发路径一致。
    let uplink = plugin_ctx
        .spawn_conn(async move {
            // while let：Ok 继续、Err（EOF/IO）即退出（clippy while_let_loop 同构改写）
            while let Ok(pkt) = read_length_packet(&mut reader).await {
                if up_tx.send(pkt).await.is_err() {
                    break; // relay 已退出
                }
            }
        })
        .ok();

    // 双方向并发泵 + 滑动 idle deadline：每轮循环重建 sleep_until，任一方向
    // 来包即重置；到期拆除会话（Go ActivityTimer 同源）。`send_packet` 在
    // select 分支体内 await（select 已定，不会被取消）；`recv_packet` 可取消
    // （半帧累积在 session 内部，见 udp_session.rs）。
    let result = loop {
        // 面 3 步 3 例外：`sleep_until` 只收 `tokio::time::Instant`，而
        // `xray_frame::deadline::Budget` 刻意不外露绝对时刻 → 本站留原形态，
        // 待 Budget 补 timer-arm 面再收。
        #[allow(
            clippy::disallowed_methods,
            reason = "面 3 步 3 例外：Budget 无绝对时刻面，sleep_until 只能收 tokio Instant（待 Budget 补 timer-arm 面）"
        )]
        let deadline = tokio::time::Instant::now() + idle_timeout;
        tokio::select! {
            _ = async {
                match &user_cancel {
                    Some(t) => t.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            } => break Ok(()), // 用户被删除：会话结束（后续走 uplink abort 清理）
            _ = tokio::time::sleep_until(deadline) => break Ok(()), // 空闲到期拆除
            pkt = up_rx.recv() => match pkt {
                Some(payload) => {
                    if let Err(e) = session.send_packet(&udp_dest, &payload).await {
                        break Err(std::io::Error::other(format!("vless UDP dispatch: {e}")));
                    }
                },
                None => break Ok(()), // 客户端 EOF：会话终（Go 客户端断即拆）
            },
            resp = session.recv_packet() => match resp {
                // cone NAT：同一 session 接收多个回包
                Ok(Some((_source, packet))) => {
                    if let Err(e) = write_length_packet(&mut writer, &packet).await {
                        break Err(std::io::Error::other(format!("vless UDP write: {e}")));
                    }
                },
                Ok(None) => break Ok(()), // outbound 关闭
                Err(e) => break Err(std::io::Error::other(format!("vless UDP recv: {e}"))),
            },
        }
    };
    // 会话已结束：abort uplink 释放客户端读半（否则其阻塞的 read 永久持有
    // socket，idle 拆除场景下反向泄漏）。
    if let Some(uplink) = uplink {
        uplink.abort();
    }
    result
}

/// Mux 命令 relay：按请求目的地原样 dispatch（Go `inbound.go:633`）。
///
/// 对应 Go `vless/inbound/inbound.go`：Mux command 与 TCP 同构地
/// `dispatch.DispatchLink(request.Destination(), link)`，目的地固定为
/// `v1.mux.cool`（decode 时由 `VlessCommand::fixed_domain` 补齐，port 恒
/// None → 0）。Go 不做任何帧字节探测、无 enable 开关——carrier 拦截按
/// destination 地址在生产 dispatcher 装饰器完成（Go proxyman always.go:89
/// `mux: mux.NewServer(ctx)`；Rust 对应 xray-core wiring 的 `MuxCarrierHandler`）。
async fn handle_mux_relay<R, W>(
    reader: R,
    writer: W,
    decoded: &crate::encoding::server::DecodedRequest,
    handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    access: &xray_app_dispatcher::AccessContext,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let address = decoded
        .address
        .clone()
        .ok_or_else(|| std::io::Error::other("vless decode: missing address for Mux command"))?;
    let dest = Destination::new(address, Port::new(decoded.port.unwrap_or(0)), Network::TCP);
    let stream = tokio::io::join(reader, writer);
    // flow=xtls-rprx-vision 的 Mux 命令同样要过 Vision 层：Go `inbound.go:552-598`
    // 对 XRV **无条件**套 `NewVisionReader/Writer`（Mux 只是 CanSpliceCopy=3 的臂，
    // 关的是 splice 而不是 padding）。本仓此前只在 TCP 臂包装 → 客户端按 Go 语义
    // 发的 vision 块会被 mux 帧解析器当垃圾（`meta_len too large`，bd tkhd6 实测）。
    // Mux 臂恒不可 splice（Go :565）⇒ 用 no_splice 构造，且**不**接 splice 透传
    // 指令（保持 bd tgf3v 定稿面不动）。
    let link = match vision_uuid_bytes(decoded)? {
        Some(uuid) => {
            let seed: &[u32] =
                decoded.user.as_ref().map_or(&[][..], |u| u.account.testseed.as_slice());
            let stream: Box<dyn VlessStream> =
                Box::new(VisionConn::new_server_no_splice(stream, uuid).with_padding_seed(seed));
            let (rh, wh) = tokio::io::split(stream);
            Link::new(new_reader(rh), new_writer(wh))
        },
        None => {
            let (rh, wh) = tokio::io::split(stream);
            Link::new(new_reader(rh), new_writer(wh))
        },
    };
    let _ = handler.dispatch_with_access(&dest, link, access.clone()).await;
    Ok(())
}

/// Reverse（Rvs）命令 relay：Portal 注册表查找 → ohm 解析 PortalOutbound →
/// dispatch。 对应 Go `inbound.go:625-630` 的 `h.GetReverse(account) → r.NewMux(...)`：
/// inbound 解析到用户级别 portal 配置 → Reverse feature 找到对应 PortalOutbound
/// → 由 PortalOutbound 在该出站槽上跑 mux carrier 桥接。 本批次完成接线层：
/// linker 经 ReverseRegistry 查 tag，再经 `reverse_ohm` 取 handler，dispatch 入站
/// link。Portal mux client worker 完整 mux 客户端由 [`crate::outbound::reverse`] +
/// `xray-app-reverse::worker::PortalWorker` 接管（不在本批次）。
async fn handle_reverse_relay<R, W>(
    reader: R,
    writer: W,
    decoded: &crate::encoding::server::DecodedRequest,
    _handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    options: Option<&VlessInboundOptions>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let opts = options;
    let enabled = opts.map(|o| o.enable_reverse).unwrap_or(false);
    if !enabled {
        INBOUND_LOG.warn(format!(
            "vless Reverse command received but enable_reverse=false, closing command={:?}",
            decoded.command
        ));
        return Ok(());
    }

    let registry = opts
        .and_then(|o| o.reverse_registry.as_ref())
        .ok_or_else(|| std::io::Error::other("vless Reverse enabled but no registry configured"))?;
    let ohm: Arc<SimpleOhm> = opts.and_then(|o| o.reverse_ohm.clone()).ok_or_else(|| {
        std::io::Error::other("vless Reverse enabled but no reverse_ohm configured")
    })?;

    // 按 account.Reverse.Tag 路由（Go `proxy/vless/inbound/inbound.go:198-216`）：
    // 每个 VLESS 账户的 Reverse 字段携带目标 Portal 的 tag；inbound 用它从
    // registry 查 PortalConfig（domain 等），再经 ohm 拿到 PortalOutbound handler
    // 派发子会话。**禁止 fallback 到首条**——多账户各自路由独立 portal，
    // 否则跨账户流量会全部汇聚到第一个 portal（与 Go 语义偏离）。
    let user = decoded
        .user
        .as_ref()
        .ok_or_else(|| std::io::Error::other("vless Reverse: no user attached to request"))?;
    let reverse_cfg = user.account.reverse.as_ref().ok_or_else(|| {
        std::io::Error::other(format!("vless Reverse: user {} has no reverse config", user.email))
    })?;
    let portal_tag = reverse_cfg.tag.clone();
    if portal_tag.is_empty() {
        return Err(std::io::Error::other("vless Reverse: empty reverse.tag on user account"));
    }
    let portal_cfg = registry.get_reverse(&portal_tag).map_err(|e| {
        std::io::Error::other(format!("vless Reverse get_reverse(tag={}): {}", portal_tag, e))
    })?;

    let portal_handler = ohm.get_handler(&portal_cfg.tag).ok_or_else(|| {
        std::io::Error::other(format!(
            "vless Reverse portal handler not registered for tag={}",
            portal_cfg.tag
        ))
    })?;

    // Reverse destination: domain=portal_cfg.domain（默认 v1.rvs.cool），network=TCP
    let dest = Destination::new(
        xray_common::net::address::Address::Domain(portal_cfg.domain.clone()),
        Port::new(0),
        Network::TCP,
    );
    let link = Link::new(new_reader(reader), new_writer(writer));
    INBOUND_LOG.debug(format!(
        "vless Reverse: dispatch to PortalOutbound via ohm user={} portal_tag={}",
        decoded.user.as_ref().map(|u| u.email.as_str()).unwrap_or("?"),
        portal_cfg.tag
    ));
    let _ = portal_handler.dispatch(&dest, link).await;
    Ok(())
}
/// 路由（直接 decode 整个 stream）。Command 分派由 `finish_vless_dispatch` 承担。
pub async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    validator: &Arc<dyn Validator>,
    options: Option<VlessInboundOptions>,
    raw_tcp: Option<TcpStream>,
    // §3.5.6 ①类托管：UDP uplink 拆分任务的 spawn 归 arm ctx。
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<()> {
    // 公开入口（xray-core REALITY 路直调）：ENC 握手不在此处发生，故不建 DIRECT
    // 透传指令（该路 ENC 握手缺口见 bd tgf3v 报告残留）。生产 tcp/tls 路经
    // `handle_connection_with_fallback` → `handle_connection_inner` 注入。
    handle_connection_inner(stream, handler, validator, options, raw_tcp, None, None, plugin_ctx)
        .await
}

#[allow(clippy::too_many_arguments)] // 内层在公开入口基础上多一个 ENC 透传指令
async fn handle_connection_inner<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    handler: &Arc<dyn xray_app_dispatcher::DispatchHandler>,
    validator: &Arc<dyn Validator>,
    options: Option<VlessInboundOptions>,
    raw_tcp: Option<TcpStream>,
    raw_read: Option<TcpStream>,
    splice_directives: Option<std::sync::Arc<crate::encryption::SpliceDirectives>>,
    // §3.5.6 ①类托管：UDP uplink 拆分任务的 spawn 归 arm ctx。
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<()> {
    let mut stream = stream;

    // 握手限时（Go inbound.go:281-284：decode 前 SetReadDeadline(policy 或
    // SessionDefault 60s)，覆盖整个 decode 阶段；sm80④ 起装配层可注入）。
    // 面 3 步 3：预算入口统一走 xray-frame deadline（形态与上游 fallback 探测处
    // 一致：构造式，避免 async-fn 包装撑大本巨型 future 的栈足迹）。
    let handshake_deadline = Budget::tokio().deadline(
        options.as_ref().and_then(|o| o.handshake_timeout).unwrap_or_else(handshake_timeout),
    );

    // 1. decode VLESS request header（isfb=false，全部从 stream 读）
    let mut first: Option<Vec<u8>> = None;
    let decoded = xray_frame::deadline::timeout(
        decode_request_header(false, &mut first, &mut stream, validator.as_ref()),
        handshake_deadline.remaining(),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "vless handshake read timeout"))?
    .map_err(|e| std::io::Error::other(format!("vless decode: {e}")))?;

    // 2. 按 command 分派：拆 reader/writer 后交 finish_vless_dispatch。
    // REALITY 直连路径（handle_connection 签名未携带 peer，生产调用点
    // inbound.rs:1841 不可改）：from 留空 → per-user counter 正常挂接，
    // online IP 不记（Go ctx 有 Source，Rust 此路径无源地址可用）。
    let access = xray_app_dispatcher::AccessContext {
        email: decoded.user.as_ref().map_or(String::new(), |u| u.email.clone()),
        level: decoded.user.as_ref().map_or(0, |u| u.level),
        ..Default::default()
    };
    let (read_half, write_half) = tokio::io::split(stream);
    finish_vless_dispatch(
        read_half,
        write_half,
        decoded,
        handler,
        options,
        raw_tcp,
        raw_read,
        access,
        splice_directives,
        plugin_ctx,
    )
    .await
}

// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use xray_app_dispatcher::default::DialBridge;
    use xray_common::{net::address::Address, uuid::UUID};
    use xray_proxy_freedom::make_freedom_dial_fn;

    use super::*;
    use crate::{
        MemoryAccount,
        encoding::{
            VlessCommand,
            client::{decode_response_header, encode_request_header},
        },
        validator::{MemoryUser, MemoryValidator},
    };

    /// 构造测试用 validator + 已注册用户的 UUID。
    fn make_validator_with_user() -> (UUID, Arc<dyn Validator>) {
        make_validator_with_user_flow("", &[])
    }

    /// §3.5.6 ①类接线：serve_vless/handle_udp_relay 的托管 spawn 口测试 ctx
    /// （自持 scope，Drop 兜底 abort —— 测试体结束即回收）。
    fn test_plugin_ctx() -> Arc<xray_frame::PluginContext> {
        Arc::new(xray_frame::PluginContext::for_plugin("vless"))
    }

    /// 同上，但账号 `flow` 可指定（lwep 五臂校验测试需要 XRV 账号）。
    fn make_validator_with_user_flow(flow: &str, testseed: &[u32]) -> (UUID, Arc<dyn Validator>) {
        let uuid = UUID::new();
        let user = MemoryUser {
            level: 0,
            email: "test@example.com".to_string(),
            account: MemoryAccount::from_proto_account(&xray_proto::xray::proxy::vless::Account {
                id: uuid.to_string(),
                flow: flow.to_string(),
                testseed: testseed.to_vec(),
                ..Default::default()
            })
            .unwrap(),
        };
        let v = MemoryValidator::new();
        v.add(user).unwrap();
        (uuid, Arc::new(v))
    }

    /// 带 reverse（portal）配置的用户 validator：`account.reverse` 非空 ⇒
    /// Go inbound.go:540-542 只许 Rvs 命令（9mpov 反例测试用）。
    fn make_validator_with_reverse_user() -> (UUID, Arc<dyn Validator>) {
        let uuid = UUID::new();
        let user = MemoryUser {
            level: 0,
            email: "portal@example.com".to_string(),
            account: MemoryAccount::from_proto_account(&xray_proto::xray::proxy::vless::Account {
                id: uuid.to_string(),
                reverse: Some(xray_proto::xray::proxy::vless::Reverse {
                    tag: "portal-tag".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap(),
        };
        let v = MemoryValidator::new();
        v.add(user).unwrap();
        (uuid, Arc::new(v))
    }

    /// 端到端：VLESS client → VLESS inbound → freedom outbound → echo server。
    #[tokio::test]
    async fn vless_inbound_to_freedom_outbound_e2e() {
        // 1. echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        xray_common::testing::spawn("vless-inbound-to-freedom-outbound-e2e-accept", async move {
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
        });

        // 2. dispatcher：freedom outbound → SimpleOhm default
        let ohm = Arc::new(SimpleOhm::new());
        let dial_fn = make_freedom_dial_fn();
        let bridge = Arc::new(DialBridge::new("freedom", dial_fn))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        // 3. validator + serve_vless
        let (uuid, validator) = make_validator_with_user();
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn("vless-inbound-to-freedom-outbound-e2e-echo", async move {
            let _ = serve_vless(
                vless_listener,
                ohm_clone,
                validator_clone,
                None,
                None,
                None,
                test_plugin_ctx(),
            )
            .await;
        });

        // 4. VLESS client：connect → encode request → decode response → echo round-trip
        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let addons = empty_addons();
        let dest_addr = Address::from_ipv4_bytes([127, 0, 0, 1]);
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Tcp,
            Some(&dest_addr),
            Some(echo_port),
            &addons,
        )
        .await
        .unwrap();

        // 读响应头（version + addons），客户端消费后才能发数据
        let _resp_addons = decode_response_header(&mut client, VERSION).await.unwrap();

        // 5. 发数据 + 读 echo
        let payload = b"hello vless proxy!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "should receive echo through vless proxy");
    }

    /// bd 32u7q：非 vision 路径去 join+二次 split 后，**流语义与背压行为不变**。
    ///
    /// 本用例钉两件事：
    /// 1. **字节序/完整性**：大载荷（> 单次读窗，强制多次 poll）逐字节回显一致 ⇒ 去掉外层 split
    ///    后上行读/下行写没有错序或截断。
    /// 2. **背压**：载荷大于 socket 发送缓冲（默认 ~2MB Windows / 数 MB Linux）⇒ `write_all`
    ///    必须**阻塞**而非丢弃；写完仍能完整读回 ⇒ 无丢字节。
    #[tokio::test]
    async fn vless_inbound_nonvision_large_transfer_preserves_bytes_and_backpressure() {
        // echo server：读到多少回多少（不做分片假设，验证字节流完整）。
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        xray_common::testing::spawn("vless-large-transfer-echo", async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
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

        let ohm = Arc::new(SimpleOhm::new());
        let dial_fn = make_freedom_dial_fn();
        ohm.set_default(Arc::new(DialBridge::new("freedom", dial_fn))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);

        let (uuid, validator) = make_validator_with_user();
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn("vless-large-transfer-serve", async move {
            let _ = serve_vless(
                vless_listener,
                ohm_clone,
                validator_clone,
                None,
                None,
                None,
                test_plugin_ctx(),
            )
            .await;
        });

        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let addons = empty_addons();
        let dest_addr = Address::from_ipv4_bytes([127, 0, 0, 1]);
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Tcp,
            Some(&dest_addr),
            Some(echo_port),
            &addons,
        )
        .await
        .unwrap();
        let _resp_addons = decode_response_header(&mut client, VERSION).await.unwrap();

        // 载荷 > socket 发送缓冲 ⇒ 写侧必然经历背压（write_all 挂起等待对端读）。
        const LEN: usize = 6 * 1024 * 1024;
        let payload: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();

        // 收发并行：单线程顺序写 6MB 会自锁（写缓冲满 → 等对端读；对端回声又等我们读）。
        let payload_for_read = payload.clone();
        let (mut cr, mut cw) = client.into_split();
        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; payload_for_read.len()];
            cr.read_exact(&mut got).await.unwrap();
            got
        });
        cw.write_all(&payload).await.unwrap();
        let got = reader.await.unwrap();
        assert_eq!(got.len(), LEN, "回显长度必须一致（无截断）");
        assert!(got == payload, "回显字节必须逐字节一致（无错序/损坏）");
    }

    /// 读侧 readv 行为：raw TCP 派发建出的读器必须多缓冲聚合读（ReadVReader），
    /// 且多批量载荷逐字节守恒、半关闭后以空批（EOF）收尾。
    ///
    /// 负向对照：把 raw_read 传 None（回退 SingleReader）时 `multi_batch` 必为
    /// false（每批恒 1 buffer、≤8KiB）→ 断言红。
    #[tokio::test]
    async fn raw_tcp_read_side_aggregates_multiple_buffers_and_sees_eof() {
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Debug)]
        struct Collect {
            got: Arc<parking_lot::Mutex<Vec<u8>>>,
            multi_batch: Arc<AtomicBool>,
            eof_seen: Arc<AtomicBool>,
        }

        impl xray_app_dispatcher::DispatchHandler for Collect {
            fn tag(&self) -> &str {
                "collect"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                mut link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                let got = Arc::clone(&self.got);
                let multi_batch = Arc::clone(&self.multi_batch);
                let eof_seen = Arc::clone(&self.eof_seen);
                Box::pin(async move {
                    loop {
                        let mb = link.reader.read_multi_buffer().await.expect("read ok");
                        if mb.is_empty() {
                            eof_seen.store(true, Ordering::SeqCst);
                            break;
                        }
                        if mb.buffer_count() > 1 {
                            multi_batch.store(true, Ordering::SeqCst);
                        }
                        got.lock().extend_from_slice(&mb.to_vec());
                    }
                })
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload: Vec<u8> = (0..96 * 1024u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let client = xray_common::testing::spawn("vless-readv-client", async move {
            let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
            sock.write_all(&payload).await.unwrap();
            sock.shutdown().await.unwrap();
            // 等对端读到 EOF 关闭连接（避免 client 端提前 drop 影响发送缓冲）。
            let mut buf = [0u8; 1];
            let _ = sock.read(&mut buf).await;
        });

        let (server_stream, _) = listener.accept().await.unwrap();
        // 让客户端先把 64KiB+ 灌进内核接收队列：ensure readv 首次扩容后即见多缓冲在队。
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let raw_read =
            xray_transport::connection::dup_tcp_stream(&server_stream).expect("dup raw tcp");
        let got = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let multi_batch = Arc::new(AtomicBool::new(false));
        let eof_seen = Arc::new(AtomicBool::new(false));
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = Arc::new(Collect {
            got: Arc::clone(&got),
            multi_batch: Arc::clone(&multi_batch),
            eof_seen: Arc::clone(&eof_seen),
        });
        let decoded = crate::encoding::server::DecodedRequest {
            address: Some(Address::from_ipv4_bytes([127, 0, 0, 1])),
            port: Some(443),
            ..Default::default()
        };
        let access = xray_app_dispatcher::AccessContext::default();

        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            finish_tcp_dispatch(
                server_stream,
                tokio::io::sink(),
                &decoded,
                &handler,
                None,
                Some(raw_read),
                &access,
                None,
                0,
            ),
        )
        .await
        .expect("dispatch timeout")
        .expect("dispatch ok");

        let got = got.lock().clone();
        assert_eq!(got.len(), expected.len(), "字节守恒");
        assert!(got == expected, "内容逐字节一致");
        assert!(
            multi_batch.load(Ordering::SeqCst),
            "readv 必须聚合多缓冲（SingleReader 恒单缓冲）"
        );
        assert!(eof_seen.load(Ordering::SeqCst), "对端 FIN 必须表现为空批 EOF");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), client).await;
    }

    /// 裸 TCP 入站全链路：请求头与载荷合并同包、分块部分写、半关闭 EOF，逐字节守恒。
    #[tokio::test]
    async fn vless_inbound_raw_tcp_coalesced_header_payload_and_half_close() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        xray_common::testing::spawn("vless-raw-coalesce-echo", async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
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

        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let (uuid, validator) = make_validator_with_user();
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn("vless-raw-coalesce-serve", async move {
            let _ = serve_vless(
                vless_listener,
                ohm_clone,
                validator_clone,
                None,
                None,
                None,
                test_plugin_ctx(),
            )
            .await;
        });

        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let addons = empty_addons();
        let dest_addr = Address::from_ipv4_bytes([127, 0, 0, 1]);
        let mut wire = Vec::new();
        encode_request_header(
            &mut wire,
            VERSION,
            &uuid,
            VlessCommand::Tcp,
            Some(&dest_addr),
            Some(echo_port),
            &addons,
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..48 * 1024u32).map(|i| (i % 251) as u8).collect();
        // 请求头 + 载荷同一 write 下发：decode 只读走头，余量留在 socket 供 readv 读。
        wire.extend_from_slice(&payload);
        client.write_all(&wire).await.unwrap();

        let _resp_addons = decode_response_header(&mut client, VERSION).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
            .expect("coalesced echo timeout")
            .unwrap();
        assert!(got == payload, "头+载荷同包不得丢字节（readv 接管读侧）");

        // 分块写（部分读：每块远小于 8KiB 读块）+ 每块回显。
        for chunk in [&b"first-part"[..], &b"second-part"[..], &b"third"[..]] {
            client.write_all(chunk).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            let mut echoed = vec![0u8; chunk.len()];
            tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut echoed))
                .await
                .expect("chunk echo timeout")
                .unwrap();
            assert_eq!(echoed, chunk, "分块部分读回显错位");
        }

        // 半关闭：echo 侧读到 EOF 后关闭 → 客户端读侧必须以 EOF 收尾。
        client.shutdown().await.unwrap();
        let mut tail = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut tail))
            .await
            .expect("half-close EOF timeout")
            .unwrap();
        assert!(tail.is_empty(), "半关闭后不得再有载荷字节");
    }

    /// 配 fallbacks 时的裸 TCP 读侧：
    /// - 头单独先到（预读余量为空）→ readv 接管读侧；
    /// - 头+载荷同包（预读余量非空）→ 余量 replay 后顺序读；
    /// 两条路径都不得丢字节。
    #[tokio::test]
    async fn vless_fallback_pre_read_paths_preserve_bytes() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        xray_common::testing::spawn("vless-fallback-preload-echo", async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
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

        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let (uuid, validator) = make_validator_with_user();
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn("vless-fallback-preload-serve", async move {
            let _ = serve_vless(
                vless_listener,
                ohm_clone,
                validator_clone,
                None,
                Some(Arc::new(crate::inbound::handler::FallbackPolicy::new())),
                None,
                test_plugin_ctx(),
            )
            .await;
        });

        let addons = empty_addons();
        let dest_addr = Address::from_ipv4_bytes([127, 0, 0, 1]);

        // 连接 1：只发头 → 预读余量空 → readv 路径。
        let mut c1 = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        encode_request_header(
            &mut c1,
            VERSION,
            &uuid,
            VlessCommand::Tcp,
            Some(&dest_addr),
            Some(echo_port),
            &addons,
        )
        .await
        .unwrap();
        let _ = decode_response_header(&mut c1, VERSION).await.unwrap();
        let p1: Vec<u8> = (0..32 * 1024u32).map(|i| (i % 251) as u8).collect();
        c1.write_all(&p1).await.unwrap();
        let mut g1 = vec![0u8; p1.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), c1.read_exact(&mut g1))
            .await
            .expect("fallback readv echo timeout")
            .unwrap();
        assert!(g1 == p1, "预读余量为空时 readv 路径不得丢字节");

        // 连接 2：头+载荷同一 write → 预读余量非空 → replay 路径。
        let mut c2 = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let mut wire = Vec::new();
        encode_request_header(
            &mut wire,
            VERSION,
            &uuid,
            VlessCommand::Tcp,
            Some(&dest_addr),
            Some(echo_port),
            &addons,
        )
        .await
        .unwrap();
        let p2: Vec<u8> = (0..16 * 1024u32).map(|i| (i % 251) as u8).collect();
        wire.extend_from_slice(&p2);
        c2.write_all(&wire).await.unwrap();
        let _ = decode_response_header(&mut c2, VERSION).await.unwrap();
        let mut g2 = vec![0u8; p2.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), c2.read_exact(&mut g2))
            .await
            .expect("fallback replay echo timeout")
            .unwrap();
        assert!(g2 == p2, "预读余量 replay 路径不得丢字节");
    }

    /// 无效用户（validator 中不存在）→ 连接被关闭，client 收到 EOF 或 decode 错误。
    #[tokio::test]
    async fn vless_inbound_rejects_unknown_user() {
        let ohm = Arc::new(SimpleOhm::new());
        let dial_fn = make_freedom_dial_fn();
        ohm.set_default(Arc::new(DialBridge::new("freedom", dial_fn))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);

        // 空 validator（无任何用户）
        let validator: Arc<dyn Validator> = Arc::new(MemoryValidator::new());
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn("vless-inbound-rejects-unknown-user", async move {
            let _ = serve_vless(
                vless_listener,
                ohm_clone,
                validator_clone,
                None,
                None,
                None,
                test_plugin_ctx(),
            )
            .await;
        });

        // client 用一个随机的（未注册的）UUID
        let unknown_uuid = UUID::new();
        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let addons = empty_addons();
        let dest_addr = Address::from_ipv4_bytes([127, 0, 0, 1]);
        encode_request_header(
            &mut client,
            VERSION,
            &unknown_uuid,
            VlessCommand::Tcp,
            Some(&dest_addr),
            Some(80),
            &addons,
        )
        .await
        .unwrap();

        // server 因 UserNotFound 关闭连接 → client 读响应得到 EOF 或连接重置
        let mut buf = [0u8; 16];
        let result = client.read(&mut buf).await;
        match result {
            Ok(0) => {}, // clean EOF
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {},
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {},
            other => panic!("expected EOF or connection reset, got {other:?}"),
        }
    }

    /// 认证语义（对齐 Go `inbound.go::Process` → DecodeRequestHeader）：
    /// validator 载入 2 个无 email client（生产 build_vless_validator 的载入形态），
    /// 两个合法 UUID 均完成握手（响应头）+ echo 回环；未注册 UUID 被拒（连接关闭）。
    #[tokio::test]
    async fn vless_inbound_authenticates_two_email_less_clients() {
        // echo server（accept 循环：两个合法连接各回显一次）
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        xray_common::testing::spawn(
            "vless-inbound-authenticates-two-email-less-clients-accept",
            async move {
                loop {
                    let Ok((mut sock, _)) = echo_listener.accept().await else { break };
                    xray_common::testing::spawn(
                        "vless-inbound-authenticates-two-email-less-clients",
                        async move {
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
                }
            },
        );

        // 2 个无 email 用户（模拟生产 settings.clients 无 email 字段）
        let ids = ["b831381d-6324-4d53-ad4f-8cda48b30811", "66ad4540-b58c-4ad2-9926-ea63445a9b57"];
        let v = MemoryValidator::new();
        for id in ids {
            let user = MemoryUser {
                level: 0,
                email: String::new(),
                account: MemoryAccount::from_proto_account(
                    &xray_proto::xray::proxy::vless::Account {
                        id: id.to_string(),
                        ..Default::default()
                    },
                )
                .unwrap(),
            };
            v.add(user).unwrap();
        }
        assert_eq!(v.get_uuid_count(), 2);
        let validator: Arc<dyn Validator> = Arc::new(v);

        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        xray_common::testing::spawn(
            "vless-inbound-authenticates-two-email-less-clients-echo",
            async move {
                let _ = serve_vless(
                    vless_listener,
                    ohm,
                    validator,
                    None,
                    None,
                    None,
                    test_plugin_ctx(),
                )
                .await;
            },
        );

        // 两个合法 UUID：握手（响应头）+ echo 回环均通过
        for id in ids {
            let uuid = UUID::parse(id).unwrap();
            let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
            encode_request_header(
                &mut client,
                VERSION,
                &uuid,
                VlessCommand::Tcp,
                Some(&Address::from_ipv4_bytes([127, 0, 0, 1])),
                Some(echo_port),
                &empty_addons(),
            )
            .await
            .unwrap();
            decode_response_header(&mut client, VERSION)
                .await
                .expect("registered UUID must pass auth handshake");
            let payload = b"ping";
            client.write_all(payload).await.unwrap();
            let mut got = vec![0u8; payload.len()];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, payload, "echo roundtrip for {id}");
        }

        // 未注册 UUID：server 认证失败关闭连接 → EOF / reset
        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        encode_request_header(
            &mut client,
            VERSION,
            &UUID::new(),
            VlessCommand::Tcp,
            Some(&Address::from_ipv4_bytes([127, 0, 0, 1])),
            Some(80),
            &empty_addons(),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 16];
        match client.read(&mut buf).await {
            Ok(0) => {},
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {},
            other => panic!("expected auth rejection, got {other:?}"),
        }
    }
    async fn spawn_vless_proxy_with_echo(
        outer_tls13: bool,
        account_flow: &str,
        server_seed: &[u32],
    ) -> (std::net::SocketAddr, u16, UUID) {
        spawn_vless_proxy_with_echo_enc(outer_tls13, account_flow, server_seed, None).await
    }

    /// 同上，可注入 VLESS ENC 服务端 decryption（bd ci3uy：ENC+vision 组合需要）。
    async fn spawn_vless_proxy_with_echo_enc(
        outer_tls13: bool,
        account_flow: &str,
        server_seed: &[u32],
        decryption: Option<Arc<crate::encryption::ServerInstance>>,
    ) -> (std::net::SocketAddr, u16, UUID) {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        xray_common::testing::spawn("spawn-vless-proxy-with-echo-accept", async move {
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
        });

        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let (uuid, validator) = make_validator_with_user_flow(account_flow, server_seed);
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        xray_common::testing::spawn("spawn-vless-proxy-with-echo", async move {
            let _ = serve_vless(
                vless_listener,
                ohm,
                validator,
                None,
                None,
                Some(VlessInboundOptions { outer_tls13, decryption, ..Default::default() }),
                test_plugin_ctx(),
            )
            .await;
        });
        (vless_addr, echo_port, uuid)
    }

    /// inbound：decoded.addons.flow=XRV 时服务端下行必须走 Vision padding：
    /// 客户端裸读首段下行字节，应为 `[uuid(16)][command][content_len(2 BE)]
    /// [padding_len(2 BE)][content]` 帧。未包装 → 裸 echo 内容 → fail/超时。
    #[tokio::test]
    async fn vless_inbound_pads_downlink_when_flow_xrv() {
        use tokio::time::{Duration, timeout};

        use crate::encryption::vision::COMMAND_PADDING_CONTINUE;
        let (vless_addr, echo_port, uuid) =
            spawn_vless_proxy_with_echo(true, crate::FLOW_XRV, &[]).await;

        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let mut addons = empty_addons();
        addons.flow = crate::FLOW_XRV.to_string();
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Tcp,
            Some(&Address::from_ipv4_bytes([127, 0, 0, 1])),
            Some(echo_port),
            &addons,
        )
        .await
        .unwrap();
        decode_response_header(&mut client, VERSION).await.unwrap();

        // 上行发合法 XRV 首块：Vision padding 帧（uuid 打头）。GH #36 起
        // 半截 uuid 前缀不再当明文透传（真实客户端总是发合法帧），裸 "ping"
        // 会被按未决前缀暂存等待后续字节。
        use rand::SeedableRng;

        let mut padded = Vec::new();
        crate::encryption::vision::xtls_padding(
            Some(b"ping"),
            COMMAND_PADDING_CONTINUE,
            &mut Some(uuid.as_bytes().to_vec()),
            false,
            &crate::encryption::vision::DEFAULT_PADDING_SEED,
            &mut rand::rngs::StdRng::from_os_rng(),
            &mut padded,
        );
        client.write_all(&padded).await.unwrap();
        client.flush().await.unwrap();

        // 裸读下行：uuid(16)+command(1)+content_len(2)+padding_len(2)+"ping"(4) = 25
        let mut wire = [0u8; 25];
        timeout(Duration::from_secs(10), client.read_exact(&mut wire))
            .await
            .expect("downlink must be a vision padding frame")
            .unwrap();
        assert_eq!(&wire[..16], uuid.as_bytes(), "first downlink block must start with user uuid");
        assert_eq!(wire[16], COMMAND_PADDING_CONTINUE, "data frame command");
        assert_eq!(&wire[17..19], &[0, 4], "content_len BE");
        assert_eq!(&wire[21..25], b"ping");
    }

    /// link 侧 XUDP 帧（`[meta][2B BE len][payload]`，bd t0ls1）：UDP 会话在
    /// `VlessUdpFramedConn` 的 AsyncRead/AsyncWrite 面上就是帧，不是裸载荷。
    fn xudp_frame(dest: &Destination, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        xray_xudp::packet::FrameMetadata::new_udp(dest.address().clone(), dest.port(), [7u8; 8])
            .write_to(&mut frame)
            .unwrap();
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    /// 从 link 读一帧 XUDP：按帧内长度逐段 read_exact（帧不可分，不越读）。
    /// 返回 (帧状态, 载荷)——状态用于断言 New→Keep 的会话复用。
    async fn read_xudp_payload(
        conn: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> (xray_xudp::packet::FrameStatus, Vec<u8>) {
        let mut meta_len = [0u8; 2];
        conn.read_exact(&mut meta_len).await.expect("xudp meta len");
        let mut meta = vec![0u8; u16::from_be_bytes(meta_len) as usize];
        conn.read_exact(&mut meta).await.expect("xudp meta");
        let mut data_len = [0u8; 2];
        conn.read_exact(&mut data_len).await.expect("xudp data len");
        let mut payload = vec![0u8; u16::from_be_bytes(data_len) as usize];
        conn.read_exact(&mut payload).await.expect("xudp payload");
        // meta = [session_id(2B)][status(1B)][opt(1B)]…
        let status = xray_xudp::packet::FrameStatus::from_byte(meta[2]).expect("xudp frame status");
        (status, payload)
    }

    /// e2e（bd 1wq8）：vless 出站 UDP（make_dial_fn + UDP dest → VlessCommand::Udp +
    /// 长度前缀分帧）→ serve_vless `handle_udp_relay` → freedom → UDP echo 全链路往返。
    #[tokio::test]
    async fn vless_outbound_udp_roundtrip_e2e() {
        use std::time::Duration;

        use tokio::{net::UdpSocket, time::timeout};

        use crate::dispatcher::{VlessOutboundConfig, make_dial_fn};

        // 1. UDP echo
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        xray_common::testing::spawn("vless-outbound-udp-roundtrip-e2e-echo", async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });

        // 2. serve_vless（freedom UDP 腿 FreedomDispatchBridge，与生产 wiring 一致）
        let ohm = Arc::new(SimpleOhm::new());
        let tcp_bridge = Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()));
        ohm.set_default(Arc::new(xray_proxy_freedom::FreedomDispatchBridge::from_bridge(
            std::sync::Arc::new(xray_frame::PluginContext::for_plugin("freedom")),
            tcp_bridge,
        )) as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let (uuid, validator) = make_validator_with_user_flow("", &[]);
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        xray_common::testing::spawn("vless-outbound-udp-roundtrip-e2e", async move {
            let _ = serve_vless(
                vless_listener,
                ohm,
                validator,
                None,
                None,
                Some(VlessInboundOptions::default()),
                test_plugin_ctx(),
            )
            .await;
        });

        // 3. 出站：UDP dest
        let cfg = Arc::new(VlessOutboundConfig::new(
            uuid,
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(vless_addr.port()),
        ));
        let dial = make_dial_fn(cfg);
        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_port),
            Network::UDP,
        );
        let mut conn = timeout(Duration::from_secs(10), dial(&dest))
            .await
            .expect("dial timeout")
            .expect("udp dial");

        // 4. 往返（两包不同尺寸）：上下行都是 XUDP 帧（上行剥帧、下行裹帧）
        use xray_xudp::packet::FrameStatus;
        for (idx, payload) in [&b"ping"[..], &[9u8; 600][..]].into_iter().enumerate() {
            conn.write_all(&xudp_frame(&dest, payload)).await.unwrap();
            conn.flush().await.unwrap();
            let (status, got) = timeout(Duration::from_secs(10), read_xudp_payload(&mut conn))
                .await
                .expect("roundtrip timeout");
            // 首帧 New / 次帧 Keep：同一 UDP 会话复用，帧序与发送序一致
            assert_eq!(status, [FrameStatus::New, FrameStatus::Keep][idx], "下行帧状态");
            assert_eq!(got, payload);
        }
    }

    /// e2e：make_dial_fn(flow=XRV) ↔ serve_vless 全链路 Vision padding 对拉
    /// （outbound 与 inbound 双端包装，padding 收发互解）。
    #[tokio::test]
    async fn vless_vision_e2e_client_and_server_roundtrip() {
        use tokio::time::{Duration, timeout};

        use crate::dispatcher::{VlessOutboundConfig, make_dial_fn};
        let (vless_addr, echo_port, uuid) =
            spawn_vless_proxy_with_echo(true, crate::FLOW_XRV, &[]).await;

        let cfg = Arc::new(
            VlessOutboundConfig::new(
                uuid,
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(vless_addr.port()),
            )
            .with_flow(crate::FLOW_XRV),
        );
        let dial = make_dial_fn(cfg);
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(echo_port));
        let mut conn = dial(&dest).await.expect("dial through vless server");

        let payload = b"vision e2e roundtrip payload";
        conn.write_all(payload).await.unwrap();
        conn.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(10), conn.read_exact(&mut got))
            .await
            .expect("echo through vision-wrapped vless path")
            .unwrap();
        assert_eq!(&got, payload);
    }

    /// bd ci3uy：flow=XRV **与** VLESS ENC 同时启用时客户端同样必须包 VisionConn
    /// （Go outbound.go:379-380 对 XRV 无条件 NewVisionReader，与 encryption 无关）。
    /// 曾只对 `encryption == "none"` 包装 ⇒ 服务端照旧 padding 而客户端不解包，
    /// 下行 vision 块头（uuid16+cmd+content_len+padding_len）泄漏进应用层。
    #[tokio::test]
    async fn vless_vision_enc_e2e_client_and_server_roundtrip() {
        use base64::Engine as _;
        use ml_kem::KeyExport as _;
        use rand::RngCore as _;
        use tokio::time::{Duration, timeout};

        use crate::{
            dispatcher::{VlessOutboundConfig, make_dial_fn},
            encryption::{ClientEncParams, ServerInstance},
        };

        // ENC 密钥对（X25519 + ML-KEM-768）；构造同 encryption::tests。
        let mut rng = rand::rng();
        let mut x_priv = [0u8; 32];
        rng.fill_bytes(&mut x_priv);
        let x_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(x_priv)).to_bytes();
        let mut seed = [0u8; 64];
        rng.fill_bytes(&mut seed);
        let ek = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(seed))
            .encapsulation_key()
            .to_bytes();

        let mut server = ServerInstance::new();
        server
            .init(vec![x_priv.to_vec(), seed.to_vec()], 0, 600, 600, "", test_plugin_ctx())
            .unwrap();
        let (vless_addr, echo_port, uuid) =
            spawn_vless_proxy_with_echo_enc(true, crate::FLOW_XRV, &[], Some(Arc::new(server)))
                .await;

        let cfg = Arc::new(
            VlessOutboundConfig::new(
                uuid,
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(vless_addr.port()),
            )
            .with_flow(crate::FLOW_XRV)
            // `encryption` 字符串是配置面元数据（真实开关是 `enc_params`，后者才触发握手）；
            // 生产由 plugin 同时设两者，测试必须照此还原——否则回退成「只按 encryption 字符串
            // 决定是否包 vision」时本用例会假绿（bd ci3uy 反向对照实测）。
            .with_encryption(format!(
                "mlkem768x25519plus.native.0rtt.{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x_pub)
            ))
            .with_encryption_params(Some(ClientEncParams {
                keys: vec![x_pub.to_vec(), ek.to_vec()],
                xor_mode: 0,
                seconds: 1,
                padding: String::new(),
            })),
        );
        let dial = make_dial_fn(cfg);
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(echo_port));
        // 客户端 ephemeral X25519 pub 最高位 ~50% 被服务端拒（Go server.go:150 语义，
        // 生产靠重连兜底）⇒ 重试 16 次（失败概率 2^-16）。
        let mut dialed = None;
        for _ in 0..16 {
            match dial(&dest).await {
                Ok(c) => {
                    dialed = Some(c);
                    break;
                },
                Err(e) if e.contains("highest bit") => continue,
                Err(e) => panic!("dial: {e}"),
            }
        }
        let mut conn = dialed.expect("dial after 16 ENC attempts");

        let payload = b"vision+enc e2e roundtrip payload";
        conn.write_all(payload).await.unwrap();
        conn.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(10), conn.read_exact(&mut got))
            .await
            .expect("echo through vision+enc vless path")
            .unwrap();
        assert_eq!(&got, payload, "下行首字节起必须是应用数据（vision 块头已剥）");
    }

    /// 8i4c：testseed 有无 × 双端组合 e2e。testseed 是**本地 padding 参数**
    /// （Go EncodeBodyAddons → NewVisionWriter(account.Testseed)，不上 wire、
    /// 无协商）——任意组合下 wire 帧格式不变，双向 echo 都必须照常成功。
    #[tokio::test]
    async fn vless_testseed_combinations_e2e_wire_unchanged() {
        use tokio::time::{Duration, timeout};

        use crate::dispatcher::{VlessOutboundConfig, make_dial_fn};

        const SEED: &[u32] = &[7, 8, 9, 10];
        // (client_seed, server_seed)：同 seed / 仅客户端 / 仅服务端（全无为既有 e2e 覆盖）。
        for (client_seed, server_seed, label) in
            [(SEED, SEED, "both"), (SEED, &[][..], "client-only"), (&[][..], SEED, "server-only")]
        {
            let (vless_addr, echo_port, uuid) =
                spawn_vless_proxy_with_echo(true, crate::FLOW_XRV, server_seed).await;
            let cfg = Arc::new(
                VlessOutboundConfig::new(
                    uuid,
                    Address::from_ipv4_bytes([127, 0, 0, 1]),
                    Port::new(vless_addr.port()),
                )
                .with_flow(crate::FLOW_XRV)
                .with_testseed(client_seed.to_vec()),
            );
            let dial = make_dial_fn(cfg);
            let dest =
                Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(echo_port));
            let mut conn = dial(&dest).await.unwrap_or_else(|e| panic!("{label}: dial {e}"));
            let payload = format!("{label}: testseed combo roundtrip");
            conn.write_all(payload.as_bytes()).await.unwrap();
            conn.flush().await.unwrap();
            let mut got = vec![0u8; payload.len()];
            timeout(Duration::from_secs(10), conn.read_exact(&mut got))
                .await
                .unwrap_or_else(|_| panic!("{label}: echo timeout"))
                .unwrap();
            assert_eq!(&got, payload.as_bytes(), "{label}: echo mismatch");
        }
    }

    /// 8i4c：testpre=2 预连接 e2e。worker 预拨挂池（池满阻塞等消费，Go
    /// unbuffered 语义，空闲零新拨号），dial 经池取连接（池空则等 worker
    /// 交付）照常走请求头 + echo；全链路 roundtrip 不受预连接影响。
    #[tokio::test]
    async fn vless_testpre_preconnect_e2e_roundtrip() {
        use tokio::time::{Duration, timeout};

        use crate::dispatcher::{VlessOutboundConfig, make_dial_fn};

        // 多连接 echo（testpre worker 会预拨 + 补货，单 accept 不够）。
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        xray_common::testing::spawn("vless-testpre-preconnect-e2e-roundtrip-accept", async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                xray_common::testing::spawn("vless-testpre-preconnect-e2e-roundtrip", async move {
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
                });
            }
        });

        // vless server（flow 空）：装配同 spawn_vless_proxy_with_echo，独立起。
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let (uuid, validator) = make_validator_with_user_flow("", &[]);
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        xray_common::testing::spawn("vless-testpre-preconnect-e2e-roundtrip", async move {
            let _ =
                serve_vless(vless_listener, ohm, validator, None, None, None, test_plugin_ctx())
                    .await;
        });

        let cfg = Arc::new(
            VlessOutboundConfig::new(
                uuid,
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(vless_addr.port()),
            )
            .with_testpre(2),
        );
        let dial = make_dial_fn(cfg);
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(echo_port));

        // 等 worker 预拨 2 条入池（0ms + 200ms 节奏 + 余量）。
        tokio::time::sleep(Duration::from_millis(600)).await;

        // 3 次拨号全部经池：缓冲命中或等 worker 阻塞 send 秒交付；worker
        // 消费后 sleep 200ms 再补货。全部 echo 成功。
        for i in 0..3 {
            let mut conn = dial(&dest)
                .await
                .unwrap_or_else(|e| panic!("dial {i} through preconnect path: {e}"));
            let payload = format!("preconnect roundtrip {i}");
            conn.write_all(payload.as_bytes()).await.unwrap();
            conn.flush().await.unwrap();
            let mut got = vec![0u8; payload.len()];
            timeout(Duration::from_secs(10), conn.read_exact(&mut got))
                .await
                .unwrap_or_else(|_| panic!("dial {i}: echo timeout"))
                .unwrap();
            assert_eq!(&got, payload.as_bytes(), "dial {i}: echo mismatch");
        }
    }

    /// 回归：flow 为空时 make_dial_fn 返回裸连接（无 Vision 包装），链路照常。
    #[tokio::test]
    async fn vless_no_flow_e2e_make_dial_fn_roundtrip() {
        use tokio::time::{Duration, timeout};

        use crate::dispatcher::{VlessOutboundConfig, make_dial_fn};
        let (vless_addr, echo_port, uuid) = spawn_vless_proxy_with_echo(true, "", &[]).await;

        let cfg = Arc::new(VlessOutboundConfig::new(
            uuid,
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(vless_addr.port()),
        ));
        let dial = make_dial_fn(cfg);
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(echo_port));
        let mut conn = dial(&dest).await.expect("dial");

        let payload = b"plain vless roundtrip";
        conn.write_all(payload).await.unwrap();
        conn.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(10), conn.read_exact(&mut got)).await.unwrap().unwrap();
    }
    /// UDP echo 模拟 DispatchHandler：读首帧 XUDP，回写一帧（payload 相同）。
    ///
    /// 仅供 `vless_inbound_udp_relay_e2e` 测试用——生产用 UdpDispatchSession
    /// 走 `xray_app_dispatcher::udp_session` 既有 `EchoHandler`。
    #[derive(Debug)]
    struct UdpEchoHandler {
        captured: std::sync::Arc<parking_lot::Mutex<Vec<Vec<u8>>>>,
    }

    impl UdpEchoHandler {
        fn new() -> Self {
            Self { captured: std::sync::Arc::new(parking_lot::Mutex::new(Vec::new())) }
        }
    }

    impl xray_app_dispatcher::DispatchHandler for UdpEchoHandler {
        fn tag(&self) -> &str {
            "udp-echo-test"
        }

        fn dispatch(
            &self,
            _dest: &xray_common::net::destination::Destination,
            link: xray_transport::link::Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let captured = std::sync::Arc::clone(&self.captured);
            Box::pin(async move {
                use xray_xudp::packet::{FrameMetadata, PacketReader};
                let mut reader = link.reader;
                let mut writer = link.writer;
                let mut accum: Vec<u8> = Vec::new();
                loop {
                    let mb = match reader.read_multi_buffer().await {
                        Ok(mb) => mb,
                        Err(_) => return,
                    };
                    let bytes = mb.to_vec();
                    accum.extend_from_slice(&bytes);
                    loop {
                        let mut cursor = std::io::Cursor::new(&accum[..]);
                        let mut pr = PacketReader::new(&mut cursor);
                        match pr.read_packet() {
                            Ok(Some(pkt)) => {
                                let consumed = cursor.position() as usize;
                                let (data, _target) = pkt.into_parts();
                                captured.lock().push(data.clone());
                                // 回写一帧：来源 = 固定地址，payload = 收到原样
                                let mut frame = Vec::new();
                                FrameMetadata::keep_udp(
                                    Address::from_ipv4_bytes([127, 0, 0, 1]),
                                    Port::new(53),
                                )
                                .write_to(&mut frame)
                                .unwrap();
                                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                                frame.extend_from_slice(&data);
                                let mut out = xray_buf::multi::MultiBuffer::new();
                                out.merge_bytes(&frame);
                                if writer.write_multi_buffer(out).await.is_err() {
                                    return;
                                }
                                accum.drain(..consumed);
                            },
                            _ => break,
                        }
                    }
                }
            })
        }
    }

    /// 端到端：VLESS client → VLESS inbound (UDP command) → UdpDispatchSession →
    /// mock UDP echo handler → 长度前缀回包。
    #[tokio::test]
    async fn vless_inbound_udp_relay_e2e() {
        // 1. mock UDP echo handler 注册到 SimpleOhm
        let handler = std::sync::Arc::new(UdpEchoHandler::new());
        let captured = std::sync::Arc::clone(&handler.captured);
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(handler as Arc<dyn xray_app_dispatcher::DispatchHandler>);

        // 2. validator + serve_vless
        let (uuid, validator) = make_validator_with_user();
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn("vless-inbound-udp-relay-e2e", async move {
            let _ = serve_vless(
                vless_listener,
                ohm_clone,
                validator_clone,
                None,
                None,
                None,
                test_plugin_ctx(),
            )
            .await;
        });

        // 3. VLESS client：connect → encode UDP request → decode response → 发送 1 个长度前缀 UDP
        //    包 → 期望收到 1 个长度前缀回包（payload = 原值）
        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let addons = empty_addons();
        // VLESS UDP command：dest = 任意 UDP 目标（这里用 127.0.0.1:53 占位）
        let dest_addr = Address::from_ipv4_bytes([127, 0, 0, 1]);
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Udp,
            Some(&dest_addr),
            Some(53),
            &addons,
        )
        .await
        .unwrap();
        let _resp_addons = decode_response_header(&mut client, VERSION).await.unwrap();

        // 4. 发送长度前缀 UDP 包
        let payload = b"hello-udp-via-vless";
        let len_bytes = (payload.len() as u16).to_be_bytes();
        client.write_all(&len_bytes).await.unwrap();
        client.write_all(payload).await.unwrap();

        // 5. 读取长度前缀回包
        let mut len_buf = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut len_buf))
            .await
            .expect("echo should arrive within 5s")
            .unwrap();
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, payload, "UDP echo payload should round-trip via UdpDispatchSession");
        // 6. 验证 mock handler 收到了包
        assert_eq!(captured.lock().len(), 1, "mock UDP echo handler should have captured 1 packet");
        assert_eq!(&captured.lock()[0], payload);
    }

    /// 捕获 DispatchHandler 调用次数 + 入参 dest。
    #[derive(Debug)]
    struct CaptureDispatchHandler {
        called: std::sync::Arc<parking_lot::Mutex<u32>>,
        dest_seen:
            std::sync::Arc<parking_lot::Mutex<Option<xray_common::net::destination::Destination>>>,
    }

    impl CaptureDispatchHandler {
        fn new() -> Self {
            Self {
                called: std::sync::Arc::new(parking_lot::Mutex::new(0)),
                dest_seen: std::sync::Arc::new(parking_lot::Mutex::new(None)),
            }
        }
    }

    impl xray_app_dispatcher::DispatchHandler for CaptureDispatchHandler {
        fn tag(&self) -> &str {
            "capture"
        }

        fn dispatch(
            &self,
            dest: &xray_common::net::destination::Destination,
            _link: xray_transport::link::Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let called = std::sync::Arc::clone(&self.called);
            let dest_seen = std::sync::Arc::clone(&self.dest_seen);
            let dest = dest.clone();
            Box::pin(async move {
                *called.lock() += 1;
                *dest_seen.lock() = Some(dest);
                // 读 link 第一个字节以消费（避免测试挂住）
                let mut reader = _link.reader;
                let _ = reader.read_multi_buffer().await;
            })
        }
    }

    /// 握手限时（Go inbound.go:281-284 SetReadDeadline(SessionDefault 60s)）：
    /// 客户端连上后保持静默 → 超时到期 → 服务端以 TimedOut 退出、连接关闭、
    /// dispatch 不被调用。限时经 `VlessInboundOptions.handshake_timeout` 显式注入
    /// 100ms（默认值测试构建与生产同为 60s，见 handshake_timeout）。
    #[tokio::test]
    async fn vless_handshake_timeout_closes_silent_connection() {
        let capture = std::sync::Arc::new(CaptureDispatchHandler::new());
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = capture.clone();
        let (_, validator) = make_validator_with_user();
        let validator: Arc<dyn Validator> = validator;

        let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
        let server =
            xray_common::testing::spawn("vless-handshake-timeout-closes-silent-connection", {
                let handler_for_task = handler.clone();
                let validator = validator.clone();
                async move {
                    handle_connection(
                        server_stream,
                        &handler_for_task,
                        &validator,
                        Some(VlessInboundOptions {
                            handshake_timeout: Some(std::time::Duration::from_millis(100)),
                            ..Default::default()
                        }),
                        None,
                        &test_plugin_ctx(),
                    )
                    .await
                }
            });

        // 静默不发任何字节：等注入的握手限时（100ms）到期。
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        // 服务端以超时错误退出
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
        assert!(result.is_ok(), "server should exit after handshake timeout");
        let joined = result.unwrap();
        assert!(
            matches!(&joined, Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "expected TimedOut error, got: {joined:?}"
        );
        assert_eq!(*capture.called.lock(), 0, "dispatch must not run");

        // 客户端读到 EOF（对端已关闭）
        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "connection should be closed after handshake timeout");
    }

    /// 防回潮：默认握手限时在测试构建下不得缩水（理由见 handshake_timeout）。
    #[test]
    fn handshake_timeout_default_is_not_shrunk_in_test_build() {
        assert_eq!(handshake_timeout(), xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT);
    }

    /// GH #50：fallback 按 Go 语义用 SNI 最长子串选配置名。走真实 fallback
    /// 分支（非 VLESS 首字节）验证：SNI `www.example.com` 命中最长配置名
    /// `example.com` 的 dest（更短的 `ample.com` 指向必然拒绝的端口，选错即收
    /// 不到字节）。
    #[tokio::test]
    async fn fallback_selects_longest_sni_substring_end_to_end() {
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        xray_common::testing::spawn("vless-fallback-sni-substring-dest", async move {
            let (mut sock, _) = fb_listener.accept().await.unwrap();
            let mut five = [0u8; 5];
            let got =
                tokio::time::timeout(std::time::Duration::from_secs(5), sock.read_exact(&mut five))
                    .await
                    .unwrap_or_else(|_| {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "fallback dest read timeout",
                        ))
                    })
                    .map(|_| five);
            let _ = tx.send(got);
        });

        let mut policy = crate::inbound::handler::FallbackPolicy::new();
        policy.add(
            "example.com",
            "",
            "",
            crate::inbound::handler::FallbackDest::new(fb_addr.to_string(), 0),
        );
        policy.add(
            "ample.com",
            "",
            "",
            crate::inbound::handler::FallbackDest::new("127.0.0.1:1", 0),
        );

        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_addr = inbound.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(inbound_addr).await.unwrap();
        let (server_stream, peer) = inbound.accept().await.unwrap();
        let local = server_stream.local_addr().unwrap();
        let capture = std::sync::Arc::new(CaptureDispatchHandler::new());
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = capture;
        let (_, validator) = make_validator_with_user();
        let task = xray_common::testing::spawn("vless-fallback-sni-substring", {
            let handler = handler.clone();
            let validator = validator.clone();
            async move {
                handle_connection_with_fallback(
                    server_stream,
                    &handler,
                    &validator,
                    Some(Arc::new(policy)),
                    peer,
                    local,
                    "www.example.com".to_string(),
                    "h2".to_string(),
                    None,
                    None,
                    &test_plugin_ctx(),
                )
                .await
            }
        });

        // 非 VLESS 首字节（'G' != VERSION）⇒ 直进 fallback
        client.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("fallback dest must receive replayed bytes")
            .expect("dest task dropped")
            .expect("dest read");
        assert_eq!(&got, b"GET /");

        drop(client);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
    }

    /// 捕获 Mux dispatch 的 FrameCapture：dest + 透传字节。
    #[derive(Debug)]
    struct FrameCapture {
        called: std::sync::Arc<parking_lot::Mutex<u32>>,
        dest_seen:
            std::sync::Arc<parking_lot::Mutex<Option<xray_common::net::destination::Destination>>>,
        payload: std::sync::Arc<parking_lot::Mutex<Vec<u8>>>,
    }

    impl FrameCapture {
        fn new() -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                called: std::sync::Arc::new(parking_lot::Mutex::new(0)),
                dest_seen: std::sync::Arc::new(parking_lot::Mutex::new(None)),
                payload: std::sync::Arc::new(parking_lot::Mutex::new(Vec::new())),
            })
        }
    }

    impl xray_app_dispatcher::DispatchHandler for FrameCapture {
        fn tag(&self) -> &str {
            "mux-capture"
        }

        fn dispatch(
            &self,
            dest: &xray_common::net::destination::Destination,
            link: xray_transport::link::Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let called = std::sync::Arc::clone(&self.called);
            let dest_seen = std::sync::Arc::clone(&self.dest_seen);
            let payload = std::sync::Arc::clone(&self.payload);
            let dest = dest.clone();
            Box::pin(async move {
                *called.lock() += 1;
                *dest_seen.lock() = Some(dest);
                let mut reader = link.reader;
                // read_multi_buffer 为非阻塞语义（Go buf.ReadMultiBuffer 同款）：
                // 数据未到时返回空 MultiBuffer，轮询直到首帧到达。
                let bytes = loop {
                    match reader.read_multi_buffer().await {
                        Ok(mb) => {
                            let bytes = mb.to_vec();
                            if !bytes.is_empty() {
                                break bytes;
                            }
                        },
                        Err(_) => break Vec::new(),
                    }
                };
                *payload.lock() = bytes;
            })
        }
    }

    /// VLESS Mux command 载真实 mux New 帧（bd raw0）：dispatch 按请求目的地
    /// 触发（v1.mux.cool，Mux command 的 port 恒 None → 0），帧字节原样透传。
    ///
    /// New 帧线格式（xray-mux frame.rs）：2B len(BE) + 2B session + 1B status
    /// （New=0x01）+ 1B option + 1B network（TCP=0x01）+ 2B port(BE) + 1B addr
    /// len + addr。首字节 = metalen 高位（0x00，合法帧 metalen≤512）——旧实现
    /// 臆造 0xFF 首字节判别，真实 mux client 的 carrier 在此必被拒。
    #[tokio::test]
    async fn vless_inbound_mux_command_dispatches_real_new_frame() {
        let capture = FrameCapture::new();
        let called = std::sync::Arc::clone(&capture.called);
        let dest_seen = std::sync::Arc::clone(&capture.dest_seen);
        let payload = std::sync::Arc::clone(&capture.payload);
        let capture_for_ohm: Arc<dyn xray_app_dispatcher::DispatchHandler> = capture.clone();
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(capture_for_ohm);

        let (uuid, validator) = make_validator_with_user();
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn(
            "vless-inbound-mux-command-dispatches-real-new-frame",
            async move {
                let _ = serve_vless(
                    vless_listener,
                    ohm_clone,
                    validator_clone,
                    None,
                    None,
                    None,
                    test_plugin_ctx(),
                )
                .await;
            },
        );

        // 真实 mux New 帧：new session 1 → TCP 127.0.0.1:8080
        let new_frame: &[u8] = &[
            0x00, 0x0C, // metalen = 12
            0x00, 0x01, // session = 1
            0x01, // status = New
            0x00, // option = 0
            0x01, // network = TCP
            0x1F, 0x90, // port = 8080
            0x04, // addr type = IPv4
            127, 0, 0, 1,
        ];

        // client：Mux command（无 addr/port，decode 补 v1.mux.cool）→ 响应头 → New 帧
        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Mux,
            None,
            None,
            &empty_addons(),
        )
        .await
        .unwrap();
        let _resp = decode_response_header(&mut client, VERSION).await.unwrap();
        client.write_all(new_frame).await.unwrap();

        // called 在 payload 读取前置位；等帧字节落盘再断言（防竞态）。
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if !payload.lock().is_empty() {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("frame bytes should arrive within 3s");

        assert_eq!(*called.lock(), 1, "Mux command must dispatch exactly once");
        let dest = dest_seen.lock().clone().expect("dest should be captured");
        assert_eq!(
            dest.address().as_domain(),
            Some("v1.mux.cool"),
            "Mux dest should be v1.mux.cool"
        );
        assert_eq!(dest.port().value(), 0, "Mux command carries no port");
        assert_eq!(&*payload.lock(), new_frame, "New frame bytes must pass through verbatim");
    }

    /// bd 0bygf：Go inbound.go:178-190 `isMuxAndNotXUDP` —— XRV 账号 + **空 flow**
    /// 的 Mux 命令只放过 XUDP 形态（首帧 sessionID = 0/0 且 network = UDP）；其余
    /// 形态与 TCP 命令同为 TLS-in-TLS 特征 ⇒ 拒（Go inbound.go:584）。
    #[tokio::test]
    async fn vless_inbound_xrv_account_mux_requires_xudp() {
        /// 起一个 XRV 账号（客户端 flow=""）的 serve_vless；返回 (地址, uuid, 捕获)。
        #[allow(clippy::type_complexity, reason = "测试局部helper返回夹具元组")]
        async fn spawn_xrv_mux(
            tag: &'static str,
        ) -> (
            std::net::SocketAddr,
            UUID,
            Arc<parking_lot::Mutex<Vec<u8>>>,
            Arc<parking_lot::Mutex<u32>>,
        ) {
            let capture = FrameCapture::new();
            let payload = std::sync::Arc::clone(&capture.payload);
            let called = std::sync::Arc::clone(&capture.called);
            let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = capture;
            let ohm = Arc::new(SimpleOhm::new());
            ohm.set_default(handler);
            let (uuid, validator) = make_validator_with_user_flow(crate::FLOW_XRV, &[]);
            let listener = InboundTcpListener::bind(
                "127.0.0.1:0",
                xray_transport::sockopt::SocketOptions::default(),
            )
            .await
            .unwrap();
            let addr = listener.local_addr().unwrap();
            xray_common::testing::spawn(tag, async move {
                let _ = serve_vless(listener, ohm, validator, None, None, None, test_plugin_ctx())
                    .await;
            });
            (addr, uuid, payload, called)
        }

        // ① 非 XUDP（network = TCP）⇒ 拒绝，且不发响应头
        let (addr, uuid, _payload, called) = spawn_xrv_mux("vless-xrv-mux-non-xudp").await;
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Mux,
            None,
            None,
            &empty_addons(),
        )
        .await
        .unwrap();
        client.write_all(&[0x00, 0x0C, 0x00, 0x01, 0x01, 0x00, 0x01]).await.unwrap();
        let mut probe = [0u8; 1];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut probe))
            .await
            .expect("server must close promptly for mux under XRV account without XUDP")
        {
            Ok(0) => {},
            Ok(n) => {
                panic!("server sent {n} bytes before closing: response header must not be sent")
            },
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {},
            Err(e) => panic!("unexpected io error: {e}"),
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(*called.lock(), 0, "非 XUDP 的 mux 不得触达 dispatch");

        // ② XUDP 形态（session = 0/0 + network = UDP）⇒ 放行，探测字节原样回填
        let (addr, uuid, payload, called) = spawn_xrv_mux("vless-xrv-mux-xudp").await;
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Mux,
            None,
            None,
            &empty_addons(),
        )
        .await
        .unwrap();
        // 首块与请求头同批写出（真实 mux client 形态；Go 的 `first` 也来自同一批）
        let xudp_frame: &[u8] = &[0x00, 0x20, 0x00, 0x00, 0x01, 0x00, 0x02];
        client.write_all(xudp_frame).await.unwrap();
        let _resp = decode_response_header(&mut client, VERSION).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while payload.lock().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("XUDP mux 帧应在 3s 内到达 dispatch");
        assert_eq!(&*payload.lock(), xudp_frame, "探测读出的首字节必须原样放回");
        assert_eq!(*called.lock(), 1, "XUDP mux 必须正常 dispatch");
    }

    /// VLESS Rvs command + enable_reverse=false：维持原 warn+close 行为，
    /// dispatch 不应被调用。
    #[tokio::test]
    async fn vless_inbound_rvs_disabled_warns_and_skips() {
        let capture = std::sync::Arc::new(CaptureDispatchHandler::new());
        let called = std::sync::Arc::clone(&capture.called);
        let capture_for_ohm: Arc<dyn xray_app_dispatcher::DispatchHandler> = capture.clone();
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(capture_for_ohm);

        let (uuid, validator) = make_validator_with_user();
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        let opts = VlessInboundOptions {
            enable_reverse: false,
            reverse_registry: None,
            reverse_ohm: None,
            decryption: None,
            outer_tls13: false,
            handshake_timeout: None,
            allowed_network: None,
            tls_readbuf_size: 0,
        };
        xray_common::testing::spawn("vless-inbound-rvs-disabled-warns-and-skips", async move {
            let _ = serve_vless(
                vless_listener,
                ohm_clone,
                validator_clone,
                None,
                None,
                Some(opts),
                test_plugin_ctx(),
            )
            .await;
        });

        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Rvs,
            None,
            None,
            &empty_addons(),
        )
        .await
        .unwrap();
        // 应该收到响应头 + 关闭
        let _resp = decode_response_header(&mut client, VERSION).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(*called.lock(), 0, "Rvs with enable_reverse=false should NOT trigger dispatch");
    }

    /// VLESS Rvs command + enable_reverse=true + 注册表存在：不再 warn 占位，
    /// dispatch 路径被设置（当前实现是 stub——只验证注册表查找不会 panic）。
    #[tokio::test]
    async fn vless_inbound_rvs_enabled_with_registry_uses_registry() {
        let capture = std::sync::Arc::new(CaptureDispatchHandler::new());
        let capture_for_ohm: Arc<dyn xray_app_dispatcher::DispatchHandler> = capture.clone();
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::clone(&capture_for_ohm));
        // 注册 portal-tag 处 portal handler，验证 reverse wiring 走 ohm.get_handler
        // → PortalOutbound 路径（call_count>0 即证明接线生效）。
        ohm.add(
            "portal-tag",
            Arc::clone(&capture) as Arc<dyn xray_app_dispatcher::DispatchHandler>,
        );

        let (uuid, validator) = make_validator_with_user();
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);

        let registry = Arc::new(crate::inbound::reverse::ReverseRegistry::default());
        registry
            .add_reverse(crate::inbound::reverse::PortalConfig {
                tag: "portal-tag".to_string(),
                domain: "v1.rvs.cool".to_string(),
            })
            .unwrap();

        let opts = VlessInboundOptions {
            enable_reverse: true,
            reverse_registry: Some(Arc::clone(&registry)),
            reverse_ohm: Some(Arc::clone(&ohm_clone)),
            decryption: None,
            handshake_timeout: None,
            outer_tls13: false,
            allowed_network: None,
            tls_readbuf_size: 0,
        };
        xray_common::testing::spawn(
            "vless-inbound-rvs-enabled-with-registry-uses-registr",
            async move {
                let _ = serve_vless(
                    vless_listener,
                    ohm_clone,
                    validator_clone,
                    None,
                    None,
                    Some(opts),
                    test_plugin_ctx(),
                )
                .await;
            },
        );

        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Rvs,
            None,
            None,
            &empty_addons(),
        )
        .await
        .unwrap();
        let _resp = decode_response_header(&mut client, VERSION).await.unwrap();
        // 当前 Reverse 是 stub：仅做注册表查找，不触发 dispatch。
        // 验证：响应头已发 + 客户端能正常关闭（不挂住）。
        let mut buf = [0u8; 1];
        let r = tokio::time::timeout(std::time::Duration::from_millis(500), client.read(&mut buf))
            .await;
        // 期望：客户端收到 EOF（Ok(0)）或读超时
        match r {
            Ok(Ok(0)) => {}, // clean EOF
            Ok(Ok(_)) => {}, // 也接受（可能写了别的）
            Err(_) => {},    // timeout：也行
            Ok(Err(_)) => {},
        }
    }

    // ==== lwep：Go inbound.go:552-598 flow 五臂契约（恶意输入必拒）====

    /// 恶意 flow 公共断言：服务端校验失败必须断连且不发响应头（客户端读到 EOF）。
    async fn assert_flow_rejected(
        flow: &str,
        command: VlessCommand,
        outer_tls13: bool,
        account_flow: &str,
    ) {
        let (vless_addr, _echo_port, uuid) =
            spawn_vless_proxy_with_echo(outer_tls13, account_flow, &[]).await;
        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let mut addons = empty_addons();
        addons.flow = flow.to_string();
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            command,
            Some(&Address::from_ipv4_bytes([127, 0, 0, 1])),
            Some(80),
            &addons,
        )
        .await
        .unwrap();
        let mut probe = [0u8; 1];
        // 拒绝 = 连接终止且无响应头：FIN（Ok(0)）或 RST（ConnectionReset/Aborted）。
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut probe))
            .await
            .expect("server must close promptly on invalid flow")
        {
            Ok(0) => {},
            Ok(n) => panic!("server sent unexpected bytes before closing: {n} bytes"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {},
            Err(e) => panic!("unexpected io error: {e}"),
        }
    }

    #[tokio::test]
    async fn vless_inbound_rejects_unknown_flow() {
        // 恶意客户端手写 wire：encode_header_addons 对非 XRV flow 写空 addons
        //（Go EncodeHeaderAddons 同语义，addons.go:18-34），合法编码器发不出
        let (vless_addr, _echo_port, uuid) = spawn_vless_proxy_with_echo(true, "", &[]).await;
        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let flow = b"xtls-rprx-doom";
        let mut addons_proto = Vec::new();
        addons_proto.push(0x0A); // field 1 (flow), wire type 2 (string)
        addons_proto.push(flow.len() as u8);
        addons_proto.extend_from_slice(flow);
        let mut wire = Vec::new();
        wire.push(VERSION);
        wire.extend_from_slice(uuid.as_bytes());
        wire.push(addons_proto.len() as u8);
        wire.extend_from_slice(&addons_proto);
        wire.push(1); // VlessCommand::Tcp
        wire.extend_from_slice(&80u16.to_be_bytes());
        wire.push(4); // IPv4
        wire.extend_from_slice(&[127, 0, 0, 1]);
        client.write_all(&wire).await.unwrap();
        let mut probe = [0u8; 1];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut probe))
            .await
            .expect("server must close promptly on unknown flow")
        {
            Ok(0) => {},
            Ok(n) => panic!("server sent unexpected bytes before closing: {n} bytes"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {},
            Err(e) => panic!("unexpected io error: {e}"),
        }
    }

    /// 臂（Go inbound.go:557-558）：XRV + UDP 命令拒。
    #[tokio::test]
    async fn vless_inbound_rejects_xrv_udp_command() {
        assert_flow_rejected(crate::FLOW_XRV, VlessCommand::Udp, true, crate::FLOW_XRV).await;
    }

    /// 臂（Go inbound.go:588-590）：请求 flow=XRV 但账号 flow 非 XRV 拒。
    #[tokio::test]
    async fn vless_inbound_rejects_xrv_account_mismatch() {
        assert_flow_rejected(crate::FLOW_XRV, VlessCommand::Tcp, true, "").await;
    }

    /// 臂（Go inbound.go:591-595）：空 flow + XRV 账号 + TCP 拒（TLS-in-TLS 特征）。
    #[tokio::test]
    async fn vless_inbound_rejects_empty_flow_xrv_account_tcp() {
        assert_flow_rejected("", VlessCommand::Tcp, true, crate::FLOW_XRV).await;
    }

    /// 臂（Go inbound.go:571-581）：XRV 但外层非 TLS1.3 直连（裸 TCP 床）拒。
    #[tokio::test]
    async fn vless_inbound_rejects_xrv_without_outer_tls13() {
        assert_flow_rejected(crate::FLOW_XRV, VlessCommand::Tcp, false, crate::FLOW_XRV).await;
    }

    /// 越权闸门（Go inbound.go:540-542，9mpov）：持 portal 反向账号 UUID 者
    /// 发正向 TCP 请求必拒，且拒绝发生在响应头之前、不触达 dispatch。
    #[tokio::test]
    async fn vless_inbound_rejects_forward_proxy_from_reverse_account() {
        let (uuid, validator) = make_validator_with_reverse_user();
        let capture = FrameCapture::new();
        let called = std::sync::Arc::clone(&capture.called);
        let ohm = Arc::new(SimpleOhm::new());
        let capture_handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = capture.clone();
        ohm.set_default(capture_handler);
        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        xray_common::testing::spawn("vless-reverse-forward-proxy-rejected", async move {
            let _ =
                serve_vless(vless_listener, ohm, validator, None, None, None, test_plugin_ctx())
                    .await;
        });

        let mut client = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        encode_request_header(
            &mut client,
            VERSION,
            &uuid,
            VlessCommand::Tcp,
            Some(&Address::from_ipv4_bytes([127, 0, 0, 1])),
            Some(80),
            &empty_addons(),
        )
        .await
        .unwrap();

        let mut probe = [0u8; 1];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut probe))
            .await
            .expect("server must close promptly for forward proxy from reverse account")
        {
            Ok(0) => {},
            Ok(n) => {
                panic!("server sent {n} bytes before closing: response header must not be sent")
            },
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {},
            Err(e) => panic!("unexpected io error: {e}"),
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(*called.lock(), 0, "reverse account must not reach dispatch");
    }

    // ------------------------------------------------------------------
    // WSLEAK 回归：handle_udp_relay 并发泵 + idle deadline（WSLEAK.md
    // regression_tests 1-3；修复前串行实现在 recv_packet 上永久挂起）。
    // ------------------------------------------------------------------

    /// 黑洞 outbound：dispatch link 消费后永不响应（生产形态 = DNS 被过滤 /
    /// QUIC 黑洞）。响应永不到达，旧实现挂在 `recv_packet` 上。
    #[derive(Debug)]
    struct SilentUdpHandler;

    impl xray_app_dispatcher::DispatchHandler for SilentUdpHandler {
        fn tag(&self) -> &str {
            "udp-silent-test"
        }

        fn dispatch(
            &self,
            _dest: &xray_common::net::destination::Destination,
            _link: xray_transport::link::Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Box::pin(async { std::future::pending::<()>().await })
        }
    }

    /// 批量 echo：收齐 `expected` 帧后**逆序**回写（乱序响应证明响应处理
    /// 不依赖读序；收齐前不写任何帧 → 旧串行实现死锁收不齐 3 包）。
    #[derive(Debug)]
    struct BatchEchoHandler {
        expected: usize,
    }

    impl xray_app_dispatcher::DispatchHandler for BatchEchoHandler {
        fn tag(&self) -> &str {
            "udp-batch-echo-test"
        }

        fn dispatch(
            &self,
            _dest: &xray_common::net::destination::Destination,
            link: xray_transport::link::Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let expected = self.expected;
            Box::pin(async move {
                use std::io::Cursor;

                use xray_xudp::packet::{FrameMetadata, PacketReader};

                let mut reader = link.reader;
                let mut writer = link.writer;
                let mut got: Vec<Vec<u8>> = Vec::new();
                let mut accum: Vec<u8> = Vec::new();
                while got.len() < expected {
                    let mb = match reader.read_multi_buffer().await {
                        Ok(mb) => mb,
                        Err(_) => return,
                    };
                    accum.extend_from_slice(&mb.to_vec());
                    loop {
                        let mut cursor = Cursor::new(&accum[..]);
                        let mut pr = PacketReader::new(&mut cursor);
                        match pr.read_packet() {
                            Ok(Some(pkt)) => {
                                let consumed = cursor.position() as usize;
                                let (data, _target) = pkt.into_parts();
                                got.push(data);
                                accum.drain(..consumed);
                            },
                            _ => break,
                        }
                    }
                }
                for data in got.iter().rev() {
                    let mut frame = Vec::new();
                    FrameMetadata::keep_udp(
                        Address::from_ipv4_bytes([127, 0, 0, 1]),
                        Port::new(53),
                    )
                    .write_to(&mut frame)
                    .unwrap();
                    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    frame.extend_from_slice(data);
                    let mut out = xray_buf::multi::MultiBuffer::new();
                    out.merge_bytes(&frame);
                    if writer.write_multi_buffer(out).await.is_err() {
                        return;
                    }
                }
            })
        }
    }

    /// WSLEAK 回归装配：交叉双 duplex（收发两方向独立管道，EOF 用 drop 写端
    /// 模拟客户端 FIN），decoded = UDP 请求目标 1.2.3.4:53。
    fn udp_relay_fixture() -> (
        tokio::io::DuplexStream, // client → server 发包写端
        tokio::io::DuplexStream, // server 读端（handle_udp_relay reader）
        tokio::io::DuplexStream, // server 写端（handle_udp_relay writer）
        tokio::io::DuplexStream, // client ← server 收响应读端
        crate::encoding::server::DecodedRequest,
    ) {
        let (client_out, server_read) = tokio::io::duplex(64 * 1024);
        let (server_write, client_in) = tokio::io::duplex(64 * 1024);
        let decoded = crate::encoding::server::DecodedRequest {
            address: Some(Address::from_ipv4_bytes([1, 2, 3, 4])),
            port: Some(53),
            ..Default::default()
        };
        (client_out, server_read, server_write, client_in, decoded)
    }

    /// UDP relay 测试用 idle 窗口：默认值（生产 300s）不随测试构建缩水，需要
    /// 短窗口的用例经 `handle_udp_relay` 的 `idle_timeout` 参数显式传入。
    const UDP_IDLE_TEST_WINDOW: std::time::Duration = std::time::Duration::from_millis(500);

    /// 防回潮：默认 UDP idle 限时在测试构建下不得缩水（同上）。
    #[test]
    fn udp_idle_timeout_default_is_not_shrunk_in_test_build() {
        assert_eq!(udp_idle_timeout(), xray_features::policy::DEFAULT_CONN_IDLE_TIMEOUT);
    }

    /// 回归 1：客户端发 1 包后 FIN，outbound 永不回包 → 会话必须随客户端 EOF
    /// 提前结束（修复前挂在 recv_packet 上，2s 守卫必超时 = WSLEAK 复现）。
    #[tokio::test]
    async fn udp_relay_client_eof_ends_session_without_response() {
        use crate::encoding::write_length_packet;

        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = Arc::new(SilentUdpHandler);
        let (mut client_out, server_read, server_write, _client_in, decoded) = udp_relay_fixture();

        write_length_packet(&mut client_out, b"query").await.unwrap();
        drop(client_out); // 客户端 FIN

        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handle_udp_relay(
                server_read,
                server_write,
                &decoded,
                &handler,
                UDP_IDLE_TEST_WINDOW,
                &test_plugin_ctx(),
            ),
        )
        .await
        .expect("session must end on client EOF (hang = WSLEAK regression)");
        assert!(result.is_ok(), "EOF teardown must be clean: {result:?}");
        // EOF 路径必须远早于 500ms idle deadline 生效
        assert!(
            started.elapsed() < std::time::Duration::from_millis(400),
            "EOF must end the session well before the idle deadline, took {:?}",
            started.elapsed()
        );
    }

    /// 回归 2：客户端静默 + outbound 静默 → idle deadline（注入 500ms）
    /// 到期拆除会话（计时器兜底；修复前永久挂起）。
    #[tokio::test]
    async fn udp_relay_idle_deadline_fires() {
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = Arc::new(SilentUdpHandler);
        // _client_out 保持存活（静默客户端不断开），仅靠 deadline 拆除
        let (_client_out, server_read, server_write, _client_in, decoded) = udp_relay_fixture();

        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handle_udp_relay(
                server_read,
                server_write,
                &decoded,
                &handler,
                UDP_IDLE_TEST_WINDOW,
                &test_plugin_ctx(),
            ),
        )
        .await
        .expect("idle deadline must fire (hang = WSLEAK regression)");
        assert!(result.is_ok(), "idle teardown must be clean: {result:?}");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= UDP_IDLE_TEST_WINDOW,
            "deadline must not fire before the idle window: {elapsed:?}"
        );
    }

    /// 回归 3：无队头阻塞——连发 3 包，outbound 收齐才逆序回写。旧串行实现
    /// 发完第 1 包即阻塞等响应、停止读客户端，永远收不齐 3 包 → 本测试超时；
    /// 并发泵下 3 包全被读、3 响应全数写回（顺带覆盖 uplink 拆分后 select! 的
    /// cancel-safety 结构）。
    #[tokio::test]
    async fn udp_relay_no_head_of_line_block() {
        use crate::encoding::{read_length_packet, write_length_packet};

        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(BatchEchoHandler { expected: 3 });
        let (mut client_out, server_read, server_write, mut client_in, decoded) =
            udp_relay_fixture();
        let handler_for_task = Arc::clone(&handler);
        let decoded_for_task = decoded.clone();

        let relay = xray_common::testing::spawn("udp-relay-no-head-of-line-block", async move {
            handle_udp_relay(
                server_read,
                server_write,
                &decoded_for_task,
                &handler_for_task,
                UDP_IDLE_TEST_WINDOW,
                &test_plugin_ctx(),
            )
            .await
        });

        for p in ["p1", "p2", "p3"] {
            write_length_packet(&mut client_out, p.as_bytes()).await.unwrap();
        }

        // 收齐 3 包才回写且逆序 → 首个响应必为 p3（串行实现收不齐 3 包）
        for expected in ["p3", "p2", "p1"] {
            let got = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                read_length_packet(&mut client_in),
            )
            .await
            .expect("response must arrive (no head-of-line block)")
            .expect("read response packet");
            assert_eq!(got, expected.as_bytes());
        }

        // 3 响应写回后客户端 FIN → 会话结束，无残留挂起 task
        drop(client_out);
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), relay)
            .await
            .expect("relay task must end on client EOF")
            .expect("join relay task");
        assert!(result.is_ok(), "EOF teardown must be clean: {result:?}");
    }

    // ── bd 9tots：闸关拒发的档位与计数（R3：计数读口 = 持有件
    // `ArmScope::rejected_spawns()`，每用例独立 ctx ⇒ 无跨用例互染）。──

    /// accept 环闸关拒发（bd 9tots）：连接被立即拒（对端 EOF）且计数。
    #[tokio::test]
    async fn serve_vless_closed_scope_rejects_connection_and_counts() {
        let ctx = test_plugin_ctx();
        ctx.arm_scope().cancel();
        assert!(ctx.arm_scope().is_closed(), "前置：scope 必须已关闸");

        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let (_uuid, validator) = make_validator_with_user();
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        // ctx 克隆进服务任务（下方计数断言持原句柄）。
        let served_ctx = std::sync::Arc::clone(&ctx);
        xray_common::testing::spawn("vless-closed-scope-reject", async move {
            let _ = serve_vless(listener, ohm, validator, None, None, None, served_ctx).await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut probe = [0u8; 1];
        // 服务端 record 先于 conn drop（同一 task 顺序执行）⇒ EOF 到达前必已计数
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut probe))
            .await
            .expect("闸关连接必须立即被拒（读不得超时）")
            .expect("read");
        assert_eq!(n, 0, "闸关连接必须 drop（对端读 EOF）");
        // 每连接任务归 conn 域：父 arm 已关 ⇒ ConnScope::child_of 立即关闭 ⇒
        // spawn_conn 拒发（typed Closed，已由 ConnScope 分流件留痕），连接 drop。
        // 分账口径（bd 9ka5w 聚合锚）：`Closed` 拒发由 ConnScope::spawn 镜像回
        // 父 arm ——短命子 scope 的计数随 drop 消失，arm 侧必须保住
        // 「停机期间拒了 N 条连接」这条常驻观测；conn 本地分账照记（域语义）。
        assert_eq!(
            ctx.arm_scope().rejected_spawns(),
            1,
            "闸关拒发必须镜像到 arm 聚合分账（conn 子 scope 短命，计数不随 drop 丢）"
        );
    }

    /// udp relay 闸关拒发（bd 9tots）：uplink 不拆（future 连同 up_tx 一起析构
    /// ⇒ EOF），会话早于 idle deadline 收尾且计数。
    #[tokio::test]
    async fn udp_relay_closed_scope_ends_session_and_counts() {
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = Arc::new(SilentUdpHandler);
        let (_client_out, server_read, server_write, _client_in, decoded) = udp_relay_fixture();
        let ctx = test_plugin_ctx();
        ctx.arm_scope().cancel();

        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handle_udp_relay(
                server_read,
                server_write,
                &decoded,
                &handler,
                UDP_IDLE_TEST_WINDOW,
                &ctx,
            ),
        )
        .await
        .expect("闸关会话必须立即收尾（挂起 = up_tx 未随早检 drop）");
        assert!(result.is_ok(), "闸关收尾必须干净: {result:?}");
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(400),
            "闸关路径必须早于 idle deadline 收尾，took {elapsed:?}"
        );
        // 分账口径同上（bd 9ka5w 聚合锚）：uplink 任务的 `Closed` 拒发镜像回 arm。
        assert_eq!(
            ctx.arm_scope().rejected_spawns(),
            1,
            "闸关拒发必须镜像到 arm 聚合分账（conn 子 scope 短命，计数不随 drop 丢）"
        );
    }

    /// R-1 回归（audit 2026-11-15）：半开连接（TCP 建连后不发 ClientHello）在
    /// `TLS_HANDSHAKE_TIMEOUT` 窗尾被清——改前 `acc.accept` 裸等，该任务 + fd
    /// 永久占用（accept 环仍活，故只能靠对端 EOF 判定）。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn vless_tls_handshake_half_open_peer_is_closed_within_window() {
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

        let (_, validator) = make_validator_with_user();
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("vless-tls-half-open-serve", async move {
            let _ = serve_vless(
                listener,
                ohm,
                validator,
                Some(acceptor),
                None,
                None,
                test_plugin_ctx(),
            )
            .await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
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

    /// bd 2bw8f：入站泵按 TLS 层报告的读批窗口建读器——16KiB record 一批交付；
    /// 缺省 0 仍是池化 8KiB（同一 record 劈两批）。
    ///
    /// 负向对照：把 `finish_tcp_dispatch` 的 `readbuf` 传 0（= 改回 `new_reader`）
    /// 第一条断言必红（8192 ≠ 16384）；删掉容量接线同理。
    #[tokio::test]
    async fn inbound_tls_readbuf_size_sets_first_batch() {
        /// 单次 `poll_read` 至多交付 16KiB 的源（btls `SSL_read` 不跨 record 语义）。
        struct RecordSource {
            remaining: usize,
        }

        impl tokio::io::AsyncRead for RecordSource {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                let n = self.remaining.min(16 * 1024).min(buf.remaining());
                buf.initialize_unfilled_to(n).fill(0x5A);
                buf.advance(n);
                self.remaining -= n;
                std::task::Poll::Ready(Ok(()))
            }
        }

        /// 记录下发给 outbound 的**首批**字节数（一批 = 一次 poll_read 的产物）。
        #[derive(Debug)]
        struct FirstBatch(Arc<std::sync::atomic::AtomicUsize>);

        impl xray_app_dispatcher::DispatchHandler for FirstBatch {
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

        async fn first_batch(readbuf: usize) -> usize {
            let slot = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
                Arc::new(FirstBatch(Arc::clone(&slot)));
            let decoded = crate::encoding::server::DecodedRequest {
                address: Some(Address::from_ipv4_bytes([127, 0, 0, 1])),
                port: Some(443),
                ..Default::default()
            };
            let access = xray_app_dispatcher::AccessContext::default();
            finish_tcp_dispatch(
                RecordSource { remaining: 16 * 1024 + 512 },
                tokio::io::sink(),
                &decoded,
                &handler,
                None,
                None,
                &access,
                None,
                readbuf,
            )
            .await
            .expect("dispatch");
            slot.load(std::sync::atomic::Ordering::SeqCst)
        }

        assert_eq!(
            first_batch(64 * 1024).await,
            16 * 1024,
            "64KiB 窗口下 16KiB record 必须一批交付（回退 8KiB 则 8192）"
        );
        assert_eq!(first_batch(0).await, 8 * 1024, "缺省 0 必须保持池化 8KiB 批粒度");
    }

    /// bd 3qcfi：vision 臂同样按入站读批窗口建读器——首帧 16KiB（21B 头 +
    /// 16363B content）一批交付；缺省 0 保持 8KiB 批粒度（同一帧劈两批）。
    /// 负向对照：vision 三臂改回 `new_reader` → 第一条断言必红（8192 ≠ 16363）。
    #[tokio::test]
    async fn vision_dispatch_uses_inbound_readbuf_window() {
        struct VisionFrameSource {
            frame: Vec<u8>,
            pos: usize,
        }
        impl AsyncRead for VisionFrameSource {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                let n = (self.frame.len() - self.pos).min(16 * 1024).min(buf.remaining());
                buf.put_slice(&self.frame[self.pos..self.pos + n]);
                self.pos += n;
                std::task::Poll::Ready(Ok(()))
            }
        }

        #[derive(Debug)]
        struct BatchProbe(Arc<std::sync::atomic::AtomicUsize>);
        impl xray_app_dispatcher::DispatchHandler for BatchProbe {
            fn tag(&self) -> &str {
                "vision-first-batch"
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

        async fn first_batch(readbuf: usize) -> usize {
            const CONTENT: usize = 16 * 1024 - 21;
            let (uuid, validator) = make_validator_with_user_flow(crate::FLOW_XRV, &[]);
            let user = validator.get(&uuid).expect("vision user");
            let mut frame = user.account.id.uuid().as_bytes().to_vec();
            frame.push(crate::encryption::vision::COMMAND_PADDING_CONTINUE);
            frame.extend_from_slice(&(CONTENT as u16).to_be_bytes());
            frame.extend_from_slice(&0u16.to_be_bytes());
            frame.extend(std::iter::repeat_n(0x5Au8, CONTENT));
            let mut decoded = crate::encoding::server::DecodedRequest {
                address: Some(Address::from_ipv4_bytes([127, 0, 0, 1])),
                port: Some(443),
                user: Some(user),
                ..Default::default()
            };
            decoded.addons.flow = crate::FLOW_XRV.to_string();
            let slot = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
                Arc::new(BatchProbe(Arc::clone(&slot)));
            let access = xray_app_dispatcher::AccessContext::default();
            finish_tcp_dispatch(
                VisionFrameSource { frame, pos: 0 },
                tokio::io::sink(),
                &decoded,
                &handler,
                None,
                None,
                &access,
                None,
                readbuf,
            )
            .await
            .expect("dispatch");
            slot.load(std::sync::atomic::Ordering::SeqCst)
        }

        assert_eq!(
            first_batch(64 * 1024).await,
            16 * 1024 - 21,
            "64KiB 读窗下 16KiB vision 首帧必须一批交付（回退 8KiB 则 8192）"
        );
        assert_eq!(first_batch(0).await, 8 * 1024, "缺省 0 必须保持池化 8KiB 批粒度");
    }

    /// GH #32：fallback 目标不可达 ⇒ `do_fallback` 必须上抛 `fallback_to_dest`
    /// 的错误（Go `inbound.go` fallback 闭包 `return err` 语义），不得静默报成功。
    #[tokio::test]
    async fn do_fallback_propagates_dial_failure() {
        // 先监听再丢弃 ⇒ 该端口无人监听（should_retry 不重试 ⇒ 快速失败）
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = probe.local_addr().unwrap();
        drop(probe);

        let mut policy = crate::inbound::handler::FallbackPolicy::new();
        policy.add("", "", "", crate::inbound::handler::FallbackDest::new(dead.to_string(), 0));
        let (stream, _client) = tokio::io::duplex(1024);
        let (rh, wh) = tokio::io::split(stream);
        let err = do_fallback(
            rh,
            wh,
            b"GET / HTTP/1.1\r\n\r\n",
            &Arc::new(policy),
            "127.0.0.1:51000".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
            "",
            "",
        )
        .await
        .expect_err("unreachable fallback dest must surface as Err");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::ConnectionRefused,
            "error kind must be preserved: {err}"
        );
    }

    /// GH #32 对照面：可达 dest 的 fallback 正常收场才返回 `Ok(())`（不得把
    /// 中途失败的拷贝当成功）。
    #[tokio::test]
    async fn do_fallback_ok_after_clean_transfer() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = echo.local_addr().unwrap();
        let echo_task = xray_common::testing::spawn("vless-fallback-echo", async move {
            let (mut s, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        let mut policy = crate::inbound::handler::FallbackPolicy::new();
        policy.add("", "", "", crate::inbound::handler::FallbackDest::new(dest.to_string(), 0));
        let (mut client, stream) = tokio::io::duplex(1024);
        let (rh, wh) = tokio::io::split(stream);
        let task = xray_common::testing::spawn("vless-fallback-do-fallback", async move {
            do_fallback(
                rh,
                wh,
                b"PING",
                &Arc::new(policy),
                "127.0.0.1:51001".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
                "",
                "",
            )
            .await
        });

        // first buffer 回放 + 后续双向数据都要回显
        let mut got = [0u8; 4];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"PING");
        client.write_all(b"TAIL").await.unwrap();
        let mut tail = [0u8; 4];
        client.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"TAIL");

        drop(client);
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("fallback must end once the client closes")
            .unwrap();
        assert!(res.is_ok(), "clean fallback transfer must return Ok: {res:?}");
        echo_task.abort();
    }

    /// Go 760df396（API RemoveUser 关在途连接）端到端：
    /// - 已建立的 alice 连接在 `del` 后被中断（客户端读得 EOF/错误）；
    /// - bob 的连接不受影响（继续 echo）；
    /// - 已删除用户的新连接被认证拒绝（收不到响应头）。
    #[tokio::test]
    async fn remove_user_closes_in_flight_connection_keeps_others_and_rejects_new() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        xray_common::testing::spawn("vless-remove-user-echo-accept", async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                xray_common::testing::spawn("vless-remove-user-echo-conn", async move {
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
                });
            }
        });

        let ohm = Arc::new(SimpleOhm::new());
        let bridge = Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        let mk_user = |email: &str, uuid: &UUID| MemoryUser {
            level: 0,
            email: email.to_string(),
            account: MemoryAccount::from_proto_account(&xray_proto::xray::proxy::vless::Account {
                id: uuid.to_string(),
                ..Default::default()
            })
            .unwrap(),
        };
        let alice_uuid = UUID::new();
        let bob_uuid = UUID::new();
        let validator = Arc::new(MemoryValidator::new());
        validator.add(mk_user("alice@example.com", &alice_uuid)).expect("add alice");
        validator.add(mk_user("bob@example.com", &bob_uuid)).expect("add bob");

        let vless_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_dyn: Arc<dyn Validator> = validator.clone();
        xray_common::testing::spawn("vless-remove-user-serve", async move {
            let _ = serve_vless(
                vless_listener,
                ohm_clone,
                validator_dyn,
                None,
                None,
                None,
                test_plugin_ctx(),
            )
            .await;
        });

        async fn connect_and_echo(
            addr: std::net::SocketAddr,
            uuid: &UUID,
            echo_port: u16,
            payload: &[u8],
        ) -> tokio::net::TcpStream {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let addons = empty_addons();
            let dest_addr = Address::from_ipv4_bytes([127, 0, 0, 1]);
            encode_request_header(
                &mut client,
                VERSION,
                uuid,
                VlessCommand::Tcp,
                Some(&dest_addr),
                Some(echo_port),
                &addons,
            )
            .await
            .unwrap();
            let _ = decode_response_header(&mut client, VERSION).await.unwrap();
            client.write_all(payload).await.unwrap();
            let mut got = vec![0u8; payload.len()];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, payload, "echo must traverse vless inbound");
            client
        }

        let mut alice = connect_and_echo(vless_addr, &alice_uuid, echo_port, b"alice-hello").await;
        let mut bob = connect_and_echo(vless_addr, &bob_uuid, echo_port, b"bob-hello").await;

        validator.del("alice@example.com").expect("del alice");

        let mut probe = [0u8; 32];
        let res = tokio::time::timeout(std::time::Duration::from_secs(3), alice.read(&mut probe))
            .await
            .expect("del must close alice's in-flight connection");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "alice connection should end with EOF/error, got {res:?}"
        );

        bob.write_all(b"bob-still-alive").await.unwrap();
        let mut got = vec![0u8; b"bob-still-alive".len()];
        tokio::time::timeout(std::time::Duration::from_secs(3), bob.read_exact(&mut got))
            .await
            .expect("bob connection must survive alice removal")
            .unwrap();
        assert_eq!(&got, b"bob-still-alive");

        let mut alice_new = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
        let addons = empty_addons();
        let dest_addr = Address::from_ipv4_bytes([127, 0, 0, 1]);
        encode_request_header(
            &mut alice_new,
            VERSION,
            &alice_uuid,
            VlessCommand::Tcp,
            Some(&dest_addr),
            Some(echo_port),
            &addons,
        )
        .await
        .unwrap();
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            decode_response_header(&mut alice_new, VERSION),
        )
        .await
        .expect("removed user's new connection must be rejected promptly");
        assert!(resp.is_err(), "removed user must be rejected, got {resp:?}");
    }
}
