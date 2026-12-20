//! Hysteria 入站处理器，对应 Go `proxy/hysteria/server.go`。
//!
//! 包装 [`HysteriaListener`]（QUIC accept 循环编排）+ [`HysteriaListenerFactory`]，
//! 实现 [`InboundHandler`] trait。
//!
//! ## 流程
//!
//! 1. `InboundHandler::start` 被调用
//! 2. `HysteriaListenerFactory::listen` 创建 QUIC listener（bind + TLS + auth validator）
//! 3. `HysteriaListener::start(quic_listener)` 注入 listener
//! 4. 每个新 QUIC conn 经 HTTP/3 auth 后，`on_new_conn` 回调投递 `InterStreamConn`
//! 5. `on_new_conn` 内部 spawn 异步任务：
//!    - TCP：读取 TCP 请求帧（目标地址）→ 写 TCP 响应 → 调用 dispatcher
//!    - UDP：由 QUIC datagram 通道处理（InterConn）
//!
//! ## 认证
//!
//! [`StaticAuthValidator`] 做简单字符串匹配（config.auth == 客户端 auth 头），
//! [`MultiUserValidator`] 支持多用户动态增删，对应 Go `account.Validator`。

use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock},
};

use async_trait::async_trait;
use tokio::sync::Mutex;
use xray_features::{
    inbound::{InboundError, InboundHandler},
    policy::DEFAULT_HANDSHAKE_TIMEOUT,
};
use xray_frame::LogFacade;
use xray_transport_hysteria::{
    config::PEER_MAX_DATAGRAM_PAYLOAD,
    conn::{InterConn, InterStreamConn},
    hub::{
        AuthValidator, HysteriaListener, HysteriaListenerFactory, HysteriaQuicListener, MasqType,
    },
    proto_config::Config as ProtoConfig,
};

use crate::{
    config::{HysteriaConfig, HysteriaInboundConfig, MultiUserValidator},
    error::Result,
};

/// 入站诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "hysteria"，target `xray_frame::hysteria` +
/// mask_secrets。只在 listener 启停/流错误/UDP 会话错误分支发射（连接级/
/// 错误分支，非逐包稳态；udp dispatch 泵循环外取一次引用，坑约束⑫）。
static INBOUND_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("hysteria", vec![]));

/// TCP 流量调度器 trait（对应 Go `routing.Dispatcher`）。
///
/// 当 inbound 接收到客户端请求后，通过此 trait 将流量转发到目标。
/// 外部注入实现（如 xray-core 的 router），inbound 不关心具体调度逻辑。
pub trait TcpDispatcher: Send + Sync + std::fmt::Debug {
    /// 调度一个 TCP 连接到目标地址。
    ///
    /// # 参数
    /// - `dest_addr`：目标地址字符串（如 `example.com:443`）
    /// - `stream`：已建立的 QUIC stream 连接
    fn dispatch_tcp(
        &self,
        dest_addr: &str,
        stream: Arc<InterStreamConn>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + '_>>;
}
/// 简单字符串匹配 auth validator。
///
/// 对应 Hysteria v2 的 `auth=password`：客户端 `Hysteria-Auth` 头值 == 配置 token 即通过。
pub struct StaticAuthValidator {
    expected: String,
}

impl StaticAuthValidator {
    #[must_use]
    pub fn new(expected: impl Into<String>) -> Self {
        Self { expected: expected.into() }
    }
}

impl AuthValidator for StaticAuthValidator {
    fn validate(&self, auth: &str) -> Option<String> {
        if auth == self.expected { Some(self.expected.clone()) } else { None }
    }

    fn count(&self) -> usize {
        1
    }
}

/// Hysteria 入站 Handler。
///
/// 持有配置 + `HysteriaListenerFactory`，实现 [`InboundHandler`]。
/// `start` 时通过 factory 创建 QUIC listener 并注入 `HysteriaListener`。
///
/// 支持两种构造模式：
/// - [`new`](Self::new)：客户端配置模式（单 auth token）
/// - [`with_inbound_config`](Self::with_inbound_config)：服务端配置模式（多用户 + dispatcher）
pub struct HysteriaInboundHandler {
    tag: String,
    config: HysteriaConfig,
    bind_addr: SocketAddr,
    factory: Arc<dyn HysteriaListenerFactory>,
    /// 可选的服务端入站配置（多用户、UDP 超时等）。
    inbound_config: Option<HysteriaInboundConfig>,
    /// 可选的多用户认证器（inbound_config 模式下使用）。
    multi_validator: Option<Arc<MultiUserValidator>>,
    /// 可选的 TCP 调度器（inbound_config 模式下使用）。
    dispatcher: Option<Arc<dyn TcpDispatcher>>,
    /// 可选的 UDP 调度器（生产路由 handler，UDP relay 数据面经 UdpDispatchSession 出站）。
    udp_dispatcher: Option<Arc<dyn xray_app_dispatcher::DispatchHandler>>,
    /// listener + accept 任务句柄，close 时 abort。
    slot: Mutex<Option<InboundSlot>>,
    /// 组件自持托管 scope（B6，anytls/wireguard 入站同款）：TCP/UDP 会话任务与
    /// accept 任务经此记账（坑约束 5），scope 随 handler drop 兜底 abort。
    fx: Arc<skeleton_infra::fx::FxScope>,
}

struct InboundSlot {
    /// HysteriaListener 句柄（保持存活；close 时 drop 自动清理）。
    _listener: Arc<HysteriaListener>,
    quic_listener: Arc<dyn HysteriaQuicListener>,
    _accept_task: skeleton_infra::fx::Spawned<()>,
}

impl HysteriaInboundHandler {
    /// 构造入站 Handler（客户端配置模式，单 auth token）。
    ///
    /// # 参数
    /// - `tag`：handler 标签
    /// - `config`：Hysteria 代理配置（auth / bandwidth / udp_idle_timeout）
    /// - `bind_addr`：QUIC 监听地址（如 `0.0.0.0:443`）
    /// - `factory`：QUIC listener 工厂（真实实现待 quinn server adapter 注入）
    ///
    /// # Errors
    /// 配置无效时返回 [`InvalidConfig`](crate::HysteriaProxyError::InvalidConfig)。
    pub fn new(
        tag: impl Into<String>,
        config: HysteriaConfig,
        bind_addr: SocketAddr,
        factory: Arc<dyn HysteriaListenerFactory>,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            tag: tag.into(),
            config,
            bind_addr,
            factory,
            inbound_config: None,
            multi_validator: None,
            dispatcher: None,
            udp_dispatcher: None,
            slot: Mutex::new(None),
            fx: Arc::new(skeleton_infra::fx::FxScope::new()),
        })
    }

    /// 注入 TCP dispatcher（builder 风格，使 on_new_conn 真实转发 TCP 流）。
    #[must_use]
    pub fn with_dispatcher(mut self, dispatcher: Option<Arc<dyn TcpDispatcher>>) -> Self {
        self.dispatcher = dispatcher;
        self
    }

    /// 注入 UDP 调度器（builder 风格，启用 server 侧 UDP relay 数据面）。
    #[must_use]
    pub fn with_udp_dispatcher(
        mut self,
        udp_dispatcher: Option<Arc<dyn xray_app_dispatcher::DispatchHandler>>,
    ) -> Self {
        self.udp_dispatcher = udp_dispatcher;
        self
    }

    /// 构造入站 Handler（服务端配置模式，多用户 + dispatcher）。
    ///
    /// 对应 Go `NewServer(ctx, config)`。
    ///
    /// # 参数
    /// - `tag`：handler 标签
    /// - `inbound_config`：服务端入站配置（用户列表、UDP 超时等）
    /// - `factory`：QUIC listener 工厂
    /// - `dispatcher`：TCP 流量调度器（None 则仅 log）
    ///
    /// # Errors
    /// 配置无效时返回 [`InvalidConfig`](crate::HysteriaProxyError::InvalidConfig)。
    pub fn with_inbound_config(
        tag: impl Into<String>,
        inbound_config: HysteriaInboundConfig,
        factory: Arc<dyn HysteriaListenerFactory>,
        dispatcher: Option<Arc<dyn TcpDispatcher>>,
    ) -> Result<Self> {
        inbound_config.validate()?;
        let bind_addr_str = inbound_config.bind_addr.clone();
        let bind_addr: SocketAddr = bind_addr_str.parse().map_err(|e| {
            crate::error::HysteriaProxyError::InvalidConfig(format!(
                "invalid bind_addr '{}': {e}",
                bind_addr_str
            ))
        })?;
        // 构造内部 HysteriaConfig（复用现有 build_proto_config 逻辑）
        let config = HysteriaConfig::new(&bind_addr_str, "")
            .with_server_name(&inbound_config.server_name)
            .with_alpn(inbound_config.alpn.clone())
            .with_udp_idle_timeout(inbound_config.udp_idle_timeout_secs);
        // 构造多用户验证器（重复 token/email 在此拒启，GH #221）
        let validator = Arc::new(MultiUserValidator::from_users(&inbound_config.users)?);
        Ok(Self {
            tag: tag.into(),
            config,
            bind_addr,
            factory,
            inbound_config: Some(inbound_config),
            multi_validator: Some(validator),
            dispatcher,
            udp_dispatcher: None,
            slot: Mutex::new(None),
            fx: Arc::new(skeleton_infra::fx::FxScope::new()),
        })
    }

    /// 配置引用。
    #[must_use]
    pub fn config(&self) -> &HysteriaConfig {
        &self.config
    }

    /// 入站配置引用（服务端模式）。
    #[must_use]
    pub fn inbound_config(&self) -> Option<&HysteriaInboundConfig> {
        self.inbound_config.as_ref()
    }

    /// 多用户验证器引用。
    #[must_use]
    pub fn multi_validator(&self) -> Option<&Arc<MultiUserValidator>> {
        self.multi_validator.as_ref()
    }

    /// 注入多用户验证器（builder 风格，bd ctiwx）。
    ///
    /// 生产装配（`parse_hysteria_inbound_config` 解析到 `users[]` 时）在
    /// [`new`](Self::new) 单 auth 骨架上叠加本件——masq/quic_params/obfs 等
    /// [`with_inbound_config`](Self::with_inbound_config) 不覆盖的字段因此全部保留。
    /// `Some` 时 `start()` 的验证面走 multi_validator（优先于 `config.auth`）。
    #[must_use]
    pub fn with_multi_validator(mut self, validator: Option<Arc<MultiUserValidator>>) -> Self {
        self.multi_validator = validator;
        self
    }

    /// 绑定地址。
    #[must_use]
    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// 构造 transport 层 proto Config。
    fn build_proto_config(&self) -> ProtoConfig {
        ProtoConfig {
            auth: self.config.auth.clone(),
            udp_idle_timeout: self.config.udp_idle_timeout_secs as i64,
            ..ProtoConfig::default()
        }
    }
}

#[async_trait]
impl InboundHandler for HysteriaInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> std::result::Result<(), InboundError> {
        let mut slot = self.slot.lock().await;
        if slot.is_some() {
            return Err(InboundError::AlreadyStarted(self.tag.clone()));
        }

        let proto_config = Arc::new(self.build_proto_config());
        let quic_params = Arc::clone(&self.config.quic_params);
        // masq 优先取 proxy 层注入（xray-core parse_hysteria_inbound_config 从
        // `hysteriaSettings.masquerade` JSON 解析）；None 时走 proto Config 默认路径
        let masq = match self.config.masq.clone() {
            Some(m) => m,
            None => MasqType::from_config(&proto_config)
                .map_err(|e| InboundError::ListenError(format!("masq config: {e}")))?,
        };
        let validator: Option<Arc<dyn AuthValidator>> = if let Some(ref mv) = self.multi_validator {
            Some(Arc::clone(mv) as Arc<dyn AuthValidator>)
        } else if self.config.auth.is_empty() {
            None
        } else {
            Some(Arc::new(StaticAuthValidator::new(self.config.auth.clone())))
        };

        // on_new_conn 回调：每个新 QUIC stream 触发
        // 若有 dispatcher 则 spawn 异步任务处理 TCP 请求帧，否则仅 log
        let dispatcher = self.dispatcher.clone();
        let fx_closures = Arc::clone(&self.fx);
        let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> =
            Arc::new(move |stream: Arc<InterStreamConn>| {
                let remote = stream.remote_addr();
                let local = stream.local_addr();
                INBOUND_LOG
                    .debug(format!("hysteria inbound new stream local={local} remote={remote}"));
                // 若有 dispatcher，spawn TCP 处理任务
                if let Some(ref disp) = dispatcher {
                    let disp = Arc::clone(disp);
                    let stream_clone = Arc::clone(&stream);
                    let fx = Arc::clone(&fx_closures);
                    // 每 stream spawn 前先收割（bd 86i4h 阶段2）：
                    // 条目不随累计 stream 数增长。
                    // 拒发（bd 4l6c6）：计数 + 留痕；stream 随 future 丢弃回收。
                    let _ = xray_frame::compat::spawn_reaping_graceful(
                        &fx,
                        &INBOUND_LOG,
                        "hysteria tcp stream",
                        async move {
                            if let Err(e) = handle_tcp_stream(stream_clone, disp).await {
                                INBOUND_LOG
                                    .warn(format!("hysteria inbound tcp stream error error={e}"));
                            }
                        },
                    );
                }
            });

        // on_new_udp_session 回调：auth 后每个新 UDP session（首包 4B session id）触发。
        // 对应 Go server.go UDP 分支——每个 session 当一条虚拟连接 dispatch。
        let udp_dispatcher = self.udp_dispatcher.clone();
        let fx_closures = Arc::clone(&self.fx);
        let on_new_udp_session: Option<Arc<dyn Fn(Arc<InterConn>) + Send + Sync>> = udp_dispatcher
            .map(|disp| {
                Arc::new(move |sess: Arc<InterConn>| {
                    let disp = Arc::clone(&disp);
                    let fx = Arc::clone(&fx_closures);
                    // 每 session spawn 前先收割（bd 86i4h 阶段2）：
                    // 条目不随累计 session 数增长。
                    // 拒发（bd 4l6c6）：计数 + 留痕；session 随 future 丢弃回收。
                    let _ = xray_frame::compat::spawn_reaping_graceful(
                        &fx,
                        &INBOUND_LOG,
                        "hysteria udp session",
                        async move {
                            if let Err(e) = handle_udp_session(sess, disp).await {
                                INBOUND_LOG
                                    .warn(format!("hysteria inbound udp session error error={e}"));
                            }
                        },
                    );
                }) as Arc<dyn Fn(Arc<InterConn>) + Send + Sync>
            });

        let quic_listener = self
            .factory
            .listen(
                self.bind_addr,
                Arc::clone(&proto_config),
                Arc::clone(&quic_params),
                masq,
                validator,
                Arc::clone(&on_new_conn),
                on_new_udp_session,
            )
            .await
            .map_err(|e| InboundError::ListenError(format!("hysteria listen: {e}")))?;

        let listener = Arc::new(HysteriaListener::new(
            self.bind_addr,
            proto_config,
            quic_params,
            // ponytail: masq 已消费进 listen 调用参数中 factory 使用，这里用 NotFound 兜底
            // （HysteriaListener 只是存储，实际 masq 逻辑在 factory 内部 http3 server）
            MasqType::NotFound,
            None,
            on_new_conn,
        ));

        let listener_clone = Arc::clone(&listener);
        let quic_clone = Arc::clone(&quic_listener);
        let tag = self.tag.clone();
        let fx = Arc::clone(&self.fx);
        // 组件自持 FxScope 记账（B6）：accept 任务，close() 仍显式 abort 语义。
        // 拒发（bd 4l6c6）：计数 + 留痕；关闭监听端点并返回错误（不 panic）。
        let Some(accept_task) = xray_frame::compat::spawn_tracked_graceful(
            &fx,
            &INBOUND_LOG,
            "hysteria listener",
            async move {
                listener_clone.start(quic_clone).await;
                INBOUND_LOG.info(format!("hysteria inbound listener started tag={tag}"));
            },
        ) else {
            let _ = quic_listener.close().await;
            return Err(InboundError::ListenError(
                "hysteria listener task spawn rejected".to_string(),
            ));
        };

        *slot = Some(InboundSlot { _listener: listener, quic_listener, _accept_task: accept_task });
        Ok(())
    }

    async fn close(&self) -> std::result::Result<(), InboundError> {
        let slot = self.slot.lock().await.take();
        if let Some(s) = slot {
            s._accept_task.abort();
            // ponytail: HysteriaListener::close() 内部跨 await 持 parking_lot guard（!Send），
            // 不能在 async_trait 的 Send 上下文中调用。直接关 quic_listener（其 close 是 Send），
            // HysteriaListener Arc drop 时自动清理内部状态。
            let _ = s.quic_listener.close().await;
            INBOUND_LOG.info(format!("hysteria inbound closed tag={}", self.tag));
        }
        Ok(())
    }

    fn port(&self) -> u16 {
        self.bind_addr.port()
    }
}

/// 处理入站 TCP stream：读取请求帧，写响应，调用 dispatcher。
///
/// 对应 Go `Server.Process` 的 TCP 分支。
async fn handle_tcp_stream(
    stream: Arc<InterStreamConn>,
    dispatcher: Arc<dyn TcpDispatcher>,
) -> std::io::Result<()> {
    use crate::protocol::{read_tcp_request, write_tcp_response};

    // 读取 TCP 请求帧（目标地址 + padding）
    // InterStreamConn 是 async read，需要逐步读取到 buffer 再解析
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    // 绝对 deadline（Go server.go：`SetReadDeadline(now+Timeouts.Handshake)` 包住
    // 整段 ReadTCPRequest，读完清除）：不随每次 read 重置，慢速滴灌无法无限占用
    // stream/task（GH #228）。取 time 经 Budget 统一入口（tokio 时钟，paused 可推进）。
    let handshake_deadline =
        xray_frame::deadline::Budget::tokio().deadline(DEFAULT_HANDSHAKE_TIMEOUT);
    // 读取足够数据解析 TCP 请求帧（至少 varint + addr + varint + padding）
    loop {
        let n = match handshake_deadline.timeout(stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                INBOUND_LOG.debug(format!(
                    "hysteria inbound tcp request frame timeout after {:?} remote={}",
                    DEFAULT_HANDSHAKE_TIMEOUT,
                    stream.remote_addr()
                ));
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "tcp request frame read timeout",
                ));
            },
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stream closed before tcp request",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        // 尝试解析 TCP 请求帧
        let mut cursor = std::io::Cursor::new(&buf);
        match read_tcp_request(&mut cursor) {
            Ok(addr) => {
                INBOUND_LOG.info(format!(
                    "hysteria inbound tcp request remote={} dest={}",
                    stream.remote_addr(),
                    addr
                ));
                // 写 TCP 响应（ok=true, 无消息）
                let mut resp_buf = Vec::new();
                write_tcp_response(&mut resp_buf, true, "")?;
                stream.write(&resp_buf).await?;
                // 帧后同包到达的负载必须回灌给 relay（bd xuoef：丢弃 → 双向空等）
                stream.push_back(&buf[cursor.position() as usize..]);
                // 调度到 dispatcher
                return dispatcher.dispatch_tcp(&addr, stream).await;
            },
            Err(crate::error::HysteriaProxyError::ProtocolParse(_)) => {
                // 数据可能不完整，继续读
                if buf.len() > 8192 {
                    // 超过合理大小仍未解析成功，放弃
                    let mut err_resp = Vec::new();
                    let _ = write_tcp_response(&mut err_resp, false, "request too large");
                    let _ = stream.write(&err_resp).await;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "tcp request frame too large",
                    ));
                }
                continue;
            },
            Err(e) => {
                // 其他错误（地址非法等），写拒绝响应
                let mut err_resp = Vec::new();
                let _ = write_tcp_response(&mut err_resp, false, "invalid request");
                let _ = stream.write(&err_resp).await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("tcp request parse error: {e}"),
                ));
            },
        }
    }
}

/// 处理入站 UDP session：UdpMessage 解码（含分片重组）→ dispatcher UDP 出站 → 回包编码写回。
///
/// 对应 Go `Server.Process` 的 UDP 分支（server.go:102-128）：每个 UDP session 当一条
/// 虚拟连接，首包目标决定 dispatch 目标（cone NAT 由 UdpDispatchSession 单 link 保证）。
/// 会话生命周期由 transport 层 UdpSessionManager 的空闲清理托管（session 关闭 →
/// read 返回 EOF → 本任务退出）。
async fn handle_udp_session(
    sess: Arc<InterConn>,
    dispatcher: Arc<dyn xray_app_dispatcher::DispatchHandler>,
) -> std::io::Result<()> {
    let log = &*INBOUND_LOG;
    use xray_app_dispatcher::UdpDispatchSession;

    use crate::protocol::{Defragger, UdpMessage};

    let mut session = UdpDispatchSession::new(dispatcher);
    let mut df = Defragger::new();
    // 读缓冲 = 传输层对端 datagram 物理上限（quinn 收包窗口判据
    // `PEER_MAX_DATAGRAM_PAYLOAD`，feed 已剥 4B session id）——不再按 UDP 理论
    // 上限 65535 每会话固定分配（GH #246）。栈上缓冲，每会话零堆分配（Go
    // UDPReader 同样用栈上 [1500]byte）。超限帧由 InterConn::read 回 typed io
    // 错误（短缓冲不截断）。
    let mut buf = [0u8; PEER_MAX_DATAGRAM_PAYLOAD];
    // 缓冲随会话持久化（clear + 复用容量）：wire 序列化出站帧
    let mut wire: Vec<u8> = Vec::new();
    loop {
        tokio::select! {
            // 上行：client datagram（已剥 4B session id 信封）→ 解码重组 → dispatch
            n = sess.read(&mut buf) => {
                let n = n?;
                if n == 0 {
                    break;
                }
                // feed 剥了 4B 信封 → 直接就地解析消息体（不再经「补 4B 哑元 +
                // 拥有化 UdpMessage」中转：每包省 2 遍 memcpy）。
                // Go UDPReader.ReadFrom：解析/重组/地址解析失败 continue 跳过
                let Ok(body) = crate::protocol::parse_body(&buf[..n]) else {
                    continue;
                };
                if body.frag_count <= 1 {
                    // 非分片快路：载荷借用 buf 直送 dispatch
                    // （Defragger::feed 对 frag_count<=1 是原样返回、不动状态 →
                    //  与走 feed 等价；分片路才需拥有化持有分片）。
                    let Some(dest) = crate::dispatcher::parse_udp_source(body.addr) else {
                        continue;
                    };
                    session.send_packet(&dest, body.data).await?;
                    continue;
                }
                // 分片路：重组需跨包持有分片 → 拥有化后进 Defragger
                let msg = UdpMessage {
                    session_id: 0,
                    packet_id: body.packet_id,
                    frag_id: body.frag_id,
                    frag_count: body.frag_count,
                    addr: body.addr.to_string(),
                    data: body.data.to_vec(),
                };
                let Some(msg) = df.feed(msg) else {
                    continue;
                };
                let Some(dest) = crate::dispatcher::parse_udp_source(&msg.addr) else {
                    continue;
                };
                session.send_packet(&dest, &msg.data).await?;
            }
            // 下行：outbound 回包 → UdpMessage 编码 → 4B session id 信封写回 client
            r = session.recv_packet() => {
                match r {
                    Ok(Some((source, payload))) => {
                        let msg = UdpMessage {
                            session_id: 0, // 真实 id 由 InterConn::write 信封注入
                            packet_id: 0,
                            frag_id: 0,
                            frag_count: 1,
                            addr: crate::dispatcher::dest_net_addr(&source),
                            data: payload,
                        };
                        // 超 MTU 自动分片（对端 UDPReader+Defragger 重组）
                        crate::dispatcher::write_udp_message(&sess, &msg, &mut wire).await?;
                    }
                    Ok(None) => break, // outbound 关闭
                    Err(e) => {
                        // qyn8：recv 错误结束会话（Go read 错误语义），
                        // continue 与滞留坏帧构成忙旋
                        log.debug(format!(
                            "hysteria udp dispatch recv error={e} remote={}",
                            sess.remote_addr()
                        ));
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{future::Future, pin::Pin};

    use xray_transport_hysteria::hub::StubListenerFactory;

    use super::*;

    fn make_handler(auth: &str) -> HysteriaInboundHandler {
        let cfg = HysteriaConfig::new("0.0.0.0:0", auth);
        HysteriaInboundHandler::new(
            "test",
            cfg,
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(StubListenerFactory),
        )
        .unwrap()
    }

    #[test]
    fn static_auth_validator_matches() {
        let v = StaticAuthValidator::new("secret");
        assert_eq!(v.validate("secret"), Some("secret".into()));
        assert_eq!(v.validate("wrong"), None);
        assert_eq!(v.count(), 1);
    }

    #[test]
    fn handler_tag_and_port() {
        let h = make_handler("secret");
        assert_eq!(h.tag(), "test");
        assert_eq!(h.port(), 0);
    }

    #[test]
    fn handler_rejects_empty_server_addr() {
        let cfg = HysteriaConfig::new("", "secret");
        let r = HysteriaInboundHandler::new(
            "test",
            cfg,
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(StubListenerFactory),
        );
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn start_with_stub_factory_returns_listen_error() {
        let h = make_handler("secret");
        // StubListenerFactory 返回 ConnectionClosed → start 失败
        let r = h.start().await;
        assert!(r.is_err());
        match r.unwrap_err() {
            InboundError::ListenError(msg) => assert!(msg.contains("hysteria listen")),
            other => panic!("expected ListenError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn close_without_start_is_ok() {
        let h = make_handler("secret");
        // 未 start 直接 close 不应出错
        assert!(h.close().await.is_ok());
    }

    #[test]
    fn no_auth_validator_when_auth_empty() {
        // auth 为空时 validator=None（不鉴权）——验证构造逻辑不 panic
        let _ = make_handler("");
    }

    /// 单次 QUIC read 返回「TCP 请求帧 ++ 首笔负载」时，负载必须到达 dispatcher。
    ///
    /// QUIC stream 的 read 吐出当前已到达的全部字节，Go client 的 fast-open 会让
    /// 请求帧与首笔请求数据合并到达。帧解析只消费帧本身，剩下字节若丢弃，relay
    /// 等数据/对端等响应 → 双向空等（bd xuoef，Go client → Rust server TCP 挂死）。
    #[tokio::test]
    async fn tcp_request_frame_trailing_payload_reaches_dispatcher() {
        let addr = "127.0.0.1:9";
        let mut wire = vec![addr.len() as u8];
        wire.extend_from_slice(addr.as_bytes());
        wire.push(0); // padding_len = 0
        wire.extend_from_slice(b"PING123");

        let stream = Arc::new(InterStreamConn::new(
            Arc::new(MockQuicStream::new(wire)),
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
            false,
        ));
        let disp = Arc::new(CaptureDispatcher(std::sync::Mutex::new((String::new(), Vec::new()))));

        handle_tcp_stream(Arc::clone(&stream), disp.clone()).await.expect("handle_tcp_stream");
        let (dest, payload) = disp.0.lock().expect("capture lock").clone();
        assert_eq!(dest, addr);
        assert_eq!(payload, b"PING123");
    }

    /// 静默流（永不到帧）由一次性绝对 deadline 收尾（GH #228）：paused 时钟推进到
    /// 握手限额即返回 TimedOut，不永久占用 stream/task。
    #[tokio::test(start_paused = true)]
    async fn tcp_request_frame_read_times_out_on_silent_stream() {
        let stream = Arc::new(InterStreamConn::new(
            Arc::new(SilentQuicStream),
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
            false,
        ));
        let disp = Arc::new(CaptureDispatcher(std::sync::Mutex::new((String::new(), Vec::new()))));
        let err =
            handle_tcp_stream(stream, disp).await.expect_err("静默流必须被握手 deadline 收尾");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    /// 永不到数据的 QUIC stream（握手 deadline 用例）。
    #[derive(Debug)]
    struct SilentQuicStream;

    impl xray_transport_hysteria::conn::QuicStream for SilentQuicStream {
        fn read<'a>(
            &'a self,
            _buf: &'a mut [u8],
        ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
            Box::pin(std::future::pending())
        }

        fn write<'a>(
            &'a self,
            buf: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
            Box::pin(async move { Ok(buf.len()) })
        }

        fn poll_write(
            &self,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn cancel_read(&self, _code: u64) {}

        fn close(&self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>> {
            Box::pin(async { Ok(()) })
        }

        fn local_addr(&self) -> std::net::SocketAddr {
            "127.0.0.1:1".parse().expect("static addr")
        }

        fn remote_addr(&self) -> std::net::SocketAddr {
            "127.0.0.1:2".parse().expect("static addr")
        }
    }

    /// 把整段 wire 一次性吐出的最小 stream 替身（模拟 QUIC read 的「有多少给多少」）。
    #[derive(Debug)]
    struct MockQuicStream {
        pending: std::sync::Mutex<Vec<u8>>,
        written: std::sync::Mutex<Vec<u8>>,
    }

    impl MockQuicStream {
        fn new(wire: Vec<u8>) -> Self {
            Self {
                pending: std::sync::Mutex::new(wire),
                written: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl xray_transport_hysteria::conn::QuicStream for MockQuicStream {
        fn read<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
            Box::pin(async move {
                let mut g = self.pending.lock().expect("pending lock");
                let n = g.len().min(buf.len());
                buf[..n].copy_from_slice(&g[..n]);
                g.drain(..n);
                Ok(n)
            })
        }

        fn write<'a>(
            &'a self,
            buf: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
            Box::pin(async move {
                self.written.lock().expect("written lock").extend_from_slice(buf);
                Ok(buf.len())
            })
        }

        fn poll_write(
            &self,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.written.lock().expect("written lock").extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn cancel_read(&self, _code: u64) {}

        fn close(&self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>> {
            Box::pin(async { Ok(()) })
        }

        fn local_addr(&self) -> std::net::SocketAddr {
            "127.0.0.1:1".parse().expect("static addr")
        }

        fn remote_addr(&self) -> std::net::SocketAddr {
            "127.0.0.1:2".parse().expect("static addr")
        }
    }

    /// 记录 (dest, 首笔负载) 的 dispatcher 替身。
    #[derive(Debug)]
    struct CaptureDispatcher(std::sync::Mutex<(String, Vec<u8>)>);

    impl TcpDispatcher for CaptureDispatcher {
        fn dispatch_tcp(
            &self,
            dest_addr: &str,
            stream: Arc<InterStreamConn>,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
            let dest = dest_addr.to_string();
            Box::pin(async move {
                let mut buf = [0u8; 64];
                let n = stream.read(&mut buf).await?;
                *self.0.lock().expect("capture lock") = (dest, buf[..n].to_vec());
                Ok(())
            })
        }
    }
}
