//! MASQUE 服务端 hub（B4.1：Go `transport/internet/masque/hub.go` 直译形态）。
//!
//! 层序：TCP listen → finalmask wrap（B4.7，Go `hub.go:168-169`）→ TLS
//! （ALPN 强制 `h2`，Go `listenHTTP2` 覆写 `NextProtos`）→ hyper **纯 h2** 服务
//! （`enable_connect_protocol` + `MAX_CONCURRENT_STREAMS=100`，Go
//! `http2_server.go` SETTINGS 面）→ path 匹配 + extended-CONNECT 校验
//! （404/405/501/400，Go `ServeHTTP` + `connectip.ParseProxyRequest`）→
//! [`TunnelGate`]（认证 401 / 分配 503，proxy 层决策）→ 200 + `Capsule-Protocol: ?1`
//! → upgraded IO → [`ServerConn::accept`] 交给 proxy 层。
//!
//! ## 与 Go 的形态差异
//!
//! - Go `ServerConn.Reject` 经 `http.ResponseWriter` 延迟写头；hyper 的响应头在 service_fn
//!   返回时发出 ⇒ 决策（gate + accept/reject）在 service_fn 内等待 [`ServerConn`] 的 answer
//!   通道（10s fail-safe，超时 503 + WARN）。净行为等价： 拒绝状态码/头逐字节同 Go，Accept
//!   前不向对端发任何头。
//! - 协议选择按 Go `serverVersions`：ALPN 含 h2 开 h2（TCP）；含 h3 或未含 h2 开 h3 （UDP/QUIC + h3
//!   流）。H3 与 H2 共用 [`crate::connect::ConnectIpSession`] 会话/胶囊状态机，仅 carrier 不同（H3
//!   IP 包走 QUIC DATAGRAM，控制胶囊走 HTTP/3 DATA 帧）。
//!
//! udf 不适用判定（CLAUDE.md §3.5.5）：协议 wire 语义（CONNECT-IP 拒绝码 /
//! 胶囊升级握手），单消费方，无提炼候选。

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::{body::Incoming, ext::Protocol};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::sync::{Notify, OwnedSemaphorePermit, mpsc, oneshot};
use xray_frame::scope::{ComponentScope, ConnScope};
use xray_transport::{
    connection::Connection, dialer::StreamSettings, listener_registry::TransportListener,
    sockopt::SocketOptions,
};

/// CONNECT-IP 请求的 `:protocol` 值（Go `connectip/request.go:20`；h2.rs 同源）。
use crate::connect::ConnectIpSession;
use crate::{
    config::Config,
    error::{MasqueError, Result as MasqueResult},
    h2::CONNECT_IP_PROTOCOL,
    h3,
};

/// `Capsule-Protocol` 头（Go `http3.CapsuleProtocolHeader`）合法值前缀
/// （Go `connectip/request.go:21 capsuleProtocolHeaderValue = "?1"`）。
const CAPSULE_PROTOCOL_HEADER: &str = "capsule-protocol";
const CAPSULE_PROTOCOL_VALUE: &str = "?1";

/// 401 的 `WWW-Authenticate`（Go `proxy/masque/server.go:31 authenticateHeader`）。
pub const WWW_AUTHENTICATE: &str = "Basic realm=\"masque\", charset=\"UTF-8\"";

/// gate 决策 fail-safe：proxy 层 accept/reject 的最长等待（Go 无显式超时——
/// handler 卡死时连接挂在 ServeHTTP select；本仓以 10s 收口 = 握手期预算同源）。
const GATE_ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// h2 服务端 SETTINGS_MAX_CONCURRENT_STREAMS（Go `http2_server.go` = 100）。
const MAX_CONCURRENT_STREAMS: u32 = 100;

/// B4 日志门面（hub 消费站点 = accept/拒绝/升级留痕，非逐包热路径）。
static LOG: std::sync::LazyLock<xray_frame::logging::LogFacade> = std::sync::LazyLock::new(|| {
    xray_frame::logging::LogFacade::new("transport::masque::hub", vec![])
});

/// CONNECT-IP 请求元数据（Go `ServerConn.request` 的可观察面；hub 提取，proxy 层消费）。
#[derive(Debug, Clone)]
pub struct RequestMeta {
    /// 请求方法（恒 `CONNECT`——校验失败不会到达 gate）。
    pub method: Method,
    /// 请求路径（`req.uri().path()`）。
    pub path: String,
    /// 请求查询串（`req.uri().query()`）。
    pub query: Option<String>,
    /// extended CONNECT 协议名（恒 `connect-ip`——校验失败不会到达 gate）。
    pub protocol: String,
    /// `:authority`（Go `r.Host`）。
    pub authority: String,
    /// Basic 认证用户名（头缺失/畸形 = `None`；校验在 gate）。
    pub auth_user: Option<String>,
    /// Basic 认证密码（同上；**掩码纪律**：日志面禁打）。
    pub auth_pass: Option<String>,
    /// 客户端源地址。
    pub peer: SocketAddr,
}

/// gate 拒绝（B4.1 拒绝语义；Go `proxy/masque/server.go` Process 前置段）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDeny {
    /// 401 + `WWW-Authenticate: Basic realm="masque"`（认证失败，Go :271-282）。
    Auth,
    /// 503（无地址可分配等资源拒绝，Go :289-293）。
    Unavailable,
}

/// gate 授权产物。
#[derive(Debug, Clone)]
pub struct GateGrant {
    /// 认证用户 email（AccessContext.email 挂接用；Go `user.Email`）。
    pub email: String,
    /// 认证用户策略层级（AccessContext.level 挂接用；Go `user.Level`）。
    pub level: u32,
    /// gate 侧 opaque 载荷（hub 不解释）：proxy 层经 gate 把 per-连接分配结果
    /// （地址分配等）传递给 [`TunnelAcceptor`] 消费方（`Arc<dyn Any>` 下转）。
    pub extra: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

/// 隧道闸门（proxy 层认证 + 地址分配决策；Go Process 前置段的强类型对应）。
pub type TunnelGate =
    Arc<dyn Fn(&RequestMeta) -> std::result::Result<GateGrant, GateDeny> + Send + Sync>;

// ===== 实例级认证闸登记表（GH #730；取代旧进程级首写胜全局槽） =====

/// 实例级 MASQUE 认证闸登记表。
///
/// 归属 = 一个 `xray-core` `Instance`（经 `InboundRuntime` 持有并注入各 inbound
/// arm）⇒ 两个 Instance 的 users 表互不可见。登记返回世代凭据
/// [`MasqueAuthRegistration`]；[`Self::revoke`] 按世代 compare-and-clear——旧
/// server 的 close 摘不掉新 server 已登记的闸，也不会留下陈旧闸给后续实例。
///
/// 活跃闸 = 仍存活登记中最早的一条（保留旧「首写胜」语义；活跃闸撤销后下一条
/// 自动接任）。
#[derive(Default)]
pub struct MasqueAuthRegistry {
    entries: std::sync::RwLock<Vec<AuthEntry>>,
    next_generation: std::sync::atomic::AtomicU64,
}

struct AuthEntry {
    generation: u64,
    gate: TunnelGate,
}

/// 登记收据（世代凭据）：只能撤销自己那次登记。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MasqueAuthRegistration(u64);

impl MasqueAuthRegistry {
    /// 建空登记表。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一个认证闸；返回本条世代收据。
    pub fn register(&self, gate: TunnelGate) -> MasqueAuthRegistration {
        let generation =
            self.next_generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(AuthEntry { generation, gate });
        MasqueAuthRegistration(generation)
    }

    /// 按世代凭据撤销登记；返回是否真的移除了一条（重复/陈旧凭据 = `false`）。
    pub fn revoke(&self, receipt: MasqueAuthRegistration) -> bool {
        let mut entries = self.entries.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = entries.len();
        entries.retain(|e| e.generation != receipt.0);
        entries.len() != before
    }

    /// 当前活跃认证闸（最早仍存活的登记）；`None` = 无登记。
    #[must_use]
    pub fn gate(&self) -> Option<TunnelGate> {
        self.entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .first()
            .map(|e| Arc::clone(&e.gate))
    }
}

/// 显式未认证策略（Go `hub.go:53` transport 形态：无凭据源即放行，协议层自认证）。
#[must_use]
pub fn unauthenticated_gate() -> TunnelGate {
    Arc::new(|_| Ok(GateGrant { email: String::new(), level: 0, extra: None }))
}

/// 以登记表为策略源的闸：逐请求解析当前活跃登记（listener 先于 proxy 入站绑定
/// 也不丢认证；撤销/接任原子可见）。
#[must_use]
pub fn registry_gate(registry: Arc<MasqueAuthRegistry>) -> TunnelGate {
    Arc::new(move |meta| match registry.gate() {
        Some(gate) => gate(meta),
        None => Ok(GateGrant { email: String::new(), level: 0, extra: None }),
    })
}

/// 隧道接受器（Go `internet.ConnHandler` 的强类型对应）：hub 校验/gate 通过后
/// 把 [`ServerConn`] 交给 proxy 层。
pub trait TunnelAcceptor: Send + Sync {
    /// 接收新隧道。实现方不得阻塞（Go `addConn` 非阻塞投递同款）。
    fn add_tunnel(&self, conn: ServerConn);
}

/// answer 通道载荷（hub service_fn ↔ ServerConn 决策传递）。
pub(crate) enum Answer {
    /// 接受：service_fn 返回 200 + upgrade，IO 经 io 通道转交 [`ServerConn::accept`]。
    Accept,
    /// 拒绝：service_fn 返回对应状态码（连接结束，Go Reject 语义）。
    Reject(GateDeny),
}

/// 隧道载体（H2 upgraded 流 / H3 HTTP/3 流 + QUIC DATAGRAM 路由）。
pub(crate) enum TunnelIo {
    H2(TokioIo<hyper::upgrade::Upgraded>),
    H3(h3::H3ServerTunnel),
}

/// 服务端隧道连接（未决状态）。proxy 层二选一：
/// - [`accept`](Self::accept)：等 upgraded IO（hub 已发 200 响应）→ 隧道字节流；
/// - [`reject`](Self::reject)：发拒绝响应（401/503），连接关闭。
///
/// 双通道序：`answer_tx.send(Accept)` → service_fn 返回 200 → hyper 发响应头 →
/// upgrade 完成 → IO 经 `io_tx` 转交。drop 而不决策 = service_fn 侧 answer_rx
/// 断开 → 503 兜底（不静默挂连接）。
pub struct ServerConn {
    /// 请求元数据（认证/审计用）。
    pub meta: RequestMeta,
    /// gate 授权产物（email 挂接）。
    pub grant: GateGrant,
    answer_tx: Option<oneshot::Sender<Answer>>,
    io_rx: Option<mpsc::Receiver<TunnelIo>>,
}

impl ServerConn {
    /// 接受隧道：等 hub 返回 200 + upgraded IO。会话级错误（hub 已关）= Err。
    pub async fn accept(mut self) -> MasqueResult<TunnelStream> {
        let Some(tx) = self.answer_tx.take() else {
            return Err(MasqueError::Protocol("masque: server conn already answered".into()));
        };
        if tx.send(Answer::Accept).is_err() {
            return Err(MasqueError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "masque: hub gone before accept",
            )));
        }
        let Some(mut rx) = self.io_rx.take() else {
            return Err(MasqueError::Protocol("masque: server conn already answered".into()));
        };
        let io = rx.recv().await.ok_or_else(|| {
            MasqueError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "masque: hub dropped before stream upgrade",
            ))
        })?;
        Ok(TunnelStream { io, meta: self.meta.clone() })
    }

    /// 拒绝隧道（Go `ServerConn.Reject`）：发对应状态码；连接由 hub 关闭。
    pub fn reject(mut self, deny: GateDeny) -> MasqueResult<()> {
        let Some(tx) = self.answer_tx.take() else {
            return Err(MasqueError::Protocol("masque: server conn already answered".into()));
        };
        tx.send(Answer::Reject(deny))
            .map_err(|_| MasqueError::Io(io::Error::other("masque: hub gone before reject")))
    }
}

impl Drop for ServerConn {
    fn drop(&mut self) {
        // 未决策即丢弃 = 拒绝兜底（Go closeOnce: Reject(500) 等价形态；service_fn
        // 侧 answer_rx 已断 → 503，两路均不静默）。
        if let Some(tx) = self.answer_tx.take() {
            let _ = tx.send(Answer::Reject(GateDeny::Unavailable));
        }
    }
}

/// 服务端隧道句柄（H2 upgraded 流或 H3 流）；IP 包胶囊/数据报由共享
/// [`ConnectIpSession`] 状态机承载。
pub struct TunnelStream {
    io: TunnelIo,
    meta: RequestMeta,
}

impl TunnelStream {
    /// 请求元数据（审计面）。
    #[must_use]
    pub fn meta(&self) -> &RequestMeta {
        &self.meta
    }

    /// 进入共享 CONNECT-IP 会话（H2/H3 同一状态机，仅 carrier 不同）。
    #[must_use]
    pub fn into_session(self) -> ConnectIpSession {
        match self.io {
            TunnelIo::H2(io) => ConnectIpSession::server_session(io),
            TunnelIo::H3(tunnel) => tunnel.into_session(),
        }
    }
}

/// path 匹配器（Go `pathMatcher`：path 精确 + query 逐键逐值相等）。
#[derive(Debug, Clone)]
pub(crate) struct PathMatcher {
    path: String,
    query: Vec<(String, String)>,
}

impl PathMatcher {
    /// 解析（Go `newPathMatcher`：非法 path（不以 `/` 开头）即 Err）。
    pub(crate) fn new(path: &str) -> MasqueResult<Self> {
        let Some((p, q)) = path.split_once('?') else {
            if !path.starts_with('/') {
                return Err(MasqueError::Protocol(format!("masque: invalid path: {path}")));
            }
            return Ok(Self { path: path.to_owned(), query: Vec::new() });
        };
        if !p.starts_with('/') {
            return Err(MasqueError::Protocol(format!("masque: invalid path: {path}")));
        }
        // query 按 Go `url.Values`：键 → 值列表；比较按键升序 + 值序列相等。
        let mut pairs: Vec<(String, String)> = q
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|kv| match kv.split_once('=') {
                Some((k, v)) => (k.to_owned(), v.to_owned()),
                None => (kv.to_owned(), String::new()),
            })
            .collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        Ok(Self { path: p.to_owned(), query: pairs })
    }

    /// 匹配（Go `pathMatcher.match`）。
    pub(crate) fn matches(&self, path: &str, query: Option<&str>) -> bool {
        if path != self.path {
            return false;
        }
        let mut req_pairs: Vec<(String, String)> = query
            .unwrap_or("")
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|kv| match kv.split_once('=') {
                Some((k, v)) => (k.to_owned(), v.to_owned()),
                None => (kv.to_owned(), String::new()),
            })
            .collect();
        req_pairs.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        req_pairs == self.query
    }
}

/// 监听器句柄（TransportListener 形态；close = 停 accept + 关闸）。
struct MasqueHubListener {
    local: SocketAddr,
    stop: Arc<Notify>,
    scope: xray_frame::scope::ComponentScope,
    h3_endpoint: Option<quinn::Endpoint>,
}

impl TransportListener for MasqueHubListener {
    fn close(&self) -> io::Result<()> {
        self.stop.notify_waiters();
        if let Some(ep) = &self.h3_endpoint {
            ep.close(quinn::VarInt::from_u32(0), b"masque listener closed");
        }
        // transport 族关闸档（ADR-0004 §2.2 Q1）：停新任务，不杀已建立隧道。
        self.scope.close_gate();
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

/// MASQUE 服务端监听（Go `Listen`：ALPN 含 h2 开 TCP/h2，含 h3 或未含 h2 开 UDP/h3）。
///
/// 硬约束：`security=tls` 必选（Go `hub.go:52-60`）；h2 子监听 ALPN=`h2`，h3 子监听
/// ALPN=`h3`（Go `listenHTTP2`/`listenHTTP3` 覆写 `NextProtos`）；10s TLS 握手窗；
/// h2 100 并发流（Go SETTINGS）。
pub async fn listen_masque(
    addr: SocketAddr,
    settings: &StreamSettings,
    sockopt: &SocketOptions,
    gate: TunnelGate,
    acceptor: Arc<dyn TunnelAcceptor>,
) -> io::Result<Box<dyn TransportListener>> {
    listen_masque_with_gates(
        addr,
        settings,
        sockopt,
        gate,
        acceptor,
        xray_transport::handshake_gate::HandshakeGate::new(
            xray_transport::handshake_gate::effective_inflight_limit(),
        ),
        xray_transport::handshake_gate::ConnectionGate::new(
            xray_transport::handshake_gate::effective_established_limit(),
        ),
    )
    .await
}

/// 同 [`listen_masque`]，握手闸 / 已建立连接闸显式注入（测试用确定性小上限）。
async fn listen_masque_with_gates(
    addr: SocketAddr,
    settings: &StreamSettings,
    sockopt: &SocketOptions,
    gate: TunnelGate,
    acceptor: Arc<dyn TunnelAcceptor>,
    accept_gate: Arc<xray_transport::handshake_gate::HandshakeGate>,
    conn_gate: Arc<xray_transport::handshake_gate::ConnectionGate>,
) -> io::Result<Box<dyn TransportListener>> {
    // TLS 硬要求（Go hub.go:52-60 `tls config is nil`）。
    if settings.security != "tls" {
        return Err(io::Error::other("masque: tls config is nil (\"security\": \"tls\" required)"));
    }
    let Some(tls_cfg) = xray_tls::server_config::build_server_config(
        &settings.security,
        settings.security_json.as_ref(),
    )?
    else {
        return Err(io::Error::other("masque: tls config is nil (\"security\": \"tls\" required)"));
    };
    // Go `serverVersions`：ALPN 含 h2 开 h2；含 h3 或未含 h2 开 h3（默认 ALPN
    // 由 tls config 构造器补 ["h2","http/1.1"]，与 Go 缺省一致）。
    let configured_alpn = tls_cfg.alpn_protocols.clone();
    let h2_enabled = configured_alpn.iter().any(|p| p.as_slice() == b"h2");
    let h3_enabled = configured_alpn.iter().any(|p| p.as_slice() == b"h3") || !h2_enabled;

    // path 匹配器（服务端消费 Config.path；host/headers 是客户端面字段）。
    let config = Config::from_json(settings.transport_json.as_ref())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let matcher = Arc::new(
        PathMatcher::new(&config.path)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?,
    );

    // §3.5.6 ①类托管：hub 账本 owner（accept 循环 + 每连接任务）；acceptor 经
    // Arc 反向持 proxy 层不回持 scope（无自引用环）。
    let scope = xray_frame::scope::ComponentScope::new("masque-hub");
    let stop = Arc::new(Notify::new());
    let hub_scope_ref = scope.downgrade();

    let mut tcp_local = None;
    if h2_enabled {
        let mut tls_h2 = (*tls_cfg).clone();
        tls_h2.alpn_protocols = vec![b"h2".to_vec()];
        let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_h2));
        // finalmask TCP（Go hub.go:168-169 `FinalMask.Listen` 对应面；空 = 恒等）。
        let tcpmask = Arc::new(xray_transport::finalmask::build_tcpmask_manager_from_json(
            settings.finalmask_json.as_ref(),
        )?);
        let tcp = xray_transport::system_listener::bind_tcp_listener(
            addr,
            xray_transport::system_listener::effective_listen_backlog(),
        )
        .await?;
        let local = tcp.local_addr()?;
        tcp_local = Some(local);
        let stop_loop = Arc::clone(&stop);
        let gate2 = Arc::clone(&gate);
        let acceptor2 = Arc::clone(&acceptor);
        let matcher2 = Arc::clone(&matcher);
        let accept_gate2 = Arc::clone(&accept_gate);
        let conn_gate2 = Arc::clone(&conn_gate);
        let hub_scope_ref2 = hub_scope_ref.clone();
        let accept_task = scope
            .spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        r = tcp.accept() => r,
                        _ = stop_loop.notified() => break,
                    };
                    let Ok((stream, peer)) = accepted else {
                        // accept 瞬时错误分类退避（accept_policy 纪律）；闸关态随 select 退出。
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    // Tcpmask wrap（Go hub.go:546-549 同位；wrap 失败丢连接继续）。
                    let stream: Box<dyn Connection> =
                        match xray_transport::finalmask::wrap_conn_server_into_connection(
                            &tcpmask,
                            Box::new(xray_transport::connection::TcpConnection::new(stream)),
                        ) {
                            Ok(c) => c,
                            Err(e) => {
                                LOG.warn(format!("masque hub: tcpmask wrap failed: {e}"));
                                continue;
                            },
                        };
                    // 并发握手闸（jcnjb⑤ 同款）：满即 fail-fast 丢弃，不排队。
                    let Some(permit) = accept_gate2.try_admit() else {
                        accept_gate2.record_reject("masque-hub");
                        LOG.warn(
                            "masque hub: handshake inflight limit reached, connection dropped",
                        );
                        continue;
                    };
                    let tls = tls_acceptor.clone();
                    let gate = Arc::clone(&gate2);
                    let acceptor = Arc::clone(&acceptor2);
                    let matcher = Arc::clone(&matcher2);
                    let conn_scope = hub_scope_ref2.clone();
                    let conn_gate = Arc::clone(&conn_gate2);
                    // 拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）
                    let _ = hub_scope_ref2.spawn(async move {
                        // 握手许可仅覆盖 TLS 握手窗；已建立连接额度走 conn_gate（bd 7sax4）。
                        if let Some((tls_stream, matcher, conn_permit)) =
                            admit_tls_conn(stream, peer, tls, matcher, permit, conn_gate).await
                        {
                            serve_h2_conn(
                                tls_stream,
                                peer,
                                matcher,
                                gate,
                                acceptor,
                                conn_scope,
                                conn_permit,
                            )
                            .await;
                        }
                    });
                }
            })
            .map_err(|err| {
                io::Error::other(format!("masque hub {local}: accept loop spawn rejected: {err}"))
            })?;
        let _supervise = scope
            .spawn(xray_transport::accept_policy::supervise_accept_loop(
                "masque",
                local.to_string(),
                accept_task.join(),
            ))
            .map_err(|err| {
                io::Error::other(format!("masque hub {local}: supervise spawn rejected: {err}"))
            })?;
        LOG.info(format!("{local} listening TCP for MASQUE over HTTP/2"));
    }

    let mut h3_endpoint = None;
    let mut h3_local = None;
    if h3_enabled {
        let mut tls_h3 = (*tls_cfg).clone();
        tls_h3.alpn_protocols = vec![b"h3".to_vec()];
        // h2+h3 同端口共用：port 0 时 UDP 复用 TCP 实际端口（Go 同端口语义）。
        let h3_addr = if addr.port() == 0 {
            SocketAddr::new(addr.ip(), tcp_local.map_or(0, |a| a.port()))
        } else {
            addr
        };
        let (endpoint, local) =
            h3::build_server_endpoint(h3_addr, settings, sockopt, Arc::new(tls_h3))?;
        h3_local = Some(local);
        let ep_accept = endpoint.clone();
        let stop_loop = Arc::clone(&stop);
        let gate3 = Arc::clone(&gate);
        let acceptor3 = Arc::clone(&acceptor);
        let matcher3 = Arc::clone(&matcher);
        let accept_gate3 = Arc::clone(&accept_gate);
        let conn_gate3 = Arc::clone(&conn_gate);
        let hub_scope_ref3 = hub_scope_ref.clone();
        let accept_task = scope
            .spawn(async move {
                loop {
                    let incoming = tokio::select! {
                        r = ep_accept.accept() => r,
                        _ = stop_loop.notified() => break,
                    };
                    let Some(incoming) = incoming else { break };
                    let Some(permit) = accept_gate3.try_admit() else {
                        accept_gate3.record_reject("masque-hub");
                        LOG.warn(
                            "masque hub: h3 handshake inflight limit reached, connection dropped",
                        );
                        drop(incoming);
                        continue;
                    };
                    let matcher = Arc::clone(&matcher3);
                    let gate = Arc::clone(&gate3);
                    let acceptor = Arc::clone(&acceptor3);
                    let conn_gate = Arc::clone(&conn_gate3);
                    let _ = hub_scope_ref3.spawn(async move {
                        let conn = match tokio::time::timeout(
                            xray_transport::tls_handshake_gate::TLS_HANDSHAKE_TIMEOUT,
                            incoming,
                        )
                        .await
                        {
                            Ok(Ok(conn)) => conn,
                            Ok(Err(e)) => {
                                LOG.debug(format!("masque hub: h3 handshake failed: {e}"));
                                return;
                            },
                            Err(_) => return,
                        };
                        drop(permit);
                        let Some(conn_permit) = conn_gate.try_admit() else {
                            conn_gate.record_reject("masque-hub");
                            conn.close(quinn::VarInt::from_u32(0), b"established limit");
                            return;
                        };
                        serve_h3_conn(conn, matcher, gate, acceptor, conn_permit).await;
                    });
                }
            })
            .map_err(|err| {
                io::Error::other(format!(
                    "masque hub h3 {local}: accept loop spawn rejected: {err}"
                ))
            })?;
        let _supervise = scope
            .spawn(xray_transport::accept_policy::supervise_accept_loop(
                "masque-h3",
                local.to_string(),
                accept_task.join(),
            ))
            .map_err(|err| {
                io::Error::other(format!("masque hub h3 {local}: supervise spawn rejected: {err}"))
            })?;
        LOG.info(format!("{local} listening UDP for MASQUE over HTTP/3"));
        h3_endpoint = Some(endpoint);
    }

    let local = tcp_local.or(h3_local).ok_or_else(|| {
        io::Error::other("masque hub: neither h2 nor h3 enabled (empty ALPN selection)")
    })?;
    Ok(Box::new(MasqueHubListener { local, stop, scope, h3_endpoint }))
}

/// H3 单连接服务：控制 SETTINGS + uni 流排出 + DATAGRAM 路由 + bidi 请求 accept。
async fn serve_h3_conn(
    conn: quinn::Connection,
    matcher: Arc<PathMatcher>,
    gate: TunnelGate,
    acceptor: Arc<dyn TunnelAcceptor>,
    conn_permit: OwnedSemaphorePermit,
) {
    let conn_scope = ComponentScope::new("masque-h3-conn");
    let router = h3::H3DatagramRouter::new();
    if let Err(e) = h3::start_server_control(&conn, &conn_scope).await {
        LOG.debug(format!("masque hub: h3 control failed: {e}"));
        return;
    }
    if let Err(e) = h3::spawn_uni_drain(conn.clone(), &conn_scope) {
        LOG.debug(format!("masque hub: h3 uni drain failed: {e}"));
    }
    if let Err(e) = router.spawn_demux(conn.clone(), &conn_scope) {
        LOG.debug(format!("masque hub: h3 datagram demux failed: {e}"));
    }
    while let Ok((send, recv)) = conn.accept_bi().await {
        let qsid = u64::from(send.id()) / 4;
        let conn_h = conn.clone();
        let matcher_h = Arc::clone(&matcher);
        let gate_h = Arc::clone(&gate);
        let acceptor_h = Arc::clone(&acceptor);
        let router_h = Arc::clone(&router);
        if let Err(e) = conn_scope.spawn(async move {
            handle_h3_stream(conn_h, qsid, send, recv, matcher_h, gate_h, acceptor_h, router_h)
                .await;
        }) {
            LOG.warn(format!("masque hub: h3 stream task rejected: {e}"));
        }
    }
    drop(conn_permit);
}

/// 单条 H3 CONNECT 流：请求头校验 → gate → 决策 → 200/拒绝 → 移交共享会话载体。
#[allow(
    clippy::too_many_arguments,
    reason = "H3 流处理上下文（QUIC 连接/流半部/qsid/共享路由与 gate 依赖）由连接循环逐流传入"
)]
async fn handle_h3_stream(
    conn: quinn::Connection,
    qsid: u64,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    matcher: Arc<PathMatcher>,
    gate: TunnelGate,
    acceptor: Arc<dyn TunnelAcceptor>,
    router: Arc<h3::H3DatagramRouter>,
) {
    let peer = conn.remote_address();
    let head = match h3::read_request_head(&mut recv).await {
        Ok(h) => h,
        Err(e) => {
            LOG.debug(format!("masque hub h3: request parse failed from {peer}: {e}"));
            let _ = h3::send_error_response(&mut send, StatusCode::BAD_REQUEST, None).await;
            return;
        },
    };
    let parts = RequestParts {
        method: head.method,
        path: head.path,
        query: head.query,
        protocol: head.protocol,
        authority: head.authority,
        headers: head.headers,
        peer,
    };
    let (meta, grant) = match evaluate_connect(parts, &matcher, &gate) {
        Ok(v) => v,
        Err(deny) => {
            let www = deny.www_authenticate.then_some(WWW_AUTHENTICATE);
            let _ = h3::send_error_response(&mut send, deny.status, www).await;
            return;
        },
    };
    let (answer_rx, io_tx) = offer_tunnel(&acceptor, meta.clone(), grant);
    let decision = tokio::select! {
        answer = answer_rx => answer,
        _ = tokio::time::sleep(GATE_ANSWER_TIMEOUT) => {
            LOG.warn(format!(
                "masque hub: h3 gate answer timeout from {}, rejecting 503",
                meta.peer
            ));
            let _ = h3::send_error_response(&mut send, StatusCode::SERVICE_UNAVAILABLE, None).await;
            return;
        },
    };
    match decision {
        Ok(Answer::Accept) => {
            if let Err(e) = h3::send_ok_headers(&mut send).await {
                LOG.debug(format!("masque hub h3: write 200 failed: {e}"));
                return;
            }
            let (dgram_rx, route_guard) = router.register(qsid);
            let (app_io, pump_io) = tokio::io::duplex(128 * 1024);
            let stream_scope = ConnScope::new();
            if let Err(e) = h3::spawn_bidi_pump(&stream_scope, pump_io, send, recv) {
                LOG.warn(format!("masque hub h3: stream pump spawn failed: {e}"));
                return;
            }
            let tunnel =
                h3::H3ServerTunnel { app_io, conn, qsid, dgram_rx, route_guard, stream_scope };
            let _ = io_tx.send(TunnelIo::H3(tunnel)).await;
        },
        Ok(Answer::Reject(deny)) => {
            let (status, www) = match deny {
                GateDeny::Auth => (StatusCode::UNAUTHORIZED, Some(WWW_AUTHENTICATE)),
                GateDeny::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, None),
            };
            let _ = h3::send_error_response(&mut send, status, www).await;
        },
        Err(_) => {
            // ServerConn 被 drop（proxy 层消失）—— 503 兜底（不静默挂）。
            let _ = h3::send_error_response(&mut send, StatusCode::SERVICE_UNAVAILABLE, None).await;
        },
    }
}

/// TLS 握手 + ALPN 校验 + 双闸交接（bd 7sax4）。
///
/// 握手票只罩 TLS 握手窗，完成后即让位；已建立连接额度改走 `conn_gate`
/// （与 quic/hysteria 适配器同款，permit 由调用方持有到本连接任务退出）。
/// 返回 `None` = 握手失败 / ALPN 非 h2 / 已建立连接满额（连接已 fail-fast 关闭）。
async fn admit_tls_conn(
    stream: Box<dyn Connection>,
    peer: SocketAddr,
    tls: tokio_rustls::TlsAcceptor,
    matcher: Arc<PathMatcher>,
    handshake_permit: OwnedSemaphorePermit,
    conn_gate: Arc<xray_transport::handshake_gate::ConnectionGate>,
) -> Option<(
    tokio_rustls::server::TlsStream<Box<dyn Connection>>,
    Arc<PathMatcher>,
    OwnedSemaphorePermit,
)> {
    // TLS 握手（Go serveHTTP2Conn：HandshakeContext(http2HandshakeTimeout)）。
    let tls_stream = match xray_transport::tls_handshake_gate::accept_tls_with_timeout(
        &tls,
        stream,
        xray_transport::tls_handshake_gate::TLS_HANDSHAKE_TIMEOUT,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            LOG.debug(format!("masque hub: tls handshake failed from {peer}: {e}"));
            return None;
        },
    };
    // ALPN 校验（Go：NegotiatedProtocol != h2 → 关闭）。
    let alpn = tls_stream.get_ref().1.alpn_protocol();
    if alpn != Some(b"h2") {
        LOG.debug(format!(
            "masque hub: client negotiated {:?} instead of h2, closing",
            alpn.map(String::from_utf8_lossy)
        ));
        return None;
    }
    drop(handshake_permit);
    let Some(conn_permit) = conn_gate.try_admit() else {
        conn_gate.record_reject("masque-hub");
        drop(tls_stream);
        return None;
    };
    Some((tls_stream, matcher, conn_permit))
}

/// 纯 h2 服务（extended CONNECT 打开）。`scope` = hub 账本的弱引用句柄
/// （[`xray_frame::scope::ScopeRef`]）：upgrade 泵住本账本，故只传弱引用
/// （ADR-0004 §2.2 Q4 形态①，禁自引用环）；`_conn_permit` 持有到连接结束。
async fn serve_h2_conn(
    tls_stream: tokio_rustls::server::TlsStream<Box<dyn Connection>>,
    peer: SocketAddr,
    matcher: Arc<PathMatcher>,
    gate: TunnelGate,
    acceptor: Arc<dyn TunnelAcceptor>,
    scope: xray_frame::scope::ScopeRef,
    _conn_permit: OwnedSemaphorePermit,
) {
    // h2 服务（extended CONNECT 需 upgrades 面；TLS 层已强制 ALPN=h2，auto
    // builder 的 h1 探测分支不可达——spike 同款形态，B0 R1 已验证）。
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .http2()
        .timer(TokioTimer::new())
        .enable_connect_protocol()
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS);
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let matcher = Arc::clone(&matcher);
        let gate = Arc::clone(&gate);
        let acceptor = Arc::clone(&acceptor);
        let scope = scope.clone();
        async move { handle_request(req, peer, matcher, gate, acceptor, scope).await }
    });
    if let Err(e) = builder.serve_connection_with_upgrades(TokioIo::new(tls_stream), service).await
    {
        LOG.debug(format!("masque hub: h2 connection from {peer} ended: {e}"));
    }
}

type HyperResult = std::result::Result<Response<Full<bytes::Bytes>>, std::convert::Infallible>;

/// 协议无关的请求要素（h2 hyper request / h3 QPACK 头块共用校验入口）。
pub(crate) struct RequestParts {
    pub method: Method,
    pub path: String,
    pub query: Option<String>,
    pub protocol: String,
    pub authority: String,
    pub headers: HeaderMap,
    pub peer: SocketAddr,
}

/// 校验拒绝（状态码 + 是否需要 WWW-Authenticate）。
pub(crate) struct RequestDeny {
    pub status: StatusCode,
    pub www_authenticate: bool,
}

/// 共享请求校验：path → CONNECT/:protocol/Capsule-Protocol → gate（Go `ServeHTTP`
/// + `connectip.ParseProxyRequest` + proxy Process 前置段，h2/h3 同一份）。
pub(crate) fn evaluate_connect(
    parts: RequestParts,
    matcher: &PathMatcher,
    gate: &TunnelGate,
) -> std::result::Result<(RequestMeta, GateGrant), RequestDeny> {
    if !matcher.matches(&parts.path, parts.query.as_deref()) {
        return Err(RequestDeny { status: StatusCode::NOT_FOUND, www_authenticate: false });
    }
    if parts.method != Method::CONNECT {
        return Err(RequestDeny {
            status: StatusCode::METHOD_NOT_ALLOWED,
            www_authenticate: false,
        });
    }
    if parts.protocol != CONNECT_IP_PROTOCOL {
        return Err(RequestDeny { status: StatusCode::NOT_IMPLEMENTED, www_authenticate: false });
    }
    if !capsule_protocol_ok(&parts.headers) {
        return Err(RequestDeny { status: StatusCode::BAD_REQUEST, www_authenticate: false });
    }
    let meta = meta_from_parts(&parts);
    match gate(&meta) {
        Ok(grant) => Ok((meta, grant)),
        Err(GateDeny::Auth) => {
            Err(RequestDeny { status: StatusCode::UNAUTHORIZED, www_authenticate: true })
        },
        Err(GateDeny::Unavailable) => {
            Err(RequestDeny { status: StatusCode::SERVICE_UNAVAILABLE, www_authenticate: false })
        },
    }
}

/// 元数据提取（Basic 头解析 = Go `r.BasicAuth()`；畸形/缺失 → None——校验在 gate）。
fn meta_from_parts(parts: &RequestParts) -> RequestMeta {
    let (auth_user, auth_pass) = parts
        .headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(basic_auth_decode)
        .map_or((None, None), |(u, p)| (Some(u), Some(p)));
    RequestMeta {
        method: parts.method.clone(),
        path: parts.path.clone(),
        query: parts.query.clone(),
        protocol: parts.protocol.clone(),
        authority: parts.authority.clone(),
        auth_user,
        auth_pass,
        peer: parts.peer,
    }
}

/// 登记新隧道并返回 (answer_rx, io_tx)：H2/H3 共用同一条 ServerConn 决策通道。
pub(crate) fn offer_tunnel(
    acceptor: &Arc<dyn TunnelAcceptor>,
    meta: RequestMeta,
    grant: GateGrant,
) -> (oneshot::Receiver<Answer>, mpsc::Sender<TunnelIo>) {
    let (answer_tx, answer_rx) = oneshot::channel::<Answer>();
    let (io_tx, io_rx) = mpsc::channel::<TunnelIo>(1);
    acceptor.add_tunnel(ServerConn { meta, grant, answer_tx: Some(answer_tx), io_rx: Some(io_rx) });
    (answer_rx, io_tx)
}

/// 单请求处理：path → CONNECT/protocol/Capsule-Protocol → gate → answer。
async fn handle_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    matcher: Arc<PathMatcher>,
    gate: TunnelGate,
    acceptor: Arc<dyn TunnelAcceptor>,
    scope: xray_frame::scope::ScopeRef,
) -> HyperResult {
    let parts = RequestParts {
        method: req.method().clone(),
        path: req.uri().path().to_owned(),
        query: req.uri().query().map(str::to_owned),
        protocol: req
            .extensions()
            .get::<Protocol>()
            .map_or(String::new(), |p| p.as_str().to_owned()),
        authority: req.uri().host().unwrap_or_default().to_owned(),
        headers: req.headers().clone(),
        peer,
    };
    let (meta, grant) = match evaluate_connect(parts, &matcher, &gate) {
        Ok(v) => v,
        Err(deny) => {
            let www = deny.www_authenticate.then_some(WWW_AUTHENTICATE);
            return Ok(empty_response(deny.status, www));
        },
    };
    // 决策通道 + upgrade future（先建后答——响应头发出后 upgrade 才能完成）。
    let (answer_rx, io_tx) = offer_tunnel(&acceptor, meta.clone(), grant);
    let upgrade = hyper::upgrade::on(req);
    tokio::select! {
        answer = answer_rx => match answer {
            Ok(Answer::Accept) => {
                // 200 + Capsule-Protocol（Go connectip.Proxy.Proxy 响应头同值）；
                // upgrade IO 异步转交 ServerConn::accept（§3.5.6 ①类：走 hub 账本）。
                // 拒发分流与限频 WARN 归持有件（R3/S7 共享件）；拒发 = 本次
                // upgrade 不转交（连接随 answer 通道 drop 断开）。
                let _ = scope.spawn(async move {
                    match upgrade.await {
                        Ok(io) => {
                            let _ = io_tx.send(TunnelIo::H2(TokioIo::new(io))).await;
                        },
                        Err(e) => LOG.debug(format!("masque hub: upgrade failed: {e}")),
                    }
                });
                Ok(empty_response(StatusCode::OK, None))
            },
            Ok(Answer::Reject(deny)) => Ok(match deny {
                GateDeny::Auth => empty_response(StatusCode::UNAUTHORIZED, Some(WWW_AUTHENTICATE)),
                GateDeny::Unavailable => empty_response(StatusCode::SERVICE_UNAVAILABLE, None),
            }),
            Err(_) => {
                // ServerConn 被 drop（proxy 层消失）—— 503 兜底（不静默挂）。
                Ok(empty_response(StatusCode::SERVICE_UNAVAILABLE, None))
            },
        },
        _ = tokio::time::sleep(GATE_ANSWER_TIMEOUT) => {
            LOG.warn(format!(
                "masque hub: gate answer timeout from {}, rejecting 503",
                meta.peer
            ));
            Ok(empty_response(StatusCode::SERVICE_UNAVAILABLE, None))
        },
    }
}

/// `Basic base64(user:pass)` 解码（Go `r.BasicAuth()` 同形；UTF-8 失败 = None）。
fn basic_auth_decode(value: &str) -> Option<(String, String)> {
    use base64::Engine as _;
    let rest = value.strip_prefix("Basic ").or_else(|| value.strip_prefix("basic "))?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(rest.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

/// `Capsule-Protocol` 合法性（Go `isCapsuleProtocolEnabled`：join 后 trim，
/// `?1` 精确或 `?1;` 前缀）。
fn capsule_protocol_ok(headers: &HeaderMap) -> bool {
    let joined = headers
        .get_all(CAPSULE_PROTOCOL_HEADER)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    let v = joined.trim();
    v == CAPSULE_PROTOCOL_VALUE || v.starts_with(&format!("{CAPSULE_PROTOCOL_VALUE};"))
}

/// 空体响应（拒绝/接受统一形态；Go `WriteHeader` 无 body 同款）。
fn empty_response(
    status: StatusCode,
    www_authenticate: Option<&str>,
) -> Response<Full<bytes::Bytes>> {
    let mut builder = Response::builder().status(status);
    if let Some(www) = www_authenticate {
        builder = builder.header("www-authenticate", www);
    }
    builder.body(Full::new(bytes::Bytes::new())).expect("static response builds")
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn path_matcher_exact_and_query() {
        let m = PathMatcher::new(crate::config::DEFAULT_PATH).expect("default path ok");
        assert!(m.matches("/.well-known/masque/ip/*/*/", None));
        assert!(!m.matches("/.well-known/masque/ip/*/*/extra", None));
        assert!(!m.matches("/", None));
        let m2 = PathMatcher::new("/p?a=1&b=2").expect("path with query ok");
        assert!(m2.matches("/p", Some("a=1&b=2")));
        assert!(m2.matches("/p", Some("b=2&a=1")));
        assert!(!m2.matches("/p", Some("a=1")));
        assert!(!m2.matches("/p", None));
    }

    #[test]
    fn path_matcher_rejects_relative() {
        assert!(PathMatcher::new("no-slash").is_err());
    }

    #[test]
    fn capsule_header_semantics() {
        let mut h = HeaderMap::new();
        assert!(!capsule_protocol_ok(&h), "missing header must fail (400)");
        h.insert("capsule-protocol", HeaderValue::from_static("?1"));
        assert!(capsule_protocol_ok(&h));
        h.insert("capsule-protocol", HeaderValue::from_static("?0"));
        assert!(!capsule_protocol_ok(&h));
        h.clear();
        h.insert("capsule-protocol", HeaderValue::from_static("?1;foo"));
        assert!(capsule_protocol_ok(&h), "Go accepts ?1; prefix");
    }

    #[test]
    fn basic_auth_decode_roundtrip() {
        use base64::Engine as _;
        let enc = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let v = format!("Basic {}", enc("alice:secret"));
        assert_eq!(basic_auth_decode(&v), Some(("alice".into(), "secret".into())));
        // 密码含冒号：首冒号切分（Go strings.Cut 同款）。
        let v2 = format!("Basic {}", enc("bob:pa:ss"));
        assert_eq!(basic_auth_decode(&v2), Some(("bob".into(), "pa:ss".into())));
        assert_eq!(basic_auth_decode("Bearer x"), None);
        assert_eq!(basic_auth_decode("Basic !!!not-base64!!!"), None);
    }

    #[test]
    fn reject_response_carries_www_authenticate() {
        let r = empty_response(StatusCode::UNAUTHORIZED, Some(WWW_AUTHENTICATE));
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers().get("www-authenticate").unwrap(), WWW_AUTHENTICATE);
        let r2 = empty_response(StatusCode::SERVICE_UNAVAILABLE, None);
        assert!(r2.headers().get("www-authenticate").is_none());
    }

    fn marker_gate(marker: &'static str) -> TunnelGate {
        Arc::new(move |_| Ok(GateGrant { email: marker.to_string(), level: 0, extra: None }))
    }

    fn auth_meta() -> RequestMeta {
        RequestMeta {
            method: Method::CONNECT,
            path: "/".into(),
            query: None,
            protocol: "connect-ip".into(),
            authority: "localhost".into(),
            auth_user: Some("u".into()),
            auth_pass: Some("p".into()),
            peer: "127.0.0.1:1".parse().unwrap(),
        }
    }

    fn gate_marker(gate: &TunnelGate) -> String {
        gate(&auth_meta()).expect("test gate grants").email
    }

    /// GH #730：登记表按实例隔离；世代收据 compare-and-clear——旧 owner 的撤销
    /// 摘不掉新 owner 的闸；活跃闸撤销后无陈旧残留。
    #[test]
    fn auth_registry_instance_scoped_and_generation_safe() {
        let a = MasqueAuthRegistry::new();
        let b = MasqueAuthRegistry::new();
        assert!(a.gate().is_none());
        let ra = a.register(marker_gate("a"));
        assert_eq!(gate_marker(&a.gate().expect("a active")), "a");
        assert!(b.gate().is_none(), "separate registries must not share credentials");

        // 同实例第二条登记：首写胜（活跃仍是 a），撤销非活跃条目不影响活跃闸。
        let rb = a.register(marker_gate("b"));
        assert_eq!(gate_marker(&a.gate().expect("a still active")), "a");
        assert!(a.revoke(rb), "revoke non-active entry");
        assert_eq!(gate_marker(&a.gate().expect("a active")), "a");

        // 活跃闸撤销 ⇒ 空（不留给未来实例/请求）；重复撤销 = no-op。
        assert!(a.revoke(ra));
        assert!(a.gate().is_none(), "no stale gate after owner close");
        assert!(!a.revoke(ra), "double revoke must be a no-op");

        // 新 owner 登记后，旧世代收据不得 clear 它。
        let _rb2 = a.register(marker_gate("b"));
        assert!(!a.revoke(ra), "stale generation must not clear the new owner");
        assert_eq!(gate_marker(&a.gate().expect("b active")), "b");
    }

    /// GH #730：并发登记/撤销——每个线程拿独立世代收据；活跃闸始终是某条仍存活
    /// 登记；全部撤销后归零且无陈旧残闸。
    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "测试：并发登记/撤销竞态（短命 OS 线程 + barrier 同步 + join 收口，非托管任务面）"
    )]
    fn auth_registry_concurrent_registration_and_close() {
        use std::sync::Barrier;

        let reg = Arc::new(MasqueAuthRegistry::new());
        let n = 8;
        let barrier = Arc::new(Barrier::new(n));
        let mut handles = Vec::with_capacity(n);
        for i in 0..n {
            let reg = Arc::clone(&reg);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let marker: &'static str = match i % 4 {
                    0 => "g0",
                    1 => "g1",
                    2 => "g2",
                    _ => "g3",
                };
                barrier.wait();
                reg.register(marker_gate(marker))
            }));
        }
        let receipts: Vec<MasqueAuthRegistration> =
            handles.into_iter().map(|h| h.join().expect("thread")).collect();
        let mut unique = std::collections::HashSet::new();
        for r in &receipts {
            assert!(unique.insert(*r), "generation receipts must be unique");
        }
        let active = gate_marker(&reg.gate().expect("one of the registrations is active"));
        assert!(matches!(active.as_str(), "g0" | "g1" | "g2" | "g3"));
        // 逐条撤销：只剩存活登记时活跃闸仍可用，全部撤销后归零（无残闸）。
        let mut remaining = receipts.len();
        for r in &receipts {
            assert!(reg.revoke(*r), "each receipt revokes exactly its own entry");
            remaining -= 1;
            if remaining == 0 {
                assert!(reg.gate().is_none(), "all revoked => no gate");
            } else {
                let m = gate_marker(
                    &reg.gate().expect("a live registration must stay active until all close"),
                );
                assert!(matches!(m.as_str(), "g0" | "g1" | "g2" | "g3"));
            }
        }

        // 并发登记 + 立即撤销：最终表必须为空（无残留/无 panic）。
        let mut workers = Vec::new();
        for i in 0..n {
            let reg = Arc::clone(&reg);
            workers.push(std::thread::spawn(move || {
                let marker: &'static str = if i % 2 == 0 { "x" } else { "y" };
                let receipt = reg.register(marker_gate(marker));
                reg.revoke(receipt)
            }));
        }
        for w in workers {
            assert!(w.join().expect("thread"), "own receipt must revoke");
        }
        assert!(reg.gate().is_none(), "concurrent register/revoke leaves no stale gate");
    }

    // ===== bd 7sax4：握手闸只罩 TLS 握手窗；已建立连接额度归 ConnectionGate =====

    struct NoopAcceptor;

    impl TunnelAcceptor for NoopAcceptor {
        fn add_tunnel(&self, conn: ServerConn) {
            let _ = conn.reject(GateDeny::Unavailable);
        }
    }

    async fn spawn_gate_test_listener(
        handshake_limit: usize,
        established_limit: usize,
    ) -> (Box<dyn TransportListener>, String, Arc<xray_transport::handshake_gate::ConnectionGate>)
    {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQ: AtomicUsize = AtomicUsize::new(0);

        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let cert = params.self_signed(&key_pair).expect("self signed");
        let pin = xray_tls::pin::generate_cert_hash_hex(cert.der());
        let base = option_env!("CARGO_TARGET_TMPDIR")
            .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
        let dir = base.join(format!(
            "masque-hub-gate-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("mkdir cert dir");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.pem()).expect("write cert");
        std::fs::write(&key_path, key_pair.serialize_pem()).expect("write key");

        let settings = StreamSettings {
            protocol: "masque".into(),
            security: "tls".into(),
            security_json: Some(serde_json::json!({
                "alpn": ["h2"],
                "certificates": [{
                    "certificateFile": cert_path.display().to_string(),
                    "keyFile": key_path.display().to_string(),
                }],
            })),
            ..StreamSettings::tcp()
        };
        let conn_gate = xray_transport::handshake_gate::ConnectionGate::new(established_limit);
        // port 0：由 listener 绑定后回读真实端口（免 probe 竞态）。
        let listener = listen_masque_with_gates(
            "127.0.0.1:0".parse().expect("loopback addr"),
            &settings,
            &SocketOptions::default(),
            unauthenticated_gate(),
            Arc::new(NoopAcceptor),
            xray_transport::handshake_gate::HandshakeGate::new(handshake_limit),
            Arc::clone(&conn_gate),
        )
        .await
        .expect("listen masque");
        let _ = std::fs::remove_dir_all(&dir);
        (listener, pin, conn_gate)
    }

    async fn tls_connect(
        addr: SocketAddr,
        pin: &str,
    ) -> io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let security = serde_json::json!({
            "serverName": "localhost",
            "alpn": ["h2"],
            "pinnedPeerCertSha256": pin,
        });
        let cfg = xray_tls::client_config::build_client_config("tls", Some(&security), "localhost")
            .expect("client config")
            .expect("tls client config");
        let connector = tokio_rustls::TlsConnector::from(cfg);
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let server_name =
            rustls::pki_types::ServerName::try_from("localhost").expect("server name");
        connector.connect(server_name, tcp).await
    }

    /// 等 ConnectionGate 到达期望在册数（有界 5s，超时 panic 报实际值）。
    async fn wait_gate_active(gate: &xray_transport::handshake_gate::ConnectionGate, want: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let active = gate.active();
            if active == want {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "ConnectionGate active={active} want={want} within 5s"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// 握手闸（2）满额时第三条连接仍必须握手成功：握手票在 TLS 握手完成即让位，
    /// 不被存活连接持有（旧实现 `_permit` 活到 `serve_tls_conn` 返回 ⇒ 64 并发上限）。
    #[tokio::test]
    async fn handshake_permit_released_after_tls_handshake() {
        let (listener, pin, conn_gate) = spawn_gate_test_listener(2, 8).await;
        let addr = listener.local_addr().expect("listener addr");

        let s1 = tokio::time::timeout(Duration::from_secs(5), tls_connect(addr, &pin))
            .await
            .expect("tls 1 timeout")
            .expect("tls 1 must connect");
        let s2 = tokio::time::timeout(Duration::from_secs(5), tls_connect(addr, &pin))
            .await
            .expect("tls 2 timeout")
            .expect("tls 2 must connect");
        // 两条存活的已建立连接都记入 ConnectionGate（= 握手票已释放）。
        wait_gate_active(&conn_gate, 2).await;

        // 握手闸容量 2 已被前两条连接释放 ⇒ 第三条必须握手成功。
        let s3 = tokio::time::timeout(Duration::from_secs(5), tls_connect(addr, &pin))
            .await
            .expect("tls 3 timeout (handshake permit still held by live connection?)")
            .expect("tls 3 must connect while 2 established connections are alive");
        wait_gate_active(&conn_gate, 3).await;

        drop((s1, s2, s3));
        wait_gate_active(&conn_gate, 0).await;
        let _ = listener.close();
    }

    /// 已建立连接闸（2）满额 ⇒ 第三条握手后被 fail-fast 关闭（不排队、不误杀前两条）；
    /// 关闭一条连接恰好归还一个许可，新连接立即可建。
    #[tokio::test]
    async fn established_gate_rejects_over_limit_and_releases_on_close() {
        use tokio::io::AsyncReadExt as _;

        let (listener, pin, conn_gate) = spawn_gate_test_listener(8, 2).await;
        let addr = listener.local_addr().expect("listener addr");
        let s1 = tokio::time::timeout(Duration::from_secs(5), tls_connect(addr, &pin))
            .await
            .expect("tls 1 timeout")
            .expect("tls 1 must connect");
        let s2 = tokio::time::timeout(Duration::from_secs(5), tls_connect(addr, &pin))
            .await
            .expect("tls 2 timeout")
            .expect("tls 2 must connect");
        wait_gate_active(&conn_gate, 2).await;

        // 第三条：TLS 可能握手完成但随即被关闭，或直接被拒；无论哪种都必须 fail-fast。
        match tokio::time::timeout(Duration::from_secs(5), tls_connect(addr, &pin)).await {
            Ok(Ok(mut s3)) => {
                let mut b = [0u8; 1];
                let r = tokio::time::timeout(Duration::from_secs(5), s3.read(&mut b)).await;
                match r {
                    Ok(Ok(0)) | Ok(Err(_)) => {},
                    other => {
                        panic!("over-limit connection must be closed fail-fast, got {other:?}")
                    },
                }
            },
            Ok(Err(_)) => {},
            Err(_) => panic!("over-limit connection must not hang"),
        }
        assert_eq!(conn_gate.rejected(), 1, "exactly one established-limit rejection");
        assert_eq!(conn_gate.active(), 2, "existing connections must stay admitted");

        // 关一条 → 恰好归还一个许可 → 新连接可建。
        drop(s1);
        wait_gate_active(&conn_gate, 1).await;
        let s3 = tokio::time::timeout(Duration::from_secs(5), tls_connect(addr, &pin))
            .await
            .expect("tls after release timeout")
            .expect("new connection after one close must connect");
        wait_gate_active(&conn_gate, 2).await;
        drop((s2, s3));
        wait_gate_active(&conn_gate, 0).await;
        let _ = listener.close();
    }
}
