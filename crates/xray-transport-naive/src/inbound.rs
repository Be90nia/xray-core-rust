//! naive 入站（naiveproxy 服务端语义）。
//!
//! TLS（rustls，ALPN h2）→ hyper h2 server：
//! 1. 非 CONNECT 请求 → 404 fallback（naiveproxy probe-resistance 伪装面）
//! 2. CONNECT + `Proxy-Authorization: Basic` 认证失败 → 407 + `Proxy-Authenticate`
//! 3. CONNECT 认证通过 → 200 空响应（请求带 `padding` 头则响应也带，双向首 8 帧 kVariant1
//!    帧化，复用 [`crate::padding`]）→ 隧道流经 `hyper::upgrade::on` 的 `Upgraded`
//!    交付，双向桥接到目标： 生产经 [`DispatchHandler`] 分发，`None` 时 mock 直连（测试场景）。
//!
//! 与 Go 的关系：Go Xray 无 naive proxy——语义基线为 naiveproxy 官方服务端
//! （Caddy forwardproxy）/ sing-box naive inbound。UDP over h2 不支持
//! （naiveproxy 本身无 UDP）。

use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use http::{Method, StatusCode, header::PROXY_AUTHORIZATION};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use subtle::ConstantTimeEq;
use tokio_rustls::TlsAcceptor;
use xray_app_dispatcher::default::DispatchHandler;
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_features::inbound::{InboundError, InboundListener};
use xray_transport::link::Link;

use crate::{PaddingReader, PaddingWriter, padding::random_padding_header};

// hot-log 台账纠偏（W6 实测 2026-10-27）：原登记的「echo dispatch 每包读循环」
// 站点实测位于下方 #[cfg(test)] mod tests 内（非生产热路径）；本 crate 生产代码
// 零热路径日志豁免站点，未引入 HotLog 门面（面 4 消费为零，如实登记）
/// 统一响应 body：CONNECT 200 / 404 / 407 均为空 body。
///
/// hyper server 对 h2 CONNECT 强制 success 响应 body 为空（非零 content-length
/// 直接 RST）；隧道双向流经 [`hyper::upgrade::on`] 的 `Upgraded` 交付。
type RespBody = http_body_util::Empty<Bytes>;

/// naive 入站凭据条数上限（认证对集合逐条比较，条数必须有界）。
const MAX_USERS: usize = 64;

/// naive 入站认证配置：启动期严格校验的多用户凭据集（GH #589）。
///
/// 凭据集语义参照 sing-box naive 的 `users` 列表（多用户、空列表即错），Basic 认证
/// 语义按 RFC 7617。只能经 [`NaiveInboundConfig::from_settings_json`] 构造 ⇒ 集合内
/// 每条 `name` 唯一且不含 `:`、`name`/`pass` 非空、条数不超过 `MAX_USERS`。
#[derive(Clone)]
pub struct NaiveInboundConfig {
    /// `(name, pass)`，按配置序。
    users: Vec<(String, String)>,
}

impl std::fmt::Debug for NaiveInboundConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 用户名与口令都不进 Debug 输出：panic 消息/日志里打印凭据集是常见的泄漏面。
        f.debug_struct("NaiveInboundConfig").field("users", &self.users.len()).finish()
    }
}

impl NaiveInboundConfig {
    /// settings JSON → 凭据集：`{"users":[{"name":"user","pass":"pass"}, …]}`。
    ///
    /// 启动期严格校验、fail-visible（GH #589）：`users` 必须是非空对象数组；每条
    /// `name`/`pass` 必须是非空字符串（缺失 / null / 非字符串 / 空串即错，不静默变
    /// 空串）；`name` 不得重复、不得含 `:`（Basic 的 user-id 止于首个 `:`，含 `:` 的
    /// 条目永不可达）；条数不超过 `MAX_USERS`。错误只点名条目序号与字段，不带凭据值。
    pub fn from_settings_json(data: &[u8]) -> std::io::Result<Self> {
        let v: serde_json::Value = serde_json::from_slice(data)
            .map_err(|e| std::io::Error::other(format!("naive inbound settings JSON: {e}")))?;
        let invalid = |what: &str| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("naive inbound {what}"))
        };
        let entries = v
            .get("users")
            .and_then(|u| u.as_array())
            .ok_or_else(|| invalid("users: must be an array of objects"))?;
        if entries.is_empty() {
            return Err(invalid("users: must not be empty"));
        }
        if entries.len() > MAX_USERS {
            return Err(invalid(&format!(
                "users: {} entries exceed the limit of {MAX_USERS}",
                entries.len()
            )));
        }
        let mut users: Vec<(String, String)> = Vec::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            let Some(fields) = entry.as_object() else {
                return Err(invalid(&format!("users[{i}]: must be an object")));
            };
            // `key` 是字段名（name / pass）；文案只回显字段名，永不回显字段值。
            let field = |key: &str| -> std::io::Result<String> {
                match fields.get(key).and_then(|x| x.as_str()) {
                    Some(value) if !value.is_empty() => Ok(value.to_string()),
                    _ => Err(invalid(&format!("users[{i}].{key}: must be a non-empty string"))),
                }
            };
            let name = field("name")?;
            // Basic 的 user-id 止于首个 `:`（`check_proxy_auth` 的 `split_once`）⇒ 含 `:`
            // 的 name 永不可达，配置期直接拒掉。
            if name.contains(':') {
                return Err(invalid(&format!("users[{i}].name: must not contain ':'")));
            }
            let pass = field("pass")?;
            if let Some((first, _)) = users.iter().enumerate().find(|(_, (n, _))| n == &name) {
                return Err(invalid(&format!("users[{i}].name: duplicate of users[{first}]")));
            }
            users.push((name, pass));
        }
        Ok(Self { users })
    }

    /// Basic 凭据是否命中集合内任一条。
    ///
    /// 逐条常数时间比较、不按用户提前返回（哪一条命中、哪一半不匹配都不改变比较
    /// 次数）；长度是否相等仍可观测——`ct_eq_str` 长度不等即 false，同 Go
    /// `subtle.ConstantTimeCompare`。
    fn matches(&self, user: &str, pass: &str) -> bool {
        let mut hit = false;
        for (name, pw) in &self.users {
            hit |= ct_eq_str(user, name) & ct_eq_str(pass, pw);
        }
        hit
    }
}

// ============================================================
// h2 下行通道：mpsc ↔ hyper response body 桥
// ============================================================

// ============================================================
// 入站 Handler
// ============================================================

struct InboundSlot {
    /// §3.5.6 ①类托管：accept 泵 + 连接任务（h2 tunnel/mock relay）归本 scope。
    /// stop 面 = `NaiveInboundHandler::close` 显式排空（`drain(100ms)` 连带中止
    /// accept 泵，ADR-0004 §2.2 Q2：唯一能声称「在途归零」的口）；Drop 不作中止
    /// 保证（§2.2 Q3）。
    ///
    /// 本 `Arc` 是账本的**唯一强引用**（owner，§2.2 Q5）：accept 泵与每连接任务
    /// 一律持 [`ComponentScope::downgrade`] 的弱引用句柄（B2 破环）⇒ 无自引用环；
    /// slot 摘除后账本归零，弱引用升级失败即拒发（fail-visible）。
    scope: Arc<xray_frame::scope::ComponentScope>,
}

/// naive 入站 Handler，实现 [`InboundListener`]。
///
/// `start` 时 bind TcpListener 并 spawn accept 循环（TLS + h2 服务）；
/// drop 时经 Drop impl 取消 accept 任务关闭端口（xray-core 接线层以保活模式持有）。
pub struct NaiveInboundHandler {
    tag: String,
    bind_addr: SocketAddr,
    tls: TlsAcceptor,
    auth: Arc<NaiveInboundConfig>,
    /// 生产路径 dispatcher；None = mock 直连（测试场景）。
    dispatch: Option<Arc<dyn DispatchHandler>>,
    started: AtomicBool,
    local_port: AtomicU16,
    slot: Mutex<Option<InboundSlot>>,
}

impl NaiveInboundHandler {
    /// 构造入站 Handler（TLS 配置应含 ALPN h2，见
    /// `xray_tls::server_config::build_server_config` 默认值）。
    pub fn new(
        tag: impl Into<String>,
        bind_addr: SocketAddr,
        tls_config: Arc<tokio_rustls::rustls::ServerConfig>,
        auth: NaiveInboundConfig,
    ) -> Self {
        Self {
            tag: tag.into(),
            bind_addr,
            tls: TlsAcceptor::from(tls_config),
            auth: Arc::new(auth),
            dispatch: None,
            started: AtomicBool::new(false),
            local_port: AtomicU16::new(0),
            slot: Mutex::new(None),
        }
    }

    /// 注入 dispatcher（生产路径：CONNECT 经 router 分发而非直连）。
    #[must_use]
    pub fn with_dispatch(mut self, dispatch: Arc<dyn DispatchHandler>) -> Self {
        self.dispatch = Some(dispatch);
        self
    }

    fn lock_slot(&self) -> std::sync::MutexGuard<'_, Option<InboundSlot>> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for NaiveInboundHandler {
    fn drop(&mut self) {
        // 摘除 slot = 账本强引用归零；accept 泵随之出账本（泵与连接任务只持弱
        // 引用句柄）。Drop **不作**中止保证（ADR-0004 §2.2 Q3）：显式停机走
        // `close()` 的 drain。
        drop(self.lock_slot().take());
    }
}

#[async_trait::async_trait]
impl InboundListener for NaiveInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> Result<(), InboundError> {
        if self.started.swap(true, Ordering::SeqCst) {
            return Err(InboundError::AlreadyStarted(self.tag.clone()));
        }
        let listener = xray_transport::system_listener::bind_tcp_listener(
            self.bind_addr,
            xray_transport::system_listener::effective_listen_backlog(),
        )
        .await
        .map_err(|e| InboundError::ListenError(format!("naive bind {}: {e}", self.bind_addr)))?;
        let port = listener
            .local_addr()
            .map_err(|e| InboundError::ListenError(format!("naive local_addr: {e}")))?
            .port();
        self.local_port.store(port, Ordering::SeqCst);
        let acceptor = self.tls.clone();
        let auth = Arc::clone(&self.auth);
        let dispatch = self.dispatch.clone();
        // §3.5.6 ①类托管：连接任务归 handler 自持 scope（弱引用句柄共享进 service
        // 闭包）；收口只经 close() 显式排空（drain），Drop 不作中止保证（ADR-0004
        // §2.2 Q3）。B2 破环：任务住在本账本里 ⇒ 只持 [`ComponentScope::downgrade`]
        // 的弱引用，owner（`Arc<ComponentScope>`）只留 slot 一份。
        let scope = Arc::new(xray_frame::scope::ComponentScope::new("naive-inbound"));
        let scope_for_slot = Arc::clone(&scope);
        let accept_scope = scope.downgrade();
        // 泵住在本账本里（bd 29sgj）：停机经 `close()` 的 drain 连带中止，任务体只持
        // 弱引用句柄（B2 破环）。
        scope
            .spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((tcp, _peer)) => {
                            let acceptor = acceptor.clone();
                            let auth = Arc::clone(&auth);
                            let dispatch = dispatch.clone();
                            let conn_scope = accept_scope.clone();
                            // §3.5.6 ①类：每连接 TLS/h2 任务归 handler 自持 scope；
                            // 拒发（闸关停机 / 容量触顶）即丢连接（tls 随句柄 drop）；
                            // 在途收口只经 close() 显式排空（§2.2 Q3）。
                            let _ = accept_scope.spawn(async move {
                                let tls =
                                match xray_transport::tls_handshake_gate::accept_tls_with_timeout(
                                    &acceptor,
                                    tcp,
                                    xray_transport::tls_handshake_gate::TLS_HANDSHAKE_TIMEOUT,
                                )
                                .await
                                {
                                    Ok(t) => t,
                                    Err(e) => {
                                        crate::LOG.debug(format!("error={e} tls accept failed"));
                                        return;
                                    },
                                };
                                let service_scope = conn_scope.clone();
                                let service = service_fn(move |req| {
                                    handle_request(
                                        req,
                                        dispatch.clone(),
                                        Arc::clone(&auth),
                                        service_scope.clone(),
                                    )
                                });
                                // bd wz2b N1：hyper server h2 缺省收窗 1MB/1MB + 每流
                                // send 400KB，naiveh2 下行钉 1MB/RTT。16/32MB + send
                                // 16MB 对齐 h2 族（同 splithttp serve_http_conn）。
                                if let Err(e) =
                                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                        .initial_stream_window_size(16 * 1024 * 1024)
                                        .initial_connection_window_size(32 * 1024 * 1024)
                                        .max_send_buf_size(16 * 1024 * 1024)
                                        .serve_connection(TokioIo::new(tls), service)
                                        .await
                                {
                                    crate::LOG.debug(format!("error={e} h2 connection ended"));
                                }
                            });
                        },
                        Err(e) => {
                            crate::LOG.debug(format!("error={e} accept failed"));
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        },
                    }
                }
            })
            // 监听启动期 spawn（fresh scope 首批）：任何拒发（含容量触顶）⇒
            // 干净报错拒起（R3/F-2：禁 panic、禁半启动）。
            .map_err(|err| {
                InboundError::ListenError(format!(
                    "naive {} accept loop spawn rejected: {err}",
                    self.bind_addr
                ))
            })?;
        *self.lock_slot() = Some(InboundSlot { scope: scope_for_slot });
        crate::LOG
            .info(format!("tag={} addr={} naive inbound listening", self.tag, self.bind_addr));
        Ok(())
    }

    async fn close(&self) -> Result<(), InboundError> {
        // 先脱离锁再排空：temporary guard 若留在 if-let scrutinee 会跨 await 持锁。
        let slot = self.lock_slot().take();
        if let Some(slot) = slot {
            // §3.5.6 ①类收口：关闸 + abort 在途（accept 泵与连接任务均 abortable ⇒
            // 立即归零）；报告（panic 清单 / 未完成数）由托管口自行落日志，此处只吸收值。
            let _ = slot.scope.drain(std::time::Duration::from_millis(100)).await;
        }
        self.local_port.store(0, Ordering::SeqCst);
        self.started.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn port(&self) -> u16 {
        self.local_port.load(Ordering::SeqCst)
    }
}

// ============================================================
// h2 请求处理：fallback 404 / auth 407 / CONNECT 200 + relay
// ============================================================

async fn handle_request(
    mut req: http::Request<Incoming>,
    dispatch: Option<Arc<dyn DispatchHandler>>,
    auth: Arc<NaiveInboundConfig>,
    scope: xray_frame::scope::ScopeRef,
) -> Result<http::Response<RespBody>, Infallible> {
    // fallback：非 CONNECT 一律 404 空响应（naiveproxy probe-resistance——
    // 主动探测看到的是普通 404 站点，不暴露代理身份）
    if req.method() != Method::CONNECT {
        crate::LOG.debug(format!("method={} fallback 404", req.method()));
        return Ok(response_status(StatusCode::NOT_FOUND));
    }

    // 认证：Proxy-Authorization: Basic base64(user:pass)，失败 407
    // （Caddy forwardproxy / sing-box naive 语义）
    if let Err(reason) = check_proxy_auth(req.headers(), &auth) {
        crate::LOG.debug(format!("reason={reason} auth rejected"));
        let mut resp = response_status(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        resp.headers_mut().insert(
            http::header::PROXY_AUTHENTICATE,
            http::HeaderValue::from_static("Basic realm=\"naive\""),
        );
        return Ok(resp);
    }

    // CONNECT authority-form：目标必有端口，缺失按畸形请求拒绝
    let Some(authority) = req.uri().authority() else {
        crate::LOG.debug("CONNECT without authority");
        return Ok(response_status(StatusCode::BAD_REQUEST));
    };
    let Some(port) = authority.port_u16() else {
        crate::LOG.debug(format!("authority={authority} CONNECT without port"));
        return Ok(response_status(StatusCode::BAD_REQUEST));
    };
    let host = authority.host().to_string();
    // drop(authority)（no-op）已移除：authority 为引用，drop 无效果

    // 请求带 padding 头 → 服务端支持确认，响应也带，双向首 8 帧帧化
    let padded = req.headers().contains_key("padding");

    // hyper server 对 h2 CONNECT 同样走 upgrade：request body 被抽空（读即
    // EOF），真实双向流在 200 空响应后经 `on(req)` 的 Upgraded 交付。
    let upgrade = hyper::upgrade::on(&mut req);
    let dest = Destination::new(
        host.parse::<Address>().unwrap_or_else(|_| Address::Domain(host.clone())),
        Port::new(port),
        Network::TCP,
    );
    match dispatch {
        Some(dispatch) => {
            // §3.5.6 ①类：tunnel 任务归 handler 账本（弱引用句柄入集，B2 破环）。
            // 闸关即拒（200 已回，客户端读到断流而非挂住）；升级失败同口径——连接
            // 已随账本归零，tunnel 不再派发（fail-visible 留 debug）。
            // 拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）与
            // 计数归持有件（R3/S7 共享件）；拒发 = 本次隧道不派发（响应仍 200
            // 建立成功但无数据面——对端读 EOF）。
            let _ = scope.spawn(async move {
                let upgraded = match upgrade.await {
                    Ok(u) => u,
                    Err(e) => {
                        crate::LOG.debug(format!("error={e} tunnel upgrade failed"));
                        return;
                    },
                };
                let (rd, wr) = tokio::io::split(TokioIo::new(upgraded));
                let link = Link::new(
                    xray_buf::io::new_reader(PaddingReader::new(rd, padded)),
                    xray_buf::io::new_writer(PaddingWriter::new(wr, padded)),
                );
                let _ = dispatch.dispatch(&dest, link).await;
            });
        },
        None => {
            // §3.5.6 ①类：mock relay 同归连接 scope。
            let _ = scope.spawn(relay_mock_direct(host.clone(), port, upgrade, padded));
        },
    }

    let mut builder = http::Response::builder().status(StatusCode::OK);
    if padded {
        builder = builder.header("padding", random_padding_header());
    }
    let resp = builder.body(RespBody::new()).expect("static response parts are valid");
    crate::LOG.debug(format!("host={host} port={port} padded={padded} naive tunnel established"));
    Ok(resp)
}

/// `Proxy-Authorization: Basic` 校验（恒定时间比较，防时序探测）。
fn check_proxy_auth(
    headers: &http::HeaderMap,
    expected: &NaiveInboundConfig,
) -> Result<(), &'static str> {
    let value = headers
        .get(PROXY_AUTHORIZATION)
        .ok_or("missing proxy-authorization")?
        .to_str()
        .map_err(|_| "non-ascii proxy-authorization")?;
    let credentials = value.strip_prefix("Basic ").ok_or("not basic scheme")?;
    let decoded = B64.decode(credentials).map_err(|_| "bad base64")?;
    let decoded = std::str::from_utf8(&decoded).map_err(|_| "bad utf-8 credentials")?;
    let (user, pass) = decoded.split_once(':').ok_or("no colon in credentials")?;
    if expected.matches(user, pass) { Ok(()) } else { Err("credentials mismatch") }
}

#[cfg(test)]
thread_local! {
    /// 测试探针：`ct_eq_str` 调用次数（「逐条都比较、不提前返回」断言用）。
    static CT_EQ_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// 长度不等直接 false 的恒定时间字符串比较（同 Go `subtle.ConstantTimeCompare` 语义）。
fn ct_eq_str(a: &str, b: &str) -> bool {
    #[cfg(test)]
    {
        CT_EQ_CALLS.with(|calls| calls.set(calls.get() + 1));
    }
    a.len() == b.len() && a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn response_status(status: StatusCode) -> http::Response<RespBody> {
    http::Response::builder()
        .status(status)
        .body(RespBody::new())
        .expect("static response parts are valid")
}

/// mock 直连 relay（dispatch=None 的测试路径）。
async fn relay_mock_direct(
    host: String,
    port: u16,
    upgrade: hyper::upgrade::OnUpgrade,
    padded: bool,
) {
    let target = match tokio::net::TcpStream::connect((host.as_str(), port)).await {
        Ok(t) => t,
        Err(e) => {
            crate::LOG
                .debug(format!("host={host} port={port} error={e} mock upstream dial failed"));
            return;
        },
    };
    let upgraded = match upgrade.await {
        Ok(u) => u,
        Err(e) => {
            crate::LOG.debug(format!("error={e} mock tunnel upgrade failed"));
            return;
        },
    };
    let (rd, wr) = tokio::io::split(TokioIo::new(upgraded));
    let mut tunnel =
        crate::dial::NaiveConn::new(PaddingReader::new(rd, padded), PaddingWriter::new(wr, padded));
    let mut target = target;
    let _ = tokio::io::copy_bidirectional(&mut tunnel, &mut target).await;
}

#[cfg(test)]
mod tests {
    use std::{sync::atomic::AtomicUsize, time::Duration};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_tls::{fingerprint::get_fingerprint, server_config::build_server_config};

    use super::*;
    use crate::{
        dial::{NaiveH2Pool, dial_naive},
        dispatcher::make_naive_dial_fn,
        uri::NaiveConfig,
    };

    /// 计数中继：每条客户端 TCP 连接 → 一条到 naive 入站的 TCP（观察真实连接数）。
    /// `fail()` 关闭中继侧全部 socket，用于模拟连接/驱动失败。
    struct CountingRelay {
        addr: SocketAddr,
        accepted: Arc<AtomicUsize>,
        active: Arc<AtomicUsize>,
        shutdown: tokio::sync::watch::Sender<bool>,
    }

    impl CountingRelay {
        async fn start(upstream: SocketAddr) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let active = Arc::new(AtomicUsize::new(0));
            let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
            let (acc, act) = (Arc::clone(&accepted), Arc::clone(&active));
            #[allow(
                clippy::disallowed_methods,
                reason = "测试：计数中继 accept 任务（测试结束随 runtime 回收）"
            )]
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        },
                        res = listener.accept() => {
                            let Ok((mut client, _)) = res else { break };
                            acc.fetch_add(1, Ordering::SeqCst);
                            act.fetch_add(1, Ordering::SeqCst);
                            let act = Arc::clone(&act);
                            let mut rx = shutdown_rx.clone();
                            #[allow(
                                clippy::disallowed_methods,
                                reason = "测试：计数中继转发任务（随连接/关闭结束）"
                            )]
                            tokio::spawn(async move {
                                if let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await {
                                    tokio::select! {
                                        _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {},
                                        _ = async { let _ = rx.wait_for(|s| *s).await; } => {},
                                    }
                                }
                                act.fetch_sub(1, Ordering::SeqCst);
                            });
                        },
                    }
                }
            });
            Self { addr, accepted, active, shutdown }
        }

        fn accepted(&self) -> usize {
            self.accepted.load(Ordering::SeqCst)
        }

        fn active(&self) -> usize {
            self.active.load(Ordering::SeqCst)
        }

        fn fail(&self) {
            let _ = self.shutdown.send(true);
        }
    }

    async fn wait_until(mut cond: impl FnMut() -> bool, what: &str) {
        let deadline = xray_frame::compat::clock().now_instant() + Duration::from_secs(5);
        while !cond() {
            assert!(
                xray_frame::compat::clock().now_instant() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn echo_roundtrip(
        conn: &mut Box<dyn xray_transport::connection::Connection>,
        payload: &[u8],
    ) {
        conn.write_all(payload).await.unwrap();
        conn.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut got))
            .await
            .expect("echo read timeout")
            .unwrap();
        assert_eq!(got, payload, "echo payload mismatch");
    }

    /// 自签证书 TLS：`(server config, 证书 pin hex, 证书 DER)`。
    fn test_tls() -> (Arc<rustls::ServerConfig>, String, Vec<u8>) {
        let (cert_pem, key_pem) =
            xray_tls::certificate::generate_self_signed_cert(&["localhost"]).unwrap();
        let entry = serde_json::json!({ "certificate": cert_pem, "key": key_pem });
        let (certs, _) = xray_tls::certificate::entry_certs_and_key(&entry).unwrap();
        let pin = xray_tls::pin::generate_cert_hash_hex(certs[0].as_ref());
        let ss =
            serde_json::json!({ "certificates": [{ "certificate": cert_pem, "key": key_pem }] });
        let config = build_server_config("tls", Some(&ss)).unwrap().expect("tls config");
        (config, pin, certs[0].as_ref().to_vec())
    }

    fn test_auth() -> NaiveInboundConfig {
        NaiveInboundConfig::from_settings_json(br#"{"users":[{"name":"user","pass":"pass"}]}"#)
            .unwrap()
    }

    fn client_config(port: u16, pin: &str, password: &str) -> NaiveConfig {
        NaiveConfig {
            host: "127.0.0.1".into(),
            port,
            sni: "localhost".into(),
            username: "user".into(),
            password: password.into(),
            fingerprint: get_fingerprint("chrome").expect("chrome fingerprint"),
            pinned_peer_cert_sha256: Some(pin.into()),
        }
    }

    /// 起一个 naive 入站并返回监听地址（handler drop 经 Drop impl 取消 accept task，
    /// 但任务 detach 自持 listener——测试进程存活期间端口保持服务）。
    ///
    /// ponytail: 测试收尾靠进程退出回收端口，不做显式 close。
    async fn start_test_inbound(
        auth: NaiveInboundConfig,
        dispatch: Option<Arc<dyn DispatchHandler>>,
    ) -> (SocketAddr, String, Vec<u8>) {
        let (config, pin, cert_der) = test_tls();
        let handler =
            NaiveInboundHandler::new("naive-test", "127.0.0.1:0".parse().unwrap(), config, auth);
        let handler = match dispatch {
            Some(d) => handler.with_dispatch(d),
            None => handler,
        };
        handler.start().await.expect("naive inbound start");
        let addr = SocketAddr::from(([127, 0, 0, 1], handler.port()));
        std::mem::forget(handler);
        (addr, pin, cert_der)
    }

    /// 本地 TCP echo server（真实 socket）：验证 CONNECT 之后的转发。返回端口。
    async fn spawn_echo_server() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        xray_common::testing::spawn("naive-test-echo-accept", async move {
            while let Ok((sock, _)) = listener.accept().await {
                xray_common::testing::spawn("naive-test-echo-conn", async move {
                    let (mut rd, mut wr) = sock.into_split();
                    let _ = tokio::io::copy(&mut rd, &mut wr).await;
                });
            }
        });
        port
    }

    /// 只带 `Proxy-Authorization: Basic base64(user:pass)` 的请求头。
    fn basic_headers(user: &str, pass: &str) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            PROXY_AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Basic {}", B64.encode(format!("{user}:{pass}"))))
                .unwrap(),
        );
        headers
    }

    /// 裸 h2 客户端对入站发 CONNECT（`Proxy-Authorization: Basic` 显式构造，不经自家
    /// 客户端编码器）。被拒返回 Err(状态码)；2xx 则把 `payload` 写进隧道并读回等长
    /// 字节（dispatch=None ⇒ mock 直连 → echo server）。
    async fn connect_and_echo(
        addr: SocketAddr,
        cert_der: &[u8],
        user: &str,
        pass: &str,
        authority: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, StatusCode> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.to_vec().into()).unwrap();
        let mut config =
            rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        // 隧道存活期间请求体不得结束（END_STREAM 会断上行）；drop `tx` 即收尾。
        let (tx, rx) = tokio::sync::mpsc::channel::<
            Result<hyper::body::Frame<Bytes>, std::convert::Infallible>,
        >(1);
        let body = http_body_util::StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx));
        let req = http::Request::builder()
            .method(Method::CONNECT)
            .uri(
                http::Uri::builder()
                    .authority(authority.parse::<http::uri::Authority>().unwrap())
                    .build()
                    .unwrap(),
            )
            .header(PROXY_AUTHORIZATION, format!("Basic {}", B64.encode(format!("{user}:{pass}"))))
            .body(body)
            .unwrap();
        // 连接驱动与请求同线程 join：exchange 结束即 drop SendRequest ⇒ h2 连接收场。
        let exchange = async move {
            let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
                .await
                .expect("CONNECT response within timeout")
                .unwrap();
            let status = resp.status();
            let on_upgrade = resp.extensions().get::<hyper::upgrade::OnUpgrade>().cloned();
            drop(resp);
            if !status.is_success() {
                drop(tx);
                return Err(status);
            }
            let mut tunnel = TokioIo::new(on_upgrade.expect("2xx CONNECT upgrades").await.unwrap());
            tunnel.write_all(payload).await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            tunnel.read_exact(&mut echoed).await.unwrap();
            Ok(echoed)
        };
        let (result, _) = tokio::join!(exchange, conn);
        result
    }

    /// 最小 Subscriber（xray-transport accept_policy 同款）：收集全部事件的 message。
    #[derive(Clone)]
    struct CaptureLogs(Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for CaptureLogs {
        fn enabled(&self, _meta: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _a: &tracing::span::Id, _b: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct MsgVisitor<'a>(&'a mut String);
            impl tracing::field::Visit for MsgVisitor<'_> {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    if field.name() == "message" {
                        self.0.push_str(value);
                    }
                }

                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        use std::fmt::Write as _;
                        let _ = write!(self.0, "{value:?}");
                    }
                }
            }
            let mut message = String::new();
            event.record(&mut MsgVisitor(&mut message));
            self.0.lock().unwrap().push(message);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// close() 收口（bd 29sgj）：排空连带中止 accept 泵 ⇒ 端口释放，不再接新连接
    /// （泵迁进账本后仍须保留 `close()` 停 accept 的对外行为）。
    #[tokio::test]
    async fn close_rejects_new_connections() {
        let (config, _pin, _cert_der) = test_tls();
        let handler = NaiveInboundHandler::new(
            "naive-close",
            "127.0.0.1:0".parse().unwrap(),
            config,
            test_auth(),
        );
        handler.start().await.expect("naive inbound start");
        let addr = SocketAddr::from(([127, 0, 0, 1], handler.port()));
        tokio::net::TcpStream::connect(addr).await.expect("close 前应可连接");

        handler.close().await.expect("close");

        // 泵中止 → TcpListener drop 是异步的：轮询直至 connect 被拒（取时走 clock 端口）。
        let deadline =
            xray_frame::compat::clock().now_instant() + std::time::Duration::from_secs(5);
        loop {
            match tokio::net::TcpStream::connect(addr).await {
                Err(_) => break,
                Ok(_) => {
                    assert!(
                        xray_frame::compat::clock().now_instant() < deadline,
                        "close 后端口仍接受连接（accept 泵未终止）"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                },
            }
        }
    }

    /// ADR-0004 §2.6 A1：排空档 —— 在途连接任务（h2 服务 + 隧道）abortable，
    /// `drain` 后在途归零且报告无超时。
    #[tokio::test]
    async fn naive_scope_drain_idle() {
        let (config, pin, _cert_der) = test_tls();
        let handler = NaiveInboundHandler::new(
            "naive-a1",
            "127.0.0.1:0".parse().unwrap(),
            config,
            test_auth(),
        );
        handler.start().await.expect("naive inbound start");
        let addr = SocketAddr::from(([127, 0, 0, 1], handler.port()));
        let conn = dial_naive(
            &client_config(addr.port(), &pin, "pass"),
            "drain.test",
            443,
            &xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .expect("tunnel");
        let scope = {
            let guard = handler.lock_slot();
            Arc::clone(&guard.as_ref().expect("slot").scope)
        };
        assert!(scope.in_flight() > 0, "连接任务必须已在账本里（否则断言无意义）");

        let report = scope.drain(Duration::from_millis(100)).await;
        assert_eq!(report.timed_out, 0, "abortable 连接任务排空不得超时");
        assert_eq!(scope.in_flight(), 0, "排空后在途归零");

        drop(conn);
        handler.close().await.expect("close");
    }

    /// ADR-0004 §2.6 A4：账本无自引用环 —— accept 泵与每连接任务只持弱引用句柄。
    /// 可证伪锚：摘除 owner（不排空）后账本强引用必须归零（弱引用升不起来）；
    /// 环存在时连接任务会吊住账本，升级仍成功。
    #[tokio::test]
    async fn naive_scope_has_no_self_reference() {
        let (config, pin, _cert_der) = test_tls();
        let handler = NaiveInboundHandler::new(
            "naive-a4",
            "127.0.0.1:0".parse().unwrap(),
            config,
            test_auth(),
        );
        handler.start().await.expect("naive inbound start");
        let addr = SocketAddr::from(([127, 0, 0, 1], handler.port()));
        let weak = {
            let guard = handler.lock_slot();
            let slot = guard.as_ref().expect("slot");
            assert_eq!(slot.scope.live_refs(), 1, "账本 owner 恰一份（slot）");
            Arc::downgrade(&slot.scope)
        };
        // 真实连接：h2 服务任务入账本（B2 前它持 owner 强引用 = 环）
        let conn = dial_naive(
            &client_config(addr.port(), &pin, "pass"),
            "ring.test",
            443,
            &xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .expect("tunnel");

        let slot = handler.lock_slot().take().expect("slot");
        drop(slot);
        assert!(weak.upgrade().is_none(), "账本强引用必须随 owner 归零（连接任务不得持有它）");
        drop(conn);
    }

    /// 回显 fake dispatcher：读尽 link 上行全部写回 link.writer。
    ///
    /// 同时验证 Link 组装方向正确（reader=客户端上行，writer=服务端下行）。
    #[derive(Debug)]
    struct EchoDispatch;
    impl DispatchHandler for EchoDispatch {
        fn tag(&self) -> &str {
            "echo-fake"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            mut link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Box::pin(async move {
                loop {
                    let mb = match link.reader.read_multi_buffer().await {
                        Ok(mb) => mb,
                        Err(e) => {
                            tracing::debug!(target: "naive", error = %e, "echo dispatch read ended");
                            break;
                        },
                    };
                    if mb.is_empty() {
                        break;
                    }
                    if let Err(e) = link.writer.write_multi_buffer(mb).await {
                        tracing::debug!(target: "naive", error = %e, "echo dispatch write ended");
                        break;
                    }
                }
                link.writer.shutdown();
            })
        }
    }

    /// 解析出的凭据集真实可认证（单用户配置 = 集合大小 1）；`users` 缺失/为空拒启。
    #[tokio::test]
    async fn settings_json_parses_users() {
        let cfg =
            NaiveInboundConfig::from_settings_json(br#"{"users":[{"name":"user","pass":"pass"}]}"#)
                .unwrap();
        assert!(check_proxy_auth(&basic_headers("user", "pass"), &cfg).is_ok());
        assert!(check_proxy_auth(&basic_headers("user", "other"), &cfg).is_err());
        assert!(NaiveInboundConfig::from_settings_json(b"{}").is_err());
        assert!(NaiveInboundConfig::from_settings_json(br#"{"users":[]}"#).is_err());
    }

    /// GH #589 #1/#2/#3：单用户配置与多用户配置都生效——集合内每个用户都能认证，
    /// 交叉拼凑（对用户错口令 / 未知用户）一律拒绝。
    #[test]
    fn every_configured_user_authenticates_and_others_do_not() {
        let cfg = NaiveInboundConfig::from_settings_json(
            br#"{"users":[{"name":"alice","pass":"pw-a"},{"name":"bob","pass":"pw-b"},{"name":"carol","pass":"pw-c"}]}"#,
        )
        .unwrap();
        for (user, pass) in [("alice", "pw-a"), ("bob", "pw-b"), ("carol", "pw-c")] {
            assert!(
                check_proxy_auth(&basic_headers(user, pass), &cfg).is_ok(),
                "{user} must authenticate"
            );
        }
        for (user, pass) in
            [("alice", "pw-b"), ("bob", "pw-c"), ("dave", "pw-a"), ("", ""), ("Bob", "pw-b")]
        {
            assert!(
                check_proxy_auth(&basic_headers(user, pass), &cfg).is_err(),
                "{user}:{pass} must be rejected"
            );
        }
    }

    /// GH #589（时序）：认证对集合逐条比较、不提前返回——无论命中哪一条、哪一半不
    /// 匹配，每次认证的恒定时间比较次数恒为 2 × 条数（每条 name/pass 各一次）。
    #[test]
    fn auth_compares_every_credential_without_early_exit() {
        let cfg = NaiveInboundConfig::from_settings_json(
            br#"{"users":[{"name":"alice","pass":"pw-a"},{"name":"bob","pass":"pw-b"},{"name":"carol","pass":"pw-c"}]}"#,
        )
        .unwrap();
        let cases = [
            (("bob", "pw-b"), true),
            (("carol", "pw-c"), true),
            (("nobody", "nothing"), false),
            (("bob", "wrong"), false),
            (("nobody", "pw-c"), false),
        ];
        for ((user, pass), expected) in cases {
            CT_EQ_CALLS.with(std::cell::Cell::take);
            assert_eq!(
                check_proxy_auth(&basic_headers(user, pass), &cfg).is_ok(),
                expected,
                "{user}:{pass}"
            );
            assert_eq!(
                CT_EQ_CALLS.get(),
                2 * cfg.users.len(),
                "{user}:{pass}: every entry must be compared on both fields"
            );
        }
    }

    /// 解析失败的文案必须点名条目/字段（`expected`），且不带配置里的任何用户名或
    /// 口令值（`users[].name` 与 `users[].pass` 同为秘密，见 xray-conf `secrets.rs`）。
    fn assert_error_names_without_credential_values(
        err: &std::io::Error,
        expected: &str,
        secrets: &[&str],
        context: &str,
    ) {
        let msg = err.to_string();
        assert!(msg.contains(expected), "{context}: error must name {expected:?}, got: {msg}");
        for secret in secrets {
            assert!(
                !msg.contains(secret),
                "{context}: error must not carry credential value {secret:?}: {msg}"
            );
        }
    }

    /// GH #589 #4/#5：`users` 容器与条目畸形一律拒启，错误点名条目序号与字段，
    /// 且不带任何凭据值（用户名与口令同为秘密）。
    #[test]
    fn malformed_users_fail_startup_naming_entry_and_field() {
        let cases = [
            (r#"{}"#, "users"),
            (r#"{"users":null}"#, "users"),
            (r#"{"users":"s3cret"}"#, "users"),
            (r#"{"users":{"name":"alice","pass":"s3cret"}}"#, "users"),
            (r#"{"users":[]}"#, "users"),
            (r#"{"users":[null]}"#, "users[0]"),
            (r#"{"users":["s3cret"]}"#, "users[0]"),
            (r#"{"users":[{"name":"alice","pass":"pw-a"},"s3cret"]}"#, "users[1]"),
            (r#"{"users":[{}]}"#, "users[0].name"),
            (r#"{"users":[{"pass":"s3cret"}]}"#, "users[0].name"),
            (r#"{"users":[{"name":"alice"}]}"#, "users[0].pass"),
            (r#"{"users":[{"name":null,"pass":"pw-a"}]}"#, "users[0].name"),
            (r#"{"users":[{"name":7,"pass":"pw-a"}]}"#, "users[0].name"),
            (r#"{"users":[{"name":"alice","pass":false}]}"#, "users[0].pass"),
            (r#"{"users":[{"name":"","pass":"pw-a"}]}"#, "users[0].name"),
            (r#"{"users":[{"name":"alice","pass":""}]}"#, "users[0].pass"),
            (
                r#"{"users":[{"name":"alice","pass":"pw-a"},{"name":"bob","pass":123}]}"#,
                "users[1].pass",
            ),
        ];
        for (json, expected) in cases {
            let err = NaiveInboundConfig::from_settings_json(json.as_bytes())
                .expect_err("malformed users must fail configuration");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{json}");
            assert_error_names_without_credential_values(
                &err,
                expected,
                &["alice", "bob", "s3cret", "pw-a"],
                json,
            );
        }
    }

    /// GH #589：`name` 重复即配置错误（口令相同也不行），错误点名后出现的条目。
    #[test]
    fn duplicate_names_fail_startup() {
        let cases = [
            (r#"[{"name":"alice","pass":"pw-a"},{"name":"alice","pass":"pw-a"}]"#, 1),
            (
                r#"[{"name":"alice","pass":"pw-a"},{"name":"bob","pass":"pw-b"},{"name":"alice","pass":"s3cret"}]"#,
                2,
            ),
        ];
        for (users, dup_index) in cases {
            let err = NaiveInboundConfig::from_settings_json(
                format!(r#"{{"users":{users}}}"#).as_bytes(),
            )
            .expect_err("duplicate names must fail configuration");
            assert_error_names_without_credential_values(
                &err,
                &format!("users[{dup_index}].name: duplicate"),
                &["alice", "bob", "s3cret", "pw-a"],
                users,
            );
        }
    }

    /// Basic 凭据按**第一个** `:` 切分（`check_proxy_auth` 的 `split_once`；RFC 7617 §2
    /// 「text after the first colon is part of the password」）：出示的 user-id 里不可能
    /// 有 `:`——自以为用户名是 `a:b` 的客户端，实际是按 `a` + 口令 `b:pw` 被校验的。
    #[test]
    fn basic_credentials_split_user_id_at_first_colon() {
        let cfg =
            NaiveInboundConfig::from_settings_json(br#"{"users":[{"name":"a","pass":"b:pw"}]}"#)
                .unwrap();
        assert!(
            check_proxy_auth(&basic_headers("a:b", "pw"), &cfg).is_ok(),
            "a:b:pw must be read as user-id `a` + password `b:pw`"
        );
        let colonless =
            NaiveInboundConfig::from_settings_json(br#"{"users":[{"name":"a","pass":"pw"}]}"#)
                .unwrap();
        assert!(
            check_proxy_auth(&basic_headers("a:b", "pw"), &colonless).is_err(),
            "user-id `a:b` cannot be presented: the header is consumed as `a` / `b:pw`"
        );
    }

    /// PM 追加：`name` 含 `:` 的条目永不可达（见上一个用例），必须在配置期报错——
    /// 不接受「收下了却用不了」的凭据。
    #[test]
    fn name_with_colon_fails_startup() {
        let cases = [
            (r#"[{"name":"carol:admin","pass":"s3cret"}]"#, 0),
            (r#"[{"name":"alice","pass":"pw-a"},{"name":"bob:admin","pass":"s3cret"}]"#, 1),
        ];
        for (users, index) in cases {
            let err = NaiveInboundConfig::from_settings_json(
                format!(r#"{{"users":{users}}}"#).as_bytes(),
            )
            .expect_err("name containing ':' must fail configuration");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{users}");
            assert_error_names_without_credential_values(
                &err,
                &format!("users[{index}].name"),
                &["carol", "alice", "bob", "s3cret", "pw-a"],
                users,
            );
        }
    }

    /// GH #589：凭据条数上限 64——恰好 64 条合法，65 条拒启。
    #[test]
    fn more_than_64_users_fail_startup() {
        let users = |n: usize| -> Vec<serde_json::Value> {
            (0..n).map(|i| serde_json::json!({"name": format!("user-{i}"), "pass": "pw"})).collect()
        };
        let parse = |n: usize| {
            NaiveInboundConfig::from_settings_json(
                serde_json::json!({ "users": users(n) }).to_string().as_bytes(),
            )
        };
        assert!(parse(64).is_ok(), "64 users is within the limit");
        let err = parse(65).expect_err("65 users must fail configuration");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_error_names_without_credential_values(
            &err,
            "users: 65 entries exceed the limit of 64",
            &["user-0", "user-64"],
            "65 users",
        );
    }

    /// `Debug` 只暴露条数：配置里的用户名 / 口令明文不得进 `{:?}`（panic 消息、日志里
    /// 打印凭据集是常见的泄漏面）。
    #[test]
    fn debug_output_counts_users_without_echoing_credentials() {
        let cfg = NaiveInboundConfig::from_settings_json(
            br#"{"users":[{"name":"alice","pass":"pw-a"},{"name":"bob","pass":"pw-b"}]}"#,
        )
        .unwrap();
        let rendered = format!("{cfg:?}");
        // 先断言不泄漏：泄漏比「条数没打出来」重要，失败信息优先报它。
        for secret in ["alice", "bob", "pw-a", "pw-b"] {
            assert!(
                !rendered.contains(secret),
                "Debug must not echo credential {secret:?}: {rendered}"
            );
        }
        assert!(rendered.contains("users: 2"), "Debug must expose the user count: {rendered}");
    }

    /// GH #589 #2/#3（端到端）：多用户配置不报错且都生效——每个用户用显式构造的
    /// `Proxy-Authorization: Basic` 完成 CONNECT 握手，并经隧道转发到 echo server。
    #[tokio::test]
    async fn every_user_completes_connect_and_relays() {
        let echo_port = spawn_echo_server().await;
        let auth = NaiveInboundConfig::from_settings_json(
            br#"{"users":[{"name":"alice","pass":"pw-a"},{"name":"bob","pass":"pw-b"}]}"#,
        )
        .unwrap();
        let (addr, _pin, cert_der) = start_test_inbound(auth, None).await;
        let payload = b"gh589: forwarded through the CONNECT tunnel";
        for (user, pass) in [("alice", "pw-a"), ("bob", "pw-b")] {
            let echoed = tokio::time::timeout(
                Duration::from_secs(10),
                connect_and_echo(
                    addr,
                    &cert_der,
                    user,
                    pass,
                    &format!("127.0.0.1:{echo_port}"),
                    payload,
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("CONNECT roundtrip as {user} timed out"))
            .unwrap_or_else(|status| panic!("{user} must authenticate, got HTTP {status}"));
            assert_eq!(echoed, payload, "payload must be relayed byte-for-byte as {user}");
        }
    }

    /// GH #589 #6：凭据错误仍 407，且请求路径不落任何凭据数据（配置的与出示的都不落）。
    #[tokio::test]
    async fn wrong_credentials_get_407_without_logging_credential_data() {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let _guard = tracing::subscriber::set_default(CaptureLogs(Arc::clone(&logs)));
        let auth = NaiveInboundConfig::from_settings_json(
            br#"{"users":[{"name":"alice","pass":"pw-alice"},{"name":"bob","pass":"pw-bob"}]}"#,
        )
        .unwrap();
        let (addr, _pin, cert_der) = start_test_inbound(auth, None).await;

        for (user, pass) in [("alice", "wrong-pass"), ("nobody", "pw-bob"), ("alice", "pw-bob")] {
            let status = tokio::time::timeout(
                Duration::from_secs(10),
                connect_and_echo(addr, &cert_der, user, pass, "127.0.0.1:9", b"x"),
            )
            .await
            .unwrap_or_else(|_| panic!("CONNECT as {user} timed out"))
            .expect_err("wrong credentials must be rejected");
            assert_eq!(status, StatusCode::PROXY_AUTHENTICATION_REQUIRED, "{user}:{pass}");
        }

        let logs = logs.lock().unwrap().join("\n");
        assert!(
            logs.contains("auth rejected"),
            "capture must see the rejection log, otherwise the checks below prove nothing:\n{logs}"
        );
        for secret in ["alice", "bob", "pw-alice", "pw-bob", "wrong-pass", "nobody"] {
            assert!(
                !logs.contains(secret),
                "credential data must not be logged ({secret:?}):\n{logs}"
            );
        }
    }

    /// 认证失败 → 407，客户端 dial 报错且隧道不建立。
    #[tokio::test]
    async fn auth_failure_rejected() {
        let (addr, pin, _cert_der) = start_test_inbound(test_auth(), None).await;
        let config = client_config(addr.port(), &pin, "wrong");
        let err = match dial_naive(
            &config,
            "127.0.0.1",
            1,
            &xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        {
            Err(e) => e,
            Ok(_) => panic!("wrong credentials must be rejected"),
        };
        assert!(err.contains("407"), "expected 407 rejection, got: {err}");
    }

    /// h2 CONNECT 建链 + 数据双向回传（dispatch 生产路径，>8 帧混合 padding/直通）。
    #[tokio::test]
    async fn connect_establishes_and_relays_bidirectional() {
        let (addr, pin, _cert_der) =
            start_test_inbound(test_auth(), Some(Arc::new(EchoDispatch))).await;
        let config = client_config(addr.port(), &pin, "pass");
        let conn = dial_naive(
            &config,
            "echo.test",
            443,
            &xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .expect("tunnel");
        let (mut rd, mut wr) = tokio::io::split(conn);

        // 12 块写：首 8 帧走 padding 帧化，后 4 块直通（覆盖两种路径）
        let chunks: Vec<Vec<u8>> =
            (0..12usize).map(|i| vec![b'a' + i as u8; 700 + i * 13]).collect();
        let expected: Vec<u8> = chunks.concat();
        #[allow(clippy::disallowed_methods, reason = "测试：e2e 写任务")]
        let writer_task = tokio::spawn(async move {
            for c in &chunks {
                wr.write_all(c).await.unwrap();
            }
            wr.flush().await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        rd.read_to_end(&mut got).await.unwrap();
        writer_task.await.unwrap();
        assert_eq!(
            got.len(),
            expected.len(),
            "length mismatch: got {} want {}",
            got.len(),
            expected.len()
        );
        assert_eq!(got, expected, "echo must be byte-for-byte");
    }

    /// GH #490：同一出站 handler 的多条隧道复用一条 h2 连接；drop 单隧道不伤兄弟；
    /// drop DialFn（handler/Instance close）关闭底层 socket、无残留连接。
    #[tokio::test]
    async fn pooled_tunnels_multiplex_one_h2_connection_and_drop_is_isolated() {
        let (addr, pin, _) = start_test_inbound(test_auth(), Some(Arc::new(EchoDispatch))).await;
        let relay = CountingRelay::start(addr).await;
        let cfg = client_config(relay.addr.port(), &pin, "pass");
        let dial = make_naive_dial_fn(cfg, xray_transport::sockopt::SocketOptions::default());
        let dest =
            |h: &str| Destination::new(Address::Domain(h.into()), Port::new(443), Network::TCP);

        let mut t0 = dial(&dest("t0.test")).await.expect("tunnel 0");
        let mut t1 = dial(&dest("t1.test")).await.expect("tunnel 1");
        let t2 = dial(&dest("t2.test")).await.expect("tunnel 2");
        assert_eq!(relay.accepted(), 1, "3 条隧道必须复用同一条 h2 连接（只 1 条 TCP）");

        echo_roundtrip(&mut t0, b"tunnel-0").await;
        echo_roundtrip(&mut t1, b"tunnel-1").await;
        // drop 一条隧道：兄弟隧道继续可用。
        drop(t0);
        echo_roundtrip(&mut t1, b"tunnel-1-after-sibling-drop").await;

        drop(t1);
        drop(t2);
        drop(dial); // handler close ⇒ 池释放 ⇒ H2Slot Drop 实现显式 driver.abort() + socket 关闭
        wait_until(|| relay.active() == 0, "relay sockets closed after dial fn drop").await;
        assert_eq!(relay.accepted(), 1, "close 不得建立新连接");
    }

    /// GH #490：h2 driver 失败唤醒所有在途隧道（read 完成于 EOF/Err，不挂死），
    /// 且池标记旧连接已死（下次拨号重建而非复用僵尸连接）。
    #[tokio::test]
    async fn pooled_driver_failure_wakes_all_streams() {
        let (addr, pin, _) = start_test_inbound(test_auth(), Some(Arc::new(EchoDispatch))).await;
        let relay = CountingRelay::start(addr).await;
        let cfg = client_config(relay.addr.port(), &pin, "pass");
        let pool = Arc::new(NaiveH2Pool::new());
        let sock = xray_transport::sockopt::SocketOptions::default();
        let mut t0 = pool.dial(&cfg, "a.test", 443, &sock).await.expect("tunnel 0");
        let mut t1 = pool.dial(&cfg, "b.test", 443, &sock).await.expect("tunnel 1");
        assert_eq!(relay.accepted(), 1, "两条隧道一条连接");
        assert!(pool.has_live_connection());
        echo_roundtrip(&mut t0, b"before-failure").await;

        relay.fail();
        for (i, t) in [&mut t0, &mut t1].into_iter().enumerate() {
            let mut buf = [0u8; 8];
            let res = tokio::time::timeout(Duration::from_secs(3), t.read(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("tunnel {i} 未被 driver 失败唤醒"));
            assert!(matches!(res, Ok(0) | Err(_)), "tunnel {i} 应 EOF/Err，得到 {res:?}");
        }
        wait_until(|| !pool.has_live_connection(), "pool drops dead connection").await;
    }

    /// GH #490：不同凭据 / sockopt 不共享连接（各池各建一条）。
    #[tokio::test]
    async fn pools_isolate_credentials_and_socket_policy() {
        let auth = NaiveInboundConfig::from_settings_json(
            br#"{"users":[{"name":"alice","pass":"pw-a"},{"name":"bob","pass":"pw-b"}]}"#,
        )
        .unwrap();
        let (addr, pin, _) = start_test_inbound(auth, Some(Arc::new(EchoDispatch))).await;
        let relay = CountingRelay::start(addr).await;
        let port = relay.addr.port();
        let mut alice = client_config(port, &pin, "pw-a");
        alice.username = "alice".into();
        let mut bob = client_config(port, &pin, "pw-b");
        bob.username = "bob".into();
        let sock_default = xray_transport::sockopt::SocketOptions::default();
        let sock_strict =
            xray_transport::sockopt::SocketOptions { tcp_nodelay: false, ..Default::default() };
        let pool_a = Arc::new(NaiveH2Pool::new());
        let pool_b = Arc::new(NaiveH2Pool::new());
        let pool_sock = Arc::new(NaiveH2Pool::new());
        let mut ta = pool_a.dial(&alice, "a.test", 443, &sock_default).await.expect("alice");
        let mut tb = pool_b.dial(&bob, "b.test", 443, &sock_default).await.expect("bob");
        let mut ts = pool_sock.dial(&alice, "s.test", 443, &sock_strict).await.expect("sock");

        assert_eq!(relay.accepted(), 3, "不同凭据 / sockopt 必须各建一条连接，不得共享");
        echo_roundtrip(&mut ta, b"alice").await;
        echo_roundtrip(&mut tb, b"bob").await;
        echo_roundtrip(&mut ts, b"strict-sock").await;
    }

    /// GH #490：单隧道 `dial_naive` 的 driver 生命周期绑定 CONNECT 流——drop 隧道
    /// 即关底层 socket（旧实现 detach 保活任务，连接在隧道结束后仍存活）。
    #[tokio::test]
    async fn single_shot_tunnel_drop_closes_h2_connection() {
        let (addr, pin, _) = start_test_inbound(test_auth(), Some(Arc::new(EchoDispatch))).await;
        let relay = CountingRelay::start(addr).await;
        let cfg = client_config(relay.addr.port(), &pin, "pass");
        let mut conn =
            dial_naive(&cfg, "echo.test", 443, &xray_transport::sockopt::SocketOptions::default())
                .await
                .expect("one-shot tunnel");
        assert_eq!(relay.accepted(), 1);
        echo_roundtrip(&mut conn, b"one-shot").await;
        drop(conn);
        wait_until(|| relay.active() == 0, "relay socket closed with tunnel drop").await;
    }

    /// 非 CONNECT 请求 → 404 fallback（raw h2 client 验证伪装面）。
    #[tokio::test]
    async fn fallback_404_for_non_connect() {
        let (addr, _pin, cert_der) = start_test_inbound(test_auth(), None).await;

        // client：服务端自签证书入 root store（anytls inbound_dispatch 同款）
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.into()).unwrap();
        let mut config =
            rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let config = Arc::new(config);

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(config)
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：h2 conn driver 任务")]
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = http::Request::builder()
            .method(Method::GET)
            .uri("https://localhost/")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
            .await
            .expect("404 within timeout")
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
