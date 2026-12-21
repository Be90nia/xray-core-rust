//! Webhook 通知器（含去重）。
//!
//! 翻译自 `app/router/webhook.go`。
//!
//! # 实现
//!
//! - fire-and-forget：`fire` 只做事件构造 + 去重，POST 走旁路任务 （tokio 上下文内 `spawn`，无
//!   runtime 时起临时线程），**绝不阻塞路由**。
//! - `post` 走手写 HTTP/1.1 客户端（不引入 reqwest/hyper）：
//!   - `http://host:port/path`           → `tokio::net::TcpStream`
//!   - `https://host:port/path`          → TCP + `tokio-rustls` TLS 握手
//!   - `/path/to/socket[:/url-path]`     → `tokio::net::UnixStream`（UDS dial）
//!   - `@abstract-name` / `@@padded`     → 同上（Linux/Android 抽象命名空间，Go `ResolveSocketPath`
//!     语义：双 `@` 去前缀补零到 `sun_path` 全长）
//! - `post` 跟随 Go `http.Client` 默认重定向策略（301/302/303 改 GET 丢 body、 307/308 保留方法与
//!   body、最多 10 请求、跨域剥离敏感头、全链共享一个截止时间）
//! - `close` 关闭接纳并等待已接纳 POST 收口；规则删除/替换与 Router 停机都经它收尾
//! - 事件构造、去重逻辑独立可测

#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::unix::net::SocketAddr as StdUnixSocketAddr;
use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use skeleton::clock::{Clock, SystemClock};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{
    client::TlsConnector,
    rustls::{ClientConfig, pki_types::ServerName},
};
use url::Url;
use xray_proto::xray::app::router::WebhookConfig;

use crate::{context::RoutingContext, error::RouterError};

/// 默认 HTTP POST 超时（毫秒）。
const DEFAULT_TIMEOUT_MS: u64 = 5_000;

/// Webhook 目标协议。
///
/// 由 `parse_target` 从 URL 字符串解出。`Http`/`Https` 走 TCP，
/// `UnixSocket` 走 [`tokio::net::UnixStream`]（Go `SplitHTTPUnixURL`
/// 等价物）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WebhookTarget {
    /// `http://host:port/path`
    Http { host: String, port: u16, path: String },
    /// `https://host:port/path`
    Https { host: String, port: u16, path: String },
    /// `/abs/path[:/url-path]` 或 `@abstract[:/url-path]` 或 `@@padded[:/url-path]`
    UnixSocket { socket_path: String, http_path: String },
}

/// Webhook 事件。
///
/// 对应 Go `app/router/webhook.go:23-37` 的 `event`：13 个字段、JSON 键名逐字
/// 对齐（Go `*T` 指针语义 → `Option`，缺值序列化为 `null`；Go 无 omitempty）。
///
/// GH #300：`level` / `inboundName` / `originalTarget` / `routeTarget` 经
/// [`RoutingContext`] 的可选 getter 从会话元数据填充（默认 `None` = 元数据
/// 未 plumbing，保持 `null`——禁编造值）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookEvent {
    /// 用户邮箱（Go `email`；**也是去重键**）。
    pub email: Option<String>,
    /// 用户 level（Go `level`）。
    pub level: Option<u32>,
    /// 嗅探出的协议（Go `protocol`）。
    pub protocol: Option<String>,
    /// 网络类型（Go `network`）。
    pub network: Option<String>,
    /// `src_ip:src_port`（Go `source`）。
    pub source: Option<String>,
    /// `dst_ip|domain:port`（Go `destination`）。
    pub destination: Option<String>,
    /// 原始目标（Go `originalTarget`）。
    #[serde(rename = "originalTarget")]
    pub original_target: Option<String>,
    /// 路由目标（Go `routeTarget`）。
    #[serde(rename = "routeTarget")]
    pub route_target: Option<String>,
    /// 入站 tag（Go `inboundTag`）。
    #[serde(rename = "inboundTag")]
    pub inbound_tag: Option<String>,
    /// 入站名（Go `inboundName`）。
    #[serde(rename = "inboundName")]
    pub inbound_name: Option<String>,
    /// `local_ip:local_port`（Go `inboundLocal`）。
    #[serde(rename = "inboundLocal")]
    pub inbound_local: Option<String>,
    /// 出站 tag（Go `outboundTag`）。
    #[serde(rename = "outboundTag")]
    pub outbound_tag: Option<String>,
    /// 事件时间（Unix 秒；Go `ts`）。
    pub ts: i64,
}

impl WebhookEvent {
    /// 从路由上下文构造。对应 Go `buildEvent`。
    ///
    /// `now` = Go `time.Now()`：由调用方从注入时钟（`WebhookNotifier.clock`）取，
    /// 不在此直取挂钟（713x6 时钟唯一源 = `skeleton::clock`）。
    #[must_use]
    pub fn from_context(ctx: &dyn RoutingContext, outbound_tag: &str, now: SystemTime) -> Self {
        let destination = if ctx.get_target_domain().is_empty() {
            ctx.get_target_ips()
                .first()
                .map(|ip| join_host_port(&ip.to_string(), ctx.get_target_port().value()))
        } else {
            Some(join_host_port(ctx.get_target_domain(), ctx.get_target_port().value()))
        };
        Self {
            email: non_empty(ctx.get_user()),
            // GH #300：Go `enrichFromSession`——level 取认证用户层级，入站名/
            // 原始目标/路由目标取 session 元数据；genuinely unavailable 保持 null。
            level: ctx.get_user_level(),
            protocol: Some(ctx.get_protocol().to_string()),
            network: Some(ctx.get_network().as_str().to_string()),
            source: ctx
                .get_source_ips()
                .first()
                .map(|ip| join_host_port(&ip.to_string(), ctx.get_source_port().value())),
            destination,
            original_target: ctx.get_original_target().map(str::to_string),
            route_target: ctx.get_route_target().map(str::to_string),
            inbound_tag: Some(ctx.get_inbound_tag().to_string()),
            inbound_name: ctx.get_inbound_name().map(str::to_string),
            inbound_local: ctx
                .get_local_ips()
                .first()
                .map(|ip| join_host_port(&ip.to_string(), ctx.get_local_port().value())),
            outbound_tag: Some(outbound_tag.to_string()),
            ts: unix_secs(now),
        }
    }
}

/// Go `net.JoinHostPort`：主机含 `:`（IPv6）时加方括号。
fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// Go `if user != "" { ev.Email = ptr(user) }`。
fn non_empty(s: &str) -> Option<String> {
    if s.is_empty() { None } else { Some(s.to_string()) }
}

/// Go `time.Now().Unix()`。
fn unix_secs(now: SystemTime) -> i64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Webhook 通知器。
///
/// 对应 Go `WebhookNotifier`。
pub struct WebhookNotifier {
    url: String,
    headers: std::collections::HashMap<String, String>,
    dedup_window: Duration,
    seen: Mutex<Seen>,
    tracker: Arc<TaskTracker>,
    /// 713x6：去重窗口时间源；生产 `SystemClock`，测试可注入 `MockClock`。
    clock: Arc<dyn Clock>,
}

struct Seen {
    keys: HashSet<String>,
    /// 记录首见时刻，用于窗口过期清理。
    timestamps: Vec<(String, Instant)>,
}

/// 接纳闸 + 在途任务计数（对应 Go `done` + `waitGroup`）。
///
/// `try_admit` 与 `close_admission` 同锁线性化：关闭后不再有任务被接纳；
/// `close()` 在关闸后等待 `in_flight` 归零——已接纳任务仍按各自 5s 预算收口。
struct TaskTracker {
    state: Mutex<TrackerState>,
    drained: Condvar,
}

struct TrackerState {
    closed: bool,
    in_flight: usize,
}

impl TaskTracker {
    fn new() -> Self {
        Self {
            state: Mutex::new(TrackerState { closed: false, in_flight: 0 }),
            drained: Condvar::new(),
        }
    }

    fn try_admit(self: &Arc<Self>) -> Option<InFlightGuard> {
        let mut state = self.state.lock();
        if state.closed {
            return None;
        }
        state.in_flight += 1;
        Some(InFlightGuard(Arc::clone(self)))
    }

    fn close_admission(&self) {
        self.state.lock().closed = true;
    }

    fn wait_drained(&self) {
        let mut state = self.state.lock();
        while state.in_flight > 0 {
            self.drained.wait(&mut state);
        }
    }

    fn finish(&self) {
        let mut state = self.state.lock();
        state.in_flight -= 1;
        if state.in_flight == 0 {
            self.drained.notify_all();
        }
    }
}

struct InFlightGuard(Arc<TaskTracker>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.finish();
    }
}

impl WebhookNotifier {
    /// 从 proto `WebhookConfig` 构造。
    ///
    /// `deduplication` 字段单位为秒（与 Go 一致）；为 0 表示禁用去重。
    #[must_use]
    pub fn new(config: &WebhookConfig) -> Self {
        let dedup_window = if config.deduplication > 0 {
            Duration::from_secs(u64::from(config.deduplication))
        } else {
            Duration::ZERO
        };
        Self {
            url: config.url.clone(),
            headers: config.headers.clone(),
            dedup_window,
            seen: Mutex::new(Seen { keys: HashSet::new(), timestamps: Vec::new() }),
            tracker: Arc::new(TaskTracker::new()),
            clock: Arc::new(SystemClock),
        }
    }

    /// 713x6：注入时钟（`new` 缺省 `SystemClock`，行为不变）。
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// 返回目标 URL。
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// 触发事件（fire-and-forget）。返回是否真的排队发送（close / 去重拦截 = false）。
    ///
    /// 对应 Go `WebhookNotifier.Fire`：旁路发送，不阻塞路由、不 panic。
    pub fn fire(&self, ctx: &dyn RoutingContext, outbound_tag: &str) -> bool {
        let event = WebhookEvent::from_context(ctx, outbound_tag, self.clock.now_system());
        if self.is_duplicate(event.email.as_deref().unwrap_or_default()) {
            return false;
        }
        let Some(guard) = self.tracker.try_admit() else {
            return false;
        };
        self.spawn_post(event, guard);
        true
    }

    /// 判重并记录。返回是否重复（true = 重复，跳过）。
    ///
    /// 对应 Go `isDuplicate`：去重键 = **email**；`deduplication == 0` 或 email
    /// 为空时一律不去重。
    pub fn is_duplicate(&self, email: &str) -> bool {
        if self.dedup_window.is_zero() || email.is_empty() {
            return false;
        }
        let mut seen = self.seen.lock();
        self.cleanup_expired_locked(&mut seen);
        let key = email.to_string();
        if seen.keys.contains(&key) {
            return true;
        }
        seen.keys.insert(key.clone());
        // 713x6：首见时刻取自注入时钟（原 std 直通语义）。
        seen.timestamps.push((key, self.clock.now_instant()));
        false
    }

    /// Go `webhook.go:113` 的 goroutine 旁路：tokio 上下文内 `spawn`，
    /// 无 runtime（同步调用/测试）起临时线程。
    ///
    /// nqs31：原实现在 async 上下文里调 `Handle::block_on`——tokio 语义必然
    /// panic（"Cannot start a runtime from within a runtime"），且 `let _ =` 吞不掉 panic。
    fn spawn_post(&self, event: WebhookEvent, guard: InFlightGuard) {
        let body = match serde_json::to_string(&event) {
            Ok(body) => body,
            Err(e) => {
                tracing::warn!(target: "xray_router::webhook", error = %e, "webhook: marshal failed");
                return;
            },
        };
        let url = self.url.clone();
        let headers = self.headers.clone();
        // 预算起点 = 注入时钟（Go `client.Timeout` 从请求开始计时）。
        let start = self.clock.now_instant();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if matches!(handle.runtime_flavor(), tokio::runtime::RuntimeFlavor::MultiThread) {
                handle.spawn(async move {
                    let _guard = guard;
                    if let Err(e) = post_url(start, &url, &headers, &body).await {
                        tracing::warn!(target: "xray_router::webhook", url = %url, error = %e, "webhook post failed");
                    }
                });
                return;
            }
        }
        // ② 豁免类（CLAUDE.md §3.5.6）：webhook POST 必须活得比调用方久
        // （fire-and-forget I/O，Go 同样是裸 goroutine）。无 runtime 的同步调用方与
        // current_thread runtime 都走 OS 线程：后者若落在同 runtime 则同步 `close()`
        // 阻塞唯一 runtime 线程等待任务完成会自锁。
        #[allow(
            clippy::disallowed_methods,
            reason = "webhook POST 属豁免类任务（须活得比调用方久）；无多线程 runtime 时只能走 OS 线程兜底"
        )]
        let spawned =
            std::thread::Builder::new().name("xray-webhook-post".into()).spawn(move || {
                let _guard = guard;
                let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::warn!(target: "xray_router::webhook", error = %e, "webhook: runtime build failed");
                        return;
                    },
                };
                if let Err(e) = rt.block_on(post_url(start, &url, &headers, &body)) {
                    tracing::warn!(target: "xray_router::webhook", url = %url, error = %e, "webhook post failed");
                }
            });
        if let Err(e) = spawned {
            tracing::warn!(target: "xray_router::webhook", error = %e, "webhook: thread spawn failed");
        }
    }

    /// 关闭：停止接纳新 POST，并等待已接纳任务完成（受单请求 5s 预算约束）。
    ///
    /// 对应 Go `WebhookNotifier.Close`（`close(done)` + `wg.Wait()`）。
    pub fn close(&self) {
        self.tracker.close_admission();
        if tokio::runtime::Handle::try_current()
            .is_ok_and(|h| matches!(h.runtime_flavor(), tokio::runtime::RuntimeFlavor::MultiThread))
        {
            tokio::task::block_in_place(|| self.tracker.wait_drained());
            return;
        }
        self.tracker.wait_drained();
    }

    /// 清理过期去重条目（调用者持锁）。
    fn cleanup_expired_locked(&self, seen: &mut Seen) {
        if self.dedup_window.is_zero() {
            return;
        }
        // 713x6：窗口判定取自注入时钟（原 std 直通语义）。
        let now = self.clock.now_instant();
        let cutoff = self.dedup_window;
        let mut keep_keys = HashSet::new();
        let mut keep_ts = Vec::new();
        for (k, t) in seen.timestamps.drain(..) {
            if now.duration_since(t) < cutoff {
                keep_keys.insert(k.clone());
                keep_ts.push((k, t));
            }
        }
        seen.keys = keep_keys;
        seen.timestamps = keep_ts;
    }
}

/// 异步 HTTP POST 实现（自由函数：旁路任务持 owned 参数，无需 `&self`）。
///
/// 依据 URL 形式分派：
/// - `http://`      → [`tokio::net::TcpStream`] + 手写 HTTP/1.1
/// - `https://`     → TCP + [`tokio_rustls`] TLS 握手 + 手写 HTTP/1.1
/// - `/abs/path`    → [`tokio::net::UnixStream`] 抽象拨号（UDS）+ 手写 HTTP/1.1
///
/// `start` = 预算起点（注入时钟）。connect / TLS / write / 读响应共享
/// [`DEFAULT_TIMEOUT_MS`] 一个总预算，对齐 Go `webhook.go:57` 的 client 级
/// `Timeout`——分阶段各取一次会让总时长膨胀到阶段数倍。
async fn post_url(
    start: Instant,
    url: &str,
    headers: &std::collections::HashMap<String, String>,
    body: &str,
) -> Result<(), RouterError> {
    let deadline =
        tokio::time::Instant::from_std(start) + Duration::from_millis(DEFAULT_TIMEOUT_MS);
    post_until(deadline, url, headers, body).await
}

/// [`post_url`] 主体：全部 I/O（含整条重定向链）受 `deadline` 这一个预算约束。
///
/// 重定向策略对齐 Go `net/http.Client` 默认策略（GH #304）：
/// - 301/302/303 → 非 GET/HEAD 改 GET 并丢弃 body；307/308 保留方法与 body
/// - `Location` 按 RFC 3986 相对当前 URL 解析；非 http(s) scheme 显式拒绝
/// - 最多发送 10 个请求（第 10 个响应仍要重定向即报 `stopped after 10 redirects`）
/// - 跨 host 重定向按 Go `shouldCopyHeaderOnRedirect` 剥离敏感头（粘性）
/// - Unix socket 目标的重定向固定在原 socket 上拨号（Go Transport.DialContext 同款）
async fn post_until(
    deadline: tokio::time::Instant,
    url: &str,
    headers: &std::collections::HashMap<String, String>,
    body: &str,
) -> Result<(), RouterError> {
    let url = url.trim();
    if url.is_empty() {
        return Err(RouterError::Webhook("empty webhook url".to_string()));
    }
    let target = parse_webhook_target(url).map_err(RouterError::Webhook)?;
    let (endpoint, initial_url) = match target {
        WebhookTarget::Http { .. } | WebhookTarget::Https { .. } => {
            let parsed = Url::parse(url)
                .map_err(|e| RouterError::Webhook(format!("invalid webhook url: {e}")))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(RouterError::Webhook(format!(
                    "unsupported webhook url scheme: {}",
                    parsed.scheme()
                )));
            }
            (Endpoint::Tcp, parsed)
        },
        WebhookTarget::UnixSocket { socket_path, http_path } => {
            #[cfg(unix)]
            {
                let socket = resolve_socket_path(&socket_path).map_err(RouterError::Webhook)?;
                let base = Url::parse(&format!("http://localhost{http_path}")).map_err(|e| {
                    RouterError::Webhook(format!("invalid webhook unix socket url path: {e}"))
                })?;
                (Endpoint::Unix(socket), base)
            }
            #[cfg(not(unix))]
            {
                let _ = (socket_path, http_path);
                return Err(RouterError::Webhook(
                    "unix socket webhook is not supported on this platform".to_string(),
                ));
            }
        },
    };

    let mut current_url = initial_url.clone();
    let mut previous_url: Option<Url> = None;
    let mut method = "POST";
    let mut current_body: Option<&str> = Some(body);
    let mut strip_sensitive = false;
    let mut requests_sent: usize = 0;

    loop {
        if !matches!(current_url.scheme(), "http" | "https") {
            return Err(RouterError::Webhook(format!(
                "unsupported redirect scheme: {}",
                current_url.scheme()
            )));
        }
        let hop_headers =
            hop_headers(headers, &current_url, previous_url.as_ref(), strip_sensitive);
        let request = build_request(
            method,
            &host_header(&current_url),
            &request_target(&current_url),
            current_body,
            &hop_headers,
        )?;
        let head = send_request(&endpoint, &current_url, request.as_bytes(), deadline).await?;
        requests_sent += 1;

        if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = head.location.as_deref().filter(|loc| !loc.is_empty()) {
                if requests_sent >= MAX_REDIRECT_REQUESTS {
                    return Err(RouterError::Webhook("stopped after 10 redirects".to_string()));
                }
                let next_url = current_url.join(location).map_err(|e| {
                    RouterError::Webhook(format!(
                        "failed to parse Location header {location:?}: {e}"
                    ))
                })?;
                if !matches!(next_url.scheme(), "http" | "https") {
                    return Err(RouterError::Webhook(format!(
                        "unsupported redirect scheme: {}",
                        next_url.scheme()
                    )));
                }
                if !strip_sensitive && !should_copy_header_on_redirect(&initial_url, &next_url) {
                    strip_sensitive = true;
                }
                if matches!(head.status, 301..=303) {
                    if method != "GET" && method != "HEAD" {
                        method = "GET";
                    }
                    current_body = None;
                }
                previous_url = Some(std::mem::replace(&mut current_url, next_url));
                continue;
            }
        }

        if head.status >= 400 {
            return Err(RouterError::Webhook(format!("webhook returned status {}", head.status)));
        }
        tracing::debug!(target: "xray_router::webhook", url = %url, status = head.status, "webhook post ok");
        return Ok(());
    }
}

/// Go `defaultCheckRedirect`：`len(via) >= 10` 即拒绝——初始请求算 1 个，
/// 因此最多发送 10 个请求（9 次重定向后，第 10 个响应要求再跳即报错）。
const MAX_REDIRECT_REQUESTS: usize = 10;

/// 固定拨号端点：`http(s)://` 目标按每跳 URL 建 TCP；Unix socket 目标像 Go
/// 自定义 `Transport.DialContext` 一样所有跳都拨同一个 socket。
enum Endpoint {
    Tcp,
    #[cfg(unix)]
    Unix(UnixSocketAddress),
}

/// Webhook Unix 目标解析结果（对应 Go `utils.ResolveSocketPath` 的平台分支）。
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum UnixSocketAddress {
    Path(String),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Abstract(Vec<u8>),
}

/// Linux/Android `sun_path` 容量（108）去掉抽象地址前置 NUL 后的名字上限。
#[cfg(any(test, target_os = "linux", target_os = "android"))]
const UNIX_ABSTRACT_NAME_MAX: usize = 107;

/// Go `utils.ResolveSocketPath` 的字节映射（与平台无关，便于全平台单测）：
/// - 非 `@` 开头 → `None`（普通路径）
/// - 单 `@name` → 抽象名 `name`
/// - 双 `@@name` → 去一个 `@` 后零填充到 `sun_path` 全长（HAProxy 兼容）
/// - 名字超长 → `Err`（不截断，避免碰撞）
#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn linux_abstract_socket_name(path: &str) -> Option<Result<Vec<u8>, String>> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'@') {
        return None;
    }
    if bytes.get(1) == Some(&b'@') {
        let name = &bytes[2..];
        if name.len() > UNIX_ABSTRACT_NAME_MAX {
            return Some(Err(format!(
                "abstract unix socket name too long: {} bytes (max {UNIX_ABSTRACT_NAME_MAX})",
                name.len()
            )));
        }
        let mut padded = vec![0u8; UNIX_ABSTRACT_NAME_MAX];
        padded[..name.len()].copy_from_slice(name);
        return Some(Ok(padded));
    }
    let name = &bytes[1..];
    if name.len() > UNIX_ABSTRACT_NAME_MAX {
        return Some(Err(format!(
            "abstract unix socket name too long: {} bytes (max {UNIX_ABSTRACT_NAME_MAX})",
            name.len()
        )));
    }
    Some(Ok(name.to_vec()))
}

/// 平台化解析 Unix socket 目标（对应 Go `ResolveSocketPath`）。
#[cfg(any(target_os = "linux", target_os = "android"))]
fn resolve_socket_path(path: &str) -> Result<UnixSocketAddress, String> {
    match linux_abstract_socket_name(path) {
        Some(Ok(name)) => Ok(UnixSocketAddress::Abstract(name)),
        Some(Err(e)) => Err(e),
        None => Ok(UnixSocketAddress::Path(path.to_string())),
    }
}

/// 非 Linux Unix（macOS/BSD 等）：`@` 前缀按普通文件系统路径（Go 同判）。
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn resolve_socket_path(path: &str) -> Result<UnixSocketAddress, String> {
    Ok(UnixSocketAddress::Path(path.to_string()))
}

/// Unix socket 拨号（共享总预算 `deadline`）。
#[cfg(unix)]
async fn unix_connect(
    address: &UnixSocketAddress,
    deadline: tokio::time::Instant,
) -> Result<UnixStream, RouterError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let UnixSocketAddress::Abstract(name) = address {
        let addr = StdUnixSocketAddr::from_abstract_name(name).map_err(|e| {
            RouterError::Webhook(format!("invalid abstract unix socket address: {e}"))
        })?;
        let tokio_addr = tokio::net::unix::SocketAddr::from(addr);
        return tokio::time::timeout_at(deadline, UnixStream::connect_addr(&tokio_addr))
            .await
            .map_err(|_| RouterError::Webhook("unix connect timeout".to_string()))?
            .map_err(|e| RouterError::Webhook(format!("unix connect failed: {e}")));
    }
    let path = match address {
        UnixSocketAddress::Path(path) => path,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        UnixSocketAddress::Abstract(_) => {
            return Err(RouterError::Webhook(
                "unresolved abstract unix socket address".to_string(),
            ));
        },
    };
    tokio::time::timeout_at(deadline, UnixStream::connect(path))
        .await
        .map_err(|_| RouterError::Webhook("unix connect timeout".to_string()))?
        .map_err(|e| RouterError::Webhook(format!("unix connect failed: {e}")))
}

/// 发送一次请求并解析响应头（TLS/明文/Unix socket 按当前 URL 分派）。
async fn send_request(
    endpoint: &Endpoint,
    url: &Url,
    request: &[u8],
    deadline: tokio::time::Instant,
) -> Result<HttpResponseHead, RouterError> {
    match endpoint {
        Endpoint::Tcp => {
            let host = connect_host(url)?;
            let port = url.port_or_known_default().ok_or_else(|| {
                RouterError::Webhook(format!("unsupported webhook url scheme: {}", url.scheme()))
            })?;
            let stream = tcp_connect(host, port, deadline).await?;
            if url.scheme() == "https" {
                tls_send(stream, host, request, deadline).await
            } else {
                let mut stream = stream;
                http_handshake(&mut stream, request, deadline).await
            }
        },
        #[cfg(unix)]
        Endpoint::Unix(address) => {
            let stream = unix_connect(address, deadline).await?;
            if url.scheme() == "https" {
                let host = connect_host(url)?;
                tls_send(stream, host, request, deadline).await
            } else {
                let mut stream = stream;
                http_handshake(&mut stream, request, deadline).await
            }
        },
    }
}

/// TLS 握手 + 发送请求（共享总预算 `deadline`）。
async fn tls_send<S>(
    stream: S,
    host: &str,
    request: &[u8],
    deadline: tokio::time::Instant,
) -> Result<HttpResponseHead, RouterError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let connector = tls_connector()?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| RouterError::Webhook(format!("invalid tls server name: {e}")))?;
    let mut tls = tokio::time::timeout_at(deadline, connector.connect(server_name, stream))
        .await
        .map_err(|_| RouterError::Webhook("tls handshake timeout".to_string()))?
        .map_err(|e| RouterError::Webhook(format!("tls handshake failed: {e}")))?;
    http_handshake(&mut tls, request, deadline).await
}

/// URL 主机名（去掉 IPv6 方括号，供 TCP connect / TLS ServerName 使用）。
fn connect_host(url: &Url) -> Result<&str, RouterError> {
    let host = url
        .host_str()
        .ok_or_else(|| RouterError::Webhook(format!("webhook url missing host: {url}")))?;
    Ok(host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host))
}

/// HTTP `Host` 头（含非默认端口；IPv6 保留方括号）。
fn host_header(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) if host.starts_with('[') && host.ends_with(']') => format!("{host}:{port}"),
        Some(port) if host.contains(':') => format!("[{host}]:{port}"),
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

/// 请求行目标（path + query，不含 fragment）。
fn request_target(url: &Url) -> String {
    let mut target = url.path().to_string();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    target
}

/// 为本跳准备 header：从初始 headers 复制（敏感头在跨域后剥离），并按 Go
/// `refererForURL` 补 `Referer`（https→http 不发；显式配置的 Referer 保留）。
fn hop_headers(
    initial: &std::collections::HashMap<String, String>,
    current_url: &Url,
    previous_url: Option<&Url>,
    strip_sensitive: bool,
) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::with_capacity(initial.len() + 1);
    for (k, v) in initial {
        if strip_sensitive && is_sensitive_header(k) {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    let has_referer = out.keys().any(|k| k.eq_ignore_ascii_case("referer"));
    if !has_referer {
        if let Some(prev) = previous_url {
            if let Some(referer) = referer_for_redirect(prev, current_url) {
                out.insert("Referer".to_string(), referer);
            }
        }
    }
    out
}

/// Go `Client.Do` 敏感头集合（`CanonicalHeaderKey` 后比较）。
fn is_sensitive_header(name: &str) -> bool {
    const SENSITIVE: [&str; 6] = [
        "authorization",
        "www-authenticate",
        "cookie",
        "cookie2",
        "proxy-authorization",
        "proxy-authenticate",
    ];
    SENSITIVE.iter().any(|s| name.eq_ignore_ascii_case(s))
}

/// Go `shouldCopyHeaderOnRedirect`：允许 `foo.com` → `foo.com` 或其子域。
fn should_copy_header_on_redirect(initial: &Url, dest: &Url) -> bool {
    let initial_host = initial.host_str().unwrap_or_default().to_ascii_lowercase();
    let dest_host = dest.host_str().unwrap_or_default().to_ascii_lowercase();
    is_domain_or_subdomain(&dest_host, &initial_host)
}

/// Go `isDomainOrSubdomain`。
fn is_domain_or_subdomain(sub: &str, parent: &str) -> bool {
    if sub == parent {
        return true;
    }
    if sub.contains(':') || sub.contains('%') {
        return false;
    }
    if parent.is_empty() || sub.len() <= parent.len() {
        return false;
    }
    sub.strip_suffix(parent).is_some_and(|prefix| prefix.ends_with('.'))
}

/// Go `refererForURL`：去掉 userinfo；https → http 不发送。
fn referer_for_redirect(prev: &Url, new: &Url) -> Option<String> {
    if prev.scheme() == "https" && new.scheme() == "http" {
        return None;
    }
    let mut sanitized = prev.clone();
    if !sanitized.username().is_empty() || sanitized.password().is_some() {
        let _ = sanitized.set_username("");
        let _ = sanitized.set_password(None);
    }
    Some(sanitized.into())
}

// ── HTTP 辅助函数 ────────────────────────────────────────────────

/// 默认 HTTPS 端口（无显式 `:port` 时）。
const DEFAULT_HTTPS_PORT: u16 = 443;
/// 默认 HTTP 端口（无显式 `:port` 时）。
const DEFAULT_HTTP_PORT: u16 = 80;

/// 解析 webhook URL → [`WebhookTarget`]。
///
/// 三种合法形式（对齐 Go `utils.SplitHTTPUnixURL`）：
/// - `http://host[:port][/path]`  → [`WebhookTarget::Http`]
/// - `https://host[:port][/path]` → [`WebhookTarget::Https`]
/// - 绝对路径或抽象 socket（`/abs/path` `@abs` `@@padded`）， 可附 `:/url-path` 改 HTTP 请求路径 →
///   [`WebhookTarget::UnixSocket`]
fn parse_webhook_target(url: &str) -> Result<WebhookTarget, String> {
    if url.starts_with("http://") {
        parse_httpish(url, "http://", DEFAULT_HTTP_PORT)
    } else if url.starts_with("https://") {
        parse_httpish(url, "https://", DEFAULT_HTTPS_PORT)
    } else if is_unix_socket_form(url) {
        // 与 Go `SplitHTTPUnixURL` 等价：含 `":/"` 则按 `":/"` 切分；
        // 否则 socket_path = 整个 url，HTTP path = `"/"`。
        let (socket_path, http_path) = if let Some(idx) = url.find(":/") {
            (url[..idx].to_string(), url[idx + 1..].to_string())
        } else {
            (url.to_string(), "/".to_string())
        };
        Ok(WebhookTarget::UnixSocket { socket_path, http_path })
    } else {
        Err(format!("unsupported webhook url scheme: {url}"))
    }
}

/// 是否应视为 Unix socket 形式：绝对路径或 `@` 开头（Go 规则）。
fn is_unix_socket_form(url: &str) -> bool {
    url.starts_with('/') || url.starts_with('@')
}

/// 解析 `http://` 或 `https://` 形式 → host / port / path。
fn parse_httpish(url: &str, scheme: &str, default_port: u16) -> Result<WebhookTarget, String> {
    let rest = &url[scheme.len()..];
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    // GH #114：方括号 IPv6 字面量按 URI authority 语义切分——旧 `rfind(':')`
    // 把 `https://[::1]/hook`（无端口）切出 `port = "1]"` 直接报 invalid port；
    // 有端口的 `[::1]:8443` 碰巧切对。host 保留方括号（WebhookTarget 仅用于
    // scheme/Unix socket 判别；HTTP 请求侧的 Host 头由 `host_header(&Url)` 生成）。
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(format!("unterminated IPv6 literal in webhook url: {url}"));
        };
        // `close` 相对 `rest`（已剥 '['）——host 含右括号须取 `close + 2`。
        let host = &host_port[..close + 2];
        let after = &rest[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|e| format!("invalid port: {e}"))?,
            None => default_port,
        };
        (host, port)
    } else {
        match host_port.rfind(':') {
            Some(i) => {
                let port: u16 =
                    host_port[i + 1..].parse().map_err(|e| format!("invalid port: {e}"))?;
                (&host_port[..i], port)
            },
            None => (host_port, default_port),
        }
    };
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    let target = if scheme == "https://" {
        WebhookTarget::Https { host: host.to_string(), port, path: path.to_string() }
    } else {
        WebhookTarget::Http { host: host.to_string(), port, path: path.to_string() }
    };
    Ok(target)
}

/// 构造 HTTP/1.1 请求报文（含 `Host` / `Content-Type` / [`body` 的 `Content-Length`] /
/// 自定义 headers）。
///
/// 自定义 header 按 Go `net/http` 客户端的发送前置校验（GH #297）：
/// `Transport.roundTrip` → `validateHeaders` 对名跑 `ValidHeaderFieldName`、值跑
/// `ValidHeaderFieldValue`，非法即报错且一个字节都不发；`Header.writeSubset` 自身
/// 反而静默丢名、把 CRLF 换成空格，照抄它就留了 `"{k}: {v}\r\n"` 的头注入口。
/// 本仓等价：名必须是 RFC 7230 `tchar` token、值不得含控制符（CR/LF 是注入形态），
/// 否则整请求拒发并 Err 带字段名；框架头（Host/Content-Length/Transfer-Encoding）
/// 由本序列化器自管，自定义值直接拒发（重复出现即歧义帧，#424-#297 设计决策
/// 「reject ambiguous framing headers」；Go 客户端对这组头是写侧排除
/// `reqWriteExcludeHeader`，本仓手写序列化器以显式拒绝实现 fail-visible）。
/// 合法值的裁剪语义见 `trim_header_value`。
fn build_request(
    method: &str,
    host: &str,
    path: &str,
    body: Option<&str>,
    headers: &std::collections::HashMap<String, String>,
) -> Result<String, RouterError> {
    let mut s = format!("{method} {path} HTTP/1.1\r\n");
    s.push_str(&format!("Host: {host}\r\n"));
    s.push_str("Content-Type: application/json\r\n");
    if let Some(body) = body {
        s.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    s.push_str("Connection: close\r\n");
    for (k, v) in headers {
        if !is_token_header_name(k) {
            return Err(RouterError::Webhook(format!(
                "invalid webhook header name {k:?}: must be an RFC 7230 token"
            )));
        }
        if is_framing_header(k) {
            return Err(RouterError::Webhook(format!(
                "invalid webhook header {k:?}: framing header is owned by the request; \
                 a duplicate would create an ambiguous HTTP framing"
            )));
        }
        if has_invalid_header_value_byte(v) {
            return Err(RouterError::Webhook(format!(
                "invalid webhook header value for {k:?}: contains CR/LF or other control characters"
            )));
        }
        s.push_str(&format!("{k}: {}\r\n", trim_header_value(v)));
    }
    s.push_str("\r\n");
    if let Some(body) = body {
        s.push_str(body);
    }
    Ok(s)
}

/// 框架头（大小写不敏感）：Host / Content-Length / Transfer-Encoding。三者由
/// 请求体序列化器生成，自定义值一旦再出现一条即成歧义帧（request smuggling
/// 形态）⇒ 拒发（#424-#297 设计决策）。
fn is_framing_header(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "host" | "content-length" | "transfer-encoding")
}

/// header 名是否 RFC 7230 `tchar` token（Go `httpguts.ValidHeaderFieldName`）：
/// 字母数字 + RFC 7230 §3.2.6 的标点集。
fn is_token_header_name(name: &str) -> bool {
    const TCHAR_PUNCT: &[u8] = b"!#$%&'*+-.^_`|~";
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || TCHAR_PUNCT.contains(&b))
}

/// Go `textproto.TrimString`：只裁首尾空格与制表符（Go 写头时的 value 裁剪语义）。
fn trim_header_value(v: &str) -> &str {
    v.trim_matches([' ', '\t'])
}

/// 值中是否含 Go `httpguts.ValidHeaderFieldValue` 拒绝的字节：除 `\t` 外的 C0
/// 控制符与 `DEL`（CR/LF 是其中最常见的头注入形态）。
fn has_invalid_header_value_byte(v: &str) -> bool {
    v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

/// TCP 连接（共享总预算 `deadline`）。
async fn tcp_connect(
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
) -> Result<TcpStream, RouterError> {
    tokio::time::timeout_at(deadline, TcpStream::connect((host, port)))
        .await
        .map_err(|_| RouterError::Webhook("connect timeout".to_string()))?
        .map_err(|e| RouterError::Webhook(format!("connect failed: {e}")))
}

/// 共享 `TlsConnector`（一次性装载默认信任根，后续请求复用）。
///
/// 根池 = [`xray_common::tls_roots::default_client_root_store`]（平台系统根 ∪
/// webpki），对齐 Go 默认 `http.Client` 的系统根池（GH #346）——与
/// Observatory HTTPS 探测、Geodata 下载器同一份策略。
///
/// ponytail: 全进程共享单连接器。若未来支持自签 CA / 钉扎证书，扩展为
/// `LazyLock<HashMap<Profile, Arc<ClientConfig>>>`。
fn tls_connector() -> Result<TlsConnector, RouterError> {
    use std::sync::LazyLock;
    static CONNECTOR: LazyLock<Result<TlsConnector, String>> = LazyLock::new(|| {
        // rustls ring provider 经 xray-common 集中入口幂等安装（bd jrh7）。
        xray_common::ensure_default_crypto_provider();
        let roots = xray_common::tls_roots::default_client_root_store();
        let cfg = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(cfg)))
    });
    CONNECTOR.clone().map_err(|e| RouterError::Webhook(format!("tls config init failed: {e}")))
}

/// 单次请求允许的响应头块上限（状态行 + 全部头字段）。
const MAX_HEAD_BYTES: usize = 64 * 1024;

/// 解析后的响应头（状态码 + 重定向所需的 `Location`）。
#[derive(Debug)]
struct HttpResponseHead {
    status: u16,
    location: Option<String>,
}

/// 对 stream 发请求 + 读到响应头结束（`CRLFCRLF`），解析状态码与 `Location`。
///
/// 响应可能分片到达：状态行跨两次 `read` 时，只解析首片会把 `HTTP/1.1 20`
/// 读成状态码 20（GH #293）。这里累积到空行才解析，头块之后的响应体余量
/// 直接丢弃（只需状态码，连接随请求结束关闭）。
async fn http_handshake<S>(
    stream: &mut S,
    request: &[u8],
    deadline: tokio::time::Instant,
) -> Result<HttpResponseHead, RouterError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout_at(deadline, stream.write_all(request))
        .await
        .map_err(|_| RouterError::Webhook("write timeout".to_string()))?
        .map_err(|e| RouterError::Webhook(format!("write failed: {e}")))?;

    let mut head = Vec::with_capacity(512);
    loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            return parse_http_head(&String::from_utf8_lossy(&head[..pos + 4]))
                .map_err(RouterError::Webhook);
        }
        // 先定位后判大小：一次读可能连带响应体前缀，不能因此误拒完整头块。
        if head.len() > MAX_HEAD_BYTES {
            return Err(RouterError::Webhook(format!(
                "response head exceeds {MAX_HEAD_BYTES} bytes"
            )));
        }
        let mut chunk = [0u8; 1024];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| RouterError::Webhook("read timeout".to_string()))?
            .map_err(|e| RouterError::Webhook(format!("read failed: {e}")))?;
        if n == 0 {
            return Err(RouterError::Webhook(if head.is_empty() {
                "server closed connection before response".to_string()
            } else {
                "server closed connection in response headers".to_string()
            }));
        }
        head.extend_from_slice(&chunk[..n]);
    }
}

/// 从 HTTP 响应头块解析状态码与 `Location`（首个同名头，按 `Header.Get` 语义）。
fn parse_http_head(response: &str) -> Result<HttpResponseHead, String> {
    let status = parse_http_status(response)?;
    let mut location = None;
    for line in response.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if location.is_none() && name.eq_ignore_ascii_case("location") {
            location = Some(trim_header_value(value).to_string());
        }
    }
    Ok(HttpResponseHead { status, location })
}

/// 从 HTTP 响应解析状态码。
fn parse_http_status(response: &str) -> Result<u16, String> {
    let line = response.lines().next().unwrap_or("");
    let parts: Vec<&str> = line.splitn(3, ' ').collect();
    if parts.len() >= 2 {
        parts[1].parse().map_err(|e| format!("invalid status code: {e}"))
    } else {
        Err("malformed HTTP response".to_string())
    }
}

#[cfg(test)]
mod tests {
    // 测试面计时（预算上限断言）不受"时钟唯一源"约束：不改生产语义。
    #![allow(clippy::disallowed_methods)]

    use xray_common::net::port::Port;

    use super::*;
    use crate::context::RoutingData;

    /// 读取一条完整 HTTP 请求（headers + Content-Length body），供重定向测试断言
    /// 方法/路径/body/敏感头。
    async fn read_request(sock: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..pos + 4]).to_string();
            let content_length = head
                .split("\r\n")
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < pos + 4 + content_length {
                let n = sock.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            break;
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    fn cfg(url: &str, dedup: u32) -> WebhookConfig {
        WebhookConfig {
            url: url.into(),
            deduplication: dedup,
            headers: std::collections::HashMap::new(),
        }
    }

    /// nqs31 回归：async 执行上下文里 fire 不得 panic。
    ///
    /// 原实现走 `Handle::block_on`（tokio 语义必 panic"不能从 runtime 内部启动
    /// runtime"），`let _ =` 只吞 `Result` 吞不掉 panic ⇒ 配置了 webhook 的规则
    /// 首次命中即打穿任务边界。
    #[tokio::test]
    async fn test_fire_in_async_context_does_not_panic() {
        // 端口 1 不可达：fire 只排队，连接失败在旁路任务里记日志。
        let n = WebhookNotifier::new(&cfg("http://127.0.0.1:1", 0));
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(n.fire(&ctx, "direct"), "首次命中应排队发送");
    }

    #[test]
    fn test_close_blocks_subsequent_fire() {
        let n = WebhookNotifier::new(&cfg("http://127.0.0.1:1", 0));
        n.close();
        let ctx = RoutingData::new();
        // close 后 fire 返回 false，不排队 POST。
        assert!(!n.fire(&ctx, "x"));
    }

    #[test]
    fn test_dedup_blocks_second_within_window() {
        let n = WebhookNotifier::new(&cfg("http://x", 60));
        assert!(!n.is_duplicate("tag@example.com"));
        assert!(n.is_duplicate("tag@example.com"));
    }

    /// 713x6 时钟可注入性验收：MockClock 推进越过去重窗口 → 同键重新放行
    /// （行为断言，非"不 panic"；SystemClock 下需真等 60s 不可测）。
    #[test]
    fn mock_clock_advance_expires_dedup_window() {
        let clock = Arc::new(skeleton::clock::MockClock::new());
        let n = WebhookNotifier::new(&cfg("http://x", 60)).with_clock(clock.clone());
        assert!(!n.is_duplicate("a@example.com"), "首见非重复");
        assert!(n.is_duplicate("a@example.com"), "窗口内重复");
        clock.advance(Duration::from_secs(61));
        assert!(!n.is_duplicate("a@example.com"), "窗口过期后重新放行");
    }

    #[test]
    fn test_dedup_different_emails_pass() {
        let n = WebhookNotifier::new(&cfg("http://x", 60));
        assert!(!n.is_duplicate("a@example.com"));
        assert!(!n.is_duplicate("b@example.com"));
    }

    /// yh01f-b 回归：去重键 = **email**（Go `isDuplicate`），与 tag/rule 无关；
    /// 空 email 一律不去重。
    #[test]
    fn test_dedup_key_is_email_and_empty_is_never_duplicate() {
        let n = WebhookNotifier::new(&cfg("http://x", 60));
        assert!(!n.is_duplicate(""), "空 email 不去重");
        assert!(!n.is_duplicate(""), "空 email 仍不去重");
        assert!(!n.is_duplicate("a@example.com"));
        assert!(n.is_duplicate("a@example.com"));
    }

    #[test]
    fn test_is_duplicate_zero_window_never_dupes() {
        let n = WebhookNotifier::new(&cfg("", 0));
        assert!(!n.is_duplicate("a@example.com"));
        assert!(!n.is_duplicate("a@example.com"));
    }

    /// yh01f-b 回归：事件 JSON 键名逐字对齐 Go `router.event`（13 键，缺值为
    /// `null`，无 omitempty），接 Go 生态接收端不会解析失败。
    #[test]
    fn test_event_json_schema_matches_go() {
        let ctx = RoutingData::new()
            .with_target_domain("example.com")
            .with_inbound_tag("in0")
            .with_protocol("tls")
            .with_user("a@example.com");
        let v = serde_json::to_value(WebhookEvent::from_context(
            &ctx,
            "direct",
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ))
        .unwrap();
        let obj = v.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "destination",
                "email",
                "inboundLocal",
                "inboundName",
                "inboundTag",
                "level",
                "network",
                "originalTarget",
                "outboundTag",
                "protocol",
                "routeTarget",
                "source",
                "ts",
            ]
        );
        assert_eq!(obj["outboundTag"], serde_json::json!("direct"));
        assert_eq!(obj["inboundTag"], serde_json::json!("in0"));
        assert_eq!(obj["protocol"], serde_json::json!("tls"));
        assert_eq!(obj["network"], serde_json::json!("tcp"));
        assert_eq!(obj["email"], serde_json::json!("a@example.com"));
        // 无来源的四个字段（Go 从 session 载荷填充）序列化为 null。
        assert!(obj["level"].is_null());
        assert!(obj["inboundName"].is_null());
        assert!(obj["originalTarget"].is_null());
        assert!(obj["routeTarget"].is_null());
    }
    /// GH #300 回归：完整填充会话元数据的事件——13 个 JSON 键逐项对值。
    #[test]
    fn test_event_populates_session_metadata() {
        let ctx = RoutingData::new()
            .with_target_domain("example.com")
            .with_target_port(Port::new(443))
            .with_user("u@example.com")
            .with_inbound_tag("in0")
            .with_protocol("tls")
            .with_user_level(2)
            .with_inbound_name("vless")
            .with_original_target("tcp:203.0.113.9:443")
            .with_route_target("tcp:example.com:443");
        let ev = WebhookEvent::from_context(
            &ctx,
            "proxy",
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        );
        assert_eq!(ev.level, Some(2), "user level from session");
        assert_eq!(ev.inbound_name.as_deref(), Some("vless"));
        assert_eq!(ev.original_target.as_deref(), Some("tcp:203.0.113.9:443"));
        assert_eq!(ev.route_target.as_deref(), Some("tcp:example.com:443"));
        // originalTarget 与 routeTarget 改写后保持互异（Go fixture 语义）。
        assert_ne!(ev.original_target, ev.route_target);
        // 去重键仍只看 email（GH #300 验收项）。
        assert_eq!(ev.email.as_deref(), Some("u@example.com"));
    }

    /// GH #300 回归：元数据缺失的字段保持 null（禁编造值）。
    #[test]
    fn test_event_missing_metadata_stays_null() {
        let ctx = RoutingData::new().with_target_domain("x.test");
        let ev = WebhookEvent::from_context(&ctx, "direct", SystemTime::UNIX_EPOCH);
        assert!(ev.level.is_none());
        assert!(ev.inbound_name.is_none());
        assert!(ev.original_target.is_none());
        assert!(ev.route_target.is_none());
    }

    // ── HTTP 辅助函数 ──

    #[test]
    fn test_parse_target_http_with_scheme() {
        let t = parse_webhook_target("http://example.com:9090/hook").unwrap();
        assert_eq!(
            t,
            WebhookTarget::Http { host: "example.com".into(), port: 9090, path: "/hook".into() }
        );
    }

    #[test]
    fn test_parse_target_http_default_port() {
        let t = parse_webhook_target("http://example.com/hook").unwrap();
        match t {
            WebhookTarget::Http { host, port, path } => {
                assert_eq!(host, "example.com");
                assert_eq!(port, 80);
                assert_eq!(path, "/hook");
            },
            _ => panic!("expected Http"),
        }
    }

    #[test]
    fn test_parse_target_https_explicit_port() {
        let t = parse_webhook_target("https://x.com:8443/api").unwrap();
        match t {
            WebhookTarget::Https { host, port, path } => {
                assert_eq!(host, "x.com");
                assert_eq!(port, 8443);
                assert_eq!(path, "/api");
            },
            _ => panic!("expected Https"),
        }
    }

    #[test]
    fn test_parse_target_https_default_port() {
        let t = parse_webhook_target("https://x.com").unwrap();
        match t {
            WebhookTarget::Https { port, path, .. } => {
                assert_eq!(port, 443);
                assert_eq!(path, "/");
            },
            _ => panic!("expected Https"),
        }
    }

    #[test]
    fn test_parse_target_unix_socket() {
        let t = parse_webhook_target("/var/run/webhook.sock:/hook").unwrap();
        match t {
            WebhookTarget::UnixSocket { socket_path, http_path } => {
                assert_eq!(socket_path, "/var/run/webhook.sock");
                assert_eq!(http_path, "/hook");
            },
            _ => panic!("expected UnixSocket"),
        }
    }

    #[test]
    fn test_parse_target_unix_socket_no_path() {
        let t = parse_webhook_target("/tmp/web.sock").unwrap();
        match t {
            WebhookTarget::UnixSocket { socket_path, http_path } => {
                assert_eq!(socket_path, "/tmp/web.sock");
                assert_eq!(http_path, "/");
            },
            _ => panic!("expected UnixSocket"),
        }
    }

    #[test]
    fn test_parse_target_abstract_socket() {
        let t = parse_webhook_target("@abstract-name:/api").unwrap();
        match t {
            WebhookTarget::UnixSocket { socket_path, http_path } => {
                assert_eq!(socket_path, "@abstract-name");
                assert_eq!(http_path, "/api");
            },
            _ => panic!("expected UnixSocket"),
        }
    }

    #[test]
    fn test_parse_target_invalid_scheme() {
        assert!(parse_webhook_target("ftp://x.com").is_err());
    }

    /// GH #114 回归：方括号 IPv6 + 显式端口按 URI authority 语义切分。
    /// 旧 `rfind(':')` 在 `[::1]:8443` 上碰巧切对、在 `[::1]`（无端口）上
    /// 切出 `port = "1]"` 直接报 invalid port。
    #[test]
    fn test_parse_target_ipv6_with_explicit_port() {
        let t = parse_webhook_target("https://[::1]:8443/hook").unwrap();
        assert_eq!(
            t,
            WebhookTarget::Https { host: "[::1]".into(), port: 8443, path: "/hook".into() }
        );
    }

    /// GH #114 回归：方括号 IPv6 无端口 → 默认端口（旧实现 invalid port）。
    #[test]
    fn test_parse_target_ipv6_without_port() {
        let t = parse_webhook_target("https://[2001:db8::1]/hook").unwrap();
        assert_eq!(
            t,
            WebhookTarget::Https { host: "[2001:db8::1]".into(), port: 443, path: "/hook".into() }
        );
    }

    /// GH #114：HTTP 请求侧 Host 头带显式端口与方括号 IPv6（host_header 按
    /// Url 序列化，POST 主路径逐跳使用）。
    #[test]
    fn test_host_header_ipv6_and_ports() {
        let u = Url::parse("http://[::1]:8443/hook").unwrap();
        assert_eq!(host_header(&u), "[::1]:8443");
        let u = Url::parse("https://[2001:db8::1]/x").unwrap();
        assert_eq!(host_header(&u), "[2001:db8::1]");
        let u = Url::parse("http://example.com:9090/h").unwrap();
        assert_eq!(host_header(&u), "example.com:9090");
        let u = Url::parse("http://example.com/h").unwrap();
        assert_eq!(host_header(&u), "example.com");
    }

    #[test]
    fn test_parse_http_status_ok() {
        assert_eq!(parse_http_status("HTTP/1.1 200 OK\r\n").unwrap(), 200);
        assert_eq!(parse_http_status("HTTP/1.1 201 Created\r\n").unwrap(), 201);
    }

    #[test]
    fn test_parse_http_status_error() {
        assert_eq!(parse_http_status("HTTP/1.1 500 Internal Server Error\r\n").unwrap(), 500);
    }

    // ── 分片响应 / 总预算（GH #293） ──

    /// 分片到达的响应必须读到 `CRLFCRLF` 才解析。
    ///
    /// duplex 容量 11 = 首片长度：服务端写完首片即被背压挡住，直到客户端
    /// 读走才继续 ⇒ 客户端首次 `read` 只可能拿到状态行前缀（确定性分片，
    /// 不依赖调度时序）。
    #[tokio::test]
    async fn fragmented_response_is_parsed() {
        let (mut client, mut server) = tokio::io::duplex(11);
        let responder = tokio::spawn(async move {
            let mut req = [0u8; 16];
            let _ = server.read(&mut req).await.unwrap();
            server.write_all(b"HTTP/1.1 20").await.unwrap();
            server.write_all(b"0 OK\r\n\r\n").await.unwrap();
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let head = http_handshake(&mut client, b"x", deadline).await;
        responder.await.unwrap();
        assert_eq!(head.unwrap().status, 200, "分片响应应解析出 200");
    }

    /// 分片响应（3 段小写入 + 段间延迟）经真实 TCP 服务端返回 → 成功。
    #[tokio::test]
    async fn fragmented_response_over_tcp_succeeds() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await.unwrap();
            for chunk in [&b"HTTP/1.1 20"[..], &b"0 OK\r\n"[..], &b"\r\n"[..]] {
                sock.write_all(chunk).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let url = format!("http://{addr}/hook");
        let res = post_until(deadline, &url, &std::collections::HashMap::new(), "{}").await;
        server.await.unwrap();
        assert!(res.is_ok(), "分片响应应成功: {:?}", res.err());
    }

    /// 服务端滴流慢回：每段间隔（200ms）都短于预算（300ms），但整段滴完要
    /// ~4s ⇒ 必须在共享预算处显式超时。按阶段各取一次预算的实现要滴到响应
    /// 发完才判（届时早已越过 2s 上限）。
    #[tokio::test]
    async fn slow_drip_response_times_out_on_shared_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(250)).await;
            for b in b"HTTP/1.1 200 OK\r\n\r\n" {
                if sock.write_all(&[*b]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        let start = tokio::time::Instant::now();
        let url = format!("http://{addr}/hook");
        let err = post_until(
            start + Duration::from_millis(300),
            &url,
            &std::collections::HashMap::new(),
            "{}",
        )
        .await
        .expect_err("总耗时超预算必须超时");
        let elapsed = start.elapsed();
        server.abort();
        assert!(err.to_string().contains("timeout"), "应显式超时，实得: {err}");
        assert!(elapsed < Duration::from_secs(2), "共享预算 300ms，实耗 {elapsed:?}");
    }

    /// 真实入口（`fire` → 旁路 spawn → 手写 HTTP）对分片响应的成功场景：
    /// 服务端必须收到完整 POST 体。预算起点算错（早于请求开始）会让写阶段
    /// 先超时，请求根本到不了服务端。
    #[tokio::test]
    async fn fire_delivers_post_and_accepts_fragmented_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut chunk = [0u8; 512];
            while !String::from_utf8_lossy(&req).contains("\"outboundTag\":\"direct\"") {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&chunk[..n]);
            }
            for part in [&b"HTTP/1.1 20"[..], &b"0 OK\r\n"[..], &b"\r\n"[..]] {
                sock.write_all(part).await.unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            String::from_utf8_lossy(&req).to_string()
        });
        let n = WebhookNotifier::new(&cfg(&format!("http://{addr}/hook"), 0));
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(n.fire(&ctx, "direct"), "首次命中应排队发送");
        let req = tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("服务端应在预算内收到 POST")
            .unwrap();
        assert!(req.starts_with("POST /hook HTTP/1.1"), "实得: {req}");
        assert!(req.contains("\"outboundTag\":\"direct\""), "实得: {req}");
    }

    // ── 自定义 header 注入防护（GH #297） ──

    /// 一次真实 TCP POST，返回（结果, 服务端收到的原始报文）。
    ///
    /// 非法配置应在建连**之前**失败 ⇒ 服务端 150ms 内 accept 不到连接，报文为空
    /// （"拒发"是行为断言，不是只看返回值）。
    async fn post_with_headers(
        headers: std::collections::HashMap<String, String>,
    ) -> (Result<(), RouterError>, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(Duration::from_millis(150), listener.accept()).await
            else {
                return String::new();
            };
            let mut req = Vec::new();
            let mut chunk = [0u8; 512];
            while !String::from_utf8_lossy(&req).contains("\r\n\r\n") {
                let n = sock.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&chunk[..n]);
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            String::from_utf8_lossy(&req).to_string()
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let url = format!("http://{addr}/hook");
        let res = post_until(deadline, &url, &headers, "{}").await;
        (res, server.await.unwrap())
    }

    /// header 名必须是 RFC 7230 `tchar` token：空格/冒号/CRLF/空串一律 Err（含字段名），
    /// 且**不发请求**（否则 CRLF 直接劈开报文 = 头注入）。
    #[tokio::test]
    async fn invalid_header_name_is_rejected_before_sending() {
        for name in ["X Bad", "X-Token:", "X\r\nX-Injected: 1", ""] {
            let mut headers = std::collections::HashMap::new();
            headers.insert(name.to_string(), "v".to_string());
            let (res, req) = post_with_headers(headers).await;
            let err = res.expect_err("非法 header 名必须 Err");
            let msg = err.to_string();
            assert!(msg.contains("header name"), "错误须点名 header 名: {msg}");
            assert!(msg.contains(&format!("{name:?}")), "错误须带字段名 {name:?}: {msg}");
            assert!(req.is_empty(), "非法 header 名不得发出请求, 实得: {req}");
        }
    }

    /// header 值含 CR/LF（及其它 C0/DEL 控制符，Go `ValidHeaderFieldValue` 同判）一律
    /// Err（含字段名）且**不发请求**。
    #[tokio::test]
    async fn crlf_header_value_is_rejected_before_sending() {
        for value in ["v\r\nX-Injected: 1", "a\nb", "trail\r", "nul\u{0}", "del\u{7f}"] {
            let mut headers = std::collections::HashMap::new();
            headers.insert("X-Token".to_string(), value.to_string());
            let (res, req) = post_with_headers(headers).await;
            let err = res.expect_err("含 CR/LF 的 header 值必须 Err");
            let msg = err.to_string();
            assert!(msg.contains("header value"), "错误须点名 header 值: {msg}");
            assert!(msg.contains("\"X-Token\""), "错误须带字段名: {msg}");
            assert!(req.is_empty(), "含 CR/LF 的 header 值不得发出请求, 实得: {req}");
        }
    }

    /// 框架头（Host/Content-Length/Transfer-Encoding，大小写不敏感）自定义值必须
    /// 拒发且**不发请求**：序列化器已自管这组头，重复出现即歧义帧（request
    /// smuggling 形态；#424-#297 设计决策「reject ambiguous framing headers」，
    /// Go 客户端对这组头是写侧排除）。
    #[tokio::test]
    async fn framing_header_config_is_rejected_before_sending() {
        for name in ["Host", "Content-Length", "Transfer-Encoding", "content-LENGTH", "HOST"] {
            let mut headers = std::collections::HashMap::new();
            headers.insert(name.to_string(), "1".to_string());
            let (res, req) = post_with_headers(headers).await;
            let err = res.expect_err("框架头自定义值必须 Err");
            let msg = err.to_string();
            assert!(msg.contains("framing header"), "错误须点名框架头: {msg}");
            assert!(msg.contains(&format!("{name:?}")), "错误须带字段名 {name:?}: {msg}");
            assert!(req.is_empty(), "框架头自定义值不得发出请求, 实得: {req}");
        }
    }

    /// 合法 header 原样上线（不裁剪、不改写、不加转义）。
    #[tokio::test]
    async fn valid_header_is_sent_verbatim() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("X-Sign".to_string(), "sha256=aGVsbG8=".to_string());
        let (res, req) = post_with_headers(headers).await;
        assert!(res.is_ok(), "合法 header 应发送成功: {:?}", res.err());
        assert!(req.contains("\r\nX-Sign: sha256=aGVsbG8=\r\n"), "实得: {req}");
    }

    /// 合法值按 Go `textproto.TrimString` 只裁首尾空格/制表符（中间原样）。
    #[test]
    fn header_value_trimmed_like_go_textproto() {
        assert_eq!(trim_header_value("  tok\t"), "tok");
        assert_eq!(trim_header_value("a b"), "a b");
        assert!(!has_invalid_header_value_byte("a\tb"), "HTAB 属合法值字符（Go 同判）");
    }

    /// 真实配置入口（`WebhookConfig.headers` → `WebhookNotifier::fire` → 旁路 POST）：
    /// 恶意 header 配置下服务端**一条连接都收不到**。
    #[tokio::test]
    async fn fire_with_malicious_header_config_never_connects() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut headers = std::collections::HashMap::new();
        headers.insert("X-Token".to_string(), "v\r\nX-Injected: 1".to_string());
        let n = WebhookNotifier::new(&WebhookConfig {
            url: format!("http://{addr}/hook"),
            deduplication: 0,
            headers,
        });
        assert!(n.fire(&RoutingData::new().with_target_domain("example.com"), "direct"));
        assert!(
            tokio::time::timeout(Duration::from_millis(300), listener.accept()).await.is_err(),
            "恶意 header 配置不得发出请求"
        );
    }

    // ── GH #304：Go http.Client 重定向策略 ──

    #[tokio::test]
    async fn redirect_matrix_rewrites_method_and_body_like_go() {
        let body = r#"{"email":"a@example.com"}"#;
        for (status, expect_method, expect_body) in [
            (301u16, "GET", false),
            (302, "GET", false),
            (303, "GET", false),
            (307, "POST", true),
            (308, "POST", true),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut first, _) = listener.accept().await.unwrap();
                let first_req = read_request(&mut first).await;
                let resp = format!(
                    "HTTP/1.1 {status} Redirect\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = first.write_all(resp.as_bytes()).await;
                drop(first);
                let (mut second, _) = listener.accept().await.unwrap();
                let second_req = read_request(&mut second).await;
                let _ = second
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                (first_req, second_req)
            });
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let headers = std::collections::HashMap::new();
            let res = post_until(deadline, &format!("http://{addr}/hook"), &headers, body).await;
            assert!(res.is_ok(), "status {status}: {res:?}");
            let (first_req, second_req) = server.await.unwrap();
            assert!(first_req.starts_with("POST /hook HTTP/1.1"), "status {status}: {first_req}");
            assert!(first_req.ends_with(body), "status {status}: {first_req}");
            assert!(
                second_req.starts_with(&format!("{expect_method} /next HTTP/1.1")),
                "status {status}: {second_req}"
            );
            if expect_body {
                assert!(second_req.ends_with(body), "status {status} 应保留 body: {second_req}");
            } else {
                assert!(!second_req.contains(body), "status {status} 应丢弃 body: {second_req}");
                assert!(
                    !second_req.to_ascii_lowercase().contains("content-length"),
                    "status {status} GET 不应带 Content-Length: {second_req}"
                );
            }
        }
    }

    #[tokio::test]
    async fn redirect_limit_matches_go() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let server = {
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let _ = read_request(&mut sock).await;
                    count.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: /again\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            })
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let err = post_until(
            deadline,
            &format!("http://{addr}/start"),
            &std::collections::HashMap::new(),
            "{}",
        )
        .await
        .expect_err("第 10 个响应仍要重定向必须报错");
        assert!(err.to_string().contains("stopped after 10 redirects"), "{err}");
        assert_eq!(count.load(Ordering::SeqCst), 10, "最多发送 10 个请求（Go via>=10 判据）");
        server.abort();
    }

    #[tokio::test]
    async fn redirect_chain_shares_one_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut first).await;
            let _ = first
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /slow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            drop(first);
            let (mut second, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut second).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let _ = second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        });
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_millis(300);
        let err = post_until(
            deadline,
            &format!("http://{addr}/start"),
            &std::collections::HashMap::new(),
            "{}",
        )
        .await
        .expect_err("总预算跨跳共享，第二跳必须超时");
        assert!(err.to_string().contains("timeout"), "{err}");
        assert!(start.elapsed() < Duration::from_millis(800), "elapsed={:?}", start.elapsed());
        server.abort();
    }

    #[tokio::test]
    async fn cross_host_redirect_strips_sensitive_headers() {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let first_req = read_request(&mut first).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2:{port}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = first.write_all(resp.as_bytes()).await;
            drop(first);
            let (mut second, _) = listener.accept().await.unwrap();
            let second_req = read_request(&mut second).await;
            let _ = second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            (first_req, second_req)
        });
        let mut headers = std::collections::HashMap::new();
        headers.insert("Authorization".to_string(), "Bearer secret".to_string());
        headers.insert("Cookie".to_string(), "sid=abc".to_string());
        headers.insert("Proxy-Authorization".to_string(), "Basic xyz".to_string());
        headers.insert("X-Custom".to_string(), "keep".to_string());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let url = format!("http://127.0.0.1:{port}/start");
        let res = post_until(deadline, &url, &headers, "{}").await;
        assert!(res.is_ok(), "{res:?}");
        let (first_req, second_req) = server.await.unwrap();
        assert!(first_req.contains("Authorization: Bearer secret"), "{first_req}");
        assert!(!second_req.contains("Authorization:"), "跨域必须剥离 Authorization: {second_req}");
        assert!(
            !second_req.contains("Proxy-Authorization:"),
            "跨域必须剥离 Proxy-Authorization: {second_req}"
        );
        assert!(!second_req.contains("Cookie:"), "跨域必须剥离 Cookie: {second_req}");
        assert!(second_req.contains("X-Custom: keep"), "非敏感头保留: {second_req}");
        assert!(
            second_req.contains(&format!("Referer: http://127.0.0.1:{port}/start")),
            "Go refererForURL 行为: {second_req}"
        );
    }

    #[tokio::test]
    async fn same_host_other_port_redirect_keeps_sensitive_headers() {
        let second_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_port = second_listener.local_addr().unwrap().port();
        let second = tokio::spawn(async move {
            let (mut sock, _) = second_listener.accept().await.unwrap();
            let req = read_request(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            req
        });
        let first_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_port = first_listener.local_addr().unwrap().port();
        let first = tokio::spawn(async move {
            let (mut sock, _) = first_listener.accept().await.unwrap();
            let _ = read_request(&mut sock).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{second_port}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        let mut headers = std::collections::HashMap::new();
        headers.insert("Authorization".to_string(), "Bearer secret".to_string());
        headers.insert("Cookie".to_string(), "sid=abc".to_string());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let res =
            post_until(deadline, &format!("http://127.0.0.1:{first_port}/start"), &headers, "{}")
                .await;
        assert!(res.is_ok(), "{res:?}");
        first.await.unwrap();
        let second_req = second.await.unwrap();
        assert!(second_req.contains("Authorization: Bearer secret"), "{second_req}");
        assert!(second_req.contains("Cookie: sid=abc"), "{second_req}");
    }

    #[test]
    fn sensitive_header_copy_policy_matches_go() {
        let initial = Url::parse("https://foo.com/a").unwrap();
        assert!(should_copy_header_on_redirect(
            &initial,
            &Url::parse("https://foo.com:8443/b").unwrap()
        ));
        assert!(should_copy_header_on_redirect(
            &initial,
            &Url::parse("https://sub.foo.com/b").unwrap()
        ));
        assert!(!should_copy_header_on_redirect(
            &initial,
            &Url::parse("https://bar.com/b").unwrap()
        ));
        assert!(!should_copy_header_on_redirect(
            &initial,
            &Url::parse("https://evilfoo.com/b").unwrap()
        ));
        let ip = Url::parse("http://127.0.0.1/a").unwrap();
        assert!(!should_copy_header_on_redirect(&ip, &Url::parse("http://127.0.0.2/a").unwrap()));
    }

    #[tokio::test]
    async fn non_redirect_4xx_remains_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut sock).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let err = post_until(
            deadline,
            &format!("http://{addr}/hook"),
            &std::collections::HashMap::new(),
            "{}",
        )
        .await
        .expect_err("404 必须 Err");
        assert!(err.to_string().contains("webhook returned status 404"), "{err}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn redirect_without_location_is_final_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let res = post_until(
            deadline,
            &format!("http://{addr}/hook"),
            &std::collections::HashMap::new(),
            "{}",
        )
        .await;
        assert!(res.is_ok(), "Go 无 Location 的 3xx 返回响应不报错: {res:?}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn redirect_to_unsupported_scheme_is_rejected() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut sock).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: ftp://example.com/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let err = post_until(
            deadline,
            &format!("http://{addr}/hook"),
            &std::collections::HashMap::new(),
            "{}",
        )
        .await
        .expect_err("非 http(s) 重定向必须显式拒绝");
        assert!(err.to_string().contains("unsupported redirect scheme"), "{err}");
        server.await.unwrap();
    }

    /// 公开入口 `fire` 端到端：307 重定向保留事件 body 并送达第二跳。
    #[tokio::test]
    async fn public_fire_follows_307_redirect_end_to_end() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut first).await;
            let _ = first
                .write_all(
                    b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            drop(first);
            let (mut second, _) = listener.accept().await.unwrap();
            let second_req = read_request(&mut second).await;
            let _ = second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            second_req
        });
        let notifier = WebhookNotifier::new(&cfg(&format!("http://{addr}/hook"), 0));
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(notifier.fire(&ctx, "direct"));
        let second_req = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("307 重定向后的第二跳应在预算内到达")
            .unwrap();
        assert!(second_req.starts_with("POST /next HTTP/1.1"), "{second_req}");
        assert!(second_req.contains("\"outboundTag\":\"direct\""), "{second_req}");
    }

    /// 公开入口 `fire` 端到端：循环重定向到 10 请求上限后停止，不再发第 11 个。
    #[tokio::test]
    async fn public_fire_stops_at_redirect_limit() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let server = {
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let _ = read_request(&mut sock).await;
                    count.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: /again\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            })
        };
        let notifier = WebhookNotifier::new(&cfg(&format!("http://{addr}/start"), 0));
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(notifier.fire(&ctx, "direct"));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while count.load(Ordering::SeqCst) < 10 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count.load(Ordering::SeqCst), 10, "公开 fire 应停在 10 请求上限");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(count.load(Ordering::SeqCst), 10, "超限后不得发出第 11 个请求");
        server.abort();
    }

    // ── GH #94：close 关闭接纳并等待在途 POST ──

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_waits_for_in_flight_post() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let server = {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = read_request(&mut sock).await;
                started.notify_one();
                release.notified().await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            })
        };
        let notifier = Arc::new(WebhookNotifier::new(&cfg(&format!("http://{addr}/hook"), 0)));
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(notifier.fire(&ctx, "direct"));
        started.notified().await;

        let entered = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let close_task = {
            let notifier = Arc::clone(&notifier);
            let entered = Arc::clone(&entered);
            let closed = Arc::clone(&closed);
            tokio::spawn(async move {
                entered.store(true, Ordering::SeqCst);
                notifier.close();
                closed.store(true, Ordering::SeqCst);
            })
        };
        while !entered.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !closed.load(Ordering::SeqCst),
            "close 在在途 POST 完成前返回了（未 await 已接纳任务）"
        );
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), close_task)
            .await
            .expect("close 应在在途 POST 完成后返回")
            .unwrap();
        server.await.unwrap();
        assert!(!notifier.fire(&ctx, "after-close"), "close 后 fire 必须被拒");
    }

    // ── GH #345：Linux/Android 抽象 socket 解析 ──

    #[test]
    fn linux_abstract_socket_resolution_matches_go() {
        assert_eq!(linux_abstract_socket_name("/tmp/web.sock"), None);
        assert_eq!(linux_abstract_socket_name("@name"), Some(Ok(b"name".to_vec())));

        let padded = linux_abstract_socket_name("@@name").unwrap().unwrap();
        assert_eq!(padded.len(), UNIX_ABSTRACT_NAME_MAX, "双 @ 必须补零到 sun_path 全长");
        assert_eq!(&padded[..4], b"name");
        assert!(padded[4..].iter().all(|&b| b == 0));

        let max_single = format!("@{}", "a".repeat(UNIX_ABSTRACT_NAME_MAX));
        assert_eq!(
            linux_abstract_socket_name(&max_single).unwrap().unwrap().len(),
            UNIX_ABSTRACT_NAME_MAX
        );
        let too_long_single = format!("@{}", "a".repeat(UNIX_ABSTRACT_NAME_MAX + 1));
        assert!(linux_abstract_socket_name(&too_long_single).is_some_and(|r| r.is_err()));
        let too_long_padded = format!("@@{}", "a".repeat(UNIX_ABSTRACT_NAME_MAX + 1));
        assert!(linux_abstract_socket_name(&too_long_padded).is_some_and(|r| r.is_err()));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn abstract_unix_socket_targets_connect_like_go() {
        let unique = format!(
            "xray-webhook-test-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        );
        for double_at in [false, true] {
            let address_name = if double_at {
                let mut padded = vec![0u8; UNIX_ABSTRACT_NAME_MAX];
                padded[..unique.len()].copy_from_slice(unique.as_bytes());
                padded
            } else {
                unique.as_bytes().to_vec()
            };
            let bind_addr = StdUnixSocketAddr::from_abstract_name(&address_name).unwrap();
            let listener = std::os::unix::net::UnixListener::bind_addr(&bind_addr).unwrap();
            let server = std::thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let mut req = [0u8; 1024];
                let n = std::io::Read::read(&mut sock, &mut req).unwrap();
                let req = String::from_utf8_lossy(&req[..n]).to_string();
                let _ = std::io::Write::write_all(
                    &mut sock,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                req
            });
            let url =
                if double_at { format!("@@{unique}:/hook") } else { format!("@{unique}:/hook") };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let res = post_until(deadline, &url, &std::collections::HashMap::new(), "{}").await;
            let req = server.join().unwrap();
            assert!(res.is_ok(), "{url}: {res:?}");
            assert!(req.starts_with("POST /hook HTTP/1.1"), "{req}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn filesystem_unix_socket_target_still_connects() {
        let path = std::env::temp_dir().join(format!(
            "xray-webhook-fs-{}-{}.sock",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let n = std::io::Read::read(&mut sock, &mut req).unwrap();
            let req = String::from_utf8_lossy(&req[..n]).to_string();
            let _ = std::io::Write::write_all(
                &mut sock,
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            req
        });
        let url = format!("{}:/hook", path.display());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let res = post_until(deadline, &url, &std::collections::HashMap::new(), "{}").await;
        let req = server.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(res.is_ok(), "{url}: {res:?}");
        assert!(req.starts_with("POST /hook HTTP/1.1"), "{req}");
    }
}
