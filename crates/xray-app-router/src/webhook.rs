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
//!   - `@abstract-name` / `@@padded`     → 同上（Linux/Android 抽象命名空间）
//! - 事件构造、去重逻辑独立可测

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use parking_lot::Mutex;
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
/// 4 个字段在 Rust 侧无来源（Go 从 `routing_session.Context` 的 Inbound/Outbound
/// 载荷填充）——[`RoutingContext`] 不承载
/// user level / inbound name / originalTarget / routeTarget ⇒ 恒 `null`。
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
            level: None,
            protocol: Some(ctx.get_protocol().to_string()),
            network: Some(ctx.get_network().as_str().to_string()),
            source: ctx
                .get_source_ips()
                .first()
                .map(|ip| join_host_port(&ip.to_string(), ctx.get_source_port().value())),
            destination,
            original_target: None,
            route_target: None,
            inbound_tag: Some(ctx.get_inbound_tag().to_string()),
            inbound_name: None,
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
    closed: Mutex<bool>,
    /// 713x6：去重窗口时间源；生产 `SystemClock`，测试可注入 `MockClock`。
    clock: Arc<dyn Clock>,
}

struct Seen {
    keys: HashSet<String>,
    /// 记录首见时刻，用于窗口过期清理。
    timestamps: Vec<(String, Instant)>,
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
            closed: Mutex::new(false),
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
        if *self.closed.lock() {
            return false;
        }
        let event = WebhookEvent::from_context(ctx, outbound_tag, self.clock.now_system());
        if self.is_duplicate(event.email.as_deref().unwrap_or_default()) {
            return false;
        }
        self.spawn_post(event);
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
    fn spawn_post(&self, event: WebhookEvent) {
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
            handle.spawn(async move {
                if let Err(e) = post_url(start, &url, &headers, &body).await {
                    tracing::warn!(target: "xray_router::webhook", url = %url, error = %e, "webhook post failed");
                }
            });
            return;
        }
        // ② 豁免类（CLAUDE.md §3.5.6）：webhook POST 必须活得比调用方久
        // （fire-and-forget I/O，Go 同样是裸 goroutine），且**无 tokio runtime 的
        // 同步调用方**只能借 OS 线程起临时 runtime。
        #[allow(
            clippy::disallowed_methods,
            reason = "webhook POST 属豁免类任务（须活得比调用方久）；无 runtime 的同步调用方只能走 OS 线程兜底"
        )]
        std::thread::spawn(move || {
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
    }

    /// 关闭。后续 fire 返回 false。
    pub fn close(&self) {
        *self.closed.lock() = true;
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

/// [`post_url`] 主体：全部 I/O 受 `deadline` 这一个预算约束。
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

    let request = match &target {
        WebhookTarget::Http { host, path, .. } => build_request(host, "http", path, body, headers)?,
        WebhookTarget::Https { host, path, .. } => {
            build_request(host, "https", path, body, headers)?
        },
        WebhookTarget::UnixSocket { http_path, .. } => {
            build_request("localhost", "http", http_path, body, headers)?
        },
    };

    // 连接 + 写 + 读 + 解析响应
    let status = match target {
        WebhookTarget::Http { host, port, .. } => {
            let mut s = tcp_connect(&host, port, deadline).await?;
            http_handshake(&mut s, request.as_bytes(), deadline).await?
        },
        WebhookTarget::Https { host, port, .. } => {
            let s = tcp_connect(&host, port, deadline).await?;
            let connector = tls_connector()?;
            let server_name = ServerName::try_from(host.clone())
                .map_err(|e| RouterError::Webhook(format!("invalid tls server name: {e}")))?;
            let mut tls = tokio::time::timeout_at(deadline, connector.connect(server_name, s))
                .await
                .map_err(|_| RouterError::Webhook("tls handshake timeout".to_string()))?
                .map_err(|e| RouterError::Webhook(format!("tls handshake failed: {e}")))?;
            http_handshake(&mut tls, request.as_bytes(), deadline).await?
        },
        #[cfg(unix)]
        WebhookTarget::UnixSocket { socket_path, .. } => {
            let mut s = tokio::time::timeout_at(deadline, UnixStream::connect(&socket_path))
                .await
                .map_err(|_| RouterError::Webhook("unix connect timeout".to_string()))?
                .map_err(|e| RouterError::Webhook(format!("unix connect failed: {e}")))?;
            http_handshake(&mut s, request.as_bytes(), deadline).await?
        },
        #[cfg(not(unix))]
        WebhookTarget::UnixSocket { .. } => {
            return Err(RouterError::Webhook(
                "unix socket webhook is not supported on this platform".to_string(),
            ));
        },
    };

    if (200..300).contains(&status) {
        tracing::debug!(target: "xray_router::webhook", url = %url, status = status, "webhook post ok");
        Ok(())
    } else {
        Err(RouterError::Webhook(format!("webhook returned status {status}")))
    }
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
    let (host, port) = match host_port.rfind(':') {
        Some(i) => {
            let port: u16 = host_port[i + 1..].parse().map_err(|e| format!("invalid port: {e}"))?;
            (&host_port[..i], port)
        },
        None => (host_port, default_port),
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

/// 构造 HTTP/1.1 POST 报文（含 `Host` / `Content-Type` / `Content-Length` / 自定义 headers）。
///
/// 自定义 header 按 Go `net/http` 客户端的发送前置校验（GH #297）：
/// `Transport.roundTrip` → `validateHeaders` 对名跑 `ValidHeaderFieldName`、值跑
/// `ValidHeaderFieldValue`，非法即报错且一个字节都不发；`Header.writeSubset` 自身
/// 反而静默丢名、把 CRLF 换成空格，照抄它就留了 `"{k}: {v}\r\n"` 的头注入口。
/// 本仓等价：名必须是 RFC 7230 `tchar` token、值不得含控制符（CR/LF 是注入形态），
/// 否则整请求拒发并 Err 带字段名；合法值的裁剪语义见 `trim_header_value`。
fn build_request(
    host: &str,
    scheme: &str,
    path: &str,
    body: &str,
    headers: &std::collections::HashMap<String, String>,
) -> Result<String, RouterError> {
    let mut s = format!("POST {path} HTTP/1.1\r\n");
    s.push_str(&format!("Host: {host}\r\n"));
    if scheme == "https" {
        // 默认 HTTPS 端口可省去；显式非 443 仍拼 `:port` 以兼容反代
        // （Host 头中包含端口是允许的，参见 RFC 7230 §5.4）。
        // 这里为简化拼接 `host` 本身（含显式端口情形由 caller 提供）。
    }
    s.push_str("Content-Type: application/json\r\n");
    s.push_str(&format!("Content-Length: {}\r\n", body.len()));
    s.push_str("Connection: close\r\n");
    for (k, v) in headers {
        if !is_token_header_name(k) {
            return Err(RouterError::Webhook(format!(
                "invalid webhook header name {k:?}: must be an RFC 7230 token"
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
    s.push_str(body);
    Ok(s)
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
    let addr = format!("{host}:{port}");
    tokio::time::timeout_at(deadline, TcpStream::connect(&addr))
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

/// 对 plaintext stream 发 POST + 读到响应头结束（`CRLFCRLF`），解析状态码。
///
/// 响应可能分片到达：状态行跨两次 `read` 时，只解析首片会把 `HTTP/1.1 20`
/// 读成状态码 20（GH #293）。这里累积到空行才解析，头块之后的响应体余量
/// 直接丢弃（只需状态码，连接随请求结束关闭）。
async fn http_handshake<S>(
    stream: &mut S,
    body: &[u8],
    deadline: tokio::time::Instant,
) -> Result<u16, RouterError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout_at(deadline, stream.write_all(body))
        .await
        .map_err(|_| RouterError::Webhook("write timeout".to_string()))?
        .map_err(|e| RouterError::Webhook(format!("write failed: {e}")))?;

    let mut head = Vec::with_capacity(512);
    loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            return parse_http_status(&String::from_utf8_lossy(&head[..pos + 4]))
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

    use super::*;
    use crate::context::RoutingData;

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
        let status = http_handshake(&mut client, b"x", deadline).await;
        responder.await.unwrap();
        assert_eq!(status.unwrap(), 200, "分片响应应解析出 200");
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
}
