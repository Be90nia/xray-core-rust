//! # Browser dialer
//!
//! Optional transport service corresponding to Go
//! `transport/internet/browser_dialer/dialer.go` + `dialer.html`.
//!
//! The service owns one HTTP listener routing `/` (embedded page) and
//! `/websocket` (exact path + exact single `token` query parameter), a bounded
//! FIFO pool (capacity 256) of browser WebSocket connections, and a waiter
//! queue with per-dial deadlines. Reload rotates token/page/pool state and
//! retires old connections; close stops listener admission, closes browser
//! sessions, wakes waiters and joins listener/generation tasks.
//!
//! Scope ownership follows the repository model: each listener has an
//! [`ArmScope`]; accepted HTTP/WebSocket upgrade handlers run on the owning
//! generation's [`ArmScope`]; each accepted browser WebSocket is a
//! [`ConnScope`] child with one joined lifetime task whose drop guard closes
//! the duplicated TCP handle.
//!
//! Differences from the deleted transport helper (GH #436):
//! - real HTTP/WebSocket listener lifecycle (`start`/`reload`/`close`);
//! - bounded queue (256) that waits for a browser instead of returning immediately when empty, with
//!   deadline/cancellation-safe waiters;
//! - structural path/query/token validation (rejects lookalikes, substrings and duplicate `token`
//!   parameters);
//! - 4-second Go-compatible WebSocket handshake deadline;
//! - stale browser write failure retires that connection by id and retries the next eligible
//!   candidate within a bounded attempt budget;
//! - explicit WebSocket close on task completion/failure.

use std::{
    collections::HashMap,
    io,
    net::{Shutdown, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use async_channel::{Receiver, Sender};
use base64::Engine;
use futures_util::{Sink, Stream};
use parking_lot::{Mutex, RwLock};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};
use xray_frame::scope::{ArmScope, ConnScope};

use crate::accept_policy;

const DIALER_HTML_TEMPLATE: &str = include_str!("browser_dialer.html");

/// Go `upgrader.HandshakeTimeout` (4s): read + WebSocket upgrade deadline.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);

/// Go channel capacity for pooled browser WebSockets (`make(chan *Conn, 256)`).
pub const POOL_CAPACITY: usize = 256;

/// Default per-waiter deadline for [`BrowserDialer::dial_ws`] family.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Bounded stale-connection retry budget before a dial gives up.
const MAX_STALE_RETRIES: usize = 16;

/// Maximum accepted HTTP request head size.
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Deadline for joining listener/generation tasks on reload/close.
const LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Best-effort WebSocket close-frame write deadline.
const CLOSE_TIMEOUT: Duration = Duration::from_millis(200);

/// Per-session scope shutdown join budget.
const SESSION_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

// shortcut: pooled browser sessions have no idle timeout (Go parity); add a resettable idle
// timer if idle browsers must be reaped without dial pressure.

/// Configuration for a [`BrowserDialer`] service.
#[derive(Debug, Clone, Default)]
pub struct BrowserDialerConfig {
    /// Address to bind. `None` keeps the service inactive (Go: empty
    /// `BrowserDialerAddress` ⇒ `HasBrowserDialer() == false`).
    pub listen: Option<SocketAddr>,
}

/// Errors returned by the browser dialer service.
#[derive(Debug, thiserror::Error)]
pub enum BrowserDialerError {
    /// No active listener/generation (`listen` was `None`).
    #[error("browser dialer is not active")]
    NotActive,
    /// Service or generation has been closed/retired.
    #[error("browser dialer is closed")]
    Closed,
    /// `start` called on an already started dialer.
    #[error("browser dialer already started")]
    AlreadyStarted,
    /// Empty-pool wait or lifecycle join exceeded its deadline.
    #[error("browser dialer deadline exceeded")]
    Timeout,
    /// No eligible browser connection after exhausting the stale retry budget.
    #[error("no available browser connection")]
    NoConnection,
    /// Browser connection failed (closed/stream ended/protocol error).
    #[error("browser connection failed: {0}")]
    ConnectionFailed(String),
    /// Browser returned a non-`ok` task response.
    #[error("browser task rejected: {0}")]
    TaskRejected(String),
    /// WebSocket protocol error.
    #[error("websocket error: {0}")]
    WsError(#[source] Box<tokio_tungstenite::tungstenite::Error>),
    /// Task JSON serialization error.
    #[error("json error: {0}")]
    JsonError(#[from] serde_json::Error),
    /// TCP listener/socket error.
    #[error("io error: {0}")]
    IoError(#[from] io::Error),
    /// Managed scope admission rejected the task.
    #[error("task admission rejected: {0}")]
    Admission(String),
}

impl From<tokio_tungstenite::tungstenite::Error> for BrowserDialerError {
    fn from(err: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::WsError(Box::new(err))
    }
}

// ── Task payloads (Go `task`, `webSocketExtra`, `httpExtra`) ────────────────

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BrowserTask {
    method: String,
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    extra: Option<serde_json::Value>,
    stream_response: bool,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct WsExtra {
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpExtra {
    #[serde(skip_serializing_if = "Option::is_none")]
    referrer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headers: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cookies: Option<HashMap<String, String>>,
}

fn http_extra(
    headers: &HashMap<String, String>,
    cookies: &HashMap<String, String>,
) -> Option<HttpExtra> {
    // Go `httpExtraFromHeadersAndCookies`: returns nil when headers is empty.
    if headers.is_empty() {
        return None;
    }
    let mut headers = headers.clone();
    let referrer = headers.remove("Referer");
    let headers = if headers.is_empty() { None } else { Some(headers) };
    let cookies = if cookies.is_empty() { None } else { Some(cookies.clone()) };
    Some(HttpExtra { referrer, headers, cookies })
}

fn build_ws_task(uri: &str, ed: &[u8]) -> BrowserTask {
    let protocol = if ed.is_empty() {
        None
    } else {
        Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ed))
    };
    BrowserTask {
        method: "WS".to_string(),
        url: uri.to_string(),
        extra: Some(serde_json::json!(WsExtra { protocol })),
        stream_response: true,
    }
}

fn build_http_task(
    method: &str,
    uri: &str,
    headers: &HashMap<String, String>,
    cookies: &HashMap<String, String>,
    stream_response: bool,
) -> Result<BrowserTask, BrowserDialerError> {
    let extra = match http_extra(headers, cookies) {
        Some(extra) => Some(serde_json::to_value(extra)?),
        None => None,
    };
    Ok(BrowserTask { method: method.to_string(), url: uri.to_string(), extra, stream_response })
}

/// Lightweight diagnostics snapshot for acceptance/cleanup assertions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BrowserDialerStats {
    /// Active generation id (0 when inactive/closed).
    pub generation: u64,
    /// Active listener address, if any.
    pub listener_addr: Option<SocketAddr>,
    /// Accepted browser WebSocket sessions still registered (pooled + leased).
    pub active_sessions: usize,
    /// Browser WebSockets waiting in the bounded FIFO queue.
    pub pooled_connections: usize,
    /// Dial waiters currently blocked for a browser connection.
    pub waiters: usize,
    /// Listener accept-loop tasks in flight.
    pub listener_tasks: usize,
    /// Generation handler tasks in flight.
    pub generation_tasks: usize,
    /// Service has been closed.
    pub closed: bool,
}

// ── Prefixed stream (replay already-read HTTP head into tungstenite) ────────

#[derive(Debug)]
struct PrefixedStream {
    prefix: io::Cursor<Vec<u8>>,
    inner: TcpStream,
}

impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self { prefix: io::Cursor::new(prefix), inner }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let prefix_len = self.prefix.get_ref().len();
        if pos < prefix_len {
            let n = (prefix_len - pos).min(buf.remaining());
            if n > 0 {
                buf.put_slice(&self.prefix.get_ref()[pos..pos + n]);
                self.prefix.set_position((pos + n) as u64);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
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

type ServerWs = WebSocketStream<PrefixedStream>;

// ── Structural HTTP / query validation ─────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetDecision {
    Page,
    WebSocket,
    Reject { status: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenCheck {
    Valid,
    Invalid,
    Ambiguous,
    Malformed,
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            },
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_val(bytes[i + 1])?;
                let lo = hex_val(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            },
            byte => {
                out.push(byte);
                i += 1;
            },
        }
    }
    String::from_utf8(out).ok()
}

fn parse_query(query: &str) -> Option<Vec<(String, String)>> {
    if query.is_empty() {
        return Some(Vec::new());
    }
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        if part.contains(';') {
            return None;
        }
        let (raw_key, raw_value) = match part.split_once('=') {
            Some((key, value)) => (key, value),
            None => (part, ""),
        };
        pairs.push((percent_decode(raw_key)?, percent_decode(raw_value)?));
    }
    Some(pairs)
}

fn validate_token(query: &str, expected_token: &str) -> TokenCheck {
    let pairs = match parse_query(query) {
        Some(pairs) => pairs,
        None => return TokenCheck::Malformed,
    };
    let mut seen: Option<String> = None;
    for (key, value) in pairs {
        if key == "token" {
            if seen.is_some() {
                return TokenCheck::Ambiguous;
            }
            seen = Some(value);
        }
    }
    match seen {
        Some(value) if value == expected_token => TokenCheck::Valid,
        Some(_) | None => TokenCheck::Invalid,
    }
}

fn decide_target(target: &str, expected_token: &str) -> TargetDecision {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    if path == "/websocket" {
        match validate_token(query.unwrap_or(""), expected_token) {
            TokenCheck::Valid => TargetDecision::WebSocket,
            TokenCheck::Malformed => TargetDecision::Reject { status: 400 },
            TokenCheck::Invalid | TokenCheck::Ambiguous => TargetDecision::Reject { status: 403 },
        }
    } else if path == "/" {
        TargetDecision::Page
    } else {
        TargetDecision::Reject { status: 404 }
    }
}

fn parse_request_line(head: &[u8]) -> Option<(&str, &str)> {
    let text = std::str::from_utf8(head).ok()?;
    let line = text.split("\r\n").next()?;
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || method.is_empty()
        || target.is_empty()
        || !target.starts_with('/')
        || !version.starts_with("HTTP/1.")
    {
        return None;
    }
    Some((method, target))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n").map(|pos| pos + 4)
}

enum HeadError {
    Io,
    TooLarge,
    Closed,
}

async fn read_http_head(stream: &mut TcpStream) -> Result<Vec<u8>, HeadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(end) = find_header_end(&buf) {
            buf.truncate(end);
            return Ok(buf);
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(HeadError::TooLarge);
        }
        let n = stream.read(&mut tmp).await.map_err(|_| HeadError::Io)?;
        if n == 0 {
            return Err(HeadError::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HeadError::TooLarge);
        }
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &str,
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    head.push_str(extra_headers);
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

fn status_text(status: u16) -> (&'static str, &'static str) {
    match status {
        400 => ("Bad Request", "bad request"),
        403 => ("Forbidden", "forbidden"),
        404 => ("Not Found", "not found"),
        405 => ("Method Not Allowed", "method not allowed"),
        431 => ("Request Header Fields Too Large", "request header too large"),
        503 => ("Service Unavailable", "browser dialer closed"),
        _ => ("Error", "error"),
    }
}

async fn write_status(stream: &mut TcpStream, status: u16) {
    let (reason, body) = status_text(status);
    let _ = write_http_response(
        stream,
        status,
        reason,
        "text/plain; charset=utf-8",
        body.as_bytes(),
        "",
    )
    .await;
}

// ── Session registry / close guard / waiter tracker ─────────────────────────

struct SessionRegistry {
    inner: Mutex<RegistryInner>,
}

struct RegistryInner {
    next_id: u64,
    closed: bool,
    sessions: HashMap<u64, Arc<ConnScope>>,
}

impl SessionRegistry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(RegistryInner {
                next_id: 1,
                closed: false,
                sessions: HashMap::new(),
            }),
        })
    }

    fn insert(&self, scope: Arc<ConnScope>) -> Option<u64> {
        let mut inner = self.inner.lock();
        if inner.closed {
            return None;
        }
        let id = inner.next_id;
        inner.next_id = inner.next_id.wrapping_add(1);
        inner.sessions.insert(id, scope);
        Some(id)
    }

    /// Retire one session by identity (no-op if already removed/closed).
    fn remove(&self, id: u64) {
        let removed = self.inner.lock().sessions.remove(&id);
        if let Some(scope) = removed {
            scope.cancel();
        }
    }

    fn len(&self) -> usize {
        self.inner.lock().sessions.len()
    }

    /// Seal the registry and join every per-session scope/task.
    async fn close_all(&self) {
        let scopes: Vec<Arc<ConnScope>> = {
            let mut inner = self.inner.lock();
            inner.closed = true;
            inner.sessions.drain().map(|(_, scope)| scope).collect()
        };
        for scope in &scopes {
            scope.cancel();
        }
        for scope in scopes {
            let _ = tokio::time::timeout(SESSION_SHUTDOWN_TIMEOUT, scope.shutdown()).await;
        }
    }
}

/// Closes the duplicated TCP handle when the owning session guard drops.
struct CloseOnDrop(std::net::TcpStream);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

struct WaiterTracker {
    count: AtomicUsize,
    zero: tokio::sync::Notify,
}

struct WaiterGuard {
    tracker: Arc<WaiterTracker>,
}

impl WaiterTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self { count: AtomicUsize::new(0), zero: tokio::sync::Notify::new() })
    }

    fn enter(self: &Arc<Self>) -> WaiterGuard {
        self.count.fetch_add(1, Ordering::AcqRel);
        WaiterGuard { tracker: Arc::clone(self) }
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    async fn wait_zero(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, async {
            loop {
                let notified = self.zero.notified();
                if self.count.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await;
    }
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if self.tracker.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.zero.notify_waiters();
        }
    }
}

// ── Generation / listener / service state ───────────────────────────────────

struct PooledConn {
    id: u64,
    ws: ServerWs,
}

struct GenData {
    id: u64,
    token: String,
    html: String,
    pool_tx: Sender<PooledConn>,
    pool_rx: Receiver<PooledConn>,
    sessions: Arc<SessionRegistry>,
    waiters: Arc<WaiterTracker>,
    closed: AtomicBool,
}

impl GenData {
    fn new(id: u64) -> Arc<Self> {
        let token = uuid::Uuid::new_v4().to_string();
        let html = DIALER_HTML_TEMPLATE.replace("csrfToken", &token);
        let (pool_tx, pool_rx) = async_channel::bounded(POOL_CAPACITY);
        Arc::new(Self {
            id,
            token,
            html,
            pool_tx,
            pool_rx,
            sessions: SessionRegistry::new(),
            waiters: WaiterTracker::new(),
            closed: AtomicBool::new(false),
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

struct Generation {
    data: Arc<GenData>,
    scope: Arc<ArmScope>,
}

impl Generation {
    fn new(inner_id: u64) -> Arc<Self> {
        Arc::new(Self {
            data: GenData::new(inner_id),
            scope: ArmScope::new_labelled("browser-dialer"),
        })
    }

    async fn close_and_join(&self, timeout: Duration) -> Result<(), BrowserDialerError> {
        self.data.closed.store(true, Ordering::Release);
        self.data.pool_tx.close();
        self.scope.cancel();

        // Seal the session registry, cancel every per-WS scope (cascaded by
        // parent cancel too) and join their lifetime tasks / close sockets.
        self.data.sessions.close_all().await;

        // Drop any queued (never-leased) connections after sealing.
        while let Ok(conn) = self.data.pool_rx.try_recv() {
            drop(conn);
        }

        // Wait for external waiter futures to observe pool closure so the
        // caller's "waiters == 0 after close/reload" invariant holds.
        self.data.waiters.wait_zero(SESSION_SHUTDOWN_TIMEOUT).await;

        let report = self.scope.shutdown_timeout(timeout).await;
        for msg in &report.panicked {
            crate::LOG.error(format!("browser dialer task panicked: {msg}"));
        }
        if report.timed_out > 0 || report.still_running > 0 {
            return Err(BrowserDialerError::Timeout);
        }
        Ok(())
    }
}

struct Listener {
    addr: SocketAddr,
    scope: Arc<ArmScope>,
}

struct State {
    current: Option<Arc<Generation>>,
    listener: Option<Listener>,
    closed: bool,
}

struct DialerInner {
    state: RwLock<State>,
    lifecycle: tokio::sync::Mutex<()>,
    next_gen: AtomicU64,
}

impl DialerInner {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(State { current: None, listener: None, closed: false }),
            lifecycle: tokio::sync::Mutex::new(()),
            next_gen: AtomicU64::new(1),
        })
    }

    fn next_generation_id(&self) -> u64 {
        self.next_gen.fetch_add(1, Ordering::Relaxed)
    }

    fn snapshot_generation(&self) -> Option<Arc<Generation>> {
        self.state.read().current.clone()
    }
}

/// Browser dialer service handle (cloneable, instance-owned; no process-global
/// token/pool state).
#[derive(Clone)]
pub struct BrowserDialer {
    inner: Arc<DialerInner>,
}

impl BrowserDialer {
    /// Bind the HTTP listener (unless `config.listen` is `None`) and start the
    /// accept loop. The listener is reported active only after the listener,
    /// page/token state, `/websocket` route and pool are all committed.
    pub async fn start(config: BrowserDialerConfig) -> Result<Self, BrowserDialerError> {
        let inner = DialerInner::new();
        let _lifecycle = inner.lifecycle.lock().await;
        let bound = match config.listen {
            Some(addr) => {
                let listener = crate::system_listener::bind_tcp_listener(
                    addr,
                    crate::system_listener::effective_listen_backlog(),
                )
                .await?;
                let local = listener.local_addr()?;
                Some((listener, local))
            },
            None => None,
        };

        let mut state = inner.state.write();
        if state.closed {
            return Err(BrowserDialerError::Closed);
        }
        if state.current.is_some() || state.listener.is_some() {
            return Err(BrowserDialerError::AlreadyStarted);
        }
        if let Some((listener, local)) = bound {
            let generation = Generation::new(inner.next_generation_id());
            let scope = Arc::new(ArmScope::new_labelled("browser-dialer-listener"));
            state.current = Some(generation);
            state.listener = Some(Listener { addr: local, scope: Arc::clone(&scope) });
            if let Err(err) = spawn_accept_loop(&scope, Arc::downgrade(&inner), listener) {
                state.current = None;
                state.listener = None;
                drop(state);
                drop(_lifecycle);
                return Err(err);
            }
        }
        drop(state);
        drop(_lifecycle);
        Ok(Self { inner })
    }

    /// Active listener local address (actual bound port for `:0`).
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.state.read().listener.as_ref().map(|listener| listener.addr)
    }

    /// Current CSRF token snapshot.
    #[must_use]
    pub fn csrf_token(&self) -> Option<String> {
        self.inner.state.read().current.as_ref().map(|generation| generation.data.token.clone())
    }

    /// Current rendered HTML page snapshot (token substituted).
    #[must_use]
    pub fn html_page(&self) -> Option<String> {
        self.inner.state.read().current.as_ref().map(|generation| generation.data.html.clone())
    }

    /// Whether the service currently has an active listener/generation.
    #[must_use]
    pub fn is_active(&self) -> bool {
        let st = self.inner.state.read();
        !st.closed
            && st.listener.is_some()
            && st.current.as_ref().is_some_and(|generation| !generation.data.is_closed())
    }

    /// Diagnostics snapshot (used by lifecycle/cleanup acceptance tests).
    #[must_use]
    pub fn stats(&self) -> BrowserDialerStats {
        let st = self.inner.state.read();
        if st.closed {
            return BrowserDialerStats { closed: true, ..BrowserDialerStats::default() };
        }
        let listener_addr = st.listener.as_ref().map(|listener| listener.addr);
        let listener_tasks = st.listener.as_ref().map_or(0, |listener| listener.scope.in_flight());
        let Some(generation) = st.current.as_ref() else {
            return BrowserDialerStats {
                listener_addr,
                listener_tasks,
                ..BrowserDialerStats::default()
            };
        };
        BrowserDialerStats {
            generation: generation.data.id,
            listener_addr,
            active_sessions: generation.data.sessions.len(),
            pooled_connections: generation.data.pool_rx.len(),
            waiters: generation.data.waiters.count(),
            listener_tasks,
            generation_tasks: generation.scope.in_flight(),
            closed: generation.data.is_closed(),
        }
    }

    /// Rotate token/page/pool state transactionally. When the listen address
    /// is unchanged the listener stays bound and only state rotates; when it
    /// changes the new listener is bound before the swap and the old listener
    /// is closed/joined after it. Old browser sessions and waiters are closed
    /// and joined before `reload` returns.
    pub async fn reload(&self, config: BrowserDialerConfig) -> Result<(), BrowserDialerError> {
        let _lifecycle = self.inner.lifecycle.lock().await;
        if self.inner.state.read().closed {
            return Err(BrowserDialerError::Closed);
        }

        // Inactive target (Go: addr == "" ⇒ no server/conns).
        let Some(addr) = config.listen else {
            let (old_current, old_listener) = {
                let mut st = self.inner.state.write();
                (st.current.take(), st.listener.take())
            };
            if let Some(listener) = &old_listener {
                listener.scope.cancel();
            }
            let mut first_err = None;
            if let Some(generation) = old_current {
                if let Err(err) = generation.close_and_join(LIFECYCLE_TIMEOUT).await {
                    first_err = Some(err);
                }
            }
            if let Some(listener) = old_listener {
                if let Err(err) = stop_listener(listener, LIFECYCLE_TIMEOUT).await {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
            return match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            };
        };

        let same_listener = {
            let st = self.inner.state.read();
            matches!(st.listener.as_ref(), Some(listener) if listener.addr == addr)
        };

        if same_listener {
            let new_gen = Generation::new(self.inner.next_generation_id());
            let old_current = self.inner.state.write().current.replace(new_gen);
            if let Some(generation) = old_current {
                generation.close_and_join(LIFECYCLE_TIMEOUT).await?;
            }
            return Ok(());
        }

        // Bind the new listener before touching live state (transactional on
        // bind failure: old listener/generation stays untouched).
        let new_tcp = crate::system_listener::bind_tcp_listener(
            addr,
            crate::system_listener::effective_listen_backlog(),
        )
        .await?;
        let local_addr = new_tcp.local_addr()?;
        let new_gen = Generation::new(self.inner.next_generation_id());
        let new_scope = Arc::new(ArmScope::new_labelled("browser-dialer-listener"));
        let new_listener = Listener { addr: local_addr, scope: Arc::clone(&new_scope) };

        let (old_current, old_listener) = {
            let mut st = self.inner.state.write();
            let old_current = st.current.replace(new_gen);
            let old_listener = st.listener.replace(new_listener);
            (old_current, old_listener)
        };

        if let Err(err) = spawn_accept_loop(&new_scope, Arc::downgrade(&self.inner), new_tcp) {
            // Restore old state; new listener/generation are dropped.
            let (new_gen_to_drop, new_listener_to_drop) = {
                let mut st = self.inner.state.write();
                let new_gen = st.current.take();
                let new_listener = st.listener.take();
                st.current = old_current.clone();
                st.listener = old_listener;
                (new_gen, new_listener)
            };
            drop(new_gen_to_drop);
            drop(new_listener_to_drop);
            new_scope.cancel();
            let _ = new_scope.shutdown_timeout(LIFECYCLE_TIMEOUT).await;
            return Err(err);
        }

        if let Some(listener) = &old_listener {
            listener.scope.cancel();
        }
        let mut first_err = None;
        if let Some(generation) = old_current {
            if let Err(err) = generation.close_and_join(LIFECYCLE_TIMEOUT).await {
                first_err = Some(err);
            }
        }
        if let Some(listener) = old_listener {
            if let Err(err) = stop_listener(listener, LIFECYCLE_TIMEOUT).await {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Close admission/listener, wake waiters, cancel/close browser sessions
    /// and join all listener/generation/session tasks. Idempotent.
    pub async fn close(&self) -> Result<(), BrowserDialerError> {
        let _lifecycle = self.inner.lifecycle.lock().await;
        let (old_current, old_listener) = {
            let mut st = self.inner.state.write();
            let already_closed = st.closed;
            st.closed = true;
            if already_closed { (None, None) } else { (st.current.take(), st.listener.take()) }
        };
        if let Some(listener) = &old_listener {
            listener.scope.cancel();
        }
        let mut first_err = None;
        if let Some(generation) = old_current {
            if let Err(err) = generation.close_and_join(LIFECYCLE_TIMEOUT).await {
                first_err = Some(err);
            }
        }
        if let Some(listener) = old_listener {
            if let Err(err) = stop_listener(listener, LIFECYCLE_TIMEOUT).await {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn active_generation(&self) -> Result<Arc<Generation>, BrowserDialerError> {
        let st = self.inner.state.read();
        if st.closed {
            return Err(BrowserDialerError::Closed);
        }
        let Some(generation) = st.current.as_ref() else {
            return Err(BrowserDialerError::NotActive);
        };
        if generation.data.is_closed() {
            return Err(BrowserDialerError::Closed);
        }
        Ok(Arc::clone(generation))
    }

    /// Dial a WebSocket through a pooled browser (Go `DialWS`).
    pub async fn dial_ws(&self, uri: &str, ed: &[u8]) -> Result<BrowserStream, BrowserDialerError> {
        self.dial_ws_with_timeout(uri, ed, DEFAULT_DIAL_TIMEOUT).await
    }

    /// [`Self::dial_ws`] with an explicit per-waiter deadline covering the
    /// empty-pool wait and task exchange.
    pub async fn dial_ws_with_timeout(
        &self,
        uri: &str,
        ed: &[u8],
        timeout: Duration,
    ) -> Result<BrowserStream, BrowserDialerError> {
        let generation = self.active_generation()?;
        let task = build_ws_task(uri, ed);
        tokio::time::timeout(timeout, dial_stream_task(generation.data.as_ref(), task))
            .await
            .map_err(|_| BrowserDialerError::Timeout)?
    }

    /// Dial a streaming HTTP GET through a pooled browser (Go `DialGet`).
    pub async fn dial_get(
        &self,
        uri: &str,
        headers: HashMap<String, String>,
        cookies: HashMap<String, String>,
    ) -> Result<BrowserStream, BrowserDialerError> {
        self.dial_get_with_timeout(uri, headers, cookies, DEFAULT_DIAL_TIMEOUT).await
    }

    /// [`Self::dial_get`] with an explicit per-waiter deadline.
    pub async fn dial_get_with_timeout(
        &self,
        uri: &str,
        headers: HashMap<String, String>,
        cookies: HashMap<String, String>,
        timeout: Duration,
    ) -> Result<BrowserStream, BrowserDialerError> {
        let generation = self.active_generation()?;
        let task = build_http_task("GET", uri, &headers, &cookies, true)?;
        tokio::time::timeout(timeout, dial_stream_task(generation.data.as_ref(), task))
            .await
            .map_err(|_| BrowserDialerError::Timeout)?
    }

    /// Send one non-streaming HTTP packet task (POST/PUT/…) through a pooled
    /// browser (Go `DialPacket` / `dialWithBody`).
    pub async fn dial_packet(
        &self,
        method: &str,
        uri: &str,
        headers: HashMap<String, String>,
        cookies: HashMap<String, String>,
        payload: &[u8],
    ) -> Result<(), BrowserDialerError> {
        self.dial_packet_with_timeout(method, uri, headers, cookies, payload, DEFAULT_DIAL_TIMEOUT)
            .await
    }

    /// [`Self::dial_packet`] with an explicit per-waiter deadline.
    pub async fn dial_packet_with_timeout(
        &self,
        method: &str,
        uri: &str,
        headers: HashMap<String, String>,
        cookies: HashMap<String, String>,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<(), BrowserDialerError> {
        let generation = self.active_generation()?;
        let task = build_http_task(method, uri, &headers, &cookies, false)?;
        tokio::time::timeout(timeout, dial_packet_inner(generation.data.as_ref(), task, payload))
            .await
            .map_err(|_| BrowserDialerError::Timeout)?
    }
}

async fn stop_listener(listener: Listener, timeout: Duration) -> Result<(), BrowserDialerError> {
    listener.scope.cancel();
    let report = listener.scope.shutdown_timeout(timeout).await;
    for msg in &report.panicked {
        crate::LOG.error(format!("browser dialer listener task panicked: {msg}"));
    }
    if report.timed_out > 0 || report.still_running > 0 {
        return Err(BrowserDialerError::Timeout);
    }
    Ok(())
}

// ── Listener accept loop / HTTP handler ─────────────────────────────────────

fn spawn_accept_loop(
    scope: &Arc<ArmScope>,
    inner: Weak<DialerInner>,
    listener: TcpListener,
) -> Result<(), BrowserDialerError> {
    let token = scope.token();
    let fut = async move {
        let _ = token.run_until_cancelled(accept_loop(inner, listener)).await;
    };
    scope.spawn(fut).map(|_| ()).map_err(|err| BrowserDialerError::Admission(err.to_string()))
}

async fn accept_loop(inner: Weak<DialerInner>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let Some(inner) = inner.upgrade() else {
                    break;
                };
                let Some(generation) = inner.snapshot_generation() else {
                    continue;
                };
                if generation.data.is_closed() {
                    continue;
                }
                let data = Arc::clone(&generation.data);
                let parent = Arc::downgrade(&generation.scope);
                let token = generation.scope.token();
                let handler = async move {
                    let _ = token
                        .run_until_cancelled(handle_http_connection(data, parent, stream))
                        .await;
                };
                if let Err(err) = generation.scope.spawn(handler) {
                    crate::LOG.debug(format!("browser dialer handler admission rejected: {err}"));
                }
            },
            Err(err) => {
                match accept_policy::classify(&err) {
                    accept_policy::AcceptErrorKind::Connection => {
                        crate::LOG.debug(format!("browser dialer accept connection error: {err}"));
                    },
                    accept_policy::AcceptErrorKind::Resource => {
                        crate::LOG.warn(format!("browser dialer accept resource error: {err}"));
                    },
                    accept_policy::AcceptErrorKind::Unknown => {
                        match accept_policy::repeat_hint(&err) {
                            Some(count) => crate::LOG.debug(format!(
                                "browser dialer accept error repeated={count}: {err}"
                            )),
                            None => crate::LOG.warn(format!("browser dialer accept error: {err}")),
                        }
                    },
                }
                accept_policy::backoff_if_not_connection(&err).await;
            },
        }
    }
}

enum HandshakeOutcome {
    Upgraded(Box<(ServerWs, std::net::TcpStream)>),
    Done,
}

// shortcut: minimal HTTP/1.1 one-request-per-connection router (no keep-alive/HTTP2); upgrade to a
// hyper router if route sharing/keep-alive is needed.
async fn handle_http_connection(data: Arc<GenData>, parent: Weak<ArmScope>, stream: TcpStream) {
    // One Go-compatible 4s deadline spans request-head read, route validation
    // and WebSocket upgrade. The pool enqueue/lease handoff below is not part
    // of the handshake deadline.
    let outcome = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut stream = stream;
        let head = match read_http_head(&mut stream).await {
            Ok(head) => head,
            Err(HeadError::TooLarge) => {
                write_status(&mut stream, 431).await;
                return HandshakeOutcome::Done;
            },
            Err(_) => return HandshakeOutcome::Done,
        };

        let Some((method, target)) = parse_request_line(&head) else {
            write_status(&mut stream, 400).await;
            return HandshakeOutcome::Done;
        };

        if method != "GET" {
            write_status(&mut stream, 405).await;
            return HandshakeOutcome::Done;
        }

        match decide_target(target, &data.token) {
            TargetDecision::Page => {
                if data.is_closed() {
                    write_status(&mut stream, 503).await;
                    return HandshakeOutcome::Done;
                }
                let _ = write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    data.html.as_bytes(),
                    "Access-Control-Allow-Origin: *\r\n",
                )
                .await;
                HandshakeOutcome::Done
            },
            TargetDecision::WebSocket => {
                if data.is_closed() {
                    write_status(&mut stream, 503).await;
                    return HandshakeOutcome::Done;
                }
                match upgrade_handshake(stream, head).await {
                    Ok(parts) => HandshakeOutcome::Upgraded(Box::new(parts)),
                    Err(err) => {
                        crate::LOG.debug(format!("browser dialer websocket upgrade failed: {err}"));
                        HandshakeOutcome::Done
                    },
                }
            },
            TargetDecision::Reject { status } => {
                write_status(&mut stream, status).await;
                HandshakeOutcome::Done
            },
        }
    })
    .await;

    match outcome {
        Ok(HandshakeOutcome::Upgraded(parts)) => {
            let (ws, closer) = *parts;
            register_browser_session(data, parent, ws, closer).await;
        },
        Ok(HandshakeOutcome::Done) => {},
        Err(_) => {
            crate::LOG.debug("browser dialer handshake/request deadline exceeded");
        },
    }
}

async fn upgrade_handshake(
    stream: TcpStream,
    head: Vec<u8>,
) -> Result<(ServerWs, std::net::TcpStream), BrowserDialerError> {
    let std_stream = stream.into_std()?;
    let closer = std_stream.try_clone()?;
    let stream = TcpStream::from_std(std_stream)?;
    let prefixed = PrefixedStream::new(head, stream);
    let ws = tokio_tungstenite::accept_async(prefixed).await?;
    Ok((ws, closer))
}

async fn register_browser_session(
    data: Arc<GenData>,
    parent: Weak<ArmScope>,
    mut ws: ServerWs,
    closer: std::net::TcpStream,
) {
    if data.is_closed() {
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws.close(None)).await;
        return;
    }
    let Some(parent_scope) = parent.upgrade() else {
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws.close(None)).await;
        return;
    };
    let session_scope = ConnScope::child_of(&parent_scope);
    drop(parent_scope);

    let guard = CloseOnDrop(closer);
    let spawned = session_scope.spawn(async move {
        let _guard = guard;
        std::future::pending::<()>().await;
    });
    if let Err(err) = spawned {
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws.close(None)).await;
        crate::LOG.debug(format!("browser dialer session scope rejected: {err}"));
        return;
    }
    let session_scope = Arc::new(session_scope);
    let Some(id) = data.sessions.insert(session_scope) else {
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws.close(None)).await;
        return;
    };

    if data.pool_tx.send(PooledConn { id, ws }).await.is_err() {
        data.sessions.remove(id);
    }
}

// ── Pool acquisition / task dispatch / stream wrapper ───────────────────────

async fn acquire_connection(generation: &GenData) -> Result<PooledConn, BrowserDialerError> {
    if generation.is_closed() {
        return Err(BrowserDialerError::Closed);
    }
    let _waiter = generation.waiters.enter();
    match generation.pool_rx.recv().await {
        Ok(conn) => {
            if generation.is_closed() {
                generation.sessions.remove(conn.id);
                return Err(BrowserDialerError::Closed);
            }
            Ok(conn)
        },
        Err(_) => Err(BrowserDialerError::Closed),
    }
}

/// Leased browser connection: dropping it retires the session by id, closes
/// the session scope (force-closing the duplicated TCP handle) and drops the
/// WebSocket stream. This keeps timeout/cancel/cleanup paths leak-free.
struct LeasedConn {
    id: u64,
    ws: ServerWs,
    sessions: Arc<SessionRegistry>,
}

impl LeasedConn {
    fn ws_mut(&mut self) -> &mut ServerWs {
        &mut self.ws
    }
}

impl Drop for LeasedConn {
    fn drop(&mut self) {
        self.sessions.remove(self.id);
    }
}

/// A streaming browser connection returned by [`BrowserDialer::dial_ws`] /
/// [`BrowserDialer::dial_get`]. Implements `Stream`/`Sink<Message>` over the
/// upgraded browser WebSocket; dropping it retires the browser session.
pub struct BrowserStream {
    inner: LeasedConn,
}

impl std::fmt::Debug for BrowserStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserStream").field("session_id", &self.inner.id).finish_non_exhaustive()
    }
}

impl BrowserStream {
    /// Send a WebSocket close frame (best-effort bounded by `CLOSE_TIMEOUT`).
    pub async fn close(&mut self) -> Result<(), BrowserDialerError> {
        match tokio::time::timeout(CLOSE_TIMEOUT, self.inner.ws.close(None)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(BrowserDialerError::WsError(Box::new(err))),
            Err(_) => Err(BrowserDialerError::Timeout),
        }
    }
}

impl Stream for BrowserStream {
    type Item = Result<Message, tokio_tungstenite::tungstenite::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(self.inner.ws_mut()).poll_next(cx)
    }
}

impl Sink<Message> for BrowserStream {
    type Error = tokio_tungstenite::tungstenite::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(self.inner.ws_mut()).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        Pin::new(self.inner.ws_mut()).start_send(item)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(self.inner.ws_mut()).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(self.inner.ws_mut()).poll_close(cx)
    }
}

async fn close_ws(ws: &mut ServerWs) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws.close(None)).await;
}

async fn check_ok(ws: &mut ServerWs) -> Result<(), BrowserDialerError> {
    use futures_util::StreamExt as _;
    match ws.next().await {
        Some(Ok(Message::Text(text))) if text.as_str() == "ok" => Ok(()),
        Some(Ok(Message::Binary(bytes))) if bytes.as_ref() == b"ok" => Ok(()),
        Some(Ok(Message::Text(text))) => Err(BrowserDialerError::TaskRejected(text.to_string())),
        Some(Ok(Message::Binary(bytes))) => {
            Err(BrowserDialerError::TaskRejected(String::from_utf8_lossy(&bytes).into_owned()))
        },
        Some(Ok(Message::Close(_))) => {
            Err(BrowserDialerError::ConnectionFailed("browser closed connection".to_string()))
        },
        Some(Ok(_)) => {
            Err(BrowserDialerError::TaskRejected("unexpected browser message type".to_string()))
        },
        Some(Err(err)) => Err(BrowserDialerError::WsError(Box::new(err))),
        None => Err(BrowserDialerError::ConnectionFailed("browser stream ended".to_string())),
    }
}

fn is_stale_dispatch_error(err: &BrowserDialerError) -> bool {
    matches!(err, BrowserDialerError::ConnectionFailed(_) | BrowserDialerError::WsError(_))
}

async fn dial_task(
    generation: &GenData,
    task: BrowserTask,
) -> Result<LeasedConn, BrowserDialerError> {
    use futures_util::SinkExt as _;
    let data = serde_json::to_string(&task)?;
    let mut stale_failures = 0usize;
    loop {
        let conn = acquire_connection(generation).await?;
        let mut leased =
            LeasedConn { id: conn.id, ws: conn.ws, sessions: Arc::clone(&generation.sessions) };

        // Failed browser write retires this connection by id and tries the
        // next eligible pooled candidate (Go dialTask loop), bounded.
        if let Err(err) = leased.ws.send(Message::Text(data.clone().into())).await {
            stale_failures = stale_failures.saturating_add(1);
            crate::LOG.debug(format!(
                "browser dialer stale connection id={} retired (attempt {stale_failures}): {err}",
                leased.id
            ));
            drop(leased);
            if stale_failures > MAX_STALE_RETRIES {
                return Err(BrowserDialerError::NoConnection);
            }
            continue;
        }

        match check_ok(&mut leased.ws).await {
            Ok(()) => return Ok(leased),
            Err(err) if is_stale_dispatch_error(&err) => {
                // Browser disconnected before acknowledging the task (stale
                // pooled entry); retire by identity and try the next one.
                stale_failures = stale_failures.saturating_add(1);
                crate::LOG.debug(format!(
                    "browser dialer stale connection id={} retired before ack (attempt {stale_failures}): {err}",
                    leased.id
                ));
                close_ws(&mut leased.ws).await;
                drop(leased);
                if stale_failures > MAX_STALE_RETRIES {
                    return Err(BrowserDialerError::NoConnection);
                }
                continue;
            },
            Err(err) => {
                // Explicit browser rejection ("fail"/bad text): the task was
                // delivered; do not retry after ownership/payload transfer.
                close_ws(&mut leased.ws).await;
                drop(leased);
                return Err(err);
            },
        }
    }
}

async fn dial_stream_task(
    generation: &GenData,
    task: BrowserTask,
) -> Result<BrowserStream, BrowserDialerError> {
    let leased = dial_task(generation, task).await?;
    Ok(BrowserStream { inner: leased })
}

async fn dial_packet_inner(
    generation: &GenData,
    task: BrowserTask,
    payload: &[u8],
) -> Result<(), BrowserDialerError> {
    use futures_util::SinkExt as _;
    let mut leased = dial_task(generation, task).await?;
    if let Err(err) = leased.ws.send(Message::Binary(payload.to_vec().into())).await {
        close_ws(&mut leased.ws).await;
        drop(leased);
        return Err(BrowserDialerError::WsError(Box::new(err)));
    }
    match check_ok(&mut leased.ws).await {
        Ok(()) => {
            close_ws(&mut leased.ws).await;
            drop(leased);
            Ok(())
        },
        Err(err) => {
            close_ws(&mut leased.ws).await;
            drop(leased);
            Err(err)
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "12345678-1234-5678-1234-567812345678";

    #[test]
    fn exact_token_and_path_are_required() {
        assert_eq!(
            decide_target("/websocket?token=12345678-1234-5678-1234-567812345678", TOKEN),
            TargetDecision::WebSocket
        );
        assert_eq!(decide_target("/", TOKEN), TargetDecision::Page);
        for target in [
            "/websocket/",
            "/foo/websocket",
            "/WebSocket",
            "//websocket",
            "/websocket?token=12345678-1234-5678-1234-567812345678/",
            "/websocket?token=12345678-1234-5678-1234-5678123456780",
            "/websocket?token=12345678-1234-5678-1234-56781234567",
            "/websocket?x=token=12345678-1234-5678-1234-567812345678",
            "/websocket?token=12345678-1234-5678-1234-567812345678&token=12345678-1234-5678-1234-567812345678",
            "/websocket?token=12345678-1234-5678-1234-567812345678&%74oken=12345678-1234-5678-1234-567812345678",
            "/websocket",
            "/other",
        ] {
            assert_ne!(decide_target(target, TOKEN), TargetDecision::WebSocket, "target {target}");
        }
        assert_eq!(decide_target("/websocket/", TOKEN), TargetDecision::Reject { status: 404 });
        assert_eq!(decide_target("/foo/websocket", TOKEN), TargetDecision::Reject { status: 404 });
        assert_eq!(decide_target("/websocket?x=1", TOKEN), TargetDecision::Reject { status: 403 });
        assert_eq!(
            decide_target("/websocket?token=bad&token=bad", TOKEN),
            TargetDecision::Reject { status: 403 }
        );
        assert_eq!(
            decide_target("/websocket?token=%ZZ", TOKEN),
            TargetDecision::Reject { status: 400 }
        );
        assert_eq!(
            decide_target("/websocket?token=12345678-1234-5678-1234-567812345678&x=1", TOKEN),
            TargetDecision::WebSocket
        );
    }

    #[test]
    fn request_line_parser_rejects_malformed() {
        assert_eq!(parse_request_line(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), Some(("GET", "/")));
        assert_eq!(parse_request_line(b"GET /\r\n\r\n"), None);
        assert_eq!(parse_request_line(b"GET / HTTP/2\r\n\r\n"), None);
        assert_eq!(parse_request_line(b"GET relative HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_request_line(b"GET / HTTP/1.1 extra\r\n\r\n"), None);
    }
}
