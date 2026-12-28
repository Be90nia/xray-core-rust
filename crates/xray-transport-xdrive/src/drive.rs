//! `google-drive` 后端——Go `drive.go` @ `c932fd8f`（v26.12.22）槽位/媒体帧线协议。
//!
//! 线协议对齐面：`generateIds`（`takeIDs`）、目录制 `lookup`（`sessions`/`streams`
//! 列表与清理）、`writeFile`（POST 创建/PATCH 更新 + `xdriveAccepted` claim +
//! 读回确认 + `retryableDriveCreate` 重放）、`readFrameStream`（每 256KiB 块 8B
//! 序列 tag + `Range` 断点续传）、`driveRedirect`（仅 GET https 重定向）、
//! 共享冷却窗/请求节拍。
//!
//! 未铺满的 Go 面（登记见报告）：三泳道 `connPool`/`permits` 加权选择与 media
//! spread（保留既有单 ConnPool + 双信号量）；Chromium h2 的
//! HEADER_TABLE_SIZE/HEADERS 优先级/`StrictMaxConcurrentStreams` 单连接排队无
//! hyper-util 旋钮（流窗/连接窗/头列上限已对齐）。读侧响应上限已改流式中止
//! （`BodyCap`；Drive 错误体截断 8192、成功体超限流式中止）。

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt, io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, Uri};
use std_ext::{
    encode::{Base64Alphabet, HexCase, base64_decode, base64_encode, hex_encode},
    id::RandomId,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use xray_transport::dialer::StreamSettings;

use crate::{
    client::{
        BodyCap, BodyLimit, ChunkStream, ClientCore, ConnPool, DRIVE_INITIAL_BACKOFF_MS,
        DRIVE_MAX_ATTEMPTS, DRIVE_MAX_INFLIGHT, DRIVE_TIMEOUT, OutRequest, SessionTransport,
        UnitClient, build_unit_client, response_too_large, xdrive_xmux_config,
    },
    config::Config,
    slots::{
        Ring, SLOT_BODY_HEADER, SLOT_READ_CHUNK, SLOT_TAG_BLOCK, SlotFrame, SlotTable, decode_ring,
        slot_blocks, slot_id_pattern,
    },
    storage::{
        DriveFile, Entry, SlotStore, Storage, WriteCreditCheck, announcement_claimed_error,
        drive_range_error, drive_scope_error, drive_size_error, is_drive_size, is_not_found,
        not_found, refused_payload_error, retryable_create_error,
    },
};

pub(crate) const DRIVE_INLINE_LIMIT: usize = 12 << 10; // Announcement JSON before Base64 (16,384 chars)
const DRIVE_MAX_ANNOUNCE: usize = 1 << 20;
const DRIVE_PAGE_SIZE: u32 = 1000;
const DRIVE_RESERVED_INFLIGHT: usize = 8;
const DRIVE_RECONNECT_GRACE: Duration = Duration::from_secs(45);
const DRIVE_REQUEST_SPACING: Duration = Duration::from_micros(12_500); // 1/80s
const DRIVE_DELETE_SPACING: Duration = Duration::from_millis(200);
const DRIVE_INITIAL_BACKOFF: Duration = Duration::from_millis(DRIVE_INITIAL_BACKOFF_MS);
const DRIVE_MAX_BACKOFF: Duration = Duration::from_secs(8);
const DRIVE_MEDIA_VISIBILITY_ATTEMPTS: usize = 2;
const DRIVE_ADMISSION_PROPERTY: &str = "xdriveAccepted";
const SESSIONS_DIR: &str = "sessions";
const STREAMS_DIR: &str = "streams";

fn now_instant() -> Instant {
    xray_frame::compat::clock().now_instant()
}

fn now_system() -> SystemTime {
    xray_frame::compat::clock().now_system()
}
const FLAT_SEPARATOR: &str = "~";
/// 公告清理失败后的重试基delay（Go `cleanupRetryDelay`）。
pub(crate) const CLEANUP_RETRY_DELAY: Duration = Duration::from_secs(2);

// ── 错误面 ─────────────────────────────────────────────────────────────────

#[derive(Debug)]
struct AuthError(String);
impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Google rejected the OAuth credentials ({}); create a new refresh token, see the XDRIVE setup guide",
            self.0
        )
    }
}
impl std::error::Error for AuthError {}

fn auth_error(code: &str) -> io::Error {
    io::Error::other(AuthError(code.to_string()))
}

pub(crate) fn is_auth_error(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<AuthError>())
}

fn auth_code_of(e: &io::Error) -> Option<String> {
    e.get_ref().and_then(|r| r.downcast_ref::<AuthError>()).map(|a| a.0.clone())
}

#[derive(Debug)]
struct TokenRetryError(String);
impl fmt::Display for TokenRetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for TokenRetryError {}

fn token_retry_error(message: impl Into<String>) -> io::Error {
    io::Error::other(TokenRetryError(message.into()))
}

fn is_token_retry(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<TokenRetryError>())
}

// ── 端点与共享面 ───────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Endpoints {
    token: String,
    files: String,
    upload: String,
}

impl Endpoints {
    fn prod() -> Self {
        Self {
            token: "https://oauth2.googleapis.com/token".to_string(),
            files: "https://www.googleapis.com/drive/v3/files".to_string(),
            upload: "https://www.googleapis.com/upload/drive/v3/files".to_string(),
        }
    }

    /// mock 布局：`{base}/token`、`{base}/files`、`{base}/upload/files`。
    fn with_base(base: &str) -> Self {
        Self {
            token: format!("{base}/token"),
            files: format!("{base}/files"),
            upload: format!("{base}/upload/files"),
        }
    }
}

struct TokenState {
    token: String,
    expires_at: Instant,
    auth_err: Option<String>,
    transient_err: Option<String>,
}

struct DriveShared {
    pool: Arc<ConnPool>,
    folder: String,
    space: String,
    client_id: String,
    client_secret: String,
    refresh_token: String,
    token_client: UnitClient,
    endpoints: Endpoints,
    token: parking_lot::Mutex<TokenState>,
    token_gate: tokio::sync::Mutex<()>,
    cool_until: parking_lot::Mutex<Instant>,
    cool_delay: parking_lot::Mutex<Duration>,
    next_request: parking_lot::Mutex<Instant>,
    next_delete: parking_lot::Mutex<Instant>,
    throttle: AtomicU64,
    media_lanes: usize,
}

struct DriveChildState {
    unchecked: parking_lot::Mutex<HashMap<String, String>>,
    bound_folder: parking_lot::Mutex<String>,
}

/// `google-drive` 对象存储后端（Go `driveStorage`）。
pub struct DriveStorage {
    shared: Arc<DriveShared>,
    sink: Sink,
    inflight: Arc<Semaphore>,
    reserved: Arc<Semaphore>,
    child: DriveChildState,
}

#[allow(
    clippy::large_enum_variant,
    reason = "基座独立 hyper 客户端 vs 会话传输句柄是 Go driveStorage 双形态的固有尺寸；单存储仅两实例，不装箱"
)]
enum Sink {
    /// 基座客户端（`None` = 已 Close，连接随 drop 关）。
    Base(parking_lot::Mutex<Option<UnitClient>>),
    Session(SessionTransport),
}

struct DriveReq {
    method: Method,
    target: String,
    content_type: String,
    body: Option<Bytes>,
    limit: u64,
    attempts: usize,
    /// reserved 车道（槽位控制面；Go `laneKey`）。
    reserved_lane: bool,
    /// 非 2xx 之外：媒体公告要求严格 200（Go `expected HTTP 200 for Drive media announcement`）。
    media_announcement: bool,
}

struct DriveResp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
    used_token: String,
}

impl DriveStorage {
    pub fn new(settings: &StreamSettings, config: &Config) -> io::Result<Self> {
        Self::build(settings, config, Endpoints::prod())
    }

    /// 测试注入口（Go fakeDrive 换包级 URL 的等价面）。
    #[doc(hidden)]
    pub fn with_base_url(self, base: &str) -> Self {
        let token_state = {
            let token = self.shared.token.lock();
            TokenState {
                token: String::new(),
                expires_at: token.expires_at,
                auth_err: token.auth_err.clone(),
                transient_err: token.transient_err.clone(),
            }
        };
        let cool_until = *self.shared.cool_until.lock();
        let cool_delay = *self.shared.cool_delay.lock();
        let next_request = *self.shared.next_request.lock();
        let next_delete = *self.shared.next_delete.lock();
        let mut rebuilt = Self::build_parts(Arc::new(DriveShared {
            pool: Arc::clone(&self.shared.pool),
            folder: self.shared.folder.clone(),
            space: self.shared.space.clone(),
            client_id: self.shared.client_id.clone(),
            client_secret: self.shared.client_secret.clone(),
            refresh_token: self.shared.refresh_token.clone(),
            token_client: self.shared.token_client.clone(),
            endpoints: Endpoints::with_base(base),
            token: parking_lot::Mutex::new(token_state),
            token_gate: tokio::sync::Mutex::new(()),
            cool_until: parking_lot::Mutex::new(cool_until),
            cool_delay: parking_lot::Mutex::new(cool_delay),
            next_request: parking_lot::Mutex::new(next_request),
            next_delete: parking_lot::Mutex::new(next_delete),
            throttle: AtomicU64::new(self.shared.throttle.load(Ordering::Relaxed)),
            media_lanes: self.shared.media_lanes,
        }));
        rebuilt.sink = self.sink;
        rebuilt.inflight = Arc::clone(&self.inflight);
        rebuilt.reserved = Arc::clone(&self.reserved);
        rebuilt
    }

    fn build(settings: &StreamSettings, config: &Config, endpoints: Endpoints) -> io::Result<Self> {
        if config.remote_folder.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                r#"empty "remoteFolder", it must be a Google Drive folder id"#,
            ));
        }
        if config.secrets.len() != 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken",
            ));
        }
        for (i, secret) in config.secrets.iter().enumerate() {
            if secret.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Google Drive secret {i} is empty"),
                ));
            }
        }
        let xmux_cfg = xdrive_xmux_config(config.xmux.as_ref(), &config.service, config.h3)?;
        let media_conns = xmux_cfg
            .max_connections
            .as_ref()
            .map(|r| r.to.max(0) as usize)
            .filter(|n| *n > 0)
            .unwrap_or(4);
        let pool = Arc::new(ConnPool::with_core(
            ClientCore::from_settings(settings, xmux_cfg.h_keep_alive_period, config.h3)?,
            xmux_cfg,
        )?);
        let keepalive = xdrive_xmux_config(config.xmux.as_ref(), &config.service, config.h3)?
            .h_keep_alive_period;
        let core = ClientCore::from_settings(settings, keepalive, config.h3)?;
        let base_client = build_unit_client(&core)?;
        let space = if config.remote_folder == "appDataFolder" { "appDataFolder" } else { "drive" };
        let now = now_instant();
        let shared = Arc::new(DriveShared {
            pool,
            folder: config.remote_folder.clone(),
            space: space.to_string(),
            client_id: config.secrets[0].clone(),
            client_secret: config.secrets[1].clone(),
            refresh_token: config.secrets[2].clone(),
            token_client: base_client.clone(),
            endpoints,
            token: parking_lot::Mutex::new(TokenState {
                token: String::new(),
                expires_at: now,
                auth_err: None,
                transient_err: None,
            }),
            token_gate: tokio::sync::Mutex::new(()),
            cool_until: parking_lot::Mutex::new(now),
            cool_delay: parking_lot::Mutex::new(Duration::ZERO),
            next_request: parking_lot::Mutex::new(now),
            next_delete: parking_lot::Mutex::new(now),
            throttle: AtomicU64::new(0),
            media_lanes: media_conns.max(1),
        });
        Ok(Self::build_parts_shared(shared, base_client, config.remote_folder.clone()))
    }

    fn build_parts(shared: Arc<DriveShared>) -> Self {
        // with_base_url: 复用原 sink 的 token 客户端（base 客户端克隆）
        let token_client = shared.token_client.clone();
        Self::build_parts_shared(shared, token_client, String::new())
    }

    fn build_parts_shared(
        shared: Arc<DriveShared>,
        token_client: UnitClient,
        folder: String,
    ) -> Self {
        let folder = if folder.is_empty() { shared.folder.clone() } else { folder };
        Self {
            shared,
            sink: Sink::Base(parking_lot::Mutex::new(Some(token_client))),
            inflight: Arc::new(Semaphore::new(DRIVE_MAX_INFLIGHT)),
            reserved: Arc::new(Semaphore::new(DRIVE_RESERVED_INFLIGHT)),
            child: DriveChildState {
                unchecked: parking_lot::Mutex::new(HashMap::new()),
                bound_folder: parking_lot::Mutex::new(folder),
            },
        }
    }

    fn cooling(&self) -> bool {
        now_instant() < *self.shared.cool_until.lock()
    }

    /// 限流冷却累计次数（观测面）。
    #[must_use]
    pub fn throttled(&self) -> u64 {
        self.shared.throttle.load(Ordering::Relaxed)
    }

    fn delay_requests(&self, headers: &HeaderMap) {
        let now = now_instant();
        let mut retry = Duration::ZERO;
        if let Some(raw) = headers.get("retry-after").and_then(|v| v.to_str().ok()) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(secs) = trimmed.parse::<u64>() {
                    retry = Duration::from_secs(secs.min(u64::MAX / 1_000_000_000));
                }
            } else if let Some(until) = parse_http_date(trimmed) {
                let server =
                    headers.get("date").and_then(|v| v.to_str().ok()).and_then(parse_http_date);
                let base = server.unwrap_or_else(now_system);
                if let Ok(d) = until.duration_since(base) {
                    retry = d;
                } else if let Ok(d) = base.duration_since(until) {
                    retry = Duration::ZERO.saturating_sub(d);
                }
            }
        }
        self.shared.throttle.fetch_add(1, Ordering::Relaxed);
        let mut cool_until = self.shared.cool_until.lock();
        let mut cool_delay = self.shared.cool_delay.lock();
        let mut delay = cool_until.saturating_duration_since(now);
        if delay.is_zero() {
            if cool_until.saturating_duration_since(now) < Duration::ZERO {
                *cool_delay = Duration::ZERO;
            }
            *cool_delay = Duration::from_secs(30).min(Duration::from_secs(2).max(*cool_delay * 2));
            delay = jitter(*cool_delay);
        }
        let until = now + delay.max(retry);
        *cool_until = until;
        let mut next_request = self.shared.next_request.lock();
        if *next_request < until {
            *next_request = until;
        }
    }

    async fn wait_write(&self) {
        loop {
            let delay = self.shared.cool_until.lock().saturating_duration_since(now_instant());
            if delay.is_zero() {
                return;
            }
            tokio::time::sleep(delay).await;
        }
    }

    async fn pace_next_request(&self) {
        loop {
            let delay = {
                let mut next = self.shared.next_request.lock();
                let now = now_instant();
                let delay = next.saturating_duration_since(now);
                *next = now + delay + DRIVE_REQUEST_SPACING;
                delay
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if !self.cooling() {
                return;
            }
        }
    }

    async fn pace_next_delete(&self) {
        let delay = {
            let mut next = self.shared.next_delete.lock();
            let now = now_instant();
            let delay = next.saturating_duration_since(now);
            *next = now + delay + DRIVE_DELETE_SPACING;
            delay
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }

    // ── OAuth token（Go refreshToken/accessToken）──────────────────────────
    async fn access_token(&self) -> io::Result<String> {
        // 快路：未过期且无错。
        {
            let cache = self.shared.token.lock();
            if cache.auth_err.is_none()
                && cache.transient_err.is_none()
                && !cache.token.is_empty()
                && now_instant() < cache.expires_at
            {
                return Ok(cache.token.clone());
            }
        }
        let _gate = self.shared.token_gate.lock().await;
        // 单飞二次检查。
        let sleep_until = {
            let cache = self.shared.token.lock();
            if let Some(code) = cache.auth_err.as_ref() {
                return Err(auth_error(code));
            }
            let now = now_instant();
            if cache.transient_err.is_none() && !cache.token.is_empty() && now < cache.expires_at {
                return Ok(cache.token.clone());
            }
            if cache.transient_err.is_some() && now < cache.expires_at {
                Some(cache.expires_at)
            } else {
                None
            }
        };
        if let Some(at) = sleep_until {
            tokio::time::sleep(at.saturating_duration_since(now_instant())).await;
        }
        self.pace_next_request().await;
        let fetched = self.refresh_token().await;
        let now = now_instant();
        let mut cache = self.shared.token.lock();
        match fetched {
            Ok((token, lifetime)) => {
                let life = lifetime;
                let expires = now + life.saturating_sub(Duration::from_secs(60).min(life / 5));
                cache.token = token.clone();
                cache.expires_at = expires;
                cache.auth_err = None;
                cache.transient_err = None;
                Ok(token)
            },
            Err(e) => {
                if let Some(code) = auth_code_of(&e) {
                    cache.auth_err = Some(code.clone());
                    cache.transient_err = None;
                    cache.token.clear();
                    return Err(auth_error(&code));
                }
                if is_token_retry(&e) {
                    cache.transient_err = Some(e.to_string());
                }
                cache.expires_at = now + Duration::from_secs(1);
                Err(e)
            },
        }
    }

    async fn refresh_token(&self) -> io::Result<(String, Duration)> {
        let form = format!(
            "client_id={}&client_secret={}&refresh_token={}&grant_type=refresh_token",
            query_escape(&self.shared.client_id),
            query_escape(&self.shared.client_secret),
            query_escape(&self.shared.refresh_token),
        );
        let uri: Uri = self
            .shared
            .endpoints
            .token
            .parse()
            .map_err(|e| io::Error::other(format!("failed to build the token request: {e}")))?;
        let req = OutRequest {
            method: Method::POST,
            uri,
            headers: vec![(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            )],
            body: Some(form.into()),
        };
        let limit: BodyLimit = Arc::new(|_| BodyCap::error(1 << 20));
        let (status, headers, payload) = match self
            .shared
            .token_client
            .round_trip_parts_limited(req, DRIVE_TIMEOUT, Some(limit))
            .await
        {
            Ok((status, headers, payload)) => (status, headers, payload),
            Err(e) => {
                if response_too_large(&e).is_some() {
                    return Err(drive_size_error());
                }
                return Err(token_retry_error(format!("failed to refresh the access token: {e}")));
            },
        };
        let code = status.as_u16();
        if retryable_status(code) || code == 408 {
            self.delay_requests(&headers);
            return Err(token_retry_error(format!("the token endpoint answered {code}")));
        }
        if status == StatusCode::OK {
            let parsed: serde_json::Value = serde_json::from_slice(&payload).map_err(|e| {
                io::Error::other(format!("failed to parse the token response: {e}"))
            })?;
            let token =
                parsed.get("access_token").and_then(|v| v.as_str()).unwrap_or_default().to_string();
            let expires_in = parsed.get("expires_in").and_then(|v| v.as_i64()).unwrap_or(0);
            if token.is_empty() || expires_in <= 0 || expires_in > i64::MAX / 1_000_000_000 {
                return Err(io::Error::other(
                    "the token endpoint returned an invalid access token or lifetime",
                ));
            }
            return Ok((token, Duration::from_secs(expires_in as u64)));
        }
        if matches!(code, 400 | 401 | 403) {
            if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&payload) {
                if let Some(err) = parsed.get("error").and_then(|v| v.as_str()) {
                    if matches!(err, "invalid_grant" | "invalid_client" | "unauthorized_client") {
                        return Err(auth_error(err));
                    }
                }
            }
        }
        Err(io::Error::other(format!("the token endpoint answered {code}")))
    }

    fn invalidate_token(&self, used: &str) {
        let mut cache = self.shared.token.lock();
        if cache.token == used {
            cache.token.clear();
            cache.expires_at = now_instant();
        }
    }

    // ── 请求层（Go requestAttempts）────────────────────────────────────────
    async fn send_once(&self, req: &DriveReq) -> io::Result<DriveResp> {
        let token = self.access_token().await?;
        match req.method {
            Method::POST | Method::PATCH => self.wait_write().await,
            _ => self.pace_next_request().await,
        }
        let sem = if req.reserved_lane { &self.reserved } else { &self.inflight };
        let permit = sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| io::Error::other(format!("inflight semaphore closed: {e}")))?;
        let result = self.send_http_with_redirects(req, &token).await;
        drop(permit);
        result
    }

    async fn send_http_with_redirects(&self, req: &DriveReq, token: &str) -> io::Result<DriveResp> {
        let mut target = req.target.clone();
        let mut redirects = 0usize;
        loop {
            let uri: Uri = target
                .parse()
                .map_err(|e| io::Error::other(format!("failed to build a Drive request: {e}")))?;
            let mut headers = Vec::with_capacity(3);
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
            if !req.content_type.is_empty() {
                headers.push(("Content-Type".to_string(), req.content_type.clone()));
            }
            let out =
                OutRequest { method: req.method.clone(), uri, headers, body: req.body.clone() };
            let success_limit = usize::try_from(req.limit).unwrap_or(usize::MAX);
            let limit: BodyLimit = Arc::new(move |status: StatusCode| {
                if status.is_success() {
                    BodyCap::error(success_limit)
                } else {
                    // Go 非 2xx：`io.ReadAll(io.LimitReader(resp.Body, 8192))`。
                    BodyCap::truncate(8192)
                }
            });
            let sent = match &self.sink {
                Sink::Base(cell) => {
                    let client = cell
                        .lock()
                        .clone()
                        .ok_or_else(|| io::Error::other("the session is closed"))?;
                    client.round_trip_parts_limited(out, DRIVE_TIMEOUT, Some(limit)).await
                },
                Sink::Session(session) => {
                    session.round_trip_parts_limited(out, DRIVE_TIMEOUT, Some(limit)).await
                },
            };
            let (status, resp_headers, body) = match sent {
                Ok(value) => value,
                Err(e) => {
                    if response_too_large(&e).is_some() {
                        return Err(drive_size_error());
                    }
                    return Err(e);
                },
            };
            let resp = DriveResp {
                status,
                headers: resp_headers,
                body: body.to_vec(),
                used_token: token.to_string(),
            };
            // Go driveRedirect：仅 GET、目标 https、<10 跳。
            if req.method == Method::GET
                && matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
                && redirects < 10
            {
                if let Some(loc) = resp.headers.get("location").and_then(|v| v.to_str().ok()) {
                    if loc.starts_with("https://") {
                        target = loc.to_string();
                        redirects += 1;
                        continue;
                    }
                }
            }
            return Ok(resp);
        }
    }

    async fn request(&self, req: DriveReq) -> io::Result<DriveResp> {
        let read = req.method == Method::GET;
        let mut last_err: Option<io::Error> = None;
        let mut backoff = DRIVE_INITIAL_BACKOFF;
        let mut unauthorized = 0usize;
        let attempts = req.attempts.max(1);
        for attempt in 1..=attempts {
            if attempt > 1 {
                tokio::time::sleep(jitter(backoff)).await;
                backoff = (backoff * 2).min(DRIVE_MAX_BACKOFF);
            }
            let resp = match self.send_once(&req).await {
                Ok(resp) => resp,
                Err(e) => {
                    if is_auth_error(&e) || is_drive_size(&e) {
                        return Err(e);
                    }
                    if is_token_retry(&e) {
                        last_err = Some(e);
                        continue;
                    }
                    if read {
                        last_err = Some(e);
                        continue;
                    }
                    return Err(e);
                },
            };
            let status = resp.status;
            let code = status.as_u16();
            if status.is_success() {
                if req.media_announcement && status != StatusCode::OK {
                    return Err(io::Error::other(format!(
                        "expected HTTP 200 for Drive media announcement, got {code}"
                    )));
                }
                return Ok(resp);
            }
            if req.method == Method::POST && code >= 500 && retryable_status(code) {
                if resp.headers.get("retry-after").is_some() {
                    self.delay_requests(&resp.headers);
                }
                return Err(retryable_create_error(format!("Drive {}: HTTP {code}", req.method)));
            }
            if code == 429 || (code == 503 && resp.headers.get("retry-after").is_some()) {
                self.delay_requests(&resp.headers);
                let retry = read || code == 429;
                last_err = Some(io::Error::other(format!("Drive {}: HTTP {code}", req.method)));
                if retry && attempt < attempts {
                    continue;
                }
                return Err(last_err.expect("set above"));
            }
            if code == 401 {
                self.invalidate_token(&resp.used_token);
                unauthorized += 1;
                if unauthorized == 1 {
                    last_err = Some(io::Error::other(
                        "Drive rejected the current access token (HTTP 401)",
                    ));
                    if attempt < attempts {
                        continue;
                    }
                }
                return Err(auth_error("401"));
            }
            let detail_len = resp.body.len().min(8192);
            let detail = String::from_utf8_lossy(&resp.body[..detail_len]);
            if code == 403 && rate_limited(&resp.body) {
                self.delay_requests(&resp.headers);
                last_err = Some(io::Error::other(format!(
                    "Drive {}: quota rate limit (HTTP 403)",
                    req.method
                )));
                if attempt < attempts {
                    continue;
                }
                return Err(last_err.expect("set above"));
            }
            let message = format!("Drive {}: HTTP {code}: {detail}", req.method);
            if (req.method == Method::POST || req.method == Method::PATCH)
                && (code == 400 || code == 413)
            {
                return Err(refused_payload_error(message));
            }
            if code == 404 {
                return Err(not_found());
            }
            if code == 416 {
                return Err(drive_range_error());
            }
            let retry = read && retryable_status(code);
            last_err = Some(io::Error::other(message));
            if retry && attempt < attempts {
                continue;
            }
            return Err(last_err.expect("set above"));
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("Drive request exhausted its retries")))
    }

    /// 流式媒体 GET（`readFrameStream` 用）：成功返回 (status, headers, stream)；
    /// 401/429/5xx 在尝试环内重试（Go requestAttempts 的 read 可重试面）。
    async fn media_get_stream(
        &self,
        id: &str,
        range: Option<&str>,
    ) -> io::Result<(StatusCode, HeaderMap, Box<dyn ChunkStream>)> {
        let target = format!(
            "{}/{}?alt=media&supportsAllDrives=true",
            self.shared.endpoints.files,
            path_escape(id)
        );
        let mut last_err: Option<io::Error> = None;
        let mut backoff = DRIVE_INITIAL_BACKOFF;
        let mut unauthorized = 0usize;
        for attempt in 1..=DRIVE_MAX_ATTEMPTS {
            if attempt > 1 {
                tokio::time::sleep(jitter(backoff)).await;
                backoff = (backoff * 2).min(DRIVE_MAX_BACKOFF);
            }
            let token = match self.access_token().await {
                Ok(token) => token,
                Err(e) => {
                    if is_auth_error(&e) {
                        return Err(e);
                    }
                    last_err = Some(e);
                    continue;
                },
            };
            self.pace_next_request().await;
            let permit = self
                .inflight
                .clone()
                .acquire_owned()
                .await
                .map_err(|e| io::Error::other(format!("inflight semaphore closed: {e}")))?;
            let mut headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
            if let Some(range) = range {
                headers.push(("Range".to_string(), range.to_string()));
                headers.push(("Accept-Encoding".to_string(), "identity".to_string()));
            }
            let uri: Uri = target
                .parse()
                .map_err(|e| io::Error::other(format!("failed to build a Drive request: {e}")))?;
            let out = OutRequest { method: Method::GET, uri, headers, body: None };
            let streamed = match &self.sink {
                Sink::Base(cell) => {
                    let Some(client) = cell.lock().clone() else {
                        drop(permit);
                        return Err(io::Error::other("the session is closed"));
                    };
                    client.round_trip_stream(out, DRIVE_TIMEOUT).await
                },
                Sink::Session(session) => session.round_trip_stream(out, DRIVE_TIMEOUT).await,
            };
            let (status, resp_headers, stream) = match streamed {
                Ok(v) => v,
                Err(e) => {
                    drop(permit);
                    last_err = Some(e);
                    continue;
                },
            };
            let code = status.as_u16();
            if status == StatusCode::OK || status == StatusCode::PARTIAL_CONTENT {
                let guarded = PermitStream { inner: stream, _permit: Some(permit) };
                return Ok((status, resp_headers, Box::new(guarded) as Box<dyn ChunkStream>));
            }
            // 错误面：读有限 body 供日志/限流判定。
            let mut stream = stream;
            let mut detail = Vec::new();
            while detail.len() < 8192 {
                match stream.next_chunk().await? {
                    Some(chunk) => {
                        let take = (8192 - detail.len()).min(chunk.len());
                        detail.extend_from_slice(&chunk[..take]);
                    },
                    None => break,
                }
            }
            drop(stream);
            drop(permit);
            if code == 401 {
                self.invalidate_token(&token);
                unauthorized += 1;
                if unauthorized == 1 {
                    last_err = Some(io::Error::other(
                        "Drive rejected the current access token (HTTP 401)",
                    ));
                    continue;
                }
                return Err(auth_error("401"));
            }
            if code == 429 || (code == 503 && resp_headers.get("retry-after").is_some()) {
                self.delay_requests(&resp_headers);
                last_err = Some(io::Error::other(format!("Drive GET: HTTP {code}")));
                continue;
            }
            if code == 403 && rate_limited(&detail) {
                self.delay_requests(&resp_headers);
                last_err = Some(io::Error::other("Drive GET: quota rate limit (HTTP 403)"));
                continue;
            }
            if code == 404 {
                return Err(not_found());
            }
            if code == 416 {
                return Err(drive_range_error());
            }
            let message = format!("Drive GET: HTTP {code}: {}", String::from_utf8_lossy(&detail));
            if retryable_status(code) && attempt < DRIVE_MAX_ATTEMPTS {
                last_err = Some(io::Error::other(message));
                continue;
            }
            return Err(io::Error::other(message));
        }
        Err(last_err
            .unwrap_or_else(|| io::Error::other("Drive media request exhausted its retries")))
    }

    // ── 文件读写（Go readFile / writeFile / getMedia / takeIDs / lookup）────
    async fn read_file(&self, id: &str, mut fields: String) -> io::Result<DriveFile> {
        let pending = self.child.unchecked.lock().get(id).cloned();
        if pending.is_some() {
            fields.push_str(",name,parents,trashed,mimeType");
        }
        let target = format!(
            "{}/{}?fields={}&supportsAllDrives=true",
            self.shared.endpoints.files,
            path_escape(id),
            fields
        );
        let resp = self
            .request(DriveReq {
                method: Method::GET,
                target,
                content_type: String::new(),
                body: None,
                limit: 64 << 10,
                attempts: DRIVE_MAX_ATTEMPTS as usize,
                reserved_lane: true,
                media_announcement: false,
            })
            .await;
        let resp = match resp {
            Ok(resp) => resp,
            Err(e) => return Err(e),
        };
        let value: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| io::Error::other(format!("failed to parse the Drive file: {e}")))?;
        let f = parse_drive_file(&value);
        let Some(expected_name) = pending else {
            return Ok(f);
        };
        let bound = self.child.bound_folder.lock().clone();
        if !f.regular()
            || f.trashed
            || f.name != expected_name
            || !f.parents.iter().any(|p| p == &bound)
        {
            return Err(drive_scope_error());
        }
        self.child.unchecked.lock().remove(id);
        Ok(f)
    }

    async fn get_media(&self, id: &str, limit: usize) -> io::Result<Vec<u8>> {
        let target = format!(
            "{}/{}?alt=media&supportsAllDrives=true",
            self.shared.endpoints.files,
            path_escape(id)
        );
        let resp = self
            .request(DriveReq {
                method: Method::GET,
                target,
                content_type: String::new(),
                body: None,
                limit: limit as u64,
                attempts: DRIVE_MAX_ATTEMPTS as usize,
                reserved_lane: false,
                media_announcement: true,
            })
            .await?;
        Ok(resp.body)
    }

    async fn take_ids_impl(&self, depth: usize) -> io::Result<Vec<String>> {
        let count = 2 * (depth + 1) + 1;
        let target = format!(
            "{}/generateIds?count={count}&space={}&fields=ids",
            self.shared.endpoints.files, self.shared.space
        );
        let resp = self
            .request(DriveReq {
                method: Method::GET,
                target,
                content_type: String::new(),
                body: None,
                limit: 256 << 10,
                attempts: DRIVE_MAX_ATTEMPTS as usize,
                reserved_lane: true,
                media_announcement: false,
            })
            .await?;
        let parsed: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| io::Error::other(format!("failed to parse the Drive ID batch: {e}")))?;
        let ids: Vec<String> = parsed
            .get("ids")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(ToString::to_string)).collect())
            .unwrap_or_default();
        let mut seen = HashSet::with_capacity(count);
        for id in &ids {
            if slot_id_pattern(id) {
                seen.insert(id.clone());
            }
        }
        if ids.len() != count || seen.len() != count {
            return Err(io::Error::other("invalid Drive ID batch"));
        }
        Ok(ids)
    }

    async fn lookup_impl(&self, path: &str, cleanup: bool) -> io::Result<HashMap<String, Entry>> {
        let (dir, leaf) = match path.split_once('/') {
            Some((dir, leaf)) => (dir, Some(leaf)),
            None => (path, None),
        };
        let has_leaf = leaf.is_some();
        let valid_dir = dir == SESSIONS_DIR || dir == STREAMS_DIR;
        let bad_leaf =
            leaf.is_some_and(|l| l.is_empty() || l.contains('/') || l.contains(FLAT_SEPARATOR));
        if !valid_dir || has_leaf != cleanup || (cleanup && bad_leaf) {
            return Err(drive_scope_error());
        }
        let flat = flatten(path);
        let prefix = format!("{flat}{FLAT_SEPARATOR}");
        let mut query = format!("name = '{}'", quote_drive_value(&flat));
        let children = format!("name contains '{}'", quote_drive_value(&prefix));
        if !cleanup {
            query = children.clone();
        } else if dir == STREAMS_DIR {
            query = format!("{query} or {children}");
        }
        let mut fields = String::from("id,name,mimeType");
        let listed_parents = path == SESSIONS_DIR && self.shared.space == "appDataFolder";
        if path == SESSIONS_DIR {
            fields.push_str(",description,createdTime");
        }
        if listed_parents {
            fields.push_str(",parents");
        }
        let q = format!(
            "'{}' in parents and trashed = false and mimeType != 'application/vnd.google-apps.folder' and ({query})",
            quote_drive_value(&self.shared.folder)
        );
        let mut page_token = String::new();
        let mut seen_tokens: HashSet<String> = HashSet::new();
        let mut entries: HashMap<String, Entry> = HashMap::new();
        loop {
            let mut params: Vec<(&str, String)> = vec![
                ("fields", format!("nextPageToken,incompleteSearch,files({fields})")),
                ("includeItemsFromAllDrives", "true".to_string()),
                ("pageSize", DRIVE_PAGE_SIZE.to_string()),
                ("q", q.clone()),
                ("spaces", self.shared.space.clone()),
                ("supportsAllDrives", "true".to_string()),
            ];
            if !page_token.is_empty() {
                params.push(("pageToken", page_token.clone()));
            }
            params.sort_by(|a, b| a.0.cmp(b.0));
            let query_string = params
                .iter()
                .map(|(k, v)| format!("{k}={}", query_escape(v)))
                .collect::<Vec<_>>()
                .join("&");
            let target = format!("{}?{query_string}", self.shared.endpoints.files);
            let resp = self
                .request(DriveReq {
                    method: Method::GET,
                    target,
                    content_type: String::new(),
                    body: None,
                    limit: 32 << 20,
                    attempts: DRIVE_MAX_ATTEMPTS as usize,
                    reserved_lane: true,
                    media_announcement: false,
                })
                .await?;
            let observed = now_system();
            let served =
                resp.headers.get("date").and_then(|v| v.to_str().ok()).and_then(parse_http_date);
            let page: serde_json::Value = serde_json::from_slice(&resp.body)
                .map_err(|e| io::Error::other(format!("failed to parse the Drive listing: {e}")))?;
            let files = page.get("files").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let next_token =
                page.get("nextPageToken").and_then(|v| v.as_str()).unwrap_or_default().to_string();
            let incomplete =
                page.get("incompleteSearch").and_then(|v| v.as_bool()).unwrap_or(false);
            if incomplete || (!next_token.is_empty() && seen_tokens.contains(&next_token)) {
                return Err(io::Error::other("incomplete or repeated Drive listing page"));
            }
            if path == SESSIONS_DIR && !files.is_empty() && served.is_none() {
                return Err(io::Error::other("missing Drive listing date"));
            }
            for item in &files {
                let f = parse_drive_file(item);
                let under = f.name.strip_prefix(&prefix).map(|rest| rest.to_string());
                let regular = f.regular();
                if !regular || f.trashed {
                    continue;
                }
                if cleanup && (f.name == flat || (dir == STREAMS_DIR && under.is_some())) {
                    if dir == SESSIONS_DIR && !entries.is_empty() {
                        return Err(io::Error::other(
                            "multiple Drive files have the requested name",
                        ));
                    }
                    entries.insert(f.id.clone(), Entry::default());
                    continue;
                }
                let Some(rest) = under else { continue };
                if path == STREAMS_DIR && !f.id.is_empty() {
                    let name = rest.split(FLAT_SEPARATOR).next().unwrap_or_default().to_string();
                    entries.insert(name.clone(), Entry { name, ..Entry::default() });
                } else if path == SESSIONS_DIR && !rest.contains(FLAT_SEPARATOR) {
                    let parsed_created = parse_rfc3339(&f.created_time);
                    if entries.contains_key(&rest) || parsed_created.is_none() || f.id.is_empty() {
                        entries.insert(rest, Entry::default());
                        continue;
                    }
                    let created = parsed_created.expect("checked");
                    let mut local = observed;
                    if let Some(served_at) = served {
                        if let Ok(skew) = served_at.duration_since(created) {
                            if let Some(adj) = observed.checked_sub(skew) {
                                local = adj;
                            }
                        }
                    }
                    let mut entry = Entry {
                        name: rest.clone(),
                        created: Some(local),
                        drive_id: f.id.clone(),
                        drive_description: f.description.clone(),
                        ..Entry::default()
                    };
                    if listed_parents && f.parents.len() == 1 {
                        let id = &f.parents[0];
                        if id != "appDataFolder" && id != "root" && slot_id_pattern(id) {
                            entry.drive_parent_id = id.clone();
                        }
                    }
                    entries.insert(rest, entry);
                }
            }
            if next_token.is_empty() {
                return Ok(entries);
            }
            seen_tokens.insert(next_token.clone());
            page_token = next_token;
        }
    }

    async fn delete_file_impl(&self, id: &str) -> io::Result<()> {
        self.pace_next_delete().await;
        let target =
            format!("{}/{}?supportsAllDrives=true", self.shared.endpoints.files, path_escape(id));
        let err = self
            .request(DriveReq {
                method: Method::DELETE,
                target,
                content_type: String::new(),
                body: None,
                limit: 4096,
                attempts: DRIVE_MAX_ATTEMPTS as usize,
                reserved_lane: true,
                media_announcement: false,
            })
            .await
            .err();
        match err {
            None => Ok(()),
            Some(e) if is_not_found(&e) => Ok(()),
            Some(e) => Err(e),
        }
    }

    async fn write_file_impl(
        &self,
        id: &str,
        name: &str,
        mut file: DriveFile,
        payload: Option<&[u8]>,
        tag: &[u8],
        check_ack: Option<Arc<dyn WriteCreditCheck>>,
    ) -> io::Result<()> {
        let (method, mut path) = if !name.is_empty() {
            file.id = id.to_string();
            file.name = flatten(name);
            file.mime_type = "application/octet-stream".to_string();
            file.parents = vec![self.shared.folder.clone()];
            (Method::POST, String::new())
        } else {
            if self.child.unchecked.lock().contains_key(id) {
                self.read_file(id, "description".to_string()).await?;
            }
            (Method::PATCH, format!("/{}", path_escape(id)))
        };
        let metadata = encode_drive_file(&file);
        path.push_str("?fields=id&supportsAllDrives=true");
        let (lane_reserved, target, content_type, body) = match payload {
            Some(payload) => {
                let (multipart, content_type) = multipart_body(&metadata, payload, tag);
                (
                    false,
                    format!("{}{path}&uploadType=multipart", self.shared.endpoints.upload),
                    content_type,
                    Some(Bytes::from(multipart)),
                )
            },
            None => (
                true,
                format!("{}{path}", self.shared.endpoints.files),
                "application/json".to_string(),
                Some(Bytes::from(metadata)),
            ),
        };
        let write = |attempts: usize| {
            let method = method.clone();
            let target = target.clone();
            let content_type = content_type.clone();
            let body = body.clone();
            async move {
                let resp = self
                    .request(DriveReq {
                        method,
                        target,
                        content_type,
                        body,
                        limit: 4096,
                        attempts,
                        reserved_lane: lane_reserved,
                        media_announcement: false,
                    })
                    .await?;
                let reply: serde_json::Value = serde_json::from_slice(&resp.body).map_err(|e| {
                    io::Error::other(format!("failed to parse the Drive write reply: {e}"))
                })?;
                let reply_id = reply.get("id").and_then(|v| v.as_str()).unwrap_or_default();
                if reply_id == id {
                    self.child.unchecked.lock().remove(id);
                    Ok(())
                } else {
                    Err(io::Error::other("unexpected Drive file ID in write response"))
                }
            }
        };
        let err = match write(DRIVE_MAX_ATTEMPTS as usize).await {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        if crate::storage::is_refused_payload(&err) || is_auth_error(&err) {
            return Err(err);
        }
        if crate::storage::is_retryable_create(&err) && !name.is_empty() {
            tokio::time::sleep(jitter(DRIVE_INITIAL_BACKOFF)).await;
            if write(1).await.is_ok() {
                return Ok(());
            }
        }
        if let Some(owner) = file.properties.get(DRIVE_ADMISSION_PROPERTY) {
            let stored =
                self.read_file(id, "properties".to_string()).await.map_err(|read_err| {
                    io::Error::other(format!("{err} (claim readback: {read_err})"))
                })?;
            if stored.properties.get(DRIVE_ADMISSION_PROPERTY).map(String::as_str)
                == Some(owner.as_str())
            {
                return Ok(());
            }
            return Err(announcement_claimed_error());
        }
        // 读回确认（Go probes）：exact（description + media body）+ checkACK + cached ticker。
        if let Ok(()) = self.confirm_write(id, &file, payload, check_ack.as_ref()).await {
            return Ok(());
        }
        Err(err)
    }

    async fn exact_match(
        &self,
        id: &str,
        file: &DriveFile,
        payload: Option<&[u8]>,
    ) -> io::Result<bool> {
        let stored = self.read_file(id, "description".to_string()).await?;
        let mut matched = stored.description == file.description;
        if matched && file.description.is_empty() {
            if let Some(payload) = payload {
                let data = self.get_media(id, payload.len()).await?;
                matched = data == payload;
            }
        }
        Ok(matched)
    }

    async fn confirm_write(
        &self,
        id: &str,
        file: &DriveFile,
        payload: Option<&[u8]>,
        check_ack: Option<&Arc<dyn WriteCreditCheck>>,
    ) -> io::Result<()> {
        if let Some(ack) = check_ack {
            if ack.cached() {
                return Ok(());
            }
        }
        let deadline = now_instant() + DRIVE_RECONNECT_GRACE;
        let exact = async {
            let mut delay = Duration::ZERO;
            let mut backoff = DRIVE_INITIAL_BACKOFF;
            loop {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                match self.exact_match(id, file, payload).await {
                    Ok(true) => return Ok::<(), ()>(()),
                    Ok(false) => {},
                    Err(e) if crate::storage::is_drive_scope(&e) || is_auth_error(&e) => {
                        return Err(());
                    },
                    Err(_) => {},
                }
                delay = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(2));
            }
        };
        tokio::pin!(exact);
        let ack_clone = check_ack.cloned();
        let poll = async move {
            let Some(ack) = ack_clone else {
                return Ok::<Option<bool>, io::Error>(None);
            };
            let mut delay = DRIVE_INITIAL_BACKOFF;
            let mut backoff = DRIVE_INITIAL_BACKOFF;
            loop {
                tokio::time::sleep(delay).await;
                match ack.poll().await {
                    Ok(true) => return Ok(Some(true)),
                    Ok(false) => {},
                    Err(e) if crate::storage::is_drive_scope(&e) || is_auth_error(&e) => {
                        return Ok(None);
                    },
                    Err(_) => {},
                }
                delay = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(2));
            }
        };
        tokio::pin!(poll);
        let mut poll_active = check_ack.is_some();
        let mut tick = now_instant() + Duration::from_millis(DRIVE_INITIAL_BACKOFF_MS);
        loop {
            tokio::select! {
                r = &mut exact => {
                    return r.map_err(|()| io::Error::other("write not confirmed"));
                },
                r = &mut poll, if poll_active => {
                    poll_active = false;
                    if let Ok(Some(true)) = r {
                        return Ok(());
                    }
                },
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(tick)), if check_ack.is_some() => {
                    tick = now_instant() + Duration::from_millis(DRIVE_INITIAL_BACKOFF_MS);
                    if check_ack.is_some_and(|ack| ack.cached()) {
                        return Ok(());
                    }
                },
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                    return Err(io::Error::other("write not confirmed"));
                },
            }
        }
    }

    async fn read_ring_impl(&self, session: &str, entry: &Entry) -> io::Result<Option<Ring>> {
        let data = if entry.drive_description.is_empty() {
            match self.get_media(&entry.drive_id, DRIVE_MAX_ANNOUNCE).await {
                Ok(data) => data,
                Err(e) => return Err(e),
            }
        } else {
            match base64_decode(&entry.drive_description, Base64Alphabet::Std) {
                Ok(data) => data,
                Err(_) => return Ok(None),
            }
        };
        let r = {
            let mut unchecked = self.child.unchecked.lock();
            decode_ring(&data, session, &mut unchecked)
        };
        *self.child.bound_folder.lock() = self.shared.folder.clone();
        if r.is_some() && (self.shared.folder == "root" || self.shared.folder == "appDataFolder") {
            if self.shared.space == "appDataFolder" && !entry.drive_parent_id.is_empty() {
                *self.child.bound_folder.lock() = entry.drive_parent_id.clone();
            } else {
                let folder =
                    match self.read_file(&self.shared.folder.clone(), "id".to_string()).await {
                        Ok(folder) if !folder.id.is_empty() => folder,
                        Ok(_) => return Err(drive_scope_error()),
                        Err(e) => return Err(e),
                    };
                *self.child.bound_folder.lock() = folder.id;
            }
        }
        Ok(r)
    }

    async fn claim_announcement_impl(&self, table: &mut SlotTable, owner: &str) -> io::Result<()> {
        let last =
            table.slots.len().checked_sub(1).ok_or_else(|| io::Error::other("empty slot table"))?;
        let mut properties = HashMap::new();
        properties.insert(DRIVE_ADMISSION_PROPERTY.to_string(), owner.to_string());
        let file = DriveFile { properties, ..DriveFile::default() };
        let id = table.slots[last].clone();
        let name = format!("{}/s{}", table.name, last);
        self.write_file_impl(&id, &name, file, None, &[], None).await?;
        table.claimed = true;
        Ok(())
    }

    async fn read_frame_stream_impl(
        &self,
        id: &str,
        frame: &SlotFrame,
        out: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        let blocks = slot_blocks(frame.size);
        if blocks == 0 {
            return Err(io::Error::other("empty media frame"));
        }
        let wire = |i: usize| i * SLOT_BODY_HEADER + (i * SLOT_TAG_BLOCK).min(frame.size);
        let mut pos = 0usize;
        let mut previous_start = 0usize;
        let mut visibility_reads = 0usize;
        for attempt in 1..=DRIVE_MAX_ATTEMPTS as usize {
            if attempt > 1 {
                tokio::time::sleep(DRIVE_INITIAL_BACKOFF).await;
            }
            let before = pos;
            let first = (pos / SLOT_TAG_BLOCK).min(blocks - 1);
            let range = if first != 0 {
                Some(format!("bytes={}-{}", wire(first), wire(blocks) - 1))
            } else {
                None
            };
            let mut read_err: Option<io::Error> = None;
            let mut stale = false;
            match self.media_get_stream(id, range.as_deref()).await {
                Err(e) => {
                    if is_auth_error(&e) || crate::storage::is_drive_scope(&e) {
                        return Err(e);
                    }
                    if attempt == DRIVE_MAX_ATTEMPTS as usize {
                        return Err(e);
                    }
                    let first_retry =
                        attempt == 1 && (is_not_found(&e) || crate::storage::is_drive_range(&e));
                    let visibility_retry = crate::storage::is_drive_range(&e)
                        && visibility_reads < DRIVE_MEDIA_VISIBILITY_ATTEMPTS;
                    if !first_retry && !visibility_retry {
                        return Err(e);
                    }
                    visibility_reads += 1;
                    previous_start = before;
                    continue;
                },
                Ok((status, headers, stream)) => {
                    let from = if status == StatusCode::OK {
                        0
                    } else {
                        let expected =
                            format!("bytes {}-{}/{}", wire(first), wire(blocks) - 1, wire(blocks));
                        let actual = headers
                            .get("content-range")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        if actual != expected {
                            stale = true;
                            0
                        } else {
                            first
                        }
                    };
                    if !stale {
                        let outcome =
                            consume_media_stream(stream, frame, blocks, from, &mut pos, &out).await;
                        match outcome {
                            Ok(()) => return Ok(()),
                            Err((e, was_stale)) => {
                                stale = was_stale;
                                read_err = Some(e);
                            },
                        }
                    }
                },
            }
            if pos > before {
                visibility_reads = 0;
            }
            let first_retry = attempt == 1;
            let progress_retry =
                attempt < DRIVE_MAX_ATTEMPTS as usize && read_err.is_some() && pos > previous_start;
            let mut visibility_retry = stale;
            if visibility_retry {
                visibility_reads = visibility_reads.max(1);
                visibility_retry = visibility_reads < DRIVE_MEDIA_VISIBILITY_ATTEMPTS;
                visibility_reads += 1;
            }
            if attempt == DRIVE_MAX_ATTEMPTS as usize
                || (!first_retry && !progress_retry && !visibility_retry)
            {
                return Err(read_err
                    .unwrap_or_else(|| io::Error::other("Drive media read did not complete")));
            }
            previous_start = before;
        }
        Err(io::Error::other("Drive media read exhausted its retries"))
    }

    async fn find_id_by_name(&self, name: &str) -> io::Result<String> {
        let flat = flatten(name);
        let q = format!(
            "'{}' in parents and trashed = false and name = '{}'",
            quote_drive_value(&self.shared.folder),
            quote_drive_value(&flat)
        );
        let target = format!(
            "{}?fields=files(id,name)&q={}&supportsAllDrives=true",
            self.shared.endpoints.files,
            query_escape(&q)
        );
        let resp = self
            .request(DriveReq {
                method: Method::GET,
                target,
                content_type: String::new(),
                body: None,
                limit: 1 << 20,
                attempts: DRIVE_MAX_ATTEMPTS as usize,
                reserved_lane: false,
                media_announcement: false,
            })
            .await?;
        let parsed: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| io::Error::other(format!("failed to parse the Drive query: {e}")))?;
        parsed
            .get("files")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|f| f.get("id"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .ok_or_else(not_found)
    }

    async fn generic_list(&self, prefix: &str) -> io::Result<Vec<Entry>> {
        let flat = format!("{}~", flatten(prefix));
        let q = format!(
            "'{}' in parents and trashed = false and name contains '{}'",
            quote_drive_value(&self.shared.folder),
            quote_drive_value(&flat)
        );
        let mut page_token = String::new();
        let mut seen_names = HashSet::new();
        let mut entries = Vec::new();
        loop {
            let mut params = vec![
                ("fields", "nextPageToken,files(id,name,description)".to_string()),
                ("includeItemsFromAllDrives", "true".to_string()),
                ("pageSize", DRIVE_PAGE_SIZE.to_string()),
                ("q", q.clone()),
                ("spaces", self.shared.space.clone()),
                ("supportsAllDrives", "true".to_string()),
            ];
            if !page_token.is_empty() {
                params.push(("pageToken", page_token.clone()));
            }
            params.sort_by(|a, b| a.0.cmp(b.0));
            let target = format!(
                "{}?{}",
                self.shared.endpoints.files,
                params
                    .iter()
                    .map(|(k, v)| format!("{k}={}", query_escape(v)))
                    .collect::<Vec<_>>()
                    .join("&")
            );
            let resp = self
                .request(DriveReq {
                    method: Method::GET,
                    target,
                    content_type: String::new(),
                    body: None,
                    limit: 32 << 20,
                    attempts: DRIVE_MAX_ATTEMPTS as usize,
                    reserved_lane: false,
                    media_announcement: false,
                })
                .await?;
            let page: serde_json::Value = serde_json::from_slice(&resp.body)
                .map_err(|e| io::Error::other(format!("failed to parse the Drive listing: {e}")))?;
            if let Some(files) = page.get("files").and_then(|v| v.as_array()) {
                for item in files {
                    let f = parse_drive_file(item);
                    let Some(rest) = f.name.strip_prefix(&flat) else { continue };
                    if rest.is_empty() {
                        continue;
                    }
                    let name = rest.split(FLAT_SEPARATOR).next().unwrap_or_default().to_string();
                    if !seen_names.insert(name.clone()) {
                        continue;
                    }
                    entries.push(Entry {
                        name,
                        inline: None,
                        drive_id: f.id,
                        drive_description: f.description,
                        ..Entry::default()
                    });
                }
            }
            page_token =
                page.get("nextPageToken").and_then(|v| v.as_str()).unwrap_or_default().to_string();
            if page_token.is_empty() {
                break;
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }
}

struct PermitStream {
    inner: Box<dyn ChunkStream>,
    _permit: Option<OwnedSemaphorePermit>,
}

#[async_trait]
impl ChunkStream for PermitStream {
    async fn next_chunk(&mut self) -> io::Result<Option<Bytes>> {
        self.inner.next_chunk().await
    }
}

struct ByteReader {
    stream: Box<dyn ChunkStream>,
    buf: Bytes,
    offset: usize,
}

impl ByteReader {
    fn new(stream: Box<dyn ChunkStream>) -> Self {
        Self { stream, buf: Bytes::new(), offset: 0 }
    }

    async fn read_vec(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            if self.offset >= self.buf.len() {
                match self.stream.next_chunk().await? {
                    Some(chunk) if !chunk.is_empty() => {
                        self.buf = chunk;
                        self.offset = 0;
                    },
                    Some(_) => continue,
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "Drive media ended early",
                        ));
                    },
                }
            }
            let available = &self.buf[self.offset..];
            let take = (n - out.len()).min(available.len());
            out.extend_from_slice(&available[..take]);
            self.offset += take;
        }
        Ok(out)
    }

    /// 读最多 n 字节；EOF 返回 `None`（Go `io.ReadFull` + 额外字节检查语义）。
    async fn read_some(&mut self, n: usize) -> io::Result<Option<Vec<u8>>> {
        loop {
            if self.offset < self.buf.len() {
                let available = &self.buf[self.offset..];
                let take = n.min(available.len());
                let out = available[..take].to_vec();
                self.offset += take;
                return Ok(Some(out));
            }
            match self.stream.next_chunk().await? {
                Some(chunk) if !chunk.is_empty() => {
                    self.buf = chunk;
                    self.offset = 0;
                },
                Some(_) => continue,
                None => return Ok(None),
            }
        }
    }

    async fn read_exact(&mut self, n: usize) -> io::Result<Vec<u8>> {
        // 使用 read_vec 的连续性（保留 read_vec 便于语义对照）。
        self.read_vec(n).await
    }
}

async fn consume_media_stream(
    stream: Box<dyn ChunkStream>,
    frame: &SlotFrame,
    blocks: usize,
    from: usize,
    pos: &mut usize,
    out: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Result<(), (io::Error, bool)> {
    let mut reader = ByteReader::new(stream);
    for block in from..blocks {
        let tag = reader.read_exact(SLOT_BODY_HEADER).await.map_err(|e| (e, false))?;
        let seq = i64::from_be_bytes(tag.as_slice().try_into().unwrap_or_default());
        if seq != frame.seq {
            let stale = block == from && seq >= 0 && seq < frame.seq;
            return Err((drive_range_error(), stale));
        }
        let mut at = block * SLOT_TAG_BLOCK;
        let end = (at + SLOT_TAG_BLOCK).min(frame.size);
        while at < end {
            let mut size = SLOT_READ_CHUNK.min(end - at);
            if at == 0 {
                size = size.min(4 << 10);
            }
            let chunk = reader.read_exact(size).await.map_err(|e| (e, false))?;
            if at == *pos {
                out.send(chunk.clone())
                    .await
                    .map_err(|_| (io::Error::other("slot reader body channel closed"), false))?;
                *pos += chunk.len();
            }
            at += size;
        }
    }
    // 必须在声明长度处 EOF（Go `io.ReadFull(resp.Body, tag[:1]) != io.EOF`）。
    if let Some(extra) = reader.read_some(1).await.map_err(|e| (e, false))? {
        if !extra.is_empty() {
            return Err((
                io::Error::other("Drive media did not end at the declared length"),
                false,
            ));
        }
    }
    Ok(())
}

// ── Storage trait（Drive 的 WAL/公告通用面；Go 槽位面由 SlotStore 承载）────

#[async_trait]
impl Storage for DriveStorage {
    async fn put(&self, name: &str, data: &[u8]) -> io::Result<()> {
        let mut raw = [0u8; 16];
        let _ = RandomId::fill_bytes(&mut raw);
        let id = hex_encode(&raw, HexCase::Lower);
        let (description, payload) = if data.len() <= DRIVE_INLINE_LIMIT {
            (base64_encode(data, Base64Alphabet::Std, true), None)
        } else {
            (String::new(), Some(data))
        };
        let file = DriveFile { description, ..DriveFile::default() };
        self.write_file_impl(&id, name, file, payload, &[], None).await
    }

    async fn get(&self, name: &str) -> io::Result<Vec<u8>> {
        let id = self.find_id_by_name(name).await?;
        let f = self
            .read_file(&id, "description".to_string())
            .await
            .map_err(|e| if is_not_found(&e) { not_found() } else { e })?;
        if !f.description.is_empty() {
            return base64_decode(&f.description, Base64Alphabet::Std).map_err(|e| {
                io::Error::other(format!("the inline data is not valid base64: {e}"))
            });
        }
        self.get_media(&id, 32 << 20).await
    }

    async fn delete(&self, name: &str) -> io::Result<()> {
        match self.lookup_impl(name, true).await {
            Ok(mut ids) => {
                ids.remove("");
                let mut keys: Vec<String> = ids.into_keys().collect();
                keys.sort();
                for id in keys {
                    self.delete_file_impl(&id).await?;
                }
                Ok(())
            },
            Err(e) if crate::storage::is_drive_scope(&e) => {
                // 通用名（非 sessions/streams 布局）：删自身 + 展平前缀子树。
                if let Ok(id) = self.find_id_by_name(name).await {
                    self.delete_file_impl(&id).await?;
                }
                let flat = format!("{}~", flatten(name));
                let q = format!(
                    "'{}' in parents and trashed = false and name contains '{}'",
                    quote_drive_value(&self.shared.folder),
                    quote_drive_value(&flat)
                );
                let target = format!(
                    "{}?fields=files(id,name)&q={}&supportsAllDrives=true",
                    self.shared.endpoints.files,
                    query_escape(&q)
                );
                let resp = self
                    .request(DriveReq {
                        method: Method::GET,
                        target,
                        content_type: String::new(),
                        body: None,
                        limit: 32 << 20,
                        attempts: DRIVE_MAX_ATTEMPTS as usize,
                        reserved_lane: false,
                        media_announcement: false,
                    })
                    .await?;
                let parsed: serde_json::Value =
                    serde_json::from_slice(&resp.body).map_err(|e| {
                        io::Error::other(format!("failed to parse the Drive query: {e}"))
                    })?;
                if let Some(files) = parsed.get("files").and_then(|v| v.as_array()) {
                    let mut ids: Vec<String> = files
                        .iter()
                        .filter_map(|f| {
                            f.get("id").and_then(|v| v.as_str()).map(ToString::to_string)
                        })
                        .collect();
                    ids.sort();
                    for id in ids {
                        self.delete_file_impl(&id).await?;
                    }
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    async fn list(&self, prefix: &str) -> io::Result<Vec<Entry>> {
        if prefix == SESSIONS_DIR || prefix == STREAMS_DIR {
            let mut entries: Vec<Entry> = self
                .lookup_impl(prefix, false)
                .await?
                .into_values()
                .filter(|e| !e.name.is_empty())
                .collect();
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            return Ok(entries);
        }
        self.generic_list(prefix).await
    }

    async fn close(&self) -> io::Result<()> {
        match &self.sink {
            Sink::Session(session) => session.close(),
            // Go 基座 `Close` 关池 + tokenClient idle；hyper-util 无 close-idle API
            // ⇒ 丢基座客户端（登记差异：关闭后本基座不再可发请求）。
            Sink::Base(cell) => {
                let _ = cell.lock().take();
            },
        }
        Ok(())
    }

    fn session(&self) -> Option<Arc<dyn Storage>> {
        Some(Arc::new(DriveStorage {
            shared: Arc::clone(&self.shared),
            sink: Sink::Session(SessionTransport::new(Arc::clone(&self.shared.pool.xmux))),
            inflight: Arc::new(Semaphore::new(DRIVE_MAX_INFLIGHT)),
            reserved: Arc::new(Semaphore::new(DRIVE_RESERVED_INFLIGHT)),
            child: DriveChildState {
                unchecked: parking_lot::Mutex::new(HashMap::new()),
                bound_folder: parking_lot::Mutex::new(self.child.bound_folder.lock().clone()),
            },
        }))
    }

    fn as_slot_store(&self) -> Option<&dyn SlotStore> {
        Some(self)
    }

    fn slot_store(self: Arc<Self>) -> Option<Arc<dyn SlotStore>> {
        Some(self)
    }
}

#[async_trait]
impl SlotStore for DriveStorage {
    async fn take_ids(&self, depth: usize) -> io::Result<Vec<String>> {
        self.take_ids_impl(depth).await
    }

    async fn read_file(&self, id: &str, fields: &str) -> io::Result<DriveFile> {
        DriveStorage::read_file(self, id, fields.to_string()).await
    }

    async fn write_file(
        &self,
        id: &str,
        name: &str,
        file: DriveFile,
        payload: Option<&[u8]>,
        tag: &[u8],
        check_ack: Option<Arc<dyn WriteCreditCheck>>,
    ) -> io::Result<()> {
        self.write_file_impl(id, name, file, payload, tag, check_ack).await
    }

    async fn read_frame_stream(
        &self,
        id: &str,
        frame: &SlotFrame,
        out: tokio::sync::mpsc::Sender<Vec<u8>>,
        _verified: Arc<std::sync::atomic::AtomicI64>,
    ) -> io::Result<()> {
        self.read_frame_stream_impl(id, frame, out).await
    }

    async fn read_ring(&self, session: &str, entry: &Entry) -> io::Result<Option<Ring>> {
        self.read_ring_impl(session, entry).await
    }

    async fn claim_announcement(&self, table: &mut SlotTable, owner: &str) -> io::Result<()> {
        self.claim_announcement_impl(table, owner).await
    }

    async fn lookup(&self, path: &str, cleanup: bool) -> io::Result<HashMap<String, Entry>> {
        self.lookup_impl(path, cleanup).await
    }

    async fn delete_file(&self, id: &str) -> io::Result<()> {
        self.delete_file_impl(id).await
    }

    async fn get_media(&self, id: &str, limit: usize) -> io::Result<Vec<u8>> {
        DriveStorage::get_media(self, id, limit).await
    }

    fn cooling(&self) -> bool {
        DriveStorage::cooling(self)
    }

    fn app_data_folder(&self) -> bool {
        self.shared.space == "appDataFolder"
    }

    fn is_unchecked(&self, id: &str) -> bool {
        self.child.unchecked.lock().contains_key(id)
    }

    fn media_lanes(&self) -> usize {
        self.shared.media_lanes
    }
}

// ── 编解码/编码辅助 ────────────────────────────────────────────────────────

fn parse_drive_file(value: &serde_json::Value) -> DriveFile {
    let mut f = DriveFile::default();
    let s = |key: &str| value.get(key).and_then(|v| v.as_str()).unwrap_or_default().to_string();
    f.name = s("name");
    f.id = s("id");
    f.description = s("description");
    f.mime_type = s("mimeType");
    f.created_time = s("createdTime");
    f.trashed = value.get("trashed").and_then(|v| v.as_bool()).unwrap_or(false);
    if let Some(props) = value.get("properties").and_then(|v| v.as_object()) {
        for (k, v) in props {
            if let Some(s) = v.as_str() {
                f.properties.insert(k.clone(), s.to_string());
            }
        }
    }
    if let Some(arr) = value.get("parents").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                f.parents.push(s.to_string());
            }
        }
    }
    f
}

fn encode_drive_file(f: &DriveFile) -> Vec<u8> {
    let mut out = String::from("{");
    let mut first = true;
    let mut push = |key: &str, value: String| {
        if !first {
            out.push(',');
        }
        first = false;
        out.push('"');
        out.push_str(key);
        out.push_str("\":");
        out.push_str(&value);
    };
    if !f.properties.is_empty() {
        let map: BTreeMap<&String, &String> = f.properties.iter().collect();
        push("properties", serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_string()));
    }
    if !f.mime_type.is_empty() {
        push("mimeType", serde_json::to_string(&f.mime_type).unwrap_or_default());
    }
    if f.trashed {
        push("trashed", "true".to_string());
    }
    if !f.created_time.is_empty() {
        push("createdTime", serde_json::to_string(&f.created_time).unwrap_or_default());
    }
    if !f.id.is_empty() {
        push("id", serde_json::to_string(&f.id).unwrap_or_default());
    }
    if !f.name.is_empty() {
        push("name", serde_json::to_string(&f.name).unwrap_or_default());
    }
    if !f.description.is_empty() {
        push("description", serde_json::to_string(&f.description).unwrap_or_default());
    }
    if !f.parents.is_empty() {
        push("parents", serde_json::to_string(&f.parents).unwrap_or_default());
    }
    out.push('}');
    out.into_bytes()
}

fn random_boundary() -> String {
    let mut raw = [0u8; 16];
    let _ = RandomId::fill_bytes(&mut raw);
    hex_encode(&raw, HexCase::Lower)
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

/// Go `multipartBody`：metadata + 每 256KiB 块前缀 `tag` 的媒体体。
fn multipart_body(metadata: &[u8], data: &[u8], tag: &[u8]) -> (Vec<u8>, String) {
    loop {
        let boundary = random_boundary();
        let mid = format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n");
        let mut strict = Vec::with_capacity(
            256 + metadata.len() + data.len() + tag.len() * slot_blocks(data.len()),
        );
        strict.extend_from_slice(
            format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n")
                .as_bytes(),
        );
        strict.extend_from_slice(metadata);
        strict.extend_from_slice(mid.as_bytes());
        for block in data.chunks(SLOT_TAG_BLOCK) {
            strict.extend_from_slice(tag);
            strict.extend_from_slice(block);
        }
        strict.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        if count_subslice(&strict, boundary.as_bytes()) == 3 {
            return (strict, format!("multipart/related; boundary={boundary}"));
        }
    }
}

/// Go `flatten`：`/` → `~`。
fn flatten(name: &str) -> String {
    name.replace('/', FLAT_SEPARATOR)
}

/// Go `driveQueryEscapes`：`\` → `\\`、`'` → `\'`。
fn quote_drive_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

/// Go `url.QueryEscape` 同规则。
fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            },
            b' ' => out.push('+'),
            other => out.extend(format!("%{other:02X}").chars()),
        }
    }
    out
}

fn path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            },
            other => out.extend(format!("%{other:02X}").chars()),
        }
    }
    out
}

pub(crate) fn jitter(backoff: Duration) -> Duration {
    let half = backoff / 2;
    if half.is_zero() {
        return backoff;
    }
    let mut buf = [0u8; 8];
    let _ = RandomId::fill_bytes(&mut buf);
    let pick = u64::from_le_bytes(buf) % half.as_nanos() as u64;
    half + Duration::from_nanos(pick)
}

fn rate_limited(payload: &[u8]) -> bool {
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    let Some(error) = parsed.get("error") else { return false };
    if error.get("status").and_then(|v| v.as_str()) == Some("RESOURCE_EXHAUSTED") {
        return true;
    }
    error.get("errors").and_then(|v| v.as_array()).is_some_and(|arr| {
        arr.iter().any(|item| {
            matches!(
                item.get("reason").and_then(|v| v.as_str()),
                Some("rateLimitExceeded" | "userRateLimitExceeded" | "sharingRateLimitExceeded")
            )
        })
    })
}

fn retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

// ── 日期解析（无新依赖：RFC3339Nano 与 IMF-fixdate）────────────────────────

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((if month > 2 { month - 3 } else { month + 9 }) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_hms(s: &str) -> Option<(u32, u32, u32, u32)> {
    let (hms, frac) = match s.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let mut parts = hms.split(':');
    let h: u32 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let sec: u32 = parts.next()?.parse().ok()?;
    let nanos = match frac {
        Some(frac) => {
            let digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).collect();
            let mut v: u64 = digits.parse().ok()?;
            for _ in digits.len()..9 {
                v *= 10;
            }
            v as u32
        },
        None => 0,
    };
    Some((h, m, sec, nanos))
}

fn parse_rfc3339(s: &str) -> Option<SystemTime> {
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let rest = time.strip_suffix('Z').unwrap_or(time);
    let (h, m, sec, nanos) = if let Some(stripped) = rest.split('+').next().filter(|x| x.len() == 8)
    {
        parse_hms(stripped)?
    } else {
        parse_hms(rest)?
    };
    let days = days_from_civil(year, month, day);
    let base = days
        .checked_mul(86_400)?
        .checked_add(i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(sec))?;
    if base >= 0 {
        UNIX_EPOCH.checked_add(Duration::new(base as u64, nanos))
    } else {
        UNIX_EPOCH.checked_sub(Duration::new((-base) as u64, 0))
    }
}

pub(crate) fn parse_http_date(s: &str) -> Option<SystemTime> {
    // IMF-fixdate: "Wed, 21 Oct 2015 07:28:00 GMT"
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 6 {
        return None;
    }
    let day: u32 = parts[1].parse().ok()?;
    let month = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let (h, m, sec, _) = parse_hms(parts[4])?;
    let days = days_from_civil(year, month, day);
    let base = days
        .checked_mul(86_400)?
        .checked_add(i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(sec))?;
    if base >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(base as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs((-base) as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatten_and_quotes_match_go() {
        assert_eq!(flatten("streams/abc/c2s/s0"), "streams~abc~c2s~s0");
        assert_eq!(quote_drive_value("a'b\\c"), "a\\'b\\\\c");
        assert_eq!(query_escape("'x'"), "%27x%27");
        assert_eq!(path_escape("a b"), "a%20b");
    }

    #[test]
    fn multipart_block_tags_layout() {
        let tag = 7i64.to_be_bytes();
        let data: Vec<u8> = (0..(SLOT_TAG_BLOCK + 5)).map(|i| (i % 251) as u8).collect();
        let (body, ct) = multipart_body(b"{meta}", &data, &tag);
        let boundary = ct.strip_prefix("multipart/related; boundary=").expect("boundary");
        assert_eq!(count_subslice(&body, boundary.as_bytes()), 3);
        let head = format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{{meta}}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        assert!(body.starts_with(head.as_bytes()));
        // 第一块：tag + 256KiB；第二块：tag + 5B；尾部 boundary 收口。
        let after = &body[head.len()..];
        assert_eq!(&after[..8], &tag);
        let block1 = &after[8..8 + SLOT_TAG_BLOCK];
        assert_eq!(block1, &data[..SLOT_TAG_BLOCK]);
        let rest = &after[8 + SLOT_TAG_BLOCK..];
        assert_eq!(&rest[..8], &tag);
        assert_eq!(&rest[8..13], &data[SLOT_TAG_BLOCK..]);
        assert_eq!(&rest[13..], format!("\r\n--{boundary}--\r\n").as_bytes());
    }

    #[test]
    fn drive_file_json_matches_go_field_order_and_escape() {
        let mut properties = HashMap::new();
        properties.insert("xdrivePrev".to_string(), "q\"v".to_string());
        let file = DriveFile {
            properties,
            mime_type: "application/octet-stream".to_string(),
            trashed: false,
            created_time: String::new(),
            id: "id-1".to_string(),
            name: "streams~s~c2s~s0".to_string(),
            description: "desc".to_string(),
            parents: vec!["folder".to_string()],
        };
        let bytes = encode_drive_file(&file);
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            r#"{"properties":{"xdrivePrev":"q\"v"},"mimeType":"application/octet-stream","id":"id-1","name":"streams~s~c2s~s0","description":"desc","parents":["folder"]}"#
        );
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let round = parse_drive_file(&parsed);
        assert_eq!(round.name, file.name);
        assert_eq!(round.properties, file.properties);
        assert_eq!(round.parents, file.parents);
    }

    #[test]
    fn rfc3339_and_http_date_parse() {
        let t = parse_rfc3339("1970-01-01T00:00:01.250Z").unwrap();
        assert_eq!(t.duration_since(UNIX_EPOCH).unwrap(), Duration::from_millis(1250));
        let t = parse_rfc3339("2024-02-29T12:34:56Z").unwrap();
        assert!(t.duration_since(UNIX_EPOCH).unwrap().as_secs() > 1_700_000_000);
        let h = parse_http_date("Thu, 01 Jan 1970 00:00:10 GMT").unwrap();
        assert_eq!(h.duration_since(UNIX_EPOCH).unwrap(), Duration::from_secs(10));
        assert!(parse_rfc3339("bad").is_none());
        assert!(parse_http_date("bad").is_none());
    }

    #[test]
    fn auth_error_display_and_detect() {
        let err = auth_error("invalid_grant");
        assert!(is_auth_error(&err));
        assert!(err.to_string().starts_with(
            "Google rejected the OAuth credentials (invalid_grant); create a new refresh token"
        ));
        assert_eq!(auth_code_of(&err).as_deref(), Some("invalid_grant"));
        assert!(!is_auth_error(&io::Error::other("plain")));
    }

    #[test]
    fn retryable_and_rate_limit() {
        assert!(rate_limited(br#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#));
        assert!(rate_limited(br#"{"error":{"status":"RESOURCE_EXHAUSTED"}}"#));
        assert!(!rate_limited(br#"{"error":{"errors":[{"reason":"forbidden"}]}}"#));
        for code in [429, 500, 502, 503, 504] {
            assert!(retryable_status(code));
        }
        assert!(!retryable_status(400));
    }
}
