//! `template` 后端——REST API 模板化对象存储。对应 Go `template.go`。
//!
//! 四操作（put/get/list/delete）各由一条 op 模板描述（method/url/headers/body），
//! `{folder}`/`{secretN}`/`{name}`/`{prefix}`/`{data}`/`{token}` 变量替换；
//! `hrefPath` 使操作两步化（Yandex Disk 形态：第一跳应答 JSON，取 `hrefPath`
//! 处的 URL 原样发第二跳——不带 auth 与自定义头，Go `presigned` 语义）；
//! `retry.status`/`retry.rateReason` 决定可重试面；`namesRegex` 捕获 list 条目名。
//!
//! 会话视图（Go `templateStorage.session`）：基座用独立客户端（token 请求与
//! 共享层操作），会话经 `SessionTransport` 走 XMUX 连接池。

use std::{
    collections::{BTreeMap, HashSet},
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{Method, StatusCode, Uri};
use regex::Regex;
use skeleton_infra::fx::{CancelSource, cancel_pair};
use std_ext::encode::{Base64Alphabet, base64_encode};
use tokio::sync::Semaphore;
use xray_transport::{dialer::StreamSettings, retry::exponential_backoff_if};

use crate::{
    client::{
        BodyCap, BodyLimit, ClientCore, ConnPool, DRIVE_BACKOFF_BUDGET, DRIVE_INITIAL_BACKOFF_MS,
        DRIVE_MAX_ATTEMPTS, DRIVE_MAX_INFLIGHT, DRIVE_TIMEOUT, MAX_TEMPLATE_CONCURRENCY,
        OutRequest, SessionTransport, UnitClient, response_too_large,
    },
    config::Config,
    jsonpath::{json_number, json_string, json_walk},
    params::MAX_SEGMENT_BYTES,
    storage::{Entry, Storage, adapter_permanent_error, is_adapter_permanent, not_found},
};

/// 展平分隔符（Go `flatSeparator`，drive.go 定义、template 复用）。
pub(crate) const FLAT_SEPARATOR: &str = "~";

/// 响应体上限（Go `template.go` 常量）。
const ADAPTER_MAX_LIST_RESPONSE: usize = 32 << 20;
const ADAPTER_MAX_METADATA_BODY: usize = 1 << 20;
const ADAPTER_MAX_ERROR_BODY: usize = 64 << 10;
/// token 寿命上限（Go `min(lifetime, 365*24*60*60)`）。
const TOKEN_MAX_LIFETIME_SECS: i64 = 365 * 24 * 60 * 60;

/// 名字展平（Go `flatten`）：`/` → `~`。
#[must_use]
pub(crate) fn flatten(name: &str) -> String {
    name.replace('/', FLAT_SEPARATOR)
}

/// 模板变量替换（Go `subst`）：`{key}` 全量替换；无 `{` 直返。
#[must_use]
fn subst(tmpl: &str, vars: &BTreeMap<String, String>) -> String {
    if tmpl.is_empty() || !tmpl.contains('{') {
        return tmpl.to_string();
    }
    let mut out = tmpl.to_string();
    for (key, value) in vars {
        out = out.replace(&format!("{{{key}}}"), value);
    }
    out
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

// ── 模板结构（Go authTemplate/opTemplate/retryTemplate/storageTemplate）──────

#[derive(Debug, Default)]
struct AuthTemplate {
    kind: String,
    header: BTreeMap<String, String>,
    username: String,
    password: String,
    token_url: String,
    form: BTreeMap<String, String>,
    token_path: String,
    expiry_path: String,
}

#[derive(Debug, Default, Clone)]
struct OpTemplate {
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body: String,
    names_regex: String,
    /// 分页：从列表 JSON 取下一 token，经 QueryEscape 填入 URL 的 `{pageToken}`。
    next_page_path: String,
    href_path: String,
    href_method: String,
    /// 第二跳（Go `presigned`）：URL 原样、不带 auth（headers 天然空——合成 op）。
    presigned: bool,
}

#[derive(Debug, Default)]
struct RetryTemplate {
    status: Vec<i64>,
    rate_reason: String,
}

#[derive(Debug)]
struct StorageTemplate {
    flatten: bool,
    concurrency: i64,
    auth: AuthTemplate,
    put: OpTemplate,
    get: OpTemplate,
    delete: OpTemplate,
    list: OpTemplate,
    retry: RetryTemplate,
    names: Regex,
}

fn field_str(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> io::Result<String> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(s)) => Ok(s.clone()),
        Some(other) => Err(invalid(&format!("template {key} must be a string, got {other}"))),
    }
}

fn field_map(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> io::Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => {},
        Some(serde_json::Value::Object(map)) => {
            for (k, v) in map {
                let Some(s) = v.as_str() else {
                    return Err(invalid(&format!("template {key}.{k} must be a string, got {v}")));
                };
                out.insert(k.clone(), s.to_string());
            }
        },
        Some(other) => {
            return Err(invalid(&format!("template {key} must be an object, got {other}")));
        },
    }
    Ok(out)
}

fn field_bool(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> io::Result<bool> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(other) => Err(invalid(&format!("template {key} must be a bool, got {other}"))),
    }
}

fn field_i64(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> io::Result<i64> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(n) => n
            .as_i64()
            .ok_or_else(|| invalid(&format!("template {key} must be an integer, got {n}"))),
    }
}

fn field_strings(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> io::Result<Vec<i64>> {
    let mut out = Vec::new();
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => {},
        Some(serde_json::Value::Array(items)) => {
            for item in items {
                let n = item.as_i64().ok_or_else(|| {
                    invalid(&format!("template {key} must be an array of integers, got {item}"))
                })?;
                out.push(n);
            }
        },
        Some(other) => {
            return Err(invalid(&format!(
                "template {key} must be an array of integers, got {other}"
            )));
        },
    }
    Ok(out)
}

impl AuthTemplate {
    fn parse(v: &serde_json::Value) -> io::Result<Self> {
        let obj = v.as_object().ok_or_else(|| invalid("template auth must be an object"))?;
        Ok(Self {
            kind: field_str(obj, "type")?,
            header: field_map(obj, "header")?,
            username: field_str(obj, "username")?,
            password: field_str(obj, "password")?,
            token_url: field_str(obj, "tokenUrl")?,
            form: field_map(obj, "form")?,
            token_path: field_str(obj, "tokenPath")?,
            expiry_path: field_str(obj, "expiryPath")?,
        })
    }
}

impl OpTemplate {
    fn parse(v: &serde_json::Value) -> io::Result<Self> {
        let obj = v.as_object().ok_or_else(|| invalid("template op must be an object"))?;
        Ok(Self {
            method: field_str(obj, "method")?,
            url: field_str(obj, "url")?,
            headers: field_map(obj, "headers")?,
            body: field_str(obj, "body")?,
            names_regex: field_str(obj, "namesRegex")?,
            next_page_path: field_str(obj, "nextPagePath")?,
            href_path: field_str(obj, "hrefPath")?,
            href_method: field_str(obj, "hrefMethod")?,
            presigned: false,
        })
    }
}

impl RetryTemplate {
    fn parse(v: &serde_json::Value) -> io::Result<Self> {
        let obj = v.as_object().ok_or_else(|| invalid("template retry must be an object"))?;
        Ok(Self {
            status: field_strings(obj, "status")?,
            rate_reason: field_str(obj, "rateReason")?,
        })
    }
}

impl StorageTemplate {
    fn parse(v: &serde_json::Value) -> io::Result<Self> {
        let obj = v.as_object().ok_or_else(|| invalid("invalid template: not an object"))?;
        let op = |key: &str| -> io::Result<OpTemplate> {
            match obj.get(key) {
                None | Some(serde_json::Value::Null) => Ok(OpTemplate::default()),
                Some(v) => OpTemplate::parse(v),
            }
        };
        let put = op("put")?;
        let get = op("get")?;
        let list = op("list")?;
        let delete = op("delete")?;
        if put.url.is_empty() || get.url.is_empty() || list.url.is_empty() || delete.url.is_empty()
        {
            return Err(invalid("template needs put, get, list and delete operations"));
        }
        if list.names_regex.is_empty() {
            return Err(invalid("template list needs a namesRegex"));
        }
        if !list.next_page_path.is_empty() && !list.url.contains("{pageToken}") {
            return Err(invalid("paginated template list URL needs {pageToken}"));
        }
        let names =
            Regex::new(&list.names_regex).map_err(|e| invalid(&format!("bad namesRegex: {e}")))?;
        // captures_len 含第 0 组（整段匹配）；Go NumSubexp >= 1 等价 >= 2。
        if names.captures_len() < 2 {
            return Err(invalid("namesRegex needs one capture group"));
        }
        Ok(Self {
            flatten: field_bool(obj, "flatten")?,
            concurrency: field_i64(obj, "concurrency")?,
            auth: match obj.get("auth") {
                Some(v) if !v.is_null() => AuthTemplate::parse(v)?,
                _ => AuthTemplate::default(),
            },
            put,
            get,
            delete,
            list,
            retry: match obj.get("retry") {
                Some(v) if !v.is_null() => RetryTemplate::parse(v)?,
                _ => RetryTemplate::default(),
            },
            names,
        })
    }
}

// ── 重试错误分类（Go do() 的 continue / 立即返回两路）────────────────────────

#[derive(Debug)]
enum OpError {
    /// 传输/读响应/token/认证失败（Go `continue` 重试路径）。
    Retry(String),
    /// 服务应答了配置为可重试的状态码（Go `the service answered N`）。
    RetryStatus(u16),
    /// 不可重试——请求构建失败等（Go 立即返回路径）。
    Fatal(String),
    /// 永久错误（Go `adapterPermanentError`）：停止重试且以 typed 错误上抛。
    Permanent(String),
}

impl OpError {
    fn retryable(&self) -> bool {
        matches!(self, Self::Retry(_) | Self::RetryStatus(_))
    }
}

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retry(message) | Self::Fatal(message) | Self::Permanent(message) => {
                write!(f, "{message}")
            },
            Self::RetryStatus(status) => write!(f, "the service answered {status}"),
        }
    }
}

/// token 等待者守卫（Go `defer waiters--; if waiters==0 ... cancel()`）。
struct TokenWaiterGuard<'a> {
    shared: &'a TemplateShared,
    flight: &'a Arc<TokenFlight>,
}

impl Drop for TokenWaiterGuard<'_> {
    fn drop(&mut self) {
        let last = self.flight.waiters.fetch_sub(1, Ordering::SeqCst) == 1;
        if !last {
            return;
        }
        let mut state = self.shared.token.lock();
        if state.flight.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, self.flight)) {
            state.flight = None;
            self.flight.cancel.cancel();
        }
    }
}

fn now_instant() -> Instant {
    xray_frame::compat::clock().now_instant()
}

fn base_vars_from(folder: &str, secrets: &[String]) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    vars.insert("folder".to_string(), folder.to_string());
    for (i, secret) in secrets.iter().enumerate() {
        vars.insert(format!("secret{i}"), secret.clone());
    }
    vars
}

/// Go `url.QueryEscape`：unreserved 保留，空格转 `+`，其余 `%XX` 大写。
fn query_escape(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            },
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(HEX[usize::from(byte >> 4)] as char);
                out.push(HEX[usize::from(byte & 0x0F)] as char);
            },
        }
    }
    out
}

/// token 寿命（Go `fetchTemplateToken` 尾部）：缺省 3600s；上限 365 天；>60s 扣 60s。
fn token_lifetime(expiry: i64) -> Duration {
    let mut lifetime = if expiry > 0 { expiry } else { 3600 };
    lifetime = lifetime.min(TOKEN_MAX_LIFETIME_SECS);
    if lifetime > 60 {
        lifetime -= 60;
    }
    Duration::from_secs(u64::try_from(lifetime).unwrap_or(0))
}

impl TemplateShared {
    /// 关闭：置 closed（拒绝新取 token）、取消在飞请求、等在飞任务收净（Go `closeTokenWorkers`）。
    async fn close_token_workers(&self) {
        {
            let mut state = self.token.lock();
            state.closed = true;
            if let Some(flight) = state.flight.take() {
                flight.cancel.cancel();
            }
        }
        let mut active = self.token_active.subscribe();
        loop {
            let count = *active.borrow();
            if count == 0 {
                break;
            }
            if active.changed().await.is_err() {
                break;
            }
        }
    }
}

async fn fetch_template_token(shared: &TemplateShared) -> io::Result<(String, Duration)> {
    let vars = base_vars_from(&shared.folder, &shared.secrets);
    let form = shared
        .tmpl
        .auth
        .form
        .iter()
        .map(|(k, v)| format!("{}={}", query_escape(k), query_escape(&subst(v, &vars))))
        .collect::<Vec<_>>()
        .join("&");
    let uri: Uri =
        shared.tmpl.auth.token_url.parse().map_err(|e| {
            adapter_permanent_error(format!("failed to build the token request: {e}"))
        })?;
    let scheme = uri.scheme_str().unwrap_or("");
    if (scheme != "http" && scheme != "https") || uri.host().is_none_or(str::is_empty) {
        return Err(adapter_permanent_error("token URL must be an http(s) URL with an authority"));
    }
    let limit_for: BodyLimit = Arc::new(|status: StatusCode| {
        BodyCap::error(if status == StatusCode::OK {
            ADAPTER_MAX_METADATA_BODY
        } else {
            ADAPTER_MAX_ERROR_BODY
        })
    });
    let (status, payload) = match shared
        .token_client
        .round_trip_limited(
            OutRequest {
                method: Method::POST,
                uri,
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )],
                body: Some(Bytes::from(form)),
            },
            DRIVE_TIMEOUT,
            Some(limit_for),
        )
        .await
    {
        Ok(result) => result,
        Err(e) => {
            if let Some((status, limit)) = response_too_large(&e) {
                let code = status.as_u16();
                let permanent = (400..500).contains(&code) && code != 408 && code != 429;
                let msg = format!(
                    "failed to read the token response: adapter response exceeds the {limit} byte cap"
                );
                return Err(if permanent {
                    adapter_permanent_error(msg)
                } else {
                    io::Error::other(msg)
                });
            }
            return Err(io::Error::other(format!("failed to fetch the token: {e}")));
        },
    };
    let code = status.as_u16();
    let permanent_status = (400..500).contains(&code) && code != 408 && code != 429;
    if status != StatusCode::OK {
        let msg = format!("the token endpoint answered {code}");
        return Err(if permanent_status {
            adapter_permanent_error(msg)
        } else {
            io::Error::other(msg)
        });
    }
    let path = if shared.tmpl.auth.token_path.is_empty() {
        "access_token"
    } else {
        shared.tmpl.auth.token_path.as_str()
    };
    let token = json_string(&payload, path);
    if token.is_empty() {
        return Err(adapter_permanent_error(format!("the token response has no token at {path}")));
    }
    let expiry = if shared.tmpl.auth.expiry_path.is_empty() {
        0
    } else {
        json_number(&payload, &shared.tmpl.auth.expiry_path)
    };
    Ok((token, token_lifetime(expiry)))
}

// ── 存储（Go templateShared/templateStorage）────────────────────────────────

type TokenResult = Result<String, (String, bool)>;

#[derive(Default)]
struct TokenState {
    token: String,
    expiry: Option<Instant>,
    flight: Option<Arc<TokenFlight>>,
    closed: bool,
}

struct TokenFlight {
    result: tokio::sync::watch::Sender<Option<TokenResult>>,
    cancel: CancelSource,
    waiters: AtomicUsize,
}

/// 会话间共享面（Go `templateShared`）：池、模板、token 状态、folder/secrets。
struct TemplateShared {
    pool: Arc<ConnPool>,
    tmpl: StorageTemplate,
    /// token 端点独立客户端（Go `tokenClient`）。
    token_client: UnitClient,
    folder: String,
    secrets: Vec<String>,
    /// oauth2 token 缓存 + 单飞（Go `tokenMu`/`tokenExpiry`/`tokenFlight`）。
    token: parking_lot::Mutex<TokenState>,
    /// 在飞 token 任务计数（Go `tokenWG.Wait`）。
    token_active: tokio::sync::watch::Sender<usize>,
}

/// `template` 对象存储后端。基座实例（`Sink::Base`）用独立客户端；
/// 会话视图（`Sink::Session`，[`Storage::session`]）走 XMUX 连接池。
pub struct TemplateStorage {
    shared: Arc<TemplateShared>,
    sink: Sink,
    inflight: Arc<Semaphore>,
    conc: usize,
}

#[allow(
    clippy::large_enum_variant,
    reason = "基座独立请求客户端 vs 会话传输句柄（32B）是 Go templateStorage 双形态的固有尺寸；单存储仅两实例，不装箱"
)]
enum Sink {
    Base(UnitClient),
    Session(SessionTransport),
}

impl TemplateStorage {
    /// 按流设置 + 配置构造（Go `newTemplateStorage`）。
    ///
    /// 直接构造**不进**共享实例表（Go 测试同款绕行；生产路径走
    /// [`crate::storage::new_storage_owner`] 的共享去重 + refcount）。
    ///
    /// # Errors
    /// 模板缺失/非法、四操作 URL 缺失、namesRegex 非法、xmux/安全层配置非法。
    pub fn new(settings: &StreamSettings, config: &Config) -> io::Result<Self> {
        let Some(tmpl_json) = config.template.as_ref() else {
            return Err(invalid("invalid template: empty"));
        };
        let tmpl = StorageTemplate::parse(tmpl_json)?;
        // Go：conc <= 0 → driveMaxInflight；> maxTemplateConcurrency 截到上限。
        let conc = if tmpl.concurrency <= 0 {
            DRIVE_MAX_INFLIGHT
        } else {
            usize::try_from(tmpl.concurrency)
                .unwrap_or(MAX_TEMPLATE_CONCURRENCY)
                .min(MAX_TEMPLATE_CONCURRENCY)
        };
        let pool = Arc::new(ConnPool::new(settings, config)?);
        let keepalive_period =
            crate::client::xdrive_xmux_config(config.xmux.as_ref(), &config.service, config.h3)?
                .h_keep_alive_period;
        let core = ClientCore::from_settings(settings, keepalive_period, config.h3)?;
        Ok(Self {
            shared: Arc::new(TemplateShared {
                pool,
                token_client: crate::client::build_unit_client(&core)?,
                folder: config.remote_folder.clone(),
                secrets: config.secrets.clone(),
                token: parking_lot::Mutex::new(TokenState::default()),
                token_active: tokio::sync::watch::channel(0_usize).0,
                tmpl,
            }),
            sink: Sink::Base(crate::client::build_unit_client(&core)?),
            inflight: Arc::new(Semaphore::new(conc)),
            conc,
        })
    }

    fn base_vars(&self) -> BTreeMap<String, String> {
        base_vars_from(&self.shared.folder, &self.shared.secrets)
    }

    fn stored_name(&self, name: &str) -> String {
        if self.shared.tmpl.flatten { flatten(name) } else { name.to_string() }
    }

    /// 可重试判定（Go `retryable`）：配置状态码命中，或 403 且 `rateReason`
    /// 路径处取到非空 reason。
    fn retryable(&self, status: u16, payload: &[u8]) -> bool {
        if self.shared.tmpl.retry.status.iter().any(|&code| code == i64::from(status)) {
            return true;
        }
        if status == http::StatusCode::FORBIDDEN.as_u16()
            && !self.shared.tmpl.retry.rate_reason.is_empty()
        {
            return !json_string(payload, &self.shared.tmpl.retry.rate_reason).is_empty();
        }
        false
    }

    /// 认证头（Go `authHeaders`）：none/无 → 空；static/oauth2 → 配置头按变量
    /// 替换（oauth2 先取 token 注入 `{token}`）；basic → `Authorization: Basic`。
    async fn auth_headers(
        &self,
        vars: &mut BTreeMap<String, String>,
    ) -> io::Result<Vec<(String, String)>> {
        let auth = &self.shared.tmpl.auth;
        match auth.kind.as_str() {
            "" | "none" => Ok(Vec::new()),
            "static" | "oauth2" => {
                if auth.kind == "oauth2" {
                    let token = self.access_token().await?;
                    vars.insert("token".to_string(), token);
                }
                Ok(auth.header.iter().map(|(k, v)| (k.clone(), subst(v, vars))).collect())
            },
            "basic" => {
                let user = subst(&auth.username, vars);
                let pass = subst(&auth.password, vars);
                let enc =
                    base64_encode(format!("{user}:{pass}").as_bytes(), Base64Alphabet::Std, true);
                Ok(vec![("Authorization".to_string(), format!("Basic {enc}"))])
            },
            other => Err(adapter_permanent_error(format!("unsupported auth type: {other}"))),
        }
    }

    /// 取 oauth2 token（Go `accessToken`）：缓存命中即返；未命中走共享单飞
    /// （`tokenFlight`）；最后等待者离开即取消在飞请求；关闭时取消并等任务收净。
    async fn access_token(&self) -> io::Result<String> {
        let flight = {
            let mut state = self.shared.token.lock();
            if state.closed {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled"));
            }
            if !state.token.is_empty() && state.expiry.is_some_and(|e| now_instant() < e) {
                return Ok(state.token.clone());
            }
            if let Some(flight) = state.flight.clone() {
                flight
            } else {
                let (result_tx, _) = tokio::sync::watch::channel(None::<TokenResult>);
                let (source, token_cancel) = cancel_pair();
                let flight = Arc::new(TokenFlight {
                    result: result_tx,
                    cancel: source,
                    waiters: AtomicUsize::new(0),
                });
                state.flight = Some(Arc::clone(&flight));
                let active = *self.shared.token_active.borrow() + 1;
                self.shared.token_active.send_replace(active);
                let shared = Arc::clone(&self.shared);
                let flight_task = Arc::clone(&flight);
                let spawned = xray_frame::compat::spawn(async move {
                    let fetch = fetch_template_token(&shared);
                    let outcome = token_cancel.run_until_cancelled(fetch).await;
                    let result: TokenResult = match outcome {
                        None => Err(("context canceled".to_string(), false)),
                        Some(Ok((token, lifetime))) => {
                            let mut state = shared.token.lock();
                            if state
                                .flight
                                .as_ref()
                                .is_some_and(|cur| Arc::ptr_eq(cur, &flight_task))
                            {
                                state.flight = None;
                                state.token = token.clone();
                                state.expiry = Some(now_instant() + lifetime);
                            }
                            Ok(token)
                        },
                        Some(Err(e)) => Err((e.to_string(), is_adapter_permanent(&e))),
                    };
                    let _ = flight_task.result.send_replace(Some(result));
                    let remaining = shared.token_active.borrow().saturating_sub(1);
                    shared.token_active.send_replace(remaining);
                });
                if let Err(e) = spawned {
                    state.flight = None;
                    let _ = flight.result.send_replace(Some(Err((
                        format!("failed to fetch the token: {e}"),
                        false,
                    ))));
                    let remaining = self.shared.token_active.borrow().saturating_sub(1);
                    self.shared.token_active.send_replace(remaining);
                }
                flight
            }
        };
        flight.waiters.fetch_add(1, Ordering::SeqCst);
        let guard = TokenWaiterGuard { shared: &self.shared, flight: &flight };
        let mut rx = flight.result.subscribe();
        let result = loop {
            if let Some(result) = rx.borrow().clone() {
                break result;
            }
            if rx.changed().await.is_err() {
                break Err(("context canceled".to_string(), false));
            }
        };
        drop(guard);
        match result {
            Ok(token) => Ok(token),
            Err((message, permanent)) => {
                if permanent {
                    Err(adapter_permanent_error(message))
                } else {
                    Err(io::Error::other(message))
                }
            },
        }
    }

    fn invalidate_token(&self) {
        let mut state = self.shared.token.lock();
        state.token.clear();
        state.expiry = None;
    }

    /// 发送面（Go `client.Do` 的两路：基座独立客户端 / 会话 XMUX 池）。
    async fn send(
        &self,
        req: OutRequest,
        limit: Option<BodyLimit>,
    ) -> io::Result<(StatusCode, Bytes)> {
        match &self.sink {
            Sink::Base(client) => client.round_trip_limited(req, DRIVE_TIMEOUT, limit).await,
            Sink::Session(session) => session.round_trip_limited(req, DRIVE_TIMEOUT, limit).await,
        }
    }

    /// 单次尝试（Go `do()` 循环体）。
    async fn attempt_once(
        &self,
        op: &OpTemplate,
        url: &str,
        vars: &BTreeMap<String, String>,
        body: Option<Bytes>,
        response_limit: Option<usize>,
    ) -> Result<(u16, Vec<u8>), OpError> {
        let mut merged = vars.clone();
        let mut headers = Vec::new();
        if !op.presigned {
            let auth = match self.auth_headers(&mut merged).await {
                Ok(auth) => auth,
                Err(e) if is_adapter_permanent(&e) => {
                    return Err(OpError::Permanent(e.to_string()));
                },
                Err(e) => return Err(OpError::Retry(e.to_string())),
            };
            headers.extend(auth);
        }
        for (key, value) in &op.headers {
            headers.push((key.clone(), subst(value, &merged)));
        }
        let method = if op.method.is_empty() {
            Method::GET
        } else {
            Method::from_bytes(op.method.as_bytes())
                .map_err(|e| OpError::Fatal(format!("failed to build request: {e}")))?
        };
        let uri: Uri =
            url.parse().map_err(|e| OpError::Fatal(format!("failed to build request: {e}")))?;

        let permit = self
            .inflight
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| OpError::Fatal(format!("inflight semaphore closed: {e}")))?;
        let href = !op.href_path.is_empty();
        let limit: BodyLimit = Arc::new(move |status: StatusCode| {
            let cap = if !(200..300).contains(&status.as_u16()) {
                ADAPTER_MAX_ERROR_BODY
            } else if href {
                ADAPTER_MAX_METADATA_BODY
            } else {
                response_limit.unwrap_or(ADAPTER_MAX_METADATA_BODY)
            };
            BodyCap::error(cap)
        });
        let sent = self.send(OutRequest { method, uri, headers, body }, Some(limit)).await;
        drop(permit);
        let (status, payload) = match sent {
            Ok(result) => result,
            Err(e) => {
                if let Some((_, cap)) = response_too_large(&e) {
                    return Err(OpError::Permanent(format!(
                        "adapter response exceeds the {cap} byte cap"
                    )));
                }
                return Err(OpError::Retry(e.to_string()));
            },
        };
        let status_u16 = status.as_u16();
        if status == StatusCode::UNAUTHORIZED
            && self.shared.tmpl.auth.kind == "oauth2"
            && !op.presigned
        {
            self.invalidate_token();
            return Err(OpError::Retry("the service rejected the token".to_string()));
        }
        if self.retryable(status_u16, &payload) {
            return Err(OpError::RetryStatus(status_u16));
        }
        Ok((status_u16, payload.to_vec()))
    }

    /// 带 retry/backoff 的操作执行（Go `do()`：8 次、200ms 起倍增、总预算封顶）。
    async fn do_op(
        &self,
        op: &OpTemplate,
        vars: &BTreeMap<String, String>,
        body: Option<Bytes>,
        response_limit: Option<usize>,
    ) -> io::Result<(u16, Vec<u8>)> {
        let url = if op.presigned { op.url.clone() } else { subst(&op.url, vars) };
        let outcome = exponential_backoff_if(
            DRIVE_MAX_ATTEMPTS,
            DRIVE_INITIAL_BACKOFF_MS,
            DRIVE_BACKOFF_BUDGET,
            || self.attempt_once(op, &url, vars, body.clone(), response_limit),
            OpError::retryable,
        )
        .await;
        outcome.map_err(|e| {
            let permanent =
                e.errors.last().is_some_and(|last| matches!(last, OpError::Permanent(_)));
            let message = e
                .errors
                .last()
                .map_or_else(|| "request failed".to_string(), std::string::ToString::to_string);
            if permanent { adapter_permanent_error(message) } else { io::Error::other(message) }
        })
    }

    /// 执行 op，两步操作跟进 href（Go `run`）。
    async fn run(
        &self,
        op: &OpTemplate,
        vars: &BTreeMap<String, String>,
        body: Option<Bytes>,
        response_limit: Option<usize>,
    ) -> io::Result<(u16, Vec<u8>)> {
        if op.href_path.is_empty() {
            return self.do_op(op, vars, body, response_limit).await;
        }
        let (status, payload) = self.do_op(op, vars, None, response_limit).await?;
        if !(200..300).contains(&status) {
            return Ok((status, payload));
        }
        let href = json_string(&payload, &op.href_path);
        if href.is_empty() {
            return Err(io::Error::other(format!("the response has no href at {}", op.href_path)));
        }
        self.do_op(
            &OpTemplate {
                method: op.href_method.clone(),
                url: href,
                presigned: true,
                ..OpTemplate::default()
            },
            vars,
            body,
            response_limit,
        )
        .await
    }

    async fn get_impl(&self, name: &str, object_limit: usize) -> io::Result<Vec<u8>> {
        let mut vars = self.base_vars();
        vars.insert("name".to_string(), self.stored_name(name));

        let (status, payload) =
            self.run(&self.shared.tmpl.get, &vars, None, Some(object_limit)).await?;
        match status {
            200..=299 => Ok(payload),
            404 => Err(not_found()),
            _ => Err(io::Error::other(format!(
                "get of {name} answered {}: {}",
                status,
                String::from_utf8_lossy(&payload)
            ))),
        }
    }

    async fn delete_stored_object(&self, name: &str) -> io::Result<()> {
        let mut vars = self.base_vars();
        vars.insert("name".to_string(), name.to_string());

        let (status, payload) = self.run(&self.shared.tmpl.delete, &vars, None, None).await?;
        if status == 404 || (200..300).contains(&status) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "delete of {name} answered {}: {}",
            status,
            String::from_utf8_lossy(&payload)
        )))
    }

    async fn list_stored_names(&self, prefix: &str, mut visit: impl FnMut(&str)) -> io::Result<()> {
        let mut vars = self.base_vars();
        vars.insert("prefix".to_string(), prefix.to_string());
        vars.insert("pageToken".to_string(), String::new());
        let mut seen = HashSet::new();
        loop {
            let (status, payload) = self
                .run(&self.shared.tmpl.list, &vars, None, Some(ADAPTER_MAX_LIST_RESPONSE))
                .await?;
            if status == 404 && vars.get("pageToken").is_none_or(String::is_empty) {
                return Ok(());
            }
            if !(200..300).contains(&status) {
                return Err(io::Error::other(format!(
                    "list of {prefix} answered {status}: {}",
                    String::from_utf8_lossy(&payload)
                )));
            }
            let mut token = String::new();
            if !self.shared.tmpl.list.next_page_path.is_empty() {
                if serde_json::from_slice::<serde_json::Value>(&payload).is_err() {
                    return Err(adapter_permanent_error(
                        "invalid JSON in paginated template list response",
                    ));
                }
                if let Some(node) = json_walk(&payload, &self.shared.tmpl.list.next_page_path)
                    .filter(|v| !v.is_null())
                {
                    let Some(value) = node.as_str() else {
                        return Err(adapter_permanent_error(
                            "template list continuation token must be a string",
                        ));
                    };
                    token = value.to_string();
                    if !token.is_empty() && seen.contains(&token) {
                        return Err(adapter_permanent_error(
                            "template list pagination did not advance",
                        ));
                    }
                }
            }
            let text = String::from_utf8_lossy(&payload);
            for caps in self.shared.tmpl.names.captures_iter(&text) {
                if let Some(matched) = caps.get(1) {
                    visit(matched.as_str());
                }
            }
            if token.is_empty() {
                return Ok(());
            }
            seen.insert(token.clone());
            vars.insert("pageToken".to_string(), query_escape(&token));
        }
    }
}

#[async_trait::async_trait]
impl Storage for TemplateStorage {
    async fn put(&self, name: &str, data: &[u8]) -> io::Result<()> {
        let mut vars = self.base_vars();
        vars.insert("name".to_string(), self.stored_name(name));

        let body = if self.shared.tmpl.put.body.is_empty() {
            Bytes::copy_from_slice(data)
        } else {
            vars.insert("data".to_string(), base64_encode(data, Base64Alphabet::Std, true));
            Bytes::from(subst(&self.shared.tmpl.put.body, &vars))
        };

        let (status, payload) = self.run(&self.shared.tmpl.put, &vars, Some(body), None).await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "put of {name} answered {}: {}",
            status,
            String::from_utf8_lossy(&payload)
        )))
    }

    async fn get(&self, name: &str) -> io::Result<Vec<u8>> {
        self.get_impl(name, MAX_SEGMENT_BYTES).await
    }

    async fn get_limited(&self, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        self.get_impl(name, limit.min(MAX_SEGMENT_BYTES)).await
    }

    async fn delete(&self, name: &str) -> io::Result<()> {
        let flat = self.stored_name(name);
        if !self.shared.tmpl.flatten {
            return self.delete_stored_object(&flat).await;
        }
        let want = format!("{flat}{FLAT_SEPARATOR}");
        let mut seen = HashSet::new();
        let mut descendants = Vec::new();
        // 先完成分页再删，避免 offset 分页因删除错位而漏项（Go 同款）。
        self.list_stored_names(&want, |stored| {
            if stored.starts_with(&want)
                && stored.len() > want.len()
                && seen.insert(stored.to_string())
            {
                descendants.push(stored.to_string());
            }
        })
        .await?;
        for stored in descendants {
            self.delete_stored_object(&stored).await?;
        }
        self.delete_stored_object(&flat).await
    }

    async fn list(&self, prefix: &str) -> io::Result<Vec<Entry>> {
        let flat = self.stored_name(prefix);
        let want = format!("{flat}{FLAT_SEPARATOR}");
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        let flatten_on = self.shared.tmpl.flatten;
        self.list_stored_names(&flat, |stored| {
            if !flatten_on {
                entries.push(Entry { name: stored.to_string(), ..Entry::default() });
                return;
            }
            let Some(rest) = stored.strip_prefix(&want) else { return };
            if rest.is_empty() {
                return;
            }
            let rest = rest.split(FLAT_SEPARATOR).next().unwrap_or(rest);
            if seen.insert(rest.to_string()) {
                entries.push(Entry { name: rest.to_string(), ..Entry::default() });
            }
        })
        .await?;
        Ok(entries)
    }

    async fn close(&self) -> io::Result<()> {
        match &self.sink {
            Sink::Session(session) => session.close(),
            Sink::Base(_) => self.shared.close_token_workers().await,
        }
        Ok(())
    }

    fn requires_wal_commit(&self) -> bool {
        true
    }

    /// 会话视图（Go `templateStorage.session`）：共享模板/token，独立 XMUX 池
    /// 会话传输与并发闸。
    fn session(&self) -> Option<Arc<dyn Storage>> {
        Some(Arc::new(TemplateStorage {
            shared: Arc::clone(&self.shared),
            sink: Sink::Session(SessionTransport::new(Arc::clone(&self.shared.pool.xmux))),
            inflight: Arc::new(Semaphore::new(self.conc)),
            conc: self.conc,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatten_replaces_slashes() {
        assert_eq!(flatten("streams/abc/c2s/0.seg"), "streams~abc~c2s~0.seg");
        assert_eq!(flatten("plain"), "plain");
    }

    #[test]
    fn subst_replaces_known_vars_only() {
        let mut vars = BTreeMap::new();
        vars.insert("folder".to_string(), "docs".to_string());
        vars.insert("secret0".to_string(), "tok".to_string());
        assert_eq!(subst("{folder}/{secret0}?p={prefix}", &vars), "docs/tok?p={prefix}");
        assert_eq!(subst("", &vars), "");
        assert_eq!(subst("no-vars", &vars), "no-vars");
    }

    #[test]
    fn template_validation_errors() {
        let err = TemplateStorage::new(
            &xray_transport::dialer::StreamSettings::tcp(),
            &Config { service: "template".to_string(), ..Config::default() },
        )
        .err()
        .expect("empty template must be rejected");
        assert!(err.to_string().contains("invalid template"), "{err}");

        let missing_ops = serde_json::json!({"get": {"url": "http://x"}});
        let err = StorageTemplate::parse(&missing_ops).unwrap_err();
        assert!(err.to_string().contains("put, get, list and delete"), "{err}");

        let no_regex = serde_json::json!({
            "put": {"url": "http://x"}, "get": {"url": "http://x"},
            "delete": {"url": "http://x"}, "list": {"url": "http://x"}
        });
        let err = StorageTemplate::parse(&no_regex).unwrap_err();
        assert!(err.to_string().contains("namesRegex"), "{err}");

        let bad_regex = serde_json::json!({
            "put": {"url": "http://x"}, "get": {"url": "http://x"},
            "delete": {"url": "http://x"},
            "list": {"url": "http://x", "namesRegex": "("}
        });
        let err = StorageTemplate::parse(&bad_regex).unwrap_err();
        assert!(err.to_string().contains("bad namesRegex"), "{err}");

        let no_group = serde_json::json!({
            "put": {"url": "http://x"}, "get": {"url": "http://x"},
            "delete": {"url": "http://x"},
            "list": {"url": "http://x", "namesRegex": "abc"}
        });
        let err = StorageTemplate::parse(&no_group).unwrap_err();
        assert!(err.to_string().contains("one capture group"), "{err}");
    }

    #[test]
    fn concurrency_clamped() {
        // clamp 逻辑与 new() 一致：<=0 → 64；>256 → 256。
        let clamp = |raw: i64| {
            if raw <= 0 {
                DRIVE_MAX_INFLIGHT
            } else {
                usize::try_from(raw)
                    .unwrap_or(MAX_TEMPLATE_CONCURRENCY)
                    .min(MAX_TEMPLATE_CONCURRENCY)
            }
        };
        assert_eq!(clamp(0), DRIVE_MAX_INFLIGHT);
        assert_eq!(clamp(-5), DRIVE_MAX_INFLIGHT);
        assert_eq!(clamp(16), 16);
        assert_eq!(clamp(100_000), MAX_TEMPLATE_CONCURRENCY);
    }

    /// Go 常量锚：响应上限矩阵与并发上限。
    #[test]
    fn adapter_limits_match_go() {
        assert_eq!(ADAPTER_MAX_LIST_RESPONSE, 32 << 20);
        assert_eq!(ADAPTER_MAX_METADATA_BODY, 1 << 20);
        assert_eq!(ADAPTER_MAX_ERROR_BODY, 64 << 10);
        assert_eq!(MAX_TEMPLATE_CONCURRENCY, 256);
        assert_eq!(MAX_SEGMENT_BYTES, 16 << 20);
        assert_eq!(crate::wal::WAL_COMMIT_BYTES, 48);
    }

    /// token 寿命：缺省 3600；>60s 扣 60s；上限 365 天。
    #[test]
    fn token_lifetime_caps_and_advances() {
        assert_eq!(token_lifetime(0), Duration::from_secs(3540));
        assert_eq!(token_lifetime(70), Duration::from_secs(10));
        assert_eq!(token_lifetime(30), Duration::from_secs(30));
        assert_eq!(
            token_lifetime(999_999_999),
            Duration::from_secs(TOKEN_MAX_LIFETIME_SECS as u64 - 60)
        );
    }

    /// Go `url.QueryEscape` 对齐（键与值同口径）。
    #[test]
    fn query_escape_matches_go() {
        assert_eq!(query_escape("a b/c&d=e~f-g_i.j"), "a+b%2Fc%26d%3De~f-g_i.j");
        assert_eq!(query_escape("中文"), "%E4%B8%AD%E6%96%87");
        assert_eq!(query_escape("safe-._~09Az"), "safe-._~09Az");
    }

    /// Go：分页列表 URL 必须带 `{pageToken}` 占位。
    #[test]
    fn paginated_list_requires_page_token_placeholder() {
        let tmpl = serde_json::json!({
            "put": {"url": "http://x"}, "get": {"url": "http://x"},
            "delete": {"url": "http://x"},
            "list": {
                "url": "http://x/list",
                "namesRegex": "(a)",
                "nextPagePath": "nextPageToken"
            }
        });
        let err = StorageTemplate::parse(&tmpl).unwrap_err();
        assert!(err.to_string().contains("paginated template list URL needs {pageToken}"), "{err}");
        // 带 {pageToken} 的 URL 放行。
        let ok = serde_json::json!({
            "put": {"url": "http://x"}, "get": {"url": "http://x"},
            "delete": {"url": "http://x"},
            "list": {
                "url": "http://x/list?pageToken={pageToken}",
                "namesRegex": "(a)",
                "nextPagePath": "nextPageToken"
            }
        });
        assert!(StorageTemplate::parse(&ok).is_ok());
    }
}
