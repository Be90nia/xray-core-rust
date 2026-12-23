//! # XMC Yggdrasil 第三方登录与材质校验（对应 Go `xmc/yggdrasil.go`）
//!
//! 对标 Go `5225121a`：客户端 `authserver/authenticate`（多角色时 `refresh` 绑定）
//! 与 `sessionserver/session/minecraft/join`；服务端 `hasJoined` 轮询校验；
//! 登录成功 `textures` 属性用 API `signaturePublickey` 验签（含密钥轮换重取）。

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock},
    time::Duration,
};

use parking_lot::Mutex;
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Digest as _;

use super::conn::LoginProfile;

pub(crate) const YGGDRASIL_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const YGGDRASIL_MAX_BODY_SIZE: usize = 1 << 20;
const YGGDRASIL_JOIN_ATTEMPTS: usize = 2;
/// Login Success 属性数量上限（对应 Go `maxLoginProperties`）。
pub(crate) const MAX_LOGIN_PROPERTIES: usize = 16;

/// SHA-1 DigestInfo 前缀（对应 Go `rsa.VerifyPKCS1v15(crypto.SHA1)`）。
const SHA1_DIGEST_INFO_PREFIX: [u8; 15] =
    [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14];

fn sha1(value: &[u8]) -> [u8; 20] {
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, value);
    let mut out = [0u8; 20];
    out.copy_from_slice(digest.as_ref());
    out
}

/// `sha1(serverId + sharedSecret + serverPublicKey)` 按 Java BigInteger 有符号
/// 16 进制渲染（最高位为 1 时取补码加负号，去前导零）。
pub(crate) fn minecraft_server_id(
    server_id: &str,
    shared_secret: &[u8],
    public_key: &[u8],
) -> String {
    let mut input = Vec::with_capacity(server_id.len() + shared_secret.len() + public_key.len());
    input.extend_from_slice(server_id.as_bytes());
    input.extend_from_slice(shared_secret);
    input.extend_from_slice(public_key);
    let mut digest = sha1(&input);

    let negative = digest[0] & 0x80 != 0;
    if negative {
        let mut carry = true;
        for byte in digest.iter_mut().rev() {
            *byte = !*byte;
            if carry {
                *byte = byte.wrapping_add(1);
                carry = *byte == 0;
            }
        }
    }
    let rendered = hex::encode(digest);
    let trimmed = rendered.trim_start_matches('0');
    let rendered = if trimmed.is_empty() { "0" } else { trimmed };
    if negative { format!("-{rendered}") } else { rendered.to_string() }
}

/// 解析并规范化 Minecraft UUID（接受带连字符/不带连字符，大小写均可）。
pub(crate) fn normalize_minecraft_uuid(value: &str) -> Result<[u8; 16], String> {
    let compact: String = value.chars().filter(|c| *c != '-').collect();
    let decoded =
        hex::decode(&compact).map_err(|e| format!("invalid minecraft UUID {value:?}: {e}"))?;
    if decoded.len() != 16 {
        return Err(format!("invalid minecraft UUID {value:?}: bad length {}", decoded.len()));
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&decoded);
    Ok(id)
}

fn same_yggdrasil_id(a: &str, b: &str) -> bool {
    let a: String = a.chars().filter(|c| *c != '-').collect();
    let b: String = b.chars().filter(|c| *c != '-').collect();
    a.eq_ignore_ascii_case(&b)
}

/// 错误语义（`forbidden` 保留 Go `isYggdrasilForbidden`：join 在 403 /
/// `ForbiddenOperationException` 时清缓存重登一次）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct YggdrasilError {
    message: String,
    forbidden: bool,
}

impl YggdrasilError {
    fn other(message: impl Into<String>) -> Self {
        Self { message: message.into(), forbidden: false }
    }

    fn with_context(self, context: &str) -> Self {
        Self { message: format!("{context}: {}", self.message), forbidden: self.forbidden }
    }

    fn is_forbidden(&self) -> bool {
        self.forbidden
    }
}

impl std::fmt::Display for YggdrasilError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for YggdrasilError {}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
struct YggdrasilAgent {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct YggdrasilProfile {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct YggdrasilProperty {
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) value: String,
    #[serde(default)]
    pub(crate) signature: String,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct YggdrasilAccountProfile {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) properties: Vec<YggdrasilProperty>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticateRequest {
    agent: YggdrasilAgent,
    username: String,
    password: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    client_token: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AuthenticateResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    client_token: String,
    #[serde(default)]
    available_profiles: Vec<YggdrasilProfile>,
    #[serde(default)]
    selected_profile: Option<YggdrasilProfile>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RefreshRequest {
    access_token: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    client_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    selected_profile: Option<YggdrasilProfile>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RefreshResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    client_token: String,
    #[serde(default)]
    selected_profile: Option<YggdrasilProfile>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JoinRequest {
    access_token: String,
    selected_profile: String,
    server_id: String,
}

#[derive(Deserialize, Default)]
struct YggdrasilErrorDoc {
    #[serde(rename = "error", default)]
    code: String,
    #[serde(rename = "errorMessage", default)]
    message: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct YggdrasilMetadata {
    #[serde(rename = "signaturePublickey", default)]
    signature_public_key: String,
}

/// 解析后的 Yggdrasil API 配置（对应 Go `yggdrasilConfig`）。
#[derive(Clone)]
pub(crate) struct YggdrasilConfig {
    base_url: reqwest::Url,
    base_path: String,
    username: String,
    password: String,
    player: String,
}

impl YggdrasilConfig {
    fn base_url_string(&self) -> String {
        let mut url = self.base_url.clone();
        url.set_path(&self.base_path);
        url.to_string()
    }

    fn endpoint(&self, parts: &[&str]) -> reqwest::Url {
        let mut url = self.base_url.clone();
        url.set_path(&format!("{}/{}", self.base_path, parts.join("/")));
        url
    }

    async fn authenticate(
        &self,
        client: &reqwest::Client,
        client_token: &str,
    ) -> Result<AuthenticateResponse, YggdrasilError> {
        let request = AuthenticateRequest {
            agent: YggdrasilAgent { name: "Minecraft".into(), version: 1 },
            username: self.username.clone(),
            password: self.password.clone(),
            client_token: client_token.to_string(),
        };
        let response: AuthenticateResponse = do_yggdrasil_json(
            client,
            reqwest::Method::POST,
            self.endpoint(&["authserver", "authenticate"]).as_str(),
            Some(&request),
            "yggdrasil authenticate",
        )
        .await?;
        if response.access_token.is_empty() {
            return Err(YggdrasilError::other("yggdrasil authenticate: empty access token"));
        }
        Ok(response)
    }

    async fn refresh(
        &self,
        client: &reqwest::Client,
        access_token: &str,
        client_token: &str,
        profile: &YggdrasilProfile,
    ) -> Result<RefreshResponse, YggdrasilError> {
        let request = RefreshRequest {
            access_token: access_token.to_string(),
            client_token: client_token.to_string(),
            selected_profile: Some(profile.clone()),
        };
        let response: RefreshResponse = do_yggdrasil_json(
            client,
            reqwest::Method::POST,
            self.endpoint(&["authserver", "refresh"]).as_str(),
            Some(&request),
            "yggdrasil refresh",
        )
        .await?;
        if response.access_token.is_empty() {
            return Err(YggdrasilError::other("yggdrasil refresh: empty access token"));
        }
        Ok(response)
    }

    async fn join(
        &self,
        client: &reqwest::Client,
        access_token: &str,
        profile: &YggdrasilProfile,
        server_id: &str,
    ) -> Result<(), YggdrasilError> {
        let request = JoinRequest {
            access_token: access_token.to_string(),
            selected_profile: profile.id.replace('-', ""),
            server_id: server_id.to_string(),
        };
        send_yggdrasil_request(
            client,
            reqwest::Method::POST,
            self.endpoint(&["sessionserver", "session", "minecraft", "join"]).as_str(),
            Some(&request),
        )
        .await
        .map_err(|e| e.with_context("yggdrasil join"))?;
        Ok(())
    }

    async fn has_joined(
        &self,
        client: &reqwest::Client,
        username: &str,
        server_id: &str,
    ) -> Result<Option<YggdrasilAccountProfile>, YggdrasilError> {
        let mut endpoint = self.endpoint(&["sessionserver", "session", "minecraft", "hasJoined"]);
        endpoint
            .query_pairs_mut()
            .append_pair("serverId", server_id)
            .append_pair("username", username);
        let profile: YggdrasilAccountProfile = do_yggdrasil_json(
            client,
            reqwest::Method::GET,
            endpoint.as_str(),
            None::<&()>,
            "yggdrasil hasJoined",
        )
        .await?;
        if profile.id.is_empty() && profile.name.is_empty() {
            return Ok(None);
        }
        Ok(Some(profile))
    }

    /// 获取 API 描述里的材质签名公钥；API 根与带尾斜杠两种形态都尝试
    /// （对应 Go `metadata`）。
    async fn metadata(
        &self,
        client: &reqwest::Client,
    ) -> Result<YggdrasilMetadata, YggdrasilError> {
        let mut endpoints = vec![self.base_url_string()];
        if !self.base_path.is_empty() && !self.base_path.ends_with('/') {
            let mut with_slash = self.base_url.clone();
            with_slash.set_path(&format!("{}/", self.base_path));
            endpoints.push(with_slash.to_string());
        }

        let mut last_err = YggdrasilError::other("yggdrasil metadata: no endpoints");
        for endpoint in endpoints {
            match do_yggdrasil_json::<(), YggdrasilMetadata>(
                client,
                reqwest::Method::GET,
                &endpoint,
                None,
                "yggdrasil metadata",
            )
            .await
            {
                Ok(metadata) => return Ok(metadata),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    /// 选择已认证账号拥有的角色（对应 Go `selectProfile`）。
    fn select_profile(
        &self,
        response: &AuthenticateResponse,
    ) -> Result<YggdrasilProfile, YggdrasilError> {
        if !self.player.is_empty() {
            for available in &response.available_profiles {
                if available.name == self.player {
                    return Ok(available.clone());
                }
            }
            for available in &response.available_profiles {
                if available.name.eq_ignore_ascii_case(&self.player) {
                    return Ok(available.clone());
                }
            }
            return Err(YggdrasilError::other(format!(
                "yggdrasil profile {:?} is not available for this account",
                self.player
            )));
        }

        if let Some(selected) = &response.selected_profile {
            return Ok(selected.clone());
        }
        if response.available_profiles.len() == 1 {
            return Ok(response.available_profiles[0].clone());
        }
        if response.available_profiles.is_empty() {
            return Err(YggdrasilError::other("yggdrasil account has no available profiles"));
        }

        let names: Vec<&str> =
            response.available_profiles.iter().map(|profile| profile.name.as_str()).collect();
        Err(YggdrasilError::other(format!(
            "yggdrasil account has multiple profiles ({}), set \"player\" to choose one",
            names.join(", ")
        )))
    }
}

fn new_yggdrasil_config(
    api: &str,
    username: &str,
    password: &str,
    player: &str,
) -> Result<YggdrasilConfig, YggdrasilError> {
    let base_url = reqwest::Url::parse(api.trim())
        .map_err(|e| YggdrasilError::other(format!("invalid yggdrasil api: {e}")))?;
    if base_url.scheme() != "http" && base_url.scheme() != "https" {
        return Err(YggdrasilError::other(format!(
            "invalid yggdrasil api scheme: {:?}",
            base_url.scheme()
        )));
    }
    if base_url.host_str().is_none_or(str::is_empty) {
        return Err(YggdrasilError::other("invalid yggdrasil api: missing host"));
    }
    if base_url.query().is_some_and(|q| !q.is_empty())
        || base_url.fragment().is_some_and(|f| !f.is_empty())
    {
        return Err(YggdrasilError::other(
            "invalid yggdrasil api: query and fragment are not allowed",
        ));
    }
    let base_path = base_url.path().strip_suffix('/').unwrap_or(base_url.path()).to_string();
    Ok(YggdrasilConfig {
        base_url,
        base_path,
        username: username.to_string(),
        password: password.to_string(),
        player: player.to_string(),
    })
}

fn new_http_client() -> Result<reqwest::Client, YggdrasilError> {
    reqwest::Client::builder()
        .timeout(YGGDRASIL_REQUEST_TIMEOUT)
        .build()
        .map_err(|e| YggdrasilError::other(format!("create yggdrasil http client: {e}")))
}

async fn send_yggdrasil_request<B: Serialize>(
    client: &reqwest::Client,
    method: reqwest::Method,
    endpoint: &str,
    request: Option<&B>,
) -> Result<Vec<u8>, YggdrasilError> {
    let mut builder =
        client.request(method, endpoint).header(reqwest::header::ACCEPT, "application/json");
    if let Some(body) = request {
        let encoded = serde_json::to_vec(body)
            .map_err(|e| YggdrasilError::other(format!("encode yggdrasil request: {e}")))?;
        builder = builder.header(reqwest::header::CONTENT_TYPE, "application/json").body(encoded);
    }

    let response = builder
        .send()
        .await
        .map_err(|e| YggdrasilError::other(format!("yggdrasil request: {e}")))?;
    let status = response.status();

    let mut stream = response.bytes_stream();
    let mut content = Vec::new();
    while content.len() < YGGDRASIL_MAX_BODY_SIZE {
        let Some(chunk) = futures_util::StreamExt::next(&mut stream).await else { break };
        let chunk =
            chunk.map_err(|e| YggdrasilError::other(format!("read yggdrasil response: {e}")))?;
        let remaining = YGGDRASIL_MAX_BODY_SIZE - content.len();
        let take = remaining.min(chunk.len());
        content.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            break;
        }
    }

    if !status.is_success() {
        let doc: YggdrasilErrorDoc = serde_json::from_slice(&content).unwrap_or_default();
        let mut code = doc.code;
        if code.is_empty() {
            code = match status.canonical_reason() {
                Some(reason) => format!("{} {}", status.as_u16(), reason),
                None => status.as_u16().to_string(),
            };
        }
        let message =
            if doc.message.is_empty() { code.clone() } else { format!("{code}: {}", doc.message) };
        let forbidden = status.as_u16() == 403 || code == "ForbiddenOperationException";
        return Err(YggdrasilError { message, forbidden });
    }
    Ok(content)
}

async fn do_yggdrasil_json<B: Serialize, R: DeserializeOwned + Default>(
    client: &reqwest::Client,
    method: reqwest::Method,
    endpoint: &str,
    request: Option<&B>,
    context: &str,
) -> Result<R, YggdrasilError> {
    let content = send_yggdrasil_request(client, method, endpoint, request)
        .await
        .map_err(|e| e.with_context(context))?;
    if content.iter().all(u8::is_ascii_whitespace) {
        return Ok(R::default());
    }
    serde_json::from_slice(&content).map_err(|e| {
        YggdrasilError::other(format!("decode yggdrasil response: {e}")).with_context(context)
    })
}

/// 解码 PEM 块正文（对应 Go `pem.Decode` 的最小实现）。
fn decode_pem(value: &str) -> Option<Vec<u8>> {
    let begin = value.find("-----BEGIN ")?;
    let rest = &value[begin..];
    let line_end = rest.find('\n')?;
    let after_header = &rest[line_end + 1..];
    let after_header = match after_header.find("\n\n") {
        Some(idx) if after_header[..idx].lines().any(|line| line.contains(':')) => {
            &after_header[idx + 2..]
        },
        _ => after_header,
    };
    let end = after_header.find("-----END ")?;
    let body: String = after_header[..end].chars().filter(|c| !c.is_whitespace()).collect();
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body).ok()
}

fn parse_yggdrasil_public_key(value: &str) -> Result<RsaPublicKey, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("yggdrasil api does not expose signaturePublickey".into());
    }
    let der = match decode_pem(value) {
        Some(der) => der,
        None => {
            let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, compact)
                .map_err(|e| format!("decode signaturePublickey: {e}"))?
        },
    };
    RsaPublicKey::from_public_key_der(&der).map_err(|e| format!("parse signaturePublickey: {e}"))
}

fn sha1_digest_info(value: &[u8]) -> Vec<u8> {
    let digest = sha1(value);
    let mut out = Vec::with_capacity(SHA1_DIGEST_INFO_PREFIX.len() + digest.len());
    out.extend_from_slice(&SHA1_DIGEST_INFO_PREFIX);
    out.extend_from_slice(&digest);
    out
}

pub(crate) fn verify_yggdrasil_property(
    key: &RsaPublicKey,
    value: &str,
    signature: &str,
) -> Result<(), String> {
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, signature)
        .or_else(|_| {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD_NO_PAD, signature)
        })
        .map_err(|e| format!("decode property signature: {e}"))?;
    let hashed = sha1_digest_info(value.as_bytes());
    key.verify(rsa::Pkcs1v15Sign::new_unprefixed(), &hashed, &raw)
        .map_err(|e| format!("verify property signature: {e}"))
}

#[derive(Debug, Clone, Default)]
pub(crate) struct YggdrasilToken {
    pub(crate) access_token: String,
    pub(crate) client_token: String,
    pub(crate) profile: YggdrasilProfile,
}

/// 客户端登录状态（token 在进程生命周期内缓存、同账号连接共享，对应 Go
/// `yggdrasilAuth`）。
pub(crate) struct YggdrasilAuth {
    config: YggdrasilConfig,
    client: reqwest::Client,
    token: tokio::sync::Mutex<YggdrasilToken>,
    signature_key: tokio::sync::Mutex<Option<RsaPublicKey>>,
    /// 同账号登录窗口串行化（Login Start → 对端 Login Finished）：session server
    /// 每角色只保留最近一次 /join 的 server id，并发登录会在 hasJoined 轮询期间
    /// 互相覆盖（对应 Go `yggdrasilAuth.loginMu`）。
    login_mu: tokio::sync::Mutex<()>,
}

impl YggdrasilAuth {
    fn new(config: YggdrasilConfig) -> Result<Self, YggdrasilError> {
        Ok(Self {
            config,
            client: new_http_client()?,
            token: tokio::sync::Mutex::new(YggdrasilToken::default()),
            signature_key: tokio::sync::Mutex::new(None),
            login_mu: tokio::sync::Mutex::new(()),
        })
    }

    /// 取得本账号登录窗口的独占锁；持锁直到收到并校验 Login Finished。
    pub(crate) async fn lock_login(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.login_mu.lock().await
    }

    async fn login_locked(
        &self,
        cached: &mut YggdrasilToken,
    ) -> Result<YggdrasilToken, YggdrasilError> {
        if !cached.access_token.is_empty() && !cached.profile.id.is_empty() {
            return Ok(cached.clone());
        }

        let response = self.config.authenticate(&self.client, &cached.client_token).await?;
        let profile = self.config.select_profile(&response)?;
        normalize_minecraft_uuid(&profile.id).map_err(YggdrasilError::other)?;

        let mut token = YggdrasilToken {
            access_token: response.access_token,
            client_token: response.client_token,
            profile,
        };
        if token.client_token.is_empty() {
            token.client_token = cached.client_token.clone();
        }

        // session server 只接受已绑定到所选角色的 accessToken；账号仅有一个
        // 角色时 API 自动绑定，否则显式 refresh 一次。
        if response
            .selected_profile
            .as_ref()
            .is_none_or(|selected| !same_yggdrasil_id(&selected.id, &token.profile.id))
        {
            let refreshed = self
                .config
                .refresh(&self.client, &token.access_token, &token.client_token, &token.profile)
                .await?;
            token.access_token = refreshed.access_token;
            if !refreshed.client_token.is_empty() {
                token.client_token = refreshed.client_token;
            }
            if let Some(selected) = refreshed.selected_profile {
                token.profile = selected;
            }
        }

        *cached = token.clone();
        Ok(token)
    }

    pub(crate) async fn login(&self) -> Result<YggdrasilToken, YggdrasilError> {
        let mut guard = self.token.lock().await;
        self.login_locked(&mut guard).await
    }

    /// 标准 Minecraft session join；缓存 token 被吊销（403 / Forbidden）时重登
    /// 一次（对应 Go `join`）。
    pub(crate) async fn join(&self, server_id: &str) -> Result<YggdrasilToken, YggdrasilError> {
        let mut guard = self.token.lock().await;
        for attempt in 0..YGGDRASIL_JOIN_ATTEMPTS {
            let token = self.login_locked(&mut guard).await?;
            match self
                .config
                .join(&self.client, &token.access_token, &token.profile, server_id)
                .await
            {
                Ok(()) => return Ok(token),
                Err(err) => {
                    if !err.is_forbidden() || attempt + 1 == YGGDRASIL_JOIN_ATTEMPTS {
                        return Err(err);
                    }
                    *guard = YggdrasilToken::default();
                },
            }
        }
        Err(YggdrasilError::other("yggdrasil join attempts exhausted"))
    }

    /// 校验 Login Success 的已签名 textures 属性（API 可能轮换签名密钥，
    /// 首次校验失败后重取一次，对应 Go `verifyLoginProfile`）。
    pub(crate) async fn verify_login_profile(&self, profile: &LoginProfile) -> Result<(), String> {
        let textures = profile
            .textures()
            .ok_or_else(|| "login success has no textures property".to_string())?;
        if !textures.signed || textures.signature.is_empty() {
            return Err("textures property is not signed".to_string());
        }

        let initial = self.signature_public_key().await;
        if let Ok(key) = &initial {
            if verify_yggdrasil_property(key, &textures.value, &textures.signature).is_ok() {
                return Ok(());
            }
        }

        let key = match self.refresh_signature_public_key().await {
            Ok(key) => key,
            Err(refresh_err) => {
                return Err(match initial {
                    Err(fetch_err) => format!("fetch texture signature key: {fetch_err}"),
                    Ok(_) => format!("refresh texture signature key: {refresh_err}"),
                });
            },
        };
        verify_yggdrasil_property(&key, &textures.value, &textures.signature)
            .map_err(|e| format!("invalid textures signature: {e}"))
    }

    async fn signature_public_key(&self) -> Result<RsaPublicKey, String> {
        let mut guard = self.signature_key.lock().await;
        if let Some(key) = guard.as_ref() {
            return Ok(key.clone());
        }
        let key = self.fetch_signature_public_key().await?;
        *guard = Some(key.clone());
        Ok(key)
    }

    async fn refresh_signature_public_key(&self) -> Result<RsaPublicKey, String> {
        let mut guard = self.signature_key.lock().await;
        let key = self.fetch_signature_public_key().await?;
        *guard = Some(key.clone());
        Ok(key)
    }

    async fn fetch_signature_public_key(&self) -> Result<RsaPublicKey, String> {
        let metadata = self.config.metadata(&self.client).await.map_err(|e| e.to_string())?;
        parse_yggdrasil_public_key(&metadata.signature_public_key)
    }
}

static AUTH_CACHE: LazyLock<Mutex<HashMap<String, Arc<YggdrasilAuth>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 进程级客户端登录态缓存（key 用口令摘要，不明文驻留，对应 Go
/// `yggdrasilAuthFor`）。
pub(crate) fn yggdrasil_auth_for(
    api: &str,
    username: &str,
    password: &str,
    player: &str,
) -> Result<Arc<YggdrasilAuth>, String> {
    if username.is_empty() || password.is_empty() {
        return Err("yggdrasil username and password are required on client".into());
    }
    let config =
        new_yggdrasil_config(api, username, password, player).map_err(|e| e.to_string())?;
    let digest = sha2::Sha256::digest(password.as_bytes());
    let key =
        format!("{}\0{}\0{}\0{}", config.base_url_string(), username, hex::encode(digest), player);

    let mut map = AUTH_CACHE.lock();
    if let Some(auth) = map.get(&key) {
        return Ok(Arc::clone(auth));
    }
    let auth = Arc::new(YggdrasilAuth::new(config).map_err(|e| e.to_string())?);
    map.insert(key, Arc::clone(&auth));
    Ok(auth)
}

/// 服务端 hasJoined 校验器（对应 Go `yggdrasilVerifier`）。
pub(crate) struct YggdrasilVerifier {
    config: YggdrasilConfig,
    client: reqwest::Client,
}

impl YggdrasilVerifier {
    pub(crate) async fn has_joined(
        &self,
        username: &str,
        server_id: &str,
    ) -> Result<Option<YggdrasilAccountProfile>, String> {
        self.config.has_joined(&self.client, username, server_id).await.map_err(|e| e.to_string())
    }
}

static VERIFIER_CACHE: LazyLock<Mutex<HashMap<String, Arc<YggdrasilVerifier>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 进程级校验器缓存（复用 HTTP 连接池，对应 Go `yggdrasilVerifierFor`）。
pub(crate) fn yggdrasil_verifier_for(api: &str) -> Result<Arc<YggdrasilVerifier>, String> {
    let config = new_yggdrasil_config(api, "", "", "").map_err(|e| e.to_string())?;
    let key = config.base_url_string();

    let mut map = VERIFIER_CACHE.lock();
    if let Some(verifier) = map.get(&key) {
        return Ok(Arc::clone(verifier));
    }
    let verifier = Arc::new(YggdrasilVerifier {
        config,
        client: new_http_client().map_err(|e| e.to_string())?,
    });
    map.insert(key, Arc::clone(&verifier));
    Ok(verifier)
}

#[cfg(test)]
#[path = "yggdrasil_tests.rs"]
mod tests;
