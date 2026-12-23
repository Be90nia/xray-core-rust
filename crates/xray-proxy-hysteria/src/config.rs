//! Hysteria 代理配置（proxy 层）。
//!
//! 对应 Go `proxy/hysteria/outbound.go` 中的 dial 配置 + transport Config 的组合。
//! transport 层的 [`xray_transport_hysteria::proto_config::Config`] 负责 QUIC 参数，
//! 本模块负责 proxy 层（auth / server 地址 / ALPN）。
//!
//! 入站配置 [`HysteriaInboundConfig`] 对应 Go `proxy/hysteria/server.go` 的 ServerConfig。

use std::{collections::HashMap, sync::Arc};

use parking_lot::Mutex;
use prost::Message as _;
use xray_proto::xray::{
    common::{
        protocol::{ServerEndpoint, User as ProtoUser},
        serial::TypedMessage,
    },
    proxy::hysteria::{
        ClientConfig as ProtoClientConfig, ServerConfig as ProtoServerConfig,
        account::Account as ProtoHysteriaAccount,
    },
};
use xray_transport_hysteria::{hub::AuthValidator, quic_params::default_hysteria_quic_params};

use crate::error::{HysteriaProxyError, Result};

/// Hysteria 代理配置（客户端出站）。
#[derive(Debug, Clone)]
pub struct HysteriaConfig {
    /// 服务器地址 `host:port`。
    pub server_addr: String,
    /// TLS SNI（默认等于 server_addr 的 host 部分）。
    pub server_name: String,
    /// 鉴权 token（明文或 base64 编码，由 `auth_header_value` 统一处理）。
    pub auth: String,
    /// QUIC ALPN 协议列表（hysteria 默认 `hysteria`/`h3`）。
    pub alpn: Vec<String>,
    /// Brutal 拥塞控制上行带宽（bps，0=禁用 Brutal）。
    pub brutal_up_bps: u64,
    /// Brutal 拥塞控制下行带宽（bps，0=禁用 Brutal，服务端 auth 响应回传）。
    pub brutal_down_bps: u64,
    /// Salamander 混淆密码（None=不启用 obfs）。
    pub obfs: Option<String>,
    /// UDP session 空闲超时（秒）。
    pub udp_idle_timeout_secs: u64,
    /// QUIC 参数（`streamSettings.finalmask.quicParams` 解析产物；
    /// 无配置时为 Go nil 默认 bbr_profile=standard）。
    pub quic_params: Arc<xray_proto::xray::transport::internet::QuicParams>,
    /// Masquerade 配置（`hysteriaSettings.masquerade` JSON 解析产物，Go infra/conf
    /// 展开后的形态）。None = 走 proto Config 默认路径（NotFound）。
    pub masq: Option<xray_transport_hysteria::hub::MasqType>,
}

impl HysteriaConfig {
    /// 默认 ALPN（与 Go hysteria 一致）。
    pub const DEFAULT_ALPN: &'static [&'static str] = &["hysteria", "h3"];
    /// UDP 空闲超时默认值（与 Go init() 一致）。
    pub const DEFAULT_UDP_IDLE_TIMEOUT: u64 = 60;

    /// 构造最小配置。其它字段用默认值。
    #[must_use]
    pub fn new(server_addr: impl Into<String>, auth: impl Into<String>) -> Self {
        let server_addr = server_addr.into();
        let server_name = server_name_from_addr(&server_addr);
        Self {
            server_addr,
            server_name,
            auth: auth.into(),
            alpn: Self::DEFAULT_ALPN.iter().map(|s| (*s).to_string()).collect(),
            brutal_up_bps: 0,
            brutal_down_bps: 0,
            obfs: None,
            udp_idle_timeout_secs: Self::DEFAULT_UDP_IDLE_TIMEOUT,
            quic_params: Arc::new(default_hysteria_quic_params()),
            masq: None,
        }
    }

    /// 设置 masquerade 配置（`hysteriaSettings.masquerade` → MasqType）。
    #[must_use]
    pub fn with_masq(mut self, masq: xray_transport_hysteria::hub::MasqType) -> Self {
        self.masq = Some(masq);
        self
    }

    /// 设置 TLS SNI（不设则用 server_addr 的 host 部分）。
    #[must_use]
    pub fn with_server_name(mut self, sni: impl Into<String>) -> Self {
        self.server_name = sni.into();
        self
    }

    /// 设置 ALPN 列表。
    #[must_use]
    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    /// 设置 Brutal 上行带宽。
    #[must_use]
    pub fn with_brutal_up(mut self, bps: u64) -> Self {
        self.brutal_up_bps = bps;
        self
    }

    /// 设置 Brutal 下行带宽。
    #[must_use]
    pub fn with_brutal_down(mut self, bps: u64) -> Self {
        self.brutal_down_bps = bps;
        self
    }

    /// 设置 Salamander 混淆密码（启用 obfs）。
    #[must_use]
    pub fn with_obfs(mut self, password: impl Into<String>) -> Self {
        self.obfs = Some(password.into());
        self
    }

    /// 设置 UDP 空闲超时（秒）。
    #[must_use]
    pub fn with_udp_idle_timeout(mut self, secs: u64) -> Self {
        self.udp_idle_timeout_secs = secs;
        self
    }

    /// 设置 QUIC 参数（`finalmask.quicParams` 解析产物）。
    #[must_use]
    pub fn with_quic_params(
        mut self,
        p: xray_proto::xray::transport::internet::QuicParams,
    ) -> Self {
        self.quic_params = Arc::new(p);
        self
    }

    /// 返回 auth 的 HTTP 头值（配置语法 → wire 值的唯一规范化点）。
    ///
    /// Hysteria 协议支持两种 auth 格式：
    /// - 明文 password：直接作为 `Hysteria-Auth` 头值
    /// - base64 编码：以 `base64:` 前缀标识，本方法去掉前缀后返回原始 base64
    ///
    /// 策略（GH #255）：`base64:` 只剥一次（重复前缀不再剥——它属配置语法，
    /// 正常只出现一次）；空值 / 剥后为空原样发送空头（与 Go 侧原值发送同形，
    /// 由服务端按自身配置判定）；不做 base64 解码（wire 传文本 token）。
    #[must_use]
    pub fn auth_header_value(&self) -> &str {
        self.auth.strip_prefix("base64:").unwrap_or(&self.auth)
    }

    /// 验证配置完整。
    pub fn validate(&self) -> Result<()> {
        if self.server_addr.is_empty() {
            return Err(HysteriaProxyError::InvalidConfig("server_addr empty".into()));
        }
        if self.server_name.is_empty() {
            return Err(HysteriaProxyError::InvalidConfig("server_name empty".into()));
        }
        if self.alpn.is_empty() {
            return Err(HysteriaProxyError::InvalidConfig("alpn empty".into()));
        }
        Ok(())
    }

    /// 从 transport 层 hysteria Config + server 地址构造。
    /// 复用 transport Config 的 auth / udp_idle_timeout 字段。
    #[must_use]
    pub fn from_transport(
        server_addr: impl Into<String>,
        transport: &xray_transport_hysteria::proto_config::Config,
    ) -> Self {
        let server_addr = server_addr.into();
        let server_name = server_name_from_addr(&server_addr);
        Self {
            server_addr,
            server_name,
            auth: transport.auth.clone(),
            alpn: Self::DEFAULT_ALPN.iter().map(|s| (*s).to_string()).collect(),
            brutal_up_bps: 0,
            brutal_down_bps: 0,
            obfs: None,
            udp_idle_timeout_secs: transport.udp_idle_timeout.max(0) as u64,
            quic_params: Arc::new(default_hysteria_quic_params()),
            masq: None,
        }
    }
}

/// 从 `host:port` 提取 host 部分（用于默认 SNI）。
fn server_name_from_addr(addr: &str) -> String {
    // ponytail: 简单字符串切分，避免引入 url crate；handle `[ipv6]:port` 与 `host:port`
    if let Some(stripped) = addr.strip_prefix('[') {
        // IPv6 字面量 [::1]:443
        if let Some(end) = stripped.find(']') {
            return stripped[..end].to_string();
        }
    }
    // 普通 host:port——从右往左找第一个 ':'
    match addr.rfind(':') {
        Some(idx) => addr[..idx].to_string(),
        None => addr.to_string(),
    }
}

// ===== 入站配置 =====

/// Hysteria 用户账号（对应 Go `proxy/hysteria/account/config.go` 的 `Account`）。
///
/// 每个用户一个 `auth` token，客户端在 `Hysteria-Auth` 头中携带。
#[derive(Debug, Clone, PartialEq)]
pub struct HysteriaUser {
    /// 用户邮箱（唯一标识，可为空）。
    pub email: String,
    /// 鉴权 token。
    pub auth: String,
    /// 用户等级（对应 Go `protocol.MemoryUser.Level`，预留）。
    pub level: u32,
}

impl HysteriaUser {
    /// 构造用户（level=0）。
    #[must_use]
    pub fn new(email: impl Into<String>, auth: impl Into<String>) -> Self {
        Self { email: email.into(), auth: auth.into(), level: 0 }
    }

    /// 设置用户等级。
    #[must_use]
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    /// 从 proto `protocol.User` 构造：account `TypedMessage` 解码为
    /// `hysteria.account.Account{auth}`，对应 Go `User.ToMemoryUser()`
    /// （server.go:31-35 逐用户解码入 Validator）。
    ///
    /// # Errors
    /// account 缺失、type_url 非 hysteria account.Account、payload 解码失败 →
    /// [`HysteriaProxyError::InvalidConfig`]。
    pub fn from_proto_user(u: &ProtoUser) -> Result<Self> {
        let tm = u.account.as_ref().ok_or_else(|| {
            HysteriaProxyError::InvalidConfig(format!("user {} has no account", u.email))
        })?;
        if !tm.r#type.ends_with(HYSTERIA_ACCOUNT_TYPE_URL_SUFFIX) {
            return Err(HysteriaProxyError::InvalidConfig(format!(
                "user {} account type mismatch: {}",
                u.email, tm.r#type
            )));
        }
        let acc = ProtoHysteriaAccount::decode(tm.value.as_slice())
            .map_err(|e| HysteriaProxyError::InvalidConfig(format!("account decode: {e}")))?;
        Ok(Self { email: u.email.clone(), auth: acc.auth, level: u.level })
    }

    /// 序列化为 proto `protocol.User`（account 编码为 `TypedMessage`，
    /// 对应 Go `serial.ToTypedMessage(acc)`，infra/conf/hysteria.go:56-63）。
    #[must_use]
    pub fn to_proto_user(&self) -> ProtoUser {
        ProtoUser {
            email: self.email.clone(),
            level: self.level,
            account: Some(TypedMessage {
                r#type: HYSTERIA_ACCOUNT_TYPE_URL.to_string(),
                value: ProtoHysteriaAccount { auth: self.auth.clone() }.encode_to_vec(),
            }),
        }
    }
}

/// Hysteria 入站配置（服务端，对应 Go `proxy/hysteria/server.go` 的 ServerConfig）。
///
/// 持有绑定地址、用户列表、ALPN、UDP 空闲超时等。
#[derive(Debug, Clone)]
pub struct HysteriaInboundConfig {
    /// QUIC 监听地址（如 `0.0.0.0:443`）。
    pub bind_addr: String,
    /// TLS SNI。
    pub server_name: String,
    /// QUIC ALPN 列表。
    pub alpn: Vec<String>,
    /// 用户列表。
    pub users: Vec<HysteriaUser>,
    /// UDP session 空闲超时（秒）。
    pub udp_idle_timeout_secs: u64,
    /// Masquerade 类型（对应 Go `config.MasqType`，空字符串 = NotFound）。
    pub masq_type: String,
}

/// Hysteria account 的 proto 类型 URL（Go `serial.ToTypedMessage` 产物）。
pub const HYSTERIA_ACCOUNT_TYPE_URL: &str =
    "type.googleapis.com/xray.proxy.hysteria.account.Account";

/// type_url 后缀匹配用（from 方向接受任意前缀写法）。
const HYSTERIA_ACCOUNT_TYPE_URL_SUFFIX: &str = "xray.proxy.hysteria.account.Account";

/// Hysteria 客户端配置（proto 镜像），对应 proto `ClientConfig{server}`（v26.7.28 移除
/// `version`）。
///
/// Go `client.go:31-46`：`server` 缺失即 `no target server found`，端点经
/// `NewServerSpecFromPB` 转 ServerSpec。`version` 字段已被 Go 上游删除。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClientConfig {
    /// 服务器端点（address + port）。
    pub server: Option<ServerEndpoint>,
}

impl ClientConfig {
    /// 从 prost `ClientConfig` 构造。
    #[must_use]
    pub fn from_proto(p: ProtoClientConfig) -> Self {
        Self { server: p.server }
    }

    /// 转换为 prost `ClientConfig`。
    #[must_use]
    pub fn to_proto(&self) -> ProtoClientConfig {
        ProtoClientConfig { server: self.server.clone() }
    }
}

/// Hysteria 服务端配置（proto 镜像），对应 proto `ServerConfig{users}`。
///
/// Go `server.go:29-40`：users 各经 `ToMemoryUser` 解码入 account.Validator。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ServerConfig {
    /// 用户列表（auth 已从 account.Account 解码）。
    pub users: Vec<HysteriaUser>,
}

impl ServerConfig {
    /// 从 prost `ServerConfig` 构造（逐用户解码 account）。
    ///
    /// # Errors
    /// 任一用户 account 无效 → [`HysteriaProxyError::InvalidConfig`]
    /// （对应 Go server.go:33-35 `failed to get hysteria user` AtError）。
    pub fn from_proto(p: ProtoServerConfig) -> Result<Self> {
        Ok(Self {
            users: p.users.iter().map(HysteriaUser::from_proto_user).collect::<Result<_>>()?,
        })
    }

    /// 转换为 prost `ServerConfig`（用户账户重编码）。
    #[must_use]
    pub fn to_proto(&self) -> ProtoServerConfig {
        ProtoServerConfig { users: self.users.iter().map(HysteriaUser::to_proto_user).collect() }
    }
}

impl HysteriaInboundConfig {
    /// UDP 空闲超时默认值。
    pub const DEFAULT_UDP_IDLE_TIMEOUT: u64 = 60;

    /// 构造最小入站配置。
    #[must_use]
    pub fn new(bind_addr: impl Into<String>) -> Self {
        let bind_addr = bind_addr.into();
        let server_name = server_name_from_addr(&bind_addr);
        Self {
            bind_addr,
            server_name,
            alpn: HysteriaConfig::DEFAULT_ALPN.iter().map(|s| (*s).to_string()).collect(),
            users: Vec::new(),
            udp_idle_timeout_secs: Self::DEFAULT_UDP_IDLE_TIMEOUT,
            masq_type: String::new(),
        }
    }

    /// 设置 TLS SNI。
    #[must_use]
    pub fn with_server_name(mut self, sni: impl Into<String>) -> Self {
        self.server_name = sni.into();
        self
    }

    /// 设置 ALPN 列表。
    #[must_use]
    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    /// 添加用户。
    #[must_use]
    pub fn with_user(mut self, user: HysteriaUser) -> Self {
        self.users.push(user);
        self
    }

    /// 设置 UDP 空闲超时（秒）。
    #[must_use]
    pub fn with_udp_idle_timeout(mut self, secs: u64) -> Self {
        self.udp_idle_timeout_secs = secs;
        self
    }

    /// 设置 Masquerade 类型。
    #[must_use]
    pub fn with_masq_type(mut self, masq: impl Into<String>) -> Self {
        self.masq_type = masq.into();
        self
    }

    /// 验证配置完整。
    pub fn validate(&self) -> Result<()> {
        if self.bind_addr.is_empty() {
            return Err(HysteriaProxyError::InvalidConfig("bind_addr empty".into()));
        }
        if self.server_name.is_empty() {
            return Err(HysteriaProxyError::InvalidConfig("server_name empty".into()));
        }
        if self.alpn.is_empty() {
            return Err(HysteriaProxyError::InvalidConfig("alpn empty".into()));
        }
        // 检查 email / auth 唯一性（空 email 跳过；auth 是认证凭据，空即配置错）
        let mut seen_emails = std::collections::HashSet::new();
        let mut seen_auth = std::collections::HashSet::new();
        for user in &self.users {
            if user.auth.is_empty() {
                return Err(HysteriaProxyError::InvalidConfig(format!(
                    "user {} has empty auth token",
                    user.email
                )));
            }
            if !seen_auth.insert(&user.auth) {
                return Err(HysteriaProxyError::InvalidConfig(format!(
                    "duplicate user auth token (user {})",
                    user.email
                )));
            }
            if user.email.is_empty() {
                continue;
            }
            if !seen_emails.insert(&user.email) {
                return Err(HysteriaProxyError::InvalidConfig(format!(
                    "duplicate user email: {}",
                    user.email
                )));
            }
        }
        Ok(())
    }
}

/// 多用户认证验证器（对应 Go `proxy/hysteria/account/config.go` 的 `Validator`）。
///
/// 线程安全：**单把锁**同时保护 auth / email 两个索引——分开加锁会让并发 `add`
/// 留下"token 已换主人、email 仍是旧记录"的不一致状态。支持运行时动态增删用户。
pub struct MultiUserValidator {
    inner: Mutex<UserIndex>,
}

/// auth / email 双索引（同一把锁保护，增删原子）。
struct UserIndex {
    /// auth token -> 用户（存全量 [`HysteriaUser`] 以支持 `GetUser`/`GetUsers` 回程
    /// 携带 level，bd ctiwx）。token 是主键：重复 token 会静默改写认证身份，必拒。
    by_auth: HashMap<String, HysteriaUser>,
    /// email -> auth token（email 去重 + `remove` 直接定位，免线性扫）。
    by_email: HashMap<String, String>,
}

impl UserIndex {
    fn new() -> Self {
        Self { by_auth: HashMap::new(), by_email: HashMap::new() }
    }
}

impl MultiUserValidator {
    /// 构造空验证器。
    #[must_use]
    pub fn new() -> Self {
        Self { inner: Mutex::new(UserIndex::new()) }
    }

    /// 从用户列表构造验证器（对应 Go `NewServer` 中遍历 config.Users 调 validator.Add）。
    ///
    /// # Errors
    /// 任一用户 auth 为空 / token 重复 / email 重复 → [`HysteriaProxyError::InvalidConfig`]。
    /// 不忽略插入错误：静默跳过会让 token→用户映射与配置不符。
    pub fn from_users(users: &[HysteriaUser]) -> Result<Self> {
        let v = Self::new();
        for user in users {
            v.add(user)?;
        }
        Ok(v)
    }

    /// 添加用户。
    ///
    /// 对应 Go `Validator.Add`，但拒绝空 auth 与重复 token（GH #221：token 即认证
    /// 凭据，重复即身份歧义）。任一约束不过时两个索引都不改动。
    ///
    /// # Errors
    /// auth 为空 / token 已被占用 / 非空 email 已存在 → [`HysteriaProxyError::InvalidConfig`]。
    pub fn add(&self, user: &HysteriaUser) -> Result<()> {
        if user.auth.is_empty() {
            return Err(HysteriaProxyError::InvalidConfig(format!(
                "user {} has empty auth token",
                user.email
            )));
        }
        let mut g = self.inner.lock();
        if let Some(owner) = g.by_auth.get(&user.auth) {
            return Err(HysteriaProxyError::InvalidConfig(format!(
                "auth token already used by user {} (adding {})",
                owner.email, user.email
            )));
        }
        if !user.email.is_empty() && g.by_email.contains_key(&user.email) {
            return Err(HysteriaProxyError::InvalidConfig(format!(
                "user {} already exists",
                user.email
            )));
        }
        if !user.email.is_empty() {
            g.by_email.insert(user.email.clone(), user.auth.clone());
        }
        g.by_auth.insert(user.auth.clone(), user.clone());
        Ok(())
    }

    /// 删除用户（按 email）。
    ///
    /// 对应 Go `Validator.DelByEmail`。
    ///
    /// # Errors
    /// email 为空或不存在 → [`HysteriaProxyError::InvalidConfig`]。
    pub fn remove(&self, email: &str) -> Result<()> {
        if email.is_empty() {
            return Err(HysteriaProxyError::InvalidConfig("email must not be empty".into()));
        }
        let mut g = self.inner.lock();
        let Some(auth) = g.by_email.remove(email) else {
            return Err(HysteriaProxyError::InvalidConfig(format!("user {email} not found")));
        };
        g.by_auth.remove(&auth);
        Ok(())
    }

    /// 按 auth token 查找用户 email。
    ///
    /// 对应 Go `Validator.Get`。
    #[must_use]
    pub fn get(&self, auth: &str) -> Option<String> {
        self.inner.lock().by_auth.get(auth).map(|u| u.email.clone())
    }

    /// 枚举当前用户（对应 Go `Validator.GetAll`；顺序不保证）。
    ///
    /// 供 [`crate::inbound`] 侧 `ApiUserManager::list_users`/`get_user` 消费。
    #[must_use]
    pub fn list(&self) -> Vec<HysteriaUser> {
        self.inner.lock().by_auth.values().cloned().collect()
    }

    /// 当前用户数。
    #[must_use]
    pub fn count(&self) -> usize {
        self.inner.lock().by_auth.len()
    }
}

impl Default for MultiUserValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthValidator for MultiUserValidator {
    fn validate(&self, auth: &str) -> Option<String> {
        self.get(auth)
    }

    fn count(&self) -> usize {
        Self::count(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_uses_host_as_default_sni() {
        let cfg = HysteriaConfig::new("example.com:443", "secret");
        assert_eq!(cfg.server_name, "example.com");
        assert_eq!(cfg.auth, "secret");
        assert_eq!(cfg.alpn, vec!["hysteria", "h3"]);
    }

    #[test]
    fn ipv6_addr_sni_extraction() {
        let cfg = HysteriaConfig::new("[::1]:443", "");
        assert_eq!(cfg.server_name, "::1");
    }

    #[test]
    fn with_server_name_overrides() {
        let cfg = HysteriaConfig::new("a.com:443", "").with_server_name("b.com");
        assert_eq!(cfg.server_name, "b.com");
    }

    #[test]
    fn validate_rejects_empty_server_addr() {
        let cfg = HysteriaConfig::new("", "");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_empty_alpn() {
        let mut cfg = HysteriaConfig::new("a.com:443", "");
        cfg.alpn.clear();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_accepts_minimal_config() {
        let cfg = HysteriaConfig::new("a.com:443", "tok");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn server_name_from_addr_no_port() {
        // 没 port 的情况——直接返回整个字符串
        assert_eq!(server_name_from_addr("example.com"), "example.com");
    }

    #[test]
    fn from_transport_inherits_auth_and_timeout() {
        let transport = xray_transport_hysteria::proto_config::Config {
            udp_idle_timeout: 120,
            auth: "transport-auth".into(),
            ..Default::default()
        };
        let cfg = HysteriaConfig::from_transport("server.com:443", &transport);
        assert_eq!(cfg.auth, "transport-auth");
        assert_eq!(cfg.udp_idle_timeout_secs, 120);
        assert_eq!(cfg.server_name, "server.com");
    }

    #[test]
    fn auth_header_value_strips_base64_prefix() {
        let cfg = HysteriaConfig::new("a.com:443", "base64:dGVzdA==");
        assert_eq!(cfg.auth_header_value(), "dGVzdA==");
    }

    #[test]
    fn auth_header_value_passthrough_plaintext() {
        let cfg = HysteriaConfig::new("a.com:443", "plain-password");
        assert_eq!(cfg.auth_header_value(), "plain-password");
    }

    #[test]
    fn auth_header_value_strips_single_prefix_only() {
        // 重复前缀属异常配置：只剥一次，原样保留后续内容（GH #255 策略）
        let cfg = HysteriaConfig::new("a.com:443", "base64:base64:x");
        assert_eq!(cfg.auth_header_value(), "base64:x");
    }

    #[test]
    fn auth_header_value_empty_stays_empty() {
        assert_eq!(HysteriaConfig::new("a.com:443", "").auth_header_value(), "");
        assert_eq!(HysteriaConfig::new("a.com:443", "base64:").auth_header_value(), "");
    }

    #[test]
    fn with_brutal_down_and_obfs_chain() {
        let cfg = HysteriaConfig::new("a.com:443", "x")
            .with_brutal_down(5_000_000)
            .with_obfs("salamander-key");
        assert_eq!(cfg.brutal_down_bps, 5_000_000);
        assert_eq!(cfg.obfs.as_deref(), Some("salamander-key"));
    }

    // ===== from_proto/to_proto（bd v5g：对齐 Go client.go/server.go + infra/conf/hysteria.go）
    // =====

    #[test]
    fn hysteria_user_proto_roundtrip_all_fields() {
        let u = HysteriaUser::new("u@a.com", "auth-token").with_level(2);
        let p = u.to_proto_user();
        // 字段映射完整性（Go infra/conf/hysteria.go:59-63：email/level/account.auth）
        assert_eq!(p.email, "u@a.com");
        assert_eq!(p.level, 2);
        let tm = p.account.as_ref().unwrap();
        assert_eq!(tm.r#type, HYSTERIA_ACCOUNT_TYPE_URL);
        let acc = ProtoHysteriaAccount::decode(tm.value.as_slice()).unwrap();
        assert_eq!(acc.auth, "auth-token");
        assert_eq!(HysteriaUser::from_proto_user(&p).unwrap(), u);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 字段赋值路径即被测行为
    fn hysteria_user_from_proto_rejects_bad_account() {
        // 无 account
        assert!(HysteriaUser::from_proto_user(&ProtoUser::default()).is_err());
        let mut u = ProtoUser::default();
        u.account = Some(TypedMessage {
            r#type: "type.googleapis.com/xray.proxy.trojan.Account".into(),
            value: Vec::new(),
        });
        assert!(HysteriaUser::from_proto_user(&u).is_err());
        // payload 非法
        let mut u = ProtoUser::default();
        u.account = Some(TypedMessage {
            r#type: HYSTERIA_ACCOUNT_TYPE_URL.to_string(),
            value: vec![0xff, 0xff, 0xff],
        });
        assert!(HysteriaUser::from_proto_user(&u).is_err());
    }

    #[test]
    fn hysteria_client_config_proto_roundtrip() {
        use xray_proto::xray::common::net::IpOrDomain;

        let cfg = ClientConfig {
            server: Some(ServerEndpoint {
                address: Some(IpOrDomain {
                    address: Some(xray_proto::xray::common::net::ip_or_domain::Address::Domain(
                        "hy.example.com".into(),
                    )),
                }),
                port: 443,
                user: None,
            }),
        };
        assert_eq!(ClientConfig::from_proto(cfg.to_proto()), cfg);
        assert_eq!(ClientConfig::default().server, None);
    }

    #[test]
    fn hysteria_server_config_proto_roundtrip() {
        let cfg = ServerConfig {
            users: vec![
                HysteriaUser::new("a@a.com", "t1").with_level(1),
                HysteriaUser::new("b@a.com", "t2"),
            ],
        };
        let p = cfg.to_proto();
        assert_eq!(p.users.len(), 2);
        assert_eq!(p.users[0].email, "a@a.com");
        assert_eq!(p.users[1].level, 0);
        assert_eq!(ServerConfig::from_proto(p).unwrap(), cfg);
    }

    // ===== GH #221：多用户校验器拒绝重复认证 token =====

    fn inbound_with_users(users: Vec<HysteriaUser>) -> HysteriaInboundConfig {
        users.into_iter().fold(HysteriaInboundConfig::new("0.0.0.0:443"), |c, u| c.with_user(u))
    }

    #[test]
    fn validate_rejects_duplicate_auth_token_across_emails() {
        let cfg = inbound_with_users(vec![
            HysteriaUser::new("a@a.com", "same-token"),
            HysteriaUser::new("b@a.com", "same-token"),
        ]);
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("duplicate user auth token"), "unexpected: {err}");
    }

    #[test]
    fn validate_rejects_empty_auth_token() {
        let cfg = inbound_with_users(vec![HysteriaUser::new("a@a.com", "")]);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_accepts_distinct_tokens_even_with_empty_email() {
        let cfg = inbound_with_users(vec![
            HysteriaUser::new("", "t1"),
            HysteriaUser::new("", "t2"),
            HysteriaUser::new("a@a.com", "t3"),
        ]);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn from_users_rejects_duplicate_token() {
        let err = MultiUserValidator::from_users(&[
            HysteriaUser::new("a@a.com", "dup"),
            HysteriaUser::new("b@a.com", "dup"),
        ])
        .err()
        .expect("重复 token 必须拒")
        .to_string();
        assert!(err.contains("auth token already used by user a@a.com"), "unexpected: {err}");
    }

    #[test]
    fn add_duplicate_token_leaves_indexes_untouched() {
        let v = MultiUserValidator::new();
        v.add(&HysteriaUser::new("a@a.com", "tok")).unwrap();
        let err = v.add(&HysteriaUser::new("b@a.com", "tok")).unwrap_err().to_string();
        assert!(err.contains("auth token already used by user a@a.com"), "unexpected: {err}");
        assert_eq!(v.count(), 1);
        assert_eq!(v.get("tok").as_deref(), Some("a@a.com"), "token 所有者不得被改写");
        assert!(v.remove("b@a.com").is_err(), "失败 add 不得留下 email 记录");
        assert_eq!(v.list().len(), 1);
    }

    #[test]
    fn remove_keeps_other_users_mapping() {
        let v = MultiUserValidator::new();
        v.add(&HysteriaUser::new("a@a.com", "ta")).unwrap();
        v.add(&HysteriaUser::new("b@a.com", "tb")).unwrap();
        v.remove("a@a.com").unwrap();
        assert_eq!(v.count(), 1);
        assert_eq!(v.get("ta"), None, "被删用户的 token 不得残留");
        assert_eq!(v.get("tb").as_deref(), Some("b@a.com"), "其他用户 token/email 映射保持");
        assert!(v.remove("a@a.com").is_err(), "重复删除报 not found");
    }
}
