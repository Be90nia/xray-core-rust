//! REALITY 配置层（纯数据结构 + proto 转换）。
//!
//! 翻译自 Go `transport/internet/reality/config.go` 的 `GetREALITYConfig` 与
//! `reality.Config` struct 字段映射。
//!
//! # 范围
//! 本模块只翻译**配置数据结构 + proto 转换**，不含实际 TLS 握手。
//! 实际握手走 uTLS 等价品（Rust 端待生态成熟或自研后再接，
//! 见 [`crate::client`] / [`crate::server`] 占位）。

use std::{collections::HashMap, fmt, time::Duration};

use crate::error::RealityError;

/// ShortId 固定 8 字节（对应 Go `*[8]byte`）。
pub const SHORT_ID_LEN: usize = 8;

/// X25519 私钥/公钥固定 32 字节。
pub const X25519_KEY_LEN: usize = 32;

/// ML-DSA-65 种子长度（Go `mldsa65.NewKeyFromSeed(*[32]byte)`）。
pub const MLDSA65_SEED_LEN: usize = 32;

/// 服务端 `mldsa65Seed` + **rustls** acceptor 的拒启文案（两处解析点共用：
/// xray-core reality 入站 + splithttp reality 入站；bd b62b5 能力矩阵）。
///
/// 能力矩阵（Go xtls/reality 在握手状态机内签名，G3 意见书要求按后端能力
/// fail-visible）：
/// - `serverAcceptor = "btls"`：**支持**——REALITY hooks 在 ServerHello 出站 捕获 + Certificate
///   消息原位签名（`server::MldsaServerHooks`），Go 同窗口；
/// - rustls（默认）：**拒启**——`ResolvesServerCert::resolve()` 在 ServerHello
///   之前定证书，签名输入（含 SH 字节）不可得；接受配置却静默省略扩展会让 配了 `mldsa65Verify`
///   的客户端全量拒连（fail-open 反面），故配置期显式拒。
pub const MLDSA65_SEED_UNSUPPORTED: &str = "reality: mldsa65Seed requires serverAcceptor \"btls\" \
     (ML-DSA-65 signing must cover the ServerHello bytes and land in the certificate — the \
     default rustls acceptor fixes the certificate before ServerHello exists, while the btls \
     acceptor signs it in-handshake via the REALITY hooks); set \"serverAcceptor\": \"btls\", \
     or remove mldsa65Seed to start — if your clients also set mldsa65Verify, drop it there \
     too or they will reject this server; alternatively run the REALITY server on Go Xray";

/// REALITY ShortId（固定 8 字节）。
///
/// 对应 Go 端 `*[8]byte`，Rust 端用 newtype 包装以便类型安全区分 `Vec<u8>`。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ShortId(pub [u8; SHORT_ID_LEN]);

impl ShortId {
    /// 从字节切片构造，长度必须为 [`SHORT_ID_LEN`]。
    pub fn from_slice(b: &[u8]) -> Result<Self, RealityError> {
        if b.len() != SHORT_ID_LEN {
            return Err(RealityError::InvalidShortIdLen { actual: b.len() });
        }
        let mut arr = [0u8; SHORT_ID_LEN];
        arr.copy_from_slice(b);
        Ok(Self(arr))
    }
}

impl AsRef<[u8; SHORT_ID_LEN]> for ShortId {
    fn as_ref(&self) -> &[u8; SHORT_ID_LEN] {
        &self.0
    }
}

/// fallback 限速配置。
///
/// 对应 Go `reality.LimitFallback`，与 proto `LimitFallback` 同构。
///
/// ⚠️ Go 自己也**不消费**这两个字段：`reality/config.go:45-54` 只是把值拷进
/// `reality.Config`，全仓无运行时读者（无 `.LimitFallbackUpload`/`Download` 消费点）。
/// 故本仓接受配置但不生效（对齐 Go），解析点显式告警。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LimitFallback {
    /// 启用限速前的字节数。
    pub after_bytes: u64,
    /// 限速后的稳态速率（字节/秒）。
    pub bytes_per_sec: u64,
    /// 限速后的突发速率（字节/秒）。
    pub burst_bytes_per_sec: u64,
}

impl LimitFallback {
    /// 从 prost 生成类型转换。
    pub fn from_proto(p: &xray_proto::transport::internet::reality::LimitFallback) -> Self {
        Self {
            after_bytes: p.after_bytes,
            bytes_per_sec: p.bytes_per_sec,
            burst_bytes_per_sec: p.burst_bytes_per_sec,
        }
    }
}

/// REALITY 强类型配置。
///
/// 对应 Go `*reality.Config`（由 `Config.GetREALITYConfig()` 从 proto `Config` 构造）。
/// 字段命名与 Go 端保持一致以方便对照；带「服务端字段」/「客户端字段」注释标注用途。
#[derive(Clone)]
pub struct RealityConfig {
    pub show: bool,
    pub r#type: String,
    pub dest: String,
    pub xver: u8,

    /// 服务端字段：server_names 白名单（`HashMap` 用 O(1) 查询，对应 Go `map[string]bool`）。
    pub server_names: HashMap<String, bool>,
    /// 服务端字段：private_key（X25519，32 字节）。
    pub private_key: Vec<u8>,
    /// 服务端字段：short_ids 白名单（固定 8 字节的 [`ShortId`] 集）。
    pub short_ids: HashMap<ShortId, bool>,
    pub min_client_ver: Vec<u8>,
    pub max_client_ver: Vec<u8>,
    pub max_time_diff: Duration,

    /// 服务端字段：mldsa65 后量子签名的 seed（可选；32 字节）。
    pub mldsa65_seed: Option<Vec<u8>>,
    /// 服务端字段：由 seed 派生的 mldsa65 key（Go 端在 GetREALITYConfig 中派生，
    /// Rust 端暂不引依赖，留 `None` 等接入 `circl/sign/mldsa65` 后补）。
    pub mldsa65_key: Option<Vec<u8>>,
    pub limit_fallback_upload: Option<LimitFallback>,
    pub limit_fallback_download: Option<LimitFallback>,

    /// 客户端字段：uTLS 指纹名（`chrome`/`firefox`/...，
    /// 由 [`xray_tls::fingerprint::get_fingerprint`] 解析）。
    pub fingerprint: String,
    /// 客户端字段：目标 SNI（覆盖 destination）。
    pub server_name: String,
    /// 客户端字段：服务端公钥（X25519，32 字节）。
    pub public_key: Vec<u8>,
    /// 客户端字段：选择的 short_id（嵌入 ClientHello.SessionId[8..]）。
    pub short_id: Vec<u8>,
    /// 客户端字段：可选的 mldsa65 公钥（用于额外证书验证）。
    pub mldsa65_verify: Vec<u8>,
    /// 客户端字段：spider 模式 fallback URL path 前缀。
    pub spider_x: String,
    /// 客户端字段：spider 模式行为参数（10 元组）。
    ///
    /// 索引含义（与 Go 端 `SpiderY` 字段一致）：
    /// - `[0..1]`：cookie padding 长度区间
    /// - `[2..3]`：并发请求数区间
    /// - `[4..5]`：每轮迭代次数区间
    /// - `[6..7]`：迭代间隔毫秒数区间
    /// - `[8..9]`：总返回延迟毫秒数区间
    pub spider_y: Vec<i64>,

    pub master_key_log: String,

    /// 服务端字段（bd frxi，Rust 私有扩展）：启动期 CCS 探测开关。
    ///
    /// Go 无此配置面（`hub.go:79` 无条件探测，结果走进程内
    /// `GlobalMaxCSSMsgCount`）；Rust 探测需向 dest 发起真实出站连接，
    /// opt-in 更稳。语义：
    /// - [`MaxUselessRecordsSetting::Disabled`]（缺省）：不探测，消费侧用 Go 默认
    ///   32（`reality/common.go:70` maxUselessRecords）。
    /// - [`MaxUselessRecordsSetting::Probe`]````<n>````：listener 启动时 spawn
    ///   [`crate::probe::detect_max_useless_records`] 写 [`crate::probe::ProbeTable`]；
    ///   握手期查表，miss 时 fallback 到 n（JSON `true` ≡ `Probe(32)`）。
    pub max_useless_records: MaxUselessRecordsSetting,
    /// 总是 `None`（Go 端硬编码 `NextProtos: nil`）。
    pub next_protos: Option<Vec<String>>,
    /// 总是 `true`（Go 端硬编码 `SessionTicketsDisabled: true`）。
    pub session_tickets_disabled: bool,
}

// Debug 脱敏（bd 99kd）：private_key / mldsa65_seed / mldsa65_key 是服务端长期
// 密钥，禁止经 derive(Debug) 落入 tracing/panic 输出（同 0fd7dd59 MemoryAccount 红线）。
impl fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = "[REDACTED]";
        f.debug_struct("RealityConfig")
            .field("show", &self.show)
            .field("type", &self.r#type)
            .field("dest", &self.dest)
            .field("xver", &self.xver)
            .field("server_names", &self.server_names)
            .field("private_key", &redacted)
            .field("short_ids", &self.short_ids)
            .field("min_client_ver", &self.min_client_ver)
            .field("max_client_ver", &self.max_client_ver)
            .field("max_time_diff", &self.max_time_diff)
            .field("mldsa65_seed", &self.mldsa65_seed.as_ref().map(|_| redacted))
            .field("mldsa65_key", &self.mldsa65_key.as_ref().map(|_| redacted))
            .field("limit_fallback_upload", &self.limit_fallback_upload)
            .field("limit_fallback_download", &self.limit_fallback_download)
            .field("fingerprint", &self.fingerprint)
            .field("server_name", &self.server_name)
            .field("public_key", &self.public_key)
            .field("short_id", &self.short_id)
            .field("mldsa65_verify", &self.mldsa65_verify)
            .field("spider_x", &self.spider_x)
            .field("spider_y", &self.spider_y)
            .field("master_key_log", &self.master_key_log)
            .field("max_useless_records", &self.max_useless_records)
            .field("next_protos", &self.next_protos)
            .field("session_tickets_disabled", &self.session_tickets_disabled)
            .finish()
    }
}

impl Default for RealityConfig {
    fn default() -> Self {
        Self {
            show: false,
            r#type: String::new(),
            dest: String::new(),
            xver: 0,
            server_names: HashMap::new(),
            private_key: Vec::new(),
            short_ids: HashMap::new(),
            min_client_ver: Vec::new(),
            max_client_ver: Vec::new(),
            max_time_diff: Duration::ZERO,
            mldsa65_seed: None,
            mldsa65_key: None,
            limit_fallback_upload: None,
            limit_fallback_download: None,
            fingerprint: String::new(),
            server_name: String::new(),
            public_key: Vec::new(),
            short_id: Vec::new(),
            mldsa65_verify: Vec::new(),
            spider_x: String::new(),
            spider_y: Vec::new(),
            master_key_log: String::new(),
            max_useless_records: MaxUselessRecordsSetting::Disabled,
            next_protos: None,
            session_tickets_disabled: true,
        }
    }
}

/// 启动期 CCS 探测开关（bd frxi，Rust 私有扩展；Go 无对应配置面）。
///
/// 三态 JSON 表达（`realitySettings.maxUselessRecords`）：
/// - 缺失 / `false` / `0` → [`MaxUselessRecordsSetting::Disabled`]
/// - `true` → `Probe(32)`（Go 默认 maxUselessRecords，`reality/common.go:70`）
/// - 数值 `n > 0` → `Probe(n)`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MaxUselessRecordsSetting {
    /// 不启动探测；消费侧查表 miss，按 Go 默认 32 处理（现行为）。
    #[default]
    Disabled,
    /// 启动探测；表中 miss 时 fallback 到内值。
    /// 内值不改变探测行为——只决定「探测还没完成/失败」时握手的退路。
    Probe(u32),
}

impl MaxUselessRecordsSetting {
    /// Go 默认 `maxUselessRecords`（`reality/common.go:70`）。
    pub const GO_DEFAULT: u32 = 32;

    /// 是否启用启动期探测。
    #[must_use]
    pub fn is_enabled(self) -> bool {
        matches!(self, Self::Probe(_))
    }

    /// 查表 miss 时的 fallback 值（Disabled 恒为 Go 默认 32）。
    #[must_use]
    pub fn fallback(self) -> u32 {
        match self {
            Self::Disabled => Self::GO_DEFAULT,
            Self::Probe(n) => n,
        }
    }

    /// 从 `realitySettings` JSON 解析（三态：缺省/enable/数值）。
    ///
    /// 类型错误（字符串/负数等）硬错——配置错误不应静默吞掉。
    pub fn from_json(v: Option<&serde_json::Value>) -> Result<Self, String> {
        let Some(v) = v else {
            return Ok(Self::Disabled);
        };
        match v {
            serde_json::Value::Null => Ok(Self::Disabled),
            serde_json::Value::Bool(false) => Ok(Self::Disabled),
            serde_json::Value::Bool(true) => Ok(Self::Probe(Self::GO_DEFAULT)),
            serde_json::Value::Number(n) => {
                let raw = n.as_u64().ok_or_else(|| {
                    format!("reality: invalid maxUselessRecords {n} (need u64 >= 0)")
                })?;
                u32::try_from(raw)
                    .map(|x| if x == 0 { Self::Disabled } else { Self::Probe(x) })
                    .map_err(|_| format!("reality: maxUselessRecords {raw} exceeds u32"))
            },
            other => Err(format!(
                "reality: invalid maxUselessRecords {other} (need bool or non-negative integer)"
            )),
        }
    }
}

impl RealityConfig {
    /// 从 prost 生成的 proto `Config` 构造强类型 [`RealityConfig`]。
    ///
    /// 对应 Go `(*Config).GetREALITYConfig()`（含 server_names/short_ids map 构造）。
    ///
    /// # 错误
    /// - [`RealityError::InvalidShortIdLen`]：任一 short_id 长度 ≠ 8。
    #[allow(clippy::field_reassign_with_default)] // 逐字段装配对齐 Go proto 解析表意
    pub fn from_proto(
        p: &xray_proto::transport::internet::reality::Config,
    ) -> Result<Self, RealityError> {
        let mut cfg = Self::default();
        cfg.show = p.show;
        cfg.r#type = p.r#type.clone();
        cfg.dest = p.dest.clone();
        cfg.xver = p.xver as u8;

        cfg.private_key = p.private_key.clone();
        cfg.min_client_ver = p.min_client_ver.clone();
        cfg.max_client_ver = p.max_client_ver.clone();
        // Go 端: time.Duration(c.MaxTimeDiff) * time.Millisecond
        cfg.max_time_diff = Duration::from_millis(p.max_time_diff);

        // server_names: repeated string → HashMap<String, bool>
        for name in &p.server_names {
            cfg.server_names.insert(name.clone(), true);
        }
        // short_ids: repeated bytes → HashMap<ShortId, bool>，长度校验
        for sid in &p.short_ids {
            let s = ShortId::from_slice(sid)?;
            cfg.short_ids.insert(s, true);
        }

        if !p.mldsa65_seed.is_empty() {
            // Go: (*[32]byte)(c.Mldsa65Seed) —— 长度 != 32 直接 panic，
            // Rust 端在配置期报错（等价的失败时机，更友好的失败方式）。
            if p.mldsa65_seed.len() != MLDSA65_SEED_LEN {
                return Err(RealityError::InvalidMldsa65SeedLen { actual: p.mldsa65_seed.len() });
            }
            cfg.mldsa65_seed = Some(p.mldsa65_seed.clone());
            // tvky (REALITY 10.0)：派生 ML-DSA-65 公钥并填充 `mldsa65_key`
            // —— 对齐 Go `_, key := mldsa65.NewKeyFromSeed(...) → config.Mldsa65Key`。
            // 公钥本身已可用（RustCrypto ml-dsa 0.1 与 circl FIPS 204 字节级一致，
            // xray-cli 黄金值覆盖）。cm97：签名原语已实现
            // （crate::mitm::generate_reality_ed25519_cert_mldsa65），生产接线
            // 仍受 rustls 证书选定时机限制（见下方 warn）。mldsa65_key 已就位便于：
            //   1. 后续补全生产 ServerHello 捕获后端到端签名
            //   2. 对外暴露公钥供诊断/管理通道
            // 长度已在校验段断言（`actual: p.mldsa65_seed.len()`），此调用不会 Err。
            cfg.mldsa65_key = Some(crate::crypto::derive_mldsa65_pubkey(&p.mldsa65_seed)?);
            // cm97 现状：签名原语 + 客户端 btls 捕获/验签链路已落地；服务端
            // rustls 路径 `ResolvesServerCert::resolve()` 证书选定前拿不到
            // ServerHello 字节（btls 无 server acceptor），仍下发标准 REALITY
            // cert（HMAC-SHA512 尾部 + 无 mldsa65 扩展）。非 PQC 客户端不受
            // 影响；配 mldsa65Verify 的客户端对该 cert 会按 Go 语义断连。
            tracing::warn!(
                "REALITY: mldsa65_seed configured but the rustls server path \
                 cannot sign certs with ServerHello captured (ResolvesServerCert \
                 sees ClientHello only); serving standard REALITY cert (HMAC-SHA512 only)"
            );
        }
        if let Some(lf) = &p.limit_fallback_upload {
            cfg.limit_fallback_upload = Some(LimitFallback::from_proto(lf));
        }
        if let Some(lf) = &p.limit_fallback_download {
            cfg.limit_fallback_download = Some(LimitFallback::from_proto(lf));
        }

        cfg.fingerprint = p.fingerprint.clone();
        cfg.server_name = p.server_name.clone();
        cfg.public_key = p.public_key.clone();
        cfg.short_id = p.short_id.clone();
        cfg.mldsa65_verify = p.mldsa65_verify.clone();
        cfg.spider_x = p.spider_x.clone();
        cfg.spider_y = p.spider_y.clone();
        cfg.master_key_log = p.master_key_log.clone();
        // bd frxi：proto uint64 → 三态（0=Disabled，>0=Probe）。proto 层无法表达
        // JSON `true`（≡ Probe(32)），序列化方直接写 32 即可，语义等价。
        cfg.max_useless_records = if p.max_useless_records == 0 {
            MaxUselessRecordsSetting::Disabled
        } else {
            MaxUselessRecordsSetting::Probe(u32::try_from(p.max_useless_records).map_err(|_| {
                RealityError::InvalidMaxUselessRecords { value: p.max_useless_records }
            })?)
        };

        Ok(cfg)
    }

    /// 校验客户端必备字段（public_key 长度、fingerprint 非空）。
    ///
    /// 用于 [`crate::client::u_client`] 在握手前预检，避免半完成握手再失败。
    pub fn validate_client(&self) -> Result<(), RealityError> {
        if self.public_key.len() != X25519_KEY_LEN {
            return Err(RealityError::InvalidPublicKeyLen { actual: self.public_key.len() });
        }
        if self.fingerprint.is_empty() {
            return Err(RealityError::FingerprintNotFound);
        }
        Ok(())
    }

    /// 校验服务端必备字段（private_key 长度）。
    pub fn validate_server(&self) -> Result<(), RealityError> {
        if self.private_key.len() != X25519_KEY_LEN {
            return Err(RealityError::InvalidPrivateKeyLen { actual: self.private_key.len() });
        }
        Ok(())
    }
}

/// REALITY 服务端 TLS acceptor 选择（bd tce2，Rust 私有扩展；Go 无对应配置面）。
///
/// 三态 JSON 表达（`realitySettings.serverAcceptor`）：
/// - 缺失 / `null` / `"rustls"` → [`ServerAcceptorSetting::Rustls`]（默认，现行为）
/// - `"btls"` → [`ServerAcceptorSetting::Btls`]（BoringSSL server acceptor，opt-in； iOS
///   构建下配置即硬错——该平台无注入 FFI，bd mygg 教训）
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServerAcceptorSetting {
    /// rustls acceptor（默认）。
    #[default]
    Rustls,
    /// btls（BoringSSL）acceptor（opt-in）。
    Btls,
}

impl ServerAcceptorSetting {
    /// JSON 解析；非合法字符串/类型硬错（配置错误不静默吞）。
    ///
    /// # Errors
    /// 值非 `"rustls"`/`"btls"` 字符串（或 JSON 类型不符）→ Err。
    pub fn from_json(v: Option<&serde_json::Value>) -> Result<Self, String> {
        let Some(v) = v else {
            return Ok(Self::Rustls);
        };
        match v {
            serde_json::Value::Null => Ok(Self::Rustls),
            serde_json::Value::String(s) => match s.as_str() {
                "rustls" => Ok(Self::Rustls),
                #[cfg(not(target_os = "ios"))]
                "btls" => Ok(Self::Btls),
                #[cfg(target_os = "ios")]
                "btls" => {
                    Err("reality: serverAcceptor=\"btls\" is not available on iOS builds"
                        .to_string())
                },
                other => Err(format!(
                    "reality: invalid serverAcceptor {other:?} (need \"rustls\" or \"btls\")"
                )),
            },
            other => Err(format!(
                "reality: invalid serverAcceptor {other} (need \"rustls\" or \"btls\")"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use xray_proto::transport::internet::reality::{
        Config as ProtoConfig, LimitFallback as ProtoLimitFallback,
    };

    use super::*;

    fn proto_fixture() -> ProtoConfig {
        ProtoConfig {
            show: true,
            dest: "example.com:443".into(),
            r#type: "tcp".into(),
            xver: 1,
            server_names: vec!["example.com".into()],
            private_key: vec![0u8; 32],
            min_client_ver: Vec::new(),
            max_client_ver: Vec::new(),
            max_time_diff: 1000,
            short_ids: vec![vec![0u8; 8], vec![0xff; 8]],
            mldsa65_seed: Vec::new(),
            limit_fallback_upload: Some(ProtoLimitFallback {
                after_bytes: 100,
                bytes_per_sec: 50,
                burst_bytes_per_sec: 75,
            }),
            limit_fallback_download: None,
            fingerprint: "chrome".into(),
            server_name: "www.example.com".into(),
            public_key: vec![1u8; 32],
            short_id: vec![2u8; 8],
            mldsa65_verify: Vec::new(),
            spider_x: "/spider".into(),
            spider_y: vec![100, 200, 1, 2, 3, 4, 5, 6, 7, 8],
            master_key_log: String::new(),
            max_useless_records: 0,
        }
    }

    #[test]
    fn from_proto_basic_fields() {
        let cfg = RealityConfig::from_proto(&proto_fixture()).unwrap();
        assert!(cfg.show);
        assert_eq!(cfg.dest, "example.com:443");
        assert_eq!(cfg.r#type, "tcp");
        assert_eq!(cfg.xver, 1);
    }

    #[test]
    fn from_proto_server_names_map() {
        let cfg = RealityConfig::from_proto(&proto_fixture()).unwrap();
        assert!(cfg.server_names.contains_key("example.com"));
        assert_eq!(cfg.server_names.len(), 1);
    }

    #[test]
    fn from_proto_short_ids_map() {
        let cfg = RealityConfig::from_proto(&proto_fixture()).unwrap();
        assert_eq!(cfg.short_ids.len(), 2);
        assert!(cfg.short_ids.contains_key(&ShortId([0u8; 8])));
        assert!(cfg.short_ids.contains_key(&ShortId([0xffu8; 8])));
    }

    #[test]
    fn from_proto_limit_fallback() {
        let cfg = RealityConfig::from_proto(&proto_fixture()).unwrap();
        let lf = cfg.limit_fallback_upload.unwrap();
        assert_eq!(lf.after_bytes, 100);
        assert_eq!(lf.bytes_per_sec, 50);
        assert_eq!(lf.burst_bytes_per_sec, 75);
        assert!(cfg.limit_fallback_download.is_none());
    }

    #[test]
    fn from_proto_invalid_short_id_len() {
        let mut p = proto_fixture();
        p.short_ids = vec![vec![0u8; 7]]; // 长度错
        let err = RealityConfig::from_proto(&p).unwrap_err();
        assert!(matches!(err, RealityError::InvalidShortIdLen { actual: 7 }));
    }

    #[test]
    fn from_proto_max_time_diff_units_millis() {
        // Go: time.Duration(c.MaxTimeDiff) * time.Millisecond
        let cfg = RealityConfig::from_proto(&proto_fixture()).unwrap();
        assert_eq!(cfg.max_time_diff, Duration::from_millis(1000));
    }

    #[test]
    fn from_proto_mldsa65_seed_preserved() {
        let mut p = proto_fixture();
        p.mldsa65_seed = vec![0xaa; 32];
        let cfg = RealityConfig::from_proto(&p).unwrap();
        assert_eq!(cfg.mldsa65_seed, Some(vec![0xaa; 32]));
        // tvky(c77319e)：seed 已接入 ML-DSA-65 派生（derive_mldsa65_pubkey），key 非空
        assert!(cfg.mldsa65_key.is_some());
    }

    /// Go `(*[32]byte)(c.Mldsa65Seed)`：长度 ≠ 32 直接失败
    /// （Go panic → Rust 配置期错误）。
    #[test]
    fn from_proto_rejects_bad_mldsa65_seed_len() {
        let mut p = proto_fixture();
        p.mldsa65_seed = vec![0xaa; 31];
        let err = RealityConfig::from_proto(&p).unwrap_err();
        assert!(matches!(err, RealityError::InvalidMldsa65SeedLen { actual: 31 }));
    }

    /// 客户端字段 mldsa65_verify（proto field 25）透传。
    #[test]
    fn from_proto_mldsa65_verify_preserved() {
        let mut p = proto_fixture();
        p.mldsa65_verify = vec![0xbb; 1952];
        let cfg = RealityConfig::from_proto(&p).unwrap();
        assert_eq!(cfg.mldsa65_verify.len(), 1952);
        assert_eq!(cfg.mldsa65_verify[0], 0xbb);
    }

    #[test]
    fn validate_client_ok() {
        let cfg = RealityConfig::from_proto(&proto_fixture()).unwrap();
        cfg.validate_client().unwrap();
    }

    #[test]
    fn validate_client_public_key_len() {
        let mut p = proto_fixture();
        p.public_key = vec![0u8; 31];
        let cfg = RealityConfig::from_proto(&p).unwrap();
        let err = cfg.validate_client().unwrap_err();
        assert!(matches!(err, RealityError::InvalidPublicKeyLen { actual: 31 }));
    }

    #[test]
    fn validate_client_empty_fingerprint() {
        let mut p = proto_fixture();
        p.fingerprint = String::new();
        let cfg = RealityConfig::from_proto(&p).unwrap();
        let err = cfg.validate_client().unwrap_err();
        assert!(matches!(err, RealityError::FingerprintNotFound));
    }

    #[test]
    fn validate_server_ok() {
        let cfg = RealityConfig::from_proto(&proto_fixture()).unwrap();
        cfg.validate_server().unwrap();
    }

    #[test]
    fn validate_server_private_key_len() {
        let mut p = proto_fixture();
        p.private_key = vec![0u8; 16];
        let cfg = RealityConfig::from_proto(&p).unwrap();
        let err = cfg.validate_server().unwrap_err();
        assert!(matches!(err, RealityError::InvalidPrivateKeyLen { actual: 16 }));
    }

    #[test]
    fn short_id_from_slice_wrong_len() {
        let err = ShortId::from_slice(&[0u8; 7]).unwrap_err();
        assert!(matches!(err, RealityError::InvalidShortIdLen { actual: 7 }));
    }

    #[test]
    fn short_id_from_slice_correct() {
        let s = ShortId::from_slice(&[0xab; 8]).unwrap();
        assert_eq!(s.0, [0xab; 8]);
    }

    #[test]
    fn session_tickets_disabled_hardcoded_true() {
        // 与 Go 端硬编码一致：session_tickets_disabled=true、next_protos=nil
        let cfg = RealityConfig::default();
        assert!(cfg.session_tickets_disabled);
        assert!(cfg.next_protos.is_none());
    }

    #[test]
    fn spider_y_kept_as_i64() {
        let cfg = RealityConfig::from_proto(&proto_fixture()).unwrap();
        assert_eq!(cfg.spider_y.len(), 10);
        assert_eq!(cfg.spider_y[0], 100);
        assert_eq!(cfg.spider_y[9], 8);
    }

    #[test]
    fn default_max_time_diff_zero() {
        assert_eq!(RealityConfig::default().max_time_diff, Duration::ZERO);
    }

    // ===== bd frxi：max_useless_records 三态解析 =====

    #[test]
    fn from_proto_max_useless_records_three_states() {
        // 缺省（0）：不启用
        let mut p = proto_fixture();
        p.max_useless_records = 0;
        let cfg = RealityConfig::from_proto(&p).unwrap();
        assert_eq!(cfg.max_useless_records, MaxUselessRecordsSetting::Disabled);
        assert!(!cfg.max_useless_records.is_enabled());
        assert_eq!(cfg.max_useless_records.fallback(), 32);

        // 数值 >0：启用探测，miss fallback 到该值
        p.max_useless_records = 20;
        let cfg = RealityConfig::from_proto(&p).unwrap();
        assert_eq!(cfg.max_useless_records, MaxUselessRecordsSetting::Probe(20));
        assert!(cfg.max_useless_records.is_enabled());
        assert_eq!(cfg.max_useless_records.fallback(), 20);
    }

    #[test]
    fn from_proto_max_useless_records_overflow_u32() {
        let mut p = proto_fixture();
        p.max_useless_records = u64::from(u32::MAX) + 1;
        let err = RealityConfig::from_proto(&p).unwrap_err();
        assert!(matches!(err, RealityError::InvalidMaxUselessRecords { value: _ }));
    }

    #[test]
    fn from_json_max_useless_records_three_states() {
        use serde_json::json;
        // 缺省（键缺失）
        assert_eq!(
            MaxUselessRecordsSetting::from_json(None).unwrap(),
            MaxUselessRecordsSetting::Disabled
        );
        // 显式 false / 0 / null：不启用
        for v in [json!(false), json!(0), serde_json::Value::Null] {
            assert_eq!(
                MaxUselessRecordsSetting::from_json(Some(&v)).unwrap(),
                MaxUselessRecordsSetting::Disabled,
                "case: {v}"
            );
        }
        // 显式 enable（true）：≡ Probe(32)（Go 默认）
        assert_eq!(
            MaxUselessRecordsSetting::from_json(Some(&json!(true))).unwrap(),
            MaxUselessRecordsSetting::Probe(32)
        );
        // 数值 >0：探测 + fallback 到该值
        assert_eq!(
            MaxUselessRecordsSetting::from_json(Some(&json!(16))).unwrap(),
            MaxUselessRecordsSetting::Probe(16)
        );
        // 类型错误硬错
        assert!(MaxUselessRecordsSetting::from_json(Some(&json!("32"))).is_err());
        assert!(MaxUselessRecordsSetting::from_json(Some(&json!(-1))).is_err());
    }

    /// bd tce2：realitySettings.serverAcceptor 三态解析。
    #[test]
    fn from_json_server_acceptor_three_states() {
        use serde_json::json;

        use super::ServerAcceptorSetting;
        // 缺省（键缺失）/ null：默认 rustls
        assert_eq!(ServerAcceptorSetting::from_json(None).unwrap(), ServerAcceptorSetting::Rustls);
        assert_eq!(
            ServerAcceptorSetting::from_json(Some(&serde_json::Value::Null)).unwrap(),
            ServerAcceptorSetting::Rustls
        );
        // 显式 "rustls"
        assert_eq!(
            ServerAcceptorSetting::from_json(Some(&json!("rustls"))).unwrap(),
            ServerAcceptorSetting::Rustls
        );
        // opt-in "btls"（非 iOS 构建下合法）
        #[cfg(not(target_os = "ios"))]
        assert_eq!(
            ServerAcceptorSetting::from_json(Some(&json!("btls"))).unwrap(),
            ServerAcceptorSetting::Btls
        );
        // 未知值 / 类型错误硬错
        assert!(ServerAcceptorSetting::from_json(Some(&json!("boring"))).is_err());
        assert!(ServerAcceptorSetting::from_json(Some(&json!(true))).is_err());
    }

    /// bd 99kd：Debug 输出不得含密钥字节（private_key / mldsa65_seed / mldsa65_key）。
    #[test]
    fn debug_redacts_private_key_material() {
        let mut cfg = RealityConfig::from_proto(&proto_fixture()).unwrap();
        cfg.private_key = vec![0xAB; 32];
        cfg.mldsa65_seed = Some(vec![0xCD; 32]);
        cfg.mldsa65_key = Some(vec![0xEF; 32]);
        let s = format!("{cfg:?}");
        assert!(s.contains("[REDACTED]"), "keys must be redacted: {s}");
        for leaked in ["171", "205", "239"] {
            assert!(!s.contains(leaked), "secret byte rendering {leaked} leaked: {s}");
        }
        // 非敏感字段保留可读（排障需要）。
        assert!(s.contains("chrome"), "non-secret fields must stay readable: {s}");
        assert!(s.contains("example.com:443"), "dest must stay readable: {s}");
    }
}
