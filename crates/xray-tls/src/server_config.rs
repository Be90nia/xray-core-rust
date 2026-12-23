//! 从 `streamSettings` 安全配置构建 `rustls::ServerConfig`。
//!
//! 对应 Go `transport/internet/tls/config.go::ConfigFromStreamSettings` (server side) +
//! `getNewGetCertificateFunc`（SNI 多证书选择）。

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier},
    sign::CertifiedKey,
};
// 证书快照热替换（bd 5ctu1）：无锁读 + 原子整体换 `Arc`，禁自造 arc-swap 包装。
use xray_frame::hot_slot::HotSlot;

use crate::{
    cert_reload::CertEntrySpec,
    certificate::{
        EntryUsage, entry_certs_and_key, entry_usage, extract_cert_names, pem_private_key,
    },
    config::security_params,
};

// ============================================================
// NamedCertKey：rustls CertifiedKey + 预提取的 SNI 名称
// ============================================================

/// 一张服务端证书及其可用于 SNI 匹配的名称集合（CN + DNS SAN，全小写）。
///
/// 对应 Go `BuildCertificates` 产出的 `[]*tls.Certificate`（每张带 `Leaf`）。
#[derive(Debug, Clone)]
pub struct NamedCertKey {
    /// rustls 签名证书链 + 私钥。
    pub key: Arc<CertifiedKey>,
    /// `Leaf.Subject.CommonName` 与 `Leaf.DNSNames` 的并集，全小写。
    pub names: Vec<String>,
}

impl NamedCertKey {
    /// 从 PEM 解析出的证书链 + 私钥构造。
    fn from_cert_der(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> io::Result<Self> {
        let signing = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|e| io::Error::other(format!("unsupported private key: {e}")))?;
        let names = cert_names(&certs);
        let certified = CertifiedKey::new(certs, signing);
        // Go `tls.X509KeyPair` 同语义：证书与私钥必须配对——配错的一对装上去只会让
        // 后续每条握手都失败（热重载路径尤其致命：好证书会被坏配对覆盖）。
        certified
            .keys_match()
            .map_err(|e| io::Error::other(format!("certificate/private key mismatch: {e}")))?;
        Ok(Self { key: Arc::new(certified), names })
    }

    /// 测试夹具：从 PEM 证书链 + PEM 私钥直接构造（生产走内联/文件解析路径）。
    #[cfg(all(test, feature = "ocsp-stapling"))]
    pub(crate) fn from_pem_for_test(chain_pem: &[u8], key_pem: &[u8]) -> io::Result<Self> {
        Self::from_cert_der(pem_certs(chain_pem)?, pem_key(key_pem)?)
    }
}

/// 取叶子证书（链首）的 CN + DNS SAN，全小写。无名称返回空。
fn cert_names(certs: &[CertificateDer<'static>]) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(leaf) = certs.first() {
        let (cn, sans) = extract_cert_names(leaf);
        // CN 与 SAN 可重复（rcgen 把首个 SAN 也设为 CN），去重避免匹配混淆。
        for name in cn.into_iter().chain(sans) {
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out
}

// ============================================================
// SNI 证书选择（对应 Go getNewGetCertificateFunc）
// ============================================================

/// 证书快照：一次装配或一次重载的不可变结果，经 [`HotSlot`] 整体替换。
///
/// 条目顺序决定 SNI 无命中时的回退（Go 取 `certs[0]`）。
#[derive(Debug)]
pub(crate) struct CertSnapshot {
    entries: Vec<NamedCertKey>,
    reject_unknown: bool,
}

impl CertSnapshot {
    pub(crate) fn new(entries: Vec<NamedCertKey>, reject_unknown: bool) -> Self {
        Self { entries, reject_unknown }
    }

    pub(crate) fn entries(&self) -> &[NamedCertKey] {
        &self.entries
    }

    pub(crate) fn reject_unknown(&self) -> bool {
        self.reject_unknown
    }

    /// 纯 SNI 选择：按 `sni`（已小写或原样）选出命中条目。便于单测。
    fn select(&self, sni: Option<&str>) -> Option<&NamedCertKey> {
        if self.entries.is_empty() {
            return None;
        }
        let lower = sni.map(str::to_lowercase);
        // Go: !rejectUnknownSni && (len==1 || sni=="") → certs[0]
        if !self.reject_unknown
            && (self.entries.len() == 1 || lower.as_deref().is_none_or(str::is_empty))
        {
            return Some(&self.entries[0]);
        }
        let lower = lower?;
        // 通配符："sub.example.com" → "*.example.com"（首个点之后）
        let wildcard = match lower.find('.') {
            Some(idx) => format!("*{}", &lower[idx..]),
            None => String::from("*"),
        };
        for entry in &self.entries {
            if entry.names.iter().any(|n| n == &lower || n == &wildcard) {
                return Some(entry);
            }
        }
        if self.reject_unknown { None } else { Some(&self.entries[0]) }
    }
}

/// rustls [`ResolvesServerCert`]：按 SNI 从多张证书中选择，支持通配符。
///
/// 对应 Go `getNewGetCertificateFunc`（无 CA 动态签发的静态多证书路径）。
/// 证书集合可热替换（bd 5ctu1，见 `cert_reload` 模块）：每次握手经
/// [`HotSlot::with`] 读当前快照——一次原子 load，无引用计数自增。
/// 匹配规则与 Go 一致：
/// 1. 无证书 → `None`
/// 2. 非 `reject_unknown` 且（仅一张证书 **或** 客户端未发 SNI）→ 首张
/// 3. 精确匹配 SNI（CN/SAN）→ 命中
/// 4. 通配符匹配（`sub.example.com` → `*.example.com`）→ 命中
/// 5. `reject_unknown` → `None`，否则回退首张
pub struct SniCertResolver {
    slot: Arc<HotSlot<CertSnapshot>>,
}

impl SniCertResolver {
    /// 从命名证书列表构造（一次性快照，不热重载）。`reject_unknown` 对应 Go
    /// `Config.RejectUnknownSni`。
    #[must_use]
    pub fn new(entries: Vec<NamedCertKey>, reject_unknown: bool) -> Self {
        Self::from_slot(Arc::new(HotSlot::new(Arc::new(CertSnapshot::new(
            entries,
            reject_unknown,
        )))))
    }

    /// 共用一份可热替换的快照槽（`build_server_config` 路径）。
    #[must_use]
    pub(crate) fn from_slot(slot: Arc<HotSlot<CertSnapshot>>) -> Self {
        Self { slot }
    }

    /// 条目数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.slot.with(|s| s.entries.len())
    }

    /// 是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slot.with(|s| s.entries.is_empty())
    }

    /// 选择入口（生产读路径在 [`ResolvesServerCert::resolve`]）。
    #[cfg(test)]
    fn select(&self, sni: Option<&str>) -> Option<Arc<NamedCertKey>> {
        self.slot.with(|s| s.select(sni).map(|e| Arc::new(e.clone())))
    }
}

impl std::fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.slot.with(|s| {
            f.debug_struct("SniCertResolver")
                .field("entries", &s.entries.len())
                .field("reject_unknown", &s.reject_unknown)
                .finish()
        })
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        // 仅取 DNS 类型的 SNI，统一小写
        let sni: Option<String> = client_hello.server_name().map(|sn| sn.to_lowercase());
        self.slot
            .with(|snapshot| snapshot.select(sni.as_deref()).map(|entry| Arc::clone(&entry.key)))
    }
}

/// `certificates[].usage:"issue"`（Go `tls/config.go:145-171` 按 SNI 用 CA 现签）两个
/// 后端都做不到：rustls resolver 只送静态 `encipherment` 条目，btls 是单证书 context。
/// 静默丢弃 ⇒ 启动成功但每条握手失败（bd wr9e6），故配置期硬错。两个后端共用同一条
/// 文案＝漂移防护（本票起因就是只修了一侧）。
fn issue_usage_unsupported(backend: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "certificates[].usage:\"issue\" (per-SNI dynamic issuance) is not supported by the \
             {backend} backend: it only serves static certificates, so every handshake would \
             fail; replace the issue authority with a static certificate + key \
             (usage:\"encipherment\")"
        ),
    )
}

// ============================================================
// build_btls_server_context（btls 后端，bd mdpl2）
// ============================================================

/// 从 `tlsSettings` 构建 **btls（BoringSSL）** 后端的入站 `SslContext`。
///
/// 触发条件：`echServerKeys` 非空（rustls 0.23 无服务端 ECH，见
/// [`build_server_config`] 的拒启分支）——选路在
/// [`crate::inbound_acceptor::build_inbound_acceptor`]。
///
/// # 与 rustls 后端的差异（逐条显式，禁静默）
/// - **单证书**：btls 侧无 SNI 多证书选择接线 ⇒ 多张 `encipherment` 条目**配置期硬错**
///   （否则会静默用首张，SNI 命中错证书）。
/// - **无 mTLS**：`certificates[].usage:"verify"`（客户端 CA）有配置即**硬错**。
/// - **无动态签发**：`certificates[].usage:"issue"`（Go 按 SNI 现签）同样**硬错**——btls
///   单证书后端签不出证书，静默跳过会让每条握手失败。
/// - **无热重载**：ctx 静态；`certificateFile`/`keyFile` 装配期读一次。
/// - `masterKeyLog` / `enableSessionResumption=false` / `cipherSuites` / `curvePreferences`
///   后端未接线 ⇒ 聚合成一条 warn 列出被忽略的键（与 rustls 侧 「不支持的密钥套件 warn
///   跳过」同口径：不假装生效）。
/// - `minVersion`/`maxVersion`/`rejectUnknownSni`/`alpn` **已接线**（见
///   [`crate::btls_server::InboundContextParams`]）。
///
/// # Errors
/// - 证书/私钥读取或解析失败、证书与私钥不匹配
/// - 多证书条目 / `usage:"verify"` / `usage:"issue"` 条目（`Unsupported`）
/// - ECH keys 非法（BoringSSL 拒绝，含非 HKDF-SHA256 suite / 无 retry config）
#[cfg(not(target_os = "ios"))]
pub fn build_btls_server_context(
    json: &serde_json::Value,
    ech_server_keys: &[u8],
) -> io::Result<Arc<btls::ssl::SslContext>> {
    use crate::btls_server::{InboundContextParams, build_inbound_context};

    let mut entries: Vec<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> = Vec::new();
    if let Some(arr) = json.get("certificates").and_then(|v| v.as_array()) {
        for entry in arr {
            match entry_usage(entry) {
                // btls 面无客户端证书校验接线 ⇒ 有配置即硬错（静默丢弃 = 用户以为开了 mTLS）。
                EntryUsage::Verify => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "certificates[].usage:\"verify\" (mTLS client CA) is not supported by the \
                         btls backend: deploy ECH inbounds without client certificate \
                         verification, or remove echServerKeys",
                    ));
                },
                EntryUsage::Encipherment => {},
                // Go `tls/config.go:145-171` + `:205-235` 按 SNI 用 issue 证书现签
                // （getGetCertificateFunc）；btls 单证书后端无法等价 ⇒ 硬错。
                EntryUsage::Issue => return Err(issue_usage_unsupported("btls")),
            }
            let (certs, key) = entry_certs_and_key(entry)?;
            let Some(key) = key else {
                tracing::warn!(
                    "certificates[] encipherment entry has certificate but no key; skipped"
                );
                continue;
            };
            entries.push((certs, key));
        }
    }
    if entries.is_empty() {
        if let (Some(cert_str), Some(key_str)) =
            (json.get("cert").and_then(|x| x.as_str()), json.get("key").and_then(|x| x.as_str()))
        {
            entries.push((pem_certs(cert_str.as_bytes())?, pem_key(key_str.as_bytes())?));
        }
    }
    if entries.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "echServerKeys + {} certificates[] entries: the btls backend serves a single \
                 certificate, so the remaining entries would never be selected (SNI would \
                 silently get the first one); keep one encipherment entry to use ECH",
                entries.len()
            ),
        ));
    }

    // 后置处理不了的字段：显式 warn（不假装生效）。热重载同理（ctx 静态）。
    let ignored: Vec<&str> = [
        ("masterKeyLog", json.get("masterKeyLog").is_some()),
        (
            "enableSessionResumption=false",
            json.get("enableSessionResumption").and_then(|v| v.as_bool()) == Some(false),
        ),
        ("cipherSuites", json.get("cipherSuites").is_some()),
        ("curvePreferences", json.get("curvePreferences").is_some()),
        (
            "certificates[].certificateFile/keyFile hot reload",
            json.get("certificates")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.iter().any(|e| e.get("certificateFile").is_some())),
        ),
    ]
    .iter()
    .filter_map(|(name, set)| set.then_some(*name))
    .collect();
    if !ignored.is_empty() {
        tracing::warn!(
            target: "xray_tls::server_config",
            ignored = ?ignored,
            "btls (echServerKeys) backend does not apply these tlsSettings fields"
        );
    }

    let (leaf_der, key_der, chain_ders, leaf_names) = match entries.pop() {
        Some((certs, key)) => {
            let names = cert_names(&certs);
            let leaf = certs
                .first()
                .ok_or_else(|| io::Error::other("certificate chain is empty"))?
                .as_ref()
                .to_vec();
            let chain: Vec<Vec<u8>> = certs.iter().skip(1).map(|c| c.as_ref().to_vec()).collect();
            (Some(leaf), Some(key.secret_der().to_vec()), chain, names)
        },
        None => {
            // Go 语义（同 build_server_config）：启动成功、每条连接握手失败。
            tracing::warn!(
                target: "xray_tls::server_config",
                "no TLS certificate configured for the btls backend: every handshake will fail"
            );
            (None, None, Vec::new(), Vec::new())
        },
    };

    let alpn_protos = parse_alpn(json)?;
    let (min_version, max_version) = version_gates(json);
    // `rejectUnknownSni`：白名单取叶子证书的 CN + DNS SAN（与 rustls resolver 同口径；
    // 空名单 = 拒一切 SNI，与 rustls `CertSnapshot::select` 的 reject 分支一致）。
    let server_names = json
        .get("rejectUnknownSni")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        .then_some(leaf_names.as_slice());

    let ctx = build_inbound_context(InboundContextParams {
        cert_der: leaf_der.as_deref(),
        chain_ders: &chain_ders,
        key_der: key_der.as_deref(),
        ech_server_keys,
        alpn_protos: &alpn_protos,
        min_version,
        max_version,
        server_names,
    })
    .map_err(io::Error::other)?;
    Ok(Arc::new(ctx))
}

// ============================================================
// build_server_config
// ============================================================

/// 从 `streamSettings` 安全配置构建 rustls `ServerConfig`。
///
/// # 参数
/// - `security`：安全层名（`"none"` / `"tls"` / `"reality"`）。非 `"tls"` / `"reality"` 返回
///   `None`。
/// - `security_json`：`tlsSettings` 的 JSON 值。
///
/// # 返回
/// - `Ok(None)`：不需要 TLS
/// - `Ok(Some(Arc<ServerConfig>))`：构建成功
/// - `Err`：配置解析错误
///
/// # 证书来源
/// - `certificates[].certificateFile + keyFile`：可配置多张（启用 SNI 选择）
/// - `usage`：`encipherment`（缺省）= 服务端证书；`verify` = mTLS 客户端 CA 池（Rust 扩展）；
///   `issue`（Go 按 SNI 现签）本后端不支持 ⇒ 配置期 `Unsupported` 硬拒启（静默过滤 ⇒
///   入站启动成功但每次握手失败，bd wr9e6）
/// - 顶层 `cert` + `key`：单张内联 PEM（anytls 等用）
/// - 均缺失：**不自签**（Go 语义：启动成功但每条连接报 `tls: no certificates
///   configured`）——构建期只 warn，握手由空 resolver 拒绝。
///
/// # 证书热重载（bd 5ctu1）
/// 对应 Go `setupOcspTicker` 的热重载面（`transport/internet/tls/config.go:104-136`）：
/// `certificates[]` 里 `certificateFile`+`keyFile` 形态的条目由托管周期任务（默认
/// 3600 s，同 Go `:110`）重新读盘，内容变化才整体换快照；**失败保留旧证书** + warn，
/// 绝不打挂服务（见 `cert_reload` 模块）。内联条目与 `oneTimeLoading=true` 的条目
/// 只在装配期读一次（Go `:105-107`）。构建时无 tokio runtime ⇒ 不启动任务（证书即
/// 装配期那份）。
///
/// OCSP 装订走 `ocsp-stapler`（`ocsp-stapling` feature）的握手层实现——该 feature 全仓
/// **无启用点**，故本仓不装订 OCSP 响应；证书级 `ocspStapling` 只接线它的
/// 「热重载周期」语义（bd mxxzi，见下）。
///
/// # pwh6: Go v26 TLS 字段族增量（服务端）
/// - `masterKeyLog`：Go `tls.Config.KeyLogWriter`（transport_security.go→config.go:467-474） string
///   文件路径；`"none"`/空 = 显式禁用。Rust 历史方言 bool `true` = 写 `SSLKEYLOGFILE`
///   环境变量指向的文件（[`rustls::KeyLogFile`]）。
/// - `enableSessionResumption`：bool。默认 true（rustls 0.23 builder 默认开
///   `ServerSessionMemoryCache(256)` + `NeverProducesTickets`）；false 时 禁 ticket + session
///   cache，对齐 Go `SessionTicketsDisabled=true` + `SessionCache=nil`。
/// - 证书级字段（Go `TLSCertConfig`，transport_security.go:248-257，作用于 `certificates[]`
///   每条目）：`ocspStapling`（uint64 热重载间隔秒，>0 启用 OCSP 装订，接线
///   `crate::ocsp_stapling`）；`oneTimeLoading`（bool，禁证书热重载——file 形态条目
///   本会按周期重读，置 true 则只在装配期读一次）；`buildChain`（bool，Go v26.11.9 只在
///   `usage:"issue"` 动态签发路径消费——`tls/config.go:155` 把 CA 证书 PEM 拼进 现签链；本仓
///   `usage:"issue"` 装配期硬错（bd wr9e6）⇒ 该键在本仓无消费面，解析 仅为配置兼容）。
pub fn build_server_config(
    security: &str,
    security_json: Option<&serde_json::Value>,
) -> io::Result<Option<Arc<ServerConfig>>> {
    xray_common::ensure_default_crypto_provider();

    // bd c0p71：与 `build_client_config` 同口径先归一化大小写（上游
    // `StreamSettings::is_tls()` 是 `to_lowercase()`）。改前此处大小写敏感
    // ⇒ `security:"TLS"` 的入站拿到 `Ok(None)` = 无 TLS acceptor = 明文入站，
    // 而 Go `transport_internet.go:98` 走 `strings.ToLower` 建真 TLS。
    let security = security.to_ascii_lowercase();
    if !matches!(security.as_str(), "tls" | "reality") {
        // `Ok(None)` 只允许表示"明确不加密"（`none` / 空）；未知取值 fail-visible。
        if security.is_empty() || security == "none" {
            return Ok(None);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported transport security {security:?}: expected \"none\", \"tls\" or \"reality\""
            ),
        ));
    }

    let json = security_json.cloned().unwrap_or(serde_json::Value::Null);
    let reject_unknown = json.get("rejectUnknownSni").and_then(|v| v.as_bool()).unwrap_or(false);

    // pwh6: TLS 字段族增量解析——所有字段缺失=默认行为，向前兼容。
    let master_key_log = parse_master_key_log(&json);
    let enable_session_resumption =
        json.get("enableSessionResumption").and_then(|v| v.as_bool()).unwrap_or(true);
    // 证书级键（ocspStapling/oneTimeLoading/buildChain）在 certificates[] 条目内
    // 解析（Go TLSCertConfig），见 cert_entry_flags / any_cert_ocsp_stapling。

    // bd mxxzi：证书级 `ocspStapling` 双作用（Go `setupOcspTicker`，config.go:104-136）——
    // ①该条目热重载周期 = 该秒数（>0 时覆盖 3600 s 缺省）⇒ 见下方 `cert_reload_interval`；
    // ②每 tick 向 issuer 的 OCSP responder 取响应并装订进握手证书 ⇒ 本仓**已接线**
    // （GH #590）：`ocsp-stapling` feature 默认开启，`crate::ocsp_stapling::wrap` 在
    // resolver 外套一层装订器并起托管 worker（与热重载同一快照、同一周期）。
    // feature 关（`--no-default-features`）时仍是"接受配置但不装订"的降级，只是警告
    // 位置挪到 resolver 装配处——那儿才知道装订到底有没有生效。
    let reload_interval = cert_reload_interval(&json);

    // bd 5t1zj：本函数产出的恒是 **rustls** `ServerConfig`，而 rustls 0.23 的 ECH
    // 全在客户端（`with_ech`/`ech_status`/`client/ech.rs`），服务端零 API ⇒ 这条
    // acceptor 注册不了 ECH 解密 keys。真服务端 ECH 只有 btls（BoringSSL）后端的
    // 装配入口：[`crate::btls_server::build_server_ssl_context_with_ech`]。
    // 配了 `echServerKeys` 却拿 rustls 服务 = 客户端 ECH 到该入站解不出内层 SNI
    // （握手失败或静默回退明文 SNI）而管理员无感 ⇒ 与 `certificates[].ocspStapling`
    // 同口径硬错拒启，文案指明可用的后端。
    if json.get("echServerKeys").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "echServerKeys requires the btls backend (rustls 0.23 has no server-side ECH \
                 support): the rustls acceptor built for security: {security} cannot register \
                 ECH decryption keys, so ECH clients would fail and their inner SNI could never \
                 be recovered; remove the field to start"
            ),
        ));
    }

    let (entries, cert_specs) = build_named_cert_keys(&json)?;

    // 缺证书不再自签（bd mwvwd F2）：Go 服务端没证书时每条连接都失败
    // （`tls: no certificates configured`），而旧实现每次启动现生成一张 rcgen
    // 自签证书把握手"打通"——漏配证书的入站看起来是通的，客户端却永远验不过。
    // 这里保持 Go 语义（启动成功、逐连接失败）并在启动期显式告警；证书由
    // `certificates[]` / 顶层 `cert`+`key` 提供。
    if entries.is_empty() {
        tracing::warn!(
            target: "xray_tls::server_config",
            security = %security,
            "no TLS certificate configured (certificates[] / cert+key): every handshake \
             will fail with 'no server certificate chain resolved' (Go: tls: no certificates configured)"
        );
    }

    // minVersion/maxVersion/cipherSuites/curvePreferences → 自定义 provider + 版本列表
    let (provider, versions) = security_params(&json);

    // 证书快照槽（bd 5ctu1）：resolver 每次握手经 `with()` 读它，重载只换指针。
    let cert_slot = Arc::new(HotSlot::new(Arc::new(CertSnapshot::new(entries, reject_unknown))));
    let sni_resolver = Arc::new(SniCertResolver::from_slot(Arc::clone(&cert_slot)));

    // OCSP 装订（GH #590）：Go `setupOcspTicker` 的 OCSP 面。装订 worker 与热重载共用
    // 同一 `cert_slot` + 同一周期，换证书后装订的是新证书的响应。
    #[cfg(feature = "ocsp-stapling")]
    let resolver: Arc<dyn ResolvesServerCert> = if any_cert_ocsp_stapling(&json) {
        match crate::ocsp_stapling::wrap(
            Arc::clone(&cert_slot),
            Arc::clone(&sni_resolver) as Arc<dyn ResolvesServerCert>,
            reload_interval,
        ) {
            Some(stapling) => {
                tracing::info!(
                    target: "xray_tls::server_config",
                    reload_interval_secs = reload_interval.as_secs(),
                    "OCSP stapling enabled: certificates[].ocspStapling responses are fetched \
                     and stapled into the handshake"
                );
                stapling as Arc<dyn ResolvesServerCert>
            },
            None => {
                tracing::warn!(
                    target: "xray_tls::server_config",
                    "certificates[].ocspStapling accepted but OCSP stapling could not be started \
                     (see xray_tls::ocsp_stapling): certificates are served WITHOUT a staple, \
                     clients that require must-staple will reject the handshake"
                );
                sni_resolver as Arc<dyn ResolvesServerCert>
            },
        }
    } else {
        sni_resolver as Arc<dyn ResolvesServerCert>
    };
    // 未编译装订支持（`--no-default-features`）：接受配置但明说没装订，绝不假装启用。
    #[cfg(not(feature = "ocsp-stapling"))]
    let resolver: Arc<dyn ResolvesServerCert> = {
        if any_cert_ocsp_stapling(&json) {
            tracing::warn!(
                target: "xray_tls::server_config",
                reload_interval_secs = reload_interval.as_secs(),
                "certificates[].ocspStapling accepted: hot-reload interval follows Go, but this \
                 build has no OCSP stapler (feature `ocsp-stapling` disabled); clients that \
                 require must-staple will reject the handshake"
            );
        }
        sni_resolver as Arc<dyn ResolvesServerCert>
    };
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(|e| io::Error::other(format!("protocol versions: {e}")))?;

    // mTLS：`usage:"verify"` 条目构成客户端 CA 池时要求并验证客户端证书。
    // Go v26 无服务端 mTLS（全仓无 ClientAuth），此处为 Rust 扩展——显式 opt-in，
    // 未配置 verify 条目时保持 with_no_client_auth，既有配置行为不变。
    let client_ca = client_ca_root_store(&json)?;
    let builder = if client_ca.is_empty() {
        builder.with_no_client_auth()
    } else {
        let verifier = WebPkiClientVerifier::builder(Arc::new(client_ca))
            .build()
            .map_err(|e| io::Error::other(format!("client CA verifier: {e}")))?;
        builder.with_client_cert_verifier(verifier)
    };
    let mut config = builder.with_cert_resolver(resolver);

    // alpn：对齐 Go GetTLSConfig——NextProtos 取 tlsSettings.alpn，
    // 为空时默认 ["h2", "http/1.1"]（WS/httpupgrade 依赖 http/1.1，gRPC 依赖 h2）。
    config.alpn_protocols = parse_alpn(&json)?;

    // 套件协商按**服务端**偏好序（Go crypto/tls 服务端语义）。rustls 缺省
    // `ignore_client_order=false` 时跟随客户端 offered 顺序 → 同一客户端连 Go 版与
    // Rust 版服务端会拿到不同套件（ServerHello 可判定实现，bd mwvwd F3）。
    config.ignore_client_order = true;

    // pwh6: masterKeyLog — Go KeyLogWriter（config.go:467-474）：string 路径
    // 直接追加写 NSS 行；bool true（Rust 历史方言）走 SSLKEYLOGFILE env。
    // 打开失败对齐 Go：warn 后继续（无 keylog），不 fail 配置。生产误用风险：
    // TLS 主密钥落盘，需文档警示。
    match master_key_log {
        MasterKeyLogSetting::Path(path) => match open_key_log_file(&path) {
            Ok(file) => {
                config.key_log = Arc::new(KeyLogFileWriter(parking_lot::Mutex::new(file)));
            },
            Err(e) => tracing::warn!(
                target: "xray_tls::server_config",
                error = %e,
                path = %path,
                "failed to open masterKeyLog as file; key log disabled"
            ),
        },
        MasterKeyLogSetting::EnvFile => config.key_log = Arc::new(rustls::KeyLogFile::new()),
        MasterKeyLogSetting::Off => {},
    }

    // pwh6 + bd 0kqj B2 修复：enableSessionResumption=true 走默认（rustls builder
    // 已经装上 ServerSessionMemoryCache(256) + send_tls13_tickets=2）——
    // 但默认 ticketer 是 NeverProducesTickets (server/builder.rs:116)，
    // 不发 NewSessionTicket，客户端 cache 永远拿不到 ticket —— 此前 B2 服务端
    // session_reused=false 的根本原因。修复=装上 `rustls::crypto::ring::Ticketer`
    // (Chacha20Poly1305 AEAD, 12h lifetime, 6h 轮换)，rustls ticket 格式对外
    // 是不透明字节，btls 客户端接住 NewSessionTicket 后由 `tls_session_cache` 模
    // 块把整个 SSL_SESSION 序列化为 BoringSSL 字节供下回 dial 投递。
    //
    // enableSessionResumption=false 禁用票据+session cache（Go
    // `SessionTicketsDisabled=true, SessionCache=nil` 等价语义）：禁 session
    // cache 用 NoServerSessionStorage (rustls pub)；禁 ticket 用恢复
    // `NeverProducesTickets` + `send_tls13_tickets=0`（外部 crate 看不到
    // NeverProducesTickets 类型，把 `send_tls13_tickets=0` 当 ticket 关停信号
    // 用：rustls tls13.rs:364-368 在 0 时不走 encrypt 分支，效果等价）。
    //
    // allowEarlyData=true（Rust 扩展字段，Go 忽略）：rustls 0-RTT 只接受
    // stateful resumption（server/tls13.rs:671 `max_early_data_size > 0 &&
    // !ticketer.enabled()`）——装 ticketer 时 0-RTT 恒拒。因此开启 early data
    // 时保持 builder 缺省（NeverProducesTickets + ServerSessionMemoryCache(256)），
    // NST 走 stateful（随机 32B id 存 session_storage），并在 NST 里宣告
    // max_early_data_size（tls13.rs:1333-1338）——BoringSSL 客户端据此缓存
    // 0-RTT-capable session。单次使用语义由调用方防重放（本地 harness/直连
    // 场景；CF 路径 0-RTT 由 CF 决定，不经此配置）。
    let allow_early_data = json.get("allowEarlyData").and_then(|v| v.as_bool()).unwrap_or(false);
    if enable_session_resumption && allow_early_data {
        config.max_early_data_size = 64 * 1024;
        tracing::info!(
            target: "xray_tls::server_config",
            max_early_data_size = config.max_early_data_size,
            "TLS 0-RTT enabled (stateful resumption: ticketer off, session_storage=memory(256))"
        );
    } else if enable_session_resumption {
        config.ticketer = rustls::crypto::ring::Ticketer::new()
            .map_err(|e| io::Error::other(format!("tls ticketer: {e}")))?;
    } else {
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
    }

    // 证书热重载（bd 5ctu1）：file 形态条目由托管周期任务重读，内容变化才换快照。
    // 周期取自 `certificates[].ocspStapling`（Go config.go:104-107），缺省 3600 s。
    crate::cert_reload::start(cert_slot, cert_specs, reload_interval);

    Ok(Some(Arc::new(config)))
}

/// 解析 `tlsSettings.alpn` 数组；缺失或非数组时用默认 `["h2", "http/1.1"]`。
///
/// 对应 Go `GetTLSConfig`：`config.NextProtos = c.NextProtocol`（JSON `alpn`），
/// 仍为空则 fallback `[]string{"h2", "http/1.1"}`。与 client_config.rs 行为对称。
fn parse_alpn(json: &serde_json::Value) -> io::Result<Vec<Vec<u8>>> {
    if let Some(arr) = json.get("alpn").and_then(|v| v.as_array()) {
        arr.iter()
            .map(|s| {
                s.as_str().map(|x| x.as_bytes().to_vec()).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "alpn array must contain only strings",
                    )
                })
            })
            .collect()
    } else {
        Ok(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
    }
}

/// `minVersion`/`maxVersion` → btls 版本门（`None` = BoringSSL 默认）。
///
/// 与 rustls 路径同口径（`security_params`）：TLS 1.0/1.1 不可用时下限钳到 1.2 并 warn
/// （BoringSSL 虽支持 1.0/1.1，但本仓对拍基准 Go `crypto/tls` 默认 min = 1.2）；
/// 未知值忽略保持默认。
#[cfg(not(target_os = "ios"))]
fn version_gates(
    json: &serde_json::Value,
) -> (Option<btls::ssl::SslVersion>, Option<btls::ssl::SslVersion>) {
    use btls::ssl::SslVersion;
    let map = |v: u16| match v {
        10..=12 => Some(SslVersion::TLS1_2),
        13 => Some(SslVersion::TLS1_3),
        _ => None,
    };
    let parse = |key: &str| {
        json.get(key).and_then(|v| v.as_str()).and_then(crate::config::parse_version_str)
    };
    let min = parse("minVersion");
    if matches!(min, Some(10) | Some(11)) {
        tracing::warn!(
            target: "xray_tls::server_config",
            "TLS 1.0/1.1 not offered by this build, clamping minVersion to 1.2"
        );
    }
    (min.and_then(map), parse("maxVersion").and_then(map))
}

/// `masterKeyLog` 解析结果（票 8k4s①：Go string 路径 vs Rust bool 方言双形态）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MasterKeyLogSetting {
    /// 缺失 / `false` / `""` / `"none"`（Go config.go:467 显式禁用值）。
    Off,
    /// Rust 历史方言 bool `true` → [`rustls::KeyLogFile`]（SSLKEYLOGFILE env）。
    EnvFile,
    /// Go 语义 string 文件路径（config.go:468 `O_CREATE|O_RDWR|O_APPEND`）。
    Path(String),
}

/// 解析顶层 `masterKeyLog`：bool（历史方言）与 string（Go 形态）双兼容。
#[must_use]
pub(crate) fn parse_master_key_log(json: &serde_json::Value) -> MasterKeyLogSetting {
    match json.get("masterKeyLog") {
        Some(serde_json::Value::Bool(true)) => MasterKeyLogSetting::EnvFile,
        Some(serde_json::Value::String(s)) if !s.is_empty() && s != "none" => {
            MasterKeyLogSetting::Path(s.clone())
        },
        _ => MasterKeyLogSetting::Off,
    }
}

/// Go `KeyLogWriter` 等价：把 NSS key log 行追加写进 `masterKeyLog` 指定文件。
#[derive(Debug)]
pub(crate) struct KeyLogFileWriter(pub(crate) parking_lot::Mutex<std::fs::File>);

impl KeyLogFileWriter {
    /// 追加一行已成型的 NSS 文本（btls 侧回调直接给整行，bd 4w092 c）。
    pub(crate) fn write_nss_line(&self, line: &str) {
        use std::io::Write as _;
        // keylog 是调试设施：写失败（磁盘满/句柄失效）只丢行，不得影响握手。
        let sink = &mut *self.0.lock();
        let _ = sink.write_all(line.as_bytes());
        let _ = sink.write_all(b"\n");
    }
}

/// 打开 masterKeyLog 文件（create/append）。
///
/// 内容 = TLS 主密钥材料（NSS keylog 行）：Unix 下收紧 0600——Go `KeyLogWriter`
/// 同形态为 umask 缺省（通常 0644，多用户主机即明文交出全部会话），本仓按
/// 安全强化向偏离 Go parity。Windows 无 POSIX 权限位（`mode()` 是 unix-only
/// API），继承 ACL 缺省。
pub(crate) fn open_key_log_file<P: AsRef<std::path::Path>>(
    path: P,
) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path.as_ref())
}

/// 为 btls 指纹路径打开 `masterKeyLog` 写入器（bd 4w092 c）。
///
/// 口径与 rustls 路径一致：`Path` 追加打开，`EnvFile`（bool `true` 历史方言）
/// 走 `SSLKEYLOGFILE`；打开失败告警后返回 `None`（配置不因调试设施失败而拒启）。
#[must_use]
pub(crate) fn open_master_key_log(
    json: &serde_json::Value,
) -> Option<std::sync::Arc<KeyLogFileWriter>> {
    let path = match parse_master_key_log(json) {
        MasterKeyLogSetting::Off => return None,
        MasterKeyLogSetting::Path(p) => p,
        MasterKeyLogSetting::EnvFile => match std::env::var("SSLKEYLOGFILE") {
            Ok(p) if !p.is_empty() => p,
            _ => {
                tracing::warn!(
                    target: "xray_tls::server_config",
                    "masterKeyLog=true but SSLKEYLOGFILE is unset; key log disabled"
                );
                return None;
            },
        },
    };
    match open_key_log_file(std::path::Path::new(&path)) {
        Ok(file) => Some(std::sync::Arc::new(KeyLogFileWriter(parking_lot::Mutex::new(file)))),
        Err(e) => {
            tracing::warn!(
                target: "xray_tls::server_config",
                error = %e,
                path = %path,
                "failed to open masterKeyLog as file; key log disabled"
            );
            None
        },
    }
}

impl rustls::KeyLog for KeyLogFileWriter {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        use std::io::Write as _;
        let mut line =
            String::with_capacity(label.len() + 2 + (client_random.len() + secret.len()) * 2 + 1);
        line.push_str(label);
        line.push(' ');
        for byte in client_random {
            use std::fmt::Write as _;
            let _ = write!(line, "{byte:02x}");
        }
        line.push(' ');
        for byte in secret {
            use std::fmt::Write as _;
            let _ = write!(line, "{byte:02x}");
        }
        line.push('\n');
        // keylog 是调试设施：写失败（磁盘满/句柄失效）只丢行，不得影响握手。
        let _ = self.0.lock().write_all(line.as_bytes());
    }
}

/// `certificates[]` 条目级 TLS 字段（Go `TLSCertConfig`，transport_security.go:248-257）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CertEntryFlags {
    /// Go `ocspStapling`：uint64 热重载间隔秒，>0 = 启用 OCSP 装订。
    ocsp_stapling_secs: u64,
    /// Go `oneTimeLoading`：禁证书热重载——file 形态条目本会按周期重读，置 true 则
    /// 只在装配期读一次（Go `config.go:105-107`）。
    one_time_loading: bool,
    /// Go `buildChain`：只被 `usage:"issue"` 动态签发路径消费（`tls/config.go:155`
    /// 把 CA 证书 PEM 拼进现签链）；本仓 `usage:"issue"` 装配期硬错 ⇒ 无消费面，
    /// 解析仅为配置兼容（bd p9gyj 纠正旧注释"Go 未消费"）。
    build_chain: bool,
}

/// 读取单条 `certificates[]` 条目的证书级键（缺失 = Go proto 零值默认）。
#[must_use]
fn cert_entry_flags(entry: &serde_json::Value) -> CertEntryFlags {
    CertEntryFlags {
        ocsp_stapling_secs: entry.get("ocspStapling").and_then(|v| v.as_u64()).unwrap_or(0),
        one_time_loading: entry.get("oneTimeLoading").and_then(|v| v.as_bool()).unwrap_or(false),
        build_chain: entry.get("buildChain").and_then(|v| v.as_bool()).unwrap_or(false),
    }
}

/// 任一 `usage:"encipherment"` 条目配了 `ocspStapling > 0`（Go 每证书
/// ticker 独立间隔；Rust 的 wrap 是 resolver 级全局开关，取"任一启用"）。
#[must_use]
fn any_cert_ocsp_stapling(json: &serde_json::Value) -> bool {
    json.get("certificates").and_then(|v| v.as_array()).is_some_and(|arr| {
        arr.iter()
            .filter(|e| entry_usage(e) == EntryUsage::Encipherment)
            .any(|e| cert_entry_flags(e).ocsp_stapling_secs > 0)
    })
}

/// 证书热重载周期（Go `config.go:104-107`：条目 `ocspStapling > 0` 时 = 该秒数，
/// 否则 3600 s）。
///
/// Go 是**每条目一个 ticker**；本仓重载是单任务（resolver 级一个周期）⇒ 取所有可
/// 重载 `encipherment` 条目周期的**最短**值，任何条目都不会比 Go 慢。
#[must_use]
fn cert_reload_interval(json: &serde_json::Value) -> std::time::Duration {
    let default_secs = crate::cert_reload::DEFAULT_RELOAD_INTERVAL.as_secs();
    let secs = json
        .get("certificates")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter(|e| entry_usage(e) == EntryUsage::Encipherment)
        .map(cert_entry_flags)
        // `oneTimeLoading=true` 的条目在 Go 不 spawn ticker，不参与周期。
        .filter(|f| !f.one_time_loading)
        .map(|f| if f.ocsp_stapling_secs == 0 { default_secs } else { f.ocsp_stapling_secs })
        .min()
        .unwrap_or(default_secs);
    std::time::Duration::from_secs(secs)
}

/// 从 `tlsSettings` JSON 解析全部命名证书。
///
/// 返回 `(首轮快照条目, 重读源规格)`——两者一一对应（顺序 = SNI 无命中时的回退序）。
/// 优先 `certificates[]`（file 或内联，支持多张，仅 `usage:"encipherment"`；
/// `usage:"verify"` 归 mTLS CA 池，`usage:"issue"` 硬错）；
/// 若该数组为空且顶层存在内联 `cert`+`key`，则解析单张（不可热重载）。
fn build_named_cert_keys(
    json: &serde_json::Value,
) -> io::Result<(Vec<NamedCertKey>, Vec<CertEntrySpec>)> {
    let mut entries = Vec::new();
    let mut specs = Vec::new();
    if let Some(arr) = json.get("certificates").and_then(|v| v.as_array()) {
        for entry in arr {
            // Go BuildCertificates：仅 ENCIPHERMENT 条目用作服务端证书；
            // "verify" 归 mTLS 客户端 CA 池（见 client_ca_root_store）；
            // "issue"（Go 按 SNI 现签）本后端做不到 ⇒ 硬错，禁静默过滤（bd wr9e6）。
            match entry_usage(entry) {
                EntryUsage::Encipherment => {},
                EntryUsage::Verify => continue,
                EntryUsage::Issue => return Err(issue_usage_unsupported("rustls")),
            }
            let flags = cert_entry_flags(entry);
            if flags.build_chain {
                // 只有 `usage:"issue"` 的动态签发会用 `buildChain` 拼链（Go
                // `tls/config.go:155`）；本后端 issue 已硬错 ⇒ 该 true 无效果，显式
                // 留痕而非静默（bd p9gyj）。
                tracing::debug!(
                    target: "xray_tls::server_config",
                    "certificates[] entry buildChain=true: no-op (only Go's usage:\"issue\" \
                     dynamic issuance consumes it; this build rejects usage:\"issue\")"
                );
            }
            let (certs, key) = entry_certs_and_key(entry)?;
            let Some(key) = key else {
                tracing::warn!(
                    "certificates[] encipherment entry has certificate but no key; skipped"
                );
                continue;
            };
            let named = NamedCertKey::from_cert_der(certs, key)?;
            specs.push(reload_spec(entry, &named, flags));
            entries.push(named);
        }
    }
    if entries.is_empty() {
        if let (Some(cert_str), Some(key_str)) =
            (json.get("cert").and_then(|x| x.as_str()), json.get("key").and_then(|x| x.as_str()))
        {
            let named = NamedCertKey::from_cert_der(
                pem_certs(cert_str.as_bytes())?,
                pem_key(key_str.as_bytes())?,
            )?;
            specs.push(CertEntrySpec::Static(named.clone()));
            entries.push(named);
        }
    }
    Ok((entries, specs))
}

/// 该条目的重读源：`certificateFile`+`keyFile` 都在且 Go `oneTimeLoading` 未禁 ⇒ 周期
/// 重读；否则保留装配期结果。
fn reload_spec(
    entry: &serde_json::Value,
    named: &NamedCertKey,
    flags: CertEntryFlags,
) -> CertEntrySpec {
    let certificate = entry.get("certificateFile").and_then(|v| v.as_str());
    let key = entry.get("keyFile").and_then(|v| v.as_str());
    match (certificate, key) {
        (Some(certificate), Some(key)) if !flags.one_time_loading => {
            CertEntrySpec::File { certificate: PathBuf::from(certificate), key: PathBuf::from(key) }
        },
        _ => {
            // 不可重读的三种情形（Go config.go:105-107 / `:115` 同语义）：内联 PEM、
            // `oneTimeLoading=true`、只有一侧是文件（无法整体重读）。
            tracing::debug!(
                target: "xray_tls::server_config",
                "certificates[] entry is not hot-reloadable (inline PEM, oneTimeLoading=true, \
                 or only one of certificateFile/keyFile)"
            );
            CertEntrySpec::Static(named.clone())
        },
    }
}

/// 从磁盘读（证书链，私钥）→ [`NamedCertKey`]；重载与首次装配共用同一套解析。
///
/// # Errors
/// 文件读失败 / PEM 无证书块 / 私钥无法识别。
pub(crate) fn named_cert_key_from_files(
    certificate: &Path,
    key: &Path,
) -> io::Result<NamedCertKey> {
    let cert_bytes = std::fs::read(certificate).map_err(|e| {
        io::Error::other(format!("read certificate file {}: {e}", certificate.display()))
    })?;
    let key_bytes = std::fs::read(key)
        .map_err(|e| io::Error::other(format!("read key file {}: {e}", key.display())))?;
    let certs = pem_certs(&cert_bytes)?;
    // 空链（文件被换成非 PEM 内容）必须当失败：否则会用"无证书条目"覆盖好证书。
    if certs.is_empty() {
        return Err(io::Error::other(format!(
            "certificate file {}: no PEM certificate block found",
            certificate.display()
        )));
    }
    NamedCertKey::from_cert_der(certs, pem_key(&key_bytes)?)
}

/// `certificates[]` 中 `usage:"verify"` 条目 → 客户端 CA 信任池（mTLS，Rust 扩展）。
///
/// 条目非法（内联类型错误/内容缺失/PEM 无证书块）→ `Err` 传播——对齐 Go：
/// `TLSCertConfig.Build` 在配置加载期报错，不在池构建层静默吞掉；条目内
/// 单张 DER 不被信任仅跳过（对齐 Go 逐条 `AppendCertsFromPEM` 容错）。
///
/// # Errors
/// 条目解析失败时传播。
fn client_ca_root_store(json: &serde_json::Value) -> io::Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    if let Some(arr) = json.get("certificates").and_then(|v| v.as_array()) {
        for entry in arr {
            if entry_usage(entry) != EntryUsage::Verify {
                continue;
            }
            let (certs, _) = entry_certs_and_key(entry)?;
            for der in certs {
                let _ = store.add(der);
            }
        }
    }
    Ok(store)
}

/// 从 PEM 字节解析全部证书。
fn pem_certs(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut &pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io::Error::other(format!("parse cert PEM: {e}")))
}

/// 从 PEM 字节解析单个私钥。
fn pem_key(pem: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    pem_private_key(pem)?.ok_or_else(|| io::Error::other("no private key found in PEM"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    /// 用 rcgen 生成一张叶子证书（SAN 列表），返回 (cert_pem, key_pem)。
    fn leaf_cert(sans: &[&str]) -> (String, String) {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(
            sans.iter().map(|s| s.to_string()).collect::<Vec<String>>(),
        )
        .unwrap();
        // 设 CN = 首个 SAN，避免 rcgen 默认 CN "rcgen self signed cert" 污染 names。
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, sans[0]);
        let cert = params.self_signed(&key_pair).unwrap();
        (cert.pem(), key_pair.serialize_pem())
    }

    /// 从 PEM 构造 NamedCertKey。
    fn named(cert_pem: &str, key_pem: &str) -> NamedCertKey {
        NamedCertKey::from_cert_der(
            pem_certs(cert_pem.as_bytes()).unwrap(),
            pem_key(key_pem.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn none_security_returns_none() {
        assert!(build_server_config("none", None).unwrap().is_none());
    }

    #[test]
    fn empty_security_returns_none() {
        assert!(build_server_config("", None).unwrap().is_none());
    }

    #[test]
    fn server_config_defaults_alpn() {
        let config = build_server_config("tls", Some(&serde_json::json!({}))).unwrap().unwrap();
        assert_eq!(config.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn server_config_parses_alpn() {
        let json = serde_json::json!({ "alpn": ["h2"] });
        let config = build_server_config("tls", Some(&json)).unwrap().unwrap();
        assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
    }

    #[test]
    fn server_config_alpn_invalid_type_returns_err() {
        let json = serde_json::json!({ "alpn": ["h2", 123] });
        assert!(build_server_config("tls", Some(&json)).is_err());
    }

    /// bd mwvwd F2：缺证书不再自签——配置能构建（Go 也是启动成功），但每条连接
    /// 握手失败（Go `tls: no certificates configured`）。旧实现每次启动现生成
    /// rcgen 自签证书把握手"打通"，漏配证书的入站看起来是通的。
    #[tokio::test]
    async fn no_certificates_fail_handshake() {
        let config = build_server_config("tls", Some(&serde_json::json!({})))
            .unwrap()
            .expect("config builds (Go parses it too; failure is per-connection)");
        let cc = crate::client_config::build_client_config(
            "tls",
            Some(&serde_json::json!({"allowInsecure": true})),
            "localhost",
        )
        .unwrap()
        .unwrap();

        let (a, b) = tokio::io::duplex(4096);
        let accept = async {
            tokio_rustls::TlsAcceptor::from(config).accept(a).await.map_err(io::Error::other)
        };
        let connect = async {
            let name = rustls_pki_types::ServerName::try_from("localhost".to_string()).unwrap();
            tokio_rustls::TlsConnector::from(cc).connect(name, b).await.map_err(io::Error::other)
        };
        let (sr, cr) = tokio::join!(accept, connect);
        assert!(sr.is_err(), "no certificate configured must fail the handshake");
        assert!(cr.is_err(), "client must see the handshake failure");
    }

    #[test]
    fn tls_invalid_inline_cert_errors_instead_of_silent_fallback() {
        // Go：certificates 条目类型非法 = JSON 反序列化到 []string 失败 = 配置加载 error。
        // 对齐：非法内联必须报错，不得静默回退自签证书。
        let config = build_server_config(
            "tls",
            Some(&serde_json::json!({ "certificates": [{ "certificate": [1, 2, 3] }] })),
        );
        assert!(config.is_err(), "非法内联数字数组必须报错");
    }

    /// bd 4w092(b) + bd 5t1zj：rustls 服务端栈无 ECH 解密键注册面（rustls 0.23 只有
    /// 客户端 ECH）⇒ 配置期硬错拒启，文案指明真后端 = btls，不静默放行。
    #[test]
    fn ech_server_keys_fails_loud() {
        let err = build_server_config("tls", Some(&serde_json::json!({ "echServerKeys": "AAAA" })))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("echServerKeys"), "got: {err}");
        // 文案必须指明可用后端 = btls（rustls 0.23 无服务端 ECH），否则用户无从修。
        assert!(err.to_string().contains("btls"), "must point at the btls backend, got: {err}");
        // 空串 = 未配置（Go proto 零值）⇒ 不拒。
        assert!(
            build_server_config("tls", Some(&serde_json::json!({ "echServerKeys": "" }))).is_ok()
        );
    }

    #[test]
    fn tls_with_inline_pem_works() {
        let (cert_pem, key_pem) = leaf_cert(&["localhost"]);
        let json = serde_json::json!({ "cert": cert_pem, "key": key_pem });
        let config = build_server_config("tls", Some(&json)).unwrap();
        assert!(config.is_some());
    }

    /// bd mxxzi：证书级 `ocspStapling` 从「拒启」改为「接受」——Go 的双作用里
    /// ①热重载周期取该秒数（本测试断言）；②响应装订见 `ocsp_stapling` 模块（GH #590）。
    #[test]
    fn ocsp_stapling_certificate_entry_accepted_and_sets_reload_interval() {
        let (cert_pem, key_pem) = leaf_cert(&["localhost"]);
        let json = serde_json::json!({
            "certificates": [{ "certificate": cert_pem, "key": key_pem, "ocspStapling": 60 }]
        });
        let config =
            build_server_config("tls", Some(&json)).expect("ocspStapling must be accepted");
        assert!(config.is_some());
        // 周期取该条目的秒数（Go config.go:104-107）；缺省 = 3600 s。
        assert_eq!(cert_reload_interval(&json).as_secs(), 60);
        assert_eq!(cert_reload_interval(&serde_json::json!({})).as_secs(), 3600);
        // 多条：取最短（单任务重载，任何条目都不比 Go 慢）。
        let many = serde_json::json!({
            "certificates": [
                { "certificate": "C1", "key": "K1", "ocspStapling": 7200 },
                { "certificate": "C2", "key": "K2", "ocspStapling": 300 },
                { "certificate": "C3", "key": "K3" },
            ]
        });
        assert_eq!(cert_reload_interval(&many).as_secs(), 300);
        // `oneTimeLoading` 条目不 spawn ticker（Go :105-107），不参与周期。
        let one_time = serde_json::json!({
            "certificates": [{ "certificate": "C1", "key": "K1", "ocspStapling": 5, "oneTimeLoading": true }]
        });
        assert_eq!(cert_reload_interval(&one_time).as_secs(), 3600);
    }

    /// 同一条目去掉 `ocspStapling` ⇒ 正常构建（对照：Err 由该键触发）。
    #[test]
    fn certificate_entry_without_ocsp_stapling_builds() {
        let (cert_pem, key_pem) = leaf_cert(&["localhost"]);
        let json =
            serde_json::json!({ "certificates": [{ "certificate": cert_pem, "key": key_pem }] });
        let config = build_server_config("tls", Some(&json)).unwrap();
        assert!(config.is_some());
    }

    #[test]
    fn named_cert_key_extracts_leaf_names() {
        // 验证 CN + SAN 被提取为小写
        let (cert_pem, key_pem) = leaf_cert(&["Example.COM", "www.Example.COM"]);
        let n = named(&cert_pem, &key_pem);
        // rcgen 把 SAN 放进证书；CN 默认取第一个 SAN
        assert!(n.names.iter().any(|x| x == "example.com"));
        assert!(n.names.iter().any(|x| x == "www.example.com"));
    }

    // ----- SNI 多证书选择测试（验收项） -----

    /// 一次 `leaf_cert` 调用产出的证书 + 配套私钥（证书/私钥必须配对：`from_cert_der`
    /// 走 Go `X509KeyPair` 同款校验）。
    fn named_for(san: &str) -> NamedCertKey {
        let (cert_pem, key_pem) = leaf_cert(&[san]);
        named(&cert_pem, &key_pem)
    }

    #[test]
    fn sni_single_cert_no_sni_returns_first() {
        install_provider();
        let e = named_for("a.com");
        let r = SniCertResolver::new(vec![e], false);
        // 单证书：无论 SNI 与否都返回首张
        assert!(r.select(None).is_some());
        assert!(r.select(Some("anything.com")).is_some());
    }

    #[test]
    fn sni_exact_match_selects_right_cert() {
        install_provider();
        let (c1, k1) = leaf_cert(&["a.example.com"]);
        let (c2, k2) = leaf_cert(&["b.example.com"]);
        let e1 = named(&c1, &k1);
        let e2 = named(&c2, &k2);
        let r = SniCertResolver::new(vec![e1, e2], false);

        let got = r.select(Some("b.example.com")).unwrap();
        assert_eq!(got.names, vec!["b.example.com".to_string()]);
    }

    #[test]
    fn sni_wildcard_match_selects_right_cert() {
        install_provider();
        // 证书 1：*.example.com 通配
        let (cw, kw) = leaf_cert(&["*.example.com"]);
        // 证书 2：精确 other.org
        let (ce, ke) = leaf_cert(&["exact.other.org"]);
        let ew = named(&cw, &kw);
        let ee = named(&ce, &ke);
        let r = SniCertResolver::new(vec![ew, ee], false);

        // sub.example.com → 匹配 *.example.com（ew）
        let got = r.select(Some("sub.example.com")).unwrap();
        assert_eq!(got.names, vec!["*.example.com".to_string()]);

        // exact.other.org → 精确匹配（ee），非 wildcard
        let got2 = r.select(Some("exact.other.org")).unwrap();
        assert_eq!(got2.names, vec!["exact.other.org".to_string()]);
    }

    #[test]
    fn sni_case_insensitive_match() {
        install_provider();
        let (c, k) = leaf_cert(&["example.com"]);
        let e = named(&c, &k);
        let r = SniCertResolver::new(vec![e.clone(), named_for("other.com")], false);

        // 大写 SNI 应回落小写后匹配
        let got = r.select(Some("EXAMPLE.COM")).unwrap();
        assert_eq!(got.names, e.names);
    }

    #[test]
    fn sni_unknown_falls_back_to_first_when_not_reject() {
        install_provider();
        let e1 = named_for("a.com");
        let e2 = named_for("b.com");
        let r = SniCertResolver::new(vec![e1, e2], false);

        let got = r.select(Some("nomatch.com")).unwrap();
        assert_eq!(got.names, vec!["a.com".to_string()]);
    }

    #[test]
    fn sni_unknown_rejected_when_reject_unknown() {
        install_provider();
        let e1 = named_for("a.com");
        let e2 = named_for("b.com");
        let r = SniCertResolver::new(vec![e1, e2], true);

        assert!(r.select(Some("nomatch.com")).is_none());
        // 精确匹配仍应命中
        assert!(r.select(Some("a.com")).is_some());
    }

    #[test]
    fn sni_empty_entries_resolves_none() {
        install_provider();
        let r = SniCertResolver::new(vec![], false);
        assert!(r.select(Some("a.com")).is_none());
        assert!(r.is_empty());
        assert_eq!(r.len(), 0);
    }
    // ---- 错标私钥端到端：Go `tls cert` RSA 标签 + SEC1 EC 内容可构建 ServerConfig ----

    /// Go `tls cert` 产出的证书与错标私钥（配对，EC P-256，CN/SAN localhost）。
    const INTEROP_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBlDCCATugAwIBAgIQFY1cJZFGA1u7e9HWjp8HVTAKBggqhkjOPQQDAjAmMREw
DwYDVQQKEwhYcmF5IEluYzERMA8GA1UEAxMIWHJheSBJbmMwHhcNMjYwOTA1MTIz
MzQ0WhcNMjYxMjA0MTMzMzQ0WjAmMREwDwYDVQQKEwhYcmF5IEluYzERMA8GA1UE
AxMIWHJheSBJbmMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATG2iorYlDeMjaV
lb7XdvtKt1Og/t5H45rFCy1LsSXiGo2MktbCiNQHg972FJTwSy5QLYLcuKBbveAM
QyiwAs3Co0swSTAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEw
DAYDVR0TAQH/BAIwADAUBgNVHREEDTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwID
RwAwRAIgF5275gUcKE9+SimhqLtg4UjlRDIQfGylQTGI/HrpEaMCIEwfccV2Die8
L/EzZ6oFnWkJn4Xwk63v0lFlyMd6x3fa
-----END CERTIFICATE-----
";
    const INTEROP_KEY_PEM: &str = "\
-----BEGIN RSA PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6sUhV38mcGUNG/uc
aZ9A3Sng12a1YFnJcLOELh+loNChRANCAATG2iorYlDeMjaVlb7XdvtKt1Og/t5H
45rFCy1LsSXiGo2MktbCiNQHg972FJTwSy5QLYLcuKBbveAMQyiwAs3C
-----END RSA PRIVATE KEY-----
";

    #[test]
    fn mislabeled_rsa_tag_ec_key_builds_server_config() {
        install_provider();
        let json = serde_json::json!({ "cert": INTEROP_CERT_PEM, "key": INTEROP_KEY_PEM });
        let cfg = build_server_config("tls", Some(&json))
            .unwrap()
            .expect("tls config must build with mislabeled key");
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    // ===== pwh6: TLS 字段族增量行为测试 =====

    /// `masterKeyLog=true` 把 key_log 换成 KeyLogFile（与默认 NoKeyLog 不同实例）。
    #[test]
    fn pwh6_master_key_log_enables_key_log_file() {
        install_provider();
        let cfg_off = build_server_config("tls", Some(&serde_json::json!({}))).unwrap().unwrap();
        let cfg_on = build_server_config("tls", Some(&serde_json::json!({ "masterKeyLog": true })))
            .unwrap()
            .unwrap();
        // 两个 ServerConfig 的 key_log 字段内存地址不同（不同实例）。
        assert!(!std::sync::Arc::ptr_eq(&cfg_off.key_log, &cfg_on.key_log));

        // KeyLogFile 内部是 Mutex 包结构（Debug 输出含 `KeyLogFile`）。
        assert!(format!("{:?}", &*cfg_on.key_log).contains("KeyLogFile"));
        assert!(format!("{:?}", &*cfg_off.key_log).contains("NoKeyLog"));
    }
    #[test]
    fn pwh6_disable_session_resumption_zeros_tickets_and_swaps_cache() {
        install_provider();
        let cfg = build_server_config(
            "tls",
            Some(&serde_json::json!({ "enableSessionResumption": false })),
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.send_tls13_tickets, 0);
        // session_storage 类型应是 NoServerSessionStorage（与默认不同实例）。
        let default_s = build_server_config("tls", Some(&serde_json::json!({}))).unwrap().unwrap();
        assert!(!std::sync::Arc::ptr_eq(&cfg.session_storage, &default_s.session_storage));
    }

    /// bd 0kqj B2 修复：缺省（enableSessionResumption=true）必须装上真 ticketer
    /// ——rustls builder 默认 `NeverProducesTickets`（server/builder.rs:116），
    /// 装上后会构造 `TicketRotator(6h) + ring::AeadTicketer(Chacha20Poly1305)`，
    /// `cfg.ticketer.enabled() = true` 才能向客户端发 NewSessionTicket，否则
    /// server_ticket/session_reused 链路恒空（bd 0kqj 客户端 cache 已经命中但
    /// 服务端 session_reused=false 的根因）。
    #[test]
    fn bd0kqj_default_server_installs_real_ticketer() {
        install_provider();
        let cfg = build_server_config("tls", Some(&serde_json::json!({}))).unwrap().unwrap();
        assert!(
            cfg.ticketer.enabled(),
            "缺省 enableSessionResumption=true 必须挂上真 ticketer：缺它服务端不发 NewSessionTicket"
        );
        // ticketer 寿命 = 12h（外层 lifetime = 6h × 2，对齐 rustls ticketer 文档）。
        assert!(cfg.ticketer.lifetime() > 0);
        // 缺省 send_tls13_tickets 保持 rustls 默认 2（让 NewSessionTicket 在客户端
        // 支持时发两张；不变 88m0/0kqj 既有契约——只补 ticket 机制，不动数量）。
        let default_send =
            build_server_config("tls", Some(&serde_json::json!({}))).unwrap().unwrap();
        assert!(default_send.send_tls13_tickets > 0);
    }

    /// allowEarlyData=true：0-RTT 接受路径开通——max_early_data_size>0 且
    /// ticketer 关停（rustls 只接受 stateful resumption 的 0-RTT，
    /// server/tls13.rs:671）。NST 经 session_storage stateful 发放，BoringSSL
    /// 客户端可缓存 0-RTT-capable session。
    #[test]
    fn allow_early_data_enables_max_early_data_and_disables_ticketer() {
        install_provider();
        let cfg = build_server_config("tls", Some(&serde_json::json!({"allowEarlyData": true})))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.max_early_data_size, 64 * 1024);
        assert!(!cfg.ticketer.enabled(), "0-RTT 要求 stateful resumption：ticketer 必须关");
        // stateful NST 照发（客户端才有 session 可复用/0-RTT）。
        assert!(cfg.send_tls13_tickets > 0);
    }

    /// allowEarlyData 缺省 = 关（max_early_data_size=0），且 ticketer 行为与
    /// 0-RTT 改动前完全一致（bd0kqj 契约不被波及）。
    #[test]
    fn allow_early_data_absent_keeps_default_behavior() {
        install_provider();
        let cfg = build_server_config("tls", Some(&serde_json::json!({}))).unwrap().unwrap();
        assert_eq!(cfg.max_early_data_size, 0);
        assert!(cfg.ticketer.enabled());
    }

    /// 证书级 `oneTimeLoading=true`（Go TLSCertConfig）：只影响 file 形态条目的周期
    /// 重读；此处是内联证书（本就不重读），断言其余字段——ticket 数保持默认、session
    /// cache 类型不变——不因该键变化（票 8k4s②：顶层方言读取已移除，不再错误抑制 ticket）。
    #[test]
    fn pwh6_one_time_loading_is_noop_at_cert_level() {
        install_provider();
        let (cert_pem, key_pem) = leaf_cert(&["localhost"]);
        let cfg = build_server_config(
            "tls",
            Some(&serde_json::json!({
                "certificates": [{
                    "certificate": cert_pem, "key": key_pem,
                    "oneTimeLoading": true
                }]
            })),
        )
        .unwrap()
        .unwrap();
        let cfg_off = build_server_config("tls", Some(&serde_json::json!({}))).unwrap().unwrap();

        // 不再抑制 ticket：与默认构建值一致。
        assert_eq!(cfg.send_tls13_tickets, cfg_off.send_tls13_tickets);
        // session cache 类型不变（ServerSessionMemoryCache）。
        assert_eq!(
            std::any::type_name_of_val(&*cfg.session_storage),
            std::any::type_name_of_val(&*cfg_off.session_storage),
        );
    }

    /// 证书级 `buildChain`（Go TLSCertConfig）：两值均构建成功且配置不受影响
    /// （票 8k4s② + bd p9gyj：Go v26.11.9 只在 `usage:"issue"` 动态签发路径消费
    /// 该键（`tls/config.go:155`），本仓 issue 装配期硬错 ⇒ 无消费面）。
    #[test]
    fn pwh6_build_chain_at_cert_level_accepts_both_bool_values() {
        install_provider();
        let (cert_pem, key_pem) = leaf_cert(&["localhost"]);
        let make = |chain: bool| {
            build_server_config(
                "tls",
                Some(&serde_json::json!({
                    "certificates": [{
                        "certificate": cert_pem, "key": key_pem,
                        "buildChain": chain
                    }]
                })),
            )
            .unwrap()
            .unwrap()
        };
        let cfg_true = make(true);
        let cfg_false = make(false);
        assert_eq!(cfg_true.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()],);
        assert_eq!(cfg_false.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()],);
    }

    /// 默认（无 `ocspStapling`）不进装订路径：resolver 仍是纯 SNI 选择，行为不变。
    #[test]
    fn pwh6_ocsp_stapling_default_off_builds_plain_server_config() {
        install_provider();
        let cfg = build_server_config("tls", Some(&serde_json::json!({}))).unwrap().unwrap();
        // alpn 默认
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    // ===== 票 8k4s①②：masterKeyLog string 路径 + 证书级三键 =====

    fn temp_keylog_path(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!("xray_tls_8k4s_{}_{}_{}.log", tag, std::process::id(), n))
    }

    /// `masterKeyLog` 四态解析：缺失/false/空串/"none" → Off；
    /// bool true → EnvFile（历史方言）；非空 string → Path。
    #[test]
    fn parse_master_key_log_four_forms() {
        let off = serde_json::json!({});
        assert_eq!(parse_master_key_log(&off), MasterKeyLogSetting::Off);

        let off_false = serde_json::json!({ "masterKeyLog": false });
        assert_eq!(parse_master_key_log(&off_false), MasterKeyLogSetting::Off);

        let off_none = serde_json::json!({ "masterKeyLog": "none" });
        assert_eq!(parse_master_key_log(&off_none), MasterKeyLogSetting::Off);

        let off_empty = serde_json::json!({ "masterKeyLog": "" });
        assert_eq!(parse_master_key_log(&off_empty), MasterKeyLogSetting::Off);

        let env = serde_json::json!({ "masterKeyLog": true });
        assert_eq!(parse_master_key_log(&env), MasterKeyLogSetting::EnvFile);

        let path = serde_json::json!({ "masterKeyLog": "keys.log" });
        assert_eq!(parse_master_key_log(&path), MasterKeyLogSetting::Path("keys.log".into()));
    }

    /// KeyLogFileWriter 写出 NSS 行：`label client_random_hex secret_hex\n`，
    /// 追加模式（多次 log 不覆盖）。
    #[test]
    fn key_log_writer_appends_nss_lines() {
        use rustls::KeyLog as _;
        let path = temp_keylog_path("nss");
        let file = std::fs::File::create(&path).unwrap();
        let writer = KeyLogFileWriter(parking_lot::Mutex::new(file));

        writer.log("CLIENT_RANDOM", &[0x01, 0x02], &[0xAA]);
        writer.log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", &[0x03], &[0xBB, 0xCC]);
        drop(writer);

        let content = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).ok();
        let mut lines = content.lines();
        assert_eq!(lines.next(), Some("CLIENT_RANDOM 0102 aa"));
        assert_eq!(lines.next(), Some("CLIENT_HANDSHAKE_TRAFFIC_SECRET 03 bbcc"));
        assert_eq!(lines.next(), None);
    }

    /// `masterKeyLog` string 路径接线：key_log 换成 KeyLogFileWriter 且文件被创建。
    #[test]
    fn master_key_log_string_path_wires_writer() {
        install_provider();
        let path = temp_keylog_path("wire");
        let cfg = build_server_config(
            "tls",
            Some(&serde_json::json!({ "masterKeyLog": path.to_string_lossy() })),
        )
        .unwrap()
        .unwrap();
        assert!(format!("{:?}", &*cfg.key_log).contains("KeyLogFileWriter"));
        assert!(path.exists(), "Go O_CREATE: file must be created eagerly");
        std::fs::remove_file(&path).ok();
    }

    /// 证书级 `ocspStapling`（uint64）：encipherment 条目 >0 → true；
    /// 顶层键不再被识别（方言移除）；非 encipherment 条目忽略。
    #[test]
    fn any_cert_ocsp_stapling_reads_entry_level_only() {
        // 条目级启用。
        let on = serde_json::json!({
            "certificates": [{ "certificate": "-----BEGIN CERTIFICATE-----", "ocspStapling": 3600 }]
        });
        assert!(any_cert_ocsp_stapling(&on));
        // 顶层键不再是方言输入。
        let legacy_top = serde_json::json!({ "ocspStapling": 3600 });
        assert!(!any_cert_ocsp_stapling(&legacy_top));
        // 零值/缺失/非 encipherment。
        let zero = serde_json::json!({
            "certificates": [{ "ocspStapling": 0 }]
        });
        assert!(!any_cert_ocsp_stapling(&zero));
        let verify_usage = serde_json::json!({
            "certificates": [{ "usage": "verify", "certificate": "-----BEGIN CERTIFICATE-----", "ocspStapling": 3600 }]
        });
        assert!(!any_cert_ocsp_stapling(&verify_usage));
    }

    /// `cert_entry_flags` 三键解析：默认零值 + 显式值。
    #[test]
    fn cert_entry_flags_parses_three_keys() {
        let empty = cert_entry_flags(&serde_json::json!({}));
        assert_eq!(empty, CertEntryFlags::default());

        let full = cert_entry_flags(&serde_json::json!({
            "ocspStapling": 7200,
            "oneTimeLoading": true,
            "buildChain": true
        }));
        assert_eq!(full.ocsp_stapling_secs, 7200);
        assert!(full.one_time_loading);
        assert!(full.build_chain);
    }

    // ============================================================
    // bd 5ctu1：证书文件热重载（end-to-end）
    // ============================================================

    /// workspace 外的临时目录（进程 id + tag 隔离，跑完即删）。
    fn reload_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("xray-tls-e2e-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// PEM 首张证书的 SHA-256 hex（= 服务端实际送出的叶子证书指纹）。
    fn pem_fingerprint(cert_pem: &str) -> String {
        let der = pem_certs(cert_pem.as_bytes()).unwrap();
        hex::encode(crate::pin::generate_cert_hash(der[0].as_ref()))
    }

    /// 真握手一次，取客户端看到的服务端叶子证书指纹。
    async fn served_fingerprint(config: Arc<ServerConfig>) -> String {
        let client = crate::client_config::build_client_config(
            "tls",
            Some(&serde_json::json!({ "allowInsecure": true })),
            "localhost",
        )
        .unwrap()
        .unwrap();
        let (server_io, client_io) = tokio::io::duplex(4096);
        let accept = async move {
            tokio_rustls::TlsAcceptor::from(config)
                .accept(server_io)
                .await
                .map_err(io::Error::other)
        };
        let connect = async move {
            let name = rustls_pki_types::ServerName::try_from("localhost".to_string()).unwrap();
            tokio_rustls::TlsConnector::from(client)
                .connect(name, client_io)
                .await
                .map_err(io::Error::other)
        };
        let (server, client) = tokio::join!(accept, connect);
        let _server = server.expect("server handshake");
        let client = client.expect("client handshake");
        let (_, conn) = client.get_ref();
        let leaf = conn.peer_certificates().expect("peer certs")[0].as_ref().to_vec();
        hex::encode(crate::pin::generate_cert_hash(&leaf))
    }

    /// 推进一个重载周期（3600 s + 1 s）并让托管任务跑完一轮。
    ///
    /// `start_paused` 把生产常量 3600 s 压成虚拟时间（不为测试改短周期）。
    async fn advance_one_reload_period() {
        tokio::time::advance(std::time::Duration::from_secs(3601)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    /// 只收集 WARN 及以上事件的订阅器（断言「重载失败留 warn」，不引新依赖）。
    #[derive(Clone, Default)]
    struct WarnCapture(Arc<std::sync::Mutex<Vec<String>>>);

    impl WarnCapture {
        fn messages(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    impl tracing::Subscriber for WarnCapture {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0.lock().unwrap().push(message.0);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// bd 5ctu1 end-to-end（走生产路径 `build_server_config` 自启的重读任务）：
    /// 真实 TLS 握手取指纹 → 换证书文件 → 过一周期 → 指纹必变；文件损坏时旧证书
    /// 继续服务且留 warn。
    #[tokio::test(start_paused = true)]
    async fn cert_files_hot_reload_changes_served_fingerprint() {
        install_provider();
        let dir = reload_dir("reload");
        let (cert1, key1) = leaf_cert(&["localhost"]);
        std::fs::write(dir.join("cert.pem"), &cert1).unwrap();
        std::fs::write(dir.join("key.pem"), &key1).unwrap();

        let json = serde_json::json!({ "certificates": [{
            "certificateFile": dir.join("cert.pem").to_string_lossy(),
            "keyFile": dir.join("key.pem").to_string_lossy(),
        }] });
        let config = build_server_config("tls", Some(&json)).unwrap().expect("tls config");

        let fp1 = served_fingerprint(Arc::clone(&config)).await;
        assert_eq!(fp1, pem_fingerprint(&cert1), "首连必须拿到装配期证书");

        let (cert2, key2) = leaf_cert(&["localhost"]);
        std::fs::write(dir.join("cert.pem"), &cert2).unwrap();
        std::fs::write(dir.join("key.pem"), &key2).unwrap();
        advance_one_reload_period().await;

        let fp2 = served_fingerprint(Arc::clone(&config)).await;
        assert_eq!(fp2, pem_fingerprint(&cert2), "换文件并过一周期后必须送新证书");
        assert_ne!(fp1, fp2, "换证书后指纹必须变");

        // 文件损坏：重载失败 ⇒ 旧证书（cert2）继续服务 + warn
        std::fs::write(dir.join("cert.pem"), b"not a pem").unwrap();
        let capture = WarnCapture::default();
        let guard = tracing::subscriber::set_default(capture.clone());
        advance_one_reload_period().await;
        let warnings = capture.messages();
        drop(guard);

        let fp3 = served_fingerprint(config).await;
        assert_eq!(fp3, fp2, "重载失败必须保留旧证书");
        assert!(
            warnings.iter().any(|m| m.contains("reload failed")),
            "重载失败必须留 warn，实收: {warnings:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
