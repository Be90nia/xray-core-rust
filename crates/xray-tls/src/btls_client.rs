//! BoringSSL (btls) 后端 uTLS 指纹伪装。
//!
//! 使用 [`btls`]（BoringSSL Rust 绑定）构造真实浏览器 ClientHello 指纹，
//! 替代标准 rustls 的默认指纹（易被 DPI 识别）。
//!
//! - Chrome 133（新 ALPS 码点 0x44cd + ECH GREASE；无 RSL/DC，扩展序全洗）
//! - Chrome 131 / 120（旧 ALPS 码点 0x4469 + ECH GREASE；120 无 MLKEM768 且含 padding）
//! - Firefox 148 / 120（仅 ECH GREASE，无 generic GREASE；120 多 session_ticket/PSK modes）
//! - Safari 26.3 (macOS)（generic GREASE；无 ALPS/ECH GREASE）
//! - iOS 13（Safari-like，单 key share）
//! - iOS 14 / 18.4（Safari-like，双 key share）
//! - Edge 106（旧 ALPS + generic GREASE + padding；曲线无 MLKEM768）
//! - 360 11.0（generic GREASE + padding；无 ALPS/ECH；FakeChannelID 仅阵列占位）
//! - QQ 11.1（旧 ALPS + generic GREASE + padding；无 ECH）
//!
//! 残余（pinned btls @ ab7f522c 无对应 API，见 reports/2026-12-20-tls-permutation.md）：
//! Firefox 的 fake DC/RSL 与 360 的 FakeChannelID 只登记在扩展阵列、无法 advertise-only
//! 发射；证书压缩未注册算法；ECH GREASE 只有开关无 uTLS 载荷分布回调。
//!
//! 清单外指纹返回 `InvalidData` 硬错（不再静默回退标准 rustls）：配置了
//! 指纹说明用户在意 ClientHello 伪装，静默降级等于伪装失效。

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
};

use btls::ssl::{KeyShare, SslConnector, SslContextBuilder, SslMethod, SslRef};
use foreign_types::ForeignTypeRef as _;
use rustls::client::danger::ServerCertVerifier;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use skeleton::clock::{Clock, SystemClock};
use std_ext::cache::SyncTtlCache;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_btls::SslStream as TokioSslStream;
use tracing::debug;
use xray_common::alloc_site;
use xray_transport::connection::Connection;

use crate::fingerprint::Fingerprint;

/// btls 读批窗口 = 单条 TLS record 的明文上限（16KiB）。
///
/// BoringSSL `SSL_read` 一次只交付**一条 record**：`SSL_read` → `SSL_peek` 取
/// `min(pending_app_data, num)`，`ssl_read_impl` 仅在 pending 空时才取下一 record
/// （`ssl_lib.cc:923/957`）⇒ 窗口 ≥16KiB 即「一 record 一 poll_read」，再大零增益。
/// 缺省 0 = 桥层池化 8KiB，会把每个满窗 record 劈成两次 poll（bd lj5z6）。
pub(crate) const TLS_RECORD_READBUF: usize = 16 * 1024;

// ============================================================
// 指纹配置输出：connector + per-connection 参数
// ============================================================

/// connector builder 挂 NST 回调：NewSessionTicket 到达即把带票 session 存入
/// 进程内 cache（[`crate::tls_session_cache`]），键 = 本 dial 的连接身份
/// （[`crate::tls_session_cache::session_key`]，GH #208）。
///
/// 根因（bd 0kqj B2 二次修复）：握手完成点 `SSL_get_session()` 拿到的是无
/// ticket 的 handshake session，`ssl_session_get_type` 判 `kNotResumable`、
/// `should_offer_psk` 拒绝 → ClientHello 永不发 PSK → 复用恒失败。带票
/// session 只在 NST 到达时经 `SSL_CTX_sess_set_new_cb` 交付（BoringSSL
/// `tls13_client.cc::ssl_process_new_session_ticket`）。
///
/// 回调只见 SSL（拿不到端口/SNI 之外的策略），故身份由调用方逐连接算好、
/// 闭包捕获——`connector_for_fingerprint` 的 SSL_CTX 按「指纹 + session key」
/// 缓存（GH #213），同一条目的拨号共享同一个身份，故无跨连接串扰。
/// `None` = 不装回调（REALITY 自管握手、从不 lookup，无需写 cache）。
///
/// `SSL_SESS_CACHE_CLIENT` 是回调触发前提（tls13_client.cc:1151 位测试）；
/// BoringSSL 客户端内部缓存为 no-op，该位无其他副作用。回调在 CTX 级、拿不到
/// per-connection `enableSessionResumption`，写入不做门控——读取侧
/// `lookup_for_resume` 按 flag 门控，false 时只存不读、行为正确。
fn install_session_cache_hook(builder: &mut SslContextBuilder, session_key: Option<&str>) {
    let Some(session_key) = session_key else {
        return;
    };
    builder.set_session_cache_mode(btls::ssl::SslSessionCacheMode::CLIENT);
    let key = Arc::<str>::from(session_key);
    builder.set_new_session_callback(move |_ssl, session| {
        crate::tls_session_cache::store_session(&key, session);
    });
}

/// NSS key log 行 sink（`tlsSettings.masterKeyLog`，bd 4w092 c）。
///
/// 调用方从配置打开写入器并包成闭包，本模块把它装成 `SSL_CTX_set_keylog_callback`
/// ——btls 回调给的是成行 NSS 文本（无行尾换行），闭包负责补换行与落盘。
pub type KeylogSink = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

/// `masterKeyLog` 的 btls 实装（bd 4w092 c）：Go `copyConfig` 会把
/// `KeyLogWriter` 搬进 utls 配置，落点是 `SSL_CTX_set_keylog_callback`
/// （btls 已在 `btls/src/ssl/mod.rs` 导出）。回调收的是成行的 NSS 文本
/// （无行尾换行），原样追加即可——与 rustls 路径 `KeyLogFileWriter` 同文件同格式。
fn install_keylog(builder: &mut SslContextBuilder, keylog: Option<&KeylogSink>) {
    let Some(sink) = keylog else {
        return;
    };
    let sink = std::sync::Arc::clone(sink);
    builder.set_keylog_callback(move |_ssl, line| sink(line));
}

/// Go uTLS profile 的 `status_request` (0x0005) / SCT (0x0012) 开关（GH #748）。
/// BoringSSL 默认不发这两枚扩展；除 Firefox 120（Go `HelloFirefox_120` 无
/// `SCTExtension`）外，其余 profile 两枚都开。
fn enable_status_and_sct(builder: &mut SslContextBuilder, sct: bool) {
    builder.enable_ocsp_stapling();
    if sct {
        builder.enable_signed_cert_timestamps();
    }
}

/// TLS wire extension 类型（单一真源，GH #748 / bd bhq31）。
///
/// 全部取自 btls 命名常量（值 = BoringSSL `TLSEXT_TYPE_*` / IANA 注册表）；
/// 指纹阵列禁再写裸 `0xNNNN` 数字——旧阵列把 `0x0038`/`0x0039`/`0x001b` 等
/// 错 ID 当成别的扩展，目标扩展落进 BTLS 随机后缀（gh #748 审计表）。
mod ext {
    use btls::ssl::ExtensionType as E;

    pub(super) const SNI: E = E::SERVER_NAME;
    pub(super) const STATUS_REQUEST: E = E::STATUS_REQUEST;
    pub(super) const SUPPORTED_GROUPS: E = E::SUPPORTED_GROUPS;
    pub(super) const EC_POINT_FORMATS: E = E::EC_POINT_FORMATS;
    pub(super) const SIGNATURE_ALGORITHMS: E = E::SIGNATURE_ALGORITHMS;
    pub(super) const ALPN: E = E::APPLICATION_LAYER_PROTOCOL_NEGOTIATION;
    pub(super) const CERTIFICATE_TIMESTAMP: E = E::CERTIFICATE_TIMESTAMP;
    pub(super) const PADDING: E = E::PADDING;
    pub(super) const EXTENDED_MASTER_SECRET: E = E::EXTENDED_MASTER_SECRET;
    pub(super) const CERT_COMPRESSION: E = E::CERT_COMPRESSION;
    pub(super) const RECORD_SIZE_LIMIT: E = E::RECORD_SIZE_LIMIT;
    pub(super) const DELEGATED_CREDENTIAL: E = E::DELEGATED_CREDENTIAL;
    pub(super) const SESSION_TICKET: E = E::SESSION_TICKET;
    pub(super) const SUPPORTED_VERSIONS: E = E::SUPPORTED_VERSIONS;
    pub(super) const PSK_KEY_EXCHANGE_MODES: E = E::PSK_KEY_EXCHANGE_MODES;
    pub(super) const KEY_SHARE: E = E::KEY_SHARE;
    pub(super) const RENEGOTIATION_INFO: E = E::RENEGOTIATE;
    #[cfg(test)]
    pub(super) const APPLICATION_SETTINGS: E = E::APPLICATION_SETTINGS;
    pub(super) const APPLICATION_SETTINGS_OLD: E = E::APPLICATION_SETTINGS_OLD;
    pub(super) const ENCRYPTED_CLIENT_HELLO: E = E::ENCRYPTED_CLIENT_HELLO;
    pub(super) const CHANNEL_ID: E = E::CHANNEL_ID;
}

/// 指纹配置：SslConnector + 握手时 per-connection 参数。
///
/// `connector_for_fingerprint()` 返回此结构体，`connect()` 据此配置
/// key shares 和 ALPS 等只能在 `Ssl`（per-connection）上设置的选项。
pub(crate) struct FingerprintConfig {
    pub(crate) connector: SslConnector,
    /// 握手时发送的 key shares。
    pub(crate) key_shares: &'static [KeyShare],
    /// ALPS 协议标识（原始 ALPN token，如 `b"h2"`——**不是** length-prefixed
    /// ALPN 列表 `b"\x02h2"`）。Chrome/Edge/QQ 使用，Firefox/Safari 传空切片跳过。
    pub(crate) alps: &'static [u8],
    /// ALPS 扩展码点：`true` = 新码点 0x44cd（Chrome 133），`false` = 旧 0x4469。
    pub(crate) alps_new_codepoint: bool,
    /// ECH GREASE（`SSL_set_enable_ech_grease`）：Go uTLS Chrome/Firefox profile
    /// 在无真实 ECH 配置时发 GREASE ECH；Safari/Edge/360/QQ 不发。
    pub(crate) ech_grease: bool,
}

// ============================================================
// Chrome 133 指纹配置
// ============================================================

/// 各指纹共用的 TLS 1.3 套件偏好顺序（全部 profile 同序：0x1301→0x1302→0x1303，
/// 与各自 CIPHER_LIST 常量的 TLS13 前缀一致）。btls d88da9f 起 set_cipher_list
/// 不再影响 TLS 1.3（上游改显式 set_tls13_ciphers），旧 set_preserve_tls13_cipher_list
/// 补丁 API 已删——逐 builder 显式给序即等价迁移（wire 测试 tls13_cipher_order_preserved）。
const BROWSER_TLS13_CIPHERS: &[btls::ssl::Tls13Cipher] = &[
    btls::ssl::Tls13Cipher::AES_128_GCM_SHA256,
    btls::ssl::Tls13Cipher::AES_256_GCM_SHA384,
    btls::ssl::Tls13Cipher::CHACHA20_POLY1305_SHA256,
];

/// Chrome 133 cipher suites（TLS 1.3 + TLS 1.2）。
const CHROME_133_CIPHER_LIST: &str = concat!(
    "TLS_AES_128_GCM_SHA256:",
    "TLS_AES_256_GCM_SHA384:",
    "TLS_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
);

/// Chrome 133 signature algorithms。
const CHROME_133_SIGALGS: &str = concat!(
    // ponytail (REALITY): Go REALITY 服务端证书/CertificateVerify 用 Ed25519
    // (0x0807),真实 Chrome 不发送该算法但 Go utls Chrome 指纹接受 —— 必须加。
    "ed25519:",
    "ecdsa_secp256r1_sha256:",
    "rsa_pss_rsae_sha256:",
    "rsa_pkcs1_sha256:",
    "ecdsa_secp384r1_sha384:",
    "rsa_pss_rsae_sha384:",
    "rsa_pkcs1_sha384:",
    "rsa_pss_rsae_sha512:",
    "rsa_pkcs1_sha512:",
    "rsa_pkcs1_sha1"
);

/// Chrome 133 supported groups（PQ X25519MLKEM768 优先）。
/// Chrome 133+ 默认发送 PQ key share，组顺序：PQ → classic。
const CHROME_133_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384";

/// Chrome 133 ALPN。
const CHROME_133_ALPN: &[u8] = b"\x02h2\x08http/1.1";

/// Chrome 133 key shares（PQ X25519MLKEM768 + X25519）。
/// 对应 Chrome 133 ClientHello 的 key_share 扩展。
/// ponytail: 加回 X25519_MLKEM768 key_share entry（之前只发 X25519 导致服务端选
/// MLKEM768 时 key_share 为空 → 断连；Go uTLS Chrome 133 双发 GREASE + MLKEM768 + X25519，
/// 与之对齐。REALITY 兼容问题此前测试时 VPS 端未严格选 MLKEM768 所以未暴露，
/// 现在补回真 MLKEM768 key share 后 server 选 X25519 仍工作（xtls/reality 容忍）。
const CHROME_133_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519_MLKEM768, KeyShare::X25519];

/// Chrome 133 ALPS 协议 token（`h2`，原始 ALPN token 而非 length-prefixed 列表）。
const CHROME_133_ALPS: &[u8] = b"h2";

/// Chrome 120/131/133 的扩展规格（Go uTLS ClientHelloSpec 的未洗牌顺序，除
/// BoringSSL 自动注入的两枚 GREASE 槽外一致；Chrome 120 额外有 padding）。
///
/// 排序策略：Go `ShuffleChromeTLSExtensions` 洗全部非 GREASE/padding/PSK 项，
/// 故 connector **不**调用 `set_extension_permutation`——空 extension_order 让
/// BTLS 走 `ssl_setup_extension_permutation` 的均匀 Fisher-Yates（GREASE 由
/// BoringSSL 固定加在首/尾，padding/PSK 在洗牌循环外固定位置）。本数组只作
/// profile 规格/测试真源（gh #748）。
#[cfg(test)]
fn chrome_ext_spec(alps: btls::ssl::ExtensionType, padding: bool) -> Vec<btls::ssl::ExtensionType> {
    let mut v = vec![
        ext::SNI,
        ext::EXTENDED_MASTER_SECRET,
        ext::RENEGOTIATION_INFO,
        ext::SUPPORTED_GROUPS,
        ext::EC_POINT_FORMATS,
        ext::SESSION_TICKET,
        ext::ALPN,
        ext::STATUS_REQUEST,
        ext::SIGNATURE_ALGORITHMS,
        ext::CERTIFICATE_TIMESTAMP,
        ext::KEY_SHARE,
        ext::PSK_KEY_EXCHANGE_MODES,
        ext::SUPPORTED_VERSIONS,
        ext::CERT_COMPRESSION,
        alps,
        ext::ENCRYPTED_CLIENT_HELLO, // ECH GREASE
    ];
    if padding {
        v.push(ext::PADDING);
    }
    v
}

/// Chrome 133 扩展规格（Go uTLS HelloChrome_133，新 ALPS 码点）。
#[cfg(test)]
fn chrome_133_ext_spec() -> Vec<btls::ssl::ExtensionType> {
    chrome_ext_spec(ext::APPLICATION_SETTINGS, false)
}

/// 构建带 Chrome 133 指纹的 SslConnector。
fn chrome_133_connector(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    chrome_133_connector_alpn(CHROME_133_ALPN, keylog, session_key)
}

/// Chrome 133 无 ALPN 变体：uTLS `HelloRandomizedNoALPN` 的就近映射底座
/// （ALPS 依赖 ALPN 协商，无 ALPN 时由调用方一并置空）。
fn chrome_133_connector_no_alpn(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    chrome_133_connector_alpn(b"", keylog, session_key)
}

fn chrome_133_connector_alpn(
    alpn: &'static [u8],
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| io::Error::other(e.to_string()))?;

    // TLS 1.3 套件显式给序（d88da9f：set_cipher_list 只管 ≤TLS1.2）。
    builder
        .set_tls13_ciphers(BROWSER_TLS13_CIPHERS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_cipher_list(CHROME_133_CIPHER_LIST).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_sigalgs_list(CHROME_133_SIGALGS).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_curves_list(CHROME_133_CURVES).map_err(|e| io::Error::other(e.to_string()))?;
    if !alpn.is_empty() {
        builder.set_alpn_protos(alpn).map_err(|e| io::Error::other(e.to_string()))?;
    }
    builder.set_grease_enabled(true);
    // Go ShuffleChromeTLSExtensions 全洗非 invariant 扩展：空 extension_order ⇒
    // BTLS 均匀 Fisher-Yates；配置静态前缀反而会把它钉死（gh #748）。
    builder.set_permute_extensions(true);
    // Go HelloChrome_133 不含 record_size_limit / delegated_credentials（gh #748）：
    // 不再启用真实 enforcement API，避免给 ClientHello 加不存在的扩展。
    // PQ key share (X25519MLKEM768) 通过 set_curves_list 中的组顺序自动生成。
    // Chrome 133+ 将 PQ 组排在首位以启用 post-quantum TLS.

    // 禁用内置 root 验证（xray 自行管理证书验证）
    enable_status_and_sct(&mut builder, true);
    builder.set_verify(btls::ssl::SslVerifyMode::NONE);
    install_session_cache_hook(&mut builder, session_key);
    install_keylog(&mut builder, keylog);

    Ok(builder.build())
}

// ============================================================
// Chrome 131 指纹配置
// ============================================================

/// Chrome 131 cipher suites（与 Chrome 133 相同）。
const CHROME_131_CIPHER_LIST: &str = CHROME_133_CIPHER_LIST;

/// Chrome 131 signature algorithms（与 Chrome 133 相同）。
const CHROME_131_SIGALGS: &str = CHROME_133_SIGALGS;

/// Chrome 131 supported groups（与 Chrome 133 相同，含 X25519MLKEM768）。
const CHROME_131_CURVES: &str = CHROME_133_CURVES;

/// Chrome 131 ALPN（与 Chrome 133 相同）。
const CHROME_131_ALPN: &[u8] = CHROME_133_ALPN;

/// Chrome 131 key shares（PQ X25519MLKEM768 + X25519，与 Chrome 133 一致）。
const CHROME_131_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519_MLKEM768, KeyShare::X25519];

/// Chrome 131 ALPS 数据（h2，与 Chrome 133 相同）。
const CHROME_131_ALPS: &[u8] = CHROME_133_ALPS;

/// Chrome 131 扩展规格（Go uTLS HelloChrome_131，旧 ALPS 码点）。
#[cfg(test)]
fn chrome_131_ext_spec() -> Vec<btls::ssl::ExtensionType> {
    chrome_ext_spec(ext::APPLICATION_SETTINGS_OLD, false)
}

/// 构建带 Chrome 131 指纹的 SslConnector。
/// 与 Chrome 133 的差异：无 record_size_limit，无 delegated_credentials。
fn chrome_131_connector(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| io::Error::other(e.to_string()))?;

    builder
        .set_tls13_ciphers(BROWSER_TLS13_CIPHERS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_cipher_list(CHROME_131_CIPHER_LIST).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_sigalgs_list(CHROME_131_SIGALGS).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_curves_list(CHROME_131_CURVES).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_alpn_protos(CHROME_131_ALPN).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_grease_enabled(true);
    builder.set_permute_extensions(true); // 全洗策略同 Chrome 133（空前缀）
    // Chrome 131 无 record_size_limit / delegated_credentials

    // 禁用内置 root 验证（xray 自行管理证书验证）
    enable_status_and_sct(&mut builder, true);
    builder.set_verify(btls::ssl::SslVerifyMode::NONE);
    install_session_cache_hook(&mut builder, session_key);
    install_keylog(&mut builder, keylog);

    Ok(builder.build())
}

// ============================================================
// Chrome 120 指纹配置
// ============================================================

/// Chrome 120 cipher/sigalgs 与 Chrome 131 相同。
const CHROME_120_CIPHER_LIST: &str = CHROME_131_CIPHER_LIST;
const CHROME_120_SIGALGS: &str = CHROME_131_SIGALGS;

/// Chrome 120 supported groups：无 ML-KEM（`GREASE, X25519, P-256, P-384`）。
const CHROME_120_CURVES: &str = "X25519:P-256:P-384";

/// Chrome 120 ALPN（与 Chrome 131 相同）。
const CHROME_120_ALPN: &[u8] = CHROME_131_ALPN;

/// Chrome 120 key shares（仅 X25519，无 PQ）。
const CHROME_120_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519];

/// Chrome 120 ALPS 协议 token（h2，旧码点）。
const CHROME_120_ALPS: &[u8] = CHROME_133_ALPS;

/// Chrome 120 扩展规格（Go uTLS HelloChrome_120，旧 ALPS + padding）。
#[cfg(test)]
fn chrome_120_ext_spec() -> Vec<btls::ssl::ExtensionType> {
    chrome_ext_spec(ext::APPLICATION_SETTINGS_OLD, true)
}

/// 构建带 Chrome 120 指纹的 SslConnector（独立 profile：无 MLKEM768）。
fn chrome_120_connector(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| io::Error::other(e.to_string()))?;

    builder
        .set_tls13_ciphers(BROWSER_TLS13_CIPHERS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_cipher_list(CHROME_120_CIPHER_LIST).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_sigalgs_list(CHROME_120_SIGALGS).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_curves_list(CHROME_120_CURVES).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_alpn_protos(CHROME_120_ALPN).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_grease_enabled(true);
    builder.set_permute_extensions(true); // 全洗策略同 Chrome 133（空前缀）

    enable_status_and_sct(&mut builder, true);
    builder.set_verify(btls::ssl::SslVerifyMode::NONE);
    install_session_cache_hook(&mut builder, session_key);
    install_keylog(&mut builder, keylog);

    Ok(builder.build())
}

// ============================================================
// Firefox 148 指纹配置
// ============================================================

/// Firefox 148 cipher suites（仅 BoringSSL 支持的，按原始顺序）。
/// 原始 u16 列表含 Camellia/SEED 等旧 cipher，BoringSSL 不支持，已剔除。
const FIREFOX_148_CIPHER_LIST: &str = concat!(
    "TLS_AES_128_GCM_SHA256:",
    "TLS_AES_256_GCM_SHA384:",
    "TLS_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:",
    "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_DHE_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_DHE_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
);

/// Firefox 148 signature algorithms。
/// ponytail (REALITY): Go REALITY 服务端证书/CertificateVerify 用 Ed25519
/// (0x0807)，真实 Firefox 148 不发送该算法（uTLS HelloFirefox_148 同）但
/// btls 客户端按声明列表校验 CertificateVerify——与 chrome 模板同款处理，必须加。
const FIREFOX_148_SIGALGS: &str = concat!(
    "ecdsa_secp256r1_sha256:",
    "rsa_pss_rsae_sha256:",
    "rsa_pkcs1_sha256:",
    "rsa_pss_rsae_sha384:",
    "rsa_pss_rsae_sha512:",
    "ecdsa_secp384r1_sha384:",
    "rsa_pkcs1_sha384:",
    "ecdsa_secp521r1_sha512:",
    "rsa_pkcs1_sha512:",
    "ed25519:",
    "rsa_pkcs1_sha1:",
    "ecdsa_sha1"
);

/// Firefox 148 supported groups：X25519MLKEM768 优先（Firefox 132+ 默认 PQ），
/// 后接 X25519, P-256, P-384, P-521, FFDHE2048/3072（Go HelloFirefox_148 尾部
/// 0x0100/0x0101；只进 supported_groups 不进 key_share）。key shares 须是同序
/// 子集（BoringSSL `SSL_set1_client_key_shares` 校验），故 MLKEM768 列首位。
const FIREFOX_148_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072";

/// Firefox 148 ALPN。
const FIREFOX_148_ALPN: &[u8] = b"\x02h2\x08http/1.1";

/// Firefox 148 key shares：`[X25519MLKEM768, X25519, P256]`，
/// 对齐 Go uTLS `HelloFirefox_148`（utls@v1.8.3 u_parrots.go）。REALITY 服务端
/// （Go `xtls/reality` tls.go、本仓 xray-reality server.rs 同门）要求 ClientHello
/// 带 MLKEM768 key share，缺则 reject→forward。
const FIREFOX_148_KEY_SHARES: &[KeyShare] =
    &[KeyShare::X25519_MLKEM768, KeyShare::X25519, KeyShare::P256];

/// Firefox 148 不使用 ALPS。
const FIREFOX_148_ALPS: &[u8] = &[];

/// Firefox 148 extension permutation 顺序（Go uTLS HelloFirefox_148 显式序）。
/// 无 session_ticket / padding / PSK；含 fake DC (0x0022) + fake RSL (0x001c) +
/// ECH GREASE (0xfe0d)。
fn firefox_148_ext_perm() -> Vec<btls::ssl::ExtensionType> {
    vec![
        ext::SNI,
        ext::EXTENDED_MASTER_SECRET,
        ext::RENEGOTIATION_INFO,
        ext::SUPPORTED_GROUPS,
        ext::EC_POINT_FORMATS,
        ext::ALPN,
        ext::STATUS_REQUEST,
        ext::DELEGATED_CREDENTIAL,
        ext::CERTIFICATE_TIMESTAMP,
        ext::KEY_SHARE,
        ext::SUPPORTED_VERSIONS,
        ext::SIGNATURE_ALGORITHMS,
        ext::RECORD_SIZE_LIMIT,
        ext::CERT_COMPRESSION,
        ext::ENCRYPTED_CLIENT_HELLO,
    ]
}

/// 构建带 Firefox 148 指纹的 SslConnector。
fn firefox_148_connector(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| io::Error::other(e.to_string()))?;

    builder
        .set_tls13_ciphers(BROWSER_TLS13_CIPHERS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder
        .set_cipher_list(FIREFOX_148_CIPHER_LIST)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_sigalgs_list(FIREFOX_148_SIGALGS).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_curves_list(FIREFOX_148_CURVES).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_alpn_protos(FIREFOX_148_ALPN).map_err(|e| io::Error::other(e.to_string()))?;
    // Go HelloFirefox_148 无 generic GREASE（无 GREASE cipher/group/version 值与两枚
    // GREASE 扩展）；只有 ECH GREASE（per-connection `set_enable_ech_grease`）。
    builder.set_grease_enabled(false);
    // Go HelloFirefox_148 无 SessionTicket / PSKKeyExchangeModes 扩展：关票据与
    // PSK-DHE-KE，避免 BoringSSL 默认补发 0x0023 / 0x002d（gh #748）。
    let _ = builder
        .set_options(btls::ssl::SslOptions::NO_TICKET | btls::ssl::SslOptions::NO_PSK_DHE_KE);
    builder.set_permute_extensions(true);
    builder
        .set_extension_permutation(&firefox_148_ext_perm())
        .map_err(|e| io::Error::other(e.to_string()))?;
    // Firefox 不使用 record_size_limit / delegated_credentials

    // 禁用内置 root 验证（xray 自行管理证书验证）
    enable_status_and_sct(&mut builder, true);
    builder.set_verify(btls::ssl::SslVerifyMode::NONE);
    install_session_cache_hook(&mut builder, session_key);
    install_keylog(&mut builder, keylog);

    Ok(builder.build())
}

// ============================================================
// Firefox 120 指纹配置
// ============================================================

/// Firefox 120 cipher suites（与 Firefox 148 相同）。
const FIREFOX_120_CIPHER_LIST: &str = FIREFOX_148_CIPHER_LIST;

/// Firefox 120 signature algorithms（与 Firefox 148 相同）。
const FIREFOX_120_SIGALGS: &str = FIREFOX_148_SIGALGS;

/// Firefox 120 supported groups（无 PQ——ML-KEM 是 Firefox 132 引入，120 不带；
/// 尾部 FFDHE2048/3072 同 Go HelloFirefox_120 的 0x0100/0x0101）。
const FIREFOX_120_CURVES: &str = "X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072";

/// Firefox 120 ALPN（与 Firefox 148 相同）。
const FIREFOX_120_ALPN: &[u8] = FIREFOX_148_ALPN;

/// Firefox 120 key shares（X25519 + P-256 双 key share，Firefox 120+ 特性）。
const FIREFOX_120_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519, KeyShare::P256];

/// Firefox 120 不使用 ALPS。
const FIREFOX_120_ALPS: &[u8] = &[];

/// Firefox 120 extension permutation 顺序（Go uTLS HelloFirefox_120）：
/// 比 148 多 session_ticket + PSK modes，无 compress_certificate。
fn firefox_120_ext_perm() -> Vec<btls::ssl::ExtensionType> {
    vec![
        ext::SNI,
        ext::EXTENDED_MASTER_SECRET,
        ext::RENEGOTIATION_INFO,
        ext::SUPPORTED_GROUPS,
        ext::EC_POINT_FORMATS,
        ext::SESSION_TICKET,
        ext::ALPN,
        ext::STATUS_REQUEST,
        ext::DELEGATED_CREDENTIAL,
        ext::KEY_SHARE,
        ext::SUPPORTED_VERSIONS,
        ext::SIGNATURE_ALGORITHMS,
        ext::PSK_KEY_EXCHANGE_MODES,
        ext::RECORD_SIZE_LIMIT,
        ext::ENCRYPTED_CLIENT_HELLO,
    ]
}

/// 构建带 Firefox 120 指纹的 SslConnector。
/// 与 Firefox 148 的差异：双 key share (X25519 + P-256)。
/// cipher/sigalgs/curves/ext_perm 相同。
fn firefox_120_connector(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| io::Error::other(e.to_string()))?;

    builder
        .set_tls13_ciphers(BROWSER_TLS13_CIPHERS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder
        .set_cipher_list(FIREFOX_120_CIPHER_LIST)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_sigalgs_list(FIREFOX_120_SIGALGS).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_curves_list(FIREFOX_120_CURVES).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_alpn_protos(FIREFOX_120_ALPN).map_err(|e| io::Error::other(e.to_string()))?;
    // 同 Firefox 148：无 generic GREASE，只有 ECH GREASE。
    builder.set_grease_enabled(false);
    builder.set_permute_extensions(true);
    builder
        .set_extension_permutation(&firefox_120_ext_perm())
        .map_err(|e| io::Error::other(e.to_string()))?;
    // Firefox 不使用 record_size_limit / delegated_credentials

    // 禁用内置 root 验证（xray 自行管理证书验证）
    // Go HelloFirefox_120 无 SCTExtension：只开 status_request，不开 SCT。
    enable_status_and_sct(&mut builder, false);
    builder.set_verify(btls::ssl::SslVerifyMode::NONE);
    install_session_cache_hook(&mut builder, session_key);
    install_keylog(&mut builder, keylog);

    Ok(builder.build())
}

// ============================================================
// Safari 26.3 指纹配置
// ============================================================

/// Safari 26.3 cipher suites（仅 BoringSSL 支持的，按原始顺序）。
const SAFARI_26_3_CIPHER_LIST: &str = concat!(
    "TLS_AES_128_GCM_SHA256:",
    "TLS_AES_256_GCM_SHA384:",
    "TLS_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_DHE_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_DHE_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
);

/// Safari 26.3 signature algorithms。
/// 与 Firefox 148 相同，额外包含 ed25519/ed448 系列。
const SAFARI_26_3_SIGALGS: &str = concat!(
    "ecdsa_secp256r1_sha256:",
    "rsa_pss_rsae_sha256:",
    "rsa_pkcs1_sha256:",
    "rsa_pss_rsae_sha384:",
    "rsa_pss_rsae_sha512:",
    "ecdsa_secp384r1_sha384:",
    "rsa_pkcs1_sha384:",
    "ecdsa_secp521r1_sha512:",
    "rsa_pkcs1_sha512:",
    "ed25519" // BoringSSL 不支持: rsa_pkcs1_sha1, ecdsa_sha1, ed448, rsa_pss_pss_*
);

/// Safari 26.3 supported groups：X25519MLKEM768 优先（iOS 18/macOS 26 默认 PQ），
/// 后接 X25519, P-256, P-384, P-521。同 Firefox：key shares 须为同序子集。
const SAFARI_26_3_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384:P-521";

/// Safari 26.3 ALPN。
const SAFARI_26_3_ALPN: &[u8] = b"\x02h2\x08http/1.1";

/// Safari 26.3 key shares：`[X25519MLKEM768, X25519]`。Go uTLS `HelloSafari_26_3`
/// 原形是 `[GREASE, X25519MLKEM768, X25519]`，GREASE key share 无法在此表达——
/// BoringSSL `SSL_set1_client_key_shares` 校验 key shares 必须是真实组的同序子集
/// （GREASE 假组 ID 被拒），降级省略 GREASE 条目，MLKEM768/X25519 保留。
const SAFARI_26_3_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519_MLKEM768, KeyShare::X25519];

/// Safari 26.3 不使用 ALPS。
const SAFARI_26_3_ALPS: &[u8] = &[];

/// Safari 26.3 extension permutation 顺序（Go uTLS HelloSafari_26_3）：
/// 有 generic GREASE、无 RSL/DC/session_ticket/ECH GREASE。
fn safari_26_3_ext_perm() -> Vec<btls::ssl::ExtensionType> {
    vec![
        ext::SNI,
        ext::EXTENDED_MASTER_SECRET,
        ext::RENEGOTIATION_INFO,
        ext::SUPPORTED_GROUPS,
        ext::EC_POINT_FORMATS,
        ext::ALPN,
        ext::STATUS_REQUEST,
        ext::SIGNATURE_ALGORITHMS,
        ext::CERTIFICATE_TIMESTAMP,
        ext::KEY_SHARE,
        ext::PSK_KEY_EXCHANGE_MODES,
        ext::SUPPORTED_VERSIONS,
        ext::CERT_COMPRESSION,
    ]
}

/// 构建带 Safari 26.3 指纹的 SslConnector。
fn safari_26_3_connector(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| io::Error::other(e.to_string()))?;

    builder
        .set_tls13_ciphers(BROWSER_TLS13_CIPHERS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder
        .set_cipher_list(SAFARI_26_3_CIPHER_LIST)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_sigalgs_list(SAFARI_26_3_SIGALGS).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_curves_list(SAFARI_26_3_CURVES).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_alpn_protos(SAFARI_26_3_ALPN).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_grease_enabled(true);
    // Go HelloSafari_26_3 无 SessionTicketExtension（保留 PSK modes）：只关票据。
    let _ = builder.set_options(btls::ssl::SslOptions::NO_TICKET);
    builder.set_permute_extensions(true);
    builder
        .set_extension_permutation(&safari_26_3_ext_perm())
        .map_err(|e| io::Error::other(e.to_string()))?;
    // Safari 不使用 record_size_limit / delegated_credentials

    // 禁用内置 root 验证（xray 自行管理证书验证）
    enable_status_and_sct(&mut builder, true);
    builder.set_verify(btls::ssl::SslVerifyMode::NONE);
    install_session_cache_hook(&mut builder, session_key);
    install_keylog(&mut builder, keylog);

    Ok(builder.build())
}

// ============================================================
// iOS 18.4 指纹配置
// ============================================================

// iOS 18.4 复用 Safari 26.3 的 connector（cipher/sigalgs/curves/ALPN/ext_perm 相同），
// 仅 key shares 不同（双 key share: X25519 + P-256）。

// ============================================================
// iOS 13 指纹配置
// ============================================================

/// iOS 13 key shares（仅 X25519，与 Safari 相同）。
const IOS_13_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519];

/// iOS 13 不使用 ALPS。
const IOS_13_ALPS: &[u8] = &[];

// iOS 13 复用 Safari 26.3 的 connector（cipher/sigalgs/curves/ALPN/ext_perm 相同），
// 仅 key shares 不同（单 key share: X25519）。

// ============================================================
// iOS 14 指纹配置
// ============================================================

/// iOS 14 key shares（X25519 + P-256，与 iOS 18.4 相同）。
const IOS_14_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519, KeyShare::P256];

/// iOS 14 不使用 ALPS。
const IOS_14_ALPS: &[u8] = &[];

// iOS 14 复用 Safari 26.3 的 connector（与 iOS 18.4 相同），
// 双 key share: X25519 + P-256。

// ============================================================
// Edge 106 指纹配置
// ============================================================

/// Edge 106 cipher suites（Chrome 106 时代，与 Chrome 133 相同）。
const EDGE_106_CIPHER_LIST: &str = CHROME_133_CIPHER_LIST;

/// Edge 106 signature algorithms（Chrome 106 时代，与 Chrome 133 相同）。
const EDGE_106_SIGALGS: &str = CHROME_133_SIGALGS;

/// Edge 106 supported groups（Go HelloEdge_106：X25519, P-256, P-384；无
/// X25519MLKEM768——MLKEM768 是 Chrome 131/133 与 Safari 26.3 的组）。
/// GREASE group 由 `set_grease_enabled(true)` 自动注入。
const EDGE_106_CURVES: &str = "X25519:P-256:P-384";

/// Edge 106 ALPN（与 Chrome 133 相同）。
const EDGE_106_ALPN: &[u8] = CHROME_133_ALPN;

/// Edge 106 key shares（仅 X25519，无 PQ）。
const EDGE_106_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519];

/// Edge 106 ALPS 数据（h2，与 Chrome 133 相同）。
const EDGE_106_ALPS: &[u8] = CHROME_133_ALPS;

/// Edge 106 extension permutation 顺序（Go uTLS HelloEdge_106）：旧 ALPS + padding，
/// 无 ECH / RSL / DC。
fn edge_106_ext_perm() -> Vec<btls::ssl::ExtensionType> {
    vec![
        ext::SNI,
        ext::EXTENDED_MASTER_SECRET,
        ext::RENEGOTIATION_INFO,
        ext::SUPPORTED_GROUPS,
        ext::EC_POINT_FORMATS,
        ext::SESSION_TICKET,
        ext::ALPN,
        ext::STATUS_REQUEST,
        ext::SIGNATURE_ALGORITHMS,
        ext::CERTIFICATE_TIMESTAMP,
        ext::KEY_SHARE,
        ext::PSK_KEY_EXCHANGE_MODES,
        ext::SUPPORTED_VERSIONS,
        ext::CERT_COMPRESSION,
        ext::APPLICATION_SETTINGS_OLD,
        ext::PADDING,
    ]
}

/// 构建带 Edge 106 指纹的 SslConnector。
/// Chrome 106 时代：无 record_size_limit，无 delegated_credentials，无 ECH。
fn edge_106_connector(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| io::Error::other(e.to_string()))?;

    builder
        .set_tls13_ciphers(BROWSER_TLS13_CIPHERS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_cipher_list(EDGE_106_CIPHER_LIST).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_sigalgs_list(EDGE_106_SIGALGS).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_curves_list(EDGE_106_CURVES).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_alpn_protos(EDGE_106_ALPN).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_grease_enabled(true);
    builder.set_permute_extensions(true);
    builder
        .set_extension_permutation(&edge_106_ext_perm())
        .map_err(|e| io::Error::other(e.to_string()))?;
    // Edge 106 无 record_size_limit / delegated_credentials / ECH

    // 禁用内置 root 验证（xray 自行管理证书验证）
    enable_status_and_sct(&mut builder, true);
    builder.set_verify(btls::ssl::SslVerifyMode::NONE);
    install_session_cache_hook(&mut builder, session_key);
    install_keylog(&mut builder, keylog);

    Ok(builder.build())
}

// ============================================================
// 360 11.0 指纹配置
// ============================================================

/// 360 11.0 cipher suites（与 Chrome 133 相同，含 3DES）。
const QIHOO_360_11_0_CIPHER_LIST: &str = CHROME_133_CIPHER_LIST;

/// 360 11.0 signature algorithms（与 Chrome 133 相同，含 SHA1）。
const QIHOO_360_11_0_SIGALGS: &str = CHROME_133_SIGALGS;

/// 360 11.0 supported groups（X25519, P-256, P-384，无 PQ）。
const QIHOO_360_11_0_CURVES: &str = "X25519:P-256:P-384";

/// 360 11.0 ALPN（h2, http/1.1）。
const QIHOO_360_11_0_ALPN: &[u8] = b"\x02h2\x08http/1.1";

/// 360 11.0 key shares（仅 X25519）。
const QIHOO_360_11_0_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519];

/// 360 11.0 不使用 ALPS。
const QIHOO_360_11_0_ALPS: &[u8] = &[];

/// 360 11.0 extension permutation 顺序（Go uTLS Hello360_11_0）：无 ALPS/ECH，
/// 含当前 FakeChannelID 0x7550（非旧 0x754f）与 padding。
fn qihoo_360_11_0_ext_perm() -> Vec<btls::ssl::ExtensionType> {
    vec![
        ext::SNI,
        ext::EXTENDED_MASTER_SECRET,
        ext::RENEGOTIATION_INFO,
        ext::SUPPORTED_GROUPS,
        ext::EC_POINT_FORMATS,
        ext::SESSION_TICKET,
        ext::ALPN,
        ext::STATUS_REQUEST,
        ext::SIGNATURE_ALGORITHMS,
        ext::CERTIFICATE_TIMESTAMP,
        ext::CHANNEL_ID,
        ext::KEY_SHARE,
        ext::PSK_KEY_EXCHANGE_MODES,
        ext::SUPPORTED_VERSIONS,
        ext::CERT_COMPRESSION,
        ext::PADDING,
    ]
}

/// 构建带 360 11.0 指纹的 SslConnector。
/// Chrome-like 但无 ALPS/ECH/delegated_credentials/record_size_limit。
fn qihoo_360_11_0_connector(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| io::Error::other(e.to_string()))?;

    builder
        .set_tls13_ciphers(BROWSER_TLS13_CIPHERS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder
        .set_cipher_list(QIHOO_360_11_0_CIPHER_LIST)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder
        .set_sigalgs_list(QIHOO_360_11_0_SIGALGS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_curves_list(QIHOO_360_11_0_CURVES).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_alpn_protos(QIHOO_360_11_0_ALPN).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_grease_enabled(true);
    builder.set_permute_extensions(true);
    builder
        .set_extension_permutation(&qihoo_360_11_0_ext_perm())
        .map_err(|e| io::Error::other(e.to_string()))?;
    // 360 无 record_size_limit / delegated_credentials / ECH / ALPS

    // 禁用内置 root 验证（xray 自行管理证书验证）
    enable_status_and_sct(&mut builder, true);
    builder.set_verify(btls::ssl::SslVerifyMode::NONE);
    install_session_cache_hook(&mut builder, session_key);
    install_keylog(&mut builder, keylog);

    Ok(builder.build())
}

// ============================================================
// QQ 11.1 指纹配置
// ============================================================

/// QQ 11.1 cipher suites（与 Chrome 133 相同但无 3DES）。
const QQ_11_1_CIPHER_LIST: &str = concat!(
    "TLS_AES_128_GCM_SHA256:",
    "TLS_AES_256_GCM_SHA384:",
    "TLS_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
    "TLS_RSA_WITH_AES_128_GCM_SHA256:",
    "TLS_RSA_WITH_AES_256_GCM_SHA384:",
    "TLS_RSA_WITH_AES_128_CBC_SHA:",
    "TLS_RSA_WITH_AES_256_CBC_SHA"
);

/// QQ 11.1 signature algorithms（与 Chrome 133 相同但无 SHA1）。
const QQ_11_1_SIGALGS: &str = concat!(
    "ecdsa_secp256r1_sha256:",
    "rsa_pss_rsae_sha256:",
    "rsa_pkcs1_sha256:",
    "ecdsa_secp384r1_sha384:",
    "rsa_pss_rsae_sha384:",
    "rsa_pkcs1_sha384:",
    "rsa_pss_rsae_sha512:",
    "rsa_pkcs1_sha512"
);

/// QQ 11.1 supported groups（X25519, P-256, P-384）。
const QQ_11_1_CURVES: &str = "X25519:P-256:P-384";

/// QQ 11.1 ALPN（h2, http/1.1）。
const QQ_11_1_ALPN: &[u8] = b"\x02h2\x08http/1.1";

/// QQ 11.1 key shares（仅 X25519）。
const QQ_11_1_KEY_SHARES: &[KeyShare] = &[KeyShare::X25519];

/// QQ 11.1 ALPS 协议 token（h2，旧码点）。
const QQ_11_1_ALPS: &[u8] = b"h2";

/// QQ 11.1 extension permutation 顺序（Go uTLS HelloQQ_11_1）：旧 ALPS + padding，
/// 无 ECH / RSL / DC。
fn qq_11_1_ext_perm() -> Vec<btls::ssl::ExtensionType> {
    vec![
        ext::SNI,
        ext::EXTENDED_MASTER_SECRET,
        ext::RENEGOTIATION_INFO,
        ext::SUPPORTED_GROUPS,
        ext::EC_POINT_FORMATS,
        ext::SESSION_TICKET,
        ext::ALPN,
        ext::STATUS_REQUEST,
        ext::SIGNATURE_ALGORITHMS,
        ext::CERTIFICATE_TIMESTAMP,
        ext::KEY_SHARE,
        ext::PSK_KEY_EXCHANGE_MODES,
        ext::SUPPORTED_VERSIONS,
        ext::CERT_COMPRESSION,
        ext::APPLICATION_SETTINGS_OLD,
        ext::PADDING,
    ]
}

/// 构建带 QQ 11.1 指纹的 SslConnector。
/// Chrome-like，有 ALPS，无 ECH/delegated_credentials/record_size_limit。
fn qq_11_1_connector(
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| io::Error::other(e.to_string()))?;

    builder
        .set_tls13_ciphers(BROWSER_TLS13_CIPHERS)
        .map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_cipher_list(QQ_11_1_CIPHER_LIST).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_sigalgs_list(QQ_11_1_SIGALGS).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_curves_list(QQ_11_1_CURVES).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_alpn_protos(QQ_11_1_ALPN).map_err(|e| io::Error::other(e.to_string()))?;
    builder.set_grease_enabled(true);
    builder.set_permute_extensions(true);
    builder
        .set_extension_permutation(&qq_11_1_ext_perm())
        .map_err(|e| io::Error::other(e.to_string()))?;
    // QQ 无 record_size_limit / delegated_credentials / ECH

    // 禁用内置 root 验证（xray 自行管理证书验证）
    enable_status_and_sct(&mut builder, true);
    builder.set_verify(btls::ssl::SslVerifyMode::NONE);
    install_session_cache_hook(&mut builder, session_key);
    install_keylog(&mut builder, keylog);

    Ok(builder.build())
}
/// btls 实际生效指纹裁决（票 daqq G8b：消灭「配 A 发 B」静默降级）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintResolution {
    /// btls 有该指纹的专属 ClientHello 模板（connector + key shares + ALPS）。
    Native,
    /// btls 无该指纹的模板：显式降级，实际发送 `effective` 模板的
    /// ClientHello。连接建立时 warn（含 configured/effective/支持清单），
    /// 本枚举即编程查询的诊断入口。
    Degraded {
        /// 实际生效（被降级到）的模板指纹。
        effective: Fingerprint,
    },
    /// btls 无模板且无降级映射：dial 硬错 `InvalidData`。
    Unsupported,
}

/// 查询配置指纹在 btls 侧实际生效的模板（诊断入口）。
///
/// **显式映射表**（票 daqq）：`Fingerprint` 每个变体必须在此处声明裁决
/// （Native / Degraded / Unsupported），并由 `fingerprint.rs` 的
/// `fingerprint_resolution_explicit_table` 测试以 exhaustive match 锁死；
/// 新增枚举变体时该测试编译失败，强制补表——禁止未声明的「配 A 发 B」分支。
///
/// btls 能力边界（依 `btls` rev ab7f522 公开 API 调研）：无内置指纹模板
/// （无 uTLS ClientHelloSpec 等价物），仅有逐字段定制原语（`set_cipher_list`/
/// `set_curves_list`/`set_sigalgs_list`/`set_extension_permutation`/
/// `set_grease_enabled`/ALPN/ALPS/key shares）。历史模板须逐字段参数表复刻，
/// 未复刻的一律显式降级或硬错，不再静默回落。
#[must_use]
pub fn effective_fingerprint(fp: &Fingerprint) -> FingerprintResolution {
    use Fingerprint::*;
    match fp {
        // 原生模板（9 组专属 ClientHello 配置，见本文件各 *_connector()）。
        Chrome | HelloChrome133
        | HelloChrome131
        | HelloChrome120
        | Firefox | HelloFirefox148
        | HelloFirefox120
        | Safari | HelloSafari26_3
        | HelloIos13 // Safari connector + iOS 13 专属 key shares/ALPS
        | Ios | HelloIos14
        | Edge | HelloEdge106
        | Qihoo360 | Hello360_11_0
        | Qq | HelloQq_11_1 => FingerprintResolution::Native,
        // btls 无 Chrome 155 模板：显式降级到最近的 Chrome 133 模板（保留
        // X25519MLKEM768 首序，REALITY 兼容）。
        HelloChrome155 => FingerprintResolution::Degraded { effective: HelloChrome133 },
        // 旧 Chrome 族 → Chrome 120（btls 最老 Chrome 实现）
        HelloChromeAuto
        | HelloChrome58
        | HelloChrome62
        | HelloChrome70
        | HelloChrome72
        | HelloChrome83
        | HelloChrome87
        | HelloChrome96
        | HelloChrome100
        | HelloChrome102
        | HelloChrome106Shuffle
        | HelloChrome100Psk
        | HelloChrome112PskShuf
        | HelloChrome114PaddingPskShuf
        | HelloChrome115Pq
        | HelloChrome115PqPsk
        | HelloChrome120Pq => FingerprintResolution::Degraded { effective: HelloChrome120 },
        // 旧 Firefox 族 → Firefox 120
        HelloFirefoxAuto
        | HelloFirefox55
        | HelloFirefox56
        | HelloFirefox63
        | HelloFirefox65
        | HelloFirefox99
        | HelloFirefox102
        | HelloFirefox105 => FingerprintResolution::Degraded { effective: HelloFirefox120 },
        // 旧 iOS/Safari 族 → iOS 13 配置
        HelloIosAuto
        | HelloIos11_1
        | HelloIos12_1
        | HelloSafari16_0
        | HelloSafariAuto => FingerprintResolution::Degraded { effective: HelloIos13 },
        // 旧 Edge 族 → Edge 106
        HelloEdge85 | HelloEdgeAuto => {
            FingerprintResolution::Degraded { effective: HelloEdge106 }
        },
        // 旧 360/QQ 族 → 现存实现
        Hello360Auto | Hello360_7_5 => {
            FingerprintResolution::Degraded { effective: Hello360_11_0 }
        },
        HelloQqAuto => FingerprintResolution::Degraded { effective: HelloQq_11_1 },
        // Android WebView ≈ Chrome
        Android | HelloAndroid11OkHttp => FingerprintResolution::Degraded { effective: Chrome },
        // Go stdlib 无 uTLS 指纹 → Chrome 120
        HelloGolang => FingerprintResolution::Degraded { effective: HelloChrome120 },
        // 随机化族：btls 无逐字段随机化能力（uTLS 的 cipher/扩展顺序洗牌无
        // 对应 API），诚实退化为静态 Chrome 133 并告警——不假装随机。
        Random
        | Randomized
        | HelloRandomized
        | HelloRandomizedAlpn
        | UniformRandom => FingerprintResolution::Degraded { effective: Chrome },
        // 无 ALPN 变体：同为 Chrome 133 静态降级；build 侧按配置名走
        // no-ALPN connector（ALPS 依赖 ALPN 协商，随之一并置空）。
        RandomizedNoAlpn | HelloRandomizedNoAlpn => {
            FingerprintResolution::Degraded { effective: Chrome }
        },
        // Go 端 `unsafe` 是 InsecureSkipVerify 占位，不是指纹。
        Unsafe => FingerprintResolution::Unsupported,
    }
}

/// 原生支持清单（降级 warn 文本与测试共用引用）。
const NATIVE_TEMPLATE_LIST: &str = "chrome firefox safari ios edge 360 qq \
     hellochrome_120/131/133 hellofirefox_120/148 helloios_13/14 \
     helloedge_106 hellosafari_26_3 hello360_11_0 helloqq_11_1";

/// 构造探针（票 bvvx0，仅测试面）：本线程 [`connector_for_fingerprint`] 的调用
/// 次数与累计耗时。用线程局部而非全局计数——探针测试跑 `#[tokio::test]` 默认的
/// current_thread 单线程运行时，一次拨号的构建全在本线程完成，因此计数精确且
/// 不会被并行测试污染。
#[cfg(test)]
pub(crate) mod build_probe {
    use std::cell::Cell;

    use skeleton::clock::{Clock, SystemClock};

    thread_local! {
        static CALLS: Cell<usize> = const { Cell::new(0) };
        static NANOS: Cell<u64> = const { Cell::new(0) };
    }

    /// 计时执行一次 connector 构建并计数。
    pub(crate) fn timed<T>(f: impl FnOnce() -> T) -> T {
        let t0 = SystemClock.now_instant();
        let out = f();
        let elapsed = SystemClock.now_instant().duration_since(t0);
        NANOS.with(|n| n.set(n.get() + elapsed.as_nanos() as u64));
        CALLS.with(|c| c.set(c.get() + 1));
        out
    }

    /// 取出并清零本线程自上次调用以来的 (构建次数, 累计纳秒)。
    pub(crate) fn take() -> (usize, u64) {
        (CALLS.with(|c| c.replace(0)), NANOS.with(|n| n.replace(0)))
    }
}

// ============================================================
// 指纹 connector 缓存（GH #213）
// ============================================================

/// 指纹 connector 缓存容量：一条 = 一个可共享的 `SSL_CTX`（含其 NST 回调）。
///
/// 键 = 配置指纹 + 本次 dial 的 session key（目标权威/SNI/有效 ALPN/指纹/策略
/// 摘要）——只有「同目标、同策略」的重复拨号（连接池补水、WS/XHTTP churn）才
/// 命中；不同目标/策略各自一条，会话 ticket 不会跨身份投递。
const CONNECTOR_CACHE_CAPACITY: usize = 64;

/// `SSL_CTX` 本身无过期概念；TTL 只是 LRU 僵尸回收口径（与 session cache 同 24h）。
const CONNECTOR_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// 进程级指纹 connector 缓存（GH #213）。
///
/// 改前每次拨号都重建 `SSL_CTX`（实测 ~78µs/debug 构建）且重建的密文套件/扩展
/// 模板逐字节相同。共享的只有不可变的 `SSL_CTX`；SNI、ALPN 覆盖、key shares、
/// ECH、session ticket 全部仍在 per-connection `Ssl` 上设置。
static CONNECTOR_CACHE: LazyLock<SyncTtlCache<String, Arc<FingerprintConfig>>> =
    LazyLock::new(|| {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        SyncTtlCache::new(clock, CONNECTOR_CACHE_CAPACITY)
    });

/// 根据指纹构建 btls 连接器（= 新建一个 `SSL_CTX`）。
///
/// 清单外指纹硬错 `InvalidData`（不再静默回退标准 rustls）。只想判「指纹是否
/// 被支持」时**不要**调本函数——用常数时间谓词 [`fingerprint_supported`]，
/// 否则每次判断白建一个 `SSL_CTX`。
///
/// 结果按「配置指纹 + session key」缓存（[`CONNECTOR_CACHE`]，GH #213）：同目标、
/// 同策略的重复拨号复用同一个不可变 `SSL_CTX`（`Arc` 共享，含其 NST 回调）；
/// 带 `keylog` 的拨号不缓存（sink 是逐 dial 身份，见函数内注释）。
///
/// `session_key`：本次 dial 的会话缓存身份（[`crate::tls_session_cache::session_key`]）；
/// `None` = 不装 NST 回调（REALITY 自管握手、从不查缓存）。
pub(crate) fn connector_for_fingerprint(
    fp: &Fingerprint,
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<Arc<FingerprintConfig>> {
    let effective = match effective_fingerprint(fp) {
        FingerprintResolution::Native => *fp,
        FingerprintResolution::Degraded { effective } => {
            // 大声降级（票 daqq）：「配 A 发 B」必须可观测——每连接 warn
            // 带配置指纹、实际生效模板与原生支持清单。
            tracing::warn!(
                target: "xray_tls::fingerprint",
                configured = ?fp,
                effective = ?effective,
                "fingerprint not implemented by btls: degraded ClientHello in use; native templates: {NATIVE_TEMPLATE_LIST}; see effective_fingerprint()"
            );
            effective
        },
        FingerprintResolution::Unsupported => {
            // 清单外指纹：硬错 InvalidData。配置了指纹说明用户在意 ClientHello
            // 伪装，静默回退标准 rustls 等于伪装失效（批3 裁决：显式失败）。
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "fingerprint {fp:?} not supported by btls; pick a supported fingerprint (silent rustls fallback removed)"
                ),
            ));
        },
    };

    // keylog sink 是逐 dial 新建的 `Arc<dyn Fn>`，装进 CTX 的回调会把它钉死；
    // 按指针做身份会在旧 Arc 释放后被复用（ABA）⇒ 带 keylog 的拨号不共享 CTX，
    // 每次新建；`masterKeyLog` 是排障路径，不在拨号热路径上。
    if keylog.is_some() {
        return build_connector(fp, &effective, keylog, session_key);
    }

    // session key 相同 = 目标权威/SNI/有效 ALPN/指纹/策略摘要全部相同 ⇒ 可共享
    // `SSL_CTX` 与其 NST 回调（回调闭包捕获的 key 与缓存键同一身份）。
    let key = format!("{fp:?}|{}", session_key.unwrap_or("-"));
    if let Some(cached) = CONNECTOR_CACHE.get(&key) {
        return Ok(cached);
    }
    let built = build_connector(fp, &effective, keylog, session_key)?;
    CONNECTOR_CACHE.insert(key, Arc::clone(&built), CONNECTOR_CACHE_TTL);
    Ok(built)
}

/// 真正构建 connector（缓存未命中的唯一路径；测试探针只在这里计数计时）。
fn build_connector(
    fp: &Fingerprint,
    effective: &Fingerprint,
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<Arc<FingerprintConfig>> {
    #[cfg(not(test))]
    let built = build_fingerprint_config(fp, effective, keylog, session_key);
    #[cfg(test)]
    let built = build_probe::timed(|| build_fingerprint_config(fp, effective, keylog, session_key));
    built.map(Arc::new)
}

/// 按实际生效模板构建 connector 配置（分支与 [`effective_fingerprint`] 的
/// Native/Degraded 目标一一对应）。
fn build_fingerprint_config(
    configured: &Fingerprint,
    effective: &Fingerprint,
    keylog: Option<&KeylogSink>,
    session_key: Option<&str>,
) -> io::Result<FingerprintConfig> {
    // random 族无 ALPN 变体：映射表统一到 Chrome，此处按配置名分流。
    let no_alpn =
        matches!(configured, Fingerprint::RandomizedNoAlpn | Fingerprint::HelloRandomizedNoAlpn);
    match effective {
        Fingerprint::Chrome | Fingerprint::HelloChrome133 => {
            let connector = if no_alpn {
                chrome_133_connector_no_alpn(keylog, session_key)
            } else {
                chrome_133_connector(keylog, session_key)
            };
            connector.map(|c| FingerprintConfig {
                connector: c,
                key_shares: CHROME_133_KEY_SHARES,
                alps: if no_alpn { b"" } else { CHROME_133_ALPS },
                alps_new_codepoint: true,
                ech_grease: true,
            })
        },
        Fingerprint::HelloChrome131 => {
            chrome_131_connector(keylog, session_key).map(|c| FingerprintConfig {
                connector: c,
                key_shares: CHROME_131_KEY_SHARES,
                alps: CHROME_131_ALPS,
                alps_new_codepoint: false,
                ech_grease: true,
            })
        },
        Fingerprint::HelloChrome120 => {
            chrome_120_connector(keylog, session_key).map(|c| FingerprintConfig {
                connector: c,
                key_shares: CHROME_120_KEY_SHARES,
                alps: CHROME_120_ALPS,
                alps_new_codepoint: false,
                ech_grease: true,
            })
        },
        Fingerprint::Firefox | Fingerprint::HelloFirefox148 => {
            firefox_148_connector(keylog, session_key).map(|c| FingerprintConfig {
                connector: c,
                key_shares: FIREFOX_148_KEY_SHARES,
                alps: FIREFOX_148_ALPS,
                alps_new_codepoint: false,
                ech_grease: true,
            })
        },
        Fingerprint::HelloFirefox120 => {
            firefox_120_connector(keylog, session_key).map(|c| FingerprintConfig {
                connector: c,
                key_shares: FIREFOX_120_KEY_SHARES,
                alps: FIREFOX_120_ALPS,
                alps_new_codepoint: false,
                ech_grease: true,
            })
        },
        Fingerprint::Safari | Fingerprint::HelloSafari26_3 => {
            safari_26_3_connector(keylog, session_key).map(|c| FingerprintConfig {
                connector: c,
                key_shares: SAFARI_26_3_KEY_SHARES,
                alps: SAFARI_26_3_ALPS,
                alps_new_codepoint: false,
                ech_grease: false,
            })
        },
        Fingerprint::HelloIos13 => {
            safari_26_3_connector(keylog, session_key).map(|c| FingerprintConfig {
                connector: c,
                key_shares: IOS_13_KEY_SHARES,
                alps: IOS_13_ALPS,
                alps_new_codepoint: false,
                ech_grease: false,
            })
        },
        Fingerprint::Ios | Fingerprint::HelloIos14 => safari_26_3_connector(keylog, session_key)
            .map(|c| FingerprintConfig {
                connector: c,
                key_shares: IOS_14_KEY_SHARES,
                alps: IOS_14_ALPS,
                alps_new_codepoint: false,
                ech_grease: false,
            }),
        Fingerprint::Edge | Fingerprint::HelloEdge106 => edge_106_connector(keylog, session_key)
            .map(|c| FingerprintConfig {
                connector: c,
                key_shares: EDGE_106_KEY_SHARES,
                alps: EDGE_106_ALPS,
                alps_new_codepoint: false,
                ech_grease: false,
            }),
        Fingerprint::Qihoo360 | Fingerprint::Hello360_11_0 => {
            qihoo_360_11_0_connector(keylog, session_key).map(|c| FingerprintConfig {
                connector: c,
                key_shares: QIHOO_360_11_0_KEY_SHARES,
                alps: QIHOO_360_11_0_ALPS,
                alps_new_codepoint: false,
                ech_grease: false,
            })
        },
        Fingerprint::Qq | Fingerprint::HelloQq_11_1 => {
            qq_11_1_connector(keylog, session_key).map(|c| FingerprintConfig {
                connector: c,
                key_shares: QQ_11_1_KEY_SHARES,
                alps: QQ_11_1_ALPS,
                alps_new_codepoint: false,
                ech_grease: false,
            })
        },
        // 穷尽性由 effective_fingerprint 保证（测试锁死），此处不可达；
        // 显式失败优于悄悄吞。
        other => unreachable!("unmapped effective fingerprint {other:?}"),
    }
}

/// `wire`（ALPN length-prefixed 列表）是否含协议 token `token`。
fn alpn_wire_contains(wire: &[u8], token: &[u8]) -> bool {
    let mut rest = wire;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len);
        if len == 0 || tail.len() < len {
            return false;
        }
        let (proto, next) = tail.split_at(len);
        if proto == token {
            return true;
        }
        rest = next;
    }
    false
}

/// 逐连接指纹参数（GH #748）：key shares、ALPN 覆盖、ALPS（token + 码点）、
/// 真实 ECH / ECH GREASE。`connect_with_alpn`、REALITY 路径与 wire 捕获测试
/// 共用此单点（REALITY 传 `None, None`）。
pub(crate) fn configure_connection_ssl(
    ssl: &mut btls::ssl::Ssl,
    fp_config: &FingerprintConfig,
    alpn_wire: Option<&[u8]>,
    ech_config_list: Option<&str>,
) -> io::Result<()> {
    use crate::ech::ApplyEch as _;

    ssl.set_client_key_shares(fp_config.key_shares).map_err(|e| io::Error::other(e.to_string()))?;
    // ALPN 覆盖（md5i ws/httpupgrade）：SSL_set_alpn_protos 覆盖连接器模板的 ALPN
    //（BoringSSL per-SSL 优先于 per-CTX）。
    if let Some(alpn) = alpn_wire {
        ssl.set_alpn_protos(alpn).map_err(|e| io::Error::other(e.to_string()))?;
    }
    // ALPS 跟随最终 ALPN：覆盖后不含 h2 就不再宣告 h2 ALPS（gh #748）。
    let h2_offered = match alpn_wire {
        Some(wire) => alpn_wire_contains(wire, b"h2"),
        None => !fp_config.alps.is_empty(),
    };
    if !fp_config.alps.is_empty() && h2_offered {
        // d88da9f：settings 提升为显式 Option——None = 仅宣告协议不带 settings
        //（与旧单参签名 wire 等价：ALPS 扩展宣告 h2、settings 空）。
        ssl.add_application_settings(fp_config.alps, None)
            .map_err(|e| io::Error::other(e.to_string()))?;
        ssl.set_alps_use_new_codepoint(fp_config.alps_new_codepoint);
    }
    // 真实 ECH 与 ECH GREASE 互斥：配置了真实 ECH 就不发 GREASE。
    if let Some(list) = ech_config_list {
        ssl.apply_ech(&[], list).map_err(|e| io::Error::other(e.to_string()))?;
    } else if fp_config.ech_grease {
        ssl.set_enable_ech_grease(true);
    }
    Ok(())
}

// ============================================================
// TLS 1.3 0-RTT (early data)：FFI + 客户端状态机
// ============================================================

// btls-sys bindings 未生成 early-data 符号（bindgen 清单缺），手动 extern "C"
// 声明——符号在 BoringSSL ssl.lib 内真实存在（ssl.h:4194-4230），链接期由
// btls-sys 的静态库解析（同 btls_reality.rs 的 REALITY patch 函数先例）。
unsafe extern "C" {
    fn SSL_set_early_data_enabled(ssl: *mut btls_sys::SSL, enabled: i32);
    fn SSL_in_early_data(ssl: *const btls_sys::SSL) -> i32;
    fn SSL_early_data_accepted(ssl: *const btls_sys::SSL) -> i32;
    fn SSL_reset_early_data_reject(ssl: *mut btls_sys::SSL);
}

/// `SSL_ERROR_EARLY_DATA_REJECTED`（ssl.h:458）——服务端拒绝 0-RTT 时
/// `SSL_get_error` 的返回值。
const SSL_ERROR_EARLY_DATA_REJECTED: i32 = 15;

/// 客户端 0-RTT 状态。per-connection 状态，无跨连接共享、无全局锁。
/// `Default`（=Off）供 `mem::take` 原子换出使用。
#[derive(Default)]
enum EarlyData {
    /// 无 0-RTT：未启用 / 无缓存 session / 已 accept / 已重发完成。
    #[default]
    Off,
    /// 握手停在 0-RTT 写窗（ClientHello 已发出，服务端 flight 未到）：
    /// 后续应用写走 early data，须缓存已写字节备拒收重发。
    Offering { written: Vec<u8> },
    /// 服务端拒绝（`SSL_ERROR_EARLY_DATA_REJECTED`，且已
    /// `SSL_reset_early_data_reject`）：补完握手后用普通 SSL_write 重发
    /// `pending[sent..]`，保证应用层数据零丢失、零重复。
    Replay { pending: Vec<u8>, sent: usize },
}

impl<S: Connection + Unpin> BtlsConn<S> {
    /// 取 BoringSSL `SSL*`（`stream` 持有，生命周期覆盖全部调用点）。
    fn ssl_ptr(&self) -> *mut btls_sys::SSL {
        self.stream.ssl().as_ptr()
    }

    /// SSL 是否仍在 0-RTT 写窗（握手停在 ClientHello 后）。
    fn in_early_data(&self) -> bool {
        // SAFETY: ssl 指针由 self.stream 持有且握手窗口内有效。
        unsafe { SSL_in_early_data(self.ssl_ptr()) == 1 }
    }

    /// 最近一次读/写报错是否 = 服务端拒绝 0-RTT（rwstate 保持该值直至 reset）。
    fn early_data_rejected(&self) -> bool {
        // SAFETY: ssl 指针由 self.stream 持有；ret_code 传 -1 读 rwstate。
        unsafe { btls_sys::SSL_get_error(self.ssl_ptr(), -1) == SSL_ERROR_EARLY_DATA_REJECTED }
    }

    /// 0-RTT 终态查询（验收/测试用）。`None` = 未提供 0-RTT（未启用/无缓存/
    /// session 不支持）；`Some(false)` = 提供了但被服务端拒绝；`Some(true)` =
    /// 被接受。
    #[must_use]
    pub fn early_data_accepted(&self) -> Option<bool> {
        match self.early {
            EarlyData::Off if self.offered_early_data => {
                // SAFETY: ssl 指针由 self.stream 持有。
                Some(unsafe { SSL_early_data_accepted(self.ssl_ptr()) == 1 })
            },
            EarlyData::Offering { .. } | EarlyData::Replay { .. } => None,
            EarlyData::Off => None,
        }
    }

    /// 协商出的 ALPN 应用协议（btls `SSL_get0_alpn_selected`）。
    /// 未提供 ALPN 或服务端未选择 → `None`（HTTP 出站据此分流 h1/h2，GH #629）。
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.stream.ssl().selected_alpn_protocol()
    }

    /// 进入拒绝重发路径：reset SSL 0-RTT 状态，把已写 early 字节转入待重发队列。
    fn begin_replay(&mut self) {
        let EarlyData::Offering { written } = std::mem::take(&mut self.early) else {
            return;
        };
        // SAFETY: 仅在 rwstate == SSL_ERROR_EARLY_DATA_REJECTED 时调用（ssl.h 契约）。
        unsafe { SSL_reset_early_data_reject(self.ssl_ptr()) };
        debug!(
            target: "xray_tls::btls",
            server_name = %self.server_name,
            bytes = written.len(),
            "early_data_status=REJECTED (0-RTT); replaying buffered request after handshake"
        );
        self.early = EarlyData::Replay { pending: written, sent: 0 };
    }

    /// 0-RTT 写窗自然关闭（读/写驱动握手完成）：报告 accept 结果并落终态。
    /// accept 时已写字节随 0-RTT 送达，无需重发；reject 不会走到这里
    /// （reject 以 error 形态报出，走 [`Self::begin_replay`]）。
    fn finish_offer(&mut self) {
        let EarlyData::Offering { written } = std::mem::take(&mut self.early) else {
            return;
        };
        // SAFETY: ssl 指针由 self.stream 持有且握手已完成。
        let accepted = unsafe { SSL_early_data_accepted(self.ssl_ptr()) == 1 };
        debug!(
            target: "xray_tls::btls",
            server_name = %self.server_name,
            bytes = written.len(),
            "early_data_status={}", if accepted { "ACCEPTED (0-RTT)" } else { "NOT_USED" }
        );
        self.early = EarlyData::Off;
    }

    /// Replay 阶段驱动：①补完被拒后的握手 ②普通写重发 pending 剩余字节。
    /// 任一步 Pending 即整体 Pending，状态自持、跨 poll 续跑。
    fn poll_drive_replay(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.stream.as_mut().poll_do_handshake(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                },
                Poll::Ready(Ok(())) => {},
            }
            let EarlyData::Replay { pending, sent } = &mut self.early else {
                return Poll::Ready(Ok(()));
            };
            match self.stream.as_mut().poll_write(cx, &pending[*sent..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => {
                    *sent += n;
                    if *sent == pending.len() {
                        debug!(
                            target: "xray_tls::btls",
                            server_name = %self.server_name,
                            bytes = pending.len(),
                            "early_data replay complete (1-RTT fallback)"
                        );
                        // 拒绝后握手以真实证书链完成：回接验证必须重跑
                        //（connect 时验证的是 session 预测链）。
                        if let Some(v) = self.verifier.as_deref() {
                            if let Err(e) =
                                verify_peer_certs(self.stream.ssl(), &self.server_name, v)
                            {
                                return Poll::Ready(Err(e));
                            }
                        }
                        self.early = EarlyData::Off;
                        return Poll::Ready(Ok(()));
                    }
                },
            }
        }
    }
}

// ============================================================
// BtlsConn 包装
// ============================================================

/// btls (BoringSSL) 后端 uTLS 连接。
///
/// 包装 `tokio_btls::SslStream<S>`，实现 xray-tls 的 ConnInterface。
pub struct BtlsConn<S> {
    stream: Pin<Box<TokioSslStream<S>>>,
    /// d88da9f 写缓冲义务：poll_write 成功后 poll_flush 曾 Pending（transport
    /// 背压，sealed 记录滞留 write_buf，但 waker 已注册到本任务）——隧道型
    /// 调用方此后只 poll_read，无人重试写 ⇒ 必须由本连接在后续 poll 中补驱动。
    flush_owed: bool,
    /// 用户期望的指纹。
    pub fingerprint: Fingerprint,
    /// 握手时指定的 server_name。
    server_name: String,
    /// 0-RTT (early data) 状态机（见 [`EarlyData`]）。
    early: EarlyData,
    /// connect 是否提供过 0-RTT（区分「未提供」与「提供后被拒」的终态查询）。
    offered_early_data: bool,
    /// 回接证书验证器：拒绝重发路径握手重跑后须对真实链重验。
    verifier: Option<Arc<dyn ServerCertVerifier>>,
}

/// Chrome 的 uTLS 握手超时（Go `UConn.HandshakeContext` 的 30s 常量；对齐
/// chromium `net/socket/tls_stream_attempt.h:36-37`）。外层协议/拨号超时更短时
/// 由外层先取消，不构成双重计时的行为冲突。
pub(crate) const UTLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// 驱动 btls 异步握手并施加超时；超时回 `TimedOut`（不静默降级）。
pub(crate) async fn handshake_with_timeout<S: Connection + Unpin>(
    stream: Pin<&mut TokioSslStream<S>>,
    timeout: std::time::Duration,
) -> io::Result<()> {
    match tokio::time::timeout(timeout, stream.connect()).await {
        Ok(result) => {
            result.map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e.to_string()))
        },
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "btls uTLS handshake timed out")),
    }
}

impl<S: Connection + Unpin> BtlsConn<S> {
    /// 创建 btls uTLS 连接（完成握手）。
    ///
    /// # 参数
    /// - `verifier`：rustls 服务端证书验证器。`Some(v)` 时握手成功后对 btls 拿到的 peer
    ///   证书链做**回接验证**（链 + 主机名，对齐 Go uTLS 非 `InsecureSkipVerify`
    ///   时的完整验证，tls.go `copyConfig`）；`None` = 跳过（`allowInsecure=true`
    ///   等价）。`allowInsecure`/pinned/vcn 语义由 调用方传入的 verifier
    ///   编码（`build_client_config` 产物直接取 `ClientConfig.verifier`）。REALITY
    ///   路径（`from_parts`）自管 HMAC， 不经此参数。
    pub async fn connect(
        stream: S,
        server_name: &str,
        fingerprint: Fingerprint,
        ech_config_list: Option<&str>,
        verifier: Option<Arc<dyn ServerCertVerifier>>,
    ) -> io::Result<Self> {
        Self::connect_with_alpn(
            stream,
            server_name,
            fingerprint,
            ech_config_list,
            verifier,
            // 遗留 5 参 API 不携带 tlsSettings ⇒ 策略摘要 0（与 utls 路径的
            // security_json 摘要互不相同 = 各自独立缓存，不跨策略复用）。
            0,
            None,
            false,
            // 遗留 5 参 API：保持历史行为（允许 session 复用）。
            true,
            // 遗留 5 参 API 不带 tlsSettings ⇒ 无 masterKeyLog。
            None,
        )
        .await
    }

    /// `connect` 的 ALPN 覆盖版（ws/httpupgrade 出站接线用，md5i）。
    ///
    /// 对应 Go `UConn.WebsocketHandshakeContext`（tls.go:98-133）：保持指纹模板
    /// 其余 ClientHello 形态，仅把 ALPN 扩展重写为 `alpn_wire`（openssl wire
    /// 格式，如 `b"\x08http/1.1"`）；`None` = 保持模板 ALPN（原行为）。
    ///
    /// `early_data`：TLS 1.3 0-RTT 总闸（幂等首写协议才开，如 ws upgrade GET）。
    /// 仅当此前 `SSL_set_session` 命中带 `max_early_data_size` 宣告的缓存
    /// session 时实际生效（BoringSSL 自门控：无缓存/不支持时该 flag 无效果，
    /// 行为与 0-RTT 关闭完全一致）。握手停在 0-RTT 写窗时返回的连接处于
    /// `EarlyData::Offering` 态——应用首写以 early data 发出，若服务端拒绝
    /// 则由 AsyncWrite/AsyncRead 内的重发路径兜底（数据零丢失）。
    ///
    /// `enable_session_resumption`：`tlsSettings.enableSessionResumption` 的
    /// 真实取值（bd 9anht：此前此处写死 `parse_enable_session_resumption(None)`
    /// ⇒ 配置键在主路径上恒失效）。false = 本次拨号不投递缓存 session
    /// （ClientHello 无 `pre_shared_key`）。**Go 基线从不 resume**（uTLS
    /// `copyConfig` 不搬 `ClientSessionCache`，握手恒 full）——要与 Go 的
    /// ClientHello 形态一致，配置显式写 `enableSessionResumption: false`。
    ///
    /// `policy_digest`：本次 dial 信任/验证策略摘要
    /// （`crate::tls_session_cache::policy_digest`，GH #208）。与目标权威 + SNI +
    /// 有效 ALPN + 指纹一起构成 session cache 键——不同 pin/根/客户端证书策略
    /// 的会话互不可见。无策略信息的旧调用方传 `0`。
    ///
    /// `keylog`：`tlsSettings.masterKeyLog` 打开的 NSS key log 写入器（bd 4w092 c：
    /// 装到本次 `SSL_CTX` 的 keylog 回调；`None` = 不写）。
    #[allow(clippy::too_many_arguments)] // 与 Go utls.Config 字段组对称，参数集不拆结构体（热路径零分配）
    pub async fn connect_with_alpn(
        stream: S,
        server_name: &str,
        fingerprint: Fingerprint,
        ech_config_list: Option<&str>,
        verifier: Option<Arc<dyn ServerCertVerifier>>,
        policy_digest: u64,
        alpn_wire: Option<&[u8]>,
        early_data: bool,
        enable_session_resumption: bool,
        keylog: Option<&KeylogSink>,
    ) -> io::Result<Self> {
        // 会话缓存键 = 真实目标权威 + SNI + ALPN + 指纹 + 策略摘要（GH #208）。
        // 端口/策略进入键 ⇒ 同 SNI 不同目的地的 ticket 不互相投递。对端地址
        // 不可知时用占位（只与同样不可知的共享）。
        let session_key = crate::tls_session_cache::session_key(
            stream.remote_addr().ok().flatten(),
            server_name,
            alpn_wire,
            fingerprint,
            policy_digest,
        );

        // 清单外指纹：透传 InvalidData 硬错（不静默降级）
        let fp_config = connector_for_fingerprint(&fingerprint, keylog, Some(&session_key))?;

        let mut cfg =
            fp_config.connector.configure().map_err(|e| io::Error::other(e.to_string()))?;
        cfg.set_verify_hostname(false);

        // 客户端 TLS session cache（B2，2026-10-19，bd 0kqj 修复）：SSL_CTX 按
        // 「指纹 + session key」缓存共享（GH #213），条目回收/重建后仍是新 CTX；
        // 本模块 cache 直接持有 BoringSSL ref-counted `SslSession` 跨 CTX 投递
        // （早前 to_der/from_der 序列化路径被 `not_resumable=true` 陷阱废——
        // BoringSSL `SSL_SESSION_to_bytes` 在 TLS 1.3 path 写「NOT RESUMABLE」
        // 占位符，无法还原 ticket）。`enableSessionResumption=false` 走 lookup
        // 早返（与 rustls 路径的 `Resumption::disabled()` 对齐）。
        let mut ssl = cfg.into_ssl(server_name).map_err(|e| io::Error::other(e.to_string()))?;
        let mut session_set = false;
        if let Some(session) =
            crate::tls_session_cache::lookup_for_resume(&session_key, enable_session_resumption)
        {
            // SAFETY: SslSession ref-counted，`session` 绑定到 if-let scope，离开前
            // BoringSSL 已 up-ref session，drop 在 scope 末尾释放。
            if unsafe { ssl.set_session(&session) }.is_ok() {
                session_set = true;
            } else {
                debug!(
                    target: "xray_tls::btls",
                    fingerprint = ?fingerprint,
                    server_name,
                    "btls uTLS: SSL_set_session 失败，将走 full handshake"
                );
            }
        }
        // 0-RTT 总闸：仅在缓存 session 命中时启用（无缓存时开 flag 也无 wire
        // 效果，但闸门语义保持「未命中=完全不提供 0-RTT」）。BoringSSL 仍会按
        // session 是否携带 max_early_data_size 宣告自门控：不支持的 session
        // 直接完整握手，与关闭 0-RTT 行为一致。
        let early_data_armed = early_data && session_set;
        let offered_early_data = early_data_armed;

        // per-connection 配置：key shares / ALPN / ALPS / ECH 按指纹不同
        configure_connection_ssl(&mut ssl, &fp_config, alpn_wire, ech_config_list)?;
        debug!(
            target: "xray_tls::btls",
            fingerprint = ?fingerprint,
            server_name,
            ech = ech_config_list.is_some(),
            "btls uTLS 握手开始"
        );
        let tls_stream =
            TokioSslStream::new(ssl, stream).map_err(|e| io::Error::other(e.to_string()))?;

        // 异步握手（tokio_btls SslStream::connect 需要 Pin<&mut Self>）
        let mut pinned = Box::pin(tls_stream);
        if early_data_armed {
            // SAFETY: SSL 指针由 pinned 流持有；握手未开始（connect 未调用），
            // 0-RTT flag 必须在首个握手字节前设置（ssl.h 契约）。
            unsafe { SSL_set_early_data_enabled(pinned.ssl().as_ptr(), 1) };
        }
        handshake_with_timeout(pinned.as_mut(), UTLS_HANDSHAKE_TIMEOUT).await?;

        // 0-RTT 写窗检测：缓存 session 带 max_early_data_size 宣告时，握手停在
        // ClientHello 后（handshake.cc:642 early_return），应用首写将以 early
        // data 发出。未停窗 = 完整握手已在 connect 内完成（原行为，零变化）。
        let mut early = EarlyData::Off;
        if unsafe { SSL_in_early_data(pinned.ssl().as_ptr()) == 1 } {
            debug!(
                target: "xray_tls::btls",
                fingerprint = ?fingerprint,
                server_name,
                "early_data offered (handshake paused in 0-RTT window)"
            );
            early = EarlyData::Offering { written: Vec::new() };
        }

        // 会话复用证据埋点（B2 验收 7）：握手成功后从 ssl 读 `session_reused`
        // （BoringSSL 内部 = `SSL_session_reused(ssl)`）。True = 本次握手走了
        // 1-RTT/0-RTT resumption；False = 1-RTT 完整握手（新 server / ticket 过期）。
        let reused = pinned.ssl().session_reused();
        debug!(
            target: "xray_tls::btls",
            fingerprint = ?fingerprint,
            server_name,
            session_reused = reused,
            "btls uTLS 握手完成"
        );

        // 回接验证：btls 全程 set_verify(NONE)（保 ClientHello 指纹不被
        // 验证回调影响），握手成功后用 rustls verifier 验 peer 链。
        if let Some(v) = verifier.as_deref() {
            verify_peer_certs(pinned.ssl(), server_name, v)?;
        }

        // session 回写不在此处：握手完成点 `SSL_get_session()` 是无 ticket 的
        // handshake session（`kNotResumable`，永不发 PSK）——写入已移至 connector
        // 的 `set_new_session_callback`（NST 到达时交付带票 session，见
        // [`install_session_cache_hook`]）。

        Ok(Self {
            stream: pinned,
            fingerprint,
            server_name: server_name.to_string(),
            early,
            offered_early_data,
            verifier,
            flush_owed: false,
        })
    }

    /// 从已握手 stream 组装（[`crate::btls_reality::connect_reality`] 用）。
    pub(crate) fn from_parts(
        stream: Pin<Box<TokioSslStream<S>>>,
        fingerprint: Fingerprint,
        server_name: &str,
    ) -> Self {
        Self {
            stream,
            fingerprint,
            server_name: server_name.to_string(),
            early: EarlyData::Off,
            offered_early_data: false,
            verifier: None,
            flush_owed: false,
        }
    }

    /// 写后排空 d88da9f 的 write_buf：transport 中途背压时 sealed 记录滞留
    /// write_buf，而隧道型调用方（dispatcher 桥）此后只 poll_read——滞留记录
    /// 再也不会被 retry ⇒ 丢唤醒挂死（stress_tests::duplex_btls_512k_bulk_stress
    /// 在新 pin 上的回归；旧 pin 每次 SSL_write 直写 transport 无此面）。
    /// 因此每次成功写都驱动一次 poll_flush；Pending 时字节已消费、不能回
    /// Pending（调用方重投整 buf 会重 seal 成双份），改为记下 `flush_owed`
    /// 义务，由 [`Self::poll_drive_flush`] 在后续 poll 中继续驱动。
    fn poll_write_flush_drain(
        &mut self,
        cx: &mut Context<'_>,
        write: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let n = match write {
            Poll::Ready(Ok(n)) => n,
            other => return other,
        };
        match self.stream.as_mut().poll_flush(cx) {
            Poll::Ready(res) => {
                self.flush_owed = false;
                Poll::Ready(res.map(|()| n))
            },
            Poll::Pending => {
                self.flush_owed = true;
                Poll::Ready(Ok(n))
            },
        }
    }

    /// 补驱动滞留的 write_buf 排空（`flush_owed` 置位时）。Pending 时 waker
    /// 已注册到 transport 写就绪，就绪后任务重 poll 时从这里继续。
    fn poll_drive_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.flush_owed {
            return Poll::Ready(Ok(()));
        }
        match self.stream.as_mut().poll_flush(cx) {
            Poll::Ready(res) => {
                self.flush_owed = false;
                Poll::Ready(res)
            },
            Poll::Pending => Poll::Pending,
        }
    }
}

/// btls 握手后证书回接验证：peer 链转 DER 喂给 rustls `ServerCertVerifier`。
///
/// 客户端侧 `peer_cert_chain()` 含叶子（btls 文档注），布局与 rustls
/// `verify_server_cert(end_entity, intermediates)` 一致。
fn verify_peer_certs(
    ssl: &SslRef,
    server_name: &str,
    verifier: &dyn ServerCertVerifier,
) -> io::Result<()> {
    let chain = ssl.peer_cert_chain().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "btls: server sent no certificate")
    })?;
    let mut ders: Vec<CertificateDer<'static>> = Vec::with_capacity(chain.len());
    for cert in chain.iter() {
        let der = cert.to_der().map_err(|e| io::Error::other(e.to_string()))?;
        ders.push(CertificateDer::from(der));
    }
    let Some((end_entity, intermediates)) = ders.split_first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "btls: empty peer certificate chain",
        ));
    };
    let name: ServerName<'static> = ServerName::try_from(server_name.to_string()).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("invalid server name: {e}"))
    })?;
    verifier
        .verify_server_cert(end_entity, intermediates, &name, &[], UnixTime::now())
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("btls certificate verification failed for {server_name}: {e}"),
            )
        })
        .map(|_| ())
}

/// 指纹是否被 btls 支持（REALITY u_client 路由与拨号前预检用）。
///
/// 常数时间谓词，**不构建 connector**（构建 = 新 `SSL_CTX`，~69µs）；清单外
/// 指纹为 `false`，调用方据此走各自的降级路径，u_client 主路径则直接硬错。
#[must_use]
pub fn fingerprint_supported(fp: &Fingerprint) -> bool {
    !matches!(effective_fingerprint(fp), FingerprintResolution::Unsupported)
}

impl<S: Connection + Unpin> AsyncRead for BtlsConn<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // 站点归因（票 4y9ns）：btls 读路径（record 解密 + 明文交付）。
        let _site = alloc_site::enter(alloc_site::TLS_READ);
        let this = &mut *self;
        // 写缓冲排空义务：机会式补驱动（opportunistic）。flush Pending 时
        // **不得**提前返回 Pending——那会把读叶子的注册也吃掉（滞留尾巴等
        // 写就绪、对端等读 ⇒ 交叉死锁）；读叶子本轮必须照常 poll，让已就绪
        // 的对端数据继续流动，义务留待下一轮（或写路径）再驱动。
        if let Poll::Ready(res) = this.poll_drive_flush(cx) {
            res?;
        }
        loop {
            // Replay 义务优先：先补握手 + 重发被拒字节，再谈读。
            if matches!(this.early, EarlyData::Replay { .. }) {
                std::task::ready!(this.poll_drive_replay(cx))?;
            }
            let EarlyData::Offering { .. } = this.early else {
                return this.stream.as_mut().poll_read(cx, buf);
            };
            // 0-RTT 写窗中的读 = 驱动握手完成（BoringSSL 语义，ssl.h:4204）。
            match this.stream.as_mut().poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if !this.in_early_data() {
                        this.finish_offer();
                    }
                    return Poll::Ready(Ok(()));
                },
                Poll::Ready(Err(e)) => {
                    if this.early_data_rejected() {
                        this.begin_replay();
                        continue;
                    }
                    return Poll::Ready(Err(e));
                },
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: Connection + Unpin> AsyncWrite for BtlsConn<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        // 站点归因（z02z8）：btls 逐写 record 封装分配（4y9ns 嫌疑面）。
        let _site = alloc_site::enter(alloc_site::TLS_WRITE);
        let this = &mut *self;
        loop {
            // Replay 义务优先：先补握手 + 重发被拒字节，再写本次数据。
            if matches!(this.early, EarlyData::Replay { .. }) {
                std::task::ready!(this.poll_drive_replay(cx))?;
            }
            let EarlyData::Offering { .. } = this.early else {
                let write = this.stream.as_mut().poll_write_vectored(cx, bufs);
                return this.poll_write_flush_drain(cx, write);
            };
            // 0-RTT 写窗中的写 = early data；缓存已接受字节备拒收重发。
            match this.stream.as_mut().poll_write_vectored(cx, bufs) {
                Poll::Ready(Ok(n)) => {
                    if let EarlyData::Offering { written } = &mut this.early {
                        let mut remaining = n;
                        for buf in bufs {
                            let take = remaining.min(buf.len());
                            written.extend_from_slice(&buf[..take]);
                            remaining -= take;
                            if remaining == 0 {
                                break;
                            }
                        }
                    }
                    // 写超 early data 上限时 BoringSSL 先完成握手再写
                    //（ssl.h:4166），此处顺带捕捉写窗关闭。
                    if !this.in_early_data() {
                        this.finish_offer();
                    }
                    return this.poll_write_flush_drain(cx, Poll::Ready(Ok(n)));
                },
                Poll::Ready(Err(e)) => {
                    if this.early_data_rejected() {
                        this.begin_replay();
                        continue;
                    }
                    return Poll::Ready(Err(e));
                },
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.as_ref().get_ref().is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Replay 中的 flush 先清重发义务（flush = 排空缓冲语义）。
        if matches!(self.early, EarlyData::Replay { .. }) {
            std::task::ready!(self.poll_drive_replay(cx))?;
        }
        let res = std::task::ready!(self.poll_drive_flush(cx));
        Poll::Ready(res)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 关闭前不清重发义务 = 丢数据；先补发再关。
        if matches!(self.early, EarlyData::Replay { .. }) {
            std::task::ready!(self.poll_drive_replay(cx))?;
        }
        std::task::ready!(self.poll_drive_flush(cx))?;
        // 排空 tokio-btls 写缓冲后直接半关底层传输（Go 881d5abd/Chrome：
        // `UConn.Close()` 直关 `NetConn()`，不发 close_notify；跳过 `SSL_shutdown`）。
        std::task::ready!(self.stream.as_mut().poll_flush(cx))?;
        self.stream.as_mut().get_pin_mut().poll_shutdown(cx)
    }
}

impl<S: Connection + Unpin> Connection for BtlsConn<S> {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn raw_tcp_clone(&self) -> Option<tokio::net::TcpStream> {
        // 穿透 BoringSSL 层克隆内层流的裸 TCP（共享 socket，vision splice 用）。
        // 内层继续沿 Connection 链穿透（TcpConnection / HelloRewriteStream / Box）。
        let stream: &TokioSslStream<S> = self.stream.as_ref().get_ref();
        stream.get_ref().raw_tcp_clone()
    }

    fn tls_readbuf_size(&self) -> usize {
        // bd lj5z6：给出「一 record 一 poll_read」所需的读窗口，由桥层
        // （`bridge_link_with_stream_full`）据此建读缓冲。缺省 0 = 池化 8KiB ⇒
        // 16KiB record 被劈成两次 poll，吞吐钉在 ≈8KiB/事件成本。见
        // [`TLS_RECORD_READBUF`] 的 BoringSSL 语义依据。
        TLS_RECORD_READBUF
    }
}

use crate::ConnInterface;

impl<S: Connection + Unpin> ConnInterface for BtlsConn<S> {
    fn handshake<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        // btls 握手在 connect() 中已完成
        Box::pin(async { Ok(()) })
    }

    fn verify_hostname<'a>(
        &'a self,
        _host: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        // btls 已在 cert verifier 中处理（或禁用验证时跳过）
        Box::pin(async { Ok(()) })
    }

    fn handshake_server_name<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = String> + Send + 'a>> {
        let name = self.server_name.clone();
        Box::pin(async move { name })
    }

    fn negotiated_protocol<'a>(&'a self) -> Pin<Box<dyn Future<Output = String> + Send + 'a>> {
        let proto = self
            .stream
            .ssl()
            .selected_alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).to_string())
            .unwrap_or_default();
        Box::pin(async move { proto })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing::{
        Event, Subscriber,
        span::{Attributes, Id, Record},
    };

    use super::*;
    use crate::fingerprint::get_fingerprint;

    /// 极简 warn 捕获 subscriber（票 daqq）：断言降级告警真实发出且携带
    /// configured/effective 字段（真实 tracing 事件，非 mock）。
    #[derive(Clone, Default)]
    struct WarnCapture(Arc<Mutex<Vec<String>>>);

    impl Subscriber for WarnCapture {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            meta.level() <= &tracing::Level::WARN
        }

        fn new_span(&self, _attrs: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            struct Fmt(String);
            impl tracing::field::Visit for Fmt {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0.push_str(&format!("{}={value} ", field.name()));
                }

                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.push_str(&format!("{}={value:?} ", field.name()));
                }
            }
            let mut v = Fmt(String::new());
            event.record(&mut v);
            self.0.lock().unwrap().push(v.0);
        }

        fn enter(&self, _span: &Id) {}

        fn exit(&self, _span: &Id) {}
    }

    /// 已知不支持的历史指纹（hellochrome_58）→ 显式降级 Chrome 120：
    /// warn 必须真实发出且含 configured/effective 两个字段。
    #[test]
    fn degraded_fingerprint_warns_with_configured_and_effective() {
        let capture = WarnCapture::default();
        tracing::subscriber::with_default(capture.clone(), || {
            let cfg = connector_for_fingerprint(&Fingerprint::HelloChrome58, None, None)
                .expect("degraded config builds");
            let _ = cfg;
        });
        let warns = capture.0.lock().unwrap();
        #[allow(clippy::print_stdout)] // e2e 取证输出（--nocapture 人眼核对）
        for w in warns.iter() {
            println!("[e2e] warn: {w}");
        }
        assert!(
            warns.iter().any(|w| {
                w.contains("configured=HelloChrome58")
                    && w.contains("effective=HelloChrome120")
                    && w.contains("not implemented by btls")
            }),
            "expected degradation warn, got: {warns:?}"
        );
    }

    /// random/randomized 族：btls 无真随机化能力 → 静态 Chrome 133 必须
    /// **明确告警**（修复前只有 debug!，RUST_LOG=warn 下完全不可见）。
    #[test]
    fn random_fingerprint_warns_fixed_degradation() {
        let capture = WarnCapture::default();
        tracing::subscriber::with_default(capture.clone(), || {
            let cfg = connector_for_fingerprint(&Fingerprint::Random, None, None)
                .expect("random degraded config builds");
            let _ = cfg;
        });
        let warns = capture.0.lock().unwrap();
        assert!(
            warns
                .iter()
                .any(|w| { w.contains("configured=Random") && w.contains("effective=Chrome") }),
            "expected random degradation warn, got: {warns:?}"
        );
    }

    /// randomizednoalpn：降级 Chrome 但走 no-ALPN connector（ALPS 置空），
    /// 且同样必须告警。
    #[test]
    fn randomized_no_alpn_degrades_with_warning() {
        let capture = WarnCapture::default();
        tracing::subscriber::with_default(capture.clone(), || {
            let cfg = connector_for_fingerprint(&Fingerprint::RandomizedNoAlpn, None, None)
                .expect("no-alpn degraded config builds");
            assert!(cfg.alps.is_empty(), "no-ALPN variant must have empty ALPS");
        });
        let warns = capture.0.lock().unwrap();
        assert!(
            warns.iter().any(|w| {
                w.contains("configured=RandomizedNoAlpn") && w.contains("effective=Chrome")
            }),
            "expected no-alpn degradation warn, got: {warns:?}"
        );
    }

    /// 原生指纹不得触发降级告警（告警只属于「配 A 发 B」）。
    #[test]
    fn native_fingerprint_emits_no_warning() {
        let capture = WarnCapture::default();
        tracing::subscriber::with_default(capture.clone(), || {
            let _ = connector_for_fingerprint(&Fingerprint::Chrome, None, None).expect("ok");
            let _ = connector_for_fingerprint(&Fingerprint::HelloIos13, None, None).expect("ok");
        });
        assert!(capture.0.lock().unwrap().is_empty(), "native fingerprints must not warn");
    }

    /// 清单外指纹（unsafe）：硬错 InvalidData，文本含支持提示（原文保留）。
    #[test]
    fn unsupported_fingerprint_hard_errors() {
        // FingerprintConfig 无 Debug（SslConnector 无 derive），用 match 解构。
        let err = match connector_for_fingerprint(&Fingerprint::Unsafe, None, None) {
            Ok(_) => panic!("out-of-list fingerprint must hard-error"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("not supported by btls"), "got: {err}");
    }

    /// ModernFingerprints 全池 + 补齐清单（android/randomized 家族/
    /// uniformrandom）必须 btls 可用，且 fingerprint_supported 同步。
    #[test]
    fn fingerprint_list_fully_supported_by_btls() {
        let mut names = vec![
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
            "randomizednoalpn",
            "uniformrandom",
            "hellofirefox_120",
            "hellofirefox_148",
            "hellochrome_120",
            "hellochrome_131",
            "hellochrome_133",
            "hellochrome_155",
            "helloios_13",
            "helloios_14",
            "helloedge_106",
            "hellosafari_26_3",
            "hello360_11_0",
            "helloqq_11_1",
        ];
        for name in names.drain(..) {
            let fp = get_fingerprint(name).unwrap_or_else(|e| panic!("{name}: {e}"));
            let r = connector_for_fingerprint(&fp, None, None);
            assert!(r.is_ok(), "{name} ({fp:?}) must build a connector: {:?}", r.err());
            assert!(super::fingerprint_supported(&fp), "{name} must be supported");
        }
    }

    /// 清单外指纹（unsafe/hellochrome_58 等旧变体之外的占位）——这里以
    /// `Unsafe` 为样本——必须 InvalidData 硬错（不再静默回退标准 rustls）。
    #[test]
    fn unsupported_fingerprint_fails_hard_with_invalid_data() {
        let fp = get_fingerprint("unsafe").expect("unsafe must resolve");
        let err = match connector_for_fingerprint(&fp, None, None) {
            Ok(_) => panic!("out-of-list fingerprint must fail"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "got: {err}");
        assert!(!super::fingerprint_supported(&fp));
    }

    /// 无 ALPN 变体产出的 connector 不带 ALPN 扩展底座（alps 置空跳过）。
    #[test]
    fn randomized_no_alpn_skips_alps() {
        let fp = Fingerprint::RandomizedNoAlpn;
        let cfg = connector_for_fingerprint(&fp, None, None).expect("Ok");
        assert!(cfg.alps.is_empty());
        // 有 ALPN 变体对照：Chrome 133 携带 h2 ALPS
        let with = connector_for_fingerprint(&Fingerprint::Chrome, None, None).expect("Ok");
        assert!(!with.alps.is_empty());
    }

    /// Go `UConn.HandshakeContext` 30s 握手超时：对端 accept 后黑洞（不回
    /// ServerHello）时按注入短超时以 `TimedOut` 结束，不永久挂起。
    #[tokio::test]
    async fn handshake_timeout_fires_on_blackhole_peer() {
        use xray_transport::connection::TcpConnection;

        assert_eq!(UTLS_HANDSHAKE_TIMEOUT, std::time::Duration::from_secs(30));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fp_config = connector_for_fingerprint(&Fingerprint::Chrome, None, None).unwrap();
        let mut cfg = fp_config.connector.configure().unwrap();
        cfg.set_verify_hostname(false);
        let mut ssl = cfg.into_ssl("handshake-timeout.test").unwrap();
        configure_connection_ssl(&mut ssl, &fp_config, None, None).unwrap();
        let tcp = TcpConnection::new(tokio::net::TcpStream::connect(addr).await.unwrap());
        let mut stream = Box::pin(TokioSslStream::new(ssl, tcp).unwrap());

        let err = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handshake_with_timeout(stream.as_mut(), std::time::Duration::from_millis(100)),
        )
        .await
        .expect("short handshake timeout must fire before outer guard")
        .expect_err("blackhole peer must not complete handshake");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "got: {err}");
        drop(listener);
    }

    /// Go 881d5abd/Chrome：uTLS 关闭直接半关底层传输、不发 close_notify。
    ///
    /// 记录客户端 wire 写：`flush` 后的关闭只应触发底层 shutdown，不得再产生
    /// 任何 TLS record（旧实现走 `SSL_shutdown` 会追加 close_notify 记录）。
    #[tokio::test]
    async fn shutdown_flushes_without_close_notify() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use xray_transport::connection::DuplexConnection;

        struct RecordingConn<S> {
            inner: S,
            written: Arc<Mutex<Vec<u8>>>,
            shutdowns: Arc<AtomicUsize>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for RecordingConn<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for RecordingConn<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                match Pin::new(&mut self.inner).poll_write(cx, buf) {
                    Poll::Ready(Ok(n)) => {
                        self.written.lock().unwrap().extend_from_slice(&buf[..n]);
                        Poll::Ready(Ok(n))
                    },
                    other => other,
                }
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                self.shutdowns.fetch_add(1, Ordering::SeqCst);
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        impl<S: Connection + Unpin> Connection for RecordingConn<S> {
            fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
                self.inner.remote_addr()
            }

            fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
                self.inner.local_addr()
            }
        }

        const SNI: &str = "close-notify-suppressed-reserved.test";
        let params = rcgen::CertificateParams::new(vec![SNI.to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let written = Arc::new(Mutex::new(Vec::new()));
        let shutdowns = Arc::new(AtomicUsize::new(0));

        let server = async move {
            let mut tls = crate::btls_server::accept(server_io, &cert_der, &key_der).await?;
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await?;
            tls.write_all(&buf).await?;
            tls.flush().await?;
            // 保持会话直到客户端关闭，避免服务端提前释放影响客户端收尾。
            let _ = tls.read(&mut [0u8; 1]).await;
            Ok::<_, io::Error>(())
        };
        let client = async {
            let stream = RecordingConn {
                inner: DuplexConnection::new(client_io),
                written: Arc::clone(&written),
                shutdowns: Arc::clone(&shutdowns),
            };
            let mut conn = BtlsConn::connect(stream, SNI, Fingerprint::Chrome, None, None)
                .await
                .expect("btls handshake");
            conn.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            conn.flush().await.unwrap();
            let before = written.lock().unwrap().len();
            conn.shutdown().await.unwrap();
            let after = written.lock().unwrap().len();
            assert_eq!(
                after, before,
                "关闭不得追加任何 TLS record（旧 SSL_shutdown 会发 close_notify）"
            );
            assert_eq!(shutdowns.load(Ordering::SeqCst), 1, "关闭必须落到裸传输 poll_shutdown");
        };

        let (server_res, ()) = tokio::join!(server, client);
        server_res.expect("btls echo server");
    }

    /// TLS 1.3 0-RTT 三相回环：①首连 full handshake（无 0-RTT）②warm cache
    /// 重连 → early data 被接受且服务端收到的字节与客户端写出一致 ③对无 0-RTT
    /// 服务端重连（同 SNI，PSK 解不开）→ REJECTED → reset+重发 → 数据完整。
    /// 覆盖 AsyncWrite/AsyncRead 状态机的 offer/accept/reject/replay 全路径。
    #[tokio::test]
    async fn early_data_accept_reject_replay_roundtrip() {
        use std::sync::Arc as StdArc;

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use xray_transport::connection::TcpConnection;

        // 进程级 session cache（tls_session_cache::CACHE）key = 连接身份
        // （目标权威 + SNI + ALPN + 指纹 + 策略摘要，GH #208）。本测试三连
        // 拨同一 listener 地址 ⇒ 同一 key，后写覆盖；其它测试的 listener 端口
        // 不同 ⇒ 键不同，NST 回调不再互相污染。SNI 仍取独占值作双保险。
        const SNI: &str = "early-data-roundtrip-reserved.test";

        let timeout = tokio::time::Duration::from_secs(60);
        tokio::time::timeout(timeout, async {
            // 服务端 A：0-RTT 开（stateful + 64K）；服务端 B：缺省（无状态 ticketer）。
            // 证书显式给（bd mwvwd F2 后缺证书不再自签 → 握手必失败）。
            let (cert_pem, key_pem) =
                crate::certificate::generate_self_signed_cert(&[SNI]).expect("self-signed cert");
            let cfg_ed = crate::server_config::build_server_config(
                "tls",
                Some(&serde_json::json!({
                    "allowEarlyData": true,
                    "cert": cert_pem,
                    "key": key_pem,
                })),
            )
            .unwrap()
            .unwrap();
            let cfg_plain = crate::server_config::build_server_config(
                "tls",
                Some(&serde_json::json!({"cert": cert_pem, "key": key_pem})),
            )
            .unwrap()
            .unwrap();
            let acceptor_ed = StdArc::new(tokio_rustls::TlsAcceptor::from(cfg_ed));
            let acceptor_plain = StdArc::new(tokio_rustls::TlsAcceptor::from(cfg_plain));

            let lsn = StdArc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
            let addr = lsn.local_addr().unwrap();

            // 服务端任务：accept 一条连接 → 排空 early data → 回写 HELLO → 读一段。
            type Acceptor = StdArc<tokio_rustls::TlsAcceptor>;
            async fn serve(
                lsn: StdArc<tokio::net::TcpListener>,
                acc: Acceptor,
            ) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
                let (tcp, _) = lsn.accept().await?;
                let mut tls = acc.accept(tcp).await?;
                let mut early = Vec::new();
                if let Some(mut ed) = tls.get_mut().1.early_data() {
                    use std::io::Read as _;
                    let _ = ed.read_to_end(&mut early);
                }
                let mut tls = tls;
                tls.write_all(b"HELLO").await?;
                let mut buf = [0u8; 64];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                Ok((early, buf[..n].to_vec()))
            }

            // ① 首连（无缓存）→ full handshake，不得提供 0-RTT。
            #[allow(clippy::disallowed_methods, reason = "测试：serve 任务（首连 full handshake）")]
            let s1 = tokio::spawn(serve(lsn.clone(), acceptor_ed.clone()));
            let tcp1 = TcpConnection::new(tokio::net::TcpStream::connect(addr).await.unwrap());
            let mut c1 = BtlsConn::connect_with_alpn(
                tcp1,
                SNI,
                Fingerprint::Chrome,
                None,
                None,
                // policy digest：测试不区分信任策略
                0,
                None,
                true,
                true,
                None,
            )
            .await
            .unwrap();
            assert_eq!(c1.early_data_accepted(), None, "首连无缓存：不应有 0-RTT 终态");
            c1.write_all(b"PING1").await.unwrap();
            let mut buf = [0u8; 5];
            c1.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"HELLO");
            drop(c1);
            let (early1, got1) = s1.await.unwrap().unwrap();
            assert!(early1.is_empty(), "首连不应有 early data: {early1:?}");
            assert_eq!(&got1, b"PING1");

            // ② warm cache 重连（0-RTT 服务端）→ 停窗 → 首写 early data → ACCEPTED。
            #[allow(clippy::disallowed_methods, reason = "测试：serve 任务（warm cache 0-RTT）")]
            let s2 = tokio::spawn(serve(lsn.clone(), acceptor_ed.clone()));
            let tcp2 = TcpConnection::new(tokio::net::TcpStream::connect(addr).await.unwrap());
            let mut c2 = BtlsConn::connect_with_alpn(
                tcp2,
                SNI,
                Fingerprint::Chrome,
                None,
                None,
                // policy digest：测试不区分信任策略
                0,
                None,
                true,
                true,
                None,
            )
            .await
            .unwrap();
            c2.write_all(b"PING2").await.unwrap();
            let mut buf = [0u8; 5];
            c2.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"HELLO");
            assert_eq!(c2.early_data_accepted(), Some(true), "warm cache + 0-RTT 服务端必须接受");
            drop(c2);
            let (early2, got2) = s2.await.unwrap().unwrap();
            assert_eq!(early2, b"PING2", "服务端收到的 early 字节须与客户端首写一致");
            assert!(got2.is_empty(), "accept 场景无重发：后续流不应再有数据");

            // ③ 同 SNI 拨无 0-RTT 服务端 → PSK 解不开 → REJECTED → 重发保数据。
            #[allow(clippy::disallowed_methods, reason = "测试：serve 任务（无 0-RTT 对端）")]
            let s3 = tokio::spawn(serve(lsn, acceptor_plain));
            let tcp3 = TcpConnection::new(tokio::net::TcpStream::connect(addr).await.unwrap());
            let mut c3 = BtlsConn::connect_with_alpn(
                tcp3,
                SNI,
                Fingerprint::Chrome,
                None,
                None,
                // policy digest：测试不区分信任策略
                0,
                None,
                true,
                true,
                None,
            )
            .await
            .unwrap();
            c3.write_all(b"PING3").await.unwrap();
            let mut buf = [0u8; 5];
            c3.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"HELLO");
            assert_eq!(c3.early_data_accepted(), Some(false), "被拒后终态必须是 Some(false)");
            drop(c3);
            let (early3, got3) = s3.await.unwrap().unwrap();
            assert!(early3.is_empty(), "拒绝方不应收到 early data: {early3:?}");
            assert_eq!(&got3, b"PING3", "重发后数据必须完整送达（禁止丢数据）");
        })
        .await
        .expect("early-data roundtrip timed out");
    }

    /// C-05 实测（2026-11-04 PM 追加）：`connector_for_fingerprint` 的单次成本。
    /// GH #213 后 warmup 即填满缓存 ⇒ 本探针量到的是缓存命中成本；冷构建成本
    /// 见 `connector_cache_cold_vs_warm_bench`。
    /// 复现：`cargo test --release -p xray-tls --lib probe_connector -- --nocapture`。
    #[allow(clippy::disallowed_macros, reason = "测量探针：输出耗时中位数供人工判读")]
    fn probe_connector_percentiles(fp: Fingerprint, name: &str, n: usize) {
        use skeleton::clock::{Clock, SystemClock};

        for _ in 0..5 {
            drop(connector_for_fingerprint(&fp, None, None)); // warmup（含惰性初始化）
        }
        let mut samples = Vec::with_capacity(n);
        for _ in 0..n {
            let t0 = SystemClock.now_instant();
            drop(connector_for_fingerprint(&fp, None, None));
            samples.push(SystemClock.now_instant().duration_since(t0));
        }
        samples.sort_unstable();
        println!(
            "[PROBE] connector_for_fingerprint({name}) median={:?} p90={:?} (n={n})",
            samples[n / 2],
            samples[(n * 9) / 10],
        );
    }

    #[test]
    fn probe_connector_for_fingerprint_cost() {
        probe_connector_percentiles(Fingerprint::Chrome, "Chrome", 25);
        probe_connector_percentiles(Fingerprint::Firefox, "Firefox", 25);
    }

    /// 缓存形态下的每拨号成本对照：同一 connector 只 `configure()`（不重建
    /// SSL_CTX）——「缓存能省的量」= 构建中位数 − 本行中位数。
    #[test]
    #[allow(clippy::disallowed_macros, reason = "测量探针：输出耗时中位数供人工判读")]
    fn probe_connector_reuse_cost() {
        use skeleton::clock::{Clock, SystemClock};

        let cfg = connector_for_fingerprint(&Fingerprint::Chrome, None, None)
            .expect("build chrome connector");
        let n = 25;
        for _ in 0..5 {
            drop(cfg.connector.configure()); // warmup
        }
        let mut samples = Vec::with_capacity(n);
        for _ in 0..n {
            let t0 = SystemClock.now_instant();
            drop(cfg.connector.configure());
            samples.push(SystemClock.now_instant().duration_since(t0));
        }
        samples.sort_unstable();
        println!(
            "[PROBE] 复用已构造 connector（仅 configure()） median={:?} (n={n})",
            samples[n / 2]
        );
    }

    /// 拨号实际入口端到端：`u_client_with_alpn`（含 connector 构建 + SSL set +
    /// 完整握手 + ALPN 设置）。对照上面两行可拆出「握手」占比。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::disallowed_macros, reason = "测量探针：输出耗时中位数供人工判读")]
    async fn probe_u_client_with_alpn_cost() {
        use skeleton::clock::{Clock, SystemClock};
        use xray_transport::connection::Connection;

        use crate::btls_server::accept as btls_accept;

        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();
        let config = Arc::new(crate::utls::default_client_config());

        let n = 20;
        let mut samples = Vec::with_capacity(n);
        for _ in 0..n {
            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            let server_fut = btls_accept(server_io, &cert_der, &key_der);
            tokio::pin!(server_fut);
            let round = async {
                let t0 = SystemClock.now_instant();
                let conn = crate::utls::u_client_with_alpn(
                    Box::new(xray_transport::connection::DuplexConnection::new(client_io))
                        as Box<dyn Connection>,
                    "localhost",
                    Arc::clone(&config),
                    Fingerprint::Chrome,
                    None,
                    // 自签证书：allowInsecure=true ⇒ 回接验证器 = None（生产默认是
                    // webpki 全验，此处只为测 connector+握手成本）。
                    Some(&serde_json::json!({"allowInsecure": true})),
                    None,
                )
                .await
                .expect("u_client_with_alpn");
                let elapsed = SystemClock.now_instant().duration_since(t0);
                drop(conn); // 释放连接 ⇒ 服务端 EOF 退出
                elapsed
            };
            let (elapsed, ()) = tokio::join!(round, async {
                let _ = server_fut.await;
            });
            samples.push(elapsed);
        }
        samples.sort_unstable();
        println!(
            "[PROBE] u_client_with_alpn(Chrome, 含完整握手) median={:?} p90={:?} (n={n})",
            samples[n / 2],
            samples[(n * 9) / 10],
        );
    }

    /// GH #213 验收：同一出站配置（同指纹 + 同目标/策略 session key）的重复拨号
    /// 只构建一次 `SSL_CTX`；后续拨号命中缓存（构建 0 次）。
    ///
    /// 复现：`cargo test --release -p xray-tls --lib dial_reuses -- --nocapture`。
    #[tokio::test]
    #[allow(clippy::disallowed_macros, reason = "测量探针：输出冷/热耗时供人工判读")]
    async fn dial_reuses_fingerprint_connector() {
        use xray_transport::connection::Connection;

        use crate::btls_server::accept as btls_accept;

        /// 唯一 SNI：session key 含 SNI ⇒ 本测试的缓存键与并行测试互不可见。
        const SNI: &str = "connector-reuse-probe.test";

        /// 一次真实拨号（自签 server + allowInsecure），返回本线程拨号窗口内的
        /// (SSL_CTX 构建次数, 累计构建耗时)。
        async fn dial(
            cert_der: &[u8],
            key_der: &[u8],
            config: &Arc<tokio_rustls::rustls::ClientConfig>,
        ) -> (usize, std::time::Duration) {
            let _ = build_probe::take(); // 清零：本拨号窗口起点
            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            let server_fut = btls_accept(server_io, cert_der, key_der);
            tokio::pin!(server_fut);
            let round = async {
                crate::utls::u_client_with_alpn(
                    Box::new(xray_transport::connection::DuplexConnection::new(client_io))
                        as Box<dyn Connection>,
                    SNI,
                    Arc::clone(config),
                    Fingerprint::Chrome,
                    None,
                    Some(&serde_json::json!({"allowInsecure": true})),
                    None,
                )
                .await
                .expect("u_client_with_alpn");
            };
            tokio::join!(round, async {
                let _ = server_fut.await;
            });
            let (calls, nanos) = build_probe::take();
            (calls, std::time::Duration::from_nanos(nanos))
        }

        let params = rcgen::CertificateParams::new(vec![SNI.to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();
        let config = Arc::new(crate::utls::default_client_config());

        let (cold_calls, cold_cost) = dial(&cert_der, &key_der, &config).await;
        assert_eq!(cold_calls, 1, "cold dial must build exactly one SSL_CTX");
        let mut warm_costs = Vec::new();
        for _ in 0..5 {
            let (calls, cost) = dial(&cert_der, &key_der, &config).await;
            assert_eq!(calls, 0, "warm dial must hit the connector cache");
            warm_costs.push(cost);
        }
        warm_costs.sort_unstable();
        println!(
            "[PROBE] GH #213 每拨号 SSL_CTX 构建: cold={cold_calls}次/{cold_cost:?} warm=0次/dial median={:?} (n=5)",
            warm_costs[warm_costs.len() / 2],
        );
    }

    /// GH #213 验收：缓存按「指纹 + session key」隔离；带 keylog 的拨号不共享 CTX。
    #[test]
    fn connector_cache_isolated_by_identity_and_keylog() {
        let key_a = "connector-cache-isolation-probe-a";
        let key_b = "connector-cache-isolation-probe-b";

        let _ = build_probe::take();
        drop(connector_for_fingerprint(&Fingerprint::Chrome, None, Some(key_a)).expect("build a"));
        drop(connector_for_fingerprint(&Fingerprint::Chrome, None, Some(key_a)).expect("hit a"));
        assert_eq!(build_probe::take().0, 1, "same identity must build once and then hit");

        drop(connector_for_fingerprint(&Fingerprint::Chrome, None, Some(key_b)).expect("build b"));
        assert_eq!(build_probe::take().0, 1, "different session key must not share a context");

        drop(
            connector_for_fingerprint(&Fingerprint::Firefox, None, Some(key_a)).expect("build fp"),
        );
        assert_eq!(build_probe::take().0, 1, "different fingerprint must not share a context");

        let sink: KeylogSink = Arc::new(|_: &str| {});
        drop(
            connector_for_fingerprint(&Fingerprint::Chrome, Some(&sink), Some(key_a))
                .expect("keylog 1"),
        );
        drop(
            connector_for_fingerprint(&Fingerprint::Chrome, Some(&sink), Some(key_a))
                .expect("keylog 2"),
        );
        assert_eq!(build_probe::take().0, 2, "keylog dials must not reuse a cached context");
    }

    /// GH #213 A/B：重复「context setup」的冷/热成本（不走握手）。冷 = 每次新身份
    /// 强制重建（等价改前每拨号一次），热 = 同身份命中缓存。交错多轮取中位。
    ///
    /// `#[ignore]`：测量探针（缓存满 64 条会逐出并行测试的条目），手动跑：
    /// `cargo test -p xray-tls --lib connector_cache_cold_vs_warm_bench -- --ignored --nocapture`。
    #[test]
    #[ignore = "GH #213 A/B 基准，手动 --ignored 运行"]
    #[allow(clippy::disallowed_macros, reason = "测量探针：输出冷/热耗时供人工判读")]
    fn connector_cache_cold_vs_warm_bench() {
        use skeleton::clock::{Clock, SystemClock};

        const N: usize = 20;
        let t0 = SystemClock.now_instant();
        let _ = connector_for_fingerprint(&Fingerprint::Chrome, None, Some("bench-cold-single"))
            .unwrap();
        let cold_once = SystemClock.now_instant().duration_since(t0);

        for round in 0..3 {
            // 热：先填缓存再测命中（同 round 的冷插入不会逐出刚填的条目）。
            let warm_key = format!("bench-warm-{round}");
            let _ = connector_for_fingerprint(&Fingerprint::Chrome, None, Some(&warm_key)).unwrap();
            let mut warm = Vec::with_capacity(N);
            for _ in 0..N {
                let t0 = SystemClock.now_instant();
                let _ =
                    connector_for_fingerprint(&Fingerprint::Chrome, None, Some(&warm_key)).unwrap();
                warm.push(SystemClock.now_instant().duration_since(t0));
            }
            let mut cold = Vec::with_capacity(N);
            for i in 0..N {
                // 冷：每次新 session key（缓存必 miss，等价改前每拨号重建）。
                let key = format!("bench-cold-{round}-{i}");
                let t0 = SystemClock.now_instant();
                let _ = connector_for_fingerprint(&Fingerprint::Chrome, None, Some(&key)).unwrap();
                cold.push(SystemClock.now_instant().duration_since(t0));
            }
            cold.sort_unstable();
            warm.sort_unstable();
            println!(
                "[AB] round {round}: cold unique-key median={:?} / warm cache-hit median={:?} / single cold build={cold_once:?} (n={N})",
                cold[N / 2],
                warm[N / 2],
            );
        }
    }

    /// GH #748：命名常量必须等于 IANA / BoringSSL 注册 wire ID（防 fork 定义漂移）。
    #[test]
    fn extension_type_constants_match_wire_ids() {
        use btls::ssl::ExtensionType as E;
        let table: &[(E, u16, &str)] = &[
            (ext::SNI, 0x0000, "server_name"),
            (ext::STATUS_REQUEST, 0x0005, "status_request"),
            (ext::SUPPORTED_GROUPS, 0x000a, "supported_groups"),
            (ext::EC_POINT_FORMATS, 0x000b, "ec_point_formats"),
            (ext::SIGNATURE_ALGORITHMS, 0x000d, "signature_algorithms"),
            (ext::ALPN, 0x0010, "alpn"),
            (ext::CERTIFICATE_TIMESTAMP, 0x0012, "signed_certificate_timestamp"),
            (ext::PADDING, 0x0015, "padding"),
            (ext::EXTENDED_MASTER_SECRET, 0x0017, "extended_master_secret"),
            (ext::CERT_COMPRESSION, 0x001b, "compress_certificate"),
            (ext::RECORD_SIZE_LIMIT, 0x001c, "record_size_limit"),
            (ext::DELEGATED_CREDENTIAL, 0x0022, "delegated_credentials"),
            (ext::SESSION_TICKET, 0x0023, "session_ticket"),
            (E::PRE_SHARED_KEY, 0x0029, "pre_shared_key"),
            (E::EARLY_DATA, 0x002a, "early_data"),
            (ext::SUPPORTED_VERSIONS, 0x002b, "supported_versions"),
            (ext::PSK_KEY_EXCHANGE_MODES, 0x002d, "psk_key_exchange_modes"),
            (ext::KEY_SHARE, 0x0033, "key_share"),
            (ext::APPLICATION_SETTINGS_OLD, 0x4469, "application_settings_old"),
            (ext::APPLICATION_SETTINGS, 0x44cd, "application_settings"),
            (ext::CHANNEL_ID, 0x7550, "channel_id"),
            (ext::ENCRYPTED_CLIENT_HELLO, 0xfe0d, "encrypted_client_hello"),
            (ext::RENEGOTIATION_INFO, 0xff01, "renegotiation_info"),
        ];
        for &(got, wire, name) in table {
            assert_eq!(got, E::from(wire), "{name} must be wire 0x{wire:04x}");
        }
    }

    /// GH #748：每个 profile 的扩展规格与 pinned Go uTLS
    /// （a13c59ffe98b）ClientHelloSpec 逐项一致（ID + 顺序）。GREASE 槽由
    /// BoringSSL 自动注入，不列入规格向量；Chrome 的 wire 顺序是洗牌（见
    /// `chrome_ext_spec`），此向量是未洗牌规格序。
    #[test]
    fn profile_extension_specs_match_go_spec() {
        use btls::ssl::ExtensionType as E;

        let chrome133 = vec![
            ext::SNI,
            ext::EXTENDED_MASTER_SECRET,
            ext::RENEGOTIATION_INFO,
            ext::SUPPORTED_GROUPS,
            ext::EC_POINT_FORMATS,
            ext::SESSION_TICKET,
            ext::ALPN,
            ext::STATUS_REQUEST,
            ext::SIGNATURE_ALGORITHMS,
            ext::CERTIFICATE_TIMESTAMP,
            ext::KEY_SHARE,
            ext::PSK_KEY_EXCHANGE_MODES,
            ext::SUPPORTED_VERSIONS,
            ext::CERT_COMPRESSION,
            ext::APPLICATION_SETTINGS,
            ext::ENCRYPTED_CLIENT_HELLO,
        ];
        let chrome131 = vec![
            ext::SNI,
            ext::EXTENDED_MASTER_SECRET,
            ext::RENEGOTIATION_INFO,
            ext::SUPPORTED_GROUPS,
            ext::EC_POINT_FORMATS,
            ext::SESSION_TICKET,
            ext::ALPN,
            ext::STATUS_REQUEST,
            ext::SIGNATURE_ALGORITHMS,
            ext::CERTIFICATE_TIMESTAMP,
            ext::KEY_SHARE,
            ext::PSK_KEY_EXCHANGE_MODES,
            ext::SUPPORTED_VERSIONS,
            ext::CERT_COMPRESSION,
            ext::APPLICATION_SETTINGS_OLD,
            ext::ENCRYPTED_CLIENT_HELLO,
        ];
        let mut chrome120 = chrome131.clone();
        chrome120.push(ext::PADDING);
        let firefox148 = vec![
            ext::SNI,
            ext::EXTENDED_MASTER_SECRET,
            ext::RENEGOTIATION_INFO,
            ext::SUPPORTED_GROUPS,
            ext::EC_POINT_FORMATS,
            ext::ALPN,
            ext::STATUS_REQUEST,
            ext::DELEGATED_CREDENTIAL,
            ext::CERTIFICATE_TIMESTAMP,
            ext::KEY_SHARE,
            ext::SUPPORTED_VERSIONS,
            ext::SIGNATURE_ALGORITHMS,
            ext::RECORD_SIZE_LIMIT,
            ext::CERT_COMPRESSION,
            ext::ENCRYPTED_CLIENT_HELLO,
        ];
        let firefox120 = vec![
            ext::SNI,
            ext::EXTENDED_MASTER_SECRET,
            ext::RENEGOTIATION_INFO,
            ext::SUPPORTED_GROUPS,
            ext::EC_POINT_FORMATS,
            ext::SESSION_TICKET,
            ext::ALPN,
            ext::STATUS_REQUEST,
            ext::DELEGATED_CREDENTIAL,
            ext::KEY_SHARE,
            ext::SUPPORTED_VERSIONS,
            ext::SIGNATURE_ALGORITHMS,
            ext::PSK_KEY_EXCHANGE_MODES,
            ext::RECORD_SIZE_LIMIT,
            ext::ENCRYPTED_CLIENT_HELLO,
        ];
        let safari = vec![
            ext::SNI,
            ext::EXTENDED_MASTER_SECRET,
            ext::RENEGOTIATION_INFO,
            ext::SUPPORTED_GROUPS,
            ext::EC_POINT_FORMATS,
            ext::ALPN,
            ext::STATUS_REQUEST,
            ext::SIGNATURE_ALGORITHMS,
            ext::CERTIFICATE_TIMESTAMP,
            ext::KEY_SHARE,
            ext::PSK_KEY_EXCHANGE_MODES,
            ext::SUPPORTED_VERSIONS,
            ext::CERT_COMPRESSION,
        ];
        let edge106 = vec![
            ext::SNI,
            ext::EXTENDED_MASTER_SECRET,
            ext::RENEGOTIATION_INFO,
            ext::SUPPORTED_GROUPS,
            ext::EC_POINT_FORMATS,
            ext::SESSION_TICKET,
            ext::ALPN,
            ext::STATUS_REQUEST,
            ext::SIGNATURE_ALGORITHMS,
            ext::CERTIFICATE_TIMESTAMP,
            ext::KEY_SHARE,
            ext::PSK_KEY_EXCHANGE_MODES,
            ext::SUPPORTED_VERSIONS,
            ext::CERT_COMPRESSION,
            ext::APPLICATION_SETTINGS_OLD,
            ext::PADDING,
        ];
        let qihoo360 = vec![
            ext::SNI,
            ext::EXTENDED_MASTER_SECRET,
            ext::RENEGOTIATION_INFO,
            ext::SUPPORTED_GROUPS,
            ext::EC_POINT_FORMATS,
            ext::SESSION_TICKET,
            ext::ALPN,
            ext::STATUS_REQUEST,
            ext::SIGNATURE_ALGORITHMS,
            ext::CERTIFICATE_TIMESTAMP,
            ext::CHANNEL_ID,
            ext::KEY_SHARE,
            ext::PSK_KEY_EXCHANGE_MODES,
            ext::SUPPORTED_VERSIONS,
            ext::CERT_COMPRESSION,
            ext::PADDING,
        ];
        let qq = edge106.clone();

        let profiles: &[(&str, Vec<E>, Vec<E>)] = &[
            ("chrome133", chrome_133_ext_spec(), chrome133),
            ("chrome131", chrome_131_ext_spec(), chrome131),
            ("chrome120", chrome_120_ext_spec(), chrome120),
            ("firefox148", firefox_148_ext_perm(), firefox148),
            ("firefox120", firefox_120_ext_perm(), firefox120),
            ("safari26_3", safari_26_3_ext_perm(), safari),
            ("edge106", edge_106_ext_perm(), edge106),
            ("360_11_0", qihoo_360_11_0_ext_perm(), qihoo360),
            ("qq11_1", qq_11_1_ext_perm(), qq),
        ];
        let bogus =
            [E::from(0x0038), E::from(0x0039), E::from(0x003a), E::from(0x0044), E::from(0x001d)];
        for (name, got, want) in profiles {
            assert_eq!(got, want, "{name}: extension spec must match pinned Go uTLS order");
            let mut seen = std::collections::HashSet::new();
            for id in got {
                assert!(seen.insert(*id), "{name}: duplicate extension id in array");
                assert!(!bogus.contains(id), "{name}: legacy bogus id in array: {id:?}");
            }
        }
    }

    /// ALPN length-prefixed 列表解析：h2 存在性判定。
    #[test]
    fn alpn_wire_contains_h2() {
        assert!(alpn_wire_contains(b"\x02h2\x08http/1.1", b"h2"));
        assert!(!alpn_wire_contains(b"\x08http/1.1", b"h2"));
        assert!(!alpn_wire_contains(b"", b"h2"));
        assert!(!alpn_wire_contains(b"\x05h2", b"h2"), "truncated token must not match");
    }

    struct CapturedClientHello {
        cipher_suites: Vec<u16>,
        extensions: Vec<(u16, Vec<u8>)>,
    }

    impl CapturedClientHello {
        fn ids(&self) -> Vec<u16> {
            self.extensions.iter().map(|(id, _)| *id).collect()
        }

        fn ext(&self, id: u16) -> Option<&[u8]> {
            self.extensions.iter().find(|(i, _)| *i == id).map(|(_, p)| p.as_slice())
        }
    }

    fn parse_client_hello(record: &[u8]) -> CapturedClientHello {
        assert_eq!(record[0], 0x16, "TLS handshake record");
        let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let body = &record[5..5 + rec_len];
        assert_eq!(body[0], 0x01, "ClientHello handshake type");
        let hs_len = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | body[3] as usize;
        let ch = &body[4..4 + hs_len];
        let mut p = 2 + 32; // legacy_version + random
        let sid_len = ch[p] as usize;
        p += 1 + sid_len;
        let cs_len = u16::from_be_bytes([ch[p], ch[p + 1]]) as usize;
        p += 2;
        let cipher_suites =
            ch[p..p + cs_len].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        p += cs_len;
        let comp_len = ch[p] as usize;
        p += 1 + comp_len;
        let ext_len = u16::from_be_bytes([ch[p], ch[p + 1]]) as usize;
        p += 2;
        let mut exts = &ch[p..p + ext_len];
        let mut extensions = Vec::new();
        while exts.len() >= 4 {
            let id = u16::from_be_bytes([exts[0], exts[1]]);
            let len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
            extensions.push((id, exts[4..4 + len].to_vec()));
            exts = &exts[4 + len..];
        }
        assert!(exts.is_empty(), "extension block must parse cleanly");
        CapturedClientHello { cipher_suites, extensions }
    }

    fn is_grease_id(id: u16) -> bool {
        (id & 0x0f0f) == 0x0a0a && (id >> 8) == (id & 0xff)
    }

    fn parse_u16_prefixed(payload: &[u8]) -> Vec<u16> {
        let len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        payload[2..2 + len].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
    }

    fn parse_supported_versions(payload: &[u8]) -> Vec<u16> {
        let len = payload[0] as usize;
        payload[1..1 + len].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
    }

    fn parse_key_share_groups(payload: &[u8]) -> Vec<u16> {
        let total = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        let mut rest = &payload[2..2 + total];
        let mut out = Vec::new();
        while rest.len() >= 4 {
            out.push(u16::from_be_bytes([rest[0], rest[1]]));
            let klen = u16::from_be_bytes([rest[2], rest[3]]) as usize;
            rest = &rest[4 + klen..];
        }
        out
    }

    /// 抓一条真实 ClientHello 首记录（服务端读完即关，握手必败属预期；捕获的
    /// ClientHello 是完整 TLS record）。
    #[allow(
        clippy::disallowed_methods,
        reason = "测试：loopback 抓包 reader 任务，只读一条 ClientHello 记录并随测试函数结束"
    )]
    async fn capture_with_ssl(ssl: btls::ssl::Ssl) -> Vec<u8> {
        use tokio::io::AsyncReadExt as _;

        let lsn = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = lsn.local_addr().expect("addr");
        let reader = tokio::spawn(async move {
            let (mut sock, _) = lsn.accept().await.expect("accept");
            let mut record = vec![0u8; 5];
            sock.read_exact(&mut record).await.expect("read record header");
            let len = u16::from_be_bytes([record[3], record[4]]) as usize;
            record.resize(5 + len, 0);
            sock.read_exact(&mut record[5..]).await.expect("read record body");
            record
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let stream = xray_transport::connection::TcpConnection::new(tcp);
        let mut pinned = Box::pin(TokioSslStream::new(ssl, stream).expect("tls stream"));
        let _ = pinned.as_mut().connect().await;
        reader.await.expect("capture task")
    }

    async fn capture_client_hello(
        fp: Fingerprint,
        tag: &str,
        alpn_wire: Option<&[u8]>,
    ) -> CapturedClientHello {
        let fp_config = connector_for_fingerprint(&fp, None, Some(tag)).expect("connector");
        let mut cfg = fp_config.connector.configure().expect("configure");
        cfg.set_verify_hostname(false);
        let mut ssl = cfg.into_ssl("wire-capture.test").expect("ssl");
        configure_connection_ssl(&mut ssl, &fp_config, alpn_wire, None).expect("per-conn ssl");
        parse_client_hello(&capture_with_ssl(ssl).await)
    }

    /// 去掉尾部的 BoringSSL F5 自动 padding（仅 Firefox120 可能触发，残余项）。
    fn strip_trailing_padding(mut ids: Vec<u16>) -> Vec<u16> {
        while ids.last() == Some(&0x0015) {
            ids.pop();
        }
        ids
    }

    /// GH #748 主证据：显式序 profile 的 wire 扩展序与 Go uTLS 规格一致（仅
    /// pinned btls 无法发射的 fake DC/RSL/FakeChannelID/证书压缩缺席）；Chrome
    /// 洗牌序只断言集合、无旧错 ID、ALPS 新码点与 ECH GREASE。
    #[tokio::test]
    async fn client_hello_wire_extension_ids_match_profiles() {
        // Firefox 148：显式序，无 generic GREASE / session_ticket / padding，含 ECH GREASE。
        let ff = capture_client_hello(Fingerprint::HelloFirefox148, "wire-ff148", None).await;
        let ff_ids = ff.ids();
        assert_eq!(
            ff_ids,
            vec![
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x0012, 0x0033, 0x002b,
                0x000d, 0xfe0d,
            ],
            "Firefox148 emitted extension order (fake DC/RSL/compression not enabled by pinned btls)"
        );
        assert!(
            !ff_ids.iter().any(|id| is_grease_id(*id)),
            "Firefox148 must not emit generic GREASE"
        );

        // Firefox 120：独立显式序（session_ticket + PSK modes；无 SCT；无 generic GREASE）。
        let ff120 = capture_client_hello(Fingerprint::HelloFirefox120, "wire-ff120", None).await;
        let ff120_ids = strip_trailing_padding(ff120.ids());
        assert_eq!(
            ff120_ids,
            vec![
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x0033, 0x002b,
                0x000d, 0x002d, 0xfe0d,
            ],
            "Firefox120 emitted extension order (no SCT, no fake DC/RSL, no generic GREASE)"
        );

        // Safari 26.3：generic GREASE 首尾 + 独立显式序（无 ALPS/RSL/DC/session_ticket/ECH）。
        let safari = capture_client_hello(Fingerprint::HelloSafari26_3, "wire-safari", None).await;
        let safari_ids = safari.ids();
        assert!(is_grease_id(safari_ids[0]), "Safari first ext is empty GREASE");
        assert!(is_grease_id(*safari_ids.last().unwrap()), "Safari last ext is non-empty GREASE");
        assert_eq!(
            &safari_ids[1..safari_ids.len() - 1],
            &[
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033,
                0x002d, 0x002b,
            ],
            "Safari emitted explicit order"
        );
        assert!(!safari_ids.contains(&0xfe0d), "Safari must not emit ECH GREASE");

        // Edge 106 / QQ 11.1：旧 ALPS 0x4469 + generic GREASE + padding，无 ECH。
        for (fp, tag) in
            [(Fingerprint::HelloEdge106, "wire-edge"), (Fingerprint::HelloQq_11_1, "wire-qq")]
        {
            let ch = capture_client_hello(fp, tag, None).await;
            let ids = ch.ids();
            assert!(is_grease_id(ids[0]), "{fp:?} first ext is empty GREASE");
            assert!(ids.contains(&0x4469), "{fp:?} must emit old ALPS 0x4469: {ids:?}");
            assert!(!ids.contains(&0x44cd), "{fp:?} must not emit new ALPS codepoint");
            assert!(!ids.contains(&0xfe0d), "{fp:?} must not emit ECH GREASE");
            let core: Vec<u16> =
                ids.iter().copied().filter(|id| !is_grease_id(*id) && *id != 0x0015).collect();
            assert_eq!(
                core,
                vec![
                    0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012,
                    0x0033, 0x002d, 0x002b, 0x4469,
                ],
                "{fp:?} emitted explicit order"
            );
        }

        // 360 11.0：generic GREASE + padding，无 ALPS/ECH；FakeChannelID 仅阵列占位。
        let q360 = capture_client_hello(Fingerprint::Hello360_11_0, "wire-360", None).await;
        let q360_ids = q360.ids();
        assert!(is_grease_id(q360_ids[0]), "360 first ext is empty GREASE");
        assert!(
            !q360_ids.contains(&0x7550),
            "FakeChannelID is advertise-only residual (not emitted)"
        );
        assert!(!q360_ids.contains(&0x4469) && !q360_ids.contains(&0x44cd));
        assert!(!q360_ids.contains(&0xfe0d));
        let core: Vec<u16> =
            q360_ids.iter().copied().filter(|id| !is_grease_id(*id) && *id != 0x0015).collect();
        assert_eq!(
            core,
            vec![
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012,
                0x0033, 0x002d, 0x002b,
            ],
            "360 emitted explicit order"
        );

        // Chrome 133：洗牌序，断言集合/无旧错 ID/ALPS 新码点 payload = raw h2/ECH GREASE。
        let c133 = capture_client_hello(Fingerprint::HelloChrome133, "wire-c133", None).await;
        let c133_ids = c133.ids();
        for bogus in [0x0038u16, 0x0039, 0x003a, 0x0044, 0x001c, 0x0022] {
            assert!(
                !c133_ids.contains(&bogus),
                "Chrome133 emitted legacy/bogus id 0x{bogus:04x}: {c133_ids:?}"
            );
        }
        let alps = c133.ext(0x44cd).expect("Chrome133 new ALPS 0x44cd");
        assert_eq!(alps, &[0x00, 0x03, 0x02, b'h', b'2'], "ALPS protocol token must be raw \"h2\"");
        assert!(c133_ids.contains(&0xfe0d), "Chrome133 must emit ECH GREASE 0xfe0d");
        assert_eq!(c133_ids.iter().filter(|id| **id == 0x44cd).count(), 1, "ALPS exactly once");
    }

    /// GH #748：ALPS 码点与 ALPN 派生矩阵——Chrome133 新码点 0x44cd；Chrome131/
    /// 120/Edge/QQ 旧码点 0x4469；Firefox/Safari/360 无 ALPS；最终 ALPN 无 h2
    /// 则删 ALPS，含 h2 则保留。
    #[tokio::test]
    async fn alps_codepoint_and_alpn_derivation() {
        const ALPS_H2_PAYLOAD: &[u8] = &[0x00, 0x03, 0x02, b'h', b'2'];

        let new_alps = [(Fingerprint::HelloChrome133, "wire-alps-c133")];
        let old_alps = [
            (Fingerprint::HelloChrome131, "wire-alps-c131"),
            (Fingerprint::HelloChrome120, "wire-alps-c120"),
            (Fingerprint::HelloEdge106, "wire-alps-edge"),
            (Fingerprint::HelloQq_11_1, "wire-alps-qq"),
        ];
        let no_alps = [
            (Fingerprint::HelloFirefox148, "wire-alps-ff148"),
            (Fingerprint::HelloFirefox120, "wire-alps-ff120"),
            (Fingerprint::HelloSafari26_3, "wire-alps-safari"),
            (Fingerprint::Hello360_11_0, "wire-alps-360"),
        ];

        for (fp, tag) in new_alps {
            let ch = capture_client_hello(fp, tag, None).await;
            assert_eq!(ch.ext(0x44cd), Some(ALPS_H2_PAYLOAD), "{fp:?} new ALPS payload");
            assert!(ch.ext(0x4469).is_none(), "{fp:?} must not use old ALPS codepoint");
        }
        for (fp, tag) in old_alps {
            let ch = capture_client_hello(fp, tag, None).await;
            assert_eq!(ch.ext(0x4469), Some(ALPS_H2_PAYLOAD), "{fp:?} old ALPS payload");
            assert!(ch.ext(0x44cd).is_none(), "{fp:?} must not use new ALPS codepoint");
        }
        for (fp, tag) in no_alps {
            let ch = capture_client_hello(fp, tag, None).await;
            assert!(
                ch.ext(0x4469).is_none() && ch.ext(0x44cd).is_none(),
                "{fp:?} must have no ALPS"
            );
        }

        // ALPN 覆盖派生：h2-only / h2+http1.1 保留 ALPS；http1.1-only 删除。
        let h2_only =
            capture_client_hello(Fingerprint::HelloChrome133, "wire-alpn-h2", Some(b"\x02h2"))
                .await;
        assert_eq!(h2_only.ext(0x44cd), Some(ALPS_H2_PAYLOAD), "h2-only keeps ALPS");
        let h2_and_h1 = capture_client_hello(
            Fingerprint::HelloChrome133,
            "wire-alpn-h2h1",
            Some(b"\x02h2\x08http/1.1"),
        )
        .await;
        assert_eq!(h2_and_h1.ext(0x44cd), Some(ALPS_H2_PAYLOAD), "h2+http/1.1 keeps ALPS");
        let h1_only = capture_client_hello(
            Fingerprint::HelloChrome133,
            "wire-alpn-h1",
            Some(b"\x08http/1.1"),
        )
        .await;
        assert!(h1_only.ext(0x44cd).is_none(), "http/1.1-only drops ALPS");
        let c131_h1 = capture_client_hello(
            Fingerprint::HelloChrome131,
            "wire-alpn-h1-c131",
            Some(b"\x08http/1.1"),
        )
        .await;
        assert!(c131_h1.ext(0x4469).is_none(), "old-codepoint profile drops ALPS without h2");
    }

    /// GH #748：GREASE 开关矩阵——generic GREASE 影响 cipher/group/key_share/
    /// supported_versions/两枚 GREASE 扩展；ECH GREASE 是独立开关（0xfe0d）。
    #[tokio::test]
    async fn grease_switch_matrix() {
        let cases = [
            (Fingerprint::HelloChrome133, "wire-grease-c133", true, true),
            (Fingerprint::HelloChrome131, "wire-grease-c131", true, true),
            (Fingerprint::HelloChrome120, "wire-grease-c120", true, true),
            (Fingerprint::HelloFirefox148, "wire-grease-ff148", false, true),
            (Fingerprint::HelloFirefox120, "wire-grease-ff120", false, true),
            (Fingerprint::HelloSafari26_3, "wire-grease-safari", true, false),
            (Fingerprint::HelloEdge106, "wire-grease-edge", true, false),
            (Fingerprint::Hello360_11_0, "wire-grease-360", true, false),
            (Fingerprint::HelloQq_11_1, "wire-grease-qq", true, false),
        ];
        for (fp, tag, generic, ech_grease) in cases {
            let ch = capture_client_hello(fp, tag, None).await;
            let ids = ch.ids();

            let has_grease_cipher = ch.cipher_suites.iter().any(|id| is_grease_id(*id));
            let grease_ext_count = ids.iter().filter(|id| is_grease_id(**id)).count();
            let groups = parse_u16_prefixed(ch.ext(0x000a).expect("supported_groups"));
            let has_grease_group = groups.iter().any(|id| is_grease_id(*id));
            let versions = parse_supported_versions(ch.ext(0x002b).expect("supported_versions"));
            let has_grease_version = versions.iter().any(|id| is_grease_id(*id));
            let key_shares = parse_key_share_groups(ch.ext(0x0033).expect("key_share"));
            let has_grease_key_share = key_shares.iter().any(|id| is_grease_id(*id));

            assert_eq!(has_grease_cipher, generic, "{fp:?} GREASE cipher suite");
            assert_eq!(has_grease_group, generic, "{fp:?} GREASE supported_group");
            assert_eq!(has_grease_version, generic, "{fp:?} GREASE supported_version");
            assert_eq!(has_grease_key_share, generic, "{fp:?} GREASE key_share");
            assert_eq!(grease_ext_count, if generic { 2 } else { 0 }, "{fp:?} GREASE ext slots");
            assert_eq!(ids.contains(&0xfe0d), ech_grease, "{fp:?} ECH GREASE 0xfe0d");
        }
    }

    /// GH #748：supported_groups 逐 profile 向量（含 Firefox FFDHE2048/3072、
    /// Edge106 去 MLKEM768、Chrome120 无 PQ）。
    #[tokio::test]
    async fn profile_supported_groups_match_go_spec() {
        let cases: &[(Fingerprint, &str, &[u16])] = &[
            (Fingerprint::HelloChrome133, "wire-groups-c133", &[0x11ec, 0x001d, 0x0017, 0x0018]),
            (Fingerprint::HelloChrome131, "wire-groups-c131", &[0x11ec, 0x001d, 0x0017, 0x0018]),
            (Fingerprint::HelloChrome120, "wire-groups-c120", &[0x001d, 0x0017, 0x0018]),
            (
                Fingerprint::HelloFirefox148,
                "wire-groups-ff148",
                &[0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101],
            ),
            (
                Fingerprint::HelloFirefox120,
                "wire-groups-ff120",
                &[0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101],
            ),
            (
                Fingerprint::HelloSafari26_3,
                "wire-groups-safari",
                &[0x11ec, 0x001d, 0x0017, 0x0018, 0x0019],
            ),
            (Fingerprint::HelloEdge106, "wire-groups-edge", &[0x001d, 0x0017, 0x0018]),
            (Fingerprint::Hello360_11_0, "wire-groups-360", &[0x001d, 0x0017, 0x0018]),
            (Fingerprint::HelloQq_11_1, "wire-groups-qq", &[0x001d, 0x0017, 0x0018]),
        ];
        for &(fp, tag, expected) in cases {
            let ch = capture_client_hello(fp, tag, None).await;
            let groups: Vec<u16> = parse_u16_prefixed(ch.ext(0x000a).expect("supported_groups"))
                .into_iter()
                .filter(|id| !is_grease_id(*id))
                .collect();
            assert_eq!(groups.as_slice(), expected, "{fp:?} supported_groups");
        }
    }

    /// GH #748：set_tls13_ciphers 的偏好序直达 ClientHello——用与 BoringSSL
    /// 硬件默认序（AES 硬件 128/256/ChaCha；无硬件 ChaCha/128/256）都不同的
    /// [AES256, ChaCha, AES128] 验证，并断言各 profile 保持 BROWSER_TLS13_CIPHERS
    /// 的 [AES128, AES256, ChaCha] 序。
    #[tokio::test]
    async fn tls13_cipher_order_preserved() {
        let mut builder = SslConnector::builder(SslMethod::tls()).expect("builder");
        builder
            .set_tls13_ciphers(&[
                btls::ssl::Tls13Cipher::AES_256_GCM_SHA384,
                btls::ssl::Tls13Cipher::CHACHA20_POLY1305_SHA256,
                btls::ssl::Tls13Cipher::AES_128_GCM_SHA256,
            ])
            .unwrap();
        builder
            .set_cipher_list(
                "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:\
                 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            )
            .unwrap();
        builder.set_verify(btls::ssl::SslVerifyMode::NONE);
        let connector = builder.build();
        let mut cfg = connector.configure().unwrap();
        cfg.set_verify_hostname(false);
        let ssl = cfg.into_ssl("cipher-order.test").unwrap();
        let ch = parse_client_hello(&capture_with_ssl(ssl).await);
        let tls13: Vec<u16> =
            ch.cipher_suites.iter().copied().filter(|id| (0x1301..=0x1303).contains(id)).collect();
        assert_eq!(
            tls13,
            vec![0x1302, 0x1303, 0x1301],
            "set_tls13_ciphers must keep configured [AES256, ChaCha, AES128] order"
        );

        let profiles = [
            (Fingerprint::HelloChrome133, "wire-cipher-c133"),
            (Fingerprint::HelloChrome131, "wire-cipher-c131"),
            (Fingerprint::HelloChrome120, "wire-cipher-c120"),
            (Fingerprint::HelloFirefox148, "wire-cipher-ff148"),
            (Fingerprint::HelloFirefox120, "wire-cipher-ff120"),
            (Fingerprint::HelloSafari26_3, "wire-cipher-safari"),
            (Fingerprint::HelloEdge106, "wire-cipher-edge"),
            (Fingerprint::Hello360_11_0, "wire-cipher-360"),
            (Fingerprint::HelloQq_11_1, "wire-cipher-qq"),
        ];
        for (fp, tag) in profiles {
            let ch = capture_client_hello(fp, tag, None).await;
            let tls13: Vec<u16> = ch
                .cipher_suites
                .iter()
                .copied()
                .filter(|id| (0x1301..=0x1303).contains(id))
                .collect();
            assert_eq!(
                tls13,
                vec![0x1301, 0x1302, 0x1303],
                "{fp:?} must keep cipher-string TLS1.3 prefix order (AES128, AES256, ChaCha)"
            );
        }
    }

    /// GH #748：Chrome 族全洗策略——Chrome133 多次抓包：GREASE 首尾固定、扩展
    /// 无重复且集合恒定、非 GREASE 扩展顺序必须变化（证明不是静态前缀钉死）。
    #[tokio::test]
    async fn chrome_extension_order_is_shuffled_not_pinned() {
        let required = [
            0x0000u16, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012,
            0x0033, 0x002d, 0x002b, 0x44cd, 0xfe0d,
        ];
        let mut observed = std::collections::HashSet::new();
        for _ in 0..12 {
            let ch =
                capture_client_hello(Fingerprint::HelloChrome133, "wire-shuffle-c133", None).await;
            let ids = ch.ids();
            assert!(is_grease_id(ids[0]), "Chrome133 first ext must be empty GREASE");
            assert!(
                is_grease_id(*ids.last().unwrap()),
                "Chrome133 last ext must be non-empty GREASE"
            );
            let mut seen = std::collections::HashSet::new();
            for id in &ids {
                assert!(seen.insert(*id), "Chrome133 duplicate extension 0x{id:04x}: {ids:?}");
            }
            for id in required {
                assert!(ids.contains(&id), "Chrome133 missing extension 0x{id:04x}: {ids:?}");
            }
            let non_grease: Vec<u16> =
                ids.iter().copied().filter(|id| !is_grease_id(*id)).collect();
            observed.insert(non_grease);
        }
        assert!(
            observed.len() > 1,
            "Chrome133 extension order must be shuffled, observed {observed:?}"
        );
    }
}
