#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]
// 测试目标统一豁免（print 宏断言便利 + 测试计时夹具裸时钟不得改语义），生产禁令不受影响
#![warn(clippy::print_stdout, clippy::print_stderr)]
// 库代码禁直写控制台（诊断走 tracing）；豁免面见各文件 allow 与 clippy.toml 注释
//! # xray-reality
//!
//! REALITY TLS 伪装协议：配置、协议算法与完整握手 IO。翻译自 Go
//! `transport/internet/reality/`（reality.go + config.go）。
//!
//! ## 模块
//! - [`config`]：[`RealityConfig`] strong-typed + [`from_proto`](RealityConfig::from_proto)
//!   + [`ShortId`] / [`LimitFallback`]
//! - [`crypto`]：协议算法（session_id 编码、ECDH auth_key 派生、AES-GCM 加密、 HMAC-SHA512
//!   证书验证），独立可测
//! - [`client`]：[`u_client`](client::u_client) 工厂——btls 浏览器指纹主路径
//!   （`xray_tls::btls_reality::connect_reality`）+ watfaq-rustls fallback（指纹不被 btls
//!   支持时走标准 rustls ClientHello）
//! - [`server`]：[`server_tls`](server::server_tls)（rustls 默认）与
//!   [`server_tls_btls`](server::server_tls_btls)（bd tce2 opt-in，BoringSSL 握手 + 26zn
//!   后握手记录模仿消费）——读 ClientHello record → REALITY 验证（共享前置）→
//!   伪造证书握手（[`RealityTlsStream`](server::RealityTlsStream) 双路）；验证失败返回
//!   [`RealityServerOutcome::Invalid`](server::RealityServerOutcome::Invalid) 供调用方 fallback
//! - [`mitm`]：REALITY 证书生成（Go init() 进程级静态模板 + per-connection HMAC 尾部）
//! - [`register`]：transport dialer 注册（tcp/splithttp 的 `security=reality` 生产接线）
//! - [`error`] / [`util`]
//!
//! ## 能力矩阵（bd b62b5 / GH #508）
//! - mldsa65 **服务端签发**：`serverAcceptor = "btls"` 已接线——btls acceptor 换变体模板 +
//!   握手内签名（`server::MldsaServerHooks`：BoringSSL REALITY patch 在 ServerHello 出站捕获 +
//!   Certificate 消息原位写签名，Go xtls/reality handshake_server_tls13.go 同窗口）；rustls
//!   acceptor 拿不到 ServerHello ⇒ `mldsa65Seed` + rustls 组合配置期拒启
//!   （[`config::MLDSA65_SEED_UNSUPPORTED`]，fail-visible 不静默降级）。 签名原语与 Go 交叉向量见
//!   [`crypto::sign_mldsa65_signature`]；变体模板 见
//!   [`mitm::generate_reality_ed25519_cert_mldsa65_hmac`]。
//! - mldsa65 **客户端验签**（`mldsa65Verify`）：btls 主路径已落地（cm97， ServerHello 捕获 +
//!   扩展验签），缺扩展/篡改 fail-closed。
//! - http2 spider 爬行（fallback 探测路径；`spider_x` 已解析保留，爬行未实现）
//! - btls 全指纹 e2e 矩阵 `#[ignore]`（566y 分类：MLKEM-capable 子集已摘 active； transcript
//!   mismatch 已不复现；非 MLKEM 模板语义：2ktp ① 已回贴 Go tls.go:233-235 门禁—— X25519-only 模板
//!   reject→forward，不再 accept-more）
//!
//! 参考：Go 基准位于 `D:/Project/Xray-core/transport/internet/reality/`。

pub mod client;
pub mod config;
pub mod crypto;
pub mod error;
pub mod mitm;
pub mod probe;
pub mod register;
pub mod server;
pub mod util;

pub use config::{
    LimitFallback, MaxUselessRecordsSetting, RealityConfig, SHORT_ID_LEN, ServerAcceptorSetting,
    ShortId, X25519_KEY_LEN,
};
pub use crypto::{
    AEAD_NONCE_LEN, AUTH_KEY_LEN, HKDF_INFO, HKDF_SALT_LEN, MLDSA65_PUBKEY_LEN, MLDSA65_SEED_LEN,
    MLDSA65_SIG_LEN, SESSION_ID_LEN, derive_auth_key, derive_mldsa65_pubkey, encode_session_id,
    encrypt_session_id, verify_mldsa65_signature, verify_reality_certificate,
};
pub use error::{RealityError, Result};
pub use util::{get_path_locked, open_key_log_writer};
