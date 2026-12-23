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
)] // 测试目标统一豁免（print 宏断言便利），生产禁令不受影响
#![warn(clippy::print_stdout, clippy::print_stderr)]
// 库代码禁直写控制台（诊断走 tracing）；豁免面见各文件 allow 与 clippy.toml 注释
//! XUDP 协议实现
//!
//! 对应 Go 版本 common/xudp 包，提供 XUDP GlobalID 生成与配置管理。
//!
//! # 核心功能
//!
//! - [global_id]: 基于入站源地址生成 8 字节 GlobalID（blake3 哈希）
//! - [XudpConfig][]: 全局配置（日志开关、基础密钥），从环境变量初始化
//!
//! # 环境变量
//!
//! | 变量 | 格式 | 说明 |
//! |------|------|------|
//! | XUDP_LOG | "1" / "true" / "0" / "false" | 控制日志输出 |
//! | XUDP_BASE_KEY | Base64 URL-safe（无填充），32 字节 | XUDP 流量加密基础密钥 |

pub mod extension;
pub mod packet;

use std::sync::OnceLock;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use blake3::Hasher;
use rand::RngCore;
use xray_common::net::network::Network;

// ========== 环境变量名 ==========

// bd 037f：env 名（`xray.xudp.show` / `xray.xudp.basekey` 及旧名兜底）收敛到
// `xray_common::platform::env`（xudp_show / xudp_basekey_raw），本地不再维护名表。

/// GlobalID 字节长度
const GLOBAL_ID_LEN: usize = 8;

/// BaseKey 必须的字节长度
const BASE_KEY_LEN: usize = 32;

// ========== 全局配置 ==========

/// XUDP 全局配置，从环境变量一次性初始化。
///
/// 对应 Go 版本 xudp.Show + xudp.BaseKey。
#[derive(Debug, Clone)]
pub struct XudpConfig {
    /// 是否打印 XUDP 日志
    pub log: bool,
    /// XUDP 流量加密基础密钥（32 字节），未设置时为随机值
    pub base_key: [u8; BASE_KEY_LEN],
}

impl XudpConfig {
    /// 创建新的配置实例。
    ///
    /// 用于编程构造配置（测试或自定义初始化场景）。
    #[must_use]
    pub fn new(log: bool, base_key: [u8; BASE_KEY_LEN]) -> Self {
        Self { log, base_key }
    }

    /// 从环境变量加载配置。
    ///
    /// - `xray.xudp.show`（Go 名优先，旧名 `XUDP_LOG` 兜底）：设为 "1" / "true" / "yes" /
    ///   "on"（不区分大小写）时启用日志
    /// - `xray.xudp.basekey`（Go 名优先，旧名 `XUDP_BASE_KEY` 兜底）：Base64 URL-safe 无填充编码的
    ///   32 字节密钥；未设置或无效时使用随机密钥
    ///
    /// env 名解析收敛在 `xray_common::platform::env`（bd 037f：Go 名优先，
    /// 单一事实源，避免两处 env 名表漂移）。
    #[must_use]
    pub fn from_env() -> Self {
        let log = xray_common::platform::env::xudp_show();

        let base_key = match xray_common::platform::env::xudp_basekey_raw() {
            Some(raw) => match URL_SAFE_NO_PAD.decode(&raw) {
                Ok(bytes) if bytes.len() == BASE_KEY_LEN => {
                    let mut key = [0u8; BASE_KEY_LEN];
                    key.copy_from_slice(&bytes);
                    key
                },
                Ok(bytes) => {
                    tracing::warn!(
                        "xray.xudp.basekey: invalid length {}, expected {} bytes",
                        bytes.len(),
                        BASE_KEY_LEN
                    );
                    random_base_key()
                },
                Err(e) => {
                    tracing::warn!("xray.xudp.basekey: base64 decode failed: {e}");
                    random_base_key()
                },
            },
            None => random_base_key(),
        };

        Self { log, base_key }
    }
}

impl Default for XudpConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

// ========== 全局单例 ==========

/// 全局 XUDP 配置实例
static XUDP_CONFIG: OnceLock<XudpConfig> = OnceLock::new();

/// 获取全局 XUDP 配置。
///
/// 首次调用时从环境变量初始化，后续调用返回缓存实例。
#[must_use]
pub fn config() -> &'static XudpConfig {
    XUDP_CONFIG.get_or_init(XudpConfig::from_env)
}

// ========== GlobalID 生成 ==========

/// 生成 XUDP GlobalID 的输入参数。
///
/// 将 Go 版本 GetGlobalID 中从 context 提取的字段扁平化传入，
/// 避免直接依赖 session/context 类型，保持模块解耦。
#[derive(Debug, Clone)]
pub struct GlobalIdInput {
    /// 入站源地址的字符串表示（inbound.Source.String()）
    pub source: String,
    /// 入站源的网络类型
    pub source_network: Network,
    /// 是否为 cone 模式（来自 ctx.Value("cone")）
    pub cone: bool,
    /// 入站协议名（Go `inbound.Name`）
    pub inbound: String,
}

/// Go `xudp.GetGlobalID`（`common/xudp/xudp.go`）的入站协议白名单：
/// 仅这四族在 UDP + cone 下派生 GlobalID，其余入站（含空名）恒返回全零。
pub const CONE_INBOUND_WHITELIST: [&str; 4] = ["dokodemo-door", "socks", "shadowsocks", "tun"];

/// 基于入站源地址生成 8 字节 GlobalID。
///
/// 对应 Go 版本 GetGlobalID。当 cone 为 false、源网络不是 UDP 或入站协议
/// 不在 [`CONE_INBOUND_WHITELIST`] 内时，返回全零 GlobalID。
///
/// # 算法
///
/// blake3 **keyed** 模式（key = base_key 32B），data = `Source.String()`
/// 单一消息，取 digest 前 8 字节——与 Go `xudp.GetGlobalID` 同构。
///
/// key 与 data **不混入同一 message**（keyed 模式语义）。
///
/// # 参数
///
/// - input: 入站源信息（地址、网络类型、cone 标志、入站协议名）
///
/// # 返回
///
/// 8 字节 GlobalID，条件不满足时为全零
#[must_use]
pub fn global_id(input: &GlobalIdInput) -> [u8; GLOBAL_ID_LEN] {
    let cfg = config();
    compute_global_id(input, &cfg.base_key, cfg.log)
}

/// 使用指定配置计算 GlobalID（内部实现，可测试）。
///
/// 当 `cone` 为 `false`、源网络不是 UDP 或入站协议不在白名单内时返回全零。
fn compute_global_id(
    input: &GlobalIdInput,
    base_key: &[u8; BASE_KEY_LEN],
    log: bool,
) -> [u8; GLOBAL_ID_LEN] {
    if !input.cone {
        return [0u8; GLOBAL_ID_LEN];
    }
    if input.source_network != Network::UDP {
        return [0u8; GLOBAL_ID_LEN];
    }
    if !CONE_INBOUND_WHITELIST.contains(&input.inbound.as_str()) {
        return [0u8; GLOBAL_ID_LEN];
    }

    let mut hasher = Hasher::new_keyed(base_key);
    hasher.update(input.source.as_bytes());

    let mut output = [0u8; GLOBAL_ID_LEN];
    output.copy_from_slice(&hasher.finalize().as_bytes()[..GLOBAL_ID_LEN]);

    if log {
        tracing::info!("XUDP inbound.Source.String(): {}\tglobalID: {:?}", input.source, output);
    }

    output
}

// ========== 内部工具函数 ==========

/// 生成随机 32 字节基础密钥
fn random_base_key() -> [u8; BASE_KEY_LEN] {
    let mut key = [0u8; BASE_KEY_LEN];
    rand::rng().fill_bytes(&mut key);
    key
}

// ========== 测试 ==========

#[cfg(test)]
mod tests {
    use super::*;

    // ---- XudpConfig 测试 ----

    #[test]
    fn test_xudp_config_new() {
        let key = [42u8; BASE_KEY_LEN];
        let cfg = XudpConfig::new(true, key);
        assert!(cfg.log);
        assert_eq!(cfg.base_key, key);
    }

    #[test]
    fn test_xudp_config_new_default_log_false() {
        let key = [0u8; BASE_KEY_LEN];
        let cfg = XudpConfig::new(false, key);
        assert!(!cfg.log);
    }

    #[test]
    fn test_xudp_config_default_from_env_log_false() {
        if !xray_common::platform::env::xudp_show() {
            let cfg = XudpConfig::from_env();
            assert!(!cfg.log, "log should follow xray.xudp.show (Go name first)");
        }
    }

    #[test]
    fn test_xudp_config_base_key_random_not_zeros() {
        let cfg = XudpConfig::from_env();
        assert!(
            cfg.base_key.iter().any(|&b| b != 0),
            "base_key should not be all zeros when xray.xudp.basekey is unset"
        );
    }

    #[test]
    fn test_base64_roundtrip() {
        let key: [u8; 32] = [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26, 27, 28, 29, 30, 31, 32,
        ];
        let encoded = URL_SAFE_NO_PAD.encode(key);
        let decoded = URL_SAFE_NO_PAD.decode(&encoded).expect("decode");
        assert_eq!(decoded.len(), 32);
        let mut roundtrip = [0u8; 32];
        roundtrip.copy_from_slice(&decoded);
        assert_eq!(roundtrip, key);
    }

    // ---- global_id / compute_global_id 测试 ----

    #[test]
    fn test_global_id_returns_zero_when_cone_false() {
        let input = GlobalIdInput {
            source: "udp:1.2.3.4:1234".to_string(),
            source_network: Network::UDP,
            cone: false,
            inbound: "socks".to_string(),
        };
        let key = [0u8; BASE_KEY_LEN];
        let id = compute_global_id(&input, &key, false);
        assert_eq!(id, [0u8; GLOBAL_ID_LEN], "should be zeros when cone=false");
    }

    #[test]
    fn test_global_id_returns_zero_when_not_udp() {
        let input = GlobalIdInput {
            source: "tcp:1.2.3.4:1234".to_string(),
            source_network: Network::TCP,
            cone: true,
            inbound: "socks".to_string(),
        };
        let key = [0u8; BASE_KEY_LEN];
        let id = compute_global_id(&input, &key, false);
        assert_eq!(id, [0u8; GLOBAL_ID_LEN], "should be zeros when source is not UDP");
    }

    #[test]
    fn test_global_id_returns_nonzero_for_valid_input() {
        let input = GlobalIdInput {
            source: "udp:1.2.3.4:1234".to_string(),
            source_network: Network::UDP,
            cone: true,
            inbound: "socks".to_string(),
        };
        let key = [1u8; BASE_KEY_LEN];
        let id = compute_global_id(&input, &key, false);
        assert_ne!(id, [0u8; GLOBAL_ID_LEN], "should be non-zero for valid UDP cone input");
    }

    #[test]
    fn test_global_id_consistency() {
        let input = GlobalIdInput {
            source: "udp:10.0.0.1:5678".to_string(),
            source_network: Network::UDP,
            cone: true,
            inbound: "socks".to_string(),
        };
        let key = [7u8; BASE_KEY_LEN];
        let id1 = compute_global_id(&input, &key, false);
        let id2 = compute_global_id(&input, &key, false);
        assert_eq!(id1, id2, "same input should produce same GlobalID");
    }

    #[test]
    fn test_global_id_different_sources() {
        let input_a = GlobalIdInput {
            source: "udp:1.1.1.1:1111".to_string(),
            source_network: Network::UDP,
            cone: true,
            inbound: "socks".to_string(),
        };
        let input_b = GlobalIdInput {
            source: "udp:2.2.2.2:2222".to_string(),
            source_network: Network::UDP,
            cone: true,
            inbound: "socks".to_string(),
        };
        let key = [3u8; BASE_KEY_LEN];
        let id_a = compute_global_id(&input_a, &key, false);
        let id_b = compute_global_id(&input_b, &key, false);
        assert_ne!(id_a, id_b, "different sources should produce different GlobalIDs");
    }

    #[test]
    fn test_global_id_different_keys() {
        let input = GlobalIdInput {
            source: "udp:1.2.3.4:1234".to_string(),
            source_network: Network::UDP,
            cone: true,
            inbound: "socks".to_string(),
        };
        let key_a = [1u8; BASE_KEY_LEN];
        let key_b = [2u8; BASE_KEY_LEN];
        let id_a = compute_global_id(&input, &key_a, false);
        let id_b = compute_global_id(&input, &key_b, false);
        assert_ne!(id_a, id_b, "different base_keys should produce different GlobalIDs");
    }

    #[test]
    fn test_global_id_length() {
        let input = GlobalIdInput {
            source: "udp:1.2.3.4:1234".to_string(),
            source_network: Network::UDP,
            cone: true,
            inbound: "socks".to_string(),
        };
        let key = [0u8; BASE_KEY_LEN];
        let id = compute_global_id(&input, &key, false);
        assert_eq!(id.len(), GLOBAL_ID_LEN, "GlobalID should be 8 bytes");
    }

    #[test]
    fn test_global_id_cone_false_ignores_network() {
        let input = GlobalIdInput {
            source: "udp:1.2.3.4:1234".to_string(),
            source_network: Network::UDP,
            cone: false,
            inbound: "socks".to_string(),
        };
        let key = [99u8; BASE_KEY_LEN];
        let id = compute_global_id(&input, &key, false);
        assert_eq!(id, [0u8; GLOBAL_ID_LEN]);
    }

    /// Go 26.10.17 `common/xudp/xudp.go:82-96` GetGlobalID 固定向量对拍。
    ///
    /// Go 侧算法：**keyed 模式**（key = baseKey 32B），data = `Source.String()`
    /// 单一消息，输出取 digest 前 8 字节：
    /// `h := blake3.New(8, ensureBaseKey()); h.Write([]byte(src)); h.Sum(nil)`。
    /// key 与 data **不混入同一 message**——这正是 Rust 旧实现
    /// （derive_key + 把 base_key 当 data 追加）与 Go 的分歧点。
    ///
    /// 向量来源（两套独立实现互证，值已固化进本断言）：
    /// - Go：`reports/audit-2026-10-30/tmp/SmallDrift/go-xudp-vector/main.go`， 用 Xray-core go.mod
    ///   锁定的 `lukechampine.com/blake3 v1.4.1` 按上述三行复算。
    /// - Python：`blake3` 1.0.9（参考实现）keyed 模式复算，两套输出逐字节一致。
    ///
    /// test key = 0x00..0x1f（32 字节）。
    #[test]
    fn test_global_id_matches_go_keyed_vector() {
        let key: [u8; BASE_KEY_LEN] = std::array::from_fn(|i| i as u8);
        let cases: [(&str, [u8; GLOBAL_ID_LEN]); 3] = [
            ("udp:1.2.3.4:5678", [0x01, 0x5a, 0x4f, 0x6a, 0x5c, 0xcf, 0xcd, 0x82]),
            ("udp:10.0.0.9:5555", [0x1f, 0x14, 0xc0, 0x60, 0x07, 0x20, 0x3a, 0x3a]),
            ("udp:203.0.113.7:4444", [0x0c, 0x42, 0x94, 0x42, 0x46, 0xbd, 0x95, 0xac]),
        ];
        for (src, want) in cases {
            let input = GlobalIdInput {
                source: src.to_string(),
                source_network: Network::UDP,
                cone: true,
                inbound: "socks".to_string(),
            };
            let got = compute_global_id(&input, &key, false);
            assert_eq!(got, want, "GlobalID mismatch for {src}");
        }
    }

    /// keyed 模式语义闸：key 不进 message。
    ///
    /// Go 的 keyed 模式把 base_key 当 **key**（不进 message），data 只有
    /// `Source.String()`。若实现退化成"把 key 追加进 data"，本断言必红
    /// （同 key 不同 source 的输出会与 Go 向量不符）。
    #[test]
    fn test_global_id_key_is_not_part_of_message() {
        let key = [0xABu8; BASE_KEY_LEN];
        let input = GlobalIdInput {
            source: "udp:1.2.3.4:5678".to_string(),
            source_network: Network::UDP,
            cone: true,
            inbound: "socks".to_string(),
        };
        // 与 Go 同 key 下的向量不同（Go 该 key 无固化值，此处只断言"换 key 换输出"
        // 且输出不等于把 key 拼进 data 的 derive_key 结果）。
        let keyed = compute_global_id(&input, &key, false);
        let mut hasher = Hasher::new_derive_key("xray-xudp-global-id");
        hasher.update(input.source.as_bytes());
        hasher.update(&key);
        let mut derive_style = [0u8; GLOBAL_ID_LEN];
        derive_style.copy_from_slice(&hasher.finalize().as_bytes()[..GLOBAL_ID_LEN]);
        assert_ne!(keyed, derive_style, "keyed 模式不得把 key 当 data 追加");
    }

    #[test]
    fn test_global_id_deterministic_with_known_input() {
        let input = GlobalIdInput {
            source: "udp:192.168.1.1:8080".to_string(),
            source_network: Network::UDP,
            cone: true,
            inbound: "socks".to_string(),
        };
        let key = [0xAB; BASE_KEY_LEN];
        let id1 = compute_global_id(&input, &key, false);
        let id2 = compute_global_id(&input, &key, false);
        assert_eq!(id1, id2, "deterministic output for same input+key");
    }

    /// Go `xudp.go` 白名单（dokodemo-door/socks/shadowsocks/tun）：同源同 key
    /// 派生同一 GlobalID；白名单外入站（含空名）返回全零、不产生 GlobalID。
    #[test]
    fn test_global_id_whitelist_inbounds_match_and_others_zero() {
        let key = [5u8; BASE_KEY_LEN];
        let make = |inbound: &str| GlobalIdInput {
            source: "udp:10.0.0.1:5678".to_string(),
            source_network: Network::UDP,
            cone: true,
            inbound: inbound.to_string(),
        };
        let expected = compute_global_id(&make("socks"), &key, false);
        assert_ne!(expected, [0u8; GLOBAL_ID_LEN]);
        for inbound in CONE_INBOUND_WHITELIST {
            let got = compute_global_id(&make(inbound), &key, false);
            assert_eq!(got, expected, "whitelisted inbound {inbound} must yield same GlobalID");
        }
        for inbound in ["vless", "vmess", "trojan", "tuic", "hysteria", "wireguard", "http", ""] {
            let got = compute_global_id(&make(inbound), &key, false);
            assert_eq!(
                got, [0u8; GLOBAL_ID_LEN],
                "non-whitelisted inbound {inbound:?} must yield zero GlobalID"
            );
        }
    }
}
