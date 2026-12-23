//! 明文出站校验（d7fa2076 vless/trojan 私网外禁明文）。
//!
//! 对应 Go `infra/conf/xray.go:234-263` 的 `requiresTransportSecurity` +
//! `validateOutboundTransportSecurity`：Build 阶段硬校验 vless `encryption=none`
//! 与 trojan 无 stream TLS 的出站目标非私网 IP/域名时直接报错（Go
//! `common/errors.PrintRemovedFeatureError` 等价的 hard error）。
//!
//! # 私网判定（bd 8wg9u，对齐 Go commit 43c29f8e）
//!
//! IP 侧不维护自有 CIDR 表，逐条对齐 Go
//! `net.IP.IsPrivate() || IsLoopback() || IsLinkLocalUnicast()`（IPv4-mapped IPv6
//! 先 unmap 再判）；域名侧 Go 走 geodata 私网域名匹配器，Rust 用固定后缀表近似。

use std::net::Ipv4Addr;

use xray_common::net::address::Address;

use crate::error::ConfError;

/// 默认私网域名前缀（mDNS / 链路本地 / RFC6762）。
///
/// 命中规则：完整域等于其中任一，或以 `.` + 其中任一结尾。
const PRIVATE_DOMAIN_SUFFIXES: &[&str] =
    &["localhost", "local", "internal", "intranet", "lan", "home", "corp", "localdomain"];

/// Go `ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()` 的 IPv4 侧。
fn is_local_v4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

/// 是否需要传输层加密（`true` = 需要 TLS/reality 等加密；`false` = 允许明文）。
///
/// 对应 Go `infra/conf/xray.go:238-247` `requiresTransportSecurity`（commit 43c29f8e）：
/// - `address == nil`（或地址解析不出）→ **需要**加密（fail-closed；旧实现返回 false， 与 Go 的
///   `address == nil || address.Address == nil → true` 相反）
/// - IP 命中私网/loopback/link-local 任一 → 不需要（私网内可明文）
/// - 域名命中私网后缀 → 不需要
#[must_use]
pub fn requires_transport_security(address: Option<&Address>) -> bool {
    let Some(addr) = address else {
        return true;
    };
    match addr {
        Address::IPv4(v4) => !is_local_v4(*v4),
        // Go `To4()` 先行：IPv4-mapped（::ffff:a.b.c.d）按 IPv4 谓词判
        Address::IPv6(v6) => v6.to_ipv4_mapped().map_or_else(
            || !(v6.is_unique_local() || v6.is_loopback() || v6.is_unicast_link_local()),
            |v4| !is_local_v4(v4),
        ),
        Address::Domain(d) => {
            let normalized = d.trim_end_matches('.').to_ascii_lowercase();
            !PRIVATE_DOMAIN_SUFFIXES
                .iter()
                .any(|suf| normalized == *suf || normalized.ends_with(&format!(".{suf}")))
        },
    }
}

/// 校验单个出站：vless encryption=none 或 trojan 无 TLS 且目标非私网时报错。
///
/// 对应 Go `infra/conf/xray.go:245-266` `validateOutboundTransportSecurity`：
/// - `streamSettings.security != ""` → 已配 TLS/reality 等，OK
/// - vless `encryption` 非空且 != "none" → OK
/// - vless encryption empty / "none" 且目标需 TLS → 报 vless 明文禁令
/// - trojan 无 stream security 且目标需 TLS → 报 trojan 明文禁令
///
/// # 参数
/// - `protocol`: 出站协议名（小写，如 `"vless"` / `"trojan"`）
/// - `settings`: 出站 settings JSON（bytes）—— 含 vless `encryption` 或 trojan 配置
/// - `stream_settings`: 出站 `streamSettings` JSON —— `security` 字段（`"tls"` / `"reality"` /
///   `""`）
///
/// # 错误
/// - [`ConfError::Build`]：明文出站禁令触发。
pub fn validate_outbound_transport_security(
    protocol: &str,
    settings: &[u8],
    stream_settings: Option<&serde_json::Value>,
) -> Result<(), ConfError> {
    // 1. stream_settings.security 归一后是 tls/reality → 已有加密，跳过。
    // Go `validateOutboundTransportSecurity`（infra/conf/xray.go:245-266）判的是
    // **Build 后的 `SecuritySettings`**——只有 tls/reality 才产 TypedMessage；
    // `security:"none"` / 拼错值在 Go 侧没有加密层。此前本处只判「非空」，故
    // `security:"none"` 能绕过 vless/trojan 明文禁令（bd vwhnw 同族：门用裸判、
    // 实施用归一）。大小写按 Go `strings.ToLower` 归一（`security:"TLS"` 是真 TLS）。
    if let Some(ss) = stream_settings {
        if let Some(sec) = ss.get("security").and_then(|v| v.as_str()) {
            if sec.eq_ignore_ascii_case("tls") || sec.eq_ignore_ascii_case("reality") {
                return Ok(());
            }
        }
    }

    // 2. 解析 settings JSON（若无则视为空对象）
    let settings_val: serde_json::Value = if settings.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(settings)
            .map_err(|e| ConfError::Build { what: "outbound.settings", message: e.to_string() })?
    };

    // 3. 按协议分派
    match protocol {
        "vless" => {
            let encryption = settings_val.get("encryption").and_then(|v| v.as_str()).unwrap_or("");
            if !encryption.is_empty() && encryption != "none" {
                return Ok(());
            }
            let address = extract_vless_address(&settings_val);
            if requires_transport_security(address.as_ref()) {
                return Err(ConfError::Build {
                    what: "outbound.vless",
                    message: "vless without TLS or other encryption is prohibited unless \
the server address is a private IP or domain"
                        .to_string(),
                });
            }
        },
        "trojan" => {
            let address = extract_trojan_address(&settings_val);
            if requires_transport_security(address.as_ref()) {
                return Err(ConfError::Build {
                    what: "outbound.trojan",
                    message: "trojan without TLS is prohibited unless the server address is \
a private IP or domain"
                        .to_string(),
                });
            }
        },
        _ => {
            // 其他协议（vmess / ss / socks / freedom / ...）不在本任务校验范围。
        },
    }

    Ok(())
}

/// Go 5780f0df / 4bcc8d55：六族出站嵌套形态已移除，报错共用迁移目标文案。
const FLAT_SETTINGS_MIGRATE: &str =
    r#"flat "settings" ("address", "port", ... directly in "settings")"#;

/// 六族出站的旧嵌套键与 Go `PrintRemovedFeatureError` feature 名（逐字对齐 Go）。
fn removed_nested_feature(protocol: &str) -> Option<(&'static str, &'static str)> {
    match protocol.to_ascii_lowercase().as_str() {
        "vless" => Some(("vnext", r#"VLESS outbound "settings.vnext""#)),
        "vmess" => Some(("vnext", r#"VMess outbound "settings.vnext""#)),
        "trojan" => Some(("servers", r#"Trojan outbound "settings.servers""#)),
        "shadowsocks" => Some(("servers", r#"Shadowsocks outbound "settings.servers""#)),
        "socks" => Some(("servers", r#"SOCKS outbound "settings.servers""#)),
        "http" => Some(("servers", r#"HTTP outbound "settings.servers""#)),
        _ => None,
    }
}

/// 六族出站 settings 出现 `vnext`/`servers` 键 → 启动期硬错（Go
/// `PrintRemovedFeatureError` 同文同义）；flat 字段继续可用。
///
/// Go 比的是 `LegacyVnext != nil`（键在场即触发，含 `null`），故这里用
/// `get(key).is_some()` 同口径。
pub fn validate_outbound_flat_format(
    protocol: &str,
    settings: Option<&serde_json::Value>,
) -> Result<(), ConfError> {
    let Some((key, feature)) = removed_nested_feature(protocol) else { return Ok(()) };
    let Some(settings) = settings else { return Ok(()) };
    if settings.get(key).is_some() {
        return Err(ConfError::Removed { feature, migrate: FLAT_SETTINGS_MIGRATE });
    }
    Ok(())
}

/// 从 vless settings JSON 提取目标 address（仅扁平顶层 `address`）。
fn extract_vless_address(settings: &serde_json::Value) -> Option<Address> {
    settings.get("address").and_then(parse_address_value)
}
/// 从 trojan settings JSON 提取目标 address（仅扁平顶层 `address`）。
fn extract_trojan_address(settings: &serde_json::Value) -> Option<Address> {
    settings.get("address").and_then(parse_address_value)
}

/// 把 `serde_json::Value` 解析为 `Address`。支持字符串（"1.2.3.4" / "example.com"）。
fn parse_address_value(v: &serde_json::Value) -> Option<Address> {
    let s = v.as_str()?;
    s.parse::<Address>().ok()
}

#[cfg(test)]
mod tests {
    use xray_common::errors::removed_feature_message;

    use super::*;

    #[test]
    fn private_ip_v4_rfc1918_not_required() {
        let addrs =
            ["10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.0.1", "127.0.0.1", "169.254.1.1"];
        for s in addrs {
            let a: Address = s.parse().unwrap();
            assert!(!requires_transport_security(Some(&a)), "私网 IPv4 {s} 应允许明文");
        }
    }

    #[test]
    fn public_ip_v4_required() {
        let addrs = ["8.8.8.8", "1.1.1.1", "93.184.216.34"];
        for s in addrs {
            let a: Address = s.parse().unwrap();
            assert!(requires_transport_security(Some(&a)), "公网 IPv4 {s} 应要求 TLS");
        }
    }

    #[test]
    fn private_ip_v6_not_required() {
        let addrs = ["::1", "fe80::1", "fc00::1", "fd00::1"];
        for s in addrs {
            let a: Address = s.parse().unwrap();
            assert!(!requires_transport_security(Some(&a)), "私网 IPv6 {s} 应允许明文");
        }
    }

    #[test]
    fn public_ip_v6_required() {
        let a: Address = "2606:4700:4700::1111".parse().unwrap();
        assert!(requires_transport_security(Some(&a)));
    }

    #[test]
    fn private_domain_not_required() {
        let addrs = ["localhost", "router.local", "nas.home", "host.internal"];
        for s in addrs {
            let a: Address = s.parse().unwrap();
            assert!(!requires_transport_security(Some(&a)), "私网域名 {s} 应允许明文");
        }
    }

    #[test]
    fn public_domain_required() {
        let a: Address = "example.com".parse().unwrap();
        assert!(requires_transport_security(Some(&a)));
    }

    /// Go `address == nil || address.Address == nil` → true（commit 43c29f8e 改版：
    /// 无目标 fail-closed，不再是「不需要加密」）。
    #[test]
    fn nil_address_requires_security() {
        assert!(requires_transport_security(None));
    }

    /// 新语义逐项：私网/loopback/link-local（含 IPv4-mapped）× 公网对照。
    #[test]
    fn private_predicates_match_go_net_ip() {
        let private = [
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.1.1",
            "127.0.0.1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::1",
            "::ffff:10.1.2.3",
            "::ffff:127.0.0.1",
        ];
        for s in private {
            let a: Address = s.parse().unwrap();
            assert!(!requires_transport_security(Some(&a)), "{s} 应允许明文");
        }
        let public = ["8.8.8.8", "100.64.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"];
        for s in public {
            let a: Address = s.parse().unwrap();
            assert!(requires_transport_security(Some(&a)), "{s} 应要求 TLS");
        }
    }

    #[test]
    fn vless_encryption_none_private_address_ok() {
        let settings = serde_json::json!({
            "address": "127.0.0.1", "port": 443, "id": "u", "encryption": "none"
        });
        let bytes = serde_json::to_vec(&settings).unwrap();
        assert!(validate_outbound_transport_security("vless", &bytes, None).is_ok());
    }

    #[test]
    fn vless_encryption_none_public_address_rejects() {
        let settings = serde_json::json!({
            "address": "example.com", "port": 443, "id": "u", "encryption": "none"
        });
        let bytes = serde_json::to_vec(&settings).unwrap();
        let err = validate_outbound_transport_security("vless", &bytes, None).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("vless without TLS"), "错误信息应包含明文禁令: {msg}");
    }

    #[test]
    fn vless_encryption_aes_gcm_public_address_ok() {
        // Go vless.go L253:outbound 顶层 `encryption` 字段(v26.7.x VLESS encryption 机制,
        // L301 account.Encryption = c.Encryption 灌进 users);嵌套 users[].encryption 不参与本校验。
        let settings = serde_json::json!({
            "encryption": "aes-128-gcm",
            "address": "example.com",
            "port": 443,
            "id": "u"
        });
        let bytes = serde_json::to_vec(&settings).unwrap();
        assert!(validate_outbound_transport_security("vless", &bytes, None).is_ok());
    }

    #[test]
    fn vless_with_stream_security_ok() {
        let settings = serde_json::json!({
            "address": "example.com", "port": 443, "id": "u", "encryption": "none"
        });
        let bytes = serde_json::to_vec(&settings).unwrap();
        let stream = serde_json::json!({"security": "tls"});
        assert!(validate_outbound_transport_security("vless", &bytes, Some(&stream)).is_ok());
    }

    #[test]
    fn trojan_no_tls_public_rejects() {
        let settings = serde_json::json!({
            "address": "example.com", "port": 443, "password": "x"
        });
        let bytes = serde_json::to_vec(&settings).unwrap();
        let err = validate_outbound_transport_security("trojan", &bytes, None).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("trojan without TLS"), "错误信息应包含 trojan 明文禁令: {msg}");
    }

    #[test]
    fn trojan_no_tls_private_ok() {
        let settings = serde_json::json!({
            "address": "192.168.1.10", "port": 443, "password": "x"
        });
        let bytes = serde_json::to_vec(&settings).unwrap();
        assert!(validate_outbound_transport_security("trojan", &bytes, None).is_ok());
    }

    #[test]
    fn trojan_with_tls_public_ok() {
        let settings = serde_json::json!({
            "address": "example.com", "port": 443, "password": "x"
        });
        let bytes = serde_json::to_vec(&settings).unwrap();
        let stream = serde_json::json!({"security": "reality"});
        assert!(validate_outbound_transport_security("trojan", &bytes, Some(&stream)).is_ok());
    }

    #[test]
    fn other_protocols_unaffected() {
        let settings = serde_json::json!({"vnext": [{"address": "example.com", "port": 443}]});
        let bytes = serde_json::to_vec(&settings).unwrap();
        for p in ["vmess", "shadowsocks", "freedom", "socks", "http"] {
            assert!(
                validate_outbound_transport_security(p, &bytes, None).is_ok(),
                "协议 {p} 不在本任务校验范围"
            );
        }
    }

    /// Go 5780f0df / 4bcc8d55：六族出站 `vnext`/`servers` 键在场即硬错
    /// （`PrintRemovedFeatureError` 同文），即使同时写了 flat 字段也不放行。
    #[test]
    fn removed_nested_outbound_format_rejected_with_go_message() {
        let cases: [(&str, &str, &str); 6] = [
            ("vless", "vnext", r#"VLESS outbound "settings.vnext""#),
            ("vmess", "vnext", r#"VMess outbound "settings.vnext""#),
            ("trojan", "servers", r#"Trojan outbound "settings.servers""#),
            ("shadowsocks", "servers", r#"Shadowsocks outbound "settings.servers""#),
            ("socks", "servers", r#"SOCKS outbound "settings.servers""#),
            ("http", "servers", r#"HTTP outbound "settings.servers""#),
        ];
        for (protocol, key, feature) in cases {
            let settings = serde_json::json!({
                "address": "127.0.0.1",
                "port": 443,
                key: [{"address": "example.com", "port": 443}],
            });
            let err = validate_outbound_flat_format(protocol, Some(&settings)).unwrap_err();
            let expected = removed_feature_message(
                feature,
                r#"flat "settings" ("address", "port", ... directly in "settings")"#,
            );
            assert_eq!(err.to_string(), expected, "protocol={protocol}");
            // flat-only 合法。
            let flat = serde_json::json!({"address": "127.0.0.1", "port": 443});
            assert!(validate_outbound_flat_format(protocol, Some(&flat)).is_ok());
        }
        // `null` 键在场也触发（Go RawMessage `!= nil` 同口径）。
        for (protocol, key) in [("vless", "vnext"), ("http", "servers")] {
            let settings = serde_json::json!({"address": "127.0.0.1", "port": 443, key: null});
            assert!(validate_outbound_flat_format(protocol, Some(&settings)).is_err());
        }
    }

    /// Go 基准 xray.go:238-240（commit 43c29f8e）：`address == nil` →
    /// requiresTransportSecurity=true → 明文出站禁令触发。
    #[test]
    fn empty_settings_vless_rejected() {
        let bytes = b"{}";
        assert!(validate_outbound_transport_security("vless", bytes, None).is_err());
    }

    #[test]
    fn empty_settings_trojan_rejected() {
        let bytes = b"{}";
        assert!(validate_outbound_transport_security("trojan", bytes, None).is_err());
    }

    #[test]
    fn invalid_settings_json_propagates() {
        let bytes = b"not json";
        let err = validate_outbound_transport_security("vless", bytes, None).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("outbound.settings"),
            "settings JSON 解析失败应通过 Build 错误传播: {msg}"
        );
    }

    /// bd vwhnw：`security` 大小写按 Go `strings.ToLower` 归一——`"TLS"`/`"REALITY"`
    /// 是真加密层，必须放行（此前非空即放行，恰好也过——锁住不回退）。
    #[test]
    fn stream_security_case_insensitive_recognized() {
        let settings = serde_json::json!({
            "address": "example.com", "port": 443, "id": "u", "encryption": "none"
        });
        let bytes = serde_json::to_vec(&settings).unwrap();
        for sec in ["TLS", "Tls", "REALITY", "reality", "tls"] {
            let stream = serde_json::json!({ "security": sec });
            assert!(
                validate_outbound_transport_security("vless", &bytes, Some(&stream)).is_ok(),
                "security={sec:?} 是真加密层，不应触发明文禁令"
            );
        }
    }

    /// bd vwhnw：`security:"none"` 在 Go 侧不产生 `SecuritySettings`（无加密层），
    /// 故不能绕过明文禁令。改前本判「非空即跳过」，`security:"none"` 直接放行。
    #[test]
    fn stream_security_none_does_not_bypass_plaintext_ban() {
        let settings = serde_json::json!({
            "address": "example.com", "port": 443, "id": "u", "encryption": "none"
        });
        let bytes = serde_json::to_vec(&settings).unwrap();
        for sec in ["none", "NONE", ""] {
            let stream = serde_json::json!({ "security": sec });
            let err = validate_outbound_transport_security("vless", &bytes, Some(&stream))
                .expect_err(&format!("security={sec:?} 无加密层，必须触发明文禁令"));
            assert!(format!("{err}").contains("vless without TLS"), "security={sec:?}: {err}");
        }
    }
}
