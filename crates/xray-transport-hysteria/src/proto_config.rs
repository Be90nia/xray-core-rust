//! Proto Config wrapper + 默认配置（对应 Go `config.pb.go` + `init()` 注册默认）。
//!
//! Go 源：`transport/internet/hysteria/config.pb.go`（prost 自动生成）+
//! `config.go` 中的 `init()` 注册默认配置（`UdpIdleTimeout: 60`）。

use xray_proto::xray::transport::internet::hysteria::Config as ProtoConfig;

/// 协议配置类型别名（与 KCP 一致，直接复用 prost 生成的 `Config`）。
pub type Config = ProtoConfig;

/// 默认配置（对应 Go `init()` 中 `&Config{ UdpIdleTimeout: 60 }`）。
#[must_use]
pub fn default_config() -> Config {
    Config { udp_idle_timeout: 60, ..Config::default() }
}

/// 把用户 JSON `masquerade` 嵌套对象展开到 proto Config 扁平字段。
///
/// 对应 Go `HysteriaConfig.Build()`（infra/conf/transport_internet.go:542-549）：
/// `Masquerade{Type,Dir,Url,RewriteHost,Insecure,Content,Headers,StatusCode}`
/// （json tag :499-509）→ `MasqType/MasqFile/MasqUrl/MasqUrlRewriteHost/
/// MasqUrlInsecure/MasqString/MasqStringHeaders/MasqStringStatusCode`。
///
/// # Errors
/// `masquerade` 非对象或 `headers` 非对象时 `InvalidInput`。
pub fn apply_masquerade_json(
    config: &mut Config,
    masquerade: &serde_json::Value,
) -> std::io::Result<()> {
    let Some(m) = masquerade.as_object() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "masquerade must be a JSON object",
        ));
    };
    let get_str = |k: &str| m.get(k).and_then(|x| x.as_str()).unwrap_or("");
    config.masq_type = get_str("type").to_string();
    config.masq_file = get_str("dir").to_string();
    config.masq_url = get_str("url").to_string();
    config.masq_url_rewrite_host = m.get("rewriteHost").and_then(|x| x.as_bool()).unwrap_or(false);
    config.masq_url_insecure = m.get("insecure").and_then(|x| x.as_bool()).unwrap_or(false);
    // xForwarded（Go transport_method.go:756 → hub.go:254 `r.SetXForwarded()`）：
    // 反代请求注入 X-Forwarded-For/Host/Proto（`masq_proxy` 实现）。Go 侧是 proto
    // bool 字段，类型不符（"true" 字符串等）解码即错 ⇒ 这里同样拒，不静默当 false。
    config.masq_url_x_forwarded = match m.get("xForwarded") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(v)) => *v,
        Some(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "masquerade.xForwarded must be a boolean",
            ));
        },
    };
    config.masq_string = get_str("content").to_string();
    if let Some(h) = m.get("headers") {
        let Some(hm) = h.as_object() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "masquerade.headers must be a JSON object",
            ));
        };
        config.masq_string_headers = hm
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
            .collect();
    }
    // `statusCode`：Go `Masquerade.StatusCode` 是 `int32`（infra/conf
    // transport_method.go:761），JSON 解码对非数字/非整数/超 int32 一律报错；
    // 缺省与 null 落零值 0（= 默认 200）。HTTP 取值范围校验在
    // `MasqType::from_config`（同样在 bind 前）。原实现 `as i32` 会把
    // 4294967796 截成 418、把字符串形态静默吞成 0（= 200），与 Go 相反（bd ba5nm）。
    config.masq_string_status_code = match m.get("statusCode") {
        None | Some(serde_json::Value::Null) => 0,
        Some(v) => v.as_i64().and_then(|n| i32::try_from(n).ok()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "masquerade.statusCode must be an integer within i32 range",
            )
        })?,
    };
    Ok(())
}

/// `Config` 字段访问器扩展（对应 Go 直接字段访问）。
///
/// Rust 端 prost 生成的字段是 `snake_case`（如 `udp_idle_timeout`），可直接访问；
/// 这里集中暴露常用字段，便于上层调用。
pub trait ConfigExt {
    /// UDP 空闲超时（秒，对应 Go `config.UdpIdleTimeout`）。
    fn udp_idle_timeout_secs(&self) -> i64;

    /// 鉴权 token（对应 Go `config.Auth`）。
    fn auth(&self) -> &str;

    /// Masquerade 类型（对应 Go `config.MasqType`）。
    fn masq_type(&self) -> &str;
}

impl ConfigExt for Config {
    fn udp_idle_timeout_secs(&self) -> i64 {
        self.udp_idle_timeout
    }

    fn auth(&self) -> &str {
        &self.auth
    }

    fn masq_type(&self) -> &str {
        &self.masq_type
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn default_config_has_udp_idle_timeout_60() {
        let c = default_config();
        assert_eq!(c.udp_idle_timeout, 60);
    }

    #[test]
    fn default_config_other_fields_default() {
        let c = default_config();
        assert_eq!(c.auth, "");
        assert_eq!(c.masq_type, "");
    }

    #[test]
    fn config_ext_accessors() {
        let c = Config {
            udp_idle_timeout: 120,
            auth: "secret-token".into(),
            masq_type: "404".into(),
            ..Config::default()
        };
        assert_eq!(c.udp_idle_timeout_secs(), 120);
        assert_eq!(c.auth(), "secret-token");
        assert_eq!(c.masq_type(), "404");
    }

    // ===== bd v5g：transport Config 11 字段双向覆盖 =====

    /// 全 11 字段填充的 Config（canonical 形态：masq_type 小写、status_code 非 0）。
    fn full_config() -> Config {
        Config {
            auth: "server-auth".into(),
            udp_idle_timeout: 60,
            masq_type: "string".into(),
            masq_file: "/var/www".into(),
            masq_url: "https://masq.example.com".into(),
            masq_url_rewrite_host: true,
            masq_url_x_forwarded: false,
            masq_url_insecure: false,
            masq_string: "hello".into(),
            masq_string_headers: HashMap::from([
                ("X-Custom".into(), "value".into()),
                ("X-Other".into(), "v2".into()),
            ]),
            masq_string_status_code: 201,
        }
    }

    #[test]
    fn masq_from_config_to_config_roundtrip_variants() {
        use crate::hub::MasqType;
        // 4 种变体 × 自洽 source（variant 消费的 masq 字段填值，其余默认），
        // from_config → to_config → 全 11 字段恒等
        let direct =
            Config { auth: "server-auth".into(), udp_idle_timeout: 60, ..Config::default() };
        let cases: Vec<(Config, MasqType)> = vec![
            (Config { masq_type: String::new(), ..direct.clone() }, MasqType::NotFound),
            (
                Config { masq_type: "file".into(), masq_file: "/var/www".into(), ..direct.clone() },
                MasqType::File("/var/www".into()),
            ),
            (
                Config {
                    masq_type: "proxy".into(),
                    masq_url: "https://masq.example.com".into(),
                    masq_url_rewrite_host: true,
                    masq_url_insecure: true,
                    masq_url_x_forwarded: true,
                    ..direct.clone()
                },
                MasqType::Proxy {
                    url: "https://masq.example.com".into(),
                    rewrite_host: true,
                    insecure: true,
                    x_forwarded: true,
                },
            ),
            (
                Config {
                    masq_type: "string".into(),
                    masq_string: "hello".into(),
                    masq_string_headers: HashMap::from([("X-Custom".into(), "value".into())]),
                    masq_string_status_code: 201,
                    ..direct.clone()
                },
                MasqType::String {
                    body: "hello".into(),
                    headers: HashMap::from([("X-Custom".into(), "value".into())]),
                    status_code: 201,
                },
            ),
        ];
        for (src, m) in cases {
            assert_eq!(MasqType::from_config(&src).unwrap(), m);
            let mut out = Config::default();
            m.to_config(&mut out);
            // masq 8 字段逐项恒等（version/auth/udp_idle_timeout 由上层直写，
            // to_config 不触碰——见 transport_config_direct_fields_documented_consumers）
            assert_eq!(out.masq_type, src.masq_type);
            assert_eq!(out.masq_file, src.masq_file);
            assert_eq!(out.masq_url, src.masq_url);
            assert_eq!(out.masq_url_rewrite_host, src.masq_url_rewrite_host);
            assert_eq!(out.masq_url_insecure, src.masq_url_insecure);
            assert_eq!(out.masq_string, src.masq_string);
            assert_eq!(out.masq_string_headers, src.masq_string_headers);
            assert_eq!(out.masq_string_status_code, src.masq_string_status_code);
        }
    }

    #[test]
    fn transport_config_direct_fields_documented_consumers() {
        // auth/udp_idle_timeout 非 masq 字段：运行时直接读 prost 字段
        //（Go hub.go:63 config.Auth、hub.go:95 config.UdpIdleTimeout、
        // dialer.go:202 config.Auth）。`version` 不在 proto：Go
        // `hysteria/config.proto:10` 是 `reserved 1`，JSON 校验归 infra/conf。
        let c = full_config();
        assert_eq!(c.auth, "server-auth");
        assert_eq!(c.udp_idle_timeout, 60);
    }

    #[test]
    fn masq_json_to_proto_roundtrip() {
        // JSON（apply_masquerade_json，Go infra/conf/transport_internet.go:542-549
        // 展开方向）→ proto Config → MasqType → to_config 往返
        let mut c = Config::default();
        apply_masquerade_json(
            &mut c,
            &serde_json::json!({
                "type": "string",
                "content": "page body",
                "headers": {"X-A": "1"},
                "statusCode": 200
            }),
        )
        .unwrap();
        let m = crate::hub::MasqType::from_config(&c).unwrap();
        let mut out = Config::default();
        m.to_config(&mut out);
        assert_eq!(out, c);
    }

    /// bd ba5nm（GH #731）：`statusCode` 先验后窄化——Go 侧字段是 `int32`
    /// （infra/conf transport_method.go:761），JSON 解码对字符串/小数/超 int32
    /// 一律报错；缺省与 `null` 落零值 0（= 默认 200）。HTTP 范围校验归
    /// `MasqType::from_config`，此处只保证不静默吞成 0。
    #[test]
    fn masq_status_code_json_decode_matches_go_int32() {
        for m in [serde_json::json!({}), serde_json::json!({"statusCode": null})] {
            let mut c = Config::default();
            apply_masquerade_json(&mut c, &m).unwrap_or_else(|e| panic!("{m} 应被接受，got: {e}"));
            assert_eq!(c.masq_string_status_code, 0, "缺省/null = Go 零值 0");
        }
        for (json, want) in [(0i64, 0i32), (200, 200), (999, 999), (65_535, 65_535), (-1, -1)] {
            let mut c = Config::default();
            apply_masquerade_json(&mut c, &serde_json::json!({"statusCode": json}))
                .unwrap_or_else(|e| panic!("{json} 应被接受，got: {e}"));
            assert_eq!(c.masq_string_status_code, want);
        }
        let rejected = [
            serde_json::json!("418"),
            serde_json::json!("abc"),
            serde_json::json!(""),
            serde_json::json!("+200"),
            serde_json::json!(418.5),
            serde_json::json!(2_147_483_648i64),
            serde_json::json!(-2_147_483_649i64),
        ];
        for bad in rejected {
            let mut c = Config::default();
            let err = apply_masquerade_json(&mut c, &serde_json::json!({"statusCode": bad}))
                .err()
                .unwrap_or_else(|| panic!("{bad} 必须拒（不得静默吞成 0）"));
            assert!(err.to_string().contains("statusCode"), "{bad} → got: {err}");
        }
    }

    /// bd mxxzi：masquerade.xForwarded 由「拒启」改为「实现」——true 落到 proto
    /// 字段（反代注入 X-Forwarded-*）；类型不符仍拒（Go proto bool 解码即错）。
    #[test]
    #[allow(clippy::err_expect)] // 存量清零批次：测试断言期 expect（禁 expect_err）
    fn masq_x_forwarded_parsed_and_typed() {
        let mut c = Config::default();
        apply_masquerade_json(&mut c, &serde_json::json!({"xForwarded": true}))
            .expect("xForwarded:true must be accepted");
        assert!(c.masq_url_x_forwarded);
        for off in [serde_json::json!({"xForwarded": false}), serde_json::json!({})] {
            let mut c = Config::default();
            apply_masquerade_json(&mut c, &off)
                .unwrap_or_else(|e| panic!("{off} must pass, got: {e}"));
            assert!(!c.masq_url_x_forwarded);
        }
        let mut c = Config::default();
        let err = apply_masquerade_json(&mut c, &serde_json::json!({"xForwarded": "true"}))
            .err()
            .expect("xForwarded 非 bool 必须拒");
        assert!(err.to_string().contains("xForwarded"), "got: {err}");
    }
}
