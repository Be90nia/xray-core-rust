//! bd 59n5k 公开 API 探针：`parse_splithttp_config` 对范围串按 Go
//! `Int32Range.UnmarshalJSON` / `ParseRangeString` 解析——非法串/类型/溢出硬错，
//! 负数分隔符合法串不再静默落缺省。

// 测试编译单元统一豁免（数据面分配纪律见 crate clippy.toml）
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)] // bd g3cr：测试断言便利豁免；生产禁令不受影响
#![allow(clippy::print_stderr)] // 探针输出落 stderr（cargo test -- --nocapture 可见）

use xray_transport_splithttp::register::parse_splithttp_config;

fn parse(json: &str) -> std::io::Result<xray_transport_splithttp::Config> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap();
    parse_splithttp_config(Some(&v))
}

#[test]
fn public_config_api_rejects_invalid_range_strings() {
    // 合法负数分隔符范围串：按 Go ParseRangeString 解析（xPaddingBytes 无下界校验）。
    let cfg = parse(r#"{"xPaddingBytes":"-5--1"}"#).expect("Go-legal negative range");
    let xp = cfg.x_padding_bytes.expect("xPaddingBytes parsed");
    assert_eq!((xp.from, xp.to), (-5, -1));
    eprintln!("[range probe] xPaddingBytes=\"-5--1\" => Ok ((-5,-1))");

    // scMaxEachPostBytes：负 From 合法串解析后被下界校验拒（不落默认 1MB）。
    for json in [
        r#"{"scMaxEachPostBytes":"-114-514"}"#,
        r#"{"scMaxEachPostBytes":"-5--1"}"#,
        r#"{"scMaxEachPostBytes":{"from":-1,"to":0}}"#,
        r#"{"scMaxEachPostBytes":"-1-0"}"#,
        r#"{"scMaxEachPostBytes":"1-2-3"}"#,
        r#"{"scMaxEachPostBytes":4294967301}"#,
        r#"{"scMaxEachPostBytes":true}"#,
        r#"{"xmux":{"hMaxRequestTimes":[]}}"#,
    ] {
        let err = parse(json).expect_err(json);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{json}");
        eprintln!("[range probe] {json} => Err: {err}");
    }
}
