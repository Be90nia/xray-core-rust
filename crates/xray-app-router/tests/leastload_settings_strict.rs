//! bd lffvu / GH #703 公开 API 探针：`Router::init` 对 leastload 的
//! `StrategySettings` 严格校验（Go `app/router/config.go:141-149`）。

#![allow(clippy::unwrap_used, reason = "集成测试夹具不在 #[test] 函数体内")]

use std::sync::Arc;

use prost::Message;
use xray_app_router::{MemoryObservationProvider, Router, RouterError, SimpleSelector};
use xray_proto::xray::{
    app::router::{BalancingRule, Config, StrategyLeastLoadConfig},
    common::serial::TypedMessage,
};

const TYPE_URL: &str = "xray.app.router.StrategyLeastLoadConfig";

fn config_with(settings: Option<TypedMessage>) -> Config {
    Config {
        balancing_rule: vec![BalancingRule {
            tag: "bl".into(),
            outbound_selector: vec!["a".into(), "b".into()],
            strategy: "leastload".into(),
            strategy_settings: settings,
            fallback_tag: "fb".into(),
        }],
        ..Config::default()
    }
}

fn init(cfg: &Config) -> Result<Arc<Router>, RouterError> {
    Router::init(
        cfg,
        Arc::new(SimpleSelector::from_tags(["a", "b"])),
        Some(Arc::new(MemoryObservationProvider::new())),
        None,
    )
}

#[test]
fn missing_settings_is_rejected() {
    let err = init(&config_with(None)).map(|_| ()).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("strategy_settings"), "must name field: {msg}");
    assert!(msg.contains(TYPE_URL), "must name expected type: {msg}");
}

#[test]
fn wrong_type_url_with_decodable_bytes_is_rejected() {
    let settings = TypedMessage {
        r#type: "xray.app.router.OtherConfig".into(),
        value: StrategyLeastLoadConfig::default().encode_to_vec(),
    };
    let err = init(&config_with(Some(settings))).map(|_| ()).unwrap_err();
    assert!(
        matches!(err, RouterError::InvalidLeastLoadConfig),
        "expected InvalidLeastLoadConfig, got: {err}"
    );
    assert!(err.to_string().contains("StrategyLeastLoadConfig"));
}

#[test]
fn malformed_payload_is_rejected() {
    let settings = TypedMessage { r#type: TYPE_URL.into(), value: vec![0xFF, 0xFF, 0xFF] };
    let err = init(&config_with(Some(settings))).map(|_| ()).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("strategy_settings"), "must name field: {msg}");
    assert!(msg.contains("decode"), "must mention decode: {msg}");
}

#[test]
fn valid_go_generated_settings_is_accepted() {
    let cfg_value = StrategyLeastLoadConfig {
        costs: vec![],
        baselines: vec![100, 200],
        expected: 1,
        max_rtt: 500,
        tolerance: 0.5,
    };
    let settings = TypedMessage { r#type: TYPE_URL.into(), value: cfg_value.encode_to_vec() };
    init(&config_with(Some(settings))).expect("valid Go-generated settings must build");
}
