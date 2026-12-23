//! GH #195 / bd nahmg：真实 balancer 配置（`balancingRule` strategy=leastPing）下，
//! 选择只由 `OutboundStatus.delay`（ms）决定——`health_ping` 不参与、`delay <= 0`
//! 照常参与，对齐 Go `app/router/strategy_leastping.go`
//! `outboundsList.contains(v.OutboundTag) && v.Alive && v.Delay < leastPing`。
//!
//! 走生产入口：`Router::init`（proto `Config` → `build_balancer`）→ `pick_route`。

use std::sync::Arc;

use xray_app_router::{MemoryObservationProvider, Router, RoutingData, SimpleSelector};
use xray_proto::xray::{
    app::router::{BalancingRule, Config, RoutingRule, routing_rule::TargetTag},
    common::geodata::{Domain, DomainRule, domain::Type as DomainType},
    core::app::observatory::{HealthPingMeasurementResult, ObservationResult, OutboundStatus},
};

fn status(tag: &str, delay: i64, avg_ns: Option<i64>) -> OutboundStatus {
    OutboundStatus {
        alive: true,
        delay,
        last_error_reason: String::new(),
        outbound_tag: tag.into(),
        last_seen_time: 0,
        last_try_time: 0,
        health_ping: avg_ns.map(|average| HealthPingMeasurementResult {
            all: 10,
            fail: 0,
            deviation: 5,
            average,
            max: average + 20,
            min: (average - 20).max(0),
        }),
    }
}

/// 配置一个 leastPing balancer（候选 a/b，fallback `fallback`），domain `x.test` 指向它。
fn router_with(status: Vec<OutboundStatus>) -> Arc<Router> {
    let cfg = Config {
        balancing_rule: vec![BalancingRule {
            tag: "bl".into(),
            outbound_selector: vec!["a".into(), "b".into()],
            strategy: "leastping".into(),
            strategy_settings: None,
            fallback_tag: "fallback".into(),
        }],
        rule: vec![RoutingRule {
            target_tag: Some(TargetTag::BalancingTag("bl".into())),
            rule_tag: String::new(),
            domain: vec![DomainRule {
                value: Some(xray_proto::xray::common::geodata::domain_rule::Value::Custom(
                    Domain {
                        r#type: DomainType::Full as i32,
                        value: "x.test".into(),
                        attribute: vec![],
                    },
                )),
            }],
            ..Default::default()
        }],
        ..Config::default()
    };
    let obs = Arc::new(MemoryObservationProvider::new());
    obs.update(ObservationResult { status });
    Router::init(&cfg, Arc::new(SimpleSelector::from_tags(["a", "b"])), Some(obs), None)
        .expect("leastPing balancer 装配")
}

fn pick(router: &Router) -> String {
    router
        .pick_route(&RoutingData::new().with_target_domain("x.test"))
        .expect("balancer 必须选出一个候选")
        .outbound_tag
}

#[test]
fn leastping_delay_tie_ignores_health_ping() {
    // 两个候选 delay 均 100ms；health_ping.average（ns）b 远小于 a。
    // Go 严格 `<` ⇒ 同值先到者胜 ⇒ "a"；按 average 比较的实现会错选 "b"。
    let r = router_with(vec![status("a", 100, Some(40_000)), status("b", 100, Some(1))]);
    assert_eq!(pick(&r), "a");
}

#[test]
fn leastping_zero_delay_participates() {
    // Go 不排除 delay <= 0：a(0ms) < b(100ms) ⇒ "a"。
    let r = router_with(vec![status("a", 0, None), status("b", 100, None)]);
    assert_eq!(pick(&r), "a");
}
