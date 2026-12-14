//! 最小延迟策略。
//!
//! 翻译自 `app/router/strategy_leastping.go`。
//!
//! 与 Go 一致：只比 `OutboundStatus.delay`（ms）——`alive` 且 `delay < leastPing`
//! 即选中（初值 99999999，严格 `<` 故同值先到者胜）。`delay <= 0` 照常参与比较，
//! `health_ping` 完全不参与。无命中选择时返回空（交给 Balancer fallback）。

use std::sync::Arc;

use crate::{
    balancing::{BalancingStrategy, ObservationProvider},
    error::RouterError,
};

/// Go `LeastPingStrategy.PickOutbound` 的初值：`leastPing := int64(99999999)`。
const GO_LEAST_PING_INIT: i64 = 99_999_999;

pub struct LeastPingStrategy {
    observer: Arc<dyn ObservationProvider>,
    /// ga1k：候选 outbound tag 列表（来自 `BalancingRule.outbound_selector`）。
    /// 必须过滤——否则观测结果中的其他出站（甚至 direct 等未注册 tag）都会被选中。
    /// 与 Go `LeastPingStrategy.PickOutbound(strings []string)` 的
    /// `outboundsList.contains(v.OutboundTag)` 一致。
    candidates: Vec<String>,
}

impl LeastPingStrategy {
    /// 创建。
    ///
    /// `candidates` 为该 balancer 的候选 tag 列表（来自 `BalancingRule.outbound_selector`）。
    /// Go 端 `PickOutbound(strings []string)` 把列表作为参数传入；Rust 端 trait
    /// `pick_outbound()` 无参数，故在构造时注入。空 `candidates` = 不限制（fallback
    /// 到原始全观测遍历）。
    pub fn new(observer: Arc<dyn ObservationProvider>, candidates: Vec<String>) -> Self {
        Self { observer, candidates }
    }
}

impl BalancingStrategy for LeastPingStrategy {
    fn pick_outbound(&self) -> Result<String, RouterError> {
        let obs = self.observer.get_observation()?;
        let mut best_tag = String::new();
        let mut least_ping = GO_LEAST_PING_INIT;
        for s in &obs.status {
            // ga1k：必须在候选集中（Go `outboundsList.contains(v.OutboundTag)`），
            // 候选为空 = 不限制（兼容旧调用方）。
            if !self.candidates.is_empty() && !self.candidates.iter().any(|c| c == &s.outbound_tag)
            {
                continue;
            }
            // Go：`v.Alive && v.Delay < leastPing`——不排除 delay <= 0，也不看 health_ping。
            if s.alive && s.delay < least_ping {
                least_ping = s.delay;
                best_tag = s.outbound_tag.clone();
            }
        }
        if best_tag.is_empty() {
            return Err(RouterError::EmptyBalancerResult);
        }
        Ok(best_tag)
    }
}

#[cfg(test)]
mod tests {
    use xray_proto::xray::core::app::observatory::{
        HealthPingMeasurementResult, ObservationResult, OutboundStatus,
    };

    use super::*;

    struct FixedObs(ObservationResult);
    impl ObservationProvider for FixedObs {
        fn get_observation(&self) -> Result<ObservationResult, RouterError> {
            Ok(self.0.clone())
        }
    }

    fn status(tag: &str, alive: bool, delay: i64) -> OutboundStatus {
        OutboundStatus {
            alive,
            delay,
            last_error_reason: String::new(),
            outbound_tag: tag.into(),
            last_seen_time: 0,
            last_try_time: 0,
            health_ping: None,
        }
    }

    #[test]
    fn test_picks_least_delay() {
        let obs = ObservationResult {
            status: vec![status("a", true, 100), status("b", true, 50), status("c", true, 200)],
        };
        let s = LeastPingStrategy::new(Arc::new(FixedObs(obs)), vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "b");
    }

    fn status_with_hp(tag: &str, alive: bool, delay: i64, avg: i64) -> OutboundStatus {
        OutboundStatus {
            alive,
            delay,
            last_error_reason: String::new(),
            outbound_tag: tag.into(),
            last_seen_time: 0,
            last_try_time: 0,
            health_ping: Some(HealthPingMeasurementResult {
                all: 10,
                fail: 0,
                deviation: 5,
                average: avg,
                max: avg + 20,
                min: (avg - 20).max(0),
            }),
        }
    }

    #[test]
    fn test_health_ping_average_ignored_on_delay_tie() {
        // Go 只比 delay 且严格 `<` ⇒ 同 delay 先到者胜，health_ping.average 无影响。
        // （旧实现按 average 比较，会因 b 的 average 更小而错选 b。）
        let obs = ObservationResult {
            status: vec![status_with_hp("a", true, 100, 50_000), status_with_hp("b", true, 100, 1)],
        };
        let s = LeastPingStrategy::new(Arc::new(FixedObs(obs)), vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "a");
    }

    #[test]
    fn test_zero_delay_participates_like_go() {
        // Go 不排除 delay <= 0：0 < 100 即选中（旧实现会跳过 a，错选 b）。
        let obs = ObservationResult { status: vec![status("a", true, 0), status("b", true, 100)] };
        let s = LeastPingStrategy::new(Arc::new(FixedObs(obs)), vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "a");
    }

    #[test]
    fn test_negative_delay_wins_like_go() {
        let obs = ObservationResult { status: vec![status("a", true, 0), status("b", true, -5)] };
        let s = LeastPingStrategy::new(Arc::new(FixedObs(obs)), vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "b");
    }

    #[test]
    fn test_delay_at_go_sentinel_not_selected() {
        // Go `leastPing` 初值 99999999 且严格 `<` ⇒ 恰等于该值的节点永不入选（返回空串）。
        let obs = ObservationResult { status: vec![status("a", true, 99_999_999)] };
        let s = LeastPingStrategy::new(Arc::new(FixedObs(obs)), vec![]);
        assert!(matches!(s.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }

    #[test]
    fn test_skips_dead() {
        let obs =
            ObservationResult { status: vec![status("a", false, 10), status("b", true, 100)] };
        let s = LeastPingStrategy::new(Arc::new(FixedObs(obs)), vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "b");
    }

    #[test]
    fn test_no_alive_returns_error() {
        let obs = ObservationResult { status: vec![] };
        let s = LeastPingStrategy::new(Arc::new(FixedObs(obs)), vec![]);
        assert!(matches!(s.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }

    #[test]
    fn test_candidates_filter_excludes_non_selected() {
        // ga1k：观测结果中包含候选集外的 tag（如 direct / 未注册 tag），
        // 必须过滤——否则最低 delay 的非候选 tag 会被错选。
        let obs = ObservationResult {
            status: vec![
                status("direct", true, 10), // 非候选，最低 delay
                status("proxy-a", true, 50),
                status("proxy-b", true, 100),
            ],
        };
        let s = LeastPingStrategy::new(
            Arc::new(FixedObs(obs)),
            vec!["proxy-a".into(), "proxy-b".into()],
        );
        assert_eq!(s.pick_outbound().unwrap(), "proxy-a");
    }

    #[test]
    fn test_candidates_empty_falls_back_to_all() {
        // 向后兼容：候选为空 = 不限制（等价 Go 端无 selector 时的旧行为）。
        let obs = ObservationResult { status: vec![status("a", true, 50), status("b", true, 100)] };
        let s = LeastPingStrategy::new(Arc::new(FixedObs(obs)), vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "a");
    }
}
