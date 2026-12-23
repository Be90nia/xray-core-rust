//! 最小延迟策略。
//!
//! 翻译自 `app/router/strategy_leastping.go`。
//!
//! 与 Go 一致：只比 `OutboundStatus.delay`（ms）——`alive` 且 `delay < leastPing`
//! 即选中（初值 99999999，严格 `<` 故同值先到者胜）。`delay <= 0` 照常参与比较，
//! `health_ping` 完全不参与。无命中选择时返回空（交给 Balancer fallback）。

use std::sync::Arc;

use crate::{
    balancing::{BalancingStrategy, OutboundHandlerSelector, SharedObserverSlot},
    error::RouterError,
};

/// Go `LeastPingStrategy.PickOutbound` 的初值：`leastPing := int64(99999999)`。
const GO_LEAST_PING_INIT: i64 = 99_999_999;

pub struct LeastPingStrategy {
    /// 共享观测槽（GH #113）：每次 pick 动态解析，`set_observer` 即时生效。
    observer: SharedObserverSlot,
    /// ga1k：候选选择器（来自 `BalancingRule.outbound_selector`）。
    selectors: Vec<String>,
    /// 出站选择器（Go `outbound.HandlerSelector`）：GH #98——Go `Balancer.PickOutbound`
    /// 先 `SelectOutbounds()` 把 selector **前缀展开**为具体出站 tag 列表再交给策略；
    /// 旧实现拿原始 selector 串与观测 tag 做精确等值比较，`"proxy-"` 永不等于
    /// `"proxy-us"`，前缀选择器配置恒 EmptyBalancerResult。
    ohm: Arc<dyn OutboundHandlerSelector>,
}

impl LeastPingStrategy {
    /// 创建。
    ///
    /// `selectors` 为该 balancer 的候选选择器（来自 `BalancingRule.outbound_selector`）。
    /// Go 端 `PickOutbound(strings []string)` 把**展开后的**列表作为参数传入；Rust 端
    /// trait `pick_outbound()` 无参数，故每次 pick 经 `ohm` 现场展开（Go 同序：
    /// 运行时出站增删下一拍即生效）。空 `selectors` = 不限制（fallback 到原始
    /// 全观测遍历；文档化兼容行为，与 LeastLoad 的空 selector 语义不同）。
    pub fn new(
        observer: SharedObserverSlot,
        selectors: Vec<String>,
        ohm: Arc<dyn OutboundHandlerSelector>,
    ) -> Self {
        Self { observer, selectors, ohm }
    }
}

impl BalancingStrategy for LeastPingStrategy {
    fn pick_outbound(&self) -> Result<String, RouterError> {
        // GH #113：槽内 None = 观测器尚未注入（构建时槽必 Some，见 build_balancer
        // 的 require_observer；None 只出现在观测器被移除的异常态）→ 走 fallback 语义。
        let observer = self.observer.read().clone().ok_or(RouterError::EmptyBalancerResult)?;
        let obs = observer.get_observation()?;
        let mut best_tag = String::new();
        let mut least_ping = GO_LEAST_PING_INIT;
        // ga1k/GH #98：候选 = 选择器现场展开（前缀匹配 + 排序，见生产
        // `OhmOutboundSelector`）；空 selectors = 不限制（兼容旧调用方）。
        let candidates = if self.selectors.is_empty() {
            None
        } else {
            Some(self.ohm.select_outbounds(&self.selectors)?)
        };
        for s in &obs.status {
            if let Some(candidates) = &candidates {
                // Go `outboundsList.contains(v.OutboundTag)`：对展开后的具体 tag 精确匹配。
                if !candidates.iter().any(|c| c == &s.outbound_tag) {
                    continue;
                }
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
    use crate::balancing::ObservationProvider;

    struct FixedObs(ObservationResult);
    impl ObservationProvider for FixedObs {
        fn get_observation(&self) -> Result<ObservationResult, RouterError> {
            Ok(self.0.clone())
        }
    }

    struct FixedSelector(Vec<String>);
    impl OutboundHandlerSelector for FixedSelector {
        fn select_outbounds(&self, selectors: &[String]) -> Result<Vec<String>, RouterError> {
            // 生产 OhmOutboundSelector 语义：前缀匹配 + 排序。
            let mut tags: Vec<String> = self
                .0
                .iter()
                .filter(|tag| selectors.iter().any(|s| tag.starts_with(s.as_str())))
                .cloned()
                .collect();
            tags.sort();
            Ok(tags)
        }
    }

    /// 构造共享观测槽（GH #113 测试面）。
    fn slot(obs: ObservationResult) -> SharedObserverSlot {
        Arc::new(parking_lot::RwLock::new(Some(Arc::new(FixedObs(obs)))))
    }

    /// 测试构造：观测槽 + 已注册出站表 + 原始 selectors。
    fn make(
        obs: ObservationResult,
        known_tags: Vec<String>,
        selectors: Vec<String>,
    ) -> LeastPingStrategy {
        LeastPingStrategy::new(slot(obs), selectors, Arc::new(FixedSelector(known_tags)))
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
        let s = make(obs, vec![], vec![]);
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
        let s = make(obs, vec![], vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "a");
    }

    #[test]
    fn test_zero_delay_participates_like_go() {
        // Go 不排除 delay <= 0：0 < 100 即选中（旧实现会跳过 a，错选 b）。
        let obs = ObservationResult { status: vec![status("a", true, 0), status("b", true, 100)] };
        let s = make(obs, vec![], vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "a");
    }

    #[test]
    fn test_negative_delay_wins_like_go() {
        let obs = ObservationResult { status: vec![status("a", true, 0), status("b", true, -5)] };
        let s = make(obs, vec![], vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "b");
    }

    #[test]
    fn test_delay_at_go_sentinel_not_selected() {
        // Go `leastPing` 初值 99999999 且严格 `<` ⇒ 恰等于该值的节点永不入选（返回空串）。
        let obs = ObservationResult { status: vec![status("a", true, 99_999_999)] };
        let s = make(obs, vec![], vec![]);
        assert!(matches!(s.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }

    #[test]
    fn test_skips_dead() {
        let obs =
            ObservationResult { status: vec![status("a", false, 10), status("b", true, 100)] };
        let s = make(obs, vec![], vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "b");
    }

    #[test]
    fn test_no_alive_returns_error() {
        let obs = ObservationResult { status: vec![] };
        let s = make(obs, vec![], vec![]);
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
        let s = make(
            obs,
            vec!["proxy-a".into(), "proxy-b".into()],
            vec!["proxy-a".into(), "proxy-b".into()],
        );
        assert_eq!(s.pick_outbound().unwrap(), "proxy-a");
    }

    #[test]
    fn test_candidates_empty_falls_back_to_all() {
        // 向后兼容：候选为空 = 不限制（等价 Go 端无 selector 时的旧行为）。
        let obs = ObservationResult { status: vec![status("a", true, 50), status("b", true, 100)] };
        let s = make(obs, vec![], vec![]);
        assert_eq!(s.pick_outbound().unwrap(), "a");
    }

    /// 替换观测器后旧观测结果立即失效（GH #113「replacing the observer」回归）。
    #[test]
    fn test_set_observer_rebinds_dynamically() {
        let obs_a =
            ObservationResult { status: vec![status("a", true, 100), status("b", true, 50)] };
        let obs_b =
            ObservationResult { status: vec![status("a", true, 10), status("b", true, 50)] };
        let slot = slot(obs_a);
        let s = LeastPingStrategy::new(Arc::clone(&slot), vec![], Arc::new(FixedSelector(vec![])));
        assert_eq!(s.pick_outbound().unwrap(), "b");
        // 模拟 Router::set_observer：覆写共享槽，已构建策略下一拍即见新观测器。
        *slot.write() = Some(Arc::new(FixedObs(obs_b)));
        assert_eq!(s.pick_outbound().unwrap(), "a");
    }

    /// GH #98 回归：前缀选择器必须先经 ohm 展开为具体 tag 再比较。
    /// 旧实现拿 `"proxy-"` 与 `"proxy-us"` 精确等值 ⇒ 恒 EmptyBalancerResult。
    #[test]
    fn test_prefix_selector_resolved_via_ohm() {
        let obs = ObservationResult { status: vec![status("proxy-us", true, 50)] };
        let s = make(obs, vec!["proxy-us".into()], vec!["proxy-".into()]);
        assert_eq!(s.pick_outbound().unwrap(), "proxy-us");
    }

    /// GH #98 回归：前缀不命中任何已注册出站 ⇒ 空（交 fallback）。
    #[test]
    fn test_unmatched_prefix_yields_empty() {
        let obs = ObservationResult { status: vec![status("proxy-us", true, 50)] };
        let s = make(obs, vec!["proxy-us".into()], vec!["eu-".into()]);
        assert!(matches!(s.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }

    /// GH #98 回归：运行时出站表变化在下一次 pick 即反映（每次现场展开）。
    #[test]
    fn test_membership_change_reflected_next_pick() {
        let obs = ObservationResult { status: vec![status("a", true, 10), status("b", true, 20)] };
        let slot = slot(obs);
        // 出站表收缩前：selector "b" 展开出 b，b（delay 20）可选。
        let s = LeastPingStrategy::new(
            Arc::clone(&slot),
            vec!["b".into()],
            Arc::new(FixedSelector(vec!["a".into(), "b".into()])),
        );
        assert_eq!(s.pick_outbound().unwrap(), "b");
        // 出站表收缩后：b 下线 ⇒ selector 展开不出 b ⇒ b 不可选（观测快照仍在）。
        // shortcut: FixedSelector 成员不可变，以新策略实例模拟同一 ohm 的演化；
        // 生产 OhmOutboundSelector 读 live 表，同拍生效。
        let s2 = LeastPingStrategy::new(
            Arc::clone(&slot),
            vec!["b".into()],
            Arc::new(FixedSelector(vec!["a".into()])),
        );
        assert!(matches!(s2.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }
}
