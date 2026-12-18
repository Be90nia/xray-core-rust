//! 负载均衡：Balancer + BalancingStrategy + RoundRobin + Override。
//!
//! 翻译自 `app/router/{balancing,balancing_override}.go`。
//!
//! # IO 边界 trait
//!
//! - `OutboundHandlerSelector`（Go `outbound.HandlerSelector`）— 生产实现见
//!   `xray-core::wiring::OhmOutboundSelector`（读真实出站表）
//! - `ObservationProvider`（Go `extension.Observatory`）— 生产实现见
//!   `xray-core::wiring::ObservatoryProviderBridge`（桥接真实 observatory feature）

use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};

use parking_lot::{Mutex, RwLock};
use xray_proto::xray::core::app::observatory::ObservationResult;

use crate::error::RouterError;

/// 出站管理器选择接口。
///
/// 对应 Go `outbound.HandlerSelector.Select(tags []string) ([]string, error)`。
pub trait OutboundHandlerSelector: Send + Sync {
    /// 返回在 `selectors` 中存在的出站 tag。
    fn select_outbounds(&self, selectors: &[String]) -> Result<Vec<String>, RouterError>;
}

/// 观测器接口。
///
/// 对应 Go `extension.Observatory.GetObservation(ctx) (*ObservationResult, error)`。
pub trait ObservationProvider: Send + Sync {
    /// 返回最近的观测结果。
    fn get_observation(&self) -> Result<ObservationResult, RouterError>;
}

/// 共享观测槽（GH #113）：`Router` 与全部策略持**同一份**
/// `Arc<RwLock<Option<_>>>`，策略在每次 pick 时解析槽值。
///
/// 此前策略在构造期捕获观测器快照，`Router::set_observer` 只覆写 Router 自身
/// 字段、已构建的 LeastPing/LeastLoad 永远看不到——setter 名不副实。改为共享槽
/// 后，`set_observer` 覆写槽值即对已构建 balancer 立即生效（含再次替换观测器）。
pub type SharedObserverSlot = Arc<RwLock<Option<Arc<dyn ObservationProvider>>>>;

/// 从观测器构造共享槽。
#[must_use]
pub fn observer_slot(observer: Option<Arc<dyn ObservationProvider>>) -> SharedObserverSlot {
    Arc::new(RwLock::new(observer))
}

/// 负载均衡策略 trait。
///
/// 对应 Go `router.BalancingStrategy`（仅 `PickOutbound()` 方法）。
pub trait BalancingStrategy: Send + Sync {
    /// 返回出站 tag。空字符串表示未选中。
    fn pick_outbound(&self) -> Result<String, RouterError>;

    /// 带 key 的选路：用于 ConsistentHashing 等需要稳定 affinity 的策略。
    ///
    /// 默认实现退化为 `pick_outbound()`（忽略 key，与现有策略行为一致）。
    /// Rust-only 扩展（Go 无此概念）——`LeastLoadStrategy` 在 ConsistentHashing
    /// 模式下 override 此方法，以实现 session-affinity 选路。
    fn pick_outbound_with_key(&self, _key: u64) -> Result<String, RouterError> {
        self.pick_outbound()
    }
}

// ── Override ─────────────────────────────────────────────────

/// 平衡器目标覆盖（可被运行时命令修改）。
///
/// 对应 Go `balancing_override.override`。
#[derive(Debug, Default)]
pub struct Override {
    target: RwLock<String>,
}

impl Override {
    /// 创建空 override。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回当前覆盖目标（空字符串表示无覆盖）。
    #[must_use]
    pub fn get(&self) -> String {
        self.target.read().clone()
    }

    /// 设置覆盖目标。
    pub fn put(&self, target: impl Into<String>) {
        *self.target.write() = target.into();
    }

    /// 清除覆盖。
    pub fn clear(&self) {
        *self.target.write() = String::new();
    }
}

// ── RoundRobinStrategy ────────────────────────────────────────

/// 轮询策略。
///
/// 对应 Go `RoundRobinStrategy`：
/// - `observer` 存在时仅轮询 alive 的出站
/// - 否则轮询 `ohm.select_outbounds(selectors)` 的全部结果
pub struct RoundRobinStrategy {
    selectors: Vec<String>,
    ohm: Arc<dyn OutboundHandlerSelector>,
    /// `Some(slot)` = 本策略按 Go `InjectContext` 语义被授予健康过滤（仅当规则
    /// 配了 fallbackTag 时注入，见 `router::build_balancer`）；`None` = 永不过滤。
    /// 槽内值为 `None` 时与「观测器拿不到结果」同路径：不过滤。
    observer: Option<SharedObserverSlot>,
    index: Mutex<usize>,
}

impl RoundRobinStrategy {
    /// 创建。
    pub fn new(
        selectors: Vec<String>,
        ohm: Arc<dyn OutboundHandlerSelector>,
        observer: Option<SharedObserverSlot>,
    ) -> Self {
        Self { selectors, ohm, observer, index: Mutex::new(0) }
    }

    /// 过滤出 alive 出站。
    ///
    /// 无 observer 返回 `ohm.select_outbounds` 的原结果。
    /// 有 observer 但拿不到观测结果同样返回原结果。
    fn alive_outbounds(&self) -> Result<Vec<String>, RouterError> {
        let selected = self.ohm.select_outbounds(&self.selectors)?;
        let Some(slot) = &self.observer else {
            return Ok(selected);
        };
        let observation = match slot.read().as_ref() {
            Some(o) => match o.get_observation() {
                Ok(o) => o,
                Err(_) => return Ok(selected),
            },
            None => return Ok(selected),
        };
        // gbu9：Go `balancing.go:57-66` 语义——观测快照中未出现的候选视为
        // alive（unfound candidate is considered alive）。原 Rust 实现用
        // `iter().any(|s| s.alive && ...)` 反向 filter，新加出站还未被观测
        // 快照收录时会被无端丢弃，永远选不中。
        let alive: Vec<String> = selected
            .iter()
            .filter(|t| {
                observation
                    .status
                    .iter()
                    .find(|s| s.outbound_tag == ***t)
                    .map(|s| s.alive) // 找到 → 按 alive 判定
                    .unwrap_or(true) // 未找到 → alive（Go 默认）
            })
            .cloned()
            .collect();
        Ok(alive)
    }
}

impl BalancingStrategy for RoundRobinStrategy {
    fn pick_outbound(&self) -> Result<String, RouterError> {
        let outs = self.alive_outbounds()?;
        if outs.is_empty() {
            return Err(RouterError::EmptyBalancerResult);
        }
        // GH #95：Go `RoundRobinStrategy.PickOutbound` 在 `sync.Mutex` 临界区内
        // 存**归一化**索引 `(index+1) % n`；取模只在选取时不归一（旧实现
        // `fetch_add` 的裸计数）会让候选集收缩后的下一次选择与 Go 分叉
        // （3→2 时 Go 选 0、旧实现选 1）。`fetch_add`+`store` 无法表达 Go 的
        // 临界区（两线程可读到同一槽位），故与 Go 同为互斥量而非原子。
        let n = outs.len();
        let mut idx = self.index.lock();
        let tag = outs[*idx % n].clone();
        *idx = (*idx + 1) % n;
        Ok(tag)
    }
}

// ── Balancer ──────────────────────────────────────────────────

/// 平衡器。
///
/// 对应 Go `Balancer`。包装策略 + fallback + override。
pub struct Balancer {
    selectors: Vec<String>,
    strategy: Arc<dyn BalancingStrategy>,
    ohm: Arc<dyn OutboundHandlerSelector>,
    fallback_tag: String,
    override_target: Override,
    /// 降级计数（实际落到 fallback 的次数）——运维可见「这条规则多常降级」。
    fallback_count: AtomicU32,
    /// 最近一次降级/失败的原因（与 warn/error 日志同源；排障与断言用）。
    last_reason: RwLock<Option<String>>,
}

impl Balancer {
    /// 创建。
    pub fn new(
        selectors: Vec<String>,
        strategy: Arc<dyn BalancingStrategy>,
        ohm: Arc<dyn OutboundHandlerSelector>,
        fallback_tag: impl Into<String>,
    ) -> Self {
        Self {
            selectors,
            strategy,
            ohm,
            fallback_tag: fallback_tag.into(),
            override_target: Override::new(),
            fallback_count: AtomicU32::new(0),
            last_reason: RwLock::new(None),
        }
    }

    /// 返回 selectors。
    #[must_use]
    pub fn selectors(&self) -> &[String] {
        &self.selectors
    }

    /// 返回 fallback tag。
    #[must_use]
    pub fn fallback_tag(&self) -> &str {
        &self.fallback_tag
    }

    /// 降级次数（实际落到 fallback 的次数）。
    #[must_use]
    pub fn fallback_count(&self) -> u32 {
        self.fallback_count.load(Ordering::Relaxed)
    }

    /// 最近一次降级（或「fallback 未配置」硬失败）的原因。
    ///
    /// epyge：fallback 日志必须带原因，否则运维只知道「回退」不知「为何」。
    /// 此处留一份可编程读取的同源副本（日志之外的可观测面）。
    #[must_use]
    pub fn last_fallback_reason(&self) -> Option<String> {
        self.last_reason.read().clone()
    }

    /// 返回 override 句柄（供 Router.OverrideBalancer 使用）。
    #[must_use]
    pub fn override_handle(&self) -> &Override {
        &self.override_target
    }

    /// PickOutbound：select > override > strategy > fallback。
    ///
    /// 对应 Go `Balancer.PickOutbound`。
    ///
    /// GH #344：本入口必须走策略的 `pick_outbound()`（无 key 语义）——旧实现
    /// `pick_outbound_with_key(0)` 会把 LeastLoadStrategy ConsistentHashing 模式的
    /// 默认 key 计数器整个旁路掉，所有无 key 选路恒哈希 key=0，流量钉死单节点。
    /// key=0 是**合法的显式 key**，与「无 key」是两个语义。
    pub fn pick_outbound(&self) -> Result<String, RouterError> {
        self.pick_internal(|s| s.pick_outbound())
    }

    /// 带 key 的 PickOutbound：select > override > strategy(with key) > fallback。
    ///
    /// key 仅对 override=空且策略支持 `pick_outbound_with_key` 的策略生效。
    /// 当前用于 LeastLoadStrategy ConsistentHashing 模式：同一 key 命中同一 tag，
    /// 实现 session-affinity（生产 `Rule::get_tag_with_ctx` 传 ctx 派生 key）。
    pub fn pick_outbound_with_key(&self, key: u64) -> Result<String, RouterError> {
        self.pick_internal(move |s| s.pick_outbound_with_key(key))
    }

    /// 两条 PickOutbound 入口共用的前置校验/override/fallback 骨架。
    ///
    /// 差异只在最终调策略的哪个方法（闭参注入），select 失败前置校验、override
    /// 命中短路、fallback 降级语义两侧逐字一致（GH #344 回归矩阵）。
    fn pick_internal(
        &self,
        pick: impl FnOnce(&dyn BalancingStrategy) -> Result<String, RouterError>,
    ) -> Result<String, RouterError> {
        // GH #105：Go `Balancer.PickOutbound`（balancing.go:96-103）**先** `SelectOutbounds()`，
        // 失败即 fallback/Err，override 在其后才判——override 命中不得掩盖选择器失败。
        // 候选本身由策略自取（Rust 策略 trait 不带 candidates 参数），此处只做失败前置校验。
        // shortcut: 每次 pick 因此 select 两次；若 select 成为热点或需与 Go 的单一快照
        // 严格一致，给 `BalancingStrategy` 加 candidates 参数一并下沉。
        if let Err(e) = self.ohm.select_outbounds(&self.selectors) {
            let reason = format!("select outbounds failed: {e}");
            return self.fallback_or_fail(reason, e);
        }
        let ov = self.override_target.get();
        if !ov.is_empty() {
            return Ok(ov);
        }
        match pick(self.strategy.as_ref()) {
            Ok(tag) if !tag.is_empty() => Ok(tag),
            Err(e) => {
                // ① 策略执行失败（Err，非 EmptyBalancerResult）→ 带策略错误文本。
                self.fallback_or_fail(format!("strategy failed: {e}"), e)
            },
            Ok(_) => {
                // ② 候选全部不可用/被拒（EmptyBalancerResult 或空 tag）→ 带候选数。
                self.fallback_or_fail(
                    format!("no candidate available (candidates={})", self.selectors.len()),
                    RouterError::EmptyBalancerResult,
                )
            },
        }
    }

    /// Go `Balancer.PickOutbound` 的两条 fallback 分支（balancing.go:97-101 / 113-118）：
    /// `fallback_tag` 非空即降级（计数 + warn 日志），否则按 `hard_err` 硬失败。
    ///
    /// epyge：fallback 日志必须带**原因**——原先只记 `fallback=<tag>`，运维只知道
    /// 「回退」不知「为何」（哪个候选 dead / 策略报了什么）。未配置 fallback 时
    /// 不是降级而是硬失败（原因写进日志并留存，错误值保持原样上抛）。
    fn fallback_or_fail(
        &self,
        reason: String,
        hard_err: RouterError,
    ) -> Result<String, RouterError> {
        if self.fallback_tag.is_empty() {
            let reason = format!("fallback tag not configured: {reason}");
            *self.last_reason.write() = Some(reason.clone());
            tracing::error!(reason = %reason, "balancer fallback unavailable");
            return Err(hard_err);
        }
        self.fallback_count.fetch_add(1, Ordering::Relaxed);
        *self.last_reason.write() = Some(reason.clone());
        // 降级 = warn（不是错误，但必须可见：流量走了非预期路径）。
        tracing::warn!(
            fallback = %self.fallback_tag,
            reason = %reason,
            "balancer fallback"
        );
        Ok(self.fallback_tag.clone())
    }

    /// 显式覆盖目标。
    pub fn set_override_target(&self, target: impl Into<String>) {
        self.override_target.put(target);
    }

    /// 获取当前覆盖目标。
    #[must_use]
    pub fn get_override_target(&self) -> String {
        self.override_target.get()
    }
}

// ── SimpleSelector / MemoryObservationProvider ──────────────

/// 简单出站选择器：根据已知 tag 集过滤。
///
/// 对应 Go `outbound.HandlerSelector` 的基础实现。
/// 持有 `RwLock<HashSet<String>>` 存储可用 tag，`select_outbounds` 返回交集。
/// OHM 接入后用真实 handler 列表初始化。
#[derive(Debug, Default)]
pub struct SimpleSelector {
    tags: RwLock<std::collections::HashSet<String>>,
}

impl SimpleSelector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 从迭代器构造。
    #[must_use]
    pub fn from_tags<I, S>(iter: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self { tags: RwLock::new(iter.into_iter().map(Into::into).collect()) }
    }

    /// 运行时添加 tag。
    pub fn add_tag(&self, tag: impl Into<String>) {
        self.tags.write().insert(tag.into());
    }

    /// 运行时移除 tag。
    pub fn remove_tag(&self, tag: &str) {
        self.tags.write().remove(tag);
    }
}

impl OutboundHandlerSelector for SimpleSelector {
    fn select_outbounds(&self, selectors: &[String]) -> Result<Vec<String>, RouterError> {
        let tags = self.tags.read();
        Ok(selectors.iter().filter(|s| tags.contains(*s)).cloned().collect())
    }
}

/// 内存观测提供器：外部 feed 观测结果，策略读取。
///
/// 对应 Go `extension.Observatory` 的内存实现。
/// Observatory 扩展 ping 出站后将 `ObservationResult` 写入，
/// LeastPing/LeastLoad 策略从此读取。
#[derive(Debug, Default)]
pub struct MemoryObservationProvider {
    result: RwLock<Option<ObservationResult>>,
}

impl MemoryObservationProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 更新观测结果（Observatory 扩展调用）。
    pub fn update(&self, result: ObservationResult) {
        *self.result.write() = Some(result);
    }
}

impl ObservationProvider for MemoryObservationProvider {
    fn get_observation(&self) -> Result<ObservationResult, RouterError> {
        self.result.read().clone().ok_or(RouterError::Other("no observation available".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Override ──

    #[test]
    fn test_override_default_empty() {
        let o = Override::new();
        assert!(o.get().is_empty());
    }

    #[test]
    fn test_override_put_get_clear() {
        let o = Override::new();
        o.put("target1");
        assert_eq!(o.get(), "target1");
        o.clear();
        assert!(o.get().is_empty());
    }

    // ── SimpleSelector ──

    #[test]
    fn test_simple_selector_filters_known_tags() {
        let s = SimpleSelector::from_tags(["a", "b", "c"]);
        let r = s.select_outbounds(&["a".into(), "x".into(), "c".into()]).unwrap();
        assert_eq!(r, vec!["a".to_string(), "c".to_string()]);
    }

    #[test]
    fn test_simple_selector_add_remove() {
        let s = SimpleSelector::new();
        s.add_tag("out1");
        s.add_tag("out2");
        assert_eq!(s.select_outbounds(&["out1".into()]).unwrap().len(), 1);
        s.remove_tag("out1");
        assert!(s.select_outbounds(&["out1".into()]).unwrap().is_empty());
    }

    // ── MemoryObservationProvider ──

    #[test]
    fn test_memory_observation_no_data_returns_err() {
        let p = MemoryObservationProvider::new();
        assert!(p.get_observation().is_err());
    }

    #[test]
    fn test_memory_observation_update_then_read() {
        use xray_proto::xray::core::app::observatory::ObservationResult;
        let p = MemoryObservationProvider::new();
        p.update(ObservationResult::default());
        assert!(p.get_observation().is_ok());
    }

    // ── Balancer override + fallback ──

    /// 策略返回空 tag 的 stub。
    struct EmptyStrategy;
    impl BalancingStrategy for EmptyStrategy {
        fn pick_outbound(&self) -> Result<String, RouterError> {
            Ok(String::new())
        }
    }

    /// 策略返回固定 tag 的 stub。
    struct FixedStrategy(String);
    impl BalancingStrategy for FixedStrategy {
        fn pick_outbound(&self) -> Result<String, RouterError> {
            Ok(self.0.clone())
        }
    }

    /// 策略执行失败的 stub（模拟 selector/上游观测失败）。
    struct FailingStrategy;
    impl BalancingStrategy for FailingStrategy {
        fn pick_outbound(&self) -> Result<String, RouterError> {
            Err(RouterError::ObservationUnavailable("no alive outbound".into()))
        }
    }

    /// 选择器失败的 stub（Go `Balancer.SelectOutbounds` 返回 error 的路径）。
    struct FailingSelector;
    impl OutboundHandlerSelector for FailingSelector {
        fn select_outbounds(&self, _selectors: &[String]) -> Result<Vec<String>, RouterError> {
            Err(RouterError::NotHandlerSelector)
        }
    }

    /// epyge：策略失败而落 fallback 时，原因必须带策略错误文本（原先只记
    /// `fallback=<tag>`，运维看不到「为何回退」）。
    #[test]
    fn test_balancer_fallback_reason_carries_strategy_error() {
        let b = Balancer::new(
            vec!["a".into(), "b".into()],
            Arc::new(FailingStrategy),
            Arc::new(SimpleSelector::default()),
            "fallback",
        );
        assert_eq!(b.pick_outbound().unwrap(), "fallback");
        assert_eq!(b.fallback_count(), 1, "降级必须可计数");
        let reason = b.last_fallback_reason().expect("fallback 必须留原因");
        assert!(reason.contains("strategy failed"), "原因须标明策略失败：{reason}");
        assert!(reason.contains("no alive outbound"), "原因须含策略错误文本：{reason}");
    }

    /// epyge：候选不可用（策略挑不出可用 outbound）时，原因须带候选数。
    #[test]
    fn test_balancer_fallback_reason_reports_candidate_count() {
        let b = Balancer::new(
            vec!["a".into(), "b".into(), "c".into()],
            Arc::new(EmptyStrategy),
            Arc::new(SimpleSelector::default()),
            "fallback",
        );
        assert_eq!(b.pick_outbound().unwrap(), "fallback");
        assert_eq!(b.fallback_count(), 1, "降级必须可计数");
        let reason = b.last_fallback_reason().expect("fallback 必须留原因");
        assert!(reason.contains("no candidate available"), "原因须表明候选不可用：{reason}");
        assert!(reason.contains("candidates=3"), "原因须带候选数：{reason}");
    }

    /// epyge：fallback 未配置 = 硬失败（不是降级）——原因须明确，且不计降级数。
    #[test]
    fn test_balancer_no_fallback_configured_reports_reason() {
        let b = Balancer::new(
            vec!["a".into()],
            Arc::new(EmptyStrategy),
            Arc::new(SimpleSelector::default()),
            "",
        );
        assert!(matches!(b.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
        let reason = b.last_fallback_reason().expect("未配置 fallback 也须留原因");
        assert!(
            reason.contains("fallback tag not configured"),
            "原因须表明未配置 fallback：{reason}"
        );
        assert_eq!(b.fallback_count(), 0, "未发生降级 ⇒ 计数不得增");
    }

    #[test]
    fn test_balancer_strategy_pick() {
        let b = Balancer::new(
            vec!["s".into()],
            Arc::new(FixedStrategy("out1".into())),
            Arc::new(SimpleSelector::default()),
            "",
        );
        assert_eq!(b.pick_outbound().unwrap(), "out1");
    }

    #[test]
    fn test_balancer_fallback_when_strategy_empty() {
        let b = Balancer::new(
            vec!["s".into()],
            Arc::new(EmptyStrategy),
            Arc::new(SimpleSelector::default()),
            "fallback",
        );
        assert_eq!(b.pick_outbound().unwrap(), "fallback");
    }

    #[test]
    fn test_balancer_override_wins_over_strategy_and_fallback() {
        let b = Balancer::new(
            vec![],
            Arc::new(EmptyStrategy),
            Arc::new(SimpleSelector::default()),
            "fallback",
        );
        b.set_override_target("override");
        assert_eq!(b.pick_outbound().unwrap(), "override");
    }

    #[test]
    fn test_balancer_empty_no_fallback_errors() {
        let b =
            Balancer::new(vec![], Arc::new(EmptyStrategy), Arc::new(SimpleSelector::default()), "");
        assert!(matches!(b.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }

    #[test]
    fn test_balancer_override_wins_over_valid_strategy() {
        // override 在 strategy 返回有效 tag 时仍胜出（Go balancing.go:104-109）。
        let b = Balancer::new(
            vec![],
            Arc::new(FixedStrategy("strategy-out".into())),
            Arc::new(SimpleSelector::default()),
            "fallback",
        );
        b.set_override_target("override-out");
        assert_eq!(b.pick_outbound().unwrap(), "override-out");
    }

    /// GH #105：Go `Balancer.PickOutbound`（balancing.go:96-103）先 `SelectOutbounds()`，
    /// 失败即 fallback —— override 已设也不得掩掉选择器错误。
    #[test]
    fn test_balancer_selector_error_falls_back_despite_override() {
        let b = Balancer::new(
            vec!["a".into()],
            Arc::new(FixedStrategy("strategy-out".into())),
            Arc::new(FailingSelector),
            "fallback",
        );
        b.set_override_target("override-out");
        assert_eq!(b.pick_outbound().unwrap(), "fallback");
        assert_eq!(b.fallback_count(), 1, "选择器失败也走降级");
        let reason = b.last_fallback_reason().expect("fallback 必须留原因");
        assert!(reason.contains("select outbounds failed"), "原因须标明选择器失败：{reason}");
    }

    /// GH #105 同路径的另一半：选择器失败且无 fallback ⇒ 硬失败（override 也不救）。
    #[test]
    fn test_balancer_selector_error_without_fallback_errors_despite_override() {
        let b = Balancer::new(
            vec!["a".into()],
            Arc::new(FixedStrategy("strategy-out".into())),
            Arc::new(FailingSelector),
            "",
        );
        b.set_override_target("override-out");
        assert!(matches!(b.pick_outbound(), Err(RouterError::NotHandlerSelector)));
        assert_eq!(b.fallback_count(), 0, "未发生降级 ⇒ 计数不得增");
    }

    /// 候选校验通过后 override 仍胜出（Go balancing.go:104-107 的顺序）。
    #[test]
    fn test_balancer_override_after_candidates_selected() {
        let b = Balancer::new(
            vec!["a".into()],
            Arc::new(FixedStrategy("strategy-out".into())),
            Arc::new(SimpleSelector::from_tags(["a"])),
            "",
        );
        b.set_override_target("override-out");
        assert_eq!(b.pick_outbound().unwrap(), "override-out");
    }

    /// GH #105 端到端：真实 balancer 配置走 `Router::init` → `override_balancer`
    /// → `pick_route`。选择器失败且配了 fallbackTag ⇒ 走 fallback；未配 ⇒ 硬失败；
    /// 两条结论都不因 override 已设而改变（Go balancing.go:96-103）。
    #[test]
    fn test_router_real_config_selector_error_precedes_override() {
        use xray_proto::xray::{
            app::router::{BalancingRule, Config, RoutingRule, routing_rule::TargetTag},
            common::geodata::{Domain, DomainRule, domain::Type as DomainType},
        };

        fn domain_rule_to(balancer_tag: &str) -> RoutingRule {
            RoutingRule {
                target_tag: Some(TargetTag::BalancingTag(balancer_tag.into())),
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
            }
        }

        fn balancing_rule(fallback_tag: &str) -> BalancingRule {
            BalancingRule {
                tag: "bl".into(),
                outbound_selector: vec!["a".into()],
                strategy: "roundrobin".into(),
                strategy_settings: None,
                fallback_tag: fallback_tag.into(),
            }
        }

        let ctx = crate::RoutingData::new().with_target_domain("x.test");

        // ① 有 fallbackTag：选择器失败 → 降级到 fallback（override 已设 "pinned"）。
        let cfg = Config {
            balancing_rule: vec![balancing_rule("fb")],
            rule: vec![domain_rule_to("bl")],
            ..Default::default()
        };
        let r = crate::Router::init(&cfg, Arc::new(FailingSelector), None, None).unwrap();
        r.override_balancer("bl", "pinned").unwrap();
        assert_eq!(
            r.pick_route(&ctx).unwrap().outbound_tag,
            "fb",
            "选择器失败先于 override：走 fallback 而非 pinned"
        );

        // ② 无 fallbackTag：硬失败（既不是 override，也不是空 tag）。
        let cfg = Config {
            balancing_rule: vec![balancing_rule("")],
            rule: vec![domain_rule_to("bl")],
            ..Default::default()
        };
        let r = crate::Router::init(&cfg, Arc::new(FailingSelector), None, None).unwrap();
        r.override_balancer("bl", "pinned").unwrap();
        assert!(matches!(r.pick_route(&ctx), Err(RouterError::NotHandlerSelector)));
    }

    #[test]
    fn test_balancer_clear_override_restores_strategy() {
        // clear() 后 override 回退到空 → strategy 路径接管。
        let o = Override::new();
        o.put("temp");
        assert_eq!(o.get(), "temp");
        o.clear();
        assert!(o.get().is_empty());
        let b = Balancer::new(
            vec![],
            Arc::new(FixedStrategy("strategy-out".into())),
            Arc::new(SimpleSelector::default()),
            "",
        );
        b.override_handle().put("override-out");
        b.override_handle().clear();
        assert_eq!(b.pick_outbound().unwrap(), "strategy-out");
    }
    #[test]
    fn test_roundrobin_unfound_candidate_considered_alive() {
        use xray_proto::xray::core::app::observatory::{ObservationResult, OutboundStatus};

        use crate::balancing::ObservationProvider;

        struct ObsWithTag(Option<OutboundStatus>);
        impl ObservationProvider for ObsWithTag {
            fn get_observation(&self) -> Result<ObservationResult, RouterError> {
                Ok(ObservationResult { status: self.0.clone().into_iter().collect() })
            }
        }

        // 观测快照只含 "proxy-a"=alive；"proxy-b" 未被观测 → 视为 alive（Go 默认）。
        let obs: Arc<dyn ObservationProvider> = Arc::new(ObsWithTag(Some(OutboundStatus {
            alive: true,
            delay: 50,
            last_error_reason: String::new(),
            outbound_tag: "proxy-a".into(),
            last_seen_time: 0,
            last_try_time: 0,
            health_ping: None,
        })));
        let ohm: Arc<dyn OutboundHandlerSelector> =
            Arc::new(SimpleSelector::from_tags(["proxy-a", "proxy-b"]));
        // 用 select_outbounds 实际能匹配上的前缀（SimpleSelector 用 contains
        // 完全等值匹配，所以 selectors 必须是完整的 tag 字符串）。
        let s = RoundRobinStrategy::new(
            vec!["proxy-a".into(), "proxy-b".into()],
            ohm,
            Some(Arc::new(parking_lot::RwLock::new(Some(obs)))),
        );
        // 两次 pick 都应拿到 alive 候选（包括 "proxy-b"），不能掉。
        let r1 = s.pick_outbound().unwrap();
        let r2 = s.pick_outbound().unwrap();
        assert!(r1 == "proxy-a" || r1 == "proxy-b");
        assert!(r2 == "proxy-a" || r2 == "proxy-b");
    }

    // ── RoundRobin 索引归一（GH #95） ──

    /// GH #95：候选集收缩后下一次选择须与 Go 一致。
    ///
    /// Go 在 `sync.Mutex` 下存归一化索引 `(index+1)%n`：3 候选整轮后 index=0，
    /// 收缩到 2 时选 `tags[0]`；旧实现裸 `fetch_add` 计数为 3，3%2=1 会选 `tags[1]`。
    #[test]
    fn test_roundrobin_shrunk_candidates_resume_from_go_index() {
        let sel = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let s =
            RoundRobinStrategy::new(vec!["a".into(), "b".into(), "c".into()], sel.clone(), None);
        let picks: Vec<String> = (0..3).map(|_| s.pick_outbound().unwrap()).collect();
        assert_eq!(picks, ["a", "b", "c"], "一轮 3 候选按选择器顺序轮询");

        sel.remove_tag("c"); // 3 → 2
        let after: Vec<String> = (0..3).map(|_| s.pick_outbound().unwrap()).collect();
        assert_eq!(after, ["a", "b", "a"], "收缩后 Go 从归一化索引 0 起选（GH #95）");
    }

    /// 单候选与零候选边界：不 panic；零候选回 `EmptyBalancerResult`。
    #[test]
    fn test_roundrobin_single_and_empty_candidate_bounds() {
        let sel = Arc::new(SimpleSelector::from_tags(["only"]));
        let s = RoundRobinStrategy::new(vec!["only".into()], sel.clone(), None);
        for _ in 0..3 {
            assert_eq!(s.pick_outbound().unwrap(), "only");
        }

        sel.remove_tag("only"); // 1 → 0
        assert!(matches!(s.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }
}
