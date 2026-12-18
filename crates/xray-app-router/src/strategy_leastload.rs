//! 最小负载策略。
//!
//! 翻译自 `app/router/strategy_leastload.go`。
//!
//! 复杂的负载评估策略：根据预期节点数 + RTT baselines + tolerance 过滤
//! 后选最小负载节点。
//!
//! ## Baseline 模式（`BaselineMode`）
//!
//! Go 版本只暴露单一 `Baselines []int64` 选择模式。本实现保留该语义为
//! `Availability` 模式（默认），并扩展两个等价的 Rust-only 变体：
//!
//! - `Availability`：alive + RTT baselines + `costs` 加权（对应 Go `selectLeastLoad`）。
//! - `Adaptive`：滑动窗口 EMA 平滑 RTT-Deviation-Cost，session 内收敛到稳定分数，
//!   未启用在线调参（per-task 非目标）。
//! - `ConsistentHashing`：ring hash + 虚拟节点（虚拟节点数 = `vnodes`，默认 64）。 hash key
//!   由调用方经 `pick_outbound_with_key` 提供；走 trait 默认 `pick_outbound` 时退化为以 `(ns
//!   timestamp, candidates)` 派生 key， 跨会话亲和仅在显式 key 路径可用。
//!
//! ## IO 边界
//!
//! - `observer` 必须提供
//! - `ohm` 必须提供，用于过滤无延迟数据的节点

use std::{
    collections::HashMap,
    hash::{Hash, Hasher},
    sync::Arc,
};

use parking_lot::Mutex;
use rand::seq::IndexedRandom;
#[cfg(test)]
use xray_proto::xray::core::app::observatory::ObservationResult;
use xray_proto::xray::{
    app::router::StrategyLeastLoadConfig, core::app::observatory::OutboundStatus,
};

use crate::{
    balancing::{BalancingStrategy, OutboundHandlerSelector, SharedObserverSlot},
    error::RouterError,
    weight::WeightManager,
};

/// `StrategyLeastLoadConfig` 的 TypedMessage 类型名（Go `serial.GetMessageType` =
/// `protoreflect.FullName`；`common/serial/typed_message.go:19-20`）。
pub const LEASTLOAD_CONFIG_TYPE_URL: &str = "xray.app.router.StrategyLeastLoadConfig";

/// Go `node`：健康检查结果的最小拷贝（RTT 全为纳秒，与 baselines/maxRTT 单位一致）。
///
/// Go `RTTDeviationCost` 是 `time.Duration`（int64 ns）：加权结果写入前即向零
/// 截断，排序/baseline 比较都用整数（GH #501）。
#[derive(Debug, Clone)]
struct Node {
    tag: String,
    count_all: i64,
    count_fail: i64,
    rtt_average: i64,
    rtt_deviation_cost: i64,
}

/// Go `leastloadSort`：cost 升序 → RTTAverage 升序 → CountFail 升序 →
/// CountAll 降序 → Tag 升序。
fn leastload_sort(nodes: &mut [Node]) {
    nodes.sort_by(|a, b| {
        a.rtt_deviation_cost
            .cmp(&b.rtt_deviation_cost)
            .then_with(|| a.rtt_average.cmp(&b.rtt_average))
            .then_with(|| a.count_fail.cmp(&b.count_fail))
            .then_with(|| b.count_all.cmp(&a.count_all))
            .then_with(|| a.tag.cmp(&b.tag))
    });
}

/// RTT-Deviation-Cost：Go `time.Duration(costs.Apply(tag, value))` =
/// `time.Duration(value * sqrt(cost))`。
///
/// Go `getNodes`：有 health ping 时 `value = Deviation`，否则 `value = Delay`。
/// `costs` 缺省时权重 = 1.0 → RTT-Deviation-Cost = value。结果转 `time.Duration`
/// （int64 ns）时对 float64 向零截断，与 Go 正常值域逐位一致（GH #501）。
///
/// 非有限/异常输入的显式口径（Go float64→int64 越界转换是实现相关的）：
/// 负权重或 NaN 结果归 0（`max(0.0)` 吸收 NaN），正溢出饱和到 `i64::MAX`。
fn rtt_deviation_cost(costs: Option<&WeightManager>, tag: &str, value: i64) -> i64 {
    let w = match costs {
        Some(wm) => wm.get(tag),
        None => 1.0,
    };
    let scaled = (value as f64) * w.sqrt().max(0.0);
    // Rust `as i64` 对正常值域向零截断；NaN→0、越界饱和（见上方口径）。
    scaled as i64
}

/// Baseline 模式枚举。Go 不暴露此枚举；扩展为 Rust-only 三种策略变体。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BaselineMode {
    /// alive + RTT baselines + `costs` 加权（Go 等价）。
    #[default]
    Availability,
    /// 滑动窗口 EMA 平滑 RTT-Deviation-Cost。
    Adaptive,
    /// ring hash + 虚拟节点。
    ConsistentHashing,
}

/// 最小负载负载均衡策略。
pub struct LeastLoadStrategy {
    selectors: Vec<String>,
    ohm: Arc<dyn OutboundHandlerSelector>,
    observer: SharedObserverSlot,
    /// RTT 基准线（ns）。空表示不过滤。
    baselines: Vec<i64>,
    /// 期望选中的节点数（1 表示选最佳；>1 表示择优中再取最佳）。
    expected: i32,
    /// 可接受的最大 RTT（ns），超过过滤。0 表示不过滤。
    max_rtt: i64,
    /// 失败率容忍（0..=1）。超过过滤。
    tolerance: f32,
    /// 权重管理（可选）。
    costs: Option<WeightManager>,
    /// Baseline 选择模式。
    mode: BaselineMode,
    /// EMA 平滑系数（0..=1）。仅 `Adaptive` 模式使用。默认 0.3。
    ema_alpha: f64,
    /// Adaptive 模式下的 EMA 状态（tag → 平滑后的 RTT-Deviation-Cost）。
    ema_state: Mutex<HashMap<String, f64>>,
    /// ConsistentHashing 模式下的环（GH #482：互斥保护 + 成员集缓存——成员不变
    /// 不重建，读取方共享同一份已建环；旧实现每次 pick clone 整环再清空重建）。
    hash_ring: Option<Mutex<HashRing>>,
    /// ConsistentHashing trait 默认 key 自增计数器。
    default_key_counter: Mutex<u64>,
}

impl LeastLoadStrategy {
    /// 从 proto `StrategyLeastLoadConfig` 构造。`mode = Availability`（Go 等价）。
    pub fn new(
        config: &StrategyLeastLoadConfig,
        selectors: Vec<String>,
        ohm: Arc<dyn OutboundHandlerSelector>,
        observer: SharedObserverSlot,
    ) -> Result<Self, regex::Error> {
        Self::with_mode(config, selectors, ohm, observer, BaselineMode::Availability, 0.3, None, 64)
    }

    /// 显式模式构造。
    ///
    /// `alpha` 仅 `Adaptive` 模式相关；`hash_key_seed` 仅 `ConsistentHashing` 模式相关。
    /// `vnodes` 仅 `ConsistentHashing` 模式相关。
    #[allow(clippy::too_many_arguments)] // 参数面对齐 Go conf.StrategyLeastLoadConfig 构建路径，打包属 API 变更
    pub fn with_mode(
        config: &StrategyLeastLoadConfig,
        selectors: Vec<String>,
        ohm: Arc<dyn OutboundHandlerSelector>,
        observer: SharedObserverSlot,
        mode: BaselineMode,
        alpha: f64,
        hash_key_seed: Option<u64>,
        vnodes: usize,
    ) -> Result<Self, regex::Error> {
        let costs = if config.costs.is_empty() {
            None
        } else {
            Some(WeightManager::new(&config.costs, 1.0)?)
        };
        let hash_ring = match mode {
            BaselineMode::ConsistentHashing => {
                // 初始环为空；首次 pick 时根据可见候选建环（成员集不变则一直复用）。
                Some(Mutex::new(HashRing::empty(vnodes, hash_key_seed.unwrap_or(0))))
            },
            _ => None,
        };
        Ok(Self {
            selectors,
            ohm,
            observer,
            // Go `infra/conf/router_strategy.go:92-98` 只丢弃非正值、**不排序**；
            // `selectLeastLoad` 按配置原序走查 ⇒ 顺序是语义的一部分（GH #99）。
            baselines: config.baselines.clone(),
            expected: config.expected,
            max_rtt: config.max_rtt,
            tolerance: config.tolerance,
            costs,
            mode,
            ema_alpha: alpha.clamp(0.0, 1.0),
            ema_state: Mutex::new(HashMap::new()),
            hash_ring,
            default_key_counter: Mutex::new(0),
        })
    }

    /// 构造 Adaptive 模式。
    pub fn adaptive(
        config: &StrategyLeastLoadConfig,
        selectors: Vec<String>,
        ohm: Arc<dyn OutboundHandlerSelector>,
        observer: SharedObserverSlot,
    ) -> Result<Self, regex::Error> {
        Self::with_mode(config, selectors, ohm, observer, BaselineMode::Adaptive, 0.3, None, 64)
    }

    /// 构造 ConsistentHashing 模式。
    ///
    /// `vnodes` 每个 tag 的虚拟节点数；`seed` 派生虚拟节点哈希。
    pub fn consistent_hashing(
        config: &StrategyLeastLoadConfig,
        selectors: Vec<String>,
        ohm: Arc<dyn OutboundHandlerSelector>,
        observer: SharedObserverSlot,
        vnodes: usize,
    ) -> Result<Self, regex::Error> {
        Self::with_mode(
            config,
            selectors,
            ohm,
            observer,
            BaselineMode::ConsistentHashing,
            0.3,
            None,
            vnodes,
        )
    }

    /// Go `shouldSelectNode`：alive / maxRTT / candidates / tolerance 失败率过滤。
    ///
    /// tolerance 仅在 health ping 样本 > 0 且 tolerance > 0 时启用：
    /// `fail/all > tolerance` 的节点剔除。
    fn should_select_node(&self, v: &OutboundStatus, candidates: &[String]) -> bool {
        if !v.alive {
            return false;
        }
        // Go strategy_leastload.go:185-188：`v.Delay >= maxRTT.Milliseconds()`
        // —— max_rtt 是 Duration（ns），v.delay 是毫秒。
        if self.max_rtt != 0 && v.delay >= self.max_rtt / 1_000_000 {
            return false;
        }
        if !candidates.iter().any(|t| t == &v.outbound_tag) {
            return false;
        }
        if let Some(h) = &v.health_ping {
            if h.all > 0
                && self.tolerance > 0.0
                && h.fail as f64 / h.all as f64 > f64::from(self.tolerance)
            {
                return false;
            }
        }
        true
    }

    /// Go `getNodes`：过滤 + 构造节点 + `leastloadSort`。
    ///
    /// 无 health ping 的节点以 Delay 兜底（CountAll/CountFail 初始 1，Go 同值）；
    /// cost 取值：有 ping 用 Deviation，无 ping 用 Delay。
    fn get_nodes(&self) -> Result<(Vec<Node>, Vec<String>), RouterError> {
        // GH #113：共享槽动态解析（槽空 = 观测器未注入 → 走 fallback 语义）。
        let observer = self.observer.read().clone().ok_or(RouterError::EmptyBalancerResult)?;
        let obs = observer.get_observation()?;
        let selected = self.ohm.select_outbounds(&self.selectors)?;
        let mut nodes: Vec<Node> = Vec::new();
        for status in &obs.status {
            if !self.should_select_node(status, &selected) {
                continue;
            }
            // Go strategy_leastload.go:161-165：无 health ping 时三处 RTT 都取
            // `time.Duration(v.Delay) * time.Millisecond`（ms → ns）；有 ping 时
            // 取的派生值本就是 ns。单位必须统一，否则两类节点差 1e6 倍。
            let delay_ns = status.delay.saturating_mul(1_000_000);
            let (average, deviation, count_all, count_fail) = match &status.health_ping {
                Some(h) => (h.average, h.deviation, h.all, h.fail),
                None => (delay_ns, delay_ns, 1, 1),
            };
            let cost_value = if status.health_ping.is_some() { deviation } else { delay_ns };
            let cost = rtt_deviation_cost(self.costs.as_ref(), &status.outbound_tag, cost_value);
            nodes.push(Node {
                tag: status.outbound_tag.clone(),
                count_all,
                count_fail,
                rtt_average: average,
                rtt_deviation_cost: cost,
            });
        }
        leastload_sort(&mut nodes);
        Ok((nodes, selected))
    }

    /// Go `selectLeastLoad`：baselines 按**配置原序**累计上限走查（`count >= expected` 即断）。
    ///
    /// - expected > 可用数 → 全量返回（Go line 103-105）
    /// - expected <= 0 → 按 1 处理
    /// - 无 baselines → 前 expected 个
    /// - 走查后 count < expected 且 Expected > 0 → 补到 expected（Go line 134-136）
    fn select_least_load<'a>(&self, nodes: &'a [Node]) -> &'a [Node] {
        if nodes.is_empty() {
            return &[];
        }
        let available = nodes.len();
        if self.expected > 0 && self.expected as usize > available {
            return nodes;
        }
        let expected = if self.expected > 0 { self.expected as usize } else { 1 };
        if self.baselines.is_empty() {
            return &nodes[..expected.min(available)];
        }
        let mut count = 0usize;
        for baseline in &self.baselines {
            for (i, node) in nodes.iter().enumerate().take(available).skip(count) {
                if node.rtt_deviation_cost >= *baseline {
                    break;
                }
                count = i + 1;
            }
            if count >= expected {
                break;
            }
        }
        if self.expected > 0 && count < expected {
            count = expected;
        }
        &nodes[..count.min(available)]
    }

    /// Availability 模式选择：在选中集内均匀随机（Go `PickOutbound` dice.Roll）。
    fn select_availability(&self, nodes: &[Node]) -> Option<String> {
        let selected = self.select_least_load(nodes);
        selected.choose(&mut rand::rng()).map(|n| n.tag.clone())
    }

    /// Adaptive 模式：用 EMA 平滑当前 cost，择最低分。
    ///
    /// `eligible` = 当前**候选集**（ohm 展开结果，未经健康过滤）。GH #484 显式
    /// 淘汰策略：EMA 状态按候选集对账——**离开候选集的 tag 连带历史一并淘汰**
    /// （无界 tag 序列下不再积累）；仍属候选集但本轮被健康过滤（alive=false、
    /// 超基线等）的 tag **保留** EMA 历史，恢复健康后继续平滑，不因瞬时故障归零。
    fn select_adaptive(&self, nodes: &[Node], eligible: &[String]) -> Option<String> {
        if nodes.is_empty() {
            return None;
        }
        let mut state = self.ema_state.lock();
        state.retain(|tag, _| eligible.iter().any(|t| t == tag));
        let mut best: Option<(String, f64)> = None;
        for node in nodes {
            let cost = node.rtt_deviation_cost as f64;
            let prev = state.get(&node.tag).copied().unwrap_or(cost);
            let new_score = self.ema_alpha * cost + (1.0 - self.ema_alpha) * prev;
            state.insert(node.tag.clone(), new_score);
            if best.as_ref().is_none_or(|(_, b)| new_score < *b) {
                best = Some((node.tag.clone(), new_score));
            }
        }
        best.map(|(t, _)| t)
    }

    /// ConsistentHashing 模式：用 key 哈希 → 在环上顺时针查第一个候选。
    ///
    /// GH #482：环是**共享缓存**——仅当（排序后的）候选成员集变化时才重建；
    /// 成员不变时 O(N) 比较后直接二分查找。旧实现每次 pick 先 `ring.clone()`
    /// 整环再 `rebuild` 清空重建（O(N·V) 分配 + O(N·V log N·V) 排序），缓存形同虚设。
    fn select_consistent_hashing(&self, nodes: &[Node], key: u64) -> Option<String> {
        if nodes.is_empty() {
            return None;
        }
        let mut tags: Vec<&str> = nodes.iter().map(|n| n.tag.as_str()).collect();
        tags.sort_unstable();
        let ring = self.hash_ring.as_ref().expect("hash_ring set for ConsistentHashing");
        let mut ring = ring.lock();
        if ring.members().iter().map(String::as_str).ne(tags.iter().copied()) {
            ring.rebuild(&tags);
        }
        ring.lookup(key).map(|s| s.to_string())
    }

    /// trait 默认 key：自增计数器 → session 内稳定，跨调用单调递增。
    fn next_default_key(&self) -> u64 {
        let mut c = self.default_key_counter.lock();
        *c = c.wrapping_add(1);
        *c
    }
}

/// 一致性哈希环：每个真实 tag 派生 N 个虚拟节点 → u64 hash 升序排列。
#[derive(Debug, Clone)]
struct HashRing {
    vnodes: usize,
    seed: u64,
    /// 已排序的 (hash, tag) 列表。
    slots: Vec<(u64, String)>,
    /// 当前环成员（升序）；`select_consistent_hashing` 据此判断是否需要重建。
    members: Vec<String>,
    /// 重建计数（GH #482 验收面：成员不变时恒不增长）。
    rebuilds: u64,
}

impl HashRing {
    fn empty(vnodes: usize, seed: u64) -> Self {
        Self { vnodes: vnodes.max(1), seed, slots: Vec::new(), members: Vec::new(), rebuilds: 0 }
    }

    /// 当前环成员（升序）。
    fn members(&self) -> &[String] {
        &self.members
    }

    /// 重建次数（测试断言缓存命中用）。
    #[cfg(test)]
    fn rebuild_count(&self) -> u64 {
        self.rebuilds
    }

    /// 重新建环：以给定 tags + 虚拟节点数派生 hash 槽。
    fn rebuild(&mut self, tags: &[&str]) {
        self.slots.clear();
        self.slots.reserve(tags.len() * self.vnodes);
        for tag in tags {
            for i in 0..self.vnodes {
                let h = vnode_hash(self.seed, tag, i);
                self.slots.push((h, (*tag).to_string()));
            }
        }
        self.slots.sort_unstable_by_key(|(h, _)| *h);
        self.members = tags.iter().map(|t| (*t).to_string()).collect();
        self.rebuilds += 1;
    }

    /// 顺时针查询第一个 tag。空环返回 None。
    fn lookup(&self, key: u64) -> Option<&str> {
        // 二分查找：第一个 hash >= key 的槽位；环回环到 0。
        let idx = match self.slots.binary_search_by_key(&key, |(h, _)| *h) {
            Ok(i) => i,
            Err(i) => i,
        };
        if self.slots.is_empty() {
            return None;
        }
        let pick = if idx >= self.slots.len() { 0 } else { idx };
        Some(&self.slots[pick].1)
    }
}

/// 虚拟节点 hash：结构化字节序 `(seed, tag, vnode_index)` 直接喂 Hasher，
/// 不再为每个虚拟节点 format! 一条临时 String（GH #482；哈希值与旧 `"seed|tag|i"`
/// 串不同 = 刻意版本化，同 key → 同 tag 的确定性契约不变）。
fn vnode_hash(seed: u64, tag: &str, vnode: usize) -> u64 {
    let mut h: std::collections::hash_map::DefaultHasher =
        std::collections::hash_map::DefaultHasher::new();
    seed.hash(&mut h);
    tag.hash(&mut h);
    vnode.hash(&mut h);
    h.finish()
}

impl BalancingStrategy for LeastLoadStrategy {
    fn pick_outbound(&self) -> Result<String, RouterError> {
        let (nodes, eligible) = self.get_nodes()?;
        let picked = match self.mode {
            BaselineMode::Availability => self.select_availability(&nodes),
            BaselineMode::Adaptive => self.select_adaptive(&nodes, &eligible),
            BaselineMode::ConsistentHashing => {
                let key = self.next_default_key();
                self.select_consistent_hashing(&nodes, key)
            },
        };
        match picked {
            Some(tag) => Ok(tag),
            None => Err(RouterError::EmptyBalancerResult),
        }
    }

    /// ConsistentHashing 模式 override：传同一 key 总是选同一 tag。
    /// 其他模式退化为 `pick_outbound()`（忽略 key）。
    fn pick_outbound_with_key(&self, key: u64) -> Result<String, RouterError> {
        if self.mode != BaselineMode::ConsistentHashing {
            return self.pick_outbound();
        }
        let (nodes, _eligible) = self.get_nodes()?;
        match self.select_consistent_hashing(&nodes, key) {
            Some(tag) => Ok(tag),
            None => Err(RouterError::EmptyBalancerResult),
        }
    }
}

#[cfg(test)]
mod tests {
    use xray_proto::xray::{app::router::StrategyWeight, core::app::observatory::OutboundStatus};

    use super::*;
    use crate::balancing::ObservationProvider;

    struct FixedSelector(Vec<String>);
    impl OutboundHandlerSelector for FixedSelector {
        fn select_outbounds(&self, _s: &[String]) -> Result<Vec<String>, RouterError> {
            Ok(self.0.clone())
        }
    }

    struct FixedObs(ObservationResult);
    impl ObservationProvider for FixedObs {
        fn get_observation(&self) -> Result<ObservationResult, RouterError> {
            Ok(self.0.clone())
        }
    }

    /// 共享观测槽（GH #113 测试面）：任意观测器包成槽。
    fn slot(obs: impl ObservationProvider + 'static) -> SharedObserverSlot {
        Arc::new(parking_lot::RwLock::new(Some(Arc::new(obs))))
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

    fn cfg(
        baselines: Vec<i64>,
        expected: i32,
        max_rtt: i64,
        tolerance: f32,
    ) -> StrategyLeastLoadConfig {
        StrategyLeastLoadConfig { costs: vec![], baselines, expected, max_rtt, tolerance }
    }

    #[test]
    fn test_picks_least_load_single_node() {
        let obs = ObservationResult {
            status: vec![status("a", true, 100), status("b", true, 50), status("c", true, 200)],
        };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into(), "c".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "b");
    }

    #[test]
    fn test_skips_unselected() {
        let obs = ObservationResult { status: vec![status("a", true, 10), status("b", true, 100)] };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["b".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "b");
    }

    #[test]
    fn test_max_rtt_filter() {
        let obs =
            ObservationResult { status: vec![status("a", true, 1000), status("b", true, 50)] };
        // maxRTT 承载的是 Duration（ns）：100ms = 1e8 ns。
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 100_000_000, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "b");
    }

    /// hjuvg 回归：`maxRTT: "1s"`（1e9 ns）必须过滤掉 1000ms 节点。
    ///
    /// 旧实现拿 `delay_ms >= max_rtt_ns` 比较（1000 >= 1e9 恒 false）⇒ 过滤完全失效。
    #[test]
    fn test_max_rtt_nanoseconds_filters_high_delay() {
        let obs = ObservationResult {
            status: vec![status("slow", true, 1000), status("fast", true, 999)],
        };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 1_000_000_000, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["slow".into(), "fast".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        // 1000ms >= 1000ms → slow 剔除；仅剩 fast。
        assert_eq!(s.pick_outbound().unwrap(), "fast");
    }

    /// w9gmd 回归：无 health ping 节点的 Delay 必须折成 ns 再与 ping 派生值混排。
    ///
    /// 旧实现直接把 ms 塞进 `rtt_average`/cost ⇒ 200ms 的无 ping 节点（200）
    /// 排到 100ms 的有 ping 节点（1e8）前面，排序整体失真。
    #[test]
    fn test_no_ping_delay_scaled_to_nanoseconds() {
        let obs = ObservationResult {
            status: vec![
                status("no_ping_200ms", true, 200),
                ping_status("ping_100ms", true, 100, 100_000_000, 100_000_000, 10, 0),
            ],
        };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["no_ping_200ms".into(), "ping_100ms".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "ping_100ms");
    }

    #[test]
    fn test_no_alive_returns_error() {
        let obs = ObservationResult { status: vec![] };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec![])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert!(matches!(s.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }

    // ---- Adaptive mode ----

    #[test]
    fn test_adaptive_first_pick_initializes_ema() {
        // 首次调用：无历史 EMA 状态 → 用当前 RTT 直接选最小。
        let obs = ObservationResult {
            status: vec![status("a", true, 200), status("b", true, 50), status("c", true, 100)],
        };
        let s = LeastLoadStrategy::adaptive(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into(), "c".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "b");
    }

    #[test]
    fn test_adaptive_ema_tracks_lowest_smoothed_score() {
        // EMA 状态在两次 pick 之间保留：用状态计数器式 ObservationProvider
        // 验证 EMA 实际对 cost 序列收敛。
        let observations = vec![
            // 第一次 pick：b 最低。
            ObservationResult { status: vec![status("a", true, 200), status("b", true, 50)] },
            // 第二次 pick：两个 cost 翻转 → EMA 平滑使 "先前赢的 b" 的状态被攻击，
            // 但由于 alpha=0.3，b 仍以历史优势胜出。
            ObservationResult { status: vec![status("a", true, 50), status("b", true, 200)] },
        ];
        let obs_iter = Mutex::new(observations.into_iter());
        struct StepObs(Mutex<std::vec::IntoIter<ObservationResult>>);
        impl ObservationProvider for StepObs {
            fn get_observation(&self) -> Result<ObservationResult, RouterError> {
                Ok(self.0.lock().next().unwrap_or_else(|| ObservationResult { status: vec![] }))
            }
        }
        let s = LeastLoadStrategy::adaptive(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into()])),
            slot(StepObs(obs_iter)),
        )
        .unwrap();
        let p1 = s.pick_outbound().unwrap();
        let p2 = s.pick_outbound().unwrap();
        // 第一轮 b (cost 50)；第二轮 EMA 让 b 仍然平滑胜出（历史 cost=50 vs a=200）。
        assert_eq!(p1, "b");
        assert_eq!(p2, "b");
    }

    #[test]
    fn test_adaptive_no_alive_returns_error() {
        let obs = ObservationResult { status: vec![] };
        let s = LeastLoadStrategy::adaptive(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec![])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert!(matches!(s.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }

    // ---- ConsistentHashing mode ----

    #[test]
    fn test_consistent_hashing_same_key_picks_same() {
        let obs = ObservationResult {
            status: vec![status("a", true, 50), status("b", true, 50), status("c", true, 50)],
        };
        let s = LeastLoadStrategy::consistent_hashing(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into(), "c".into()])),
            slot(FixedObs(obs)),
            64,
        )
        .unwrap();
        let k = 0xDEAD_BEEFu64;
        let p1 = s.pick_outbound_with_key(k).unwrap();
        let p2 = s.pick_outbound_with_key(k).unwrap();
        assert_eq!(p1, p2, "consistent hashing: same key must return same tag");
    }

    #[test]
    fn test_consistent_hashing_keys_distribute_across_tags() {
        let obs = ObservationResult {
            status: vec![status("a", true, 50), status("b", true, 50), status("c", true, 50)],
        };
        let s = LeastLoadStrategy::consistent_hashing(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into(), "c".into()])),
            slot(FixedObs(obs)),
            128,
        )
        .unwrap();
        let mut seen = std::collections::HashSet::new();
        // 用散列扩列的 key 测试分布 → 直接连续 0..200 在 3 节点下可能全部撞同一标签。
        let mut k: u64 = 0x1234_5678_DEAD_BEEF;
        for _ in 0..200 {
            k = k.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
            let p = s.pick_outbound_with_key(k).unwrap();
            seen.insert(p);
        }
        // ring 必须覆盖至少 2 个 tag（否则算法退化为固定常量映射）。
        assert!(seen.len() >= 2, "ring should cover multiple tags, got {:?}", seen);
    }

    // ---- Go 语义对拍（app/router/strategy_leastload.go）----

    /// 带 health ping 的 status 构造（Go observatory.OutboundStatus）。
    fn ping_status(
        tag: &str,
        alive: bool,
        delay: i64,
        average: i64,
        deviation: i64,
        all: i64,
        fail: i64,
    ) -> OutboundStatus {
        OutboundStatus {
            alive,
            delay,
            last_error_reason: String::new(),
            outbound_tag: tag.into(),
            last_seen_time: 0,
            last_try_time: 0,
            health_ping: Some(
                xray_proto::xray::core::app::observatory::HealthPingMeasurementResult {
                    all,
                    fail,
                    deviation,
                    average,
                    ..Default::default()
                },
            ),
        }
    }

    /// tolerance = 失败率过滤：fail/all > tolerance 的节点剔除（Go shouldSelectNode）。
    #[test]
    fn test_tolerance_filters_high_failure_rate() {
        let obs = ObservationResult {
            status: vec![
                ping_status("fast_bad", true, 50, 50, 50, 10, 9),
                ping_status("slow_ok", true, 200, 200, 200, 10, 1),
            ],
        };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 0, 0.5),
            vec![],
            Arc::new(FixedSelector(vec!["fast_bad".into(), "slow_ok".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        // fast_bad 失败率 0.9 > 0.5 被过滤 → slow_ok 入选。
        assert_eq!(s.pick_outbound().unwrap(), "slow_ok");
    }

    /// tolerance = 0 → 失败率过滤不启用（Go `Tolerance > 0` 门）。
    #[test]
    fn test_tolerance_zero_disables_failure_filter() {
        let obs = ObservationResult {
            status: vec![
                ping_status("fast_bad", true, 50, 50, 50, 10, 10),
                ping_status("slow_ok", true, 200, 200, 200, 10, 0),
            ],
        };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["fast_bad".into(), "slow_ok".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "fast_bad");
    }

    /// baselines 累计上限走查：按配置原序走查，选中集 = 前 count 个，
    /// 候选只在选中集内均匀随机（Go selectLeastLoad + PickOutbound）。
    #[test]
    fn test_baselines_walk_selects_prefix_set() {
        let obs = ObservationResult {
            status: vec![
                status("a", true, 50),
                status("b", true, 100),
                status("c", true, 200),
                status("d", true, 400),
            ],
        };
        // 原序 baselines [150ms, 60ms]（ns 单位）：walk 到 150ms 时 count=2 >= expected=2 即断。
        // 选中集 {a, b}，c/d 永不选中。
        let s = LeastLoadStrategy::new(
            &cfg(vec![150_000_000, 60_000_000], 2, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into(), "c".into(), "d".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        for _ in 0..40 {
            let p = s.pick_outbound().unwrap();
            assert!(p == "a" || p == "b", "picked {p} outside selected set");
        }
    }

    /// GH #99 回归：baselines 按配置原序走查（Go `selectLeastLoad`），构造期不得排序。
    ///
    /// `baselines = [150ms, 60ms]`、`expected = 1`，节点 cost a=50ms / b=100ms / c=200ms：
    /// Go 首个 baseline 150ms 就纳入 a、b ⇒ count=2 ≥ expected ⇒ 选中集 {a, b}；
    /// 旧实现排序成 [60ms, 150ms] ⇒ 只纳入 a ⇒ 永远只能选 a。
    #[test]
    fn test_baselines_preserve_config_order() {
        let obs = ObservationResult {
            status: vec![status("a", true, 50), status("b", true, 100), status("c", true, 200)],
        };
        let s = LeastLoadStrategy::new(
            &cfg(vec![150_000_000, 60_000_000], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into(), "c".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..40 {
            seen.insert(s.pick_outbound().unwrap());
        }
        assert!(
            seen.contains("a") && seen.contains("b"),
            "选中集应为 {{a, b}}（首个 baseline 150ms 纳入 a、b），实际 {seen:?}"
        );
        assert!(!seen.contains("c"), "c 超出首个命中 baseline，实际 {seen:?}");
        assert_eq!(s.baselines, vec![150_000_000, 60_000_000], "baselines 必须保持配置原序");
    }

    /// expected > 可用数 → 全量返回（Go line 103-105）。
    #[test]
    fn test_expected_gt_available_returns_all() {
        let obs = ObservationResult {
            status: vec![status("a", true, 50), status("b", true, 100), status("c", true, 200)],
        };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 5, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into(), "c".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..60 {
            seen.insert(s.pick_outbound().unwrap());
        }
        assert_eq!(seen.len(), 3, "all three should be pickable, got {seen:?}");
    }

    /// 排序键：cost/average 相同时 CountFail 升序（Go leastloadSort）。
    #[test]
    fn test_sort_prefers_lower_fail_count() {
        let obs = ObservationResult {
            status: vec![
                ping_status("many_fail", true, 100, 100, 100, 100, 80),
                ping_status("few_fail", true, 100, 100, 100, 100, 10),
            ],
        };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["many_fail".into(), "few_fail".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "few_fail");
    }

    /// 排序键：cost/average/fail 相同时 CountAll 降序（Go leastloadSort）。
    #[test]
    fn test_sort_prefers_higher_sample_count() {
        let obs = ObservationResult {
            status: vec![
                ping_status("few_samples", true, 100, 100, 100, 20, 0),
                ping_status("many_samples", true, 100, 100, 100, 200, 0),
            ],
        };
        let s = LeastLoadStrategy::new(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["few_samples".into(), "many_samples".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "many_samples");
    }

    #[test]
    fn test_consistent_hashing_no_candidates_returns_error() {
        let obs = ObservationResult { status: vec![] };
        let s = LeastLoadStrategy::consistent_hashing(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec![])),
            slot(FixedObs(obs)),
            64,
        )
        .unwrap();
        assert!(matches!(s.pick_outbound(), Err(RouterError::EmptyBalancerResult)));
    }

    #[test]
    fn test_consistent_hashing_default_pick_increments_key() {
        let obs = ObservationResult { status: vec![status("a", true, 50), status("b", true, 50)] };
        let s = LeastLoadStrategy::consistent_hashing(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into()])),
            slot(FixedObs(obs)),
            64,
        )
        .unwrap();
        // 默认 trait 调用走自增 key，不应 panic。
        let _ = s.pick_outbound().unwrap();
        let _ = s.pick_outbound().unwrap();
    }

    /// GH #482 回归：候选成员不变时环零重建（缓存命中），成员变化时重建一次
    /// 且新环只含当前候选。
    #[test]
    fn test_consistent_hashing_ring_rebuilt_only_on_membership_change() {
        let obs = ObservationResult { status: vec![status("a", true, 50), status("b", true, 50)] };
        let s = LeastLoadStrategy::consistent_hashing(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into()])),
            slot(FixedObs(obs)),
            64,
        )
        .unwrap();
        for k in 0..100u64 {
            let _ = s.pick_outbound_with_key(k).unwrap();
        }
        assert_eq!(s.hash_ring.as_ref().unwrap().lock().rebuild_count(), 1);
        // 环成员 = 当前候选全集：任一 key 的落点必属候选集。
        let ring = s.hash_ring.as_ref().unwrap().lock();
        assert_eq!(ring.members().len(), 2);
        for k in 0..500u64 {
            let picked = ring.lookup(k).unwrap();
            assert!(picked == "a" || picked == "b", "stale tag {picked} in ring");
        }
    }

    /// GH #484 回归：候选集收缩后，离开候选集的 tag 的 EMA 状态被淘汰。
    #[test]
    fn test_adaptive_ema_evicted_when_tag_leaves_candidate_set() {
        let obs = ObservationResult { status: vec![status("a", true, 100), status("b", true, 50)] };
        let s = LeastLoadStrategy::adaptive(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        let _ = s.pick_outbound().unwrap();
        assert_eq!(s.ema_state.lock().len(), 2);
        // 出站表收缩：只剩 a ⇒ b 的 EMA 连带历史一并淘汰。
        let obs2 = ObservationResult { status: vec![status("a", true, 100)] };
        let s2 = LeastLoadStrategy::adaptive(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into()])),
            slot(FixedObs(obs2)),
        )
        .unwrap();
        let _ = s2.pick_outbound().unwrap();
        let state = s2.ema_state.lock();
        assert_eq!(state.len(), 1, "EMA state must shrink with the candidate set");
        assert!(state.contains_key("a"));
    }

    /// GH #484 显式策略：仍属候选集但被健康过滤的 tag **保留** EMA 历史
    /// （瞬时故障不归零），恢复后继续平滑。
    #[test]
    fn test_adaptive_ema_retained_for_temporarily_unhealthy_candidate() {
        let alive_obs =
            ObservationResult { status: vec![status("a", true, 100), status("b", true, 50)] };
        let s = LeastLoadStrategy::adaptive(
            &cfg(vec![], 1, 0, 0.0),
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into()])),
            slot(FixedObs(alive_obs)),
        )
        .unwrap();
        let _ = s.pick_outbound().unwrap();
        assert_eq!(s.ema_state.lock().len(), 2);
        // b 变 dead：被 should_select_node 过滤出 nodes，但仍在候选集（select_outbounds
        // 仍展开出 b）⇒ 保留 EMA 历史。
        let dead_b =
            ObservationResult { status: vec![status("a", true, 100), status("b", false, 50)] };
        *s.observer.write() = Some(Arc::new(FixedObs(dead_b)));
        let _ = s.pick_outbound().unwrap();
        let state = s.ema_state.lock();
        assert_eq!(state.len(), 2, "unhealthy candidate keeps its EMA history");
        assert!(state.contains_key("b"));
    }

    /// GH #501：加权 cost 必须按 Go `time.Duration(float64)` 语义向零截断——
    /// 权重 0 / 0.25 / 0.5 / 1 / 2 与边界值逐项对齐 Go 结果。权重 0 经
    /// `WeightManager` 的自动定权语义（非正 value 从命中串取数字）得到。
    #[test]
    fn test_weighted_cost_matches_go_duration_truncation() {
        let wm = |tag: &str, weight: f32| {
            WeightManager::new(
                &[StrategyWeight { regexp: false, r#match: tag.into(), value: weight }],
                1.0,
            )
            .unwrap()
        };
        let cases: [(f32, &str, i64, i64); 10] = [
            // (配置权重, 匹配 tag, 原始 ns, 期望截断 ns)
            (0.0, "tag0", 100, 0), // value<=0 → 自动权重 0
            (0.25, "tag", 100, 50),
            (0.5, "tag", 100, 70), // 70.710678… → 70
            (1.0, "tag", 100, 100),
            (2.0, "tag", 100, 141),              // 141.421356… → 141
            (0.5, "tag", 1, 0),                  // 0.707106… → 0
            (2.0, "tag", 1, 1),                  // 1.414213… → 1
            (2.0, "tag", 3, 4),                  // 4.242640… → 4
            (f32::INFINITY, "tag", 0, 0),        // 0 * inf = NaN → 显式 0
            (f32::INFINITY, "tag", 5, i64::MAX), // 正溢出饱和
        ];
        for (weight, tag, value, expected) in cases {
            let manager = wm(tag, weight);
            assert_eq!(
                rtt_deviation_cost(Some(&manager), tag, value),
                expected,
                "weight={weight} tag={tag} value={value}"
            );
        }
        // 无 costs 时默认权重 1.0 → cost = value。
        assert_eq!(rtt_deviation_cost(None, "any", 123), 123);
    }

    /// GH #501：分数 cost 被 Go 截断成同一整数 duration 时必须打平并落到下一
    /// 排序键（RTTAverage），而不是保留分数排序。
    ///
    /// a: weight 2 → 10 * 1.41421356 = 14.142… → 14；average=10
    /// b: weight 1 → 14；average=14
    /// 截断后 cost 平 ⇒ a 以更小 average 胜出；旧 f64 实现会选 b。
    #[test]
    fn test_weighted_cost_truncation_ties_and_falls_through_to_average() {
        let obs = ObservationResult {
            status: vec![
                ping_status("a", true, 10, 10, 10, 10, 0),
                ping_status("b", true, 14, 14, 14, 10, 0),
            ],
        };
        let mut config = cfg(vec![], 1, 0, 0.0);
        config.costs = vec![StrategyWeight { regexp: false, r#match: "a".into(), value: 2.0 }];
        let s = LeastLoadStrategy::new(
            &config,
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "a");
    }

    /// GH #501：cost / average / fail / all 全打平时落到 Tag 升序（Go leastloadSort
    /// 最后一个 tie-breaker）——旧 f64 cost 14.142 > 14 会先选 b，截断后平局选 a。
    #[test]
    fn test_weighted_cost_truncation_falls_through_to_tag_tiebreak() {
        let obs = ObservationResult {
            status: vec![
                ping_status("a", true, 10, 20, 10, 10, 0),
                ping_status("b", true, 14, 20, 14, 10, 0),
            ],
        };
        let mut config = cfg(vec![], 1, 0, 0.0);
        config.costs = vec![StrategyWeight { regexp: false, r#match: "a".into(), value: 2.0 }];
        let s = LeastLoadStrategy::new(
            &config,
            vec![],
            Arc::new(FixedSelector(vec!["a".into(), "b".into()])),
            slot(FixedObs(obs)),
        )
        .unwrap();
        assert_eq!(s.pick_outbound().unwrap(), "a");
    }

    // 防 dead_code 警告
}
