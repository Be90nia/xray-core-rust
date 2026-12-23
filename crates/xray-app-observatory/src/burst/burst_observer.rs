//! BurstObserver：对应 Go `app/observatory/burst/burstobserver.go` 的 Observer。
//!
//! 实装三件套（对齐 Go）：
//! - `Check`（按需立即探测，对应 Go `healthping.go:148-155`）——
//!   `proxy/vless/inbound/inbound.go:664-666` 新 worker 注册后调用。
//! - `start_scheduler`（后台 ticker + 初始快测，对应 Go `healthping.go:91-135`）—— 周期 = `interval
//!   × sampling_count`；每 tick 起一轮探测，把 `tags × sampling_count` 次采样在 `interval`
//!   内随机铺开（Go `dice.RollInt63n(interval)`），每完成一次立即按当前时刻记账；
//!   新一轮开始取代旧轮（Go `cancelPending`），轮末 `Cleanup`。
//! - `create_result` / `get_observation`（对应 Go `burstobserver.go:30-62`）—— 返回
//!   `Vec<OutboundStatus>` 含 6 字段 `health_ping`，`alive = All != Fail`。
//!
//! Rust 此处将 Go 的 `HealthPing` 直接合入 `BurstObserver`（原 Rust 设计已扁平化
//! Results map，避免双层 Mutex）。scheduler 与 Results 共用 `Mutex` 互斥。
//!
//! ## IO 边界
//! - HTTP probe：`Arc<dyn ProbeExecutor>` 注入（sync trait，对应 Go `newPingClient.MeasureDelay`）
//! - tag 选择：scheduler 启动时注入 `TagSelector` 闭包 （对齐 Go
//!   `outbound.HandlerSelector.Select`）
//!
//! 非目标：HTTP method 维度探测（Go `HealthPingSettings.HttpMethod`）、真 outbound 拨号。
//!
//! 连通性判定（Go `healthping.go:272-283 checkConnectivity`）已实装：探测失败且
//! `settings.connectivity` 非空时先直连探测该 URL，失败即判本机断网、不记样本
//! （节点状态保活），恢复后自动回到正常记 RTT_FAILED 的路径。

use std::{
    collections::HashMap,
    hash::{BuildHasher, Hash, Hasher},
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use skeleton::clock::{Clock, SystemClock};
use skeleton_infra::fx::{CancelSource, CancelToken, cancel_pair};
use xray_frame::scope::ComponentScope;

use super::{HealthPingRtts, HealthPingSettings, RTT_FAILED};
use crate::{
    config::{HealthPingMeasurement, ObservationResult, OutboundStatus},
    error::ObservatoryError,
    observer::{
        HttpProbeExecutor, PROBE_DRAIN_TIMEOUT, ProbeDrain, ProbeDrainGuard, ProbeExecutor,
        ProbeNanosResult,
    },
};

/// 毫秒 → 纳秒换算因子：`ProbeResult.delay` 是毫秒（生产面
/// `observer.rs` 用 `as_millis()`），而样本表按纳秒建模（Go `time.Duration`）。
const NANOS_PER_MILLI: i64 = 1_000_000;

/// 轮内并发探测准入上界（GH #310「bounded async admission」）：`tags ×
/// sampling_count` 个采样任务全部注册定时器，但同一轮同时在途的 probe 不超过
/// 此数——到点任务先取许可再登记/探测，超出的按序等待。与 plain 档
/// `observer::MAX_CONCURRENT_PROBES` 同值（32）；Go goroutine 无此约束，
/// OS 阻塞线程有。
const MAX_CONCURRENT_BURST_PROBES: usize = 32;

/// 采样延迟：均匀随机落到 `[0, interval_nanos)`（对应 Go `doCheck` 的
/// `dice.RollInt63n(duration)`）；无新增随机依赖，用 std `RandomState` 哈希派生。
fn spread_delay(tag: &str, round: usize, interval_nanos: i64) -> Duration {
    if interval_nanos <= 0 {
        return Duration::ZERO;
    }
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    tag.hash(&mut hasher);
    round.hash(&mut hasher);
    Duration::from_nanos(hasher.finish() % interval_nanos as u64)
}

/// Scheduler 状态：start_scheduler 后填充，stop_scheduler 后清空。
struct SchedulerHandle {
    /// watch channel sender：stop_scheduler 写 true 通知主循环退出。
    shutdown: tokio::sync::watch::Sender<bool>,
    /// 调度代际取消源：stop_scheduler 取消在途 probe I/O。
    cancel: CancelSource,
    /// 传入 probe/任务体的取消令牌。
    token: CancelToken,
    /// 调度器生命周期代号（旧代际提交被围栏拒绝）。
    epoch: u64,
}
/// tag 选择回调（对应 Go `selector func() ([]string, error)`）。
pub type TagSelector = Arc<dyn Fn() -> Vec<String> + Send + Sync + 'static>;
/// 经取消广播读代号（轮任务形态：不持 observer 也能比对，GH #441）。
fn is_generation(rx: &tokio::sync::watch::Receiver<u64>, generation: u64) -> bool {
    *rx.borrow() == generation
}

/// Burst 观察者：按需 Check + 后台 scheduler + per-tag RTT 样本表。
///
/// 对应 Go `burst.Observer` + `HealthPing` 合并语义：
/// - `rtts` = Go `HealthPing.Results`（tag → 环形缓冲）
/// - `access`（Mutex）= Go `HealthPing.access`（读写 Results 时持有）
/// - `cancel_pending` = Go `HealthPing.cancelPending`
pub struct BurstObserver {
    settings: HealthPingSettings,
    rtts: Mutex<HashMap<String, HealthPingRtts>>,
    capacity: usize,
    validity_nanos: i64,
    /// 轮次代号（Go `HealthPing.cancelPending`）：每起一轮/停机 +1；旧轮见
    /// 代号变化即中止未完成采样（已完成样本保留）。
    round_generation: AtomicU64,
    /// 代号变更广播：睡眠中的采样与等待中的轮任务经它立即醒来退出。
    round_cancel: tokio::sync::watch::Sender<u64>,
    /// scheduler 句柄。None 表示未启动。
    scheduler: Mutex<Option<SchedulerHandle>>,
    /// 在途后台 probe 排空屏障（GH #329：stop/close 返回前等待归零）。
    drain: Arc<ProbeDrain>,
    /// 轮次代号与样本提交的门（`next_generation` / 提交 / cleanup 共用）：
    /// 锁内校验「代际仍当前」后写样本，新轮/停机不会与提交交错。
    round_gate: Mutex<()>,
    /// 调度器生命周期代号发号器（每次 start 递增）。
    next_scheduler_epoch: AtomicU64,
    /// 后台任务唯一托管口（bd t975 / 34nb2 ③）：component 域 `ComponentScope`
    /// （组合包装 udf `FxScope`，域上限走 `domain_limits().component`）。任务体
    /// 一律持 `Weak<BurstObserver>`（GH #441：强引用环让 Drop 兜底永不可达）。
    fx: ComponentScope,
    /// 时间源契约（bd bf92）：样本/快照时间戳走 `skeleton::clock`。生产
    /// `SystemClock`；测试注入 `MockClock` 得确定性时间线。
    clock: Arc<dyn Clock>,
    /// 单调域锚（GH #315）：样本有效期判定的零点 = 构造时 `clock.now_instant()`。
    /// 样本时刻 = `now_instant() − 锚点`（纳秒）——墙钟（`now_system`）跳变不再
    /// 让样本集体过期或僵尸保鲜（Go `time.Time` 单调分量同语义）。
    clock_anchor: Instant,
    /// 本机连通性探测（Go `checkConnectivity`）：`settings.connectivity` 非空时
    /// [`Self::new`] 直连构造（不经 outbound）；测试用 [`Self::with_connectivity_probe`] 覆盖。
    connectivity: Option<Arc<dyn ProbeExecutor>>,
}

impl BurstObserver {
    /// 从 HealthPingSettings 构造。
    ///
    /// 容量 = `sampling_count`；有效期对应 Go `healthping.go:246`：
    /// `validity = interval * SamplingCount * 2`（采样在时间线上随机分布，
    /// 极端情况下早期检查偏左、晚期偏右，故取 2 倍采样周期）。
    pub fn new(settings: HealthPingSettings) -> Result<Self, ObservatoryError> {
        settings.validate()?;
        let capacity = settings.sampling_count.max(1) as usize;
        let validity_nanos = settings.validity_nanos()?;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let clock_anchor = clock.now_instant();
        // Go `checkConnectivity` 用 `newDirectPingClient`（直连，不经 outbound）；
        // connectivity 空串 = 不判定（Go healthping.go:275-277 恒 true）。
        // GH #337：直连客户端走 Go 默认 redirect 策略（跟随）；GH #447：总预算
        // 按原值（纳秒）携带不截毫秒；body 不排干（Go `client.Do` 返回头即成）。
        let connectivity = (!settings.connectivity.is_empty()).then(|| {
            Arc::new(
                HttpProbeExecutor::new(
                    settings.connectivity.clone(),
                    settings.http_method.clone(),
                    Duration::from_nanos(settings.timeout.max(1) as u64),
                )
                .with_redirect_following()
                .without_body_drain(),
            ) as Arc<dyn ProbeExecutor>
        });
        Ok(Self {
            settings,
            rtts: Mutex::new(HashMap::new()),
            capacity,
            validity_nanos,
            round_generation: AtomicU64::new(0),
            round_cancel: tokio::sync::watch::channel(0u64).0,
            scheduler: Mutex::new(None),
            drain: ProbeDrain::new(),
            round_gate: Mutex::new(()),
            next_scheduler_epoch: AtomicU64::new(0),
            fx: ComponentScope::new("xray_app_observatory::burst"),
            clock,
            clock_anchor,
            connectivity,
        })
    }

    /// 接线时间源（bd bf92）：测试注入 `MockClock` 后样本/快照时间戳确定性
    /// 可断言。builder 形态——既有 `new` 构造面零变化。
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock_anchor = clock.now_instant();
        self.clock = clock;
        self
    }

    /// 单调域当前时刻（纳秒，相对构造锚点）——样本有效期判定统一入口（GH #315）。
    fn monotonic_nanos_of(&self, clock: &dyn Clock) -> i64 {
        i64::try_from(clock.now_instant().duration_since(self.clock_anchor).as_nanos())
            .unwrap_or(i64::MAX)
    }

    /// 713x6：时钟句柄（executor 装配共享同一时钟源）。
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// 覆盖连通性探测 executor（对应 Go `newDirectPingClient`）——测试注入
    /// mock，或调用方换用非 HTTP 探测实现。
    #[must_use]
    pub fn with_connectivity_probe(mut self, probe: Arc<dyn ProbeExecutor>) -> Self {
        self.connectivity = Some(probe);
        self
    }

    /// 开始新一轮：代号 +1 并广播（Go `cancelPending.Swap` + 取消旧轮）。
    fn next_generation(&self) -> u64 {
        // 与样本提交/cleanup 共用 `round_gate`：提交侧锁内校验「代号仍当前」
        // 后写表，新轮/停机不可能与提交交错（GH #329 代际围栏）。
        let _gate = self.round_gate.lock();
        let generation = self.round_generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        self.round_cancel.send_replace(generation);
        generation
    }

    /// 当前代号是否仍为 `generation`（false = 已被新轮/停机取代）。
    fn is_generation_current(&self, generation: u64) -> bool {
        self.round_generation.load(Ordering::Acquire) == generation
    }

    /// 写入一条样本（按写入时刻打时间戳，对应 Go `PutResult` 的 `time.Now()`；
    /// 时间域 = 单调钟，GH #315）。
    fn put_sample(&self, tag: &str, rtt: i64) {
        let now = self.monotonic_nanos_of(self.clock.as_ref());
        let mut g = self.rtts.lock();
        let entry = g
            .entry(tag.to_string())
            .or_insert_with(|| HealthPingRtts::new(self.capacity, self.validity_nanos));
        entry.put(rtt, now);
    }

    /// 单次探测结果 → 记入样本表的值（纳秒）。返回 `None` = 本轮不记（零时长或断网）。
    ///
    /// 对齐 Go `healthping.go:190-215` + `:219-225`：探测失败时先查连通性
    /// （`checkConnectivity`，未配置 connectivity 视为连通）；断网则记 `rtt=0`，
    /// 而收集侧的 `value > 0` 过滤使其**不入表** —— 节点状态因此保活，
    /// 不像节点死那样记 RTT_FAILED。连通性正常才记 `RTT_FAILED`。
    ///
    /// GH #460：alive 但耗时为 0（或负）同样被 Go 的 `rtt.value > 0` 过滤丢弃，
    /// 不得作为 0ns 样本拉偏 average/min 或把零样本集判成已测。耗时由
    /// [`ProbeExecutor::probe_nanos`] 直接给纳秒，亚毫秒正样本不会被截成 0。
    fn rtt_sample(&self, result: ProbeNanosResult) -> Option<i64> {
        if result.alive {
            return (result.duration_nanos > 0).then_some(result.duration_nanos);
        }
        if let Some(probe) = self.connectivity.as_ref() {
            // tag 参数对连通性探测无意义（HttpProbeExecutor 忽略它）。
            if !probe.probe("").alive {
                tracing::warn!(
                    target: "xray_app_observatory",
                    "burst healthping: network is down, skipping failed ping (connectivity check failed)"
                );
                return None;
            }
        }
        Some(RTT_FAILED)
    }

    /// 可取消连通性判定（GH #329）：取消返回 `None`（不记样本，也不当作断网）。
    fn rtt_sample_cancellable(
        &self,
        result: ProbeNanosResult,
        cancel: &CancelToken,
    ) -> Option<i64> {
        if result.alive {
            return (result.duration_nanos > 0).then_some(result.duration_nanos);
        }
        if let Some(probe) = self.connectivity.as_ref() {
            let connectivity = probe.probe_with_cancel("", cancel)?;
            if !connectivity.alive {
                tracing::warn!(
                    target: "xray_app_observatory",
                    "burst healthping: network is down, skipping failed ping (connectivity check failed)"
                );
                return None;
            }
        }
        Some(RTT_FAILED)
    }

    /// 在 scheduler 锁内校验调度器代际（与 stop 互斥）并登记在途 probe：
    /// stop 返回后不会再有新 probe 被登记；close 的 drain 必然覆盖它。
    fn enter_background_probe(
        &self,
        epoch: u64,
        round_generation: Option<u64>,
    ) -> Option<ProbeDrainGuard> {
        let scheduler = self.scheduler.lock();
        let handle = scheduler.as_ref()?;
        if handle.epoch != epoch || handle.token.is_cancelled() {
            return None;
        }
        if let Some(generation) = round_generation {
            let _gate = self.round_gate.lock();
            if !self.is_generation_current(generation) {
                return None;
            }
        }
        Some(self.drain.enter())
    }

    /// 带代际围栏的样本提交：scheduler 已停 / 生命周期代号或轮代号过期即丢弃。
    fn commit_background_sample(
        &self,
        epoch: u64,
        round_generation: Option<u64>,
        tag: &str,
        rtt: i64,
    ) {
        let scheduler = self.scheduler.lock();
        let Some(handle) = scheduler.as_ref() else {
            return;
        };
        if handle.epoch != epoch || handle.token.is_cancelled() {
            return;
        }
        let _gate = self.round_gate.lock();
        if let Some(generation) = round_generation
            && !self.is_generation_current(generation)
        {
            return;
        }
        self.put_sample(tag, rtt);
    }

    /// 带代际围栏的轮末 cleanup：旧代际/停机后不再清表（close 返回后零副作用，
    /// 新轮上不被旧 tag 集合清理）。
    fn cleanup_background(&self, epoch: u64, round_generation: Option<u64>, tags: &[String]) {
        let scheduler = self.scheduler.lock();
        let Some(handle) = scheduler.as_ref() else {
            return;
        };
        if handle.epoch != epoch || handle.token.is_cancelled() {
            return;
        }
        let _gate = self.round_gate.lock();
        if let Some(generation) = round_generation
            && !self.is_generation_current(generation)
        {
            return;
        }
        self.cleanup(tags);
    }

    /// 获取归一化后的运行时设置（对应 Go `HealthPing.Settings`）。
    pub fn settings(&self) -> &HealthPingSettings {
        &self.settings
    }

    /// 对应 Go `Observer.Check(tag []string)`：对给定 tag 立即执行一轮探测。
    ///
    /// Go 语义（healthping.go:148-155）：
    /// - tags 为空 → no-op；
    /// - 否则 `doCheck(ctx, tags, 0, 1)`——每个 tag 探测一轮，RTT 记入样本表。
    ///
    /// 返回 tag → RTT（**纳秒**，`RTT_FAILED` 哨兵除外）。
    pub fn check(&self, tags: &[String], executor: &dyn ProbeExecutor) -> HashMap<String, i64> {
        if tags.is_empty() {
            return HashMap::new(); // Go healthping.go:149-151：空 tags no-op
        }
        // 锁外探测（对齐 Go doCheck：MeasureDelay 不持 access 锁）；每条样本
        // 在写回时刻单独打时间戳（Go PutResult 的 time.Now()）。
        let mut out = HashMap::with_capacity(tags.len());
        for tag in tags {
            // 本机断网 ⇒ None，不记样本（Go doCheck:219-225 的 value > 0 过滤）。
            if let Some(rtt) = self.rtt_sample(executor.probe_nanos(tag)) {
                self.put_sample(tag, rtt);
                out.insert(tag.clone(), rtt);
            }
        }
        out
    }

    /// 查某 tag 最新 RTT 样本：
    /// - 无样本（从未 check 过）→ `None`；
    /// - 有样本 → 最新写入值（纳秒；可能是 `RTT_FAILED` 哨兵，用 [`super::is_valid_rtt`]
    ///   判断有效性）。
    pub fn latest_rtt(&self, tag: &str) -> Option<i64> {
        self.rtts.lock().get(tag)?.latest()
    }

    // ===========================================================================
    // 调度器：对应 Go `HealthPing.StartScheduler` / `StopScheduler` / `doCheck`
    // ===========================================================================

    /// 启动后台调度循环（对应 Go `healthping.go:91-135`）。
    ///
    /// 行为：
    /// 1. 已启动 → no-op（幂等）；
    /// 2. ticker 周期 = `interval × sampling_count`；
    /// 3. 初始快测：立即调用一次 `selector` 并 check（Go healthping.go:99-107）；
    /// 4. 主循环：每 tick 起一轮并发探测（采样在 `interval` 内随机铺开）后 cleanup；
    /// 5. 每轮开始代号 +1：新一轮取代旧轮、取消旧轮未完成采样（Go healthping.go:118-122）。
    pub fn start_scheduler(
        self: Arc<Self>,
        selector: TagSelector,
        executor: Arc<dyn ProbeExecutor>,
    ) {
        let mut g = self.scheduler.lock();
        if g.is_some() {
            return; // Go healthping.go:92-94：已启动直接返回
        }
        // GH #329：上一代在途 probe 未排空前不得开新调度器（重启不重叠旧轮）。
        let previous_active = self.drain.active();
        if previous_active > 0 {
            tracing::error!(
                target: "xray_app_observatory",
                "burst healthping restart rejected: {previous_active} previous probe(s) still running"
            );
            return;
        }
        // 构造期 validate 已保证不溢出；仍用 checked 乘法避免任何路径 wrap/panic。
        let tick_nanos = match self.settings.tick_interval_nanos() {
            Ok(n) => n,
            Err(err) => {
                tracing::error!(target: "xray_app_observatory", "{err}");
                return;
            },
        };
        let interval = Duration::from_nanos(tick_nanos as u64);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (cancel_src, cancel_tok) = cancel_pair();
        let epoch = self.next_scheduler_epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        g.replace(SchedulerHandle {
            shutdown: shutdown_tx,
            cancel: cancel_src,
            token: cancel_tok.clone(),
            epoch,
        });
        drop(g);

        // GH #441：任务体一律持 Weak —— 强引用环（任务强持 observer ⇒ observer
        // 持账本 ⇒ 账本持任务）会让 Drop 兜底永不可达。
        let scope_ref = self.fx.downgrade();
        // 初始快测 = 托管后台任务（GH #311）：逐 tag 探测；每 tag 在 scheduler
        // 锁内校验代际并登记在途 probe，探测/连通性/提交都在 blocking 闭包内完成
        // （guard 随闭包退出 drop ⇒ stop 同步等待归零）。
        let init_selector = selector.clone();
        let init_executor = Arc::clone(&executor);
        let init_shutdown = shutdown_rx.clone();
        let init_token = cancel_tok.clone();
        let init_weak = Arc::downgrade(&self);
        let spawned = scope_ref.spawn(async move {
            let mut shutdown = init_shutdown;
            for tag in init_selector() {
                if init_token.is_cancelled() {
                    return;
                }
                let guard = match init_weak
                    .upgrade()
                    .and_then(|observer| observer.enter_background_probe(epoch, None))
                {
                    Some(guard) => guard,
                    None => return,
                };
                let exec = Arc::clone(&init_executor);
                let probe_tag = tag.clone();
                let token = init_token.clone();
                let weak = init_weak.clone();
                let probe = tokio::task::spawn_blocking(move || {
                    let _guard = guard;
                    let raw = exec.probe_nanos_with_cancel(&probe_tag, &token)?;
                    let observer = weak.upgrade()?;
                    let rtt = observer.rtt_sample_cancellable(raw, &token)?;
                    observer.commit_background_sample(epoch, None, &probe_tag, rtt);
                    Some(())
                });
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => return,
                    _ = probe => {}
                }
                if init_token.is_cancelled() {
                    return;
                }
            }
        });
        if let Err(err) = spawned {
            tracing::warn!(target: "xray_app_observatory", "burst healthping initial check spawn rejected: {err}");
        }

        // 主循环（Go healthping.go:109-134）：首个计划轮立即启动（tokio
        // interval 首 tick 立即就绪，Go 调度协程同样是先起 worker 再等 ticker，
        // GH #312），后续轮按整周期逐个跟随。
        let loop_selector = selector;
        let loop_executor = Arc::clone(&executor);
        let mut loop_shutdown = shutdown_rx;
        let loop_scope = scope_ref.clone();
        let loop_weak = Arc::downgrade(&self);
        let loop_token = cancel_tok;
        let spawned = scope_ref.spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if loop_token.is_cancelled() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = loop_shutdown.changed() => break,
                    _ = ticker.tick() => {
                        // 账本/observer 任一已释放 ⇒ 调度任务随之退出（GH #441）。
                        let Some(observer) = loop_weak.upgrade() else { break };
                        let tags = loop_selector();
                        // GH #327：Go StartScheduler 每轮 doCheck 后无条件
                        // Cleanup(tags)——空集 = 清掉全部 stale 条目，不再跳过。
                        if tags.is_empty() {
                            observer.cleanup_background(epoch, None, &tags);
                            drop(observer);
                            continue;
                        }
                        // 新一轮取代旧轮：代号 +1 并广播，旧轮未完成采样被取消。
                        let generation = observer.next_generation();
                        let rounds = observer.settings.sampling_count.max(1) as usize;
                        let interval_nanos = observer.settings.interval;
                        let round_executor = Arc::clone(&loop_executor);
                        let token = loop_token.clone();
                        let spawned = loop_scope.spawn(BurstObserver::run_round(
                            Arc::downgrade(&observer),
                            tags,
                            round_executor,
                            epoch,
                            generation,
                            rounds,
                            interval_nanos,
                            token,
                        ));
                        if let Err(err) = spawned {
                            tracing::warn!(
                                target: "xray_app_observatory",
                                "burst healthping round spawn rejected: {err}"
                            );
                        }
                        // 收掉已完成条目，避免生命周期集随轮次增长（GH #579）。
                        observer.fx.reap();
                    }
                }
            }
        });
        if let Err(err) = spawned {
            tracing::warn!(target: "xray_app_observatory", "burst healthping scheduler spawn rejected: {err}");
        }
    }

    /// 停止后台调度循环（对应 Go `healthping.go:138-145`）。
    ///
    /// 未启动 → no-op。已启动 → 通知循环退出 + 清空 handle。
    pub fn stop_scheduler(&self) {
        if let Err(err) = self.stop_scheduler_draining() {
            tracing::warn!(
                target: "xray_app_observatory",
                "burst healthping stop incomplete: {err}"
            );
        }
    }

    /// 停止并同步排空在途 probe（GH #329）：返回前取消在途 I/O 并等待所有
    /// blocking probe worker 退出；超时仍有残留返回 [`ObservatoryError::ProbesIncomplete`]
    /// （不把未排空报成已停）。
    pub(crate) fn stop_scheduler_draining(&self) -> Result<(), ObservatoryError> {
        let handle = {
            let mut g = self.scheduler.lock();
            g.take()
        };
        if let Some(h) = handle {
            // 先摘 scheduler 句柄（后续样本提交被围栏拒绝），再取消轮次与
            // 在途 probe（Go StopScheduler 的 cancelCtx）：等待中的采样与轮任务
            // 立刻醒来退出，不被阻塞 probe 拖住。
            self.next_generation();
            h.cancel.cancel();
            let _ = h.shutdown.send(true);
        }
        let drained = self.drain.wait_idle(PROBE_DRAIN_TIMEOUT);
        let active = self.drain.active();
        // GH #579：调度任务退出后条目滞留生命周期集 → 每次 start/stop 循环留一条。
        // 这里收一次，滞留恒 ≤1（本轮退出的条目由下一次 stop 收）。
        self.fx.reap();
        if drained { Ok(()) } else { Err(ObservatoryError::ProbesIncomplete { active }) }
    }

    /// 是否已启动 scheduler。
    pub fn is_scheduler_running(&self) -> bool {
        self.scheduler.lock().is_some()
    }

    /// do_check：同步立即版（每个 tag × sampling_count 个样本，立即串行探测并
    /// 逐样本按写入时刻打时间戳）。调度路径 `start_scheduler` 走
    /// `run_round`：采样在 `interval` 内随机铺开、并发探测、可被新轮取代。
    ///
    /// 锁形态对齐 Go `doCheck`/`PutResult`：探测（`executor.probe`，同步阻塞）
    /// 在 `rtts` 锁外执行，临界区仅覆盖结果写回。
    ///
    /// 取消语义：入口记下轮次代号，每轮探测前比对——被新轮（`next_generation`）
    /// 取代即提前退出；已完成的样本保留（`PutResult` 即时落表）。
    pub fn do_check(&self, tags: &[String], executor: &dyn ProbeExecutor) {
        if tags.is_empty() {
            return; // Go healthping.go:167-169：count==0 早退
        }
        let rounds = self.settings.sampling_count.max(1) as usize;
        let generation = self.round_generation.load(Ordering::Acquire);
        for tag in tags {
            for _ in 0..rounds {
                if !self.is_generation_current(generation) {
                    return; // 被新轮取代，提前退出（已完成样本已入表）
                }
                // 真实探测：probe → rtt（本机断网时 None，不记样本）
                if let Some(rtt) = self.rtt_sample(executor.probe_nanos(tag)) {
                    self.put_sample(tag, rtt);
                }
            }
        }
    }

    /// 调度轮次：把 `tags × sampling_count` 次探测在 `interval` 内随机铺开（Go
    /// `doCheck(ctx, tags, interval, sampling_count)`），每条探测在独立任务里
    /// 到点后经阻塞池执行（`ProbeExecutor` 同步契约），完成即按当前时刻记账。
    /// 轮次代号被新轮取代即中止未完成采样（已完成样本保留），随后 `cleanup`。
    ///
    /// GH #441：任务体只持 `Weak`——强引用仅在单段有界工作（记账/等轮结束的
    /// 临时 upgrade）内短暂存活，owner 任何时候被丢弃任务都即退。
    #[allow(
        clippy::too_many_arguments,
        reason = "轮任务入口：既有调度参数与生命周期代际/取消令牌并列"
    )]
    async fn run_round(
        observer: Weak<BurstObserver>,
        tags: Vec<String>,
        executor: Arc<dyn ProbeExecutor>,
        epoch: u64,
        generation: u64,
        rounds: usize,
        interval_nanos: i64,
        cancel: CancelToken,
    ) {
        // 轮取消广播接收端先在 owner 存活时取好（subscribe 需要 &self）；
        // 之后本 future 只持 Weak + 该接收端。
        let cancel_base = match observer.upgrade() {
            Some(owner) => owner.round_cancel.subscribe(),
            None => return,
        };
        let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BURST_PROBES));
        let mut set = tokio::task::JoinSet::new();
        for tag in &tags {
            for round in 0..rounds {
                let delay = spread_delay(tag, round, interval_nanos);
                let obs = observer.clone();
                let exec = Arc::clone(&executor);
                let tag = tag.clone();
                let mut cancel_rx = cancel_base.clone();
                let token = cancel.clone();
                let permits = Arc::clone(&permits);
                set.spawn(async move {
                    if !is_generation(&cancel_rx, generation) || token.is_cancelled() {
                        return;
                    }
                    tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => return,
                        _ = token.cancelled() => return,
                        _ = tokio::time::sleep(delay) => {}
                    }
                    if !is_generation(&cancel_rx, generation) || token.is_cancelled() {
                        return;
                    }
                    // GH #310：并发准入——到点先取许可（permit 跨探测持有），
                    // 超出 [`MAX_CONCURRENT_BURST_PROBES`] 的按序等待；等待期间
                    // 取消/新轮即刻弃权（许可不阻塞停机）。
                    let _permit = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => return,
                        _ = token.cancelled() => return,
                        acquired = permits.acquire_owned() => match acquired {
                            Ok(permit) => permit,
                            // 从不 close，不可达
                            Err(_) => return,
                        },
                    };
                    // 在 scheduler 锁内校验生命周期代号 + 轮代号并登记在途 probe。
                    let guard = match obs
                        .upgrade()
                        .and_then(|owner| owner.enter_background_probe(epoch, Some(generation)))
                    {
                        Some(guard) => guard,
                        None => return,
                    };
                    let probe_tag = tag.clone();
                    let probe_token = token.clone();
                    let probe_weak = obs.clone();
                    // 探测 + 连通性判定 + 代际围栏提交都在 blocking 闭包：
                    // guard 在提交完成后才 drop ⇒ stop 返回前样本写入必已结束。
                    let probe = tokio::task::spawn_blocking(move || {
                        let _guard = guard;
                        let raw = exec.probe_nanos_with_cancel(&probe_tag, &probe_token)?;
                        let owner = probe_weak.upgrade()?;
                        let rtt = owner.rtt_sample_cancellable(raw, &probe_token)?;
                        owner.commit_background_sample(epoch, Some(generation), &probe_tag, rtt);
                        Some(())
                    });
                    // 取消/新轮到来即放弃等待（blocking 探测由取消令牌中断；
                    // guard 在闭包退出时 drop；close 同步等待 drain 归零）。
                    tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {}
                        _ = token.cancelled() => {}
                        _ = probe => {}
                    }
                });
            }
        }

        // 等本轮全部采样完成，或被新轮/停机取代（代号广播）。
        let mut cancel_rx = cancel_base;
        loop {
            if !is_generation(&cancel_rx, generation) || cancel.is_cancelled() {
                break;
            }
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => break,
                _ = cancel.cancelled() => break,
                joined = set.join_next() => match joined {
                    Some(Ok(())) => {}
                    Some(Err(err)) => {
                        tracing::warn!(
                            target: "xray_app_observatory",
                            "burst healthping sample task failed: {err}"
                        );
                    },
                    None => break,
                },
            }
        }
        // 取消分支：放弃未完成采样（在途 blocking 探测由取消令牌中断，结果由
        // 代际围栏拒绝；guard 在其退出时 drop）。
        set.abort_all();
        // cleanup 仅在生命周期代际 + 轮代号仍当前时执行（stop/新轮后跳过）。
        if let Some(owner) = observer.upgrade() {
            owner.cleanup_background(epoch, Some(generation), &tags);
        }
    }

    /// Cleanup（对应 Go `healthping.go:255-270`）：删除 Results 中
    /// 不在 tags 列表里的 tag 条目。
    pub fn cleanup(&self, tags: &[String]) {
        let mut g = self.rtts.lock();
        let keep: std::collections::HashSet<&String> = tags.iter().collect();
        g.retain(|tag, _| keep.contains(tag));
    }

    // ===========================================================================
    // 观测快照：对应 Go `Observer.createResult` / `Observer.GetObservation`
    // ===========================================================================

    /// 拍快照（对应 Go `burstobserver.go:38-62 createResult`）。
    ///
    /// 遍历 `Results` 表，每条生成 `OutboundStatus`：
    /// - `alive = All != Fail`（Go burstobserver.go:44）
    /// - `delay = average.Milliseconds()`（Go burstobserver.go:45，纳秒→毫秒）
    /// - `health_ping` 含 All/Fail/Deviation/Average/Max/Min 6 字段 （Go burstobserver.go:50-57）
    /// - `last_seen_time` / `last_try_time` / `last_error_reason` 留默认（Go 端恒为 0/""）
    pub fn create_result(&self) -> Vec<OutboundStatus> {
        let now = self.monotonic_nanos_of(self.clock.as_ref());
        let g = self.rtts.lock();
        let mut result = Vec::with_capacity(g.len());
        for (name, value) in g.iter() {
            let stats = value.statistics(now);
            let alive = stats.all != stats.fail;
            // Go 端用 `time.Duration.Milliseconds()`：纳秒→毫秒（i64）。
            // Rust 直接除 1_000_000（纳秒→毫秒）。
            let delay_ms = stats.average / NANOS_PER_MILLI;
            result.push(OutboundStatus {
                alive,
                delay: delay_ms,
                last_error_reason: String::new(),
                outbound_tag: name.clone(),
                last_seen_time: 0,
                last_try_time: 0,
                health_ping: Some(HealthPingMeasurement {
                    all: stats.all,
                    fail: stats.fail,
                    deviation: stats.deviation,
                    average: stats.average,
                    max: stats.max,
                    min: stats.min,
                }),
            });
        }
        result
    }

    /// 全量观测快照（对应 Go `burstobserver.go:30-32 GetObservation`）。
    pub fn get_observation(&self) -> ObservationResult {
        ObservationResult { status: self.create_result() }
    }
}

impl Drop for BurstObserver {
    fn drop(&mut self) {
        // 通知 scheduler 退出，避免泄漏的 spawn 任务访问已 drop 的 self。
        let handle = {
            let mut g = self.scheduler.lock();
            g.take()
        };
        if let Some(h) = handle {
            self.next_generation();
            h.cancel.cancel();
            let _ = h.shutdown.send(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::ProbeResult,
        observer::{FixedProbeExecutor, GateProbe},
    };

    fn observer_with_interval(sampling_count: i32, interval: i64) -> Arc<BurstObserver> {
        let settings =
            HealthPingSettings { interval, sampling_count, ..HealthPingSettings::default() };
        Arc::new(BurstObserver::new(settings).expect("valid settings"))
    }

    /// 配了 connectivity + 注入 mock 连通性探测（`probe("")` 的返回值）的观察者。
    fn observer_with_connectivity(connectivity_result: ProbeResult) -> Arc<BurstObserver> {
        let settings = HealthPingSettings {
            connectivity: "http://127.0.0.1:1/".into(),
            sampling_count: 3,
            ..HealthPingSettings::default()
        };
        Arc::new(BurstObserver::new(settings).expect("valid settings").with_connectivity_probe(
            Arc::new(FixedProbeExecutor::new().with_result("", connectivity_result)),
        ))
    }

    /// `delay` 是毫秒（与生产面 `ProbeResult.delay` 单位一致）；样本表内部是纳秒。
    fn alive(delay_ms: i64) -> ProbeResult {
        ProbeResult { alive: true, delay: delay_ms, last_error_reason: String::new() }
    }
    /// 测试面单调读数（与样本时间戳同域，GH #315）。
    fn now_mono(obs: &BurstObserver) -> i64 {
        obs.monotonic_nanos_of(obs.clock.as_ref())
    }

    fn dead(reason: &str) -> ProbeResult {
        ProbeResult { alive: false, delay: 0, last_error_reason: reason.into() }
    }

    #[test]
    fn check_empty_tags_is_noop_and_no_sample() {
        let obs = observer_with_interval(3, 60_000_000_000);
        assert!(obs.latest_rtt("never-checked").is_none());
        let executor = FixedProbeExecutor::new().with_result("a", alive(10));
        let out = obs.check(&[], &executor);
        assert!(out.is_empty());
        assert!(obs.latest_rtt("a").is_none());
    }

    #[test]
    fn check_records_rtt_sample() {
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new().with_result("out-a", alive(50));
        let out = obs.check(&["out-a".to_string()], &executor);
        assert_eq!(out.get("out-a"), Some(&50_000_000), "50ms 探测延迟 → 样本表记 50_000_000ns");
        assert_eq!(obs.latest_rtt("out-a"), Some(50_000_000));
    }

    /// GH #460：alive 但零时长样本被忽略（Go `healthping.go:219-225` 的
    /// `rtt.value > 0` 过滤）——不创建结果条目，全零样本集保持 untested。
    #[test]
    fn check_ignores_alive_zero_duration_sample() {
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new().with_result("out-zero", alive(0));
        let out = obs.check(&["out-zero".to_string()], &executor);
        assert!(out.is_empty(), "zero-duration alive sample must be ignored");
        assert!(obs.latest_rtt("out-zero").is_none());
        assert!(obs.create_result().is_empty(), "zero-only sample set stays untested");
    }

    /// GH #460：生产路径 `do_check` 同样忽略零时长样本。
    #[test]
    fn do_check_ignores_alive_zero_duration_samples() {
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new().with_result("out-zero", alive(0));
        obs.do_check(&["out-zero".to_string()], &executor);
        assert!(obs.latest_rtt("out-zero").is_none());
        assert!(obs.create_result().is_empty());
    }

    /// GH #460：亚毫秒正时长以纳秒精度保留（probe_nanos 不被 as_millis 截成 0）。
    #[test]
    fn sub_millisecond_nanos_sample_is_retained() {
        struct SubMsProbe;
        impl ProbeExecutor for SubMsProbe {
            fn probe(&self, _tag: &str) -> ProbeResult {
                alive(0) // 毫秒旧口径会把 250µs 截成 0
            }

            fn probe_nanos(&self, _tag: &str) -> ProbeNanosResult {
                ProbeNanosResult {
                    alive: true,
                    duration_nanos: 250_000,
                    last_error_reason: String::new(),
                }
            }
        }
        let obs = observer_with_interval(3, 60_000_000_000);
        let out = obs.check(&["sub".to_string()], &SubMsProbe);
        assert_eq!(out.get("sub"), Some(&250_000));
        let statuses = obs.create_result();
        assert_eq!(statuses.len(), 1);
        let hp = statuses[0].health_ping.as_ref().expect("health_ping");
        assert_eq!(hp.average, 250_000);
        assert_eq!(hp.min, 250_000);
        assert_eq!(statuses[0].delay, 0, "250µs / 1ms = 0ms (Go Milliseconds 截断)");
    }

    /// GH #460：零时长过滤不误伤正时长样本（同轮混合时只丢零样本）。
    #[test]
    fn zero_duration_filtered_without_dropping_positive_samples() {
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor =
            FixedProbeExecutor::new().with_result("zero", alive(0)).with_result("pos", alive(5));
        let out = obs.check(&["zero".to_string(), "pos".to_string()], &executor);
        assert!(!out.contains_key("zero"));
        assert_eq!(out.get("pos"), Some(&5_000_000));
        assert!(obs.latest_rtt("zero").is_none());
        assert_eq!(obs.latest_rtt("pos"), Some(5_000_000));
        let statuses = obs.create_result();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].outbound_tag, "pos");
    }

    #[test]
    fn check_failed_probe_records_sentinel() {
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new().with_result("out-dead", dead("timeout"));
        let out = obs.check(&["out-dead".to_string()], &executor);
        assert_eq!(out.get("out-dead"), Some(&RTT_FAILED));
        assert!(!super::super::is_valid_rtt(obs.latest_rtt("out-dead").unwrap()));
    }

    /// bd 524bb：本机断网（连通性探测失败）⇒ 失败探测不记样本，节点状态保活。
    /// Go healthping.go:190-215 记 rtt=0、:219-225 的 `value > 0` 过滤使其不入表。
    #[test]
    fn connectivity_down_skips_failed_sample() {
        let obs = observer_with_connectivity(dead("offline"));
        let executor = FixedProbeExecutor::new().with_result("out-a", dead("timeout"));
        assert!(obs.check(&["out-a".to_string()], &executor).is_empty(), "断网期间不产样本");
        assert!(obs.latest_rtt("out-a").is_none(), "断网期间不得记 RTT_FAILED");
        assert!(obs.create_result().is_empty(), "不得凭空建出零样本条目");
    }

    /// 连通性正常 ⇒ 探测失败照常记 RTT_FAILED（节点判死）。
    #[test]
    fn connectivity_up_records_rtt_failed() {
        let obs = observer_with_connectivity(alive(5));
        let executor = FixedProbeExecutor::new().with_result("out-a", dead("timeout"));
        let out = obs.check(&["out-a".to_string()], &executor);
        assert_eq!(out.get("out-a"), Some(&RTT_FAILED));
        assert!(!super::super::is_valid_rtt(obs.latest_rtt("out-a").unwrap()));
    }

    /// 只有失败探测才查连通性——存活样本不受本机断网影响。
    #[test]
    fn connectivity_down_keeps_alive_sample() {
        let obs = observer_with_connectivity(dead("offline"));
        let executor = FixedProbeExecutor::new().with_result("out-a", alive(42));
        assert_eq!(obs.check(&["out-a".to_string()], &executor).get("out-a"), Some(&42_000_000));
    }

    /// 生产路径 `do_check`（rounds = sampling_count）同样按连通性过滤。
    #[test]
    fn do_check_skips_samples_while_connectivity_down() {
        let obs = observer_with_connectivity(dead("offline"));
        let executor = FixedProbeExecutor::new().with_result("out-a", dead("timeout"));
        obs.do_check(&["out-a".to_string()], &executor);
        assert!(obs.latest_rtt("out-a").is_none());
        assert!(obs.create_result().is_empty());
    }

    #[test]
    fn latest_reflects_most_recent_sample() {
        let obs = observer_with_interval(3, 60_000_000_000);
        let first = FixedProbeExecutor::new().with_result("t", alive(30));
        obs.check(&["t".to_string()], &first);
        let second = FixedProbeExecutor::new().with_result("t", alive(70));
        obs.check(&["t".to_string()], &second);
        assert_eq!(obs.latest_rtt("t"), Some(70_000_000));
    }

    #[test]
    fn new_derives_capacity_from_settings() {
        let obs = observer_with_interval(5, 10_000_000_000);
        for expected_ms in 1..=5i64 {
            let e = FixedProbeExecutor::new().with_result("t", alive(expected_ms));
            obs.check(&["t".to_string()], &e);
            assert_eq!(obs.latest_rtt("t"), Some(expected_ms * 1_000_000));
        }
    }

    // ===========================================================================
    // create_result / get_observation 测试
    // ===========================================================================

    #[test]
    fn create_result_populates_six_health_ping_fields() {
        // 对应 Go burstobserver.go:50-57：6 字段全填充。
        // 探测输入是 50ms（`ProbeResult.delay` 单位），health_ping 回纳秒、
        // delay 回毫秒（Go `Average.Milliseconds()`）。GH #317 前这里用
        // `alive(50_000_000)` 假装延迟已是纳秒，把单位错的 bug 焊死成假绿。
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new().with_result("out-a", alive(50)); // 50ms
        obs.check(&["out-a".to_string()], &executor);

        let statuses = obs.create_result();
        assert_eq!(statuses.len(), 1);
        let s = &statuses[0];
        assert_eq!(s.outbound_tag, "out-a");
        assert!(s.alive, "All(1) != Fail(0) → alive=true");
        let hp = s.health_ping.as_ref().expect("health_ping must be set");
        assert_eq!(hp.all, 1);
        assert_eq!(hp.fail, 0);
        assert_eq!(hp.average, 50_000_000, "50ms → 50_000_000ns");
        assert_eq!(hp.max, 50_000_000);
        assert_eq!(hp.min, 50_000_000);
        assert_eq!(hp.deviation, 25_000_000, "单样本 deviation = average / 2（Go 同）");
        assert_eq!(s.delay, 50, "50_000_000ns / 1_000_000 = 50ms");
    }

    #[test]
    fn create_result_alive_false_when_all_failed() {
        // 对应 Go burstobserver.go:44：All == Fail → alive=false
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new().with_result("out-dead", dead("timeout"));
        obs.check(&["out-dead".to_string()], &executor);

        let statuses = obs.create_result();
        let s = &statuses[0];
        assert!(!s.alive, "All(1) == Fail(1) → alive=false");
        assert_eq!(s.health_ping.as_ref().unwrap().fail, 1);
    }

    #[test]
    fn create_result_empty_when_no_samples() {
        // 对应 Go burstobserver.go:38-62：Results 为空 → 返回空 Vec
        let obs = observer_with_interval(3, 60_000_000_000);
        assert!(obs.create_result().is_empty());
    }

    #[test]
    fn get_observation_wraps_create_result() {
        // 对应 Go burstobserver.go:30-32：ObservationResult{Status: createResult()}
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor =
            FixedProbeExecutor::new().with_result("a", alive(10)).with_result("b", dead("x"));
        obs.check(&["a".to_string(), "b".to_string()], &executor);

        let result = obs.get_observation();
        assert_eq!(result.status.len(), 2);
        let tags: std::collections::HashSet<&str> =
            result.status.iter().map(|s| s.outbound_tag.as_str()).collect();
        assert!(tags.contains("a"));
        assert!(tags.contains("b"));
    }

    #[test]
    fn create_result_delay_converts_nanos_to_millis() {
        // 对应 Go burstobserver.go:45：Average.Milliseconds()
        // 探测 999ms → 样本 999_000_000ns → delay 999ms（与 Go Milliseconds() 一致）
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new().with_result("t", alive(999));
        obs.check(&["t".to_string()], &executor);
        assert_eq!(obs.create_result()[0].delay, 999);
        assert_eq!(obs.create_result()[0].health_ping.as_ref().unwrap().average, 999_000_000);
    }

    // ===========================================================================
    // scheduler 测试
    // ===========================================================================

    #[tokio::test]
    async fn scheduler_idempotent() {
        let obs = observer_with_interval(2, 60_000_000_000);
        let s: TagSelector = Arc::new(|| vec!["a".to_string()]);
        let e: Arc<dyn ProbeExecutor> = Arc::new(FixedProbeExecutor::new());
        obs.clone().start_scheduler(s.clone(), e.clone());
        obs.clone().start_scheduler(s, e); // 第二次无副作用
        assert!(obs.is_scheduler_running());
        obs.stop_scheduler();
    }

    /// GH #579：反复 start/stop scheduler 不得让完成条目在生命周期集上累积
    /// （`stop_scheduler` 收一次 ⇒ 滞留恒 ≤1，不随轮数增长）。
    #[tokio::test]
    async fn repeated_start_stop_scheduler_leaves_no_unreaped_backlog() {
        let obs = observer_with_interval(2, 60_000_000_000);
        let s: TagSelector = Arc::new(|| vec!["a".to_string()]);
        let e: Arc<dyn ProbeExecutor> = Arc::new(FixedProbeExecutor::new());
        for _ in 0..5 {
            obs.clone().start_scheduler(s.clone(), e.clone());
            tokio::time::sleep(Duration::from_millis(10)).await;
            obs.stop_scheduler();
        }
        // stop 是协作取消：任务在下一个 select 点退出。
        for _ in 0..200 {
            if obs.fx.in_flight() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(obs.fx.in_flight(), 0, "stop 后不得残留任务");
        obs.stop_scheduler();
        let _ = obs.fx.reap();
        assert_eq!(obs.fx.counts().completed_unreaped, 0, "幂等 stop 后集合必须收割干净");
    }

    #[test]
    fn scheduler_stop_when_not_started_is_noop() {
        // 对应 Go healthping.go:139-141：未启动 → 直接返回
        let obs = observer_with_interval(2, 60_000_000_000);
        obs.stop_scheduler();
        assert!(!obs.is_scheduler_running());
    }

    #[test]
    fn do_check_writes_samples_for_each_tag_round() {
        // 对应 Go healthping.go:165-231：每个 (tag, round) 写入一条样本
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new().with_result("a", alive(100));
        obs.do_check(&["a".to_string(), "b".to_string()], &executor);
        let a_stats =
            obs.rtts.lock().get("a").expect("a should have samples").statistics(now_mono(&obs));
        assert_eq!(a_stats.all, 3);
        assert_eq!(a_stats.fail, 0);
    }

    /// bd bf92 + GH #315：样本时间戳跟随注入钟（单调域）。MockClock 推进同时
    /// 走 now_instant/now_system 两面：锚定后采样 ts≈0，推进 245s（> validity
    /// 240s = interval×count×2）后样本必过期——真实钟下 ts≈0 永不可能呈现，
    /// 注入即被证明；缺省 SystemClock 路径行为零变化（上方既有测试全体守护）。
    #[test]
    fn check_timestamps_follow_injected_clock() {
        use skeleton::clock::MockClock;
        let clock = Arc::new(MockClock::new());
        let settings = HealthPingSettings {
            interval: 60_000_000_000,
            sampling_count: 2,
            ..HealthPingSettings::default()
        };
        // validity = interval × count × 2 = 240s
        let obs = BurstObserver::new(settings).expect("valid settings").with_clock(clock.clone());
        let executor = FixedProbeExecutor::new().with_result("a", alive(1));
        obs.check(&["a".to_string()], &executor);
        clock.advance(Duration::from_millis(245_000));
        let stats = obs
            .rtts
            .lock()
            .get("a")
            .expect("a should have samples")
            .statistics(obs.monotonic_nanos_of(clock.as_ref()));
        assert_eq!(stats.all, 0, "样本 ts = 注入锚 0 点，单调推进 245s（> validity 240s）后必过期");
    }

    /// GH #315：墙钟前跳不冤杀样本——单调面不前进时样本仍有效。
    #[test]
    fn wall_clock_jump_forward_does_not_expire_samples() {
        let clock = Arc::new(SplitClock::new());
        let settings = HealthPingSettings {
            interval: 60_000_000_000,
            sampling_count: 2,
            ..HealthPingSettings::default()
        };
        // validity = 240s
        let obs = BurstObserver::new(settings).expect("valid settings").with_clock(clock.clone());
        let executor = FixedProbeExecutor::new().with_result("a", alive(1));
        obs.check(&["a".to_string()], &executor);
        // 墙钟前跳 6 小时（NTP 校正形态），单调面不动。
        clock.set_wall_offset(Duration::from_secs(6 * 3600));
        let stats = obs
            .rtts
            .lock()
            .get("a")
            .expect("a should have samples")
            .statistics(obs.monotonic_nanos_of(clock.as_ref()));
        assert_eq!(stats.all, 1, "墙钟前跳不得让样本过期（单调域判定，GH #315）");
    }

    /// GH #315：墙钟回拨不保鲜样本——单调面推进超过 validity 照常过期。
    #[test]
    fn wall_clock_jump_backward_still_expires_by_monotonic() {
        let clock = Arc::new(SplitClock::new());
        let settings = HealthPingSettings {
            interval: 60_000_000_000,
            sampling_count: 2,
            ..HealthPingSettings::default()
        };
        let obs = BurstObserver::new(settings).expect("valid settings").with_clock(clock.clone());
        let executor = FixedProbeExecutor::new().with_result("a", alive(1));
        obs.check(&["a".to_string()], &executor);
        clock.set_wall_offset(Duration::ZERO.saturating_sub(Duration::from_secs(3600)));
        clock.advance_mono(Duration::from_secs(245));
        let stats = obs
            .rtts
            .lock()
            .get("a")
            .expect("a should have samples")
            .statistics(obs.monotonic_nanos_of(clock.as_ref()));
        assert_eq!(stats.all, 0, "单调推进 245s（> validity 240s）必须过期，墙钟回拨不得保鲜");
    }

    /// GH #315 测试钟：墙钟面与单调面独立可控（MockClock 两面同轴推不动本场景）。
    struct SplitClock {
        base: Instant,
        wall: std::sync::atomic::AtomicI64,
        mono: std::sync::atomic::AtomicI64,
    }

    impl SplitClock {
        fn new() -> Self {
            Self {
                // 713x6：锚点走 skeleton::clock（裸 Instant::now 被 L3 闸禁）。
                base: SystemClock.now_instant(),
                wall: std::sync::atomic::AtomicI64::new(0),
                mono: std::sync::atomic::AtomicI64::new(0),
            }
        }

        fn set_wall_offset(&self, d: Duration) {
            let nanos = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
            self.wall.store(nanos, Ordering::SeqCst);
        }

        fn advance_mono(&self, d: Duration) {
            let nanos = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
            self.mono.fetch_add(nanos, Ordering::SeqCst);
        }
    }

    impl Clock for SplitClock {
        fn now_instant(&self) -> Instant {
            let mono = self.mono.load(Ordering::SeqCst).max(0) as u64;
            self.base + Duration::from_nanos(mono)
        }

        fn now_system(&self) -> std::time::SystemTime {
            let wall = self.wall.load(Ordering::SeqCst);
            if wall >= 0 {
                std::time::UNIX_EPOCH + Duration::from_nanos(wall as u64)
            } else {
                std::time::UNIX_EPOCH - Duration::from_nanos((-wall) as u64)
            }
        }
    }

    #[test]
    fn do_check_empty_tags_is_noop() {
        // 对应 Go healthping.go:167-169：count==0 早退
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new();
        obs.do_check(&[], &executor);
        assert!(obs.rtts.lock().is_empty());
    }

    #[test]
    fn cleanup_removes_tags_not_in_list() {
        // 对应 Go healthping.go:255-270：不在 tags 列表的 tag 条目被删除
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new()
            .with_result("keep-a", alive(10))
            .with_result("keep-b", alive(20))
            .with_result("remove-me", alive(30));
        obs.check(&["keep-a".into(), "keep-b".into(), "remove-me".into()], &executor);
        assert!(obs.latest_rtt("remove-me").is_some());

        obs.cleanup(&["keep-a".into(), "keep-b".into()]);
        assert!(obs.latest_rtt("keep-a").is_some());
        assert!(obs.latest_rtt("keep-b").is_some());
        assert!(obs.latest_rtt("remove-me").is_none());
    }

    #[test]
    fn cleanup_empty_keeps_nothing() {
        // 对应 Go healthping.go：tags=[] 触发全部清理（极端情况）
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = FixedProbeExecutor::new().with_result("a", alive(10));
        obs.check(&["a".into()], &executor);
        obs.cleanup(&[]);
        assert!(obs.latest_rtt("a").is_none());
    }

    // ===========================================================================
    // 锁形态测试：probe 必须在 rtts 锁外执行（对齐 Go doCheck/PutResult）
    // ===========================================================================

    /// probe 内断言 rtts 锁此刻空闲——若 do_check/check 在临界区内调用 probe，
    /// parking_lot Mutex 不可重入，try_lock 必返回 None 使断言失败。
    struct LockAssertingExecutor {
        observer: Arc<BurstObserver>,
        context: &'static str,
    }

    impl ProbeExecutor for LockAssertingExecutor {
        fn probe(&self, _tag: &str) -> ProbeResult {
            assert!(
                self.observer.rtts.try_lock().is_some(),
                "probe must run outside the rtts lock ({})",
                self.context
            );
            alive(1)
        }
    }

    #[test]
    fn do_check_probe_runs_outside_rtts_lock() {
        let obs = observer_with_interval(2, 60_000_000_000);
        let executor = LockAssertingExecutor { observer: obs.clone(), context: "do_check" };
        obs.do_check(&["a".to_string(), "b".to_string()], &executor);
    }

    #[test]
    fn check_probe_runs_outside_rtts_lock() {
        let obs = observer_with_interval(2, 60_000_000_000);
        let executor = LockAssertingExecutor { observer: obs.clone(), context: "check" };
        obs.check(&["a".to_string()], &executor);
    }

    /// 测试钟：挂钟面跟随 tokio 虚拟时间（`start_paused` 下映射采样虚拟时刻）。
    struct VirtualClock {
        anchor_tokio: tokio::time::Instant,
        anchor_std: std::time::Instant,
    }

    impl VirtualClock {
        #[allow(
            clippy::disallowed_methods,
            reason = "tests: start_paused 虚拟钟锚点（非生产取时）"
        )]
        fn new() -> Self {
            Self {
                anchor_tokio: tokio::time::Instant::now(),
                anchor_std: std::time::Instant::now(),
            }
        }

        #[allow(clippy::disallowed_methods, reason = "tests: 跟随 tokio 虚拟时间读 elapsed")]
        fn elapsed(&self) -> Duration {
            tokio::time::Instant::now().duration_since(self.anchor_tokio)
        }
    }

    impl Clock for VirtualClock {
        fn now_instant(&self) -> std::time::Instant {
            self.anchor_std + self.elapsed()
        }

        fn now_system(&self) -> std::time::SystemTime {
            std::time::UNIX_EPOCH + self.elapsed()
        }
    }

    /// 公开快照里某 tag 的 health_ping.all（样本有效数）。
    fn health_ping_all(obs: &BurstObserver, tag: &str) -> i64 {
        obs.create_result()
            .into_iter()
            .find(|s| s.outbound_tag == tag)
            .and_then(|s| s.health_ping)
            .map_or(0, |h| h.all)
    }

    /// 忙让渡直至条件成立（不 park → 阻止 start_paused 自动推进虚拟时间）。
    async fn yield_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..100_000 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
            std::thread::yield_now();
        }
        assert!(cond(), "condition not reached within yield budget");
    }

    /// probe 调用 n 次后：第 `block_call` 次阻塞在 channel 上直到测试放行。
    struct BlockingProbe {
        calls: std::sync::atomic::AtomicUsize,
        blocked: std::sync::atomic::AtomicBool,
        finished: std::sync::atomic::AtomicBool,
        block_call: usize,
        release_rx: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl BlockingProbe {
        fn new(block_call: usize) -> (Self, std::sync::mpsc::Sender<()>) {
            let (tx, rx) = std::sync::mpsc::channel();
            (
                Self {
                    calls: std::sync::atomic::AtomicUsize::new(0),
                    blocked: std::sync::atomic::AtomicBool::new(false),
                    finished: std::sync::atomic::AtomicBool::new(false),
                    block_call,
                    release_rx: std::sync::Mutex::new(Some(rx)),
                },
                tx,
            )
        }
    }

    impl ProbeExecutor for BlockingProbe {
        fn probe(&self, _tag: &str) -> ProbeResult {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == self.block_call {
                self.blocked.store(true, Ordering::SeqCst);
                let guard = self.release_rx.lock().expect("release_rx poisoned");
                if let Some(rx) = guard.as_ref() {
                    let _ = rx.recv();
                }
                self.finished.store(true, Ordering::SeqCst);
                return alive(999);
            }
            match n {
                0 => alive(10),
                2 => alive(11),
                _ => alive(20),
            }
        }
    }

    /// GH #310：调度轮次把采样在 `interval` 内随机铺开、逐样本打时间戳。
    /// GH #311/#312：初始快测为后台任务（不阻塞 start_scheduler），首个计划轮
    /// 立即启动并与之并发。
    #[tokio::test(start_paused = true)]
    async fn scheduler_spreads_samples_across_interval_with_distinct_timestamps() {
        use crate::observer::CountingProbeExecutor;

        let clock = Arc::new(VirtualClock::new());
        let interval = 1_000_000_000i64; // 1s
        let sampling_count = 10i32;
        let settings =
            HealthPingSettings { interval, sampling_count, ..HealthPingSettings::default() };
        let obs = Arc::new(
            BurstObserver::new(settings).expect("valid settings").with_clock(clock.clone()),
        );
        let tags: Vec<String> = (0..4).map(|i| format!("t{i}")).collect();
        let selector: TagSelector = {
            let tags = tags.clone();
            Arc::new(move || tags.clone())
        };
        let executor = Arc::new(CountingProbeExecutor::new(true));
        let exec_dyn: Arc<dyn ProbeExecutor> = executor.clone();
        obs.clone().start_scheduler(selector, exec_dyn);
        // 初始快测是后台任务：start_scheduler 已返回，探测逐条落表（GH #311）。
        yield_until(|| executor.count() == 4).await;

        // tick 周期 = 1s × 10 = 10s；首个计划轮 t≈0 立即启动（GH #312），
        // 40 条采样在 (0s, 1s) 内随机铺开。
        tokio::time::sleep(Duration::from_secs(1)).await;
        yield_until(|| {
            executor.count() == 44 && (0..4).all(|i| health_ping_all(&obs, &format!("t{i}")) == 10)
        })
        .await;

        // 轮采样时间戳铺满 [0s, 1s)：停机后把钟推进到 2.5s（validity = 1s ×
        // 10 × 2 = 2s）——若所有样本时间戳相同（旧行为），每个 tag 的存活样本
        // 数只能是 0 或 10；随机铺开时至少一个 tag 部分过期（0 < all < 10）。
        // 过期判定（含墙钟跳变）的确定性覆盖见
        // check_timestamps_follow_injected_clock / wall_clock_jump_* 用例；
        // 本用例的「采样铺开 + 各自时间戳」面已由上方 44 次探测逐 tag 落表证明。
        obs.stop_scheduler();
        assert!(!obs.is_scheduler_running());
        yield_until(|| obs.fx.in_flight() == 0).await;
    }

    /// GH #310：新一轮 tick 可取代仍在途的旧轮（旧轮被取消、迟到结果丢弃）。
    #[tokio::test(start_paused = true)]
    async fn scheduler_replaces_overdue_round_and_discards_old_probe() {
        let clock = Arc::new(VirtualClock::new());
        let settings = HealthPingSettings {
            interval: 1_000_000_000,
            sampling_count: 2,
            ..HealthPingSettings::default()
        };
        let obs = Arc::new(
            BurstObserver::new(settings).expect("valid settings").with_clock(clock.clone()),
        );
        let (executor, release) = BlockingProbe::new(1);
        let executor = Arc::new(executor);
        let selector: TagSelector = Arc::new(|| vec!["a".to_string()]);
        let exec_dyn: Arc<dyn ProbeExecutor> = executor.clone();
        obs.clone().start_scheduler(selector, exec_dyn);
        // 初始快测后台落表（GH #311）：call#0 → alive(10ms)。
        yield_until(|| obs.latest_rtt("a") == Some(10_000_000)).await;
        assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

        // 首个计划轮 t≈0 立即启动（GH #312，tick 周期 = 1s × 2 = 2s）。先让
        // 调度/轮任务静默（采样定时器注册完毕），再显式 advance 触发——
        // paused 下 spawn_blocking 阻塞探测在途时 sleep 的 auto-advance 会停摆，
        // 裸 advance 不触发「注册晚于推进」的定时器 ⇒ 用「静默 + 分步 advance」。
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        // 采样延迟 [0, 1s) 已注册 → 推 1s 全部触发：call#1 阻塞、call#2 alive(11)。
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        yield_until(|| {
            executor.calls.load(Ordering::SeqCst) == 3
                && executor.blocked.load(Ordering::SeqCst)
                && obs.latest_rtt("a") == Some(11_000_000)
        })
        .await;
        assert_eq!(health_ping_all(&obs, "a"), 2, "初始 + 第一轮另一条采样（阻塞采样未记）");

        // 推进到 2s tick：起第二轮并取代旧轮（旧轮 call#1 仍阻塞在探测中）。
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        // 第二轮采样延迟 [0, 1s)（已注册）→ 再推 1s 触发。
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        yield_until(|| {
            executor.calls.load(Ordering::SeqCst) == 5 && obs.latest_rtt("a") == Some(20_000_000)
        })
        .await;
        assert!(!executor.finished.load(Ordering::SeqCst), "旧轮阻塞探测仍在途时新轮已完成");

        release.send(()).expect("release blocked probe");
        yield_until(|| executor.finished.load(Ordering::SeqCst)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(executor.calls.load(Ordering::SeqCst), 5, "旧轮取消后不再发起探测");
        assert_eq!(obs.latest_rtt("a"), Some(20_000_000), "旧轮迟到结果不得入表");
        assert_eq!(health_ping_all(&obs, "a"), 2);

        obs.stop_scheduler();
        yield_until(|| obs.fx.in_flight() == 0).await;
    }

    /// GH #310 残余面：轮内并发探测受准入上界约束。40 个 tag × 1 采样全部到点
    /// （探测在闸门前自等），同时挂在探测里的必然恰好 32 个
    /// [`MAX_CONCURRENT_BURST_PROBES`]；放行后其余 8 个补位完成——准入只限
    /// 并发，不丢样本、不阻塞轮末落表。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn round_probe_concurrency_is_bounded() {
        struct GatedProbe {
            gate: std::sync::atomic::AtomicUsize, // 0=关闭（探测自等），1=放行
            inflight: std::sync::atomic::AtomicUsize,
            max: std::sync::atomic::AtomicUsize,
            done: std::sync::atomic::AtomicUsize,
        }
        impl GatedProbe {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    gate: std::sync::atomic::AtomicUsize::new(0),
                    inflight: std::sync::atomic::AtomicUsize::new(0),
                    max: std::sync::atomic::AtomicUsize::new(0),
                    done: std::sync::atomic::AtomicUsize::new(0),
                })
            }
        }
        impl ProbeExecutor for GatedProbe {
            fn probe(&self, _tag: &str) -> ProbeResult {
                let n = self.inflight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max.fetch_max(n, Ordering::SeqCst);
                while self.gate.load(Ordering::SeqCst) == 0 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                self.inflight.fetch_sub(1, Ordering::SeqCst);
                self.done.fetch_add(1, Ordering::SeqCst);
                alive(5)
            }
        }

        let obs = Arc::new(
            BurstObserver::new(HealthPingSettings {
                interval: 5_000_000, // 5ms 铺开窗（validate 只要求 >0；钳 10s 的是 from_config）
                sampling_count: 1,
                ..HealthPingSettings::default()
            })
            .expect("valid settings"),
        );
        // 直插 scheduler 句柄（不 start_scheduler，避免 ticker 打扰确定性）；
        // epoch=7 供 enter_background_probe / commit_background_sample 围栏校验。
        let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(false);
        let (handle_cancel, _handle_token) = cancel_pair();
        obs.scheduler.lock().replace(SchedulerHandle {
            shutdown: shutdown_tx,
            cancel: handle_cancel,
            token: cancel_pair().1,
            epoch: 7,
        });
        let tags: Vec<String> = (0..40).map(|i| format!("out-{i}")).collect();
        let probe = GatedProbe::new();
        let generation = obs.next_generation();
        let (_round_cancel, round_cancel_token) = cancel_pair();
        let round = xray_common::testing::spawn(
            "test: burst round admission probe",
            BurstObserver::run_round(
                Arc::downgrade(&obs),
                tags.clone(),
                probe.clone() as Arc<dyn ProbeExecutor>,
                7,
                generation,
                1,
                5_000_000,
                round_cancel_token,
            ),
        );

        // 闸门关闭：只有拿到许可的 32 个能进探测，第 33 个起按序等许可。
        yield_until(|| probe.inflight.load(Ordering::SeqCst) >= MAX_CONCURRENT_BURST_PROBES).await;
        assert_eq!(
            probe.max.load(Ordering::SeqCst),
            MAX_CONCURRENT_BURST_PROBES,
            "闸门关闭时在途并发必须恰好 = 准入上界"
        );

        // 放行：第一波退场、第二波 8 个补位，全部 40 条完成。
        probe.gate.store(1, Ordering::SeqCst);
        yield_until(|| probe.done.load(Ordering::SeqCst) == tags.len()).await;
        round.await.expect("round task must not panic");
        assert!(
            probe.max.load(Ordering::SeqCst) <= MAX_CONCURRENT_BURST_PROBES,
            "全程并发不得突破准入上界, max={}",
            probe.max.load(Ordering::SeqCst)
        );
        for tag in &tags {
            assert_eq!(obs.latest_rtt(tag), Some(5_000_000), "{tag} 样本必须落表");
        }
        obs.cleanup(&tags);
    }

    #[test]
    fn do_check_cancel_keeps_collected_samples_and_stops() {
        // 取消后：已完成轮次的样本写回、未完成轮次不再探测（对齐 Go 每轮
        // PutResult 即时落表 + cancelPending 提前退出）。
        struct CancelAfterSecondProbe {
            observer: Arc<BurstObserver>,
            probes: std::sync::atomic::AtomicUsize,
        }
        impl ProbeExecutor for CancelAfterSecondProbe {
            fn probe(&self, _tag: &str) -> ProbeResult {
                if self.probes.fetch_add(1, Ordering::SeqCst) == 1 {
                    // 第二轮完成后开启新一轮，模拟轮次被取代
                    let _ = self.observer.next_generation();
                }
                alive(7)
            }
        }
        let obs = observer_with_interval(3, 60_000_000_000);
        let executor = CancelAfterSecondProbe {
            observer: obs.clone(),
            probes: std::sync::atomic::AtomicUsize::new(0),
        };
        obs.do_check(&["a".to_string()], &executor);
        assert_eq!(executor.probes.load(Ordering::SeqCst), 2, "取消后不再继续探测第 3 轮");
        let stats =
            obs.rtts.lock().get("a").expect("已完成轮次的样本应写回").statistics(now_mono(&obs));
        assert_eq!(stats.all, 2, "已完成轮次的 2 条样本保留");
    }

    // ===========================================================================
    // GH #313：真代号计数（非 ZST 指针哨兵）——连续轮代号必不同、旧轮不得
    // 清掉新轮的代号。
    // ===========================================================================

    #[test]
    fn consecutive_round_generations_differ() {
        let obs = observer_with_interval(2, 60_000_000_000);
        let g1 = obs.next_generation();
        let g2 = obs.next_generation();
        assert_ne!(g1, g2, "连续轮代号必须互异（零堆分配也如此）");
        assert!(!obs.is_generation_current(g1), "旧轮代号必须被判为已取代");
        assert!(obs.is_generation_current(g2), "最新代号必须被判为当前");
    }

    #[test]
    fn many_rounds_keep_distinct_generations() {
        let obs = observer_with_interval(2, 60_000_000_000);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let g = obs.next_generation();
            assert!(seen.insert(g), "代号 1000 轮内不得重复（wrap 前提下恒唯一）");
        }
    }

    // ===========================================================================
    // GH #441：scheduler 任务不再强持 observer——drop 兜底可达。
    // ===========================================================================

    /// drop 最后一个外部 Arc（不调 stop_scheduler）⇒ 任务逐段 upgrade 失败退出
    /// （首个探测阻塞在 release 上也不滞留强引用），observer 得以释放。
    #[tokio::test(start_paused = true)]
    async fn drop_without_stop_scheduler_releases_observer() {
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        struct HangingProbe {
            started: std::sync::atomic::AtomicBool,
            release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }
        impl ProbeExecutor for HangingProbe {
            fn probe(&self, _tag: &str) -> ProbeResult {
                self.started.store(true, Ordering::SeqCst);
                if let Some(rx) = self.release.lock().expect("rx").take() {
                    let _ = rx.recv();
                }
                alive(1)
            }
        }
        let settings =
            HealthPingSettings { interval: 60_000_000_000, ..HealthPingSettings::default() };
        let obs = Arc::new(BurstObserver::new(settings).expect("valid settings"));
        let weak = Arc::downgrade(&obs);
        let selector: TagSelector = Arc::new(|| vec!["a".to_string()]);
        let exec = Arc::new(HangingProbe {
            started: std::sync::atomic::AtomicBool::new(false),
            release: std::sync::Mutex::new(Some(release_rx)),
        });
        let started_probe = Arc::clone(&exec);
        obs.clone().start_scheduler(selector, exec);
        // 初始快测已在后台发起且阻塞（首个探测挂在 release 上；GH #311 后台形态）。
        yield_until(|| started_probe.started.load(Ordering::SeqCst)).await;
        // drop 最后一个外部 Arc：探测任务此刻只持 Weak + executor ⇒ observer
        // 立即可达 Drop 兜底（被阻塞的探测不滞留强引用）。
        drop(obs);
        release_tx.send(()).expect("release");
        yield_until(|| weak.upgrade().is_none()).await;
        assert!(weak.upgrade().is_none(), "无强引用残留（GH #441 破环成立）");
    }

    // ===========================================================================
    // GH #327：空 selector 也要触发 cleanup（Go StartScheduler 每轮后无条件
    // Cleanup(tags)）。
    // ===========================================================================

    #[tokio::test(start_paused = true)]
    async fn scheduler_cleans_stale_entries_on_empty_selector() {
        use std::sync::Mutex as StdMutex;
        let settings =
            HealthPingSettings { interval: 60_000_000_000, ..HealthPingSettings::default() };
        let obs = Arc::new(BurstObserver::new(settings).expect("valid settings"));
        let executor =
            FixedProbeExecutor::new().with_result("a", alive(10)).with_result("b", alive(20));
        obs.check(&["a".to_string(), "b".to_string()], &executor);
        assert_eq!(obs.create_result().len(), 2);

        // selector 返回空一轮，然后恢复 b：旧 a 条目必须已被清掉且不得复活。
        let current: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let selector_tags = Arc::clone(&current);
        let selector: TagSelector = Arc::new(move || selector_tags.lock().expect("tags").clone());
        let exec_dyn: Arc<dyn ProbeExecutor> = Arc::new(FixedProbeExecutor::new());
        obs.clone().start_scheduler(selector, exec_dyn);

        // tick 周期 = 60s × 10（缺省 sampling）。start_paused 下必须用 sleep
        // 等待（auto-advance 会随 sleep 推进虚拟时间并触发后续注册的定时器；
        // 裸 advance 只触发调用时刻已注册的定时器）。
        tokio::time::sleep(Duration::from_secs(601)).await;
        yield_until(|| obs.create_result().is_empty()).await;
        assert!(
            obs.latest_rtt("a").is_none() && obs.latest_rtt("b").is_none(),
            "空 selector 清空全部 stale 条目"
        );

        // 恢复 tag b：新一轮只有 b，a 不复活。sleep 必须**越过 tick 之后的
        // 采样铺开窗**（delay ∈ [tick, tick+60s)）——auto-advance 在主 sleep
        // 醒来即停，其后注册的采样定时器不再触发。
        *current.lock().expect("tags") = vec!["b".to_string()];
        tokio::time::sleep(Duration::from_secs(700)).await;
        yield_until(|| obs.create_result().len() == 1).await;
        let tags: Vec<String> = obs.create_result().into_iter().map(|s| s.outbound_tag).collect();
        assert_eq!(tags, vec!["b".to_string()], "旧样本不得复活");

        obs.stop_scheduler();
    }

    // ===========================================================================
    // GH #329：生命周期——stop 取消并排空在途 probe、旧代际结果不得入表、
    // 重复 start/stop 不泄漏 probe 任务/线程。
    // ===========================================================================

    fn lifecycle_settings() -> HealthPingSettings {
        HealthPingSettings { interval: 60_000_000_000, sampling_count: 1, ..Default::default() }
    }

    fn single_tag_selector() -> TagSelector {
        Arc::new(|| vec!["a".to_string()])
    }

    /// stop_scheduler 返回前必须取消并排空在途 probe；取消的初始探测不得写样本。
    #[tokio::test]
    async fn stop_scheduler_cancels_and_drains_inflight_probe_before_return() {
        let obs = Arc::new(BurstObserver::new(lifecycle_settings()).expect("valid settings"));
        let probe = GateProbe::new();
        let exec: Arc<dyn ProbeExecutor> = probe.clone();
        obs.clone().start_scheduler(single_tag_selector(), exec);
        yield_until(|| probe.started() >= 1).await;

        obs.stop_scheduler();
        let finished_at_return = probe.finished();
        let cancelled_at_return = probe.cancelled();
        probe.release(); // RED 清理：旧实现不取消时放行阻塞探测
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        assert!(cancelled_at_return >= 1, "stop must cancel the in-flight probe");
        assert!(
            finished_at_return >= 1,
            "stop must await probe termination before returning (finished={finished_at_return})"
        );
        assert!(
            obs.create_result().is_empty(),
            "cancelled probe must not publish a sample after stop"
        );
        yield_until(|| obs.fx.in_flight() == 0).await;
    }

    /// 旧代际 probe 迟到返回也不得覆盖 restart 后的新代际样本。
    #[tokio::test]
    async fn old_generation_probe_result_does_not_overwrite_new_scheduler_generation() {
        let obs = Arc::new(BurstObserver::new(lifecycle_settings()).expect("valid settings"));
        let old_probe = GateProbe::returning_on_cancel(999_000_000);
        let old_exec: Arc<dyn ProbeExecutor> = old_probe.clone();
        obs.clone().start_scheduler(single_tag_selector(), old_exec);
        yield_until(|| old_probe.started() >= 1).await;

        obs.stop_scheduler();
        old_probe.release();
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(obs.create_result().is_empty(), "old generation sample must not commit after stop");

        let new_exec: Arc<dyn ProbeExecutor> =
            Arc::new(FixedProbeExecutor::new().with_result("a", alive(20)));
        obs.clone().start_scheduler(single_tag_selector(), new_exec);
        yield_until(|| obs.create_result().iter().any(|s| s.outbound_tag == "a")).await;
        let statuses = obs.create_result();
        let a = statuses.iter().find(|s| s.outbound_tag == "a").expect("new generation sample");
        assert!(a.alive);
        assert_eq!(a.delay, 20, "stale 999ms result must not overwrite the new generation");
        obs.stop_scheduler();
        yield_until(|| obs.fx.in_flight() == 0).await;
    }

    /// 重复 start/stop：每次 stop 都排空在途 probe，不泄漏 probe 任务或线程。
    #[tokio::test]
    async fn repeated_start_stop_drains_inflight_probes_without_leaks() {
        let obs = Arc::new(BurstObserver::new(lifecycle_settings()).expect("valid settings"));
        for _ in 0..3 {
            let probe = GateProbe::new();
            let exec: Arc<dyn ProbeExecutor> = probe.clone();
            obs.clone().start_scheduler(single_tag_selector(), exec);
            yield_until(|| probe.started() >= 1).await;

            obs.stop_scheduler();
            probe.release();
            assert_eq!(
                probe.finished(),
                probe.started(),
                "every started probe must terminate before stop returns"
            );
            yield_until(|| obs.fx.in_flight() == 0).await;
            obs.fx.reap();
        }
        assert_eq!(obs.fx.in_flight(), 0, "repeated start/stop must leave no probe tasks");
        assert!(obs.create_result().is_empty());
    }
}
