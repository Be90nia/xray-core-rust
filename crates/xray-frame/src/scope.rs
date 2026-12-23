//! 两级 scope 模型（面 6 · 能力收敛方案 §2 面 6）：arm scope（inbound 级）
//! → connection scope（每连接）。
//!
//! 派生三段式（ADR-1）：
//! - **udf 基件**：`skeleton_infra::fx::FxScope`（spawn 唯一托管口：生命周期集 + accepting 闸 +
//!   in_flight 计数）、`skeleton_infra::fx::{CancelSource, CancelToken,
//!   cancel_pair}`（取消对）、`CancelToken::run_until_cancelled` （取消 = None 形状）。
//! - **派生方式**：**组合包装**（arm 级 = 新 `FxScope` + 外接关闭广播 [`ArmScope`]；子 scope = 新
//!   `FxScope` + 外接取消源；父关 → 级联取消子）。 **不动父仓**——udf 的 `cancel_pair` /
//!   `run_until_cancelled` 已是足够扩展点。
//! - **主仓消费**：`crates/xray-core/src/inbound.rs`（mux link ×4 / SS 泵 ×1 / 监控壳 ×2 / vision
//!   ×2 / tun ×1）。
//!
//! **为何两级能表达 mux link 的跨连接生命周期**：mux carrier 的任务寿命 =
//! "直到 carrier 连接关闭"，与触发它的那个 inbound 连接不同寿命，但与 **arm
//! scope**（inbound 级）同寿命。旧判定"迁 = scope 归属改挂非宿主连接，语义不等
//! 价"成立的原因是**只有一层 scope**（挂 arm scope 会让 carrier 随 inbound 一起
//! 死，或挂连接 scope 会随连接死）。两级模型下：carrier 任务归 **arm scope**，
//! 每连接任务归 **connection scope**（连接断 → 该连接任务结束，不影响 sibling
//! 连接）。
//!
//! **父闸信号的实现事实**（udf `FxScope` 语义边界）：`FxScope::close()` 只关
//! accepting 闸（拒新 spawn、放行在途），**不发取消信号、零通知**；且
//! `FxScope::with_source` 会消费外部 `CancelSource` → 外部无从触发其取消面。
//! 故父 → 子级联以 xray-frame 侧自建的关闭广播承担：arm 级 scope 一律经
//! [`ArmScope`] 持有（[`ArmScope::cancel`] = 关闸 + 自有取消源 + 同锁登记表
//! 逐子取消），子 scope 经 [`ConnScope::child_of`] 登记**事件驱动**级联取消
//! ——替代旧 20ms 闸位轮询（每连接 ≈50 次/秒空转唤醒，bd mzput），稳态零唤醒。
//!
//! **第三类 scope：组件自有账本**（[`ComponentScope`]，ADR-0004）——组件
//! （transport listener / inbound handler / dispatcher / tun …）自持一本任务账本时
//! 必须持本件：它承载**持有者契约**（谁 close / 关闸 vs 排空两词分档 / Drop 不作
//! abort 保证 / 环禁令 / 单账本 / Go 对拍分档），机制本体仍是 udf `FxScope`
//! （组合包装，禁复制）。组件账本与 arm→conn 的寿命链**并列**，不参与级联。

use std::{
    future::Future,
    num::NonZeroUsize,
    sync::{
        Arc, LazyLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

// masque H3 每流 ConnScope 的任务句柄（close 时 abort 用）。
pub use skeleton_infra::fx::CancelToken;
pub use skeleton_infra::fx::Spawned as ScopedSpawned;
use skeleton_infra::fx::{
    AdmissionError, CancelSource, FxCounts, FxScope, ShutdownReport, Spawned, cancel_pair,
};

use crate::logging::LogFacade;

/// 轻量取消句柄（udf `cancel_pair` 的组合包装）：对应 Go `MemoryAccount.Ctx/Cancel`
/// 一类的「随对象存活、显式 cancel 后所有克隆可见」语义（用户被删除时切断在途
/// 连接，760df396）。
///
/// Clone = 同一取消态（共享 source/token）；[`Self::cancel`] 幂等粘性。
#[derive(Clone)]
pub struct CancelHandle {
    source: CancelSource,
    token: CancelToken,
}

impl CancelHandle {
    /// 新建未取消句柄（一对 source/token）。
    #[must_use]
    pub fn new() -> Self {
        let (source, token) = cancel_pair();
        Self { source, token }
    }

    /// 触发取消（幂等；所有克隆与 [`Self::token`] 观察者可见）。
    pub fn cancel(&self) {
        self.source.cancel();
    }

    /// 取消态读侧。
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    /// 观察令牌（`run_until_cancelled` / `cancelled` 用；Clone = 同一取消态）。
    #[must_use]
    pub fn token(&self) -> CancelToken {
        self.token.clone()
    }
}

impl Default for CancelHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// 三轴有界准入上限（#744）。
///
/// 三轴**各自独立**（禁坍缩成一个 `max_tasks`）：
/// - `concurrency`：并发闸 —— 同时持有并发许可的任务体数上限（udf
///   `with_concurrency`；许可在**准入时**取走，任务体终局才回收）。
/// - `pending`：等待闸 —— 已准入但等待并发许可的任务数上限（udf `with_max_pending`；触顶 ⇒ typed
///   `AdmissionError::PendingFull`）。
/// - `tracked`：保留闸 —— 生命周期集合保留条目数上限（udf `with_max_tracked`；
///   **含**已完成未收割者；触顶 ⇒ typed `AdmissionError::TrackedFull`）。
///
/// 每轴 `None` = 该轴不限（udf `FxScope::new()` 默认口径）⇒ 既有无界构造器
/// （[`ComponentScope::new`] / [`ArmScope::new`] / [`ConnScope::new`]）行为零变化。
///
/// 上界值以 `NonZeroUsize` 表达：udf builder 对 `0` 是 `assert!`（panic），
/// 类型层禁掉 0 ⇒ 本仓不把「上界 = 0」这种自相矛盾的配置送进 udf。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScopeLimits {
    /// 并发闸上界（`None` = 不限）。
    pub concurrency: Option<NonZeroUsize>,
    /// 等待闸上界（`None` = 不限）。
    pub pending: Option<NonZeroUsize>,
    /// 保留闸上界（`None` = 不限）。
    pub tracked: Option<NonZeroUsize>,
}

impl ScopeLimits {
    /// 三轴全不限（udf `FxScope::new()` 默认口径）。
    #[must_use]
    pub const fn unbounded() -> Self {
        Self { concurrency: None, pending: None, tracked: None }
    }

    /// 设并发闸上界。
    #[must_use]
    pub const fn with_concurrency(mut self, max: NonZeroUsize) -> Self {
        self.concurrency = Some(max);
        self
    }

    /// 设等待闸上界。
    #[must_use]
    pub const fn with_pending(mut self, max: NonZeroUsize) -> Self {
        self.pending = Some(max);
        self
    }

    /// 设保留闸上界。
    #[must_use]
    pub const fn with_tracked(mut self, max: NonZeroUsize) -> Self {
        self.tracked = Some(max);
        self
    }

    /// 三轴落到 udf builder（各轴独立 opt-in；`None` 的轴不设限）。
    fn apply(self, fx: FxScope) -> FxScope {
        let mut fx = fx;
        if let Some(max) = self.concurrency {
            fx = fx.with_concurrency(max.get());
        }
        if let Some(max) = self.pending {
            fx = fx.with_max_pending(max.get());
        }
        if let Some(max) = self.tracked {
            fx = fx.with_max_tracked(max.get());
        }
        fx
    }
}

/// scope 域日志门面（进程级单例）：spawn 拒发与任务 panic 的上报口，target
/// `xray_frame::scope`。克隆 = 空 Vec + 空 HashMap（零堆分配）。
fn scope_log() -> LogFacade {
    static LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("scope", Vec::new()));
    LOG.clone()
}

/// 子 scope 取消源登记表（**O(1) 登记 / O(1) 注销**）。
///
/// 槽位 + 空闲链表：`slots[i] = Some(weak)` = 活登记；`None` = 空槽（其下标在
/// `free` 栈里）。登记 = 取一个空槽（无空槽则 push 新槽，摊销 O(1)）；注销 =
/// 槽置空 + 下标入空闲栈（O(1)）⇒ 每连接路径**常数时间**（打回项 C11：
/// 「每次登记全表 retain」是 O(c) ⇒ 长寿命 arm 总成本 O(c²)）。
#[derive(Default)]
struct ChildSlots {
    /// 槽位表（下标 = 槽号；`None` = 空槽）。
    slots: Vec<Option<Weak<CancelSource>>>,
    /// 空闲槽下标栈（后进先出；登记 O(1) 取顶）。
    free: Vec<usize>,
    /// 父已关标志。**与登记同锁**（N2 结构保证，非约定）：登记与关闭互斥 ⇒
    /// 「父已关 → 子注册」要么看到未关（随后被级联取消）、要么看到已关
    /// （自行取消 + 关闸），无第三种。
    closed: bool,
}

impl ChildSlots {
    /// 登记一个子取消源，返回槽号（注销时归还）；父已关 ⇒ `None`
    /// （登记方须立即自行取消 + 关闸）。
    fn register(&mut self, source: &Arc<CancelSource>) -> Option<usize> {
        if self.closed {
            return None;
        }
        if let Some(idx) = self.free.pop() {
            self.slots[idx] = Some(Arc::downgrade(source));
            return Some(idx);
        }
        self.slots.push(Some(Arc::downgrade(source)));
        Some(self.slots.len() - 1)
    }

    /// 注销槽号（O(1)：槽置空 + 下标入空闲栈）。
    fn unregister(&mut self, idx: usize) {
        if let Some(slot) = self.slots.get_mut(idx)
            && slot.is_some()
        {
            *slot = None;
            self.free.push(idx);
        }
    }

    /// 关闭：置已关标志 + 逐子取消（弱引用升级失败 = 子 scope 已析构 ⇒ 跳过）。
    ///
    /// O(c)，每次 [`ArmScope::cancel`] / [`ArmScope::shutdown_timeout`] 各一遍
    /// （N1：并非「只发生一次」——`Instance::close` 后各臂排空各走一次）；
    /// 每连接路径仍是 O(1) 登记/注销。
    fn close_all(&mut self) {
        self.closed = true;
        for weak in self.slots.iter().flatten() {
            if let Some(source) = weak.upgrade() {
                source.cancel();
            }
        }
    }
}

/// arm 级父 scope（关闭信号中枢）：内嵌 udf `FxScope`（托管语义零变化）+
/// **自有取消源**（#747：取消权归 xray-frame，udf `FxScope` 以 `with_source`
/// 注入 ⇒ 取消权归外部 owner，udf 停机/Drop 不代取消）。
///
/// **父级关闭事件必须经 [`ArmScope::cancel`]**——裸 `FxScope::close()` 无通知，
/// 绕过本件的关闸不会级联到 conn scope。
pub struct ArmScope {
    /// 内嵌托管 scope（spawn/闸/排空语义 = udf 原样；取消源 = 本 scope 自有源）。
    fx: Arc<FxScope>,
    /// 本 scope **自有取消源**（#747）。取消权归 xray-frame：udf `FxScope` 经
    /// `with_source` 注入本源的克隆 ⇒ udf 的停机/Drop **不**取消本源（取消由
    /// 本件的幂等关闭转换统一发出，cancel 与 shutdown_timeout 同一形态）。
    source: CancelSource,
    /// 自有取消令牌（观察面）：`PluginContext::token()` 取到的即本令牌 ⇒
    /// `cancel()` / `shutdown_timeout()` 后必为 cancelled（A3）。
    token: CancelToken,
    /// 日志域标识（拒发分流日志的前缀）：默认 `"arm scope"`；
    /// `PluginContext::for_plugin` 以协议名标注 ⇒ 容量 WARN 可定位协议族。
    label: Arc<str>,
    /// 本 scope 的域上限快照（S1 准入前预收割的判据：知道 tracked 轴是否设限）。
    limits: ScopeLimits,
    /// 拒发聚合计数与分流状态（R3/S7 共享件；三 variant 各自独立计数）。
    counts: Arc<RejectCounts>,
    /// 子 conn scope 的取消源登记（父闭 → 逐子 cancel ⇒ 子令牌级联 cancelled）。
    ///
    /// **O(1) 登记 / O(1) 注销**（#744 打回项 C11）：槽位 + 空闲链表
    /// （`slots[i] = None` 即空槽，`free` 存空槽下标）⇒ 每连接登记/注销
    /// **常数时间**（旧形态的「每次登记全表 `retain`」是 O(c) ⇒ 长寿命 arm
    /// 总成本 O(c²)）；父关遍历 O(c)，每次 `cancel()` / `shutdown_timeout()`
    /// 各一遍（N1）。
    ///
    /// 「已关」标志在 [`ChildSlots`] 内、与登记**同锁**（N2 结构保证）。
    /// 弱引用：子 scope 析构后登记自动失效（不泄漏）；子 scope 在 `Drop` 时经
    /// [`Self::unregister_child`] 归还槽位（O(1)）。
    children: std::sync::Mutex<ChildSlots>,
    /// 收割节流计数（O29）：arm scope 每连接 spawn 一次，逐次收割 = 每次 spawn
    /// 两次同一把 scope 锁；每 [`crate::compat::REAP_EVERY`] 摊一次。
    tick: AtomicUsize,
    /// 宿主登记表回执（GH #363）：本 scope 在 `ArmScopeRegistry` 中的登记凭据。
    ///
    /// **scope 自持一份** ⇒ 登记条目的寿命 = 本 scope 的寿命：scope 关停
    /// （[`Self::cancel`] / [`Self::shutdown_timeout`]）即释放回执 ⇒ 登记表条目
    /// 同步摘除 ⇒ 表内不留「已关 scope 的历史条目」（入站反复 Add/Remove 的
    /// 无界增长根除）。
    ///
    /// 为何不由「serve 任务结束」释放：listener 死亡路径下 serve 任务先结束，
    /// 而本 scope 的子 conn scope（活连接）仍在跑——此时摘登记会让宿主 close
    /// 的级联取消**够不到**本 scope ⇒ 活连接逃过 close。登记须活到 scope 关停。
    registration: std::sync::Mutex<RegistrationSlot>,
}

/// 登记回执槽（`ArmScope` 私有）：关停标志与回执**同锁** ⇒ 「scope 已关 ⇒
/// 迟到的回执立即释放」零竞态窗口（回执要么装入槽（随 scope 关停释放）、
/// 要么当场释放；无第三种）。
struct RegistrationSlot {
    /// 已关（关停转换已跑）：新到的回执**立即**释放（不装入槽）。
    closed: bool,
    /// 登记回执（`None` = 未登记或已释放）。
    receipt: Option<ArmScopeRegistration>,
}

impl ArmScope {
    /// 新建 arm scope（内部自建 udf `FxScope` + 自有取消源；返回 `Arc` 便于跨任务共享）。
    ///
    /// **按域上限的落点**：arm 域上限取进程级 [`crate::limits::domain_limits`]
    /// 的 `arm` 项（缺省全不限 ⇒ 既有无界行为零变化）。
    pub fn new() -> Arc<Self> {
        Self::new_labelled("arm scope")
    }

    /// 新建 arm scope 并标注日志域：`PluginContext::for_plugin` 以协议名标注
    /// ⇒ 拒发分流日志（容量限频 WARN / 预期停机 DEBUG）可定位协议族。
    pub fn new_labelled(label: impl Into<Arc<str>>) -> Arc<Self> {
        Self::with_limits_labelled(crate::limits::domain_limits().arm, label)
    }

    /// 新建 arm scope 并**按域配置三轴上限**（#744 落点）。
    ///
    /// 三轴各自独立（`max_concurrency` / `max_pending` / `max_tracked`），任一轴
    /// `None` = 该轴不限（udf `FxScope::new()` 默认口径 ⇒ 既有无界行为零变化）。
    pub fn with_limits(limits: ScopeLimits) -> Arc<Self> {
        Self::with_limits_labelled(limits, "arm scope")
    }

    /// [`Self::with_limits`] + 日志域标注（测试与逐协议装配共用）。
    pub fn with_limits_labelled(limits: ScopeLimits, label: impl Into<Arc<str>>) -> Arc<Self> {
        let (source, token) = cancel_pair();
        // udf `with_source`：取消权归外部 owner（本件）⇒ udf 停机/Drop 不动本源。
        let fx = limits.apply(FxScope::new().with_source(source.clone()));
        Arc::new(Self {
            fx: Arc::new(fx),
            source,
            token,
            label: label.into(),
            limits,
            counts: Arc::new(RejectCounts::default()),
            children: std::sync::Mutex::new(ChildSlots::default()),
            tick: AtomicUsize::new(0),
            registration: std::sync::Mutex::new(RegistrationSlot { closed: false, receipt: None }),
        })
    }

    /// 内嵌托管 scope（token / in_flight / `expect_body_idle` 等观察与 builder 面）。
    pub fn fx(&self) -> &Arc<FxScope> {
        &self.fx
    }

    /// 本 scope 自有取消令牌（#747 观察面）：`cancel()` / `shutdown_timeout()`
    /// 后为 cancelled（udf 内建源的旧形态只在停机/Drop 取消 ⇒ 本面是 arm 级
    /// 取消权的唯一观察口）。
    pub fn token(&self) -> CancelToken {
        self.token.clone()
    }

    /// 三轴占用快照（#744 观测面）：`active` / `waiting` / `completed_unreaped` /
    /// `rejected`（udf `FxCounts` 口径）。
    pub fn counts(&self) -> FxCounts {
        self.fx.counts()
    }

    /// 在途任务数（泄漏断言锚；上游口径：任务体终局记账）。
    pub fn in_flight(&self) -> usize {
        self.fx.in_flight()
    }

    /// 内嵌 udf scope 句柄（收割 / 排空面用；不新增旁路）。
    #[must_use]
    pub fn fx_scope(&self) -> &FxScope {
        &self.fx
    }

    /// 托管任务（udf **有界**准入口 `try_spawn_tracked` + 收割：先清已完成条目
    /// 再入集，bd 86i4h 阶段1——条目数跟随在途数而非累计 spawn 数；收割按
    /// [`crate::compat::REAP_EVERY`] 摊薄，O29）。
    ///
    /// **有界口**（而非 udf 无界旧口 `spawn_tracked`）：本 scope 可按域配置三轴
    /// 上限，而 udf 无界旧口**不施加** `max_pending` / `max_tracked` ⇒ 走无界口
    /// 则上限永不生效（#744 的落点必须是生产真走的口）。容量拒绝回 typed
    /// 原因（[`AdmissionError`]），**禁**折成闸关（`Closed` 只表示准入闸已关）。
    ///
    /// **拒发分流在本件内**（R3/S7 共享件）：`Closed` = 预期停机（DEBUG）、
    /// `PendingFull` / `TrackedFull` = 容量触顶（独立计量 + 限频 WARN，文案 =
    /// 容量语义）、`NoRuntime` = 环境错误（单列 ERROR）——站点只消费 `Err`
    /// （禁 panic、禁手写 variant 分流漂移）。
    ///
    /// `#[inline(always)]`：薄透传不落真实栈帧——debug 构建不内联，本仓 xray-core
    /// inbound 深轮询链的测试线程栈余量已薄（mzput 实证：一层透传帧即可击穿
    /// 2MB 默认档），透传面必须栈中性；`always` 钉死决策防未来重编译翻转。
    #[inline(always)]
    pub fn spawn<T>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
    ) -> Result<Spawned<T>, AdmissionError>
    where
        T: Send + 'static,
    {
        // S1：限额档准入前预收割（已完成未收割条目占保留闸 ⇒ 小限额零过载误拒）。
        reap_if_tracked_pressured(&self.fx, self.limits, &scope_log(), &self.label);
        let spawned = crate::compat::spawn_reaping_bounded(
            &self.fx,
            &scope_log(),
            &self.label,
            Some(&self.tick),
            fut,
        );
        if let Err(err) = &spawned {
            self.counts.record(&scope_log(), &self.label, err);
        }
        spawned
    }

    /// 闸关拒发累计数（本 scope；预期停机口径的常驻观测锚，bd 9ka5w）。
    #[must_use]
    pub fn rejected_spawns(&self) -> u64 {
        self.counts.rejected.load(Ordering::Relaxed)
    }

    /// 容量触顶拒发累计数（独立于闸关计数；R3/S7 分账）。
    #[must_use]
    pub fn rejected_capacity(&self) -> u64 {
        self.counts.rejected_capacity.load(Ordering::Relaxed)
    }

    /// **诊断面**（槽表复用观测，C11 的可证伪锚）：`(槽位表长度, 空闲槽数)`。
    /// 槽表长度跟随**峰值活连接数**（复用不缩表）；`unregister` 不归还或
    /// `register` 恒 push 都会破坏该性质 ⇒ churn 用例可真断言（评审 S3-6）。
    /// `#[doc(hidden)]` = 诊断用，非稳定 API（同 [`ComponentScope::live_refs`] 先例）。
    #[doc(hidden)]
    #[must_use]
    pub fn child_slot_stats(&self) -> (usize, usize) {
        let guard = self.children.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.slots.len(), guard.free.len())
    }

    /// accepting 闸读侧（true = 已关）。
    pub fn is_closed(&self) -> bool {
        self.fx.is_closed()
    }

    /// 停机排空（超时档；udf `FxScope::shutdown_timeout` 透传）。
    ///
    /// 与 [`Self::cancel`] **同一条幂等转换**（#747）：关准入闸 → 发取消信号 →
    /// 级联取消子 conn scope ⇒ 排空形态与取消形态的语义**完全同形**，
    /// 调用方不需要「先 [`Self::cancel`] 再 shutdown_timeout」的两步纪律。
    /// 幂等：重复调用仅多一次无害唤醒（取消粘性、闸 CAS 幂等）。
    ///
    /// 返回 udf `ShutdownReport`（udf `51c2428b`/issue#13 起：排空中收割到的任务
    /// panic 载荷与未完成数不再丢弃，由调用方决定上报形态）。
    pub async fn shutdown_timeout(&self, d: Duration) -> ShutdownReport {
        self.terminate();
        self.fx.shutdown_timeout(d).await
    }

    /// **取消档**（ADR-0004 增补第三档）：关 accepting 闸 + 发取消信号 + 级联
    /// 取消子 conn scope（#747 幂等转换）。
    ///
    /// **三档各一词、一名一义**（禁一名两义）：
    /// - `close_gate` = 关闸档（只关准入闸，在途不动）——`ComponentScope` 专有；
    /// - **`cancel` = 取消档**（关闸 + 协作取消 + 级联子 scope）——本件；
    /// - `drain` / `shutdown_timeout` = 排空档（关闸 + **取消 + abort 在途 + 等净**；udf
    ///   三段语义不变）。
    ///
    /// 幂等：闸 CAS 幂等；取消粘性（重复取消无副作用）；子源取消幂等。
    /// **取消信号是本 scope 自有源**（`PluginContext::token()` 观察得到）⇒
    /// cancel 之后 arm 级任务可观测到取消（udf 内建源的旧形态只在停机/Drop 取消）。
    pub fn cancel(&self) {
        self.terminate();
    }

    /// 幂等关闭转换（#747 唯一实现点）：关准入闸 → 发取消信号 → 级联取消子 scope。
    ///
    /// 「已关」标志与子 scope 登记**同锁**（N2：标志在 [`ChildSlots`] 内）⇒
    /// 「父已关 → 子注册即已关」的观察零竞态窗口（登记与关闭互斥：登记要么看到
    /// 未关（随后被级联取消）、要么看到已关（自身立即取消 + 关闸），无第三种）。
    fn terminate(&self) {
        self.fx.close();
        self.source.cancel();
        // 关标志 + 逐子取消一体完成（同锁；见 `ChildSlots::close_all`）。
        self.children.lock().unwrap_or_else(std::sync::PoisonError::into_inner).close_all();
        // 关停即释放登记回执（GH #363）：scope 已关 ⇒ 宿主 close 无需再关它 ⇒
        // 登记表条目同步摘除（表内不留已关 scope 的历史条目）。
        self.release_registration();
    }

    /// 装入登记回执（宿主登记表登记成功后调用）。
    ///
    /// scope **已关** ⇒ 回执当场释放（登记随即摘除）：已关 scope 不该留在宿主
    /// 关停编排表里（关停编排对它无意义）。
    pub(crate) fn attach_registration(&self, receipt: ArmScopeRegistration) {
        let mut slot = self.registration.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.closed {
            drop(slot);
            // 已关 ⇒ 强制摘除登记（幂等 no-op：未登记过也安全）。
            receipt.unregister_now();
        } else {
            slot.receipt = Some(receipt);
        }
    }

    /// 释放登记回执（scope 关停时调用）：强制摘除登记表条目。
    ///
    /// **强制**（不等最后一份凭据析构）：scope 已关 ⇒ 宿主 close 无需再关它 ⇒
    /// 条目即刻摘除 ⇒ 表内不留已关 scope 的历史条目（GH #363）。
    fn release_registration(&self) {
        let receipt = {
            let mut slot =
                self.registration.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.closed = true;
            slot.receipt.take()
        };
        if let Some(receipt) = receipt {
            receipt.unregister_now();
        }
    }

    /// 登记子 conn scope 的取消源（父闭 → 级联取消）。
    ///
    /// **O(1)**（槽位 + 空闲链表；打回项 C11）。父已关 ⇒ `None`：登记方须立即
    /// 自行取消 + 关闸（观察零延迟、无竞态窗口）。
    fn register_child(&self, source: &Arc<CancelSource>) -> Option<usize> {
        self.children.lock().unwrap_or_else(std::sync::PoisonError::into_inner).register(source)
    }

    /// 注销子 conn scope 的取消源登记（**O(1)**：槽置空 + 下标入空闲栈）。
    fn unregister_child(&self, idx: usize) {
        if idx == usize::MAX {
            return;
        }
        let mut guard = self.children.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.unregister(idx);
    }
}

impl Drop for ArmScope {
    /// **兜底实现事实**（**非**契约保证；ADR-0004 §2.2 Q3）：
    /// 本 scope 消失时发一次取消信号（udf `with_source` 语义：取消权归外部
    /// owner，本件是 owner ⇒ 取消由本件发出）。
    ///
    /// **不得**被当作「在途任务终止」的实现手段：多持有者下 Drop 时点不确定。
    /// **取消档的契约保证只来自显式 [`Self::cancel`]**（及排空档入口
    /// [`Self::shutdown_timeout`] 内部先走取消档）。
    ///
    /// 本件的实际可达性：`ConnScope` 持父 `Arc<ArmScope>` 作存活锚 ⇒ 父的
    /// Drop 只在**全部子 scope 消失后**才可达 ⇒ 届时已无可取消对象 ⇒ 本 Drop
    /// 的取消**只是兜底**（防「最后一个子消失后仍有人在等取消」），不是保证。
    fn drop(&mut self) {
        self.source.cancel();
    }
}

/// 连接级子 scope（生命周期 = 父 scope 存活期 ∧ 自身显式关闭）。
pub struct ConnScope {
    /// 本 scope 的托管任务（udf `FxScope`）。
    fx: Arc<FxScope>,
    /// 本 scope 的取消源（[`Self::cancel`] / 父关 → cancel；**父经本源的弱引用级联取消**）。
    source: Arc<CancelSource>,
    /// 本 scope 的观察令牌（任务内携带判停）。
    token: CancelToken,
    /// 父 arm scope 强引用（生命周期锚：子存活期间父不 drop；父的子登记是弱引用
    /// ⇒ 无环）。`None` = 独立连接 scope（无父）。
    parent: Option<Arc<ArmScope>>,
    /// 父侧登记槽号（注销用；O(1)）。`usize::MAX` = 未登记（父已关）。
    slot: usize,
    /// 本 scope 的域上限快照（S1 准入前预收割的判据）。
    limits: ScopeLimits,
    /// 拒发聚合计数与分流状态（R3/S7 共享件；本 scope 自有账）。
    counts: Arc<RejectCounts>,
    /// 日志域标识（继承父 label ⇒ 容量 WARN 可定位协议族；独立 scope = `conn scope`）。
    label: Arc<str>,
}

impl ConnScope {
    /// 独立连接 scope（无父；[`Self::cancel`] 即终点）。
    pub fn new() -> Self {
        let (source, token) = cancel_pair();
        Self {
            fx: Arc::new(FxScope::new()),
            source: Arc::new(source),
            token,
            parent: None,
            slot: usize::MAX,
            limits: ScopeLimits::unbounded(),
            counts: Arc::new(RejectCounts::default()),
            label: "conn scope".into(),
        }
    }

    /// 从父 scope 派生（父 [`ArmScope::cancel`] → 本 scope 级联取消 → 本 scope
    /// 任务结束）。
    pub fn child_of(parent: &Arc<ArmScope>) -> Self {
        Self::child_of_with_limits(parent, crate::limits::domain_limits().conn)
    }

    /// 从父 scope 派生并按 **conn 域三轴上限**装配（#744 落点）。
    ///
    /// **P0-3 修正**：父闭 → 子级联取消**不经监视任务**——子取消源登记在父
    /// （弱引用），父关时由父**直接**取消子源 ⇒ **连接级并发许可不被监视任务
    /// 占用**（`max_concurrency = 1` 时连接泵仍能运行；旧形态的监视任务占唯一
    /// 许可 ⇒ 连接泵永不运行）。
    ///
    /// 登记与关闭同锁互斥（N2）⇒ 「父已关 → 子注册即已关」零竞态窗口，且
    /// **两条路径对称**（N3）：登记前已关（同步取消 + 关闸）与登记后被终止
    /// （父已逐子取消 ⇒ 此处补查取消态补关闸）都收敛到「子令牌 cancelled ∧
    /// 子闸已关」。
    pub fn child_of_with_limits(parent: &Arc<ArmScope>, limits: ScopeLimits) -> Self {
        let (source, token) = cancel_pair();
        let source = Arc::new(source);
        let scope = Self {
            fx: Arc::new(limits.apply(FxScope::new())),
            source: Arc::clone(&source),
            token,
            // 生命周期锚：父强引用（旧形态由监视任务持）→ 子存活期间父 scope 不
            // drop，父内嵌 `FxScope` 寿命语义不变；父的子登记是弱引用 ⇒ 无环。
            parent: Some(Arc::clone(parent)),
            // 父侧槽号（注销用；`usize::MAX` = 未登记（父已关））。
            slot: usize::MAX,
            limits,
            counts: Arc::new(RejectCounts::default()),
            label: Arc::clone(&parent.label),
        };
        // 父已关（登记前关闭窗口）：同步取消 + 关闸——观察零延迟、与父关闭时刻的
        // 先后无关（不 spawn 监视任务 ⇒ 不占连接级并发许可）。
        let Some(slot) = parent.register_child(&source) else {
            scope.source.cancel();
            scope.fx.close();
            return scope;
        };
        let mut scope = scope;
        scope.slot = slot;
        // N3 对称：登记成功到此刻之间父 `cancel()` 仍可能已并发完成（父遍历到本
        // 槽 ⇒ 本源已被取消，但本 scope 的 fx 闸没经过本路径）⇒ 补关闸。
        if scope.source.is_cancelled() {
            scope.fx.close();
        }
        scope
    }

    /// 托管任务（等价 `ctx.spawn`，但归属本连接 scope；含增量收割，bd 86i4h）。
    ///
    /// 返回的句柄 join 后得 `Option<T>`：`None` = 任务被 scope 取消（父关 /
    /// 本 scope 关闭）而非正常完成——取消语义必须与"完成"可区分（禁静默把
    /// 取消当成功）。
    ///
    /// 走**有界准入口**（#744）：conn 域三轴触顶回 typed [`AdmissionError`]
    /// （`PendingFull` / `TrackedFull`），**禁**折成闸关。**拒发分流在本件内**
    /// （R3/S7 共享件，同 [`ArmScope::spawn`]）——站点只消费 `Err`。
    pub fn spawn<T>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
    ) -> Result<Spawned<Option<T>>, AdmissionError>
    where
        T: Send + 'static,
    {
        // S1：限额档准入前预收割（已完成未收割条目占保留闸 ⇒ 小限额零过载误拒）。
        reap_if_tracked_pressured(&self.fx, self.limits, &scope_log(), &self.label);
        let token = self.token.clone();
        let spawned = crate::compat::spawn_reaping_bounded(
            &self.fx,
            &scope_log(),
            &self.label,
            // 逐次收割（tick=None）：conn scope 短命、任务个位数，永远凑不满
            // REAP_EVERY 摊薄窗 ⇒ tick 节流会让 panic 载荷滞留到 scope drop
            // 被 JoinSet 一起丢弃 = **静默吞 panic**（compat
            // `scope_spawn_reaps_and_reports_panic` 钉死该契约）。摊薄只属
            // 长寿命 scope（Arm/Component）；每连接多一次本 scope 锁可接受。
            None,
            async move { token.run_until_cancelled(fut).await },
        );
        if let Err(err) = &spawned {
            self.counts.record(&scope_log(), &self.label, err);
            // 父侧镜像（bd 9ka5w 观测锚跨域迁移不丢）：conn 子 scope 短命，计数
            // 随 drop 消失 ⇒ 闸关（父 arm 关闸引发的 `Closed`）拒发必须在父
            // `rejected_spawns()` 聚合面留一份——否则「停机期间拒了 N 条连接」
            // 这条运维观测在 per-conn scope 化后归零（arm_builders 契约测试
            // `closed_arm_scope_rejects_connection_logs_debug_and_counts` 钉的就是
            // 这个分账）。容量/NoRuntime 分账仍归 conn 域本地（域语义）。
            if let (AdmissionError::Closed, Some(parent)) = (err, self.parent.as_ref()) {
                parent.counts.rejected.fetch_add(1, Ordering::Relaxed);
            }
        }
        spawned
    }

    /// 取消令牌观察面（任务内携带判停）。
    pub fn token(&self) -> CancelToken {
        self.token.clone()
    }

    /// 闸关拒发累计数（本 scope；预期停机口径的常驻观测锚，bd 9ka5w）。
    #[must_use]
    pub fn rejected_spawns(&self) -> u64 {
        self.counts.rejected.load(Ordering::Relaxed)
    }

    /// 容量触顶拒发累计数（独立于闸关计数；R3/S7 分账）。
    #[must_use]
    pub fn rejected_capacity(&self) -> u64 {
        self.counts.rejected_capacity.load(Ordering::Relaxed)
    }

    /// 取消本 scope（连接结束）：取消 + 关闸（拒新 spawn）——一名一义
    /// （ADR-0004 取消档；旧名 `close` 已删，R6/S5）。
    pub fn cancel(&self) {
        self.source.cancel();
        self.fx.close();
    }

    /// 停机（取消 + abort 在途任务 + 等净）。
    pub async fn shutdown(&self) {
        self.source.cancel();
        // udf `shutdown` 带 `#[must_use]`（报告含 panic 清单）：本件只做关闭，
        // 报告面归 `shutdown_timeout` 路径（带域日志）；此处显式让渡。
        let _ = self.fx.shutdown().await;
    }

    /// 在途任务数（泄漏断言锚）。
    pub fn in_flight(&self) -> usize {
        self.fx.in_flight()
    }

    /// accepting 闸读侧（true = 可 spawn）。
    pub fn is_closed(&self) -> bool {
        self.fx.is_closed()
    }
}

impl Default for ConnScope {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ConnScope {
    /// 析构 = 关闭（取消 + 关闸）：scope 主人走了 → 其任务不得继续跑
    /// （否则 in_flight 永归零不了 = 泄漏）。
    ///
    /// 同时**归还父侧登记槽**（O(1)：槽置空 + 下标入空闲栈）⇒ 父的槽表长度
    /// 与**峰值活连接数**同阶（不随累计连接数增长；槽位复用但已增长过的槽
    /// 不缩表，N1），登记/注销都是常数时间（打回项 C11）。
    fn drop(&mut self) {
        self.source.cancel();
        self.fx.close();
        if let Some(parent) = &self.parent {
            parent.unregister_child(self.slot);
        }
    }
}

/// 登记表生命周期状态（GH #10）。
///
/// - `Open`：受理登记。
/// - `Closing`：**已封闸**（条目快照已取走）⇒ 登记一律拒绝。
/// - `Closed`：终态（已出清，不可再开）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RegistryPhase {
    Open,
    Closing,
    Closed,
}

/// 登记表条目：`(tag, generation, scope)`。
struct RegistryEntry {
    /// 登记身份（tag）：宿主 slot 表按 tag 唯一 ⇒ 同名 = 重复登记（upsert）。
    tag: String,
    /// 登记代号（单调递增）：精确摘除的身份锚（GH #363）。
    generation: u64,
    /// 调用方生命周期代号（[`ArmScopeRegistry::register_with_generation`]）：
    /// `Some` 时旧代（较小值）的迟到登记不得替换/取消新代条目。
    owner_generation: Option<u64>,
    /// 被登记的 arm scope（宿主停机编排面 cancel 的对象）。
    scope: Arc<ArmScope>,
}

/// 登记表内部状态（**同一把锁**保护 ⇒ 封闸与取表原子 ⇒ 登记与关停共用一个
/// 线性化点，GH #10）。
struct RegistryState {
    /// 生命周期状态。
    phase: RegistryPhase,
    /// 登记序 = 装配序（`cancel_all_reverse` 逆序关停 ⇒ 后装配先停）。
    entries: Vec<RegistryEntry>,
    /// 下一个登记代号（单调递增；同 tag 换代亦换号）。
    next_generation: u64,
}

/// arm scope 登记表（宿主停机编排面，bd a9xgp）：装配期按装配序登记每个 arm
/// 的 [`ArmScope`] 句柄，宿主在 token cancel 后经
/// [`ArmScopeRegistry::cancel_all_reverse`] **逆序显式 cancel**——广播父闸 →
/// `ConnScope` 级联取消在途连接。裸 token cancel（不经宿主编排）形态由各 arm
/// 的停机监视任务兜底（消费方自建），本表只承载宿主编排面。
///
/// **生命周期状态机**（GH #10）：`Open → Closing → Closed`，与条目表**同一把锁**
/// 保护 ⇒ 登记与关停共用**一个线性化点**：
///
/// - `Open`：受理登记；
/// - `Closing`：**已封闸**（条目快照已取走）⇒ 登记一律**拒绝**，且当场 cancel 来登记者的
///   scope（**不留活体**）；
/// - `Closed`：终态（已出清，不可再开）。
///
/// ⇒ 停机期间的并发登记要么落在封闸之前（**必被本轮 drain 关停**），要么落在
/// 封闸之后（**当场拒绝 + 当场关停**）——**没有登记能逃过 drain**。
///
/// **同 tag upsert**（bd il9lh MW-5）：本表是**每宿主实例一份**，tag 是入站身份
/// （宿主 slot 表按 tag 唯一，重复 tag 直接 `AlreadyExists`）——同名多条 = 重复
/// 而非「多实例」。故登记按 tag upsert：旧条目摘除（旧的显式 cancel，幂等）、
/// 新的挂到登记序末尾（`cancel_all_reverse` 仍是「后登记先关」= 后起的 arm 先停）。
///
/// **登记凭据**（[`ArmScopeRegistration`]）：每条登记带**单调代号**（generation），
/// 凭据析构时按 `(tag, generation)` **精确摘除** ⇒ 旧 arm 的迟到摘除**不会**摘掉
/// 同 tag 的新条目（GH #363：入站移除后 arm scope 条目不得永久滞留）。
pub struct ArmScopeRegistry {
    /// 状态 + 条目表（**同一把锁**：封闸与取表原子）。
    ///
    /// `Arc` 而非裸锁：登记凭据持 `Weak` 回指本表 ⇒ 凭据可随宿主/arm 生命周期
    /// 流动，而**不延长条目表的寿命**（表 drop ⇒ 条目与 scope 引用一并释放）。
    state: Arc<std::sync::Mutex<RegistryState>>,
}

impl ArmScopeRegistry {
    /// 空表（宿主实例构造期建一份，`Arc` 注入装配链）。
    pub fn new() -> Self {
        Self {
            state: Arc::new(std::sync::Mutex::new(RegistryState {
                phase: RegistryPhase::Open,
                entries: Vec::new(),
                next_generation: 1,
            })),
        }
    }

    /// 登记一个 arm scope（**同 tag upsert**：旧条目替换、新的挂登记序末尾）。
    ///
    /// - `Open` ⇒ 登记成功，返回 [`ArmScopeRegistration`] 凭据（凭据析构 ⇒ 精确 摘除本条目 ⇒
    ///   入站移除后表内不留永久条目，GH #363）；
    /// - `Closing`/`Closed` ⇒ **拒登记且不留活体**：当场 cancel 该 scope（锁外） ⇒ 返回 `None`（GH
    ///   #10：登记不得逃过 drain）。
    ///
    /// 语义澄清见类型文档：同名 = 重复登记（gRPC 重启同 tag 入站），不是多实例。
    /// 旧条目被替换时**显式 cancel**（幂等）：移除路径（`RemoveInbound` → per-inbound
    /// token cancel → 停机监视 `shutdown_timeout`）已关过一次时本调用无害；未关
    /// 时则避免它成为宿主取消编排表外的孤儿 arm（表外 = 宿主停机不再关它）。
    /// 同一 scope 重复登记 = 幂等，**不关闸**（否则刚登记的 arm 当场被关）。
    ///
    /// 并发：封闸判定、条目替换与入表全段在同一把毒锁容忍的互斥锁内完成（无
    /// await、无锁序交叉）——gRPC 并发 `AddInbound`/`RemoveInbound` 不引入竞态或
    /// 死锁；**关停工作（cancel）在锁外**（禁锁内做关停工作）。
    pub fn register(
        &self,
        tag: impl Into<String>,
        scope: Arc<ArmScope>,
    ) -> Option<ArmScopeRegistration> {
        self.register_inner(tag.into(), None, scope)
    }

    /// 带调用方生命周期代号的登记（入站 start/remove 代际隔离，GH #355）：同 tag
    /// 已登记的 `owner_generation` 更大（更新一代）时，旧代迟到登记被拒绝并当场
    /// cancel 其 scope（不替换新代条目）。
    pub fn register_with_generation(
        &self,
        tag: impl Into<String>,
        owner_generation: u64,
        scope: Arc<ArmScope>,
    ) -> Option<ArmScopeRegistration> {
        self.register_inner(tag.into(), Some(owner_generation), scope)
    }

    fn register_inner(
        &self,
        tag: String,
        owner_generation: Option<u64>,
        scope: Arc<ArmScope>,
    ) -> Option<ArmScopeRegistration> {
        let (generation, replaced) = {
            // 毒锁容忍（装配/停机期不得因别处 panic 拒绝登记或拒关停）：
            // 同 arm_builders intern 表先例，poison = 数据仍自洽（纯 Vec）直接取用。
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.phase != RegistryPhase::Open {
                drop(guard);
                // 拒登记但不留活体：当场 cancel（锁外做关停工作）。
                scope.cancel();
                tracing::warn!(tag = %tag, "arm scope registration rejected (registry closing)");
                return None;
            }
            let existing = guard.entries.iter().position(|e| e.tag == tag);
            // 同 tag 旧代迟到登记：不得替换/取消新代条目（GH #355）。
            if let Some(pos) = existing
                && let (Some(incoming), Some(current)) =
                    (owner_generation, guard.entries[pos].owner_generation)
                && incoming < current
            {
                drop(guard);
                scope.cancel();
                tracing::warn!(
                    tag = %tag,
                    incoming,
                    current,
                    "stale arm scope registration rejected"
                );
                return None;
            }
            let generation = guard.next_generation;
            guard.next_generation = guard.next_generation.wrapping_add(1);
            let replaced = existing.map(|pos| guard.entries.remove(pos).scope);
            guard.entries.push(RegistryEntry {
                tag: tag.clone(),
                generation,
                owner_generation,
                scope: Arc::clone(&scope),
            });
            (generation, replaced)
        };
        // 旧条目替换 ⇒ 旧 scope 显式 cancel（锁外；同 scope 重复登记不关闸）。
        if let Some(old) = replaced
            && !Arc::ptr_eq(&old, &scope)
        {
            old.cancel();
            tracing::debug!(tag = %tag, "arm scope replaced (same tag re-registered)");
        }
        // 两份同身份凭据（共享所有权 ⇒ 最后一份析构时摘除）：
        // - scope 自持一份（关停时释放 ⇒ 条目随 scope 摘除 ⇒ 表内不留已关 scope 的历史条目，GH
        //   #363）；
        // - 调用方一份（随调用点生命周期流动 ⇒ 入站 serve 任务结束即释放）。
        let inner =
            Arc::new(RegistrationInner { state: Arc::downgrade(&self.state), tag, generation });
        let receipt = ArmScopeRegistration { inner };
        scope.attach_registration(receipt.clone());
        Some(receipt)
    }

    /// 精确摘除登记（`(tag, generation)` 匹配才摘）。
    ///
    /// 未知 tag / 重复摘除 = 幂等 no-op（返回 `false`）：旧 arm 的迟到摘除**不会**
    /// 摘掉同 tag 的新条目（generation 不匹配 ⇒ 摘不到，GH #363）。
    pub fn unregister(&self, tag: &str, generation: u64) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pos) =
            guard.entries.iter().position(|e| e.tag == tag && e.generation == generation)
        else {
            return false;
        };
        // 摘除的条目持有 scope 强引用 ⇒ **锁外**释放（释放可能触发 scope 析构 ⇒
        // 凭据析构 ⇒ 重入本锁 ⇒ 锁内释放 = 自死锁）。
        let entry = guard.entries.remove(pos);
        drop(guard);
        drop(entry);
        true
    }

    /// 逆序（后装配先取消）显式 **cancel** 全部并清空登记，返回取消条数（日志锚）。
    /// cancel 幂等：已被停机监视任务先取消的 arm 在此重复 cancel 无害。
    ///
    /// **封闸与取表原子**（GH #10）：锁内 `Open → Closing` + 取走条目快照 ⇒ 与
    /// [`Self::register`] 共用同一个线性化点 ⇒ 停机期间的并发登记要么落在快照
    /// 之前（被本轮 drain 关停），要么落在封闸之后（当场拒绝 + 当场关停）。
    /// 关停在**锁外**执行（禁锁内做关停工作）；重复调用返回 0（幂等）。
    pub fn cancel_all_reverse(&self) -> usize {
        let taken = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.phase != RegistryPhase::Open {
                // 幂等：Closing/Closed 下重复调用不再取表（快照已被前次取走）。
                return 0;
            }
            guard.phase = RegistryPhase::Closing;
            std::mem::take(&mut guard.entries)
        };
        let count = taken.len();
        for entry in taken.into_iter().rev() {
            entry.scope.cancel();
            tracing::debug!(tag = %entry.tag, "arm scope cancelled (reverse registration order)");
        }
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.phase = RegistryPhase::Closed;
        }
        count
    }

    /// 当前登记数（诊断面；`cancel_all_reverse` 后为 0）。
    pub fn registered(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).entries.len()
    }
}

/// arm scope 登记**凭据**（GH #363）：登记条目的**身份**（`tag` + `generation`）
/// 与**释放点**。
///
/// **摘除语义**（`(tag, generation)` 精确匹配 ⇒ 旧 arm 的迟到析构**摘不掉**同 tag
/// 的新条目；未知 tag / 重复摘除 = 幂等 no-op）。
///
/// **两份同身份副本**（共享所有权 ⇒ **最后一份析构**时摘除）：
///
/// - **scope 自持一份**（arm scope 内部持有，登记时装入）⇒ scope 关停 （`cancel` /
///   `shutdown_timeout`）时释放 ⇒ 登记表条目随 scope 摘除 ⇒ 表内不留 已关 scope 的历史条目（GH #363
///   的「入站移除后条目永久滞留」根除）；
/// - **调用方一份**（`register` 的返回值）⇒ 随调用点生命周期流动（入站：move 进 serve
///   任务体，任务结束即释放）。
///
/// ⇒ 摘除发生在**两份都释放之后**：scope 未关停而调用方先走（`listener` 死亡路径
/// 下 serve 任务先结束而子 conn scope 仍在跑）⇒ 登记仍在表内 ⇒ 宿主 close 仍须经
/// 本表 cancel 该 arm ⇒ 在途连接不被漏关（关停级联的完整性）。
#[derive(Clone)]
pub struct ArmScopeRegistration {
    inner: Arc<RegistrationInner>,
}

/// 登记本体（凭据共享的释放点）。
struct RegistrationInner {
    /// 登记表状态（弱引用：凭据**不延长**条目表寿命 ⇒ 表 drop 后凭据析构为 no-op）。
    state: Weak<std::sync::Mutex<RegistryState>>,
    /// 登记身份（tag）。
    tag: String,
    /// 登记代号（单调递增）。
    generation: u64,
}

impl ArmScopeRegistration {
    /// 登记身份（tag）。
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.inner.tag
    }

    /// 登记代号（单调递增；同 tag 换代亦换号）。
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    /// 强制摘除本条目（幂等：未命中 = 已被同 tag 的新条目顶替或已出清 ⇒ `false`）。
    ///
    /// 供 scope 关停路径调用（scope 已关 ⇒ 宿主 close 无需再关它 ⇒ 条目即刻摘除）。
    fn unregister_now(&self) -> bool {
        self.inner.unregister_now()
    }
}

impl RegistrationInner {
    /// 精确摘除本条目（幂等 no-op：未命中 ⇒ `false`）。
    fn unregister_now(&self) -> bool {
        let Some(state) = self.state.upgrade() else {
            return false;
        };
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pos) =
            guard.entries.iter().position(|e| e.tag == self.tag && e.generation == self.generation)
        else {
            // 已被同 tag 的新条目顶替（或已出清）⇒ 幂等 no-op。
            return false;
        };
        // 摘除的条目持有 scope 强引用 ⇒ **锁外**释放（释放可能触发 scope 析构 ⇒
        // 凭据析构 ⇒ 重入本锁 ⇒ 锁内释放 = 自死锁）。
        let entry = guard.entries.remove(pos);
        drop(guard);
        drop(entry);
        tracing::debug!(tag = %self.tag, generation = self.generation, "arm scope registration released");
        true
    }
}

impl Drop for RegistrationInner {
    /// 最后一份凭据析构 ⇒ 精确摘除本条目（幂等 no-op：未命中 = 已被同 tag 的新条目
    /// 顶替或已随 `cancel_all_reverse` 出清）。
    fn drop(&mut self) {
        self.unregister_now();
    }
}

impl Default for ArmScopeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ArmScopeRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArmScopeRegistry").field("registered", &self.registered()).finish()
    }
}

/// 拒发的**聚合计数 + 分流状态**（bd 9ka5w + #744 R3/S7 共享件）：账本的各拒发
/// 口按 variant **分账**（闸关 / 容量 / NoRuntime 各自独立计数），句柄克隆共享
/// 同一份（`Arc` 不持账本强引用）。
///
/// 计数的意义：预期丢弃统一走 DEBUG、不刷 WARN ⇒ 生产排障需要一个**常驻**的
/// 聚合信号；[`ComponentScope::rejected_spawns`] / [`ScopeRef::rejected_spawns`]
/// / [`ArmScope::rejected_spawns`] / [`ConnScope::rejected_spawns`] 读本件。
#[derive(Default)]
struct RejectCounts {
    /// 闸关拒发数（`Closed`：闸已关 / 账本已随 owner 消失——预期停机口径）。
    rejected: AtomicU64,
    /// 容量触顶拒发数（`PendingFull` / `TrackedFull`；**独立于闸关**，S7 分账）。
    rejected_capacity: AtomicU64,
    /// `NoRuntime` 拒发数（环境错误，单列，R3）。
    rejected_no_runtime: AtomicU64,
    /// 闸曾关（`close_gate` / `drain` / `terminate`）：弱引用句柄升级失败时用它区分
    /// 「停机竞态」（owner 先关闸再 drop）与「生命周期异常」（owner 未关闸就死）。
    gate_closed: AtomicBool,
    /// 异常形态 WARN 已报（限频一次；后续同类只计数）。
    anomaly_reported: AtomicBool,
    /// `NoRuntime` ERROR 已报（限频一次；后续同类只计数）。
    no_runtime_reported: AtomicBool,
}

/// 容量触顶 WARN 的限频窗：首拒一条，之后每 `CAPACITY_WARN_EVERY` 条再报一条
/// （确定性限频，不依赖时钟——过载持续时周期性提醒，间歇过载不刷屏）。
const CAPACITY_WARN_EVERY: u64 = 100;

impl RejectCounts {
    /// **共享分流件本体**（R3/B1：全仓唯一的 [`AdmissionError`] variant match，
    /// 禁站点手写分流漂移）：计数 + 持有件层留痕。
    ///
    /// - `Closed` ⇒ DEBUG（预期停机；文案禁容量语义）；
    /// - `PendingFull` / `TrackedFull` ⇒ 独立计量 + 限频 WARN（文案 = 容量语义， **禁出现 scope
    ///   closed / shutdown 字样**——把过载说成停机是错误诊断方向）；
    /// - `NoRuntime` ⇒ 单列计数 + 限频 ERROR（spawn 不在 runtime 内 = 环境错误， 非过载非停机）。
    fn record(&self, log: &LogFacade, label: &str, err: &AdmissionError) {
        match err {
            AdmissionError::Closed => {
                let n = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
                // 预期停机（bd 9ka5w）：DEBUG 档，禁 WARN 刷屏。
                log.debug(format!(
                    "{label}: spawn rejected (gate closed; expected shutdown) (rejected {n})"
                ));
            },
            AdmissionError::PendingFull | AdmissionError::TrackedFull => {
                let n = self.rejected_capacity.fetch_add(1, Ordering::Relaxed) + 1;
                if n == 1 || n.is_multiple_of(CAPACITY_WARN_EVERY) {
                    log.warn(format!(
                        "{label}: spawn admission rejected (capacity): {err} \
                         (rejected_capacity {n}; further warnings rate-limited to 1/{CAPACITY_WARN_EVERY})"
                    ));
                }
            },
            AdmissionError::NoRuntime => {
                let n = self.rejected_no_runtime.fetch_add(1, Ordering::Relaxed) + 1;
                if !self.no_runtime_reported.swap(true, Ordering::Relaxed) {
                    log.error(format!(
                        "{label}: spawn rejected (no runtime context): {err} \
                         (rejected_no_runtime {n}; further reports only counted)"
                    ));
                }
            },
        }
    }
}

/// S1 准入前预收割：**限额档专用**（`limits.tracked` 未设 = 直接返回，零额外
/// 开销）。已完成未收割条目与在途任务同占保留闸名额（udf `max_tracked` 口径），
/// 收割节流（O29）窗口内最多滞留 [`crate::compat::REAP_EVERY`] - 1 条 ⇒
/// `max_tracked` 小于该值时**零过载也误拒** `TrackedFull`。持有件知道自己限额
/// ⇒ 仅在「占用已达限额 ∧ 有可收割条目」时收割一次，把名额吐出来再准入；
/// 真实过载（无可收割条目）仍 typed 拒绝，O29 热路径节流不动。
fn reap_if_tracked_pressured(fx: &FxScope, limits: ScopeLimits, log: &LogFacade, label: &str) {
    let Some(max) = limits.tracked else { return };
    let c = fx.counts();
    // 保留闸占用 = active + waiting + completed_unreaped（udf 终局记账迁移：
    // 准入计入 active/waiting，任务终局迁移 completed_unreaped，收割才出集）。
    if c.completed_unreaped > 0 && c.active + c.waiting + c.completed_unreaped >= max.get() {
        crate::compat::reap_into(fx, log, label);
    }
}

/// 账本的**弱引用句柄**（ADR-0004 §2.2 Q4 形态① · PM P4）：传给「住在该账本里」
/// 的任务体用——只持 `Weak`，**不延长账本寿命** ⇒ 破自引用环。强引用形态
/// （把 [`ComponentScope`] 克隆进自己托管的任务体）= ADR §2.7 反模式 3，禁。
///
/// 用途：任务体内需要再 spawn（driver 派生 TCP 中继 / UDP 会话、hub 每连接任务
/// 派生子任务 …）时，**只能**经本件；owner 强引用只留在组件字段 / stop 面。
///
/// 拒发口径（bd 9ka5w；ADR-0004 B2 破环后的两种形态 + #744 R3/S7 分流件）：
/// - **账本仍在、闸已关**（停机期预期丢弃）⇒ `Err(AdmissionError::Closed)` + 计数（分流留痕归
///   持有件内的 crate 私有共享分流件 `RejectCounts::record`）；
/// - **账本已随 owner 消失**而泵仍在 spawn（B2 破环新形态）⇒ `Err(AdmissionError::Closed)` +
///   计数；闸关过（停机竞态）同样按预期丢弃； 闸没关过 = **生命周期异常**（非停机）⇒ 一条限频
///   WARN（`anomaly_reported` 置位后只报一次，后续只计数，防刷屏）。
/// - **容量触顶**（`PendingFull` / `TrackedFull`）⇒ 独立计量 + 限频 WARN （文案 = 容量语义，同
///   [`ComponentScope::spawn`]）。
#[derive(Clone)]
pub struct ScopeRef {
    /// 账本弱引用（升级失败 = 账本已消失，见 [`Self::spawn`]）。
    inner: Weak<FxScope>,
    /// 日志域标识（与创建它的 [`ComponentScope`] 同 label）。
    label: Arc<str>,
    /// 收割节流计数：与账本共享同一份（克隆计数，不持账本强引用）。
    tick: Arc<AtomicUsize>,
    /// 拒发聚合计数：与创建它的 [`ComponentScope`] 共享（账本消失后仍可读）。
    counts: Arc<RejectCounts>,
    /// 账本的域上限快照（S1 准入前预收割判据；随 [`ComponentScope`] 快照）。
    limits: ScopeLimits,
}

impl ScopeRef {
    /// 托管 spawn：升级账本后走与 [`ComponentScope::spawn`] 同一「收割 + 入集」口。
    ///
    /// 走**有界准入口**（#744）：component 域三轴触顶回 typed [`AdmissionError`]
    /// （`PendingFull` / `TrackedFull`），**禁**折成闸关（`Closed` 只表示准入闸
    /// 已关）。
    pub fn spawn<F>(&self, fut: F) -> Result<Spawned<()>, AdmissionError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let Some(scope) = self.inner.upgrade() else {
            // 账本强引用已归零（owner 已 drop）——本形态只有 B2 破环后才存在：泵
            // 还活在，账本没了。闸关过 = 停机竞态（预期）；没关过 = 生命周期异常。
            let n = self.counts.rejected.fetch_add(1, Ordering::Relaxed) + 1;
            if !self.counts.gate_closed.load(Ordering::Acquire)
                && !self.counts.anomaly_reported.swap(true, Ordering::Relaxed)
            {
                scope_log().warn(format!(
                    "{}: task ledger gone (owner dropped) while accept pump kept spawning — \
                     lifecycle anomaly, not shutdown; further rejects only counted (rejected {n})",
                    self.label
                ));
            }
            return Err(AdmissionError::Closed);
        };
        if scope.is_closed() {
            self.counts.record(&scope_log(), &self.label, &AdmissionError::Closed);
            return Err(AdmissionError::Closed);
        }
        // S1：限额档准入前预收割（同持有件路径；ScopeRef 随账本快照限额）。
        reap_if_tracked_pressured(&scope, self.limits, &scope_log(), &self.label);
        let spawned = crate::compat::spawn_reaping_bounded(
            &scope,
            &scope_log(),
            &self.label,
            Some(&self.tick),
            fut,
        );
        // 闸在预检与入集之间关闭（停机竞态窗口）：`try_spawn_tracked` 已 fail-closed 回
        // `Err`，此处**补分流**（旧实现只在预检命中时计数，竞态窗口漏账，bd i43c3）；
        // 分档留痕（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）随 record()。
        if let Err(err) = &spawned {
            self.counts.record(&scope_log(), &self.label, err);
        }
        spawned
    }

    /// 停机期拒发累计数（本账本，所有句柄共享同一读数）：站点 DEBUG 行带此值，
    /// 禁新增逐包日志。
    #[must_use]
    pub fn rejected_spawns(&self) -> u64 {
        self.counts.rejected.load(Ordering::Relaxed)
    }
}

/// 组件自有 scope 持有件（ADR-0004 §2.3 候选 A · PM 已拍板采纳 P3）：组件内
/// 账本的**持有者契约**唯一落点——组件（transport listener / inbound handler /
/// dispatcher / tun …）自持一本任务账本时必须持本件，禁自造（§2.7 反模式 5）。
///
/// **本件头是持有者契约的唯一权威**（ADR-0004 维护义务）：站点 doc 只写「本组件
/// 属于哪一档 + 特殊事实」，与本件头冲突以本件头为准；新增 transport / handler
/// 类组件必须从本件起手，并在 PR 描述里回答 ADR §2.2 六问。
///
/// # 契约九条（逐条可核对：审阅者不翻别的文件即可判真伪）
///
/// **① 归属（ADR §2.1 三判据）**——**机制在 udf，禁复制**；持有者契约含 xray
/// 语义 ⇒ 归 **xray-frame 派生层**（判据 1 不成立：契约绑 xray 侧组件生命周期 +
/// 停机编排面 + Go 对拍分档；判据 2 成立：消费方横跨 8 crate、公共祖先 =
/// xray-frame；判据 3 不适用）。本件 = **组合包装** udf [`FxScope`]（spawn /
/// accepting 闸 / 在途计数 / 三段排空全部转调，零重写）。
///
/// **② stop 面归属（ADR §2.2 Q1）**——每个持有件**恰一个 stop 面**（禁「组件
/// close + 宿主 watcher」双排空口径打架）：
///
/// | stop 面形态 | 谁负责 | 允许的收口动作 |
/// |---|---|---|
/// | 组件自有 async close | 组件自身 | `close_gate()` + `drain(timeout)` |
/// | 组件自有 sync close（`TransportListener::close`） | 组件自身只能关闸 | `close_gate()` |
/// | 无 close 面（dispatcher / dial bridge / udp session） | 外部 stop 面（宿主 watcher / 宿主 drop） | `drain(timeout)` 或依赖 Drop 兜底（须写明） |
///
/// **③ 档位分档（ADR §2.2 Q1 档位表 · PM P1）**——**关闸档**（transport 族：
/// splithttp / hysteria / websocket / httpupgrade / naive）：只 `close_gate()`，拒新
/// 连接、**不杀已建立连接**（Go 26.10.17 `listener.Close()` 口径，在途服务到 EOF）；
/// **排空档**（arm / dispatcher / tun 族）：`drain(timeout)` = 关闸 + abort 在途 +
/// 等净，停机后 `in_flight == 0`（Rust 现行口径，bd a9xgp）。同进程两种停机观感 =
/// **刻意分层**，非缺陷。
///
/// **④ 两词不可混用（ADR §2.2 Q2）**——[`close_gate`](Self::close_gate)：同步、
/// 幂等，只关 accepting 闸（拒新 spawn、放行在途），**不断在途、不等净、不
/// abort**；[`drain`](Self::drain)：异步三段（关闸 → abort 在途 → 等净），返回
/// udf `ShutdownReport`，**唯一能声称「在途归零」的口**。禁一个 `close()` 同时
/// 被当两种语义用。
///
/// **⑤ Drop 不作保证（ADR §2.2 Q3）**——Drop 只允许释放**与任务存活无关**的资源
/// （socket / QUIC endpoint / 文件句柄），**不得**当作「在途任务终止」的实现手段
/// （udf 的 abort-on-drop 只在「最后一份 `Arc<FxScope>` 归零」时可达 ⇒ 多持有者
/// 共享时**时点不确定**、自引用环时**恒不可达**）。**禁**写「句柄丢弃即 abort
/// 在途」「Drop 兜底 abort 在途」这类依赖 Drop 的断言；可写的事实性表述：「Drop
/// 时 `FxScope` 若为最后一份强引用，则 JoinSet drop ⇒ abort 全组（udf 语义）」。
///
/// **⑥ 无 drain 面 ⇒ 不得声称 abort（ADR §2.2 Q3 + PM P2 / R1）**——transport
/// 族账本对宿主**不可见**（transport crate 无 ctx 注入面 ⇒ 宿主触达不到该账本
/// ⇒ 无 drain 面）⇒ 该族**不得**声称 abort 在途；「扩 listen API 注入句柄」另票。
///
/// **⑦ 环禁令（ADR §2.2 Q4 + PM P4）**——被托管任务**不得持有其所在账本的 owner
/// 强引用**（自引用环 ⇒ 该账本强引用永不归零 ⇒ Drop-abort 恒不可达）。可行形态
/// **只有两种**：①**弱引用 / 快照**（任务只持所需状态的副本，或持 `Weak`；升级
/// 失败即放弃——语义须逐站写明）；②**子账本**（确需向同一账本再 spawn 的任务住
/// **另一本账**；**父 drain 必须显式级联子账本**——udf `FxScope` 无父子语义 ⇒
/// 手工接线，漏接线 = 停机残留 ⇒ 须配 `in_flight` 断言兜住）。**第三种形态
/// （同账本自持 owner）禁止**。可观测锚 = [`live_refs`](Self::live_refs)。
///
/// **⑧ 单账本（ADR §2.2 Q5）**——一个组件恰一本账；可有多个**克隆句柄**（同一本
/// 账），但 **owner 恰一**，owner 由 stop 面负责 drain（禁「listener 一本 + hub
/// 一本」双份账本）。
///
/// **⑨ 诊断面（ADR §2.3 + PM P6）**——[`live_refs`](Self::live_refs) 是 A4
/// 「环已破」的**唯一可证伪锚**（只看「stop 后 `in_flight == 0`」证伪力不足：环
/// 存在时 `drain` 仍能归零 ⇒ 断言假绿）；标 `#[doc(hidden)]` = 诊断用、非稳定
/// API，未来若 udf 提供等价能力则随上游收敛删除。**停机期拒发**（bd 9ka5w）与
/// **容量触顶拒发**（#744 R3/S7）由 crate 私有件 `RejectCounts` 分流件统一承担：
/// 预期丢弃走 DEBUG（闸关 / 账本消失），唯一 WARN = 「账本已随 owner 消失而闸
/// 从未关过」的**生命周期异常**（限频一次，见 [`ScopeRef::spawn`]）与**容量触顶**
/// （限频，文案 = 容量语义，禁 scope closed / shutdown 字样）——**禁**用 WARN
/// 把正常停机刷成噪音。
#[derive(Clone)]
pub struct ComponentScope {
    /// 日志域标识（拼进每条报告；`Arc<str>` 便于克隆进 'static future）。
    label: Arc<str>,
    /// 账本本体 = udf `FxScope`（spawn / accepting 闸 / 在途计数 / 三段排空；
    /// 机制零复制，本件只组合调用）。
    scope: Arc<FxScope>,
    /// 域日志门面（scope 域单例，克隆零堆分配）：拒发 / panic / 排空结果的上报口。
    log: LogFacade,
    /// 收割节流计数（O29）：随本件共享（克隆同一份），每
    /// [`crate::compat::REAP_EVERY`] 次 spawn 摊一次 `try_reap`。
    tick: Arc<AtomicUsize>,
    /// 拒发聚合计数（bd 9ka5w）：与 [`ScopeRef`] 句柄共享同一份，账本消失后仍可读。
    counts: Arc<RejectCounts>,
    /// 本账本的域上限快照（S1 准入前预收割判据；随 [`Self::downgrade`] 传给
    /// [`ScopeRef`]）。
    limits: ScopeLimits,
}

impl ComponentScope {
    /// 新建组件账本（label 进每条报告前缀）。
    ///
    /// **按域上限的落点**：component 域上限取进程级
    /// [`crate::limits::domain_limits`] 的 `component` 项（缺省全不限 ⇒ 既有
    /// 无界行为零变化）。
    pub fn new(label: impl Into<Arc<str>>) -> Self {
        Self::with_limits(label, crate::limits::domain_limits().component)
    }

    /// 新建组件账本并**按域配置三轴上限**（#744 落点）。
    ///
    /// 三轴各自独立（`max_concurrency` / `max_pending` / `max_tracked`），任一轴
    /// `None` = 该轴不限（udf `FxScope::new()` 默认口径 ⇒ 既有无界行为零变化）。
    pub fn with_limits(label: impl Into<Arc<str>>, limits: ScopeLimits) -> Self {
        Self {
            label: label.into(),
            scope: Arc::new(limits.apply(FxScope::new())),
            log: scope_log(),
            tick: Arc::new(AtomicUsize::new(0)),
            counts: Arc::new(RejectCounts::default()),
            limits,
        }
    }

    /// 托管 spawn：**拒发分流在本件内**（R3/S7 共享件）——闸已关（预期停机）
    /// ⇒ 计数 + DEBUG；**容量触顶**（`PendingFull` / `TrackedFull`）⇒ 独立
    /// 计数 + **限频 WARN**（文案 = 容量语义，禁把过载说成停机；#744）；`NoRuntime`
    /// ⇒ 单列 ERROR。站点只消费 `Err`（禁 panic、禁手写 variant 分流漂移）。
    ///
    /// 停机期拒发是预期事件 ⇒ 本件不落 WARN（旧行为每拒一次 warn 一条，把正常停机
    /// 刷成噪音，bd 9ka5w）。
    ///
    /// 走 [`crate::compat::spawn_reaping_bounded`]（udf `try_reap` + **有界**
    /// 准入口，收割按本账本的 `tick` 摊薄）：已完成条目出集，panic 载荷落日志
    /// （udf `task_body` 自带 `catch_unwind` 归一 ⇒ 本件**不再包任务体**）。
    pub fn spawn<F>(&self, fut: F) -> Result<Spawned<()>, AdmissionError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        // 闸关 = 预期拒发：直接分流返回，不走 compat 的收割入集路径。
        if self.scope.is_closed() {
            self.counts.record(&self.log, &self.label, &AdmissionError::Closed);
            return Err(AdmissionError::Closed);
        }
        // S1：限额档准入前预收割（已完成未收割条目占保留闸 ⇒ 小限额零过载误拒）。
        reap_if_tracked_pressured(&self.scope, self.limits, &self.log, &self.label);
        let spawned = crate::compat::spawn_reaping_bounded(
            &self.scope,
            &self.log,
            &self.label,
            Some(&self.tick),
            fut,
        );
        // 闸在预检与入集之间关闭（停机竞态窗口）：`try_spawn_tracked` fail-closed 回
        // `Err`，此处**补分流**（旧实现漏账，bd i43c3）；分档留痕随 record()——
        // 竞态窗口不会把正常停机复活成 WARN 噪音（bd 9ka5w 口径）。
        if let Err(err) = &spawned {
            self.counts.record(&self.log, &self.label, err);
        }
        spawned
    }

    /// 三轴占用快照（#744 观测面，component 域）：`active` / `waiting` /
    /// `completed_unreaped` / `rejected`（udf `FxCounts` 口径）。
    pub fn counts(&self) -> FxCounts {
        self.scope.counts()
    }

    /// 增量收割已完成条目（udf `try_reap`）并上报 panic；返回收割条数。
    ///
    /// [`Self::spawn`] 每次调用前已自动收割；本体供**无 spawn 的空闲期**显式
    /// 触发（调用方自定节拍），确保滞留窗口有界。
    pub fn reap(&self) -> usize {
        crate::compat::reap_into(&self.scope, &self.log, &self.label)
    }

    /// 暴露底层 [`FxScope`] 句柄：供「拿不到 PluginContext 但持有本件」的宿主把
    /// 托管任务喂给统一托管口（如 `crate::pool::spawn_idle_pruner`）。
    #[must_use]
    pub fn fx_scope(&self) -> &FxScope {
        &self.scope
    }

    /// 弱引用句柄（[`ScopeRef`]，ADR-0004 §2.2 Q4 形态①）：传给「住在本账本里」的
    /// 任务体用——不延长账本寿命，故**破自引用环**（§2.7 反模式 3）。
    ///
    /// 环破除后的实态：任务体内再 spawn 一律经本件；`ComponentScope` 克隆只留在
    /// 组件字段 / stop 面（owner 恰一，ADR §2.2 Q5）。
    #[must_use]
    pub fn downgrade(&self) -> ScopeRef {
        ScopeRef {
            inner: Arc::downgrade(&self.scope),
            label: Arc::clone(&self.label),
            tick: Arc::clone(&self.tick),
            counts: Arc::clone(&self.counts),
            limits: self.limits,
        }
    }

    /// **关闸**（同步、幂等）：只关 accepting 闸（拒新 spawn，放行在途）。
    ///
    /// **不断在途、不等净、不 abort**（ADR-0004 §2.2 Q2）。语义 = Go
    /// `listener.Close()`。要「在途归零」只能用 [`Self::drain`]。
    pub fn close_gate(&self) {
        self.counts.gate_closed.store(true, Ordering::Release);
        self.scope.close();
    }

    /// 停机期拒发累计数（本账本，所有句柄共享同一读数）：预期丢弃统一 DEBUG，
    /// 本计数是**常驻聚合可观测锚**（bd 9ka5w）；禁为观测新增逐包/逐批日志。
    #[must_use]
    pub fn rejected_spawns(&self) -> u64 {
        self.counts.rejected.load(Ordering::Relaxed)
    }

    /// **排空**（异步三段：关闸 → abort 在途 → 等净，带 timeout）。
    ///
    /// **唯一能声称「在途归零」的口**（ADR-0004 §2.2 Q2）。任务是**被取消**而非
    /// 被等完成（abortable 段零残留）；不可让渡的在途段会让等净超时 → 报告
    /// `timed_out > 0` + 一条 error 上报（禁静默）；成功 = 一条 info 报告
    /// （`drained N`）。返回 udf `ShutdownReport` 供调用方断言。
    pub async fn drain(&self, timeout: Duration) -> ShutdownReport {
        // 排空内含关闸（udf `shutdown_timeout` 第一步）⇒ 同 `close_gate` 标记闸关，
        // 否则排空后 owner drop 的拒发会被误判成「未关闸就死」的生命周期异常。
        self.counts.gate_closed.store(true, Ordering::Release);
        let pending = self.scope.in_flight();
        let report = self.scope.shutdown_timeout(timeout).await;
        for msg in &report.panicked {
            self.log.error(format!("{}: background task panicked: {msg}", self.label));
        }
        if report.timed_out > 0 {
            self.log.error(format!(
                "{}: shutdown incomplete ({pending} task(s) in flight, {} unfinished at deadline)",
                self.label, report.timed_out
            ));
        } else {
            self.log.info(format!("{}: drained {pending} background task(s)", self.label));
        }
        report
    }

    /// 在途任务数（排空断言锚）。
    pub fn in_flight(&self) -> usize {
        self.scope.in_flight()
    }

    /// **诊断面**（环破除锚，ADR-0004 §2.6 A4 · PM P6）：本账本（内嵌 udf
    /// [`FxScope`]）的**强引用持有者数**（每个本件句柄持一份，stop 面自身那一份
    /// 计入读数）。
    ///
    /// 读数：`1` = 只有 stop 面持有 ⇒ **无自引用环**；`> 1` = 有克隆句柄（**可能**
    /// 是合法克隆，**也可能**是派 C 自引用环 ⇒ 须逐个核）。**静止点**读才有判据
    /// 意义（运行期含合法克隆句柄）。
    ///
    /// `#[doc(hidden)]`：**诊断用**，非稳定 API；未来若 udf 提供等价能力则随上游
    /// 收敛删除（ADR-0004 R4）。
    #[doc(hidden)]
    #[must_use]
    pub fn live_refs(&self) -> usize {
        Arc::strong_count(&self.scope)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fmt,
        sync::{Mutex, PoisonError},
    };

    use super::*;

    /// `CancelHandle`（760df396 用户删除语义）：Clone 共享取消态、cancel 幂等粘性、
    /// `run_until_cancelled` 走 None 形状。
    #[tokio::test]
    async fn cancel_handle_shares_state_across_clones() {
        let handle = CancelHandle::new();
        let clone = handle.clone();
        let token = clone.token();
        assert!(!handle.is_cancelled());
        assert_eq!(token.run_until_cancelled(std::future::ready(7)).await, Some(7));
        handle.cancel();
        assert!(clone.is_cancelled());
        assert!(token.is_cancelled());
        assert_eq!(token.run_until_cancelled(std::future::pending::<i32>()).await, None);
        clone.cancel(); // 幂等
        assert!(handle.is_cancelled());
    }

    /// ADR-0004 §2.2 Q4 形态①机制面：任务体只持弱引用句柄时，账本强引用不增
    /// （A4 的机制锚）。
    #[tokio::test]
    async fn scope_ref_does_not_keep_ledger_alive() {
        let owner = ComponentScope::new("scope-ref-test");
        let handle = owner.downgrade();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        owner
            .spawn(async move {
                // 任务体只持弱引用（破环形态），在途期间一直不释放
                let _keep = handle;
                let _ = stop_rx.await;
            })
            .expect("任务入集");
        assert_eq!(owner.live_refs(), 1, "任务体只持弱引用 ⇒ 账本强引用仍 1 份");
        assert_eq!(owner.in_flight(), 1);

        stop_tx.send(()).expect("通知任务退出");
        let report = owner.drain(Duration::from_millis(100)).await;
        assert_eq!(report.timed_out, 0, "可 abort 任务排空不得超时");
        assert_eq!(owner.in_flight(), 0, "排空后在途归零");
    }

    /// 账本随最后一个强引用消失 ⇒ 弱引用句柄升级失败必回 `Err(AdmissionError::Closed)`
    /// （fail-visible，禁静默丢任务）。
    #[tokio::test]
    async fn scope_ref_spawn_after_owner_dropped_returns_closed() {
        let handle = {
            let owner = ComponentScope::new("scope-ref-dropped");
            owner.downgrade()
        };
        let spawned = handle.spawn(async {});
        assert!(matches!(spawned, Err(AdmissionError::Closed)), "账本已消失必须拒发");
    }

    /// bd 9ka5w：停机期拒发**聚合计数**（预期丢弃统一 DEBUG ⇒ 计数是常驻观测锚）。
    /// 强 / 弱两类句柄读同一份计数。
    #[tokio::test]
    async fn gate_rejections_are_counted() {
        let owner = ComponentScope::new("test-reject-count");
        let handle = owner.downgrade();
        owner.close_gate();
        assert!(handle.spawn(async {}).is_err(), "关闸后弱引用句柄同样拒发");
        assert!(owner.spawn(async {}).is_err(), "关闸后强引用句柄拒发");
        assert_eq!(owner.rejected_spawns(), 2, "两类句柄拒发必须累计到同一计数");
        assert_eq!(handle.rejected_spawns(), 2, "弱引用句柄读同一份计数");
    }

    /// bd 9ka5w：ADR-0004 B2 破环后的新形态——**owner 先死而泵仍在 spawn**：
    /// ①闸从未关过 = 生命周期异常（非停机）⇒ 限频 **一条** warn；②闸关过 = 停机
    /// 竞态（预期丢弃）⇒ 不再报警；两类都计数（限频只压日志，不压信号）。
    #[test]
    fn ledger_gone_reports_anomaly_once_and_counts() {
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&captured);
        std::thread::spawn(move || {
            // 线程局部订阅器：本文件所有日志面（`scope_log()` → tracing）都在本线程。
            let _guard = tracing::subscriber::set_default(Capture(sink));

            // ① 未关闸就 drop owner ⇒ 异常形态，连拒两次只报一条 warn。
            let anomaly = {
                let owner = ComponentScope::new("test-ledger-gone");
                let handle = owner.downgrade();
                drop(owner);
                handle
            };
            assert!(anomaly.spawn(async {}).is_err(), "账本已消失必须拒发");
            assert!(anomaly.spawn(async {}).is_err(), "第二次同样拒发");
            assert_eq!(anomaly.rejected_spawns(), 2, "限频只压日志，计数照累");

            // ② 关闸后 drop owner ⇒ 停机竞态（预期丢弃）：计数但不报异常。
            let shutdown = {
                let owner = ComponentScope::new("test-ledger-gone-closed");
                let handle = owner.downgrade();
                owner.close_gate();
                drop(owner);
                handle
            };
            assert!(shutdown.spawn(async {}).is_err());
            assert_eq!(shutdown.rejected_spawns(), 1);
        })
        .join()
        .expect("测试线程");

        let lines = captured.lock().unwrap_or_else(PoisonError::into_inner).join("\n");
        assert_eq!(
            lines.matches("lifecycle anomaly, not shutdown").count(),
            1,
            "异常形态只报一次（闸关过的停机竞态不再报警）: {lines:?}"
        );
        assert!(lines.contains("test-ledger-gone"), "报告必须带域标识: {lines:?}");
    }

    /// bd il9lh MW-5：同 tag 连续登记 K 次 → 表内恒 1 条（修前 = K 条永久条目），
    /// 且**最后登记的** scope 才是存活的那条。
    #[test]
    fn register_same_tag_upserts_single_entry() {
        let reg = ArmScopeRegistry::new();
        let mut scopes = Vec::new();
        for _ in 0..5 {
            let scope = ArmScope::new();
            let _receipt = reg.register("in-1", Arc::clone(&scope));
            scopes.push(scope);
        }
        assert_eq!(reg.registered(), 1, "same tag must upsert, not append");
        // 被替换的旧 scope 已显式 close（不留孤儿 arm）。
        for old in &scopes[..scopes.len() - 1] {
            assert!(old.is_closed(), "replaced scope must be closed");
        }
        // 最后登记的那条仍开着（未被误关）。
        assert!(!scopes.last().expect("non-empty").is_closed(), "latest scope must stay open");
    }

    /// 同一 scope 重复登记 = 幂等：**不得**把刚登记的 arm 关掉。
    #[test]
    fn register_same_scope_twice_keeps_it_open() {
        let reg = ArmScopeRegistry::new();
        let scope = ArmScope::new();
        let _first = reg.register("in-1", Arc::clone(&scope));
        let _second = reg.register("in-1", Arc::clone(&scope));
        assert_eq!(reg.registered(), 1);
        assert!(!scope.is_closed(), "same-scope re-register must not close it");
    }

    /// GH #355：同 tag 新代条目不得被旧代迟到登记替换/取消。
    #[test]
    fn register_with_generation_rejects_stale_registration() {
        let reg = ArmScopeRegistry::new();
        let current = ArmScope::new();
        let _current_receipt = reg.register_with_generation("in-1", 2, Arc::clone(&current));
        let stale = ArmScope::new();
        assert!(
            reg.register_with_generation("in-1", 1, Arc::clone(&stale)).is_none(),
            "旧代登记必须被拒绝"
        );
        assert!(stale.is_closed(), "被拒的旧代 scope 必须当场关闸（不留活体）");
        assert!(!current.is_closed(), "新代 scope 不得被旧代取消");
        assert_eq!(reg.registered(), 1, "表内仍只一条");
    }

    /// 不同 tag 各自成条（upsert 不得误伤多入站场景）。
    #[test]
    fn register_distinct_tags_keep_all_entries() {
        let reg = ArmScopeRegistry::new();
        let _one = reg.register("in-1", ArmScope::new());
        let _two = reg.register("in-2", ArmScope::new());
        assert_eq!(reg.registered(), 2);
        assert_eq!(reg.cancel_all_reverse(), 2);
        assert_eq!(reg.registered(), 0);
    }

    /// 并发登记同 tag：N 线程 × M 次 → 终态恒 1 条（无竞态/死锁）。
    #[test]
    fn concurrent_register_same_tag_keeps_single_entry() {
        let reg = std::sync::Arc::new(ArmScopeRegistry::new());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let reg = std::sync::Arc::clone(&reg);
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        let _receipt = reg.register("in-1", ArmScope::new());
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("register thread must not panic");
        }
        assert_eq!(reg.registered(), 1, "concurrent same-tag register must upsert");
    }

    /// 并发登记 + 注销（`cancel_all_reverse`）：不得死锁/ panic；终态条目数 ≤ 1。
    #[test]
    fn concurrent_register_and_close_all_no_deadlock() {
        let reg = std::sync::Arc::new(ArmScopeRegistry::new());
        let mut handles = Vec::new();
        for i in 0..4 {
            let reg = std::sync::Arc::clone(&reg);
            handles.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let _receipt = reg.register(format!("in-{i}"), ArmScope::new());
                }
            }));
        }
        let closer = {
            let reg = std::sync::Arc::clone(&reg);
            std::thread::spawn(move || {
                for _ in 0..50 {
                    reg.cancel_all_reverse();
                }
            })
        };
        for h in handles {
            h.join().expect("register thread must not panic");
        }
        closer.join().expect("close thread must not panic");
        assert!(reg.registered() <= 4, "entries must stay bounded, got {}", reg.registered());
    }

    // ==== GH #10 + #363：登记表状态机 + 精确 unregister ====

    /// GH #10：停机（`cancel_all_reverse`）后登记一律被拒 ⇒ **无登记逃过 drain**。
    ///
    /// 拒登记时**不留活体**：来登记者的 scope 当场 cancel（`is_closed()` 断言）。
    #[test]
    fn register_after_close_is_rejected_and_cancels_scope() {
        let reg = ArmScopeRegistry::new();
        assert_eq!(reg.cancel_all_reverse(), 0, "empty table cancels nothing");
        let scope = ArmScope::new();
        assert!(reg.register("late", Arc::clone(&scope)).is_none(), "closed registry must reject");
        assert!(scope.is_closed(), "rejected registration must not leave a live arm");
        assert_eq!(reg.registered(), 0, "rejected registration must not leave an entry");
        // 幂等：重复 close 仍返回 0。
        assert_eq!(reg.cancel_all_reverse(), 0, "repeat close is idempotent");
    }

    /// GH #10：并发登记 × 停机的**竞态**——每条登记要么落在 drain 内（被关停），
    /// 要么被拒（且已 cancel）⇒ 返回后**无 scope 仍 accepting**。
    #[test]
    fn concurrent_register_racing_close_never_escapes_drain() {
        let reg = std::sync::Arc::new(ArmScopeRegistry::new());
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let scopes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Arc<ArmScope>>::new()));
        let registrar = {
            let reg = std::sync::Arc::clone(&reg);
            let barrier = std::sync::Arc::clone(&barrier);
            let scopes = std::sync::Arc::clone(&scopes);
            std::thread::spawn(move || {
                let mut mine = Vec::new();
                barrier.wait();
                for i in 0..200 {
                    let scope = ArmScope::new();
                    let _receipt = reg.register(format!("race-{i}"), Arc::clone(&scope));
                    mine.push(scope);
                }
                scopes.lock().unwrap_or_else(|e| e.into_inner()).extend(mine);
            })
        };
        let closer = {
            let reg = std::sync::Arc::clone(&reg);
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                reg.cancel_all_reverse();
            })
        };
        registrar.join().expect("registrar must not panic");
        closer.join().expect("closer must not panic");
        // 返回后无 scope 仍 accepting（要么被 drain 关停，要么登记被拒时当场 cancel）。
        for scope in scopes.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            assert!(scope.is_closed(), "no arm may stay accepting after close");
        }
    }

    /// GH #363：**精确摘除**——凭据析构（scope 已关停）⇒ 按 `(tag, generation)`
    /// 摘掉**本条**；未知 tag / 重复摘除 = 幂等 no-op。
    #[test]
    fn registration_release_removes_exact_entry() {
        let reg = ArmScopeRegistry::new();
        let scope = ArmScope::new();
        let receipt = reg.register("in-1", Arc::clone(&scope)).expect("open registry accepts");
        assert_eq!(reg.registered(), 1);
        // 未知 tag = 幂等 no-op。
        assert!(!reg.unregister("nope", receipt.generation()), "unknown tag must be a no-op");
        assert_eq!(reg.registered(), 1, "unknown tag must not remove anything");
        // scope 关停 ⇒ 条目摘除。
        scope.cancel();
        assert_eq!(reg.registered(), 0, "closed scope must release its entry");
        // 重复摘除 = 幂等 no-op。
        assert!(!reg.unregister("in-1", receipt.generation()), "repeat unregister must be a no-op");
    }

    /// GH #363：**同 tag 换代**——旧凭据迟到释放**摘不掉**新条目（generation 不匹配）。
    #[test]
    fn stale_registration_does_not_remove_replacement_entry() {
        let reg = ArmScopeRegistry::new();
        let old_scope = ArmScope::new();
        let old_receipt = reg.register("in-1", Arc::clone(&old_scope)).expect("accepts");
        let new_scope = ArmScope::new();
        let _new_receipt = reg.register("in-1", Arc::clone(&new_scope)).expect("accepts");
        assert_eq!(reg.registered(), 1, "same tag must upsert");
        // 旧 scope 已被 upsert 关停 ⇒ 旧凭据释放 ⇒ 不得摘掉新条目。
        assert!(old_scope.is_closed(), "replaced scope must be closed");
        assert_eq!(reg.registered(), 1, "stale release must not remove the replacement entry");
        assert!(!new_scope.is_closed(), "replacement scope must stay open");
        // 显式按旧代号摘除 = no-op（generation 不匹配）。
        assert!(
            !reg.unregister("in-1", old_receipt.generation()),
            "stale generation must not match"
        );
        assert_eq!(reg.registered(), 1);
    }

    /// GH #363：**反复唯一 tag 登记/摘除** ⇒ 表内条目数**不增长**（无界增长根除）。
    #[test]
    fn repeated_unique_tag_register_release_does_not_grow() {
        let reg = ArmScopeRegistry::new();
        for i in 0..50 {
            let scope = ArmScope::new();
            let _receipt = reg.register(format!("in-{i}"), Arc::clone(&scope));
            scope.cancel();
            assert_eq!(reg.registered(), 0, "entry must be released with its scope");
        }
        assert_eq!(reg.registered(), 0, "table must not grow across register/release cycles");
    }

    /// GH #363：scope **未关停**时凭据释放**不摘条目**——宿主 close 仍须经本表
    /// cancel 该 arm（`listener` 死亡路径：serve 任务先结束而子 conn scope 仍在跑 ⇒
    /// 摘早了活连接逃过 close 的级联取消）。
    #[test]
    fn releasing_receipt_of_live_scope_keeps_entry() {
        let reg = ArmScopeRegistry::new();
        let scope = ArmScope::new();
        let receipt = reg.register("in-1", Arc::clone(&scope)).expect("accepts");
        drop(receipt);
        assert_eq!(reg.registered(), 1, "live arm must stay in the host shutdown table");
        // 宿主 close 仍能关停它。
        assert_eq!(reg.cancel_all_reverse(), 1);
        assert!(scope.is_closed(), "host close must still cancel the arm");
    }

    // ==== ADR-0004 §2.6 断言 A2/A3/A4：组件账本持有者契约 ====

    /// ADR-0004 §2.6 A2：**关闸 ≠ 排空**——`close_gate()` 后 `spawn` 必回
    /// `Err(AdmissionError::Closed)`，而在途任务**不被 abort**（自然跑完）。
    #[tokio::test]
    async fn close_gate_rejects_new_spawns_but_keeps_in_flight() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let scope = ComponentScope::new("test-close-gate");
        let done = Arc::new(AtomicBool::new(false));
        let task_done = Arc::clone(&done);
        let handle = scope
            .spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                task_done.store(true, Ordering::SeqCst);
            })
            .expect("新建账本即 accepting");
        assert_eq!(scope.in_flight(), 1, "spawn 后在途数必须可见");

        scope.close_gate();
        assert!(scope.spawn(async {}).is_err(), "关闸后必须拒发新任务");
        assert_eq!(scope.in_flight(), 1, "关闸**不断**在途");
        assert!(!done.load(Ordering::SeqCst), "关闸不得 abort 在途任务");

        // 在途任务自然跑完（未被 abort）⇒ join 得正常值（Err = 被取消）。
        handle.join().await.expect("在途任务不得被取消");
        assert!(done.load(Ordering::SeqCst), "在途任务应自然完成");
        assert_eq!(scope.in_flight(), 0, "任务结束后在途归零");
    }

    /// ADR-0004 §2.9 G2 / bd bbvuo（**受理路径真入账**，审计 P2-1 核心缺口）：
    /// **泵形态**——组件内 accept 环只持 [`ScopeRef`] 弱引用（B2 破环形态），
    /// 每受理一条连接经 `ScopeRef::spawn` 下发进组件账本。断言链：
    /// ①停机前受理 ⇒ `in_flight` 0→N（**真入账**：受理环改回裸 spawn 此处必红）；
    /// ②关闸后泵仍受理（停机竞态窗口）⇒ 拒发**计数递增**、新连接不入账；
    /// ③已受理的在途任务不被 abort（关闸档，照常跑完）；④收尾归零。
    #[tokio::test]
    async fn accept_pump_via_scope_ref_counts_rejects_and_keeps_in_flight() {
        let owner = ComponentScope::new("accept-pump");
        let pump = owner.downgrade();

        // ① 泵受理 2 条「连接」：任务挂起等服务（oneshot 放行，无睡眠余量面），
        // 经弱引用句柄下发 → 必须真入账本。
        let mut conns = Vec::new();
        let mut releases = Vec::new();
        for _ in 0..2 {
            let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
            releases.push(release_tx);
            conns.push(
                pump.spawn(async move {
                    let _ = release_rx.await;
                })
                .expect("停机前受理必入账"),
            );
        }
        assert_eq!(owner.in_flight(), 2, "受理路径真入账（受理环改裸 spawn 此处必红）");

        // ② 停机第一步关闸（关闸档），泵不知情继续受理。
        owner.close_gate();
        for _ in 0..3 {
            assert!(pump.spawn(std::future::pending::<()>()).is_err(), "关闸后受理必拒");
        }
        assert_eq!(owner.rejected_spawns(), 3, "拒发必须逐条计入聚合计数");
        assert_eq!(owner.in_flight(), 2, "拒发不入账、已受理的在途不受影响");

        // ③ 放行在途：任务照常跑完（若被 abort，join 必 Err 而非 Ok）。
        for release_tx in releases {
            let _ = release_tx.send(());
        }
        for conn in conns {
            assert_eq!(conn.join().await, Ok(()), "关闸不得 abort 在途任务");
        }

        // ④ join 唤醒必晚于归零（udf FlightGuard 与结果落账同一 poll），零残留。
        assert_eq!(owner.in_flight(), 0);
    }

    /// ADR-0004 §2.6 A3：**排空是唯一「在途归零」保证**——`drain()` 返回 udf
    /// `ShutdownReport{ panicked, timed_out }`；`timed_out > 0` 走 error 级上报。
    ///
    /// 构造（确定性，不靠固定 spin 余量）：① panic 任务——先跑到 panic 再排空
    /// （否则 abort 抢先，载荷根本没产生）；② 不可让渡的 spin 任务——abort 只在
    /// 任务回到 Pending 后生效 ⇒ 排空必真超时。
    #[test]
    fn drain_reports_timeout_and_panics() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&captured);
        std::thread::spawn(move || {
            // `set_default` 是线程局部门面 + `block_on`：future 恒在调用线程 poll，
            // 捕获必定命中（多线程 runtime 上任务跨 worker 迁移会逃出捕获窗）。
            let _guard = tracing::subscriber::set_default(Capture(sink));
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let scope = ComponentScope::new("test-drain");

                // ① panic 任务：先跑到终局（载荷入账本集合面），再排空。
                let boom = scope.spawn(async { panic!("drain-boom") }).expect("spawn accepted");
                while !boom.is_finished() {
                    tokio::task::yield_now().await;
                }

                // ② 不可让渡的在途任务（poll 不让渡 → abort 落不了地 → 必超时）。
                //    `started` 闸：任务**真跑起来**后才排空——未启动就被 abort 的任务
                //    是「取消」而非「超时」（abort 落不了地的前提 = 它在跑）。
                let started = Arc::new(AtomicBool::new(false));
                let hold = Arc::new(AtomicBool::new(true));
                let (task_started, task_hold) = (Arc::clone(&started), Arc::clone(&hold));
                scope
                    .spawn(async move {
                        task_started.store(true, Ordering::SeqCst);
                        while task_hold.load(Ordering::Relaxed) {
                            std::hint::spin_loop();
                        }
                    })
                    .expect("spawn accepted");
                while !started.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }

                let report = scope.drain(Duration::from_millis(50)).await;
                assert!(report.timed_out > 0, "不可让渡的在途任务必须计入排空超时: {report:?}");
                assert!(
                    report.panicked.iter().any(|m| m.contains("drain-boom")),
                    "排空报告必须带 panic 载荷: {:?}",
                    report.panicked
                );

                // 放行 → 剩余任务收尾（超时退回 = abort 兜底，禁留活口）。
                hold.store(false, Ordering::Relaxed);
                for _ in 0..200 {
                    if scope.in_flight() == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(scope.in_flight(), 0, "超时后剩余任务必须收尾");
            });
        })
        .join()
        .expect("测试线程");

        let lines = captured.lock().unwrap_or_else(PoisonError::into_inner).join("\n");
        assert!(
            lines.contains("shutdown incomplete"),
            "排空超时必须 error 级上报（禁静默）: {lines:?}"
        );
        assert!(lines.contains("test-drain"), "报告必须带域标识: {lines:?}");
        assert!(lines.contains("background task panicked"), "panic 载荷必须上报: {lines:?}");
    }

    /// ADR-0004 §2.6 A4：**环破除锚**——`live_refs()` = 本账本强引用持有者数：
    /// 归 1 = 只有 stop 面持有（无自引用环）；> 1 = 存在克隆句柄。
    ///
    /// 反向锚：构造「任务持 owner 强引用」（ADR-0004 §2.2 Q4 的派 C 形态）⇒
    /// 读数 > 1；环破除（任务终局、克隆句柄释放）后归 1。
    #[tokio::test]
    async fn live_refs_detects_self_reference() {
        let scope = ComponentScope::new("test-live-refs");
        assert_eq!(scope.live_refs(), 1, "静止点读数 = 只有 stop 面持有（无环）");

        // 派 C 形态：克隆句柄住进本账本的任务体 = 任务强引用账本 owner。
        let holder = scope.clone();
        let handle = scope
            .spawn(async move {
                let _keep = holder;
                std::future::pending::<()>().await;
            })
            .expect("spawn accepted");
        assert!(
            scope.live_refs() > 1,
            "任务持 owner 强引用 ⇒ live_refs > 1（环存在）: {}",
            scope.live_refs()
        );

        // 环破除：任务终局 ⇒ 克隆句柄释放 ⇒ 读数归 1。
        handle.abort();
        for _ in 0..200 {
            if scope.in_flight() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(scope.in_flight(), 0, "被 abort 的任务必须终局");
        assert_eq!(scope.live_refs(), 1, "环破除 ⇒ live_refs 归 1（只剩 stop 面）");
    }

    /// bd 4a1zy 验收①（迁自旧 compat 持有件自测 · ADR-0004 B1' 删旧件）：排空
    /// **成功档** = abort 在途（不等跑完）+ 报告干净 + `in_flight` 归零 + 排空后
    /// 拒发。A2（关闸放行在途）/ A3（超时 + panic 档）之外的第三档不变量。
    #[tokio::test]
    async fn drain_aborts_and_zeroes_in_flight() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let scope = ComponentScope::new("test-drain-clean");
        let done = Arc::new(AtomicBool::new(false));
        let task_done = Arc::clone(&done);
        scope
            .spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                task_done.store(true, Ordering::SeqCst);
            })
            .expect("scope 新建即 accepting");
        assert_eq!(scope.in_flight(), 1, "spawn 后在途数必须可见");

        let report = scope.drain(Duration::from_secs(5)).await;
        assert_eq!(report.timed_out, 0, "可 abort 的在途任务应能等净");
        assert!(report.panicked.is_empty(), "无 panic 任务不应有 panic 清单");
        assert!(!done.load(Ordering::SeqCst), "停机走 abort：不得等 20ms 任务跑完");
        assert_eq!(scope.in_flight(), 0, "等净后 in_flight 归零");

        // 排空后闸已关：拒发必须回 Err 且留日志（不静默吞）。
        assert!(scope.spawn(async {}).is_err(), "停机后拒发新任务");
    }

    /// bd 4a1zy 裁决① 运行期路径（迁自旧 compat 持有件自测 · ADR-0004
    /// B1' 删旧件）：panic 载荷经下一次 spawn 的内置收割上报（error 带载荷 + 域标识）；
    /// panic 不传染账本（后续 spawn 照常受理）；panic 任务正常收尾零残留。
    /// 停机期路径已由 A3 `drain_reports_timeout_and_panics` 覆盖。
    #[test]
    fn spawn_reaps_and_reports_runtime_panic() {
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&captured);
        std::thread::spawn(move || {
            // `set_default` 是线程局部门面 + `block_on`：future 恒在调用线程 poll，
            // 捕获必定命中（多线程 runtime 上任务跨 worker 迁移会逃出捕获窗）。
            let _guard = tracing::subscriber::set_default(Capture(sink));
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let scope = ComponentScope::new("test-panic");
                let panicked =
                    scope.spawn(async { panic!("managed-scope boom") }).expect("spawn accepted");
                for _ in 0..200 {
                    if panicked.is_finished() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert!(panicked.is_finished(), "panic 任务必须终局（udf task_body 归一）");
                // 收割按 REAP_EVERY 摊薄（O29）→ 触发面要够一整轮才轮到收割。
                for _ in 0..crate::compat::REAP_EVERY {
                    scope.spawn(async {}).expect("spawn 照常受理（panic 不传染 scope）");
                }
                for _ in 0..200 {
                    if scope.in_flight() == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(scope.in_flight(), 0, "panic 任务必须正常收尾（零残留）");
            });
        })
        .join()
        .expect("测试线程");

        let lines = captured.lock().unwrap_or_else(PoisonError::into_inner).join("\n");
        assert!(lines.contains("background task panicked"), "运行期 panic 必须上报: {lines:?}");
        assert!(lines.contains("managed-scope boom"), "panic 载荷必须带上: {lines:?}");
        assert!(lines.contains("test-panic"), "报告必须带域标识: {lines:?}");
    }

    /// 事件捕获订阅器（只把日志文本收进 `Vec`；线程局部安装，不抢全局槽）——
    /// 口径同 `compat.rs` 测试面的同名件。
    struct Capture(Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Text(String);
            impl tracing::field::Visit for Text {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0.push_str(&format!("{}={value} ", field.name()));
                }

                fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
                    self.0.push_str(&format!("{}={value:?} ", field.name()));
                }
            }
            let mut text = Text(String::new());
            event.record(&mut text);
            self.0.lock().unwrap_or_else(PoisonError::into_inner).push(text.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }
}
