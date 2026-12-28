//! 装配层状态环（udf `runtime` / `compose` / `journal` 三族的生产消费点）。
//!
//! # 唯一路径
//!
//! 装配生命周期（注册 → 依赖序启动 → 运行 → 停机）只此一份实现：本模块的 reducer
//! 持相位机与账本，解释器（`fx`）持真插件调用；`crate::assembly::Framework` 的
//! `bring_up` / `shutdown` 经本模块驱动。旧 `lifecycle::bring_up` 已删（无第二份账本
//! / 第二份顺序逻辑）。
//!
//! # 三族接线
//!
//! | udf 基件 | 本层派生 | 消费点 |
//! |---|---|---|
//! | `skeleton::Reducer` + `skeleton::EffectWriter` | `LifecycleReducer`（相位迁移 + 效果派发）、`AuditReducer`（轨迹派生） | [`AssemblyLoop`] 的 store 排空环 |
//! | `skeleton_infra::runtime::SyncStore` | 同步排空至 idle 的状态环载体 | `Framework::bring_up` / `shutdown` |
//! | `skeleton_infra::compose::combine` | `AssemblyRoot`（父状态 = 生命周期分片 + 审计分片） | 同上（两分片同动作流） |
//! | `skeleton::JournalPort` + `skeleton_infra::journal::JsonlJournal` | 审计轨迹落盘（**用户显式配置才写**） | `FrameworkBuilder::with_journal` |
//!
//! # 状态词表（xray 语义只落本层；udf 侧零 xray 概念）
//!
//! - 装配相位 [`AssemblyPhase`]：`Empty → Registered → Starting → Running → Stopping →
//!   Stopped`（启动失败 → `Failed`）。
//! - 插件相位 [`Phase`]：`Pending → Init → Started → Stopped`。
//! - 动作 [`LifecycleAction`]：注册 / 启动 / 启动结果 / 停机 / 停机结果。
//! - 效果 [`AssemblyOp`]：`BringUp { name }`（逐插件带起）、`FinishStart`（批次收尾：登记 stop
//!   闭包）、`BeginStop`（协调器停机）。
//! - 轨迹 [`TrailEntry`]：落盘单位（serde 派生，JSON 对象）。
//!
//! # 顺序来源
//!
//! 依赖序**单一来源** = [`PluginRegistry::start_order`]（Kahn 拓扑排序）；缺依赖 / 成环
//! 在该处即 `Err`（`PluginError::MissingDep` / `CyclicDep`）——启动前 fail-visible。
//! 本模块不复制第二份排序实现。
//!
//! # 深度纪律
//!
//! 效果派发与结果回灌都**只在驱动层**发生：reducer 只产出效果（`EffectWriter` 视图），解释器
//! 只执行效果并把结果写入共享槽位，驱动层再把结果作为一次外部派发落账本 + 迁移相位。
//! 回灌链深度恒为 0（无同栈回灌），不随插件数增长（udf 回灌预算 64 的纪律）。

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use skeleton::{Effect, EffectId, EffectWriter, Fragment, JournalPort, Reducer, Store};
use skeleton_infra::{
    combine,
    compose::TreeRoot,
    journal::JournalError,
    runtime::{AdmissionOutcome, CloseReportOutcome, DispatchOutcome, SyncStore},
    shutdown::{ComponentOutcome, OutcomeKind, ShutdownCoordinator, ShutdownReport},
};

use crate::{
    context::PluginContext, error::PluginError, logging::LogFacade, plugin::Plugin,
    registry::PluginRegistry,
};

mod fx;

/// 装配相位（状态环顶层相位）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AssemblyPhase {
    /// 未注册任何插件。
    #[default]
    Empty,
    /// 已注册、待启动。
    Registered,
    /// 启动中（逐插件 init → start）。
    Starting,
    /// 全部插件已启动。
    Running,
    /// 停机中。
    Stopping,
    /// 全部插件已停机。
    Stopped,
    /// 启动失败（已启动者已回滚）。
    Failed,
}

/// 插件相位（单插件在装配生命周期中的位置）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// 已注册未启动。
    Pending,
    /// init 成功、start 未完成。
    Init,
    /// 已启动。
    Started,
    /// 已停机。
    Stopped,
    /// 结果缺失（本轮启动结果未覆盖到它：未参与 / 解释器未产出）。
    ///
    /// fail-closed：缺结果**不得**当成功（bd euw4o）。此相位同时表示「中断在它
    /// 之前的插件」与「它不是失败点」——失败点与原因在 `LifecycleSlice::failure`
    /// 与账本 `PluginFailed` 行里。
    Unknown,
}

/// 生命周期动作（纯数据；父动作的组成部分）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleAction {
    /// 注册一个插件（注册序）。
    Register {
        /// 插件名。
        name: String,
    },
    /// 请求启动（按依赖序）。
    Start,
    /// 启动结果（解释器产出；驱动层回灌）。
    StartOutcome {
        /// init 成功者（依赖序）。
        init_ok: Vec<String>,
        /// init+start 均成功者（依赖序）。
        started: Vec<String>,
        /// 首个失败者与原因（失败即中断余下）。
        failed: Option<(String, String)>,
    },
    /// 请求停机（逆启动序）。
    Stop,
    /// 停机结果（解释器产出；驱动层回灌）。
    StopOutcome {
        /// 已停机插件名（协调器报告序 = 逆启动序）。
        stopped: Vec<String>,
    },
}

/// 状态环父动作（compose 的路由面）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssemblyAction {
    /// 路由到两个子分片（生命周期 + 审计同流）。
    Lifecycle(LifecycleAction),
}

/// 效果（副作用描述；reducer 只描述，解释器执行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssemblyOp {
    /// 带起一个插件（init → start；按派发序执行，失败即中断余下）。
    BringUp {
        /// 插件名（依赖序）。
        name: String,
    },
    /// 批次收尾（全部带起成功后登记 stop 闭包，逆启动序）。
    FinishStart,
    /// 停机（协调器执行已登记的 stop 闭包，序 = 逆启动序）。
    BeginStop,
}

/// 轨迹行语义（明确区分尝试 / 已准入 / 完成 / 被拒 / 停放 / 失败）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrailPhase {
    /// 尝试行（尚未判定准入）。
    #[default]
    Attempt,
    /// 已通过相位门并准入（写前记录）。
    Admitted,
    /// 完成的转移 / 结果。
    Completed,
    /// 被相位门拒绝（状态未变）。
    Rejected,
    /// 因果后代被预算停放（未完成）。
    Deferred,
    /// 执行失败（效果或解释器）。
    Failed,
}

/// 审计轨迹条目（journal 落盘单位；JSON 对象）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrailEntry {
    /// 轨迹序号（单调递增）。
    pub seq: u64,
    /// 轨迹种类。
    pub kind: AuditKind,
    /// 行语义（写前/结果；旧快照缺省按 [`TrailPhase::Attempt`] 解读）。
    #[serde(default)]
    pub phase: TrailPhase,
    /// 关联插件名（无关联时缺省）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    /// 补充说明（失败原因等；无则缺省）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// 审计轨迹种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    /// 插件注册。
    Register,
    /// 启动请求。
    Start,
    /// 插件启动成功。
    PluginStarted,
    /// 插件启动失败。
    PluginFailed,
    /// 停机请求。
    Stop,
    /// 插件停机完成。
    PluginStopped,
}

/// 轨迹条目派生（驱动层预落盘与审计分片记账共用同一映射，单一来源）。
///
/// 口径：账本记的是**尝试**（含被拒的非法转移），相位记的是**实况**——两者分面，
/// 不互相覆盖。
fn entries_for(action: &LifecycleAction, base: u64) -> Vec<TrailEntry> {
    let mut out: Vec<TrailEntry> = Vec::new();
    let mut push =
        |kind: AuditKind, phase: TrailPhase, plugin: Option<String>, detail: Option<String>| {
            out.push(TrailEntry { seq: base + out.len() as u64, kind, phase, plugin, detail });
        };
    match action {
        LifecycleAction::Register { name } => {
            push(AuditKind::Register, TrailPhase::Attempt, Some(name.clone()), None);
        },
        LifecycleAction::Start => {
            push(AuditKind::Start, TrailPhase::Attempt, None, None);
        },
        LifecycleAction::StartOutcome { started, failed, .. } => {
            for name in started {
                push(AuditKind::PluginStarted, TrailPhase::Completed, Some(name.clone()), None);
            }
            if let Some((name, reason)) = failed {
                push(
                    AuditKind::PluginFailed,
                    TrailPhase::Failed,
                    Some(name.clone()),
                    Some(reason.clone()),
                );
            }
        },
        LifecycleAction::Stop => {
            push(AuditKind::Stop, TrailPhase::Attempt, None, None);
        },
        LifecycleAction::StopOutcome { stopped } => {
            for name in stopped {
                push(AuditKind::PluginStopped, TrailPhase::Completed, Some(name.clone()), None);
            }
        },
    }
    out
}

/// 动作的相位门（唯一来源：reducer 与驱动层写前判定共用）。
fn action_gate(action: &LifecycleAction) -> (&'static [AssemblyPhase], &'static str) {
    match action {
        LifecycleAction::Register { .. } => {
            (&[AssemblyPhase::Empty, AssemblyPhase::Registered], "register")
        },
        LifecycleAction::Start => (&[AssemblyPhase::Registered], "start"),
        LifecycleAction::StartOutcome { .. } => (&[AssemblyPhase::Starting], "start outcome"),
        LifecycleAction::Stop => (&[AssemblyPhase::Running], "stop"),
        LifecycleAction::StopOutcome { .. } => (&[AssemblyPhase::Stopping], "stop outcome"),
    }
}

/// 当前相位下的拒绝原因（`None` = 允许；不读写全局拒绝计数）。
fn gate_reason(phase: AssemblyPhase, action: &LifecycleAction) -> Option<String> {
    let (allowed, what) = action_gate(action);
    if allowed.contains(&phase) { None } else { Some(format!("{what} while phase {phase:?}")) }
}

/// 把动作行从 `Attempt` 归一为 `Admitted` / `Rejected`（驱动层 journal 与
/// 审计分片共用，保证两边逐字段一致）。
fn stamp_gate_phase(entries: &mut [TrailEntry], gate_rejection: Option<&str>) {
    for entry in entries {
        if entry.phase != TrailPhase::Attempt {
            continue;
        }
        match gate_rejection {
            Some(reason) => {
                entry.phase = TrailPhase::Rejected;
                if entry.detail.is_none() {
                    entry.detail = Some(reason.to_string());
                }
            },
            None => entry.phase = TrailPhase::Admitted,
        }
    }
}

/// 生命周期分片（compose 子片 A；装配相位 + 插件账本）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LifecycleSlice {
    /// 装配相位。
    pub phase: AssemblyPhase,
    /// 插件账本（注册序）。
    pub plugins: Vec<PluginEntry>,
    /// 依赖序计划名（[`Plan`] 的名序；可查面）。
    pub plan: Vec<String>,
    /// 已启动序（依赖序）。
    pub started: Vec<String>,
    /// 已停机序（协调器报告序 = 逆启动序）。
    pub stopped: Vec<String>,
    /// 失败说明（启动失败时）。
    pub failure: Option<String>,
    /// 最近一次被拒的非法转移说明（fail-visible 面）。
    pub rejected: Option<String>,
    /// 非法转移计数（单调；驱动层据此判「本次被拒」）。
    pub rejections: u64,
    /// 效果 id 计数器（udf 纪律：store 内 id 全局唯一，reducer 侧自持单调计数）。
    pub next_effect_id: u64,
}

/// 插件账本条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginEntry {
    /// 插件名。
    pub name: String,
    /// 插件相位。
    pub phase: Phase,
}

/// 审计分片（compose 子片 B；轨迹账本；journal 的快照面）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSlice {
    /// 轨迹条目（插入序 = 发生序）。
    pub entries: Vec<TrailEntry>,
}

/// 状态环根状态（compose 组合面：两个分片）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssemblyState {
    /// 生命周期分片。
    pub lifecycle: LifecycleSlice,
    /// 审计分片。
    pub audit: AuditSlice,
}

/// 依赖序计划（**单一顺序源** = [`PluginRegistry::start_order`]）。
///
/// 每个条目 = **实例键**（单实例时 = 插件名；同名多实例时 = 插件名 + 精确配置
/// 条目身份）+ 插件句柄。账本/效果/停机协调器全按实例键寻址（#746）。
///
/// 缺依赖 / 成环在计划产出处即 `Err`（`PluginError::MissingDep` / `CyclicDep`）——
/// 启动前 fail-visible，零生命周期调用。
#[derive(Clone)]
pub struct Plan {
    entries: Vec<(String, Arc<dyn Plugin>)>,
}

impl Plan {
    /// 依注册表的依赖序建计划（缺依赖 / 成环 → `Err`，启动前 fail-visible）。
    pub fn from_registry(registry: &PluginRegistry) -> Result<Self, PluginError> {
        let entries = registry
            .start_order_instances()?
            .into_iter()
            .map(|instance| (instance.key, instance.plugin))
            .collect();
        Ok(Self { entries })
    }

    /// 依赖序实例键列表。
    pub fn names(&self) -> Vec<String> {
        self.entries.iter().map(|(key, _)| key.clone()).collect()
    }

    /// 计划规模。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 计划为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 依实例键取插件句柄。
    pub fn plugin(&self, key: &str) -> Option<&Arc<dyn Plugin>> {
        self.entries.iter().find(|(entry_key, _)| entry_key == key).map(|(_, plugin)| plugin)
    }
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan").field("names", &self.names()).finish_non_exhaustive()
    }
}

/// ctx 工厂（逐实例取 ctx；失败即装配期 fail-visible）。入参 = 实例键 + 插件句柄；
/// 单实例路径实例键 = 插件名。
///
/// ctx 在解释器内**就地创建即用即弃**（不进账本、不跨线程）——故工厂只要求
/// `Send + Sync`（闭包体可共享），返回的 `PluginContext` 无需 `Send`。
pub type CtxFactory = Arc<
    dyn Fn(&str, &Arc<dyn Plugin>) -> Result<PluginContext, PluginError> + Send + Sync + 'static,
>;

/// 审计账本句柄（`JournalPort` 的装配层形态；`None` = 不写盘）。
pub type AssemblyJournal =
    Box<dyn JournalPort<TrailEntry, State = AuditSlice, Err = JournalError> + Send>;

/// 生命周期分片 reducer（纯函数：相位迁移 + 效果派发；禁 IO）。
struct LifecycleReducer {
    /// 依赖序计划（效果派发序）。
    plan: Arc<Plan>,
}

impl LifecycleReducer {
    /// 相位门：不在允许集内 → 记拒（相位不变）并返回 false。
    fn gate(next: &mut LifecycleSlice, allowed: &[AssemblyPhase], what: &str) -> bool {
        let phase = next.phase;
        if allowed.contains(&phase) {
            return true;
        }
        Self::reject(next, format!("{what} while phase {phase:?}"));
        false
    }

    /// 非法转移（记痕 + 计数；相位不变）。
    fn reject(next: &mut LifecycleSlice, reason: String) {
        next.rejected = Some(reason);
        next.rejections += 1;
    }
}

impl Reducer for LifecycleReducer {
    type Action = LifecycleAction;
    type Op = AssemblyOp;
    type State = LifecycleSlice;

    fn initial(&self) -> LifecycleSlice {
        LifecycleSlice { plan: self.plan.names(), ..LifecycleSlice::default() }
    }

    fn reduce(
        &self,
        state: &LifecycleSlice,
        action: LifecycleAction,
        out: &mut EffectWriter<LifecycleAction, AssemblyOp>,
    ) -> LifecycleSlice {
        let mut next = state.clone();
        let (allowed, what) = action_gate(&action);
        if !Self::gate(&mut next, allowed, what) {
            return next;
        }
        match action {
            LifecycleAction::Register { name } => {
                next.phase = AssemblyPhase::Registered;
                next.plugins.push(PluginEntry { name, phase: Phase::Pending });
            },
            LifecycleAction::Start => {
                next.phase = AssemblyPhase::Starting;
                for name in self.plan.names() {
                    let id = EffectId::new(next.next_effect_id);
                    next.next_effect_id += 1;
                    out.push(Effect::Run { id, op: AssemblyOp::BringUp { name } });
                }
                let id = EffectId::new(next.next_effect_id);
                next.next_effect_id += 1;
                out.push(Effect::Run { id, op: AssemblyOp::FinishStart });
            },
            LifecycleAction::StartOutcome { init_ok, started, failed } => {
                for name in &init_ok {
                    if let Some(entry) = next.plugins.iter_mut().find(|p| &p.name == name) {
                        entry.phase = Phase::Init;
                    }
                }
                for name in &started {
                    if let Some(entry) = next.plugins.iter_mut().find(|p| &p.name == name) {
                        entry.phase = Phase::Started;
                    }
                }
                // 结果没覆盖到的插件 → `Unknown`（fail-closed）。缺结果最典型的
                // 成因是解释器压根没产出 `StartOutcome`（`take()` 落空 ⇒ 空结果），
                // 那种情况下列表全空、相位若仍记 `Running` 就是静默降级（bd euw4o）。
                let mut unreported = Vec::new();
                for entry in &mut next.plugins {
                    if entry.phase == Phase::Pending {
                        entry.phase = Phase::Unknown;
                        unreported.push(entry.name.clone());
                    }
                }
                next.started = started;
                next.phase = if failed.is_some() || !unreported.is_empty() {
                    AssemblyPhase::Failed
                } else {
                    AssemblyPhase::Running
                };
                if let Some((_, reason)) = failed {
                    next.failure = Some(reason);
                } else if !unreported.is_empty() {
                    next.failure =
                        Some(format!("start outcome incomplete: no result for {unreported:?}"));
                }
            },
            LifecycleAction::Stop => {
                next.phase = AssemblyPhase::Stopping;
                let id = EffectId::new(next.next_effect_id);
                next.next_effect_id += 1;
                out.push(Effect::Run { id, op: AssemblyOp::BeginStop });
            },
            LifecycleAction::StopOutcome { stopped } => {
                for name in &stopped {
                    if let Some(entry) = next.plugins.iter_mut().find(|p| &p.name == name) {
                        entry.phase = Phase::Stopped;
                    }
                }
                next.stopped = stopped;
                next.phase = AssemblyPhase::Stopped;
            },
        }
        next
    }
}

/// 审计分片 reducer（纯函数：动作 → 轨迹条目）。
struct AuditReducer;

impl Reducer for AuditReducer {
    type Action = LifecycleAction;
    type Op = AssemblyOp;
    type State = AuditSlice;

    fn initial(&self) -> AuditSlice {
        AuditSlice::default()
    }

    fn reduce(
        &self,
        state: &AuditSlice,
        action: LifecycleAction,
        _out: &mut EffectWriter<LifecycleAction, AssemblyOp>,
    ) -> AuditSlice {
        let mut next = state.clone();
        next.entries.extend(entries_for(&action, state.entries.len() as u64));
        next
    }
}

/// 状态环根 reducer（compose 组合面：父状态 = 生命周期分片 + 审计分片）。
///
/// 两个子片吃**同一条**动作流：生命周期分片算相位与账本，审计分片派生轨迹——combine 的
/// 父子分片形态（`get` / `set` 镜头 + 动作路由），零 dyn 零装箱（分片自身）。
struct AssemblyRoot {
    lifecycle: Box<
        dyn Fragment<State = AssemblyState, Action = AssemblyAction, Op = AssemblyOp> + Send + Sync,
    >,
    audit: Box<
        dyn Fragment<State = AssemblyState, Action = AssemblyAction, Op = AssemblyOp> + Send + Sync,
    >,
    /// 生命周期分片初值（含依赖序计划名；父状态显式构造子切片初值——combine 纪律）。
    lifecycle_initial: LifecycleSlice,
}

impl AssemblyRoot {
    fn new(plan: Arc<Plan>) -> Self {
        // 生命周期分片：唯一派效果的子片 → lift 显式转发 Run / Cancel（Emit 由
        // combine 核心代上浮）。
        let lifecycle = TreeRoot::new(combine!(
            LifecycleReducer { plan: Arc::clone(&plan) },
            AssemblyState.lifecycle,
            wrap: AssemblyAction::Lifecycle,
            unwrap: |action: &AssemblyAction| match action {
                AssemblyAction::Lifecycle(inner) => Some(inner.clone()),
            },
            lift: |effect: Effect<LifecycleAction, AssemblyOp>,
                   out: &mut EffectWriter<AssemblyAction, AssemblyOp>| {
                match effect {
                    Effect::Run { id, op } => out.push(Effect::Run { id, op }),
                    Effect::Cancel { id } => out.push(Effect::Cancel { id }),
                    // `Effect` 是 non_exhaustive：未知变体在此丢弃（今日无其它变体）。
                    _ => {},
                }
            },
        ));
        // 审计分片：只记账不派效果（`reduce` 只写 `next.entries`，不 push）→
        // 省略 `lift` 会被上游的零效果闸拦（子件 `Op` 须为 `Infallible`，而
        // AuditReducer 的词表是 `AssemblyOp`）→ 走 `discard_effects` 臂：效果
        // 丢弃这一决定显式写在调用点（上游三档：lift / discard_effects / 零效果闸）。
        let audit = TreeRoot::new(combine!(
            AuditReducer,
            AssemblyState.audit,
            wrap: AssemblyAction::Lifecycle,
            unwrap: |action: &AssemblyAction| match action {
                AssemblyAction::Lifecycle(inner) => Some(inner.clone()),
            },
            discard_effects,
        ));
        Self {
            lifecycle: Box::new(lifecycle),
            audit: Box::new(audit),
            lifecycle_initial: LifecycleSlice { plan: plan.names(), ..LifecycleSlice::default() },
        }
    }
}

impl Reducer for AssemblyRoot {
    type Action = AssemblyAction;
    type Op = AssemblyOp;
    type State = AssemblyState;

    fn initial(&self) -> AssemblyState {
        AssemblyState { lifecycle: self.lifecycle_initial.clone(), audit: AuditSlice::default() }
    }

    fn reduce(
        &self,
        state: &AssemblyState,
        action: AssemblyAction,
        out: &mut EffectWriter<AssemblyAction, AssemblyOp>,
    ) -> AssemblyState {
        let gate_rejection = match &action {
            AssemblyAction::Lifecycle(inner) => gate_reason(state.lifecycle.phase, inner),
        };
        let after_lifecycle = self.lifecycle.reduce(state, action.clone(), out);
        let mut after_audit = self.audit.reduce(&after_lifecycle, action, out);
        let before_len = state.audit.entries.len();
        stamp_gate_phase(&mut after_audit.audit.entries[before_len..], gate_rejection.as_deref());
        after_audit
    }
}

/// 生命周期处理的归类结果（与 UDF [`DispatchOutcome`] 对齐；deferred/rejected 分立）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleOutcome {
    /// 转移已应用（根与全部因果后代完成）。
    Applied,
    /// 相位门拒绝（状态未变）。
    Rejected {
        /// 拒绝原因（含相位）。
        reason: String,
    },
    /// 因果后代被回灌预算停放：**不是**完成，恢复须显式 resume。
    Deferred {
        /// 留存的停放记录数。
        retained: u64,
    },
    /// 停放队列满：续接无法留存（与 [`Self::Deferred`] 分立）。
    CapacityRejected {
        /// 仍留存的记录数。
        retained: u64,
        /// 被拒收的记录数。
        rejected: u64,
    },
    /// reducer 转换因暂存超界整次被拒（无部分进展）。
    BudgetRejected {
        /// 被拒转换数。
        rejected: u64,
    },
    /// 准入队列已满（store 未闭门，但本次未入队）。
    AdmissionFull,
    /// store 停机闸已闭（本次未入队）。
    Closed,
    /// 解释器/效果失败（状态可能已部分提交，见失败消息）。
    Failed {
        /// 失败摘要。
        message: String,
    },
}

/// 一次生命周期命令的回执（调用方自己的命令身份 + 归类结果）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleReceipt {
    /// 线性化命令号（单调；串行化后序号序 = 事务顺序）。
    pub command_id: u64,
    /// 本命令首条审计轨迹序号（未准入 / 闭门时 `None`）。
    pub seq: Option<u64>,
    /// 归类结果（每调用方拿到自己的结果，不观全局计数）。
    pub outcome: LifecycleOutcome,
}

/// UDF 终局 → xray 归类（相位门拒绝优先于 reducer 的 Completed）。
fn outcome_from_dispatch(
    outcome: DispatchOutcome,
    gate_rejection: Option<String>,
) -> LifecycleOutcome {
    match outcome {
        DispatchOutcome::Completed => match gate_rejection {
            Some(reason) => LifecycleOutcome::Rejected { reason },
            None => LifecycleOutcome::Applied,
        },
        DispatchOutcome::Deferred { retained } => LifecycleOutcome::Deferred { retained },
        DispatchOutcome::CapacityRejected { retained, rejected } => {
            LifecycleOutcome::CapacityRejected { retained, rejected }
        },
        DispatchOutcome::BudgetRejected { rejected } => {
            LifecycleOutcome::BudgetRejected { rejected }
        },
        DispatchOutcome::Failed(failure) => LifecycleOutcome::Failed {
            message: format!(
                "lifecycle dispatch failed at {:?} (seq {}, committed={}): {}",
                failure.phase, failure.seq, failure.state_committed, failure.cause
            ),
        },
    }
}

/// 装配状态环（装配生命周期的**唯一路径**）。
///
/// - 载体 = `skeleton_infra::runtime::SyncStore`（同步排空至 idle）。
/// - 根 reducer = `AssemblyRoot`（combine 两分片）。
/// - 解释器 = `fx::LoopFx`（真插件调用 + 失败回滚 + 协调器停机）。
pub struct AssemblyLoop {
    store: SyncStore<AssemblyState, AssemblyAction, AssemblyOp>,
    journal: Mutex<Option<AssemblyJournal>>,
    /// 命令事务串行化门：快照 → 写前落盘 → UDF 准入/排空 → 回执归因整段互斥
    /// （锁序固定：dispatch_gate → journal → store 内部锁；回调执行期间不持
    /// store/journal 内部锁，也不在此门内做数据面工作）。
    dispatch_gate: Mutex<()>,
    /// 线性化命令号（仅在 gate 内取号）。
    command_counter: AtomicU64,
    /// 停机协调器（停机编排 + 启动结果未能回灌时的就地回滚，bd rznvx）。
    coordinator: Arc<ShutdownCoordinator>,
    /// 解释器产出的失败（原始 `PluginError`，保 source 链）。
    failure: Arc<Mutex<Option<PluginError>>>,
    /// 解释器产出的启动批次结果。
    outcome: Arc<Mutex<Option<fx::StartOutcome>>>,
    /// 解释器产出的停机报告。
    report: Arc<Mutex<Option<ShutdownReport>>>,
}

impl AssemblyLoop {
    /// 装配状态环。
    ///
    /// `plan` = 依赖序计划（[`Plan::from_registry`]，缺依赖 / 成环在产出处即 `Err`）；
    /// `ctx_factory` = 逐插件 ctx 工厂；`journal` = 审计账本（`None` = 不写盘）。
    pub fn new(
        plan: Plan,
        ctx_factory: CtxFactory,
        coordinator: Arc<ShutdownCoordinator>,
        journal: Option<AssemblyJournal>,
    ) -> Self {
        let plan = Arc::new(plan);
        let failure = Arc::new(Mutex::new(None));
        let outcome = Arc::new(Mutex::new(None));
        let report = Arc::new(Mutex::new(None));
        let reducer = AssemblyRoot::new(Arc::clone(&plan));
        let fx = fx::LoopFx::new(
            Arc::clone(&plan),
            ctx_factory,
            Arc::clone(&coordinator),
            Arc::clone(&failure),
            Arc::clone(&outcome),
            Arc::clone(&report),
        );
        Self {
            store: SyncStore::new(reducer, fx),
            journal: Mutex::new(journal),
            dispatch_gate: Mutex::new(()),
            command_counter: AtomicU64::new(0),
            coordinator,
            failure,
            outcome,
            report,
        }
    }

    /// 派发一个生命周期动作（**先落盘后 apply**；旧同步结果面）。
    ///
    /// - 落盘半边：轨迹条目先入账本（`Err` → **不 apply**，内存态不领先持久前缀）。
    /// - apply 半边：进 store 排空环（同步至 idle：效果已执行）。
    /// - 非法转移 → `Err`（相位不变；状态面记 `rejected` + 计数）。
    ///
    /// 串行化不变式：整段“读快照 → 判定相位门 → 写前落盘 → UDF 准入并取回执
    /// → 结果归因”在 `dispatch_gate` 内一次完成；并发调用方的轨迹序号
    /// 唯一且与 apply 序一致，回执只属于调用方自己的动作（绝不从全局拒绝计数
    /// 的差值推断）。日志行带 [`TrailPhase`] 标明写前/完成/被拒语义，append
    /// 失败发生在状态变更之前。
    pub fn dispatch(&self, action: LifecycleAction) -> Result<(), PluginError> {
        let receipt = self.dispatch_with_receipt(action)?;
        match receipt.outcome {
            LifecycleOutcome::Applied => Ok(()),
            LifecycleOutcome::Rejected { reason } => Err(PluginError::Other(reason.into())),
            LifecycleOutcome::Deferred { retained } => Err(PluginError::Other(
                format!("lifecycle dispatch deferred (retained {retained})").into(),
            )),
            LifecycleOutcome::CapacityRejected { retained, rejected } => Err(PluginError::Other(
                format!(
                    "lifecycle dispatch capacity rejected (retained {retained}, rejected {rejected})"
                )
                .into(),
            )),
            LifecycleOutcome::BudgetRejected { rejected } => Err(PluginError::Other(
                format!("lifecycle dispatch budget rejected (rejected {rejected})").into(),
            )),
            LifecycleOutcome::AdmissionFull => {
                Err(PluginError::Other("lifecycle dispatch rejected: queue full".into()))
            },
            LifecycleOutcome::Closed => {
                Err(PluginError::Other("lifecycle dispatch rejected: store closed".into()))
            },
            LifecycleOutcome::Failed { message } => {
                Err(PluginError::Other(message.into()))
            },
        }
    }

    /// 派发并返回调用方自己的回执（串行化事务 + UDF typed outcome）。
    ///
    /// `Err` 仅在写前落盘失败（状态未变更）时返回；准入/拒绝/停放/失败均以
    /// [`LifecycleOutcome`] 在 `Ok` 回执中显式区分。
    pub fn dispatch_with_receipt(
        &self,
        action: LifecycleAction,
    ) -> Result<LifecycleReceipt, PluginError> {
        let _gate = lock(&self.dispatch_gate);
        let command_id = self.command_counter.fetch_add(1, Ordering::SeqCst);
        if self.store.is_closed() {
            return Ok(LifecycleReceipt {
                command_id,
                seq: None,
                outcome: LifecycleOutcome::Closed,
            });
        }
        let before = self.store.snapshot();
        let gate_rejection = gate_reason(before.lifecycle.phase, &action);
        let mut entries = entries_for(&action, before.audit.entries.len() as u64);
        stamp_gate_phase(&mut entries, gate_rejection.as_deref());
        let seq = entries.first().map(|entry| entry.seq);
        // 写前落盘：append 失败直接返回 Err，状态一行都未变更。
        {
            let mut guard = lock(&self.journal);
            if let Some(journal) = guard.as_mut() {
                for entry in &entries {
                    journal.append(entry).map_err(|err| PluginError::Other(Box::new(err)))?;
                }
            }
        }
        let receipt = match self.store.dispatch_with_receipt(AssemblyAction::Lifecycle(action)) {
            Ok(receipt) => receipt,
            Err(AdmissionOutcome::Closed) => {
                return Ok(LifecycleReceipt { command_id, seq, outcome: LifecycleOutcome::Closed });
            },
            Err(AdmissionOutcome::Full) => {
                return Ok(LifecycleReceipt {
                    command_id,
                    seq,
                    outcome: LifecycleOutcome::AdmissionFull,
                });
            },
            Err(AdmissionOutcome::Accepted) => {
                return Ok(LifecycleReceipt {
                    command_id,
                    seq,
                    outcome: LifecycleOutcome::Failed {
                        message: "dispatch_with_receipt returned Accepted without a receipt".into(),
                    },
                });
            },
        };
        let udf_outcome = receipt.wait();
        Ok(LifecycleReceipt {
            command_id,
            seq,
            outcome: outcome_from_dispatch(udf_outcome, gate_rejection),
        })
    }

    /// 关闭准入并等待静止，返回 UDF 的诚实三态报告（`Drained` / `Reentrant` /
    /// `TimedOutStillRunning`）；超时/重入不声称终态。
    pub fn close_wait_with_report(&self, timeout: Duration) -> CloseReportOutcome {
        self.store.close_wait_with_report(timeout)
    }

    /// 关闭准入（best-effort drain；要终态证据用 [`Self::close_wait_with_report`]）。
    pub fn close(&self) {
        self.store.close();
    }

    /// 启动一批（注册 → 依赖序带起 → 结果回灌）。
    ///
    /// 结果回灌走驱动层（解释器只写共享槽位）：回灌链深度恒为 0。
    ///
    /// 失败语义：
    /// - 解释器报失败 → 由解释器自回滚，本层透传 `Err`；
    /// - 回灌本身失败（账本写盘 / 转移被拒）→ 相位停在 `Starting`，`stop()` 不会
    ///   受理，故**就地**执行协调器停机（bd rznvx：装配失败后不得残留运行中的组件）；
    /// - 结果缺失（`take()` 落空 / 覆盖不全）→ reducer 记 `Unknown` + `Failed`， 本层把它升级为
    ///   `Err`（fail-closed，bd euw4o）。
    pub fn start(&self, names: &[impl AsRef<str>]) -> Result<(), PluginError> {
        for name in names {
            self.dispatch(LifecycleAction::Register { name: name.as_ref().to_string() })?;
        }
        self.dispatch(LifecycleAction::Start)?;
        if self.phase() != AssemblyPhase::Starting {
            return Err(PluginError::Other(
                format!("start rejected while phase {:?}", self.phase()).into(),
            ));
        }
        // `None` = 解释器没产出结果（例如 `FinishStart` 未跑）⇒ 空结果，走
        // reducer 的 fail-closed 分支（全 `Unknown` → `Failed`），不得默认成功。
        let outcome = lock(&self.outcome).take().unwrap_or_default();
        let failed = outcome.failed.clone();
        if let Err(err) = self.dispatch(LifecycleAction::StartOutcome {
            init_ok: outcome.init_ok,
            started: outcome.started,
            failed,
        }) {
            self.abort_started(&err);
            return Err(err);
        }
        if let Some(err) = lock(&self.failure).take() {
            return Err(err);
        }
        if self.phase() != AssemblyPhase::Running {
            let reason = self
                .store
                .snapshot()
                .lifecycle
                .failure
                .clone()
                .unwrap_or_else(|| format!("start incomplete while phase {:?}", self.phase()));
            return Err(PluginError::Other(reason.into()));
        }
        Ok(())
    }

    /// 启动结果未能回灌时的就地回滚：协调器按逆启动序停掉已登记组件。
    ///
    /// 只对「已登记 stop 闭包」的组件有效——正常路径下 `FinishStart` 已把每个
    /// 启动成功的插件登记进协调器，回滚后协调器转入 Done，后续 `stop()` 直接
    /// 复用同一报告（不重复执行闭包）。
    fn abort_started(&self, cause: &PluginError) {
        let log = LogFacade::new("assembly", vec![]);
        log.error(format!("assembly start outcome not applied, stopping started plugins: {cause}"));
        let report = self.coordinator.shutdown();
        for component in &report.per_component {
            if !matches!(&component.kind, OutcomeKind::Stopped) {
                log.error(format!(
                    "assembly rollback: plugin {} not stopped cleanly: {:?}",
                    component.name, component.kind
                ));
            }
        }
    }

    /// 停机（协调器按逆启动序执行 stop 闭包）。
    pub fn stop(&self) -> ShutdownReport {
        if self.phase() != AssemblyPhase::Running {
            return ShutdownReport::default();
        }
        if let Err(err) = self.dispatch(LifecycleAction::Stop) {
            // 停机未被受理（相位拒 / 账本写盘失败）：插件没收到停机信号，
            // 必须外泄为**不干净**报告，不能报成「干净的空报告」。
            return unclean("assembly_stop", err);
        }
        let report = lock(&self.report).take().unwrap_or_default();
        let stopped: Vec<String> = report.per_component.iter().map(|c| c.name.clone()).collect();
        if let Err(err) = self.dispatch(LifecycleAction::StopOutcome { stopped }) {
            LogFacade::new("assembly", vec![])
                .error(format!("assembly stop outcome rejected: {err}"));
        }
        report
    }

    /// 账本冲刷（快照行；udf `persist_snapshot` 内部 flush + sync_all → 持久点）。
    pub fn persist_journal(&self) -> Result<(), PluginError> {
        let slice = self.store.snapshot().audit.clone();
        let mut guard = lock(&self.journal);
        if let Some(journal) = guard.as_mut() {
            journal.persist_snapshot(&slice).map_err(|err| PluginError::Other(Box::new(err)))?;
        }
        Ok(())
    }

    /// 装配相位（观察面）。
    pub fn phase(&self) -> AssemblyPhase {
        self.store.snapshot().lifecycle.phase
    }

    /// 根状态快照（生命周期分片 + 审计分片）。
    pub fn state(&self) -> Arc<AssemblyState> {
        self.store.snapshot()
    }

    /// 审计轨迹（插入序 = 发生序）。
    pub fn trail(&self) -> Vec<TrailEntry> {
        self.store.snapshot().audit.entries.clone()
    }

    /// 插件账本（注册序 + 相位）。
    pub fn plugins(&self) -> Vec<(String, Phase)> {
        self.store.snapshot().lifecycle.plugins.iter().map(|p| (p.name.clone(), p.phase)).collect()
    }
}

/// 启动产物（已启动链的句柄；停机入口 [`StartedPlugins::tear_down`]）。
pub struct StartedPlugins {
    loop_: AssemblyLoop,
}

/// 手写（`AssemblyLoop` 持 store/journal，不可 derive）：打印插件账本 + 相位，
/// 测试断言与错误路径可诊断（fail-visible 的可读半边）。
impl std::fmt::Debug for StartedPlugins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartedPlugins")
            .field("phase", &self.loop_.phase())
            .field("plugins", &self.loop_.plugins())
            .finish_non_exhaustive()
    }
}

impl StartedPlugins {
    /// 插件账本（注册序 + 相位；已启动者相位 = `Started`）。
    pub fn phases(&self) -> Vec<(String, Phase)> {
        self.loop_.plugins()
    }

    /// 审计轨迹（插入序 = 发生序）。
    pub fn trail(&self) -> Vec<TrailEntry> {
        self.loop_.trail()
    }

    /// 停机（协调器按逆启动序执行 stop 闭包；消费本句柄）。
    ///
    /// 账本快照失败（写盘/序列化）以 `journal_snapshot` 行并入报告——`is_clean()`
    /// 因此覆盖持久化面，不静默丢。
    pub fn tear_down(self) -> ShutdownReport {
        let mut report = self.loop_.stop();
        if let Err(err) = self.loop_.persist_journal() {
            LogFacade::new("assembly", vec![]).error(format!("journal snapshot failed: {err}"));
            report.per_component.push(ComponentOutcome {
                name: "journal_snapshot".into(),
                kind: OutcomeKind::Failed { reason: err.to_string() },
            });
        }
        report
    }
}

/// 未受理动作的不干净报告（`is_clean()==false` 外泄真因；原因经 error 日志留痕）。
fn unclean(name: &str, err: PluginError) -> ShutdownReport {
    LogFacade::new("assembly", vec![]).error(format!("{name}: {err}"));
    let mut report = ShutdownReport::default();
    report.per_component.push(ComponentOutcome {
        name: name.into(),
        kind: OutcomeKind::Failed { reason: err.to_string() },
    });
    report
}

/// 装配并带起（**唯一路径**；旧 `lifecycle::bring_up` 的替代面）。
///
/// 依赖序计划来自 [`Plan::from_registry`]（缺依赖 / 成环 → `Err`，启动前
/// fail-visible，零生命周期调用）。`ctx_factory` 逐插件取 ctx（装配期失败 →
/// 已启动者回滚 + `Err`）。
pub fn bring_up(
    registry: &PluginRegistry,
    ctx_factory: CtxFactory,
    coordinator: Arc<ShutdownCoordinator>,
) -> Result<StartedPlugins, PluginError> {
    bring_up_with_journal(registry, ctx_factory, coordinator, None)
}

/// 装配并带起（带审计账本；`None` = 不写盘）。
pub fn bring_up_with_journal(
    registry: &PluginRegistry,
    ctx_factory: CtxFactory,
    coordinator: Arc<ShutdownCoordinator>,
    journal: Option<AssemblyJournal>,
) -> Result<StartedPlugins, PluginError> {
    let plan = Plan::from_registry(registry)?;
    let names: Vec<String> =
        registry.instances().into_iter().map(|instance| instance.key).collect();
    let loop_ = AssemblyLoop::new(plan, ctx_factory, coordinator, journal);
    loop_.start(&names)?;
    Ok(StartedPlugins { loop_ })
}

/// 取锁：毒锁恢复继续（持锁点 panic 状态未变异不株连；与本仓其它模块同款）。
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use skeleton::{clock::SystemClock, config::MockEnv};
    // udf testing 族替身（D5 消费点，2026-10-31）：reducer 契约逐条断言面。
    use skeleton_infra::testing::{ExpectedEffect, Script, ScriptedRuntime, TestStore};

    use super::*;
    use crate::{
        error::LifecyclePhase,
        logging::LogFacade,
        plugin::{Lifecycle, PluginContract, PluginDep},
        scope::ArmScope,
    };

    static NO_DEPS: &[PluginDep] = &[];
    static DEP_B: &[PluginDep] = &[PluginDep { name: "B" }];
    static DEP_A: &[PluginDep] = &[PluginDep { name: "A" }];

    /// 事件观察器（插件名 + 事件）。
    #[derive(Clone, Default)]
    struct Probe(Arc<Mutex<Vec<String>>>);

    impl Probe {
        fn record(&self, event: &str) {
            lock(&self.0).push(event.to_string());
        }

        fn events(&self) -> Vec<String> {
            lock(&self.0).clone()
        }
    }

    /// 生命周期行为体（init / start / stop 记事件；start 可注失败）。
    struct Body {
        name: &'static str,
        probe: Probe,
        fail_start: bool,
    }

    impl Lifecycle for Body {
        fn init(&self, _ctx: &PluginContext) -> Result<(), PluginError> {
            self.probe.record(&format!("{}:init", self.name));
            Ok(())
        }

        fn start(&self, _ctx: &PluginContext) -> Result<(), PluginError> {
            self.probe.record(&format!("{}:start", self.name));
            if self.fail_start {
                return Err(PluginError::Other(format!("{} start refused", self.name).into()));
            }
            Ok(())
        }

        fn stop(&self) -> Result<(), PluginError> {
            self.probe.record(&format!("{}:stop", self.name));
            Ok(())
        }
    }

    struct FakePlugin {
        name: &'static str,
        deps: &'static [PluginDep],
        body: Body,
    }

    impl Plugin for FakePlugin {
        fn name(&self) -> &'static str {
            self.name
        }

        fn version(&self) -> &'static str {
            "0.0.0"
        }

        fn deps(&self) -> &'static [PluginDep] {
            self.deps
        }

        fn contract(&self) -> &PluginContract {
            static CONTRACT: PluginContract =
                PluginContract { clauses: &[], extra: &[], not_applicable: &[] };
            &CONTRACT
        }

        fn lifecycle(&self) -> &dyn Lifecycle {
            &self.body
        }

        fn build(&self, _ctx: &mut PluginContext) -> Result<(), PluginError> {
            Ok(())
        }
    }

    fn fake(name: &'static str, deps: &'static [PluginDep], probe: &Probe) -> Arc<dyn Plugin> {
        Arc::new(FakePlugin {
            name,
            deps,
            body: Body { name, probe: probe.clone(), fail_start: false },
        })
    }

    fn ctx_of(name: &'static str) -> PluginContext {
        PluginContext::new(
            name,
            ArmScope::new(),
            Arc::new(SystemClock),
            crate::context::derive_fingerprint(Some("127.0.0.1:10808")),
            Arc::new(MockEnv::new()),
            serde_json::json!({}),
            LogFacade::new(name, vec![]),
            Arc::new(crate::audit::AuditHandle::new(crate::audit::DEFAULT_AUDIT_RING_CAP)),
        )
    }

    fn ctx_factory() -> CtxFactory {
        Arc::new(|_key: &str, plugin: &Arc<dyn Plugin>| Ok(ctx_of(plugin.name())))
    }

    fn registry_of(plugins: Vec<Arc<dyn Plugin>>) -> PluginRegistry {
        let mut registry = PluginRegistry::new(16).expect("cap 16");
        for plugin in plugins {
            registry.register(plugin).expect("unique name");
        }
        registry
    }

    /// 用例①：注册序 ≠ 依赖序 → 启动序仍按依赖（顺序源 = 注册表拓扑序）。
    #[test]
    fn start_order_follows_dependencies_not_registration_order() {
        let probe = Probe::default();
        // 注册序 A(deps B), B —— 依赖序应为 B, A。
        let registry = registry_of(vec![fake("A", DEP_B, &probe), fake("B", NO_DEPS, &probe)]);
        let started = bring_up(&registry, ctx_factory(), Arc::new(ShutdownCoordinator::new()))
            .expect("bring up ok");
        assert_eq!(
            probe.events(),
            ["B:init", "B:start", "A:init", "A:start"],
            "init/start 按依赖序交替"
        );
        assert!(
            started.phases().iter().all(|(_, phase)| *phase == Phase::Started),
            "全部插件账本相位 = Started：{:?}",
            started.phases()
        );
    }

    /// 用例②：缺依赖 → 计划产出处即 `Err`（启动前 fail-visible，零生命周期调用）。
    #[test]
    fn missing_dependency_fails_before_any_lifecycle_call() {
        let probe = Probe::default();
        static DEP_MISSING: &[PluginDep] = &[PluginDep { name: "MISSING" }];
        let registry = registry_of(vec![fake("A", DEP_MISSING, &probe)]);
        let err = bring_up(&registry, ctx_factory(), Arc::new(ShutdownCoordinator::new()))
            .expect_err("缺依赖必须启动前报错");
        assert!(matches!(err, PluginError::MissingDep { .. }), "{err:?}");
        assert!(probe.events().is_empty(), "零生命周期调用");
    }

    /// 用例③：成环 → 计划产出处即 `Err`（启动前 fail-visible，零生命周期调用）。
    #[test]
    fn cyclic_dependency_fails_before_any_lifecycle_call() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", DEP_B, &probe), fake("B", DEP_A, &probe)]);
        let err = bring_up(&registry, ctx_factory(), Arc::new(ShutdownCoordinator::new()))
            .expect_err("成环必须启动前报错");
        assert!(matches!(err, PluginError::CyclicDep { .. }), "{err:?}");
        assert!(probe.events().is_empty(), "零生命周期调用");
    }

    /// 用例④：正常注册 → running → 停机（逆启动序 stop）。
    #[test]
    fn registration_running_shutdown_phases_transition() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe), fake("B", NO_DEPS, &probe)]);
        let started = bring_up(&registry, ctx_factory(), Arc::new(ShutdownCoordinator::new()))
            .expect("bring up ok");
        let report = started.tear_down();
        assert!(report.is_clean(), "健康链报告干净：{report:?}");
        assert_eq!(probe.events()[4..], ["B:stop", "A:stop"], "停机序 = 逆启动序");
    }

    /// 用例⑤：非法转移被拒（重复启动 → `Err`，相位不变）。
    #[test]
    fn illegal_transitions_are_rejected() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe)]);
        let plan = Plan::from_registry(&registry).expect("plan");
        let names: Vec<&'static str> = registry.iter().map(|p| p.name()).collect();
        let loop_ =
            AssemblyLoop::new(plan, ctx_factory(), Arc::new(ShutdownCoordinator::new()), None);
        loop_.start(&names).expect("start ok");
        let err = loop_.dispatch(LifecycleAction::Start).expect_err("重复启动必须被拒");
        assert!(err.to_string().contains("start while phase"), "{err}");
        assert_eq!(loop_.phase(), AssemblyPhase::Running, "被拒转移不改相位");
        let err = loop_
            .dispatch(LifecycleAction::Register { name: "B".into() })
            .expect_err("运行中注册必须被拒");
        assert!(err.to_string().contains("register while phase"), "{err}");
    }

    /// 用例⑥：启动失败 → `Err`（source 链保原始错误）+ 已启动者回滚。
    #[test]
    fn start_failure_rolls_back_started_plugins() {
        let probe = Probe::default();
        let failing = Arc::new(FakePlugin {
            name: "B",
            deps: NO_DEPS,
            body: Body { name: "B", probe: probe.clone(), fail_start: true },
        }) as Arc<dyn Plugin>;
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe), failing]);
        let err = bring_up(&registry, ctx_factory(), Arc::new(ShutdownCoordinator::new()))
            .expect_err("start 失败必须整链失败");
        let PluginError::Lifecycle { plugin, phase, source } = &err else {
            panic!("start 失败必须收敛 Lifecycle，实际 {err:?}");
        };
        assert_eq!(plugin, "B");
        assert_eq!(*phase, LifecyclePhase::Start);
        assert!(source.to_string().contains("B start refused"), "source 链保原始错误");
        assert_eq!(
            probe.events(),
            ["A:init", "A:start", "B:init", "B:start", "A:stop"],
            "回滚只及已 start 成功者"
        );
    }

    /// 用例⑦：journal 开启 → 写出可查的启动 / 停机轨迹（顺序稳定）。
    #[test]
    fn journal_records_ordered_start_and_stop_trail() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe), fake("B", NO_DEPS, &probe)]);
        let path = std::env::temp_dir()
            .join(format!("xray-frame-state-loop-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let journal =
            skeleton_infra::journal::JsonlJournal::<TrailEntry, AuditSlice>::create(&path)
                .expect("建账本");
        let started = bring_up_with_journal(
            &registry,
            ctx_factory(),
            Arc::new(ShutdownCoordinator::new()),
            Some(Box::new(journal)),
        )
        .expect("bring up ok");
        let report = started.tear_down();
        assert!(report.is_clean(), "健康链报告干净：{report:?}");

        let text = std::fs::read_to_string(&path).expect("读账本");
        let kinds: Vec<String> = text
            .lines()
            .filter(|line| line.contains("\"t\":\"a\""))
            .map(|line| {
                let value: serde_json::Value = serde_json::from_str(line).expect("行是 JSON");
                value["kind"].as_str().expect("kind 字段").to_string()
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "register",
                "register",
                "start",
                "plugin_started",
                "plugin_started",
                "stop",
                "plugin_stopped",
                "plugin_stopped",
            ],
            "轨迹顺序稳定：{text}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// 用例⑧：未配置账本 → 零写盘（内存轨迹仍记账）。
    #[test]
    fn no_journal_configured_writes_nothing() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe)]);
        let started = bring_up(&registry, ctx_factory(), Arc::new(ShutdownCoordinator::new()))
            .expect("bring up ok");
        assert_eq!(started.trail().len(), 3, "内存轨迹仍记账");
    }

    /// 用例⑨：失败原因进轨迹（可查）。
    #[test]
    fn failure_reason_reaches_the_trail() {
        let probe = Probe::default();
        let failing = Arc::new(FakePlugin {
            name: "B",
            deps: NO_DEPS,
            body: Body { name: "B", probe: probe.clone(), fail_start: true },
        }) as Arc<dyn Plugin>;
        let registry = registry_of(vec![failing]);
        let path = std::env::temp_dir()
            .join(format!("xray-frame-state-loop-fail-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let journal =
            skeleton_infra::journal::JsonlJournal::<TrailEntry, AuditSlice>::create(&path)
                .expect("建账本");
        let result = bring_up_with_journal(
            &registry,
            ctx_factory(),
            Arc::new(ShutdownCoordinator::new()),
            Some(Box::new(journal)),
        );
        assert!(result.is_err(), "启动失败必须报错");
        let text = std::fs::read_to_string(&path).expect("读账本");
        assert!(text.contains("plugin_failed"), "失败条目进账本：{text}");
        let _ = std::fs::remove_file(&path);
    }

    /// 用例⑩：停机在未运行相位 → 空报告（合法干净，零生命周期调用）。
    #[test]
    fn stop_before_running_returns_empty_report() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe)]);
        let plan = Plan::from_registry(&registry).expect("plan");
        let loop_ =
            AssemblyLoop::new(plan, ctx_factory(), Arc::new(ShutdownCoordinator::new()), None);
        let report = loop_.stop();
        assert!(report.is_clean(), "未启动链 = 空报告");
        assert!(probe.events().is_empty(), "零生命周期调用");
    }

    /// 用例⑪：审计分片快照可序列化（journal 快照面）。
    #[test]
    fn audit_slice_is_serializable() {
        let slice = AuditSlice {
            entries: vec![TrailEntry {
                seq: 0,
                kind: AuditKind::Start,
                phase: TrailPhase::Attempt,
                plugin: None,
                detail: None,
            }],
        };
        let text = serde_json::to_string(&slice).expect("序列化");
        let back: AuditSlice = serde_json::from_str(&text).expect("反序列化");
        assert_eq!(back, slice);
    }

    /// 用例⑫：轨迹序号单调（落盘与内存同序）。
    #[test]
    fn trail_sequence_is_monotonic() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe)]);
        let started = bring_up(&registry, ctx_factory(), Arc::new(ShutdownCoordinator::new()))
            .expect("bring up ok");
        let seqs: Vec<u64> = started.trail().iter().map(|e| e.seq).collect();
        assert_eq!(seqs, [0, 1, 2], "序号单调递增：{seqs:?}");
    }

    /// 用例⑬：账本异常必须外泄为**不干净**报告（不得报成干净的空报告）。
    ///
    /// 三个面：① `append` 失败 → 动作不 apply（内存态不领先持久前缀）；
    /// ② 启动成功后的 `Stop` 落盘失败 → 报告带 `assembly_stop` Failed 行；
    /// ③ 停机快照失败 → 报告带 `journal_snapshot` Failed 行。
    struct BrokenJournal {
        /// 第几次 append 起开始失败（0 = 首次即失败）。
        fail_append_at: usize,
        /// 快照写入是否失败。
        fail_snapshot: bool,
        appends: usize,
    }

    impl JournalPort<TrailEntry> for BrokenJournal {
        type Err = JournalError;
        type State = AuditSlice;

        fn append(&mut self, _action: &TrailEntry) -> Result<(), JournalError> {
            self.appends += 1;
            if self.appends > self.fail_append_at {
                return Err(JournalError::VersionMismatch { found: 0, expected: 1 });
            }
            Ok(())
        }

        /// 持久化位（udf `JournalPort::flush` 自 pin `f1f282f0` 起为**必实现**项：
        /// 无默认实现——默认 `Ok(())` 会让无持久化位的后端静默谎报持久）。
        /// 本替身无持久化位（只计数）⇒ 显式表态「进程内语义」：接受即已可见。
        fn flush(&mut self) -> Result<(), JournalError> {
            Ok(())
        }

        fn persist_snapshot(&mut self, _state: &AuditSlice) -> Result<(), JournalError> {
            if self.fail_snapshot {
                return Err(JournalError::VersionMismatch { found: 0, expected: 1 });
            }
            Ok(())
        }

        fn restore(&self) -> Result<skeleton::Restore<TrailEntry, AuditSlice>, JournalError> {
            Ok(skeleton::Restore::Empty)
        }
    }

    /// 单插件链（账本按给定替身装配）。
    fn one_plugin_loop(probe: &Probe, journal: BrokenJournal) -> AssemblyLoop {
        let registry = registry_of(vec![fake("A", NO_DEPS, probe)]);
        AssemblyLoop::new(
            Plan::from_registry(&registry).expect("plan"),
            ctx_factory(),
            Arc::new(ShutdownCoordinator::new()),
            Some(Box::new(journal)),
        )
    }

    #[test]
    fn journal_write_failure_is_never_silently_clean() {
        // ① 首条落盘即失败 → 启动失败 + 零状态推进。
        let probe = Probe::default();
        let loop_ = one_plugin_loop(
            &probe,
            BrokenJournal { fail_append_at: 0, fail_snapshot: false, appends: 0 },
        );
        let err = loop_.start(&["A"]).expect_err("账本写盘失败必须启动即失败");
        assert!(err.to_string().contains("version mismatch"), "{err}");
        assert_eq!(loop_.phase(), AssemblyPhase::Empty, "不 apply 即零状态推进");
        assert!(probe.events().is_empty(), "零生命周期调用");

        // ② 启动 ok（3 条落盘），停机落盘失败 → 不干净报告 + 相位不动。
        let probe = Probe::default();
        let loop_ = one_plugin_loop(
            &probe,
            BrokenJournal { fail_append_at: 3, fail_snapshot: false, appends: 0 },
        );
        loop_.start(&["A"]).expect("start ok");
        assert_eq!(loop_.phase(), AssemblyPhase::Running);
        let report = loop_.stop();
        assert!(!report.is_clean(), "停机未被受理必须不干净：{report:?}");
        assert_eq!(report.per_component[0].name, "assembly_stop");
        assert_eq!(loop_.phase(), AssemblyPhase::Running, "停机未被受理 → 相位不动");
    }

    /// 用例⑬-b（bd rznvx）：`StartOutcome` 落盘失败 → 已启动插件必须被就地停掉。
    ///
    /// 修前：相位停在 `Starting`（`stop()` 不受理）且无人调协调器 ⇒ 插件残留
    /// 运行（进程不退出即泄漏，退出则与别的清理路径竞态）。
    #[test]
    fn start_outcome_journal_failure_stops_started_plugins() {
        let probe = Probe::default();
        // append 序：1=Register 2=Start 3=StartOutcome ⇒ 第 3 条起失败。
        let loop_ = one_plugin_loop(
            &probe,
            BrokenJournal { fail_append_at: 2, fail_snapshot: false, appends: 0 },
        );
        let err = loop_.start(&["A"]).expect_err("结果回灌失败必须启动即失败");
        assert!(err.to_string().contains("version mismatch"), "{err}");
        assert_eq!(loop_.phase(), AssemblyPhase::Starting, "未 apply 即相位不动");
        let events = probe.events();
        assert!(events.contains(&"A:start".to_string()), "A 确实启动过：{events:?}");
        assert!(events.contains(&"A:stop".to_string()), "已启动插件必须被停：{events:?}");
    }

    /// 用例⑭：停机快照失败并入报告（`is_clean()` 覆盖持久化面）。
    #[test]
    fn journal_snapshot_failure_taints_report() {
        let probe = Probe::default();
        let started = crate::state_loop::bring_up_with_journal(
            &registry_of(vec![fake("A", NO_DEPS, &probe)]),
            ctx_factory(),
            Arc::new(ShutdownCoordinator::new()),
            Some(Box::new(BrokenJournal {
                fail_append_at: usize::MAX,
                fail_snapshot: true,
                appends: 0,
            })),
        )
        .expect("bring up ok");
        let report = started.tear_down();
        assert!(!report.is_clean(), "快照失败必须不干净：{report:?}");
        assert!(
            report.per_component.iter().any(|c| c.name == "journal_snapshot"),
            "快照失败行必须在报告里：{report:?}"
        );
    }

    // =========================================================================
    // udf testing 族替身消费点（D5，2026-10-31）：状态环 reducer 契约的逐动作/
    // 逐效果断言面，脱离 LoopFx 解释器独立成立。TestStore=效果回收断言
    // （CollectRuntime 只回收不解释）；ScriptedRuntime=脚本化回灌，确定性复现
    // 驱动协议「效果出 → 解释器回灌 → 相位迁移」。替身来自 udf 基件（§3.5.2
    // 白拿），语义不复制。
    // =========================================================================

    /// 用例⑮：TestStore 钉启动效果契约——依赖序 `BringUp × N` + `FinishStart`
    /// 收尾、效果 id 从 0 单调；效果未解释前相位停在 Starting。
    #[test]
    fn test_store_pins_start_effect_contract() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe), fake("B", DEP_A, &probe)]);
        let plan = Arc::new(Plan::from_registry(&registry).expect("plan"));
        let mut store = TestStore::new(AssemblyRoot::new(plan));

        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Register { name: "A".into() }));
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Register { name: "B".into() }));
        assert_eq!(store.state().lifecycle.phase, AssemblyPhase::Registered);

        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Start));
        // 逐条效果断言：依赖序 + id 单调（ExpectedEffect 全比对）。
        store.receive(ExpectedEffect::Run {
            id: Some(EffectId::new(0)),
            op: AssemblyOp::BringUp { name: "A".into() },
        });
        store.receive(ExpectedEffect::Run {
            id: Some(EffectId::new(1)),
            op: AssemblyOp::BringUp { name: "B".into() },
        });
        store.receive(ExpectedEffect::Run {
            id: Some(EffectId::new(2)),
            op: AssemblyOp::FinishStart,
        });
        // CollectRuntime 只回收不解释 → 相位停在 Starting（执行是解释器职责）。
        assert_eq!(store.state().lifecycle.phase, AssemblyPhase::Starting);
    }

    /// 用例⑯：TestStore 钉结果回灌 + 停机效果 + 审计轨迹派生——驱动层回灌
    /// （`AssemblyLoop::start` 所派的同款结果动作）后相位 Running；`Stop` 恰发
    /// 一条 `BeginStop`（id 跨动作连续）；审计分片对同动作流逐条记账。
    #[test]
    fn test_store_pins_outcome_stop_and_audit_trail() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe), fake("B", DEP_A, &probe)]);
        let plan = Arc::new(Plan::from_registry(&registry).expect("plan"));
        let mut store = TestStore::new(AssemblyRoot::new(plan));

        for name in ["A", "B"] {
            store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Register {
                name: name.into(),
            }));
        }
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Start));
        for (id, op) in [
            (0, AssemblyOp::BringUp { name: "A".into() }),
            (1, AssemblyOp::BringUp { name: "B".into() }),
            (2, AssemblyOp::FinishStart),
        ] {
            store.receive(ExpectedEffect::Run { id: Some(EffectId::new(id)), op });
        }
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::StartOutcome {
            init_ok: vec!["A".into(), "B".into()],
            started: vec!["A".into(), "B".into()],
            failed: None,
        }));
        assert_eq!(store.state().lifecycle.phase, AssemblyPhase::Running);
        assert_eq!(store.state().lifecycle.started, ["A", "B"]);
        assert_eq!(
            store.state().lifecycle.plugins,
            [
                PluginEntry { name: "A".into(), phase: Phase::Started },
                PluginEntry { name: "B".into(), phase: Phase::Started },
            ]
        );

        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Stop));
        store
            .receive(ExpectedEffect::Run { id: Some(EffectId::new(3)), op: AssemblyOp::BeginStop });
        assert_eq!(store.state().lifecycle.phase, AssemblyPhase::Stopping);
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::StopOutcome {
            stopped: vec!["B".into(), "A".into()],
        }));
        assert_eq!(store.state().lifecycle.phase, AssemblyPhase::Stopped);

        // 审计分片轨迹（kind+plugin 序完全确定；seq 单调由分片内 base+len 保证）。
        let trail: Vec<_> =
            store.state().audit.entries.iter().map(|e| (e.kind, e.plugin.clone())).collect();
        assert_eq!(
            trail,
            [
                (AuditKind::Register, Some("A".to_string())),
                (AuditKind::Register, Some("B".to_string())),
                (AuditKind::Start, None),
                (AuditKind::PluginStarted, Some("A".to_string())),
                (AuditKind::PluginStarted, Some("B".to_string())),
                (AuditKind::Stop, None),
                (AuditKind::PluginStopped, Some("B".to_string())),
                (AuditKind::PluginStopped, Some("A".to_string())),
            ]
        );
    }

    /// 用例⑯-b（bd euw4o）：结果缺失 → 插件记 `Unknown`、装配相位 `Failed`。
    ///
    /// 修前：解释器没产出结果时 `take().unwrap_or_default()` 给出空结果，reducer
    /// 见 `failed == None` 就记 `Running` ⇒ 聚合视图显示「全部成功」，停机/回滚
    /// 决策据此误判（静默降级家族 c0p71/k2tq1/trssj）。
    #[test]
    fn missing_start_outcome_is_fail_closed() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe), fake("B", DEP_A, &probe)]);
        let plan = Arc::new(Plan::from_registry(&registry).expect("plan"));
        let mut store = TestStore::new(AssemblyRoot::new(plan));

        for name in ["A", "B"] {
            store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Register {
                name: name.into(),
            }));
        }
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Start));
        for (id, op) in [
            (0, AssemblyOp::BringUp { name: "A".into() }),
            (1, AssemblyOp::BringUp { name: "B".into() }),
            (2, AssemblyOp::FinishStart),
        ] {
            store.receive(ExpectedEffect::Run { id: Some(EffectId::new(id)), op });
        }
        // 空结果 = 解释器没产出（`take()` 落空）。
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::StartOutcome {
            init_ok: Vec::new(),
            started: Vec::new(),
            failed: None,
        }));

        let lifecycle = &store.state().lifecycle;
        assert_eq!(lifecycle.phase, AssemblyPhase::Failed, "缺结果不得记 Running");
        assert!(
            lifecycle.plugins.iter().all(|p| p.phase == Phase::Unknown),
            "缺结果的插件记 Unknown：{:?}",
            lifecycle.plugins
        );
        assert!(
            lifecycle.failure.as_deref().expect("reason").contains("incomplete"),
            "缺结果必须有可读原因：{:?}",
            lifecycle.failure
        );
    }

    /// 用例⑰：TestStore 钉相位门负例——非法转移记痕 + 计数、相位不变、零效果
    /// （拒绝路径不泄效果：后续合法 Start 的效果序若混入泄效果即在此破）。
    #[test]
    fn test_store_pins_phase_gate_rejections() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe)]);
        let plan = Arc::new(Plan::from_registry(&registry).expect("plan"));
        let mut store = TestStore::new(AssemblyRoot::new(plan));

        // Empty 相位：Start / Stop 均拒（计数单调、相位不变）。
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Start));
        assert_eq!(store.state().lifecycle.phase, AssemblyPhase::Empty);
        assert_eq!(store.state().lifecycle.rejections, 1);
        assert!(store.state().lifecycle.rejected.as_deref().expect("reason").contains("start"));
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Stop));
        assert_eq!(store.state().lifecycle.rejections, 2);

        // Registered 相位：StartOutcome 拒（仅 Starting 受理）。
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Register { name: "A".into() }));
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::StartOutcome {
            init_ok: vec!["A".into()],
            started: vec!["A".into()],
            failed: None,
        }));
        assert_eq!(store.state().lifecycle.phase, AssemblyPhase::Registered);
        assert_eq!(store.state().lifecycle.rejections, 3);
        assert!(store.state().lifecycle.rejected.as_deref().expect("reason").contains("outcome"));

        // 拒绝路径零效果：合法 Start 只出 BringUp + FinishStart 两条（id 从 0 起）。
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Start));
        store.receive(ExpectedEffect::Run {
            id: Some(EffectId::new(0)),
            op: AssemblyOp::BringUp { name: "A".into() },
        });
        store.receive(ExpectedEffect::Run {
            id: Some(EffectId::new(1)),
            op: AssemblyOp::FinishStart,
        });
    }

    /// 用例⑱：ScriptedRuntime 脚本化回灌——效果出（Start 契约）→ 脚本回灌驱动层
    /// 同款结果动作 → 相位 Running + 账本/审计推进。驱动协议的确定性复现，
    /// 零真实插件（真解释路径由 LoopFx 全环用例覆盖）。
    #[tokio::test]
    async fn scripted_runtime_pins_outcome_feedback_round_trip() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe), fake("B", DEP_A, &probe)]);
        let plan = Arc::new(Plan::from_registry(&registry).expect("plan"));
        let scope = Arc::new(skeleton_infra::fx::FxScope::new());
        let mut scripted = ScriptedRuntime::<AssemblyAction, AssemblyOp>::new(Arc::clone(&scope));
        scripted.feed([Script::Emit(AssemblyAction::Lifecycle(LifecycleAction::StartOutcome {
            init_ok: vec!["A".into(), "B".into()],
            started: vec!["A".into(), "B".into()],
            failed: None,
        }))]);
        let store = SyncStore::new(AssemblyRoot::new(plan), scripted);

        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Register { name: "A".into() }));
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Register { name: "B".into() }));
        store.dispatch(AssemblyAction::Lifecycle(LifecycleAction::Start));
        // 脚本任务在 FxScope 内回灌；在飞清零即回灌链折叠完毕。
        while scope.in_flight() > 0 {
            tokio::task::yield_now().await;
        }
        let state = store.snapshot();
        assert_eq!(state.lifecycle.phase, AssemblyPhase::Running, "脚本回灌推进相位");
        assert_eq!(state.lifecycle.started, ["A", "B"]);
        assert!(state.audit.entries.iter().any(|e| e.kind == AuditKind::PluginStarted));
        // 收尾净空（fx::expect_body_idle 同款锚）。
        let _ = scope.shutdown().await;
    }

    // =========================================================================
    // GH #5 / 6gs4z：完整 dispatch 事务串行化 + 每调用方回执 + 诚实 close 报告
    // =========================================================================

    /// 内存账本替身：记录 append 顺序（append 在 gate 内调用 ⇒ 记录序 = apply 序）。
    struct RecordingJournal {
        entries: Arc<Mutex<Vec<TrailEntry>>>,
    }

    impl JournalPort<TrailEntry> for RecordingJournal {
        type Err = JournalError;
        type State = AuditSlice;

        fn append(&mut self, action: &TrailEntry) -> Result<(), JournalError> {
            lock(&self.entries).push(action.clone());
            Ok(())
        }

        fn flush(&mut self) -> Result<(), JournalError> {
            Ok(())
        }

        fn persist_snapshot(&mut self, _state: &AuditSlice) -> Result<(), JournalError> {
            Ok(())
        }

        fn restore(&self) -> Result<skeleton::Restore<TrailEntry, AuditSlice>, JournalError> {
            Ok(skeleton::Restore::Empty)
        }
    }

    struct CloseProbePlugin {
        name: &'static str,
        slot: Arc<Mutex<Option<Arc<AssemblyLoop>>>>,
        probe: Probe,
    }

    impl Lifecycle for CloseProbePlugin {
        fn init(&self, _ctx: &PluginContext) -> Result<(), PluginError> {
            let outcome = {
                let guard = lock(&self.slot);
                guard.as_ref().map(|loop_| loop_.close_wait_with_report(Duration::from_millis(20)))
            };
            self.probe.record(&format!("close:{outcome:?}"));
            Ok(())
        }

        fn start(&self, _ctx: &PluginContext) -> Result<(), PluginError> {
            Ok(())
        }

        fn stop(&self) -> Result<(), PluginError> {
            Ok(())
        }
    }

    impl Plugin for CloseProbePlugin {
        fn name(&self) -> &'static str {
            self.name
        }

        fn version(&self) -> &'static str {
            "0.0.0"
        }

        fn deps(&self) -> &'static [PluginDep] {
            NO_DEPS
        }

        fn contract(&self) -> &PluginContract {
            static CONTRACT: PluginContract =
                PluginContract { clauses: &[], extra: &[], not_applicable: &[] };
            &CONTRACT
        }

        fn lifecycle(&self) -> &dyn Lifecycle {
            self
        }

        fn build(&self, _ctx: &mut PluginContext) -> Result<(), PluginError> {
            Ok(())
        }
    }

    struct BlockingPlugin {
        entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        probe: Probe,
    }

    impl Lifecycle for BlockingPlugin {
        fn init(&self, _ctx: &PluginContext) -> Result<(), PluginError> {
            self.probe.record("enter");
            if let Some(tx) = lock(&self.entered).take() {
                let _ = tx.send(());
            }
            let _ = lock(&self.release).recv();
            self.probe.record("exit");
            Ok(())
        }

        fn start(&self, _ctx: &PluginContext) -> Result<(), PluginError> {
            Ok(())
        }

        fn stop(&self) -> Result<(), PluginError> {
            Ok(())
        }
    }

    impl Plugin for BlockingPlugin {
        fn name(&self) -> &'static str {
            "A"
        }

        fn version(&self) -> &'static str {
            "0.0.0"
        }

        fn deps(&self) -> &'static [PluginDep] {
            NO_DEPS
        }

        fn contract(&self) -> &PluginContract {
            static CONTRACT: PluginContract =
                PluginContract { clauses: &[], extra: &[], not_applicable: &[] };
            &CONTRACT
        }

        fn lifecycle(&self) -> &dyn Lifecycle {
            self
        }

        fn build(&self, _ctx: &mut PluginContext) -> Result<(), PluginError> {
            Ok(())
        }
    }

    /// 归类映射：Completed/Deferred/CapacityRejected/BudgetRejected/Failed/Rejected
    /// 全部可区分（deferred 不是成功、容量拒收不是 deferred）。
    #[test]
    fn lifecycle_outcomes_are_distinct() {
        let failure = skeleton_infra::runtime::DispatchFailure {
            seq: 7,
            phase: skeleton_infra::runtime::DispatchPhase::Reducing,
            state_committed: false,
            cause: "boom",
        };
        assert_eq!(
            outcome_from_dispatch(DispatchOutcome::Completed, None),
            LifecycleOutcome::Applied
        );
        assert_eq!(
            outcome_from_dispatch(DispatchOutcome::Deferred { retained: 2 }, None),
            LifecycleOutcome::Deferred { retained: 2 }
        );
        assert_eq!(
            outcome_from_dispatch(
                DispatchOutcome::CapacityRejected { retained: 1, rejected: 3 },
                None
            ),
            LifecycleOutcome::CapacityRejected { retained: 1, rejected: 3 }
        );
        assert_eq!(
            outcome_from_dispatch(DispatchOutcome::BudgetRejected { rejected: 4 }, None),
            LifecycleOutcome::BudgetRejected { rejected: 4 }
        );
        assert!(matches!(
            outcome_from_dispatch(DispatchOutcome::Failed(failure), None),
            LifecycleOutcome::Failed { .. }
        ));
        assert_eq!(
            outcome_from_dispatch(
                DispatchOutcome::Completed,
                Some("start while phase Empty".to_string())
            ),
            LifecycleOutcome::Rejected { reason: "start while phase Empty".to_string() }
        );
        assert_ne!(
            LifecycleOutcome::Deferred { retained: 1 },
            LifecycleOutcome::CapacityRejected { retained: 1, rejected: 1 }
        );
    }

    /// barrier 并发：两调用方各自拿到自己的回执；轨迹序号唯一、顺序 = apply 序；
    /// journal 行与内存审计逐字段一致且动作行标 `Admitted`。
    #[test]
    fn concurrent_dispatch_receipts_and_journal_sequences_are_owned_and_ordered() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe), fake("B", NO_DEPS, &probe)]);
        let plan = Plan::from_registry(&registry).expect("plan");
        let entries = Arc::new(Mutex::new(Vec::new()));
        let loop_ = Arc::new(AssemblyLoop::new(
            plan,
            ctx_factory(),
            Arc::new(ShutdownCoordinator::new()),
            Some(Box::new(RecordingJournal { entries: Arc::clone(&entries) })),
        ));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = ["A", "B"]
            .into_iter()
            .map(|name| {
                let loop_ = Arc::clone(&loop_);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let receipt = loop_
                        .dispatch_with_receipt(LifecycleAction::Register { name: name.to_string() })
                        .expect("append ok");
                    (name.to_string(), receipt)
                })
            })
            .collect();
        let mut results: Vec<(String, LifecycleReceipt)> =
            handles.into_iter().map(|h| h.join().expect("thread join")).collect();
        results.sort_by_key(|(_, receipt)| receipt.command_id);
        assert_eq!(
            results.iter().map(|(_, r)| r.command_id).collect::<Vec<_>>(),
            vec![0, 1],
            "命令号唯一单调"
        );
        assert_eq!(results[0].1.outcome, LifecycleOutcome::Applied);
        assert_eq!(results[1].1.outcome, LifecycleOutcome::Applied);
        let seqs: Vec<u64> = results.iter().map(|(_, r)| r.seq.expect("seq")).collect();
        assert_eq!(seqs, vec![0, 1], "轨迹序号唯一且与命令序一致");
        let journal = lock(&entries).clone();
        let audit = loop_.trail();
        assert_eq!(journal, audit, "journal 行与内存审计一致（journal = apply 序）");
        assert!(journal.iter().all(|e| e.phase == TrailPhase::Admitted), "{journal:?}");
        for (name, receipt) in &results {
            let seq = receipt.seq.expect("seq");
            let row =
                journal.iter().find(|entry| entry.seq == seq).expect("本调用方序号指向自己的行");
            assert_eq!(row.plugin.as_deref(), Some(name.as_str()), "回执只归属自己的动作");
        }
        let state_names: Vec<String> = loop_.plugins().into_iter().map(|(name, _)| name).collect();
        let journal_names: Vec<String> =
            journal.iter().map(|entry| entry.plugin.clone().expect("plugin name")).collect();
        assert_eq!(journal_names, state_names, "journal 序 = 状态 apply 序");
    }

    /// barrier 并发：Start 与 Stop 同时派发（Registered 相位）——Start 拿 Applied，
    /// Stop 拿自己的 Rejected（不得误归因到别人），相位按 Start 推进。
    #[test]
    fn concurrent_dispatch_attributes_rejection_to_own_caller() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe)]);
        let plan = Plan::from_registry(&registry).expect("plan");
        let loop_ = Arc::new(AssemblyLoop::new(
            plan,
            ctx_factory(),
            Arc::new(ShutdownCoordinator::new()),
            None,
        ));
        loop_
            .dispatch_with_receipt(LifecycleAction::Register { name: "A".into() })
            .expect("register ok");
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let start = {
            let loop_ = Arc::clone(&loop_);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                loop_.dispatch_with_receipt(LifecycleAction::Start).expect("start call")
            })
        };
        let stop = {
            let loop_ = Arc::clone(&loop_);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                loop_.dispatch_with_receipt(LifecycleAction::Stop).expect("stop call")
            })
        };
        let start_receipt = start.join().expect("start join");
        let stop_receipt = stop.join().expect("stop join");
        assert_eq!(start_receipt.outcome, LifecycleOutcome::Applied, "Start 必被受理");
        match stop_receipt.outcome {
            LifecycleOutcome::Rejected { ref reason } => {
                assert!(reason.contains("stop while phase"), "拒绝原因归本动作: {reason}")
            },
            other => panic!("Stop 必须拿自己的 Rejected 回执: {other:?}"),
        }
        assert_eq!(loop_.phase(), AssemblyPhase::Starting, "Start 推进、Stop 不改相位");
    }

    /// 重复并发随机化：3 线程反复并发 Register（允许相位），轨迹序号始终唯一有序。
    #[test]
    fn repeated_concurrent_register_sequences_stay_unique_and_ordered() {
        for iteration in 0..20 {
            let probe = Probe::default();
            let registry = registry_of(vec![
                fake("A", NO_DEPS, &probe),
                fake("B", NO_DEPS, &probe),
                fake("C", NO_DEPS, &probe),
            ]);
            let plan = Plan::from_registry(&registry).expect("plan");
            let entries = Arc::new(Mutex::new(Vec::new()));
            let loop_ = Arc::new(AssemblyLoop::new(
                plan,
                ctx_factory(),
                Arc::new(ShutdownCoordinator::new()),
                Some(Box::new(RecordingJournal { entries: Arc::clone(&entries) })),
            ));
            let barrier = Arc::new(std::sync::Barrier::new(3));
            let handles: Vec<_> = ["A", "B", "C"]
                .into_iter()
                .map(|name| {
                    let loop_ = Arc::clone(&loop_);
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        loop_
                            .dispatch_with_receipt(LifecycleAction::Register {
                                name: name.to_string(),
                            })
                            .expect("append ok")
                    })
                })
                .collect();
            let mut receipts: Vec<LifecycleReceipt> =
                handles.into_iter().map(|h| h.join().expect("join")).collect();
            receipts.sort_by_key(|r| r.command_id);
            assert_eq!(
                receipts.iter().map(|r| r.command_id).collect::<Vec<_>>(),
                vec![0, 1, 2],
                "iter {iteration}: command ids"
            );
            assert!(receipts.iter().all(|r| r.outcome == LifecycleOutcome::Applied));
            let seqs: Vec<u64> = receipts.iter().map(|r| r.seq.expect("seq")).collect();
            assert_eq!(seqs, vec![0, 1, 2], "iter {iteration}: seq unique/ordered");
            let journal = lock(&entries).clone();
            assert_eq!(journal.len(), 3, "iter {iteration}");
            assert_eq!(
                journal.iter().map(|e| e.seq).collect::<Vec<_>>(),
                vec![0, 1, 2],
                "iter {iteration}: journal seq"
            );
        }
    }

    /// append 失败（多行动作的第 2 行失败）：状态完全不变，失败行之后不再写。
    #[test]
    fn append_failure_mid_action_does_not_mutate_state() {
        let probe = Probe::default();
        let loop_ = one_plugin_loop(
            &probe,
            BrokenJournal { fail_append_at: 0, fail_snapshot: false, appends: 0 },
        );
        let err = loop_
            .dispatch_with_receipt(LifecycleAction::Register { name: "A".into() })
            .expect_err("append 失败必须显式报错");
        assert!(err.to_string().contains("version mismatch"), "{err}");
        assert_eq!(loop_.phase(), AssemblyPhase::Empty, "写盘失败不 apply");
        assert!(loop_.trail().is_empty(), "审计分片不得推进");
        assert!(loop_.plugins().is_empty(), "插件账本不得推进");
    }

    /// close 报告三态之一：空闲 store → Drained（携带终态报告）。
    #[test]
    fn close_wait_reports_drained_on_idle_loop() {
        let probe = Probe::default();
        let registry = registry_of(vec![fake("A", NO_DEPS, &probe)]);
        let loop_ = AssemblyLoop::new(
            Plan::from_registry(&registry).expect("plan"),
            ctx_factory(),
            Arc::new(ShutdownCoordinator::new()),
            None,
        );
        let outcome = loop_.close_wait_with_report(Duration::from_millis(100));
        assert!(matches!(outcome, CloseReportOutcome::Drained(_)), "{outcome:?}");
        let receipt = loop_
            .dispatch_with_receipt(LifecycleAction::Register { name: "A".into() })
            .expect("dispatch call");
        assert_eq!(receipt.outcome, LifecycleOutcome::Closed, "闭门后显式 Closed");
    }

    /// close 报告三态之二：在排空帧回调内调用 → Reentrant（准入已关、不声称终态）。
    #[test]
    fn close_wait_reports_reentrant_from_drain_callback() {
        let probe = Probe::default();
        let slot: Arc<Mutex<Option<Arc<AssemblyLoop>>>> = Arc::new(Mutex::new(None));
        let plugin =
            Arc::new(CloseProbePlugin { name: "A", slot: Arc::clone(&slot), probe: probe.clone() });
        let registry = registry_of(vec![plugin]);
        let loop_ = Arc::new(AssemblyLoop::new(
            Plan::from_registry(&registry).expect("plan"),
            ctx_factory(),
            Arc::new(ShutdownCoordinator::new()),
            None,
        ));
        *lock(&slot) = Some(Arc::clone(&loop_));
        let err = loop_.start(&["A"]).expect_err("闭门后结果回灌被拒");
        assert!(err.to_string().contains("closed"), "{err}");
        let events = probe.events();
        assert!(
            events.iter().any(|event| event.contains("Reentrant")),
            "回调内 close_wait 必须报 Reentrant: {events:?}"
        );
    }

    /// close 报告三态之三：排空在飞时超时 → TimedOutStillRunning，结束后再等 → Drained。
    #[test]
    fn close_wait_reports_timed_out_still_running_then_drained() {
        let probe = Probe::default();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let plugin = Arc::new(BlockingPlugin {
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(release_rx),
            probe: probe.clone(),
        });
        let registry = registry_of(vec![plugin]);
        let loop_ = Arc::new(AssemblyLoop::new(
            Plan::from_registry(&registry).expect("plan"),
            ctx_factory(),
            Arc::new(ShutdownCoordinator::new()),
            None,
        ));
        let worker = {
            let loop_ = Arc::clone(&loop_);
            std::thread::spawn(move || loop_.start(&["A"]))
        };
        entered_rx.recv_timeout(Duration::from_secs(5)).expect("plugin entered callback");
        let timed_out = loop_.close_wait_with_report(Duration::from_millis(50));
        assert!(matches!(timed_out, CloseReportOutcome::TimedOutStillRunning), "{timed_out:?}");
        release_tx.send(()).expect("release callback");
        let start_result = worker.join().expect("worker join");
        assert!(start_result.is_err(), "闭门后 StartOutcome 回灌必须被拒");
        let drained = loop_.close_wait_with_report(Duration::from_secs(5));
        assert!(matches!(drained, CloseReportOutcome::Drained(_)), "{drained:?}");
    }
}
