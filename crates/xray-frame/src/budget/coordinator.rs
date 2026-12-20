//! 进程级 MemoryCoordinator：每 Instance 身份化预留账本（GH #597 addendum 剩余项）。
//!
//! 与 [`crate::budget::plan::MemoryPlan`] / [`crate::budget::inflight`] 的进程级预算
//! 配套：每个 Instance 在启动预算门登记一份
//! [`crate::budget::coordinator::InstanceMemoryLimits`]（连接软阈值 + listener 数量 +
//! 每 listener 握手/已建立连接上限），由本协调器按全部活跃预留聚合派生进程级连接
//! 软阈值与握手预算；close/rollback 只摘本代 generation，陈旧 close 不能释放新代
//! 或另一实例的预留。

use std::{
    collections::BTreeMap,
    sync::{LazyLock, Mutex, MutexGuard},
};

use super::{HANDSHAKE_INFLIGHT_MAX, HANDSHAKE_TASK_EST_BYTES};

/// 单个 Instance 的规范化内存预留（由 `xray-core::memory_budget` 启动门产出）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstanceMemoryLimits {
    /// 本 Instance 连接软阈值（`BudgetReport::max_conns`，桥 `ConnSlot` 诊断面）。
    pub conn_soft_limit: usize,
    /// 本 Instance 监听 listener 数（`ports.len()` 总和）。
    pub listener_count: usize,
    /// 每 listener 在飞握手闸上限（显式传给 listener 构造，不读可变全局）。
    pub handshake_limit_per_listener: usize,
    /// 每 listener 已建立连接闸上限（同上；与握手闸分离）。
    pub established_limit_per_listener: usize,
    /// 本 Instance 规范化承诺字节（`BudgetReport::projected`：fixed/endpoint/socket/
    /// 协议窗/UDP 会话常驻等全部硬账之和）。
    pub committed_bytes: usize,
}

impl InstanceMemoryLimits {
    /// 归一化：上限夹到 ≥1（0 闸 = 全拒服务不可用），与旧 setter 口径一致。
    #[must_use]
    pub fn normalized(self) -> Self {
        Self {
            conn_soft_limit: self.conn_soft_limit.max(1),
            listener_count: self.listener_count,
            handshake_limit_per_listener: self
                .handshake_limit_per_listener
                .clamp(1, HANDSHAKE_INFLIGHT_MAX),
            established_limit_per_listener: self.established_limit_per_listener.max(1),
            committed_bytes: self.committed_bytes,
        }
    }

    /// 本 Instance 预留的握手预算 permit 总数（listeners × 每 listener 上限）。
    #[must_use]
    pub fn handshake_budget_permits(&self) -> usize {
        self.listener_count.saturating_mul(self.handshake_limit_per_listener)
    }

    /// 本 Instance 预留的已建立连接 permit 总数。
    #[must_use]
    pub fn established_budget_permits(&self) -> usize {
        self.listener_count.saturating_mul(self.established_limit_per_listener)
    }
}

/// 进程协调器聚合快照（全部活跃 Instance 预留的派生结果）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryCoordinatorSnapshot {
    /// 活跃预留数。
    pub reservations: usize,
    /// 进程连接软阈值（各活跃 Instance 软阈值之和）。
    pub conn_soft_limit: usize,
    /// 进程 listener 总数。
    pub listener_count: usize,
    /// 进程握手预算 permit 总数（Σ listeners × 每 listener 上限）。
    pub handshake_budget_permits: usize,
    /// 进程握手预算字节（permits × `HANDSHAKE_TASK_EST_BYTES`）。
    pub handshake_budget_bytes: usize,
    /// 进程已建立连接预算 permit 总数。
    pub established_budget_permits: usize,
    /// 全部活跃 Instance 规范化承诺字节之和。
    pub committed_bytes: usize,
}

/// 单个 Instance 的预留观测快照：本实例 limits + 当前进程聚合。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstanceMemorySnapshot {
    pub generation: u64,
    pub limits: InstanceMemoryLimits,
    pub aggregate: MemoryCoordinatorSnapshot,
}

#[derive(Debug)]
struct State {
    next_generation: u64,
    reservations: BTreeMap<u64, InstanceMemoryLimits>,
}

static COORDINATOR: LazyLock<Mutex<State>> =
    LazyLock::new(|| Mutex::new(State { next_generation: 1, reservations: BTreeMap::new() }));

fn state() -> MutexGuard<'static, State> {
    COORDINATOR.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn aggregate_of(state: &State) -> MemoryCoordinatorSnapshot {
    let mut snap = MemoryCoordinatorSnapshot {
        reservations: state.reservations.len(),
        ..MemoryCoordinatorSnapshot::default()
    };
    for limits in state.reservations.values() {
        snap.conn_soft_limit = snap.conn_soft_limit.saturating_add(limits.conn_soft_limit);
        snap.listener_count = snap.listener_count.saturating_add(limits.listener_count);
        snap.handshake_budget_permits =
            snap.handshake_budget_permits.saturating_add(limits.handshake_budget_permits());
        snap.established_budget_permits =
            snap.established_budget_permits.saturating_add(limits.established_budget_permits());
        snap.committed_bytes = snap.committed_bytes.saturating_add(limits.committed_bytes);
    }
    snap.handshake_budget_bytes =
        snap.handshake_budget_permits.saturating_mul(HANDSHAKE_TASK_EST_BYTES);
    snap
}

/// 依赖本实例预留的身份化句柄；`close`/Drop 只摘本代 generation（幂等）。
#[derive(Debug)]
pub struct InstanceMemoryReservation {
    generation: u64,
    limits: InstanceMemoryLimits,
    active: bool,
}

impl InstanceMemoryReservation {
    /// 本预留代际（单调递增，同配置重载也换代）。
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 本实例的规范化 limits。
    #[must_use]
    pub fn limits(&self) -> InstanceMemoryLimits {
        self.limits
    }

    /// 本实例 limits + 当前进程聚合快照。
    #[must_use]
    pub fn snapshot(&self) -> InstanceMemorySnapshot {
        let state = state();
        InstanceMemorySnapshot {
            generation: self.generation,
            limits: self.limits,
            aggregate: aggregate_of(&state),
        }
    }

    /// 关闭本代预留（幂等；陈旧 close 因 generation 不匹配是 no-op）。
    pub fn close(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut state = state();
        state.reservations.remove(&self.generation);
    }
}

impl Drop for InstanceMemoryReservation {
    fn drop(&mut self) {
        self.close();
    }
}

/// 登记一个 Instance 的内存预留（启动预算门调用）。
#[must_use]
pub fn reserve_instance_memory(limits: InstanceMemoryLimits) -> InstanceMemoryReservation {
    let limits = limits.normalized();
    let mut state = state();
    let generation = state.next_generation;
    state.next_generation = state.next_generation.wrapping_add(1);
    state.reservations.insert(generation, limits);
    InstanceMemoryReservation { generation, limits, active: true }
}

/// 当前全部活跃预留的聚合快照。
#[must_use]
pub fn aggregate_snapshot() -> MemoryCoordinatorSnapshot {
    aggregate_of(&state())
}

/// 进程连接软阈值（活跃预留之和）；无活跃预留 = `None` ⇒ 调用方回落旧静态口径。
#[must_use]
pub fn aggregate_conn_soft_limit() -> Option<usize> {
    let state = state();
    if state.reservations.is_empty() {
        None
    } else {
        Some(aggregate_of(&state).conn_soft_limit.max(1))
    }
}
