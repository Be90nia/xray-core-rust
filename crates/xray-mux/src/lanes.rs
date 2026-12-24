//! 单 carrier 写端之上的控制/数据车道闸门（GH #140）。
//!
//! 一条 carrier 的全部会话共用一个写端。旧实现让所有写入者排在同一把互斥锁的
//! FIFO 队列上：数据洪峰时控制帧（New 探测、元数据 Keep、End）排在一串数据帧
//! 之后，控制面时延随并发会话数线性放大。本模块把「谁下一个写」从互斥锁里拆
//! 出来单独仲裁：控制车道优先，控制连续放行满 [`CONTROL_BURST`] 帧后必须让一帧
//! 数据（控制洪峰不得饿死数据面）。
//!
//! 同会话顺序不归闸门管：每个会话的上行/下行泵写完一帧（等到落盘回执）才产生
//! 下一帧，因此闸门只重排**不同会话之间**的帧，同会话的 New → 数据 → End 不会
//! 越过彼此。

use std::{collections::VecDeque, sync::Arc, time::Duration};

use parking_lot::Mutex;
#[cfg(test)]
use skeleton::clock::Clock;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tracing::{debug, error, warn};
use xray_buf::{io::Writer, multi::MultiBuffer};
use xray_frame::scope::{ComponentScope, ScopeRef};

use crate::scheduler::{
    Carrier, CarrierShutdownReport, CarrierStats, SessionKey, WriterJoinOutcome,
};
#[cfg(test)]
use crate::scheduler::{EnqueueReceipt, SubmitError};

/// 连续放行控制帧的上限：满额后让出一帧数据。
pub(crate) const CONTROL_BURST: u32 = 8;

/// 停机排空档的在途写截止（ADR-0004 `drain(timeout)` 同形）：超时即升级
/// 取消档（`abort_now`），保证停机链有界。
pub(crate) const CARRIER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// 一帧的调度车道。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
    /// 控制面：New（开帧先于同会话数据）、仅元数据的 Keep、End。
    Control,
    /// 数据面：携带载荷的 Keep。
    Data,
}

/// 车道闸门 + carrier writer 调度器（同一 carrier 的全部会话共享一份）。
///
/// 停机三档（ADR-0004，词随 `xray_frame::scope`）：[`Self::close_gate`] 关准入
/// （拒新帧/排队帧，在途自然写完）→ [`Self::close_and_drain`] 排空（关准入 +
/// 限时 join，超时升级取消档）；[`Self::abort_now`] / [`Self::close_and_abort`]
/// 为取消档（强制停机）。旧 `acquire`/`GateTicket` 保留为车道仲裁单元测试与纯
/// 仲裁语义；生产写路径（[`crate::writer::SharedWriter`]）走 `enqueue` 进入单
/// writer 任务。
#[derive(Clone)]
pub(crate) struct LaneGate {
    inner: Arc<LaneGateInner>,
}

struct LaneGateInner {
    arbiter: Mutex<GateState>,
    carrier: Arc<Carrier>,
    /// carrier 任务账本（持有强引用保活；writer 任务经 `scope_ref` 入账）。
    scope: ComponentScope,
    scope_ref: ScopeRef,
}

impl Default for LaneGate {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LaneGateInner {
    fn drop(&mut self) {
        self.carrier.abort_now();
    }
}

#[derive(Default)]
struct GateState {
    held: bool,
    /// 连续放行的控制帧数（数据帧放行即清零）。
    burst: u32,
    control: VecDeque<oneshot::Sender<GateTicket>>,
    data: VecDeque<oneshot::Sender<GateTicket>>,
}

/// 车道租约。drop 即归还车道，并立即按车道优先级放行下一个等待者。
pub(crate) struct GateTicket(Option<Arc<LaneGateInner>>);

impl LaneGate {
    /// 新建一条 carrier 的闸门 + 调度器（含独立 carrier 任务账本）。
    pub(crate) fn new() -> Self {
        let scope = ComponentScope::new("xray_frame::mux:carrier-writer");
        let scope_ref = scope.downgrade();
        Self {
            inner: Arc::new(LaneGateInner {
                arbiter: Mutex::new(GateState::default()),
                carrier: Arc::new(Carrier::default()),
                scope,
                scope_ref,
            }),
        }
    }

    /// 注入时钟构造（测试面：MockClock 冻结时间线做确定性指标断言）。
    #[cfg(test)]
    pub(crate) fn with_clock(clock: Arc<dyn Clock>) -> Self {
        let scope = ComponentScope::new("xray_frame::mux:carrier-writer");
        let scope_ref = scope.downgrade();
        Self {
            inner: Arc::new(LaneGateInner {
                arbiter: Mutex::new(GateState::default()),
                carrier: Arc::new(Carrier::with_clock(clock)),
                scope,
                scope_ref,
            }),
        }
    }

    /// 把完整编码帧提交给 carrier 的唯一 writer 任务（有界预算 + 背压）。
    /// 调度键 = [`SessionKey`]（wire id + 注册身份，GH #140 残余 3）。
    /// 调度器单测入口（直接驱动 Carrier 排队/预算语义）；生产写路径走
    /// [`Self::write_frame`] 的空闲直写 + 有界排队回退。
    #[cfg(test)]
    pub(crate) async fn enqueue(
        &self,
        slot: &Arc<AsyncMutex<Option<Box<dyn Writer>>>>,
        key: SessionKey,
        lane: Lane,
        mb: MultiBuffer,
    ) -> Result<EnqueueReceipt, SubmitError> {
        self.inner.carrier.enqueue(slot, &self.inner.scope_ref, key, lane, mb).await
    }

    /// 提交完整帧并等待本地写完成：空闲直写快路径，争用/背压回落调度队列。
    pub(crate) async fn write_frame(
        &self,
        slot: &Arc<AsyncMutex<Option<Box<dyn Writer>>>>,
        key: SessionKey,
        lane: Lane,
        mb: MultiBuffer,
    ) -> Result<(), String> {
        self.inner.carrier.write_frame(slot, &self.inner.scope_ref, key, lane, mb).await
    }

    /// 带外中止（同步，不触碰 writer 槽）：停止准入、取消在途写、拒绝排队帧。
    pub(crate) fn abort_now(&self) {
        self.inner.carrier.abort_now();
    }

    /// 关准入（ADR-0004 关闸档，词随 `xray_frame::scope` 的 `close_gate`）：
    /// 停止接纳新帧、拒绝排队帧，在途帧自然写完。
    pub(crate) fn close_gate(&self) {
        self.inner.carrier.close_admission();
    }

    /// 排空（ADR-0004 drain 档，`drain(timeout)` 同形）：先走 [`Self::close_gate`]
    /// 关准入，再限时等 writer 任务写完在途并收束；超时升级取消档（abort_now）。
    /// 停机报告（join 结果）落日志后返回。生产停机链传 [`CARRIER_DRAIN_TIMEOUT`]。
    pub(crate) async fn close_and_drain(&self, drain_timeout: Duration) -> CarrierShutdownReport {
        self.close_gate();
        let report = CarrierShutdownReport {
            join: self.inner.carrier.drain_writer_task(drain_timeout).await,
        };
        match &report.join {
            WriterJoinOutcome::Finished | WriterJoinOutcome::NotStarted => {
                debug!(join = ?report.join, "mux carrier writer task drained");
            },
            WriterJoinOutcome::Cancelled => {
                debug!(join = ?report.join, "mux carrier writer task cancelled on drain");
            },
            WriterJoinOutcome::TimedOut => {
                warn!(
                    join = ?report.join,
                    timeout_secs = CARRIER_DRAIN_TIMEOUT.as_secs(),
                    "mux carrier writer drain deadline passed, escalated to abort"
                );
            },
            WriterJoinOutcome::Panicked(msg) => {
                error!(join = ?report.join, msg, "mux carrier writer task panicked");
            },
        }
        self.inner.scope.reap();
        report
    }

    /// 中止并显式 join writer 任务（取消档直连收束面）；返回停机报告。生产取消
    /// 档 = `close()` 的 abort_now + done 分支 drain join；本面供测试直连验证
    /// join 结果归一。
    #[cfg(test)]
    pub(crate) async fn close_and_abort(&self) -> CarrierShutdownReport {
        self.inner.carrier.abort_now();
        let join = self.inner.carrier.join_writer_task().await;
        self.inner.scope.reap();
        CarrierShutdownReport { join }
    }

    /// 等待 writer 任务退出（测试/停机编排用）。
    #[allow(dead_code, reason = "停机编排/测试面等待 writer 任务退出")]
    pub(crate) async fn wait_task_done(&self) {
        self.inner.carrier.wait_task_done().await;
    }

    /// 当前排队帧数（不含在途）。
    #[allow(dead_code, reason = "调度观测口：测试与指标面读取排队帧数")]
    pub(crate) fn pending_frames(&self) -> usize {
        self.inner.carrier.pending_frames()
    }

    /// carrier 调度观测快照。
    #[allow(dead_code, reason = "调度观测口：测试与指标面读取 Carrier 统计")]
    pub(crate) fn stats(&self) -> CarrierStats {
        self.inner.carrier.stats()
    }

    /// 申请车道；控制车道可越过排队中的数据帧。
    #[allow(dead_code, reason = "旧车道仲裁单元测试仍消费 acquire/GateTicket 语义")]
    pub(crate) async fn acquire(&self, lane: Lane) -> GateTicket {
        loop {
            let inner = Arc::clone(&self.inner);
            let pending = {
                let mut state = inner.arbiter.lock();
                if !state.held {
                    state.held = true;
                    state.charge(lane);
                    drop(state);
                    return GateTicket(Some(inner));
                }
                let (tx, rx) = oneshot::channel();
                match lane {
                    Lane::Control => state.control.push_back(tx),
                    Lane::Data => state.data.push_back(tx),
                }
                rx
            };
            // 排队期间 future 被丢弃 ⇒ 接收端随它一起 drop，归还路径的 send 失败
            // 即跳过该等待者。Err 只在闸门本体消失时出现（重试一次即可）。
            if let Ok(ticket) = pending.await {
                return ticket;
            }
        }
    }

    /// 排队中的等待者数（测试断言用）。
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        let state = self.inner.arbiter.lock();
        state.control.len() + state.data.len()
    }
}

impl Drop for GateTicket {
    fn drop(&mut self) {
        // None = 已解除武装（等待者取消后从队列取回的空租约），无需归还。
        let Some(inner) = self.0.take() else { return };
        let mut state = inner.arbiter.lock();
        state.held = false;
        while let Some(lane) = state.next_lane() {
            let waiter = match lane {
                Lane::Control => state.control.pop_front(),
                Lane::Data => state.data.pop_front(),
            }
            .expect("next_lane 只会指向非空车道");
            match waiter.send(GateTicket(Some(Arc::clone(&inner)))) {
                Ok(()) => {
                    state.charge(lane);
                    state.held = true;
                    return;
                },
                // 等待者的 future 已取消：租约原样退回，解除武装（不重复归还，
                // 否则会在持锁状态下重入 release），继续放行下一个。
                Err(mut ticket) => ticket.0 = None,
            }
        }
    }
}

impl GateState {
    fn charge(&mut self, lane: Lane) {
        if lane == Lane::Control {
            self.burst = self.burst.saturating_add(1);
        } else {
            self.burst = 0;
        }
    }

    /// 下一个应放行的车道：控制优先，burst 用尽后让一帧数据。
    fn next_lane(&self) -> Option<Lane> {
        if self.control.is_empty() {
            return (!self.data.is_empty()).then_some(Lane::Data);
        }
        if self.data.is_empty() || self.burst < CONTROL_BURST {
            return Some(Lane::Control);
        }
        Some(Lane::Data)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use tokio::task::JoinHandle;

    use super::*;

    fn spawn_waiter(gate: LaneGate, lane: Lane, order: Arc<StdMutex<Vec<Lane>>>) -> JoinHandle<()> {
        #[allow(clippy::disallowed_methods, reason = "测试：车道闸门并发放行压测任务")]
        tokio::spawn(async move {
            let ticket = gate.acquire(lane).await;
            order.lock().unwrap().push(lane);
            drop(ticket);
        })
    }

    /// 等闸门排队数到达 `want`（任务调度异步，先让出若干次执行权）。
    async fn wait_queued(gate: &LaneGate, want: usize) {
        for _ in 0..1_000 {
            if gate.queued() == want {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("闸门排队数未到达 {want}（当前 {}）", gate.queued());
    }

    #[tokio::test]
    async fn gate_serializes_holders() {
        let gate = LaneGate::default();
        let first = gate.acquire(Lane::Data).await;
        let second = spawn_waiter(gate.clone(), Lane::Control, Arc::new(StdMutex::new(Vec::new())));
        wait_queued(&gate, 1).await;
        assert!(!second.is_finished(), "第二个持有者不得与第一个并行");
        drop(first);
        second.await.expect("等待者正常结束");
    }

    #[tokio::test]
    async fn control_waiter_overtakes_queued_data() {
        let gate = LaneGate::default();
        let holder = gate.acquire(Lane::Data).await;
        let order = Arc::new(StdMutex::new(Vec::new()));
        let mut data = Vec::new();
        for queued in 1..=3 {
            data.push(spawn_waiter(gate.clone(), Lane::Data, Arc::clone(&order)));
            wait_queued(&gate, queued).await;
        }
        let control = spawn_waiter(gate.clone(), Lane::Control, Arc::clone(&order));
        wait_queued(&gate, 4).await;

        drop(holder);
        for task in data {
            task.await.expect("数据等待者正常结束");
        }
        control.await.expect("控制等待者正常结束");
        assert_eq!(
            *order.lock().unwrap(),
            vec![Lane::Control, Lane::Data, Lane::Data, Lane::Data],
            "控制帧必须越过排队中的数据帧"
        );
    }

    #[tokio::test]
    async fn control_flood_yields_to_data_after_burst() {
        let gate = LaneGate::default();
        let holder = gate.acquire(Lane::Data).await;
        let order = Arc::new(StdMutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for queued in 1..=CONTROL_BURST as usize {
            tasks.push(spawn_waiter(gate.clone(), Lane::Control, Arc::clone(&order)));
            wait_queued(&gate, queued).await;
        }
        tasks.push(spawn_waiter(gate.clone(), Lane::Data, Arc::clone(&order)));
        wait_queued(&gate, CONTROL_BURST as usize + 1).await;
        // 再来几帧控制：数据帧必须已在它们之间被放行
        for queued in CONTROL_BURST as usize + 2..=CONTROL_BURST as usize + 4 {
            tasks.push(spawn_waiter(gate.clone(), Lane::Control, Arc::clone(&order)));
            wait_queued(&gate, queued).await;
        }

        drop(holder);
        for task in tasks {
            task.await.expect("等待者正常结束");
        }
        let order = order.lock().unwrap().clone();
        assert_eq!(
            order.iter().position(|lane| *lane == Lane::Data),
            Some(CONTROL_BURST as usize),
            "控制连续放行满 burst 后必须让一帧数据，实际顺序 {order:?}"
        );
    }
}
