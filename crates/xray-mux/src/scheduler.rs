//! 单 carrier writer 的帧调度器（GH #140）。
//!
//! 一条 mux carrier 只有一个底层 [`Writer`] 所有者：全部会话的帧都经
//! [`Carrier::enqueue`] 进入有界队列，由唯一的 writer 任务串行落盘。生产者
//! 不再直接持有底层 writer，只提交「完整编码帧」（meta+len+payload 已是单个
//! `MultiBuffer`，帧原子性由 [`crate::writer::MuxWriter`] 保证）。
//!
//! 契约要点：
//! - **单写者**：writer 任务从共享槽取出底层 writer 后独占持有到 Carrier 终止； drop
//!   即销毁，绝不在失败后复用同一字节流。
//! - **有界队列**：控制/数据两套独立预算（count + bytes，全局 + 每会话）。
//!   数据打满不占控制预算（End/New 仍可入队）；控制洪峰受 burst 限制，满 burst
//!   后让一帧数据（`CONTROL_BURST`）。
//! - **每会话 FIFO**：会话队列严格先进先出；调度器只从每个会话的队头挑选， 因此 New → 数据 → End
//!   不会在该会话内被重排，跨会话才按控制优先/轮转。
//! - **回执分层**：[`EnqueueReceipt`] = 入队接纳；[`WriteReceipt`] = 底层 writer
//!   接受了完整帧（本地写完成，**不是**对端已解析/确认）。
//! - **毒化**：底层写失败或写中途被取消 ⇒ 字节提交状态不确定 ⇒ 毒化
//!   Carrier、失败全部排队回执、丢弃底层 writer；之后任何提交直接拒绝。
//! - **带外中止**：`abort_now` 只置旗标 + 唤醒，不抢底层 writer 的槽/锁； 在途写经 select
//!   取消，writer 任务退出后通知等待者（关闭方可随后 join 并释放 I/O）。
//! - **身份绑定**：每张 `Carrier` 属一条 carrier（Carrier 身份），回执带 `(session wire id,
//!   seq)`；wire id 在本 Carrier 用后不复用（GH #128）， RegistrationToken 的精确路由/摘除在
//!   [`crate::session::SessionManager`] 校验。

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::Arc,
};

use parking_lot::Mutex;
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};
use xray_buf::{io::Writer, multi::MultiBuffer};
use xray_frame::scope::ScopeRef;

use crate::lanes::{CONTROL_BURST, Lane};

/// 全局数据车道上限（帧数 / 字节）。
pub(crate) const MAX_DATA_FRAMES: usize = 64;
pub(crate) const MAX_DATA_BYTES: usize = 512 * 1024;
/// 单会话数据车道上限（帧数 / 字节）。
pub(crate) const MAX_SESSION_DATA_FRAMES: usize = 16;
pub(crate) const MAX_SESSION_DATA_BYTES: usize = 128 * 1024;
/// 控制车道预留预算（全局 / 单会话字节）：与数据预算分离。
pub(crate) const MAX_CONTROL_FRAMES: usize = 64;
pub(crate) const MAX_CONTROL_BYTES: usize = 512 * 1024;
pub(crate) const MAX_SESSION_CONTROL_BYTES: usize = 128 * 1024;

/// 提交阶段（入队前）的显式拒绝。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SubmitError {
    /// Carrier 已关闭准入（优雅关闭）。
    Closed,
    /// Carrier 被强制中止。
    Aborted,
    /// Carrier 已毒化（字节流状态不确定，禁止再写）。
    Poisoned(String),
    /// 单帧大于该车道/会话预算，永远无法接纳（fail-visible，不静默截断）。
    TooLarge { lane: Lane, bytes: usize, limit: usize },
}

impl fmt::Display for SubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(f, "mux carrier is closed"),
            Self::Aborted => write!(f, "mux carrier was aborted"),
            Self::Poisoned(reason) => write!(f, "mux carrier is poisoned: {reason}"),
            Self::TooLarge { lane, bytes, limit } => {
                write!(f, "mux {lane:?} frame {bytes}B exceeds carrier budget {limit}B")
            },
        }
    }
}

impl std::error::Error for SubmitError {}

/// 队列内帧的终态失败（入队之后）。全部都是终态；绝不表示「已写成功」。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WriteFailure {
    /// 入队后被关闭策略拒绝（未尝试写）。
    Closed,
    /// 中止：在途写被取消（字节提交可能不确定），队列被拒。
    Aborted,
    /// 底层写失败或任务异常：字节流状态不确定，Carrier 已毒化。
    Poisoned(String),
}

impl fmt::Display for WriteFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(f, "mux carrier closed before frame write"),
            Self::Aborted => write!(f, "mux carrier aborted before frame write"),
            Self::Poisoned(reason) => {
                write!(f, "mux carrier poisoned (frame write failed): {reason}")
            },
        }
    }
}

impl std::error::Error for WriteFailure {}

/// 入队接纳回执：只证明帧已被队列接纳（携带身份/序号/字节数），
/// 不表示已经写到底层。
#[must_use = "丢弃该回执会放弃等待写结果；帧仍会被写端按终止策略处理"]
#[derive(Debug)]
pub(crate) struct EnqueueReceipt {
    session: u16,
    seq: u64,
    lane: Lane,
    bytes: usize,
    rx: oneshot::Receiver<Result<(), WriteFailure>>,
}

#[allow(dead_code, reason = "入队回执身份字段供调度测试与观测面消费")]
impl EnqueueReceipt {
    pub(crate) fn session(&self) -> u16 {
        self.session
    }

    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn lane(&self) -> Lane {
        self.lane
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// 等待本地写终态回执。`Ok(WriteReceipt)` = 完整编码帧已被底层 writer
    /// 接受（本地写完成，不是对端确认）。
    pub(crate) async fn await_write(self) -> Result<WriteReceipt, WriteFailure> {
        match self.rx.await {
            Ok(Ok(())) => Ok(WriteReceipt {
                session: self.session,
                seq: self.seq,
                lane: self.lane,
                bytes: self.bytes,
            }),
            Ok(Err(failure)) => Err(failure),
            Err(_) => {
                Err(WriteFailure::Poisoned("mux writer task dropped the frame receipt".to_string()))
            },
        }
    }
}

/// 本地写完成回执：完整帧已提交给底层 writer。对端是否解析/确认不在此列
/// （mux 协议无逐帧 ack）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WriteReceipt {
    session: u16,
    seq: u64,
    lane: Lane,
    bytes: usize,
}

#[allow(dead_code, reason = "本地写完成回执身份字段供调度测试与观测面消费")]
impl WriteReceipt {
    pub(crate) fn session(&self) -> u16 {
        self.session
    }

    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn lane(&self) -> Lane {
        self.lane
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
}

/// 调度观测快照（指标面，GH #140）。
#[allow(dead_code, reason = "调度观测快照：队列字节/在途/毒化状态供测试与指标面消费")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CarrierStats {
    pub queued_control_frames: usize,
    pub queued_control_bytes: usize,
    pub queued_data_frames: usize,
    pub queued_data_bytes: usize,
    /// 含在途帧的全局占用（准入记账口径）。
    pub outstanding_control_bytes: usize,
    pub outstanding_data_bytes: usize,
    pub in_flight: bool,
    pub written_frames: u64,
    pub written_bytes: u64,
    pub poisoned: bool,
    pub aborted: bool,
    pub closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Status {
    Open,
    Closed,
    Aborted,
    Poisoned(String),
}

impl Status {
    fn failure(&self) -> WriteFailure {
        match self {
            Self::Open => WriteFailure::Closed,
            Self::Closed => WriteFailure::Closed,
            Self::Aborted => WriteFailure::Aborted,
            Self::Poisoned(reason) => WriteFailure::Poisoned(reason.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskState {
    Idle,
    Running,
    Done,
}

#[derive(Debug, Clone, Copy, Default)]
struct Usage {
    control_frames: usize,
    control_bytes: usize,
    data_frames: usize,
    data_bytes: usize,
}

impl Usage {
    fn add(&mut self, lane: Lane, bytes: usize) {
        match lane {
            Lane::Control => {
                self.control_frames += 1;
                self.control_bytes += bytes;
            },
            Lane::Data => {
                self.data_frames += 1;
                self.data_bytes += bytes;
            },
        }
    }

    fn sub(&mut self, lane: Lane, bytes: usize) {
        match lane {
            Lane::Control => {
                self.control_frames = self.control_frames.saturating_sub(1);
                self.control_bytes = self.control_bytes.saturating_sub(bytes);
            },
            Lane::Data => {
                self.data_frames = self.data_frames.saturating_sub(1);
                self.data_bytes = self.data_bytes.saturating_sub(bytes);
            },
        }
    }

    fn is_zero(&self) -> bool {
        self.control_frames == 0
            && self.control_bytes == 0
            && self.data_frames == 0
            && self.data_bytes == 0
    }
}

struct QueuedItem {
    session: u16,
    lane: Lane,
    bytes: usize,
    mb: MultiBuffer,
    tx: oneshot::Sender<Result<(), WriteFailure>>,
}

struct InFlight {
    session: u16,
    lane: Lane,
    bytes: usize,
}

struct CarrierState {
    status: Status,
    task: TaskState,
    next_seq: u64,
    queues: HashMap<u16, VecDeque<QueuedItem>>,
    /// 有排队帧的会话（每会话至多一项，轮转用）。
    order: VecDeque<u16>,
    /// 含在途帧的全局/每会话占用（准入记账；终态回执才释放）。
    outstanding: Usage,
    session_outstanding: HashMap<u16, Usage>,
    /// 仅在队列里（不含在途）的占用（指标）。
    queued: Usage,
    in_flight: Option<InFlight>,
    control_burst: u32,
    written_frames: u64,
    written_bytes: u64,
}

impl Default for CarrierState {
    fn default() -> Self {
        Self {
            status: Status::Open,
            task: TaskState::Idle,
            next_seq: 0,
            queues: HashMap::new(),
            order: VecDeque::new(),
            outstanding: Usage::default(),
            session_outstanding: HashMap::new(),
            queued: Usage::default(),
            in_flight: None,
            control_burst: 0,
            written_frames: 0,
            written_bytes: 0,
        }
    }
}

enum LimitDecision {
    Admit,
    Wait,
    TooLarge(usize),
}

impl CarrierState {
    fn check_limit(&self, session: u16, lane: Lane, bytes: usize) -> LimitDecision {
        let per_session = self.session_outstanding.get(&session).copied().unwrap_or_default();
        match lane {
            Lane::Control => {
                let limit = MAX_CONTROL_BYTES.min(MAX_SESSION_CONTROL_BYTES);
                if bytes > limit {
                    return LimitDecision::TooLarge(limit);
                }
                if self.outstanding.control_frames >= MAX_CONTROL_FRAMES
                    || self.outstanding.control_bytes.saturating_add(bytes) > MAX_CONTROL_BYTES
                    || per_session.control_frames >= MAX_CONTROL_FRAMES
                    || per_session.control_bytes.saturating_add(bytes) > MAX_SESSION_CONTROL_BYTES
                {
                    LimitDecision::Wait
                } else {
                    LimitDecision::Admit
                }
            },
            Lane::Data => {
                let limit = MAX_DATA_BYTES.min(MAX_SESSION_DATA_BYTES);
                if bytes > limit {
                    return LimitDecision::TooLarge(limit);
                }
                if self.outstanding.data_frames >= MAX_DATA_FRAMES
                    || self.outstanding.data_bytes.saturating_add(bytes) > MAX_DATA_BYTES
                    || per_session.data_frames >= MAX_SESSION_DATA_FRAMES
                    || per_session.data_bytes.saturating_add(bytes) > MAX_SESSION_DATA_BYTES
                {
                    LimitDecision::Wait
                } else {
                    LimitDecision::Admit
                }
            },
        }
    }

    #[allow(dead_code, reason = "观测快照仅由指标/测试面读取")]
    fn enqueue_item(&mut self, item: QueuedItem) {
        let session = item.session;
        let lane = item.lane;
        let bytes = item.bytes;
        let entry = self.queues.entry(session).or_insert_with(|| {
            self.order.push_back(session);
            VecDeque::new()
        });
        entry.push_back(item);
        self.outstanding.add(lane, bytes);
        self.queued.add(lane, bytes);
        self.session_outstanding.entry(session).or_default().add(lane, bytes);
    }

    fn pop_next(&mut self) -> Option<QueuedItem> {
        let try_lanes = if self.control_burst < CONTROL_BURST {
            [Lane::Control, Lane::Data]
        } else {
            [Lane::Data, Lane::Control]
        };
        for lane in try_lanes {
            let Some(index) = self.order.iter().position(|sid| {
                self.queues.get(sid).and_then(|q| q.front()).is_some_and(|item| item.lane == lane)
            }) else {
                continue;
            };
            let Some(session) = self.order.remove(index) else {
                continue;
            };
            let mut queue = self.queues.remove(&session)?;
            let item = queue.pop_front()?;
            if !queue.is_empty() {
                self.queues.insert(session, queue);
                self.order.push_back(session);
            }
            if lane == Lane::Control {
                self.control_burst = self.control_burst.saturating_add(1);
            } else {
                self.control_burst = 0;
            }
            self.queued.sub(item.lane, item.bytes);
            self.in_flight =
                Some(InFlight { session: item.session, lane: item.lane, bytes: item.bytes });
            return Some(item);
        }
        None
    }

    fn release_outstanding(&mut self, session: u16, lane: Lane, bytes: usize) {
        self.outstanding.sub(lane, bytes);
        let remove = match self.session_outstanding.get_mut(&session) {
            Some(usage) => {
                usage.sub(lane, bytes);
                usage.is_zero()
            },
            None => false,
        };
        if remove {
            self.session_outstanding.remove(&session);
        }
    }

    /// 取出全部排队帧并释放它们（以及记账）的占用；待在锁外发送失败回执。
    fn drain_queued(&mut self) -> Vec<QueuedItem> {
        let mut drained = Vec::new();
        for (_, mut queue) in self.queues.drain() {
            while let Some(item) = queue.pop_front() {
                self.outstanding.sub(item.lane, item.bytes);
                self.queued.sub(item.lane, item.bytes);
                let remove = match self.session_outstanding.get_mut(&item.session) {
                    Some(usage) => {
                        usage.sub(item.lane, item.bytes);
                        usage.is_zero()
                    },
                    None => false,
                };
                if remove {
                    self.session_outstanding.remove(&item.session);
                }
                drained.push(item);
            }
        }
        self.order.clear();
        drained
    }

    fn release_in_flight(&mut self) {
        if let Some(inflight) = self.in_flight.take() {
            self.release_outstanding(inflight.session, inflight.lane, inflight.bytes);
        }
    }

    #[allow(dead_code, reason = "观测快照仅由指标/测试面读取")]
    fn stats(&self) -> CarrierStats {
        CarrierStats {
            queued_control_frames: self.queued.control_frames,
            queued_control_bytes: self.queued.control_bytes,
            queued_data_frames: self.queued.data_frames,
            queued_data_bytes: self.queued.data_bytes,
            outstanding_control_bytes: self.outstanding.control_bytes,
            outstanding_data_bytes: self.outstanding.data_bytes,
            in_flight: self.in_flight.is_some(),
            written_frames: self.written_frames,
            written_bytes: self.written_bytes,
            poisoned: matches!(self.status, Status::Poisoned(_)),
            aborted: matches!(self.status, Status::Aborted),
            closed: matches!(self.status, Status::Closed),
        }
    }
}

/// 单 carrier 的调度器共享状态。`changed` 是容量/队列/状态变更唤醒源，
/// `abort_tx` 是带外中止信号（不触碰 writer 槽）。
pub(crate) struct Carrier {
    state: Mutex<CarrierState>,
    changed: watch::Sender<u64>,
    abort_tx: watch::Sender<bool>,
}

impl Default for Carrier {
    fn default() -> Self {
        let (changed, _) = watch::channel(0u64);
        let (abort_tx, _) = watch::channel(false);
        Self { state: Mutex::new(CarrierState::default()), changed, abort_tx }
    }
}

impl Carrier {
    fn bump_changed(&self) {
        self.changed.send_modify(|version| {
            *version = version.wrapping_add(1);
        });
    }

    fn submit_error(status: &Status) -> SubmitError {
        match status {
            Status::Open => SubmitError::Closed,
            Status::Closed => SubmitError::Closed,
            Status::Aborted => SubmitError::Aborted,
            Status::Poisoned(reason) => SubmitError::Poisoned(reason.clone()),
        }
    }

    /// 提交一个完整编码帧：先在有界预算内等待接纳（背压），接纳后返回
    /// [`EnqueueReceipt`]。等待期间 Carrier 关闭/中止/毒化 ⇒ 显式拒绝。
    pub(crate) async fn enqueue(
        self: &Arc<Self>,
        slot: &Arc<AsyncMutex<Option<Box<dyn Writer>>>>,
        scope_ref: &ScopeRef,
        session: u16,
        lane: Lane,
        mb: MultiBuffer,
    ) -> Result<EnqueueReceipt, SubmitError> {
        let bytes = mb.len();
        let mut pending_mb = Some(mb);
        let mut wait_rx = self.changed.subscribe();
        loop {
            let mut spawn_needed = false;
            let mut enqueued = false;
            let outcome = {
                let mut state = self.state.lock();
                if !matches!(state.status, Status::Open) {
                    Err(Self::submit_error(&state.status))
                } else {
                    match state.check_limit(session, lane, bytes) {
                        LimitDecision::TooLarge(limit) => {
                            Err(SubmitError::TooLarge { lane, bytes, limit })
                        },
                        LimitDecision::Wait => Ok(None),
                        LimitDecision::Admit => {
                            let seq = state.next_seq;
                            state.next_seq = state.next_seq.wrapping_add(1);
                            let (tx, rx) = oneshot::channel();
                            let frame = pending_mb.take().unwrap_or_default();
                            state.enqueue_item(QueuedItem { session, lane, bytes, mb: frame, tx });
                            if state.task == TaskState::Idle {
                                state.task = TaskState::Running;
                                spawn_needed = true;
                            }
                            enqueued = true;
                            Ok(Some(EnqueueReceipt { session, seq, lane, bytes, rx }))
                        },
                    }
                }
            };
            if enqueued {
                self.bump_changed();
            }
            match outcome {
                Err(err) => return Err(err),
                Ok(Some(receipt)) => {
                    if spawn_needed {
                        let carrier = Arc::clone(self);
                        let slot = Arc::clone(slot);
                        let spawned = scope_ref.spawn(async move {
                            let exit_carrier = Arc::clone(&carrier);
                            let _exit = TaskExitGuard(exit_carrier);
                            writer_loop(carrier, slot).await;
                        });
                        if let Err(err) = spawned {
                            self.fail_spawn(format!("mux writer task spawn rejected: {err}"));
                        }
                    }
                    return Ok(receipt);
                },
                Ok(None) => {
                    if wait_rx.changed().await.is_err() {
                        return Err(SubmitError::Closed);
                    }
                },
            }
        }
    }

    /// 带外中止（同步、幂等）：停止准入、取消在途写、拒绝全部排队帧。
    /// **不**请求 writer 槽的锁，因此底层写永久 pending 时也能立即调用。
    pub(crate) fn abort_now(&self) {
        self.abort_tx.send_replace(true);
        let (drained, failure) = {
            let mut state = self.state.lock();
            if matches!(state.status, Status::Open) {
                state.status = Status::Aborted;
            }
            let failure = state.status.failure();
            (state.drain_queued(), failure)
        };
        self.bump_changed();
        for item in drained {
            let _ = item.tx.send(Err(failure.clone()));
        }
    }

    /// 优雅关闭准入（停止新提交、拒绝排队帧；在途帧自然写完）。强制停机走
    /// [`Self::abort_now`]（会取消在途写）。
    #[allow(dead_code, reason = "优雅关闭准入策略保留供停机编排与测试面选用")]
    pub(crate) fn close_admission(&self) {
        let (drained, failure) = {
            let mut state = self.state.lock();
            if matches!(state.status, Status::Open) {
                state.status = Status::Closed;
            }
            let failure = state.status.failure();
            (state.drain_queued(), failure)
        };
        self.bump_changed();
        for item in drained {
            let _ = item.tx.send(Err(failure.clone()));
        }
    }

    /// 等待 writer 任务退出（含中止/毒化后的收束）；未启动视为已退出。
    pub(crate) async fn wait_task_done(&self) {
        let mut rx = self.changed.subscribe();
        loop {
            {
                let state = self.state.lock();
                if !matches!(state.task, TaskState::Running) {
                    return;
                }
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    fn fail_spawn(&self, reason: String) {
        self.abort_tx.send_replace(true);
        let (drained, failure) = {
            let mut state = self.state.lock();
            if matches!(state.status, Status::Open) {
                state.status = Status::Poisoned(reason);
            }
            let failure = state.status.failure();
            let drained = state.drain_queued();
            state.release_in_flight();
            // spawn 失败没有任务会运行 TaskExitGuard：此处必须自行落 Done，
            // 否则 wait_task_done 会永远挂起。
            state.task = TaskState::Done;
            (drained, failure)
        };
        self.bump_changed();
        for item in drained {
            let _ = item.tx.send(Err(failure.clone()));
        }
    }

    /// 写任务在途失败：毒化 + 释放在途记账 + 清空排队。
    fn poison_in_flight(&self, reason: String) -> (Vec<QueuedItem>, WriteFailure) {
        let drained = {
            let mut state = self.state.lock();
            if matches!(state.status, Status::Open) {
                state.status = Status::Poisoned(reason);
            }
            let drained = state.drain_queued();
            state.release_in_flight();
            drained
        };
        self.bump_changed();
        let failure = self.state.lock().status.failure();
        (drained, failure)
    }

    /// 写任务在途被中止：状态置 Aborted + 释放在途记账 + 清空排队。
    fn abort_in_flight(&self) -> (Vec<QueuedItem>, WriteFailure) {
        self.abort_tx.send_replace(true);
        let drained = {
            let mut state = self.state.lock();
            if matches!(state.status, Status::Open) {
                state.status = Status::Aborted;
            }
            let drained = state.drain_queued();
            state.release_in_flight();
            drained
        };
        self.bump_changed();
        let failure = self.state.lock().status.failure();
        (drained, failure)
    }

    fn finish_written(&self, bytes: usize) {
        {
            let mut state = self.state.lock();
            state.release_in_flight();
            state.written_frames = state.written_frames.wrapping_add(1);
            state.written_bytes = state.written_bytes.wrapping_add(bytes as u64);
        }
        self.bump_changed();
    }

    fn try_pop(&self) -> PopOutcome {
        let mut state = self.state.lock();
        if !matches!(state.status, Status::Open) {
            return PopOutcome::Stop;
        }
        match state.pop_next() {
            Some(item) => PopOutcome::Item(item),
            None => PopOutcome::Idle,
        }
    }

    fn abort_requested(&self) -> bool {
        *self.abort_tx.borrow()
    }

    fn on_task_exit(&self) {
        let (drained, failure) = {
            let mut state = self.state.lock();
            let failure = match &state.status {
                Status::Open => {
                    let reason = "mux writer task exited unexpectedly".to_string();
                    state.status = Status::Poisoned(reason.clone());
                    WriteFailure::Poisoned(reason)
                },
                other => other.failure(),
            };
            let drained = state.drain_queued();
            state.release_in_flight();
            state.task = TaskState::Done;
            (drained, failure)
        };
        self.bump_changed();
        for item in drained {
            let _ = item.tx.send(Err(failure.clone()));
        }
    }

    #[allow(dead_code, reason = "调度观测口：测试与指标面读取排队帧数")]
    pub(crate) fn pending_frames(&self) -> usize {
        let state = self.state.lock();
        state.queues.values().map(VecDeque::len).sum()
    }

    #[allow(dead_code, reason = "调度观测口：测试与指标面读取 Carrier 统计")]
    pub(crate) fn stats(&self) -> CarrierStats {
        self.state.lock().stats()
    }
}

enum PopOutcome {
    Item(QueuedItem),
    Idle,
    Stop,
}

struct TaskExitGuard(Arc<Carrier>);

impl Drop for TaskExitGuard {
    fn drop(&mut self) {
        self.0.on_task_exit();
    }
}

async fn wait_aborted(abort_rx: &mut watch::Receiver<bool>) {
    loop {
        if *abort_rx.borrow_and_update() {
            return;
        }
        if abort_rx.changed().await.is_err() {
            return;
        }
    }
}

/// 唯一 writer 任务：持有底层 writer 直到 Carrier 终止。
async fn writer_loop(carrier: Arc<Carrier>, slot: Arc<AsyncMutex<Option<Box<dyn Writer>>>>) {
    let mut abort_rx = carrier.abort_tx.subscribe();
    let mut work_rx = carrier.changed.subscribe();

    // 从共享槽取出唯一 writer；取槽等待同样可被带外中止。
    let writer = {
        let lock = slot.lock();
        tokio::select! {
            biased;
            _ = wait_aborted(&mut abort_rx) => {
                let (drained, failure) = carrier.abort_in_flight();
                for queued in drained {
                    let _ = queued.tx.send(Err(failure.clone()));
                }
                return;
            }
            guard = lock => {
                let mut guard = guard;
                match guard.take() {
                    Some(writer) => writer,
                    None => {
                        drop(guard);
                        let (drained, failure) = carrier
                            .poison_in_flight("mux carrier writer slot is empty".to_string());
                        for queued in drained {
                            let _ = queued.tx.send(Err(failure.clone()));
                        }
                        return;
                    }
                }
            },
        }
    };
    let mut writer = writer;

    loop {
        if carrier.abort_requested() {
            drop(writer);
            let (drained, failure) = carrier.abort_in_flight();
            for item in drained {
                let _ = item.tx.send(Err(failure.clone()));
            }
            return;
        }
        match carrier.try_pop() {
            PopOutcome::Item(item) => {
                let QueuedItem { bytes, mb, tx, .. } = item;
                let result = tokio::select! {
                    biased;
                    _ = wait_aborted(&mut abort_rx) => None,
                    res = writer.write_multi_buffer(mb) => Some(res),
                };
                match result {
                    Some(Ok(())) => {
                        carrier.finish_written(bytes);
                        let _ = tx.send(Ok(()));
                    },
                    Some(Err(err)) => {
                        drop(writer);
                        let reason = format!("mux carrier write failed: {err}");
                        let (drained, failure) = carrier.poison_in_flight(reason);
                        let _ = tx.send(Err(failure.clone()));
                        for queued in drained {
                            let _ = queued.tx.send(Err(failure.clone()));
                        }
                        return;
                    },
                    None => {
                        drop(writer);
                        let (drained, failure) = carrier.abort_in_flight();
                        let _ = tx.send(Err(failure.clone()));
                        for queued in drained {
                            let _ = queued.tx.send(Err(failure.clone()));
                        }
                        return;
                    },
                }
            },
            PopOutcome::Idle => {
                tokio::select! {
                    biased;
                    _ = wait_aborted(&mut abort_rx) => {
                        drop(writer);
                        let (drained, failure) = carrier.abort_in_flight();
                        for queued in drained {
                            let _ = queued.tx.send(Err(failure.clone()));
                        }
                        return;
                    }
                    _ = work_rx.changed() => {},
                }
            },
            PopOutcome::Stop => {
                drop(writer);
                let (drained, failure) = {
                    let mut state = carrier.state.lock();
                    let failure = state.status.failure();
                    (state.drain_queued(), failure)
                };
                carrier.bump_changed();
                for item in drained {
                    let _ = item.tx.send(Err(failure.clone()));
                }
                return;
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use parking_lot::Mutex as SyncMutex;
    use tokio::sync::{Mutex as AsyncMutex, Semaphore};
    use xray_buf::{buffer::Buffer, io as buf_io};

    use super::*;
    use crate::lanes::{CONTROL_BURST, LaneGate};

    fn raw_mb(tag: u8, len: usize) -> MultiBuffer {
        MultiBuffer::from_buffer(Buffer::from_vec(vec![tag; len]))
    }

    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        for _ in 0..5_000 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("timed out waiting for {what}");
    }

    type Slot = Arc<AsyncMutex<Option<Box<dyn Writer>>>>;

    /// 每帧写入前必须取得一个 permit 的 writer；记录每帧首字节标签。
    struct GatedWriter {
        permits: Arc<Semaphore>,
        log: Arc<SyncMutex<Vec<u8>>>,
        dropped: Arc<AtomicBool>,
    }

    impl Writer for GatedWriter {
        fn write_multi_buffer<'a>(
            &'a mut self,
            mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
            let permits = Arc::clone(&self.permits);
            let log = Arc::clone(&self.log);
            Box::pin(async move {
                let tag =
                    mb.iter().next().and_then(|buf| buf.bytes().first().copied()).unwrap_or(0);
                let permit = permits.acquire().await.expect("permit semaphore stays open");
                permit.forget();
                log.lock().push(tag);
                Ok(())
            })
        }
    }

    impl Drop for GatedWriter {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    type GatedSetup = (LaneGate, Slot, Arc<Semaphore>, Arc<SyncMutex<Vec<u8>>>, Arc<AtomicBool>);

    fn gated_setup() -> GatedSetup {
        let permits = Arc::new(Semaphore::new(0));
        let log = Arc::new(SyncMutex::new(Vec::new()));
        let dropped = Arc::new(AtomicBool::new(false));
        let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(GatedWriter {
            permits: Arc::clone(&permits),
            log: Arc::clone(&log),
            dropped: Arc::clone(&dropped),
        }))));
        (LaneGate::new(), slot, permits, log, dropped)
    }

    /// 验收 1/7：数据预算打满时新的数据帧排队等待（背压，不静默丢弃），
    /// 控制帧用独立预留预算立即入队并越过数据帧。
    #[tokio::test]
    async fn data_saturation_backpressures_data_without_blocking_control() {
        const CHUNK: usize = 60 * 1024;
        let (gate, slot, permits, log, _dropped) = gated_setup();

        let first = gate
            .enqueue(&slot, 0, Lane::Data, raw_mb(b'0', CHUNK))
            .await
            .expect("first frame admitted");
        wait_until("writer enters first frame", || gate.stats().in_flight).await;

        let mut data_receipts = Vec::new();
        for sid in 1..=7u16 {
            data_receipts.push(
                gate.enqueue(&slot, sid, Lane::Data, raw_mb(b'0' + sid as u8, CHUNK))
                    .await
                    .expect("data frame admitted within global budget"),
            );
        }
        let saturated = gate.stats();
        assert_eq!(saturated.outstanding_data_bytes, 8 * CHUNK);
        assert_eq!(saturated.queued_data_frames, 7);
        assert_eq!(saturated.queued_data_bytes, 7 * CHUNK);

        // 第 9 帧数据超出全局字节预算：必须等待名额释放，不能丢也不能接纳
        let waiting_gate = gate.clone();
        let waiting_slot = Arc::clone(&slot);
        let waiter = tokio::spawn(async move {
            waiting_gate.enqueue(&waiting_slot, 8, Lane::Data, raw_mb(b'8', CHUNK)).await
        });
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(
            !waiter.is_finished(),
            "data admission must be backpressured when byte budget is full"
        );
        assert_eq!(gate.stats().outstanding_data_bytes, 8 * CHUNK);

        // 控制车道预留预算独立：数据打满时 End 类控制帧仍立即接纳
        let control = gate
            .enqueue(&slot, 9, Lane::Control, raw_mb(b'E', 64))
            .await
            .expect("control frame admitted under saturated data");
        assert_eq!(gate.stats().queued_control_frames, 1);
        assert!(control.seq() > data_receipts.last().expect("data receipts").seq());

        permits.add_permits(16);
        let mut written = Vec::new();
        written.push(first.await_write().await.expect("first local write"));
        for receipt in data_receipts {
            written.push(receipt.await_write().await.expect("data local write"));
        }
        let waiter_receipt = waiter
            .await
            .expect("waiter task join")
            .expect("backpressured frame eventually admitted");
        written.push(waiter_receipt.await_write().await.expect("backpressured local write"));
        written.push(control.await_write().await.expect("control local write"));

        assert_eq!(written.len(), 10);
        for receipt in &written {
            assert!(receipt.bytes() > 0);
        }
        // 首帧（在途）完成后，控制帧先于排队数据被调度
        let log = log.lock().clone();
        assert_eq!(log.len(), 10, "every accepted frame written exactly once: {log:?}");
        assert_eq!(log[0], b'0', "first queued frame is the in-flight one");
        assert_eq!(
            log[1], b'E',
            "control frame overtakes queued data after in-flight frame: {log:?}"
        );

        let done = gate.stats();
        assert_eq!(done.outstanding_data_bytes, 0);
        assert_eq!(done.queued_data_frames, 0);
        assert_eq!(done.queued_control_frames, 0);
        assert_eq!(done.written_frames, 10);
    }

    /// 验收 6/7：单会话字节预算把吵会话限制在自己的配额内，不阻塞其它会话；
    /// 名额释放后等待帧被接纳并写出（不丢帧）。
    #[tokio::test]
    async fn per_session_budget_isolates_noisy_session() {
        const CHUNK: usize = 60 * 1024;
        let (gate, slot, permits, _log, _dropped) = gated_setup();

        let first =
            gate.enqueue(&slot, 0, Lane::Data, raw_mb(b'0', CHUNK)).await.expect("first frame");
        wait_until("writer enters first frame", || gate.stats().in_flight).await;

        let noisy_a =
            gate.enqueue(&slot, 1, Lane::Data, raw_mb(b'A', CHUNK)).await.expect("noisy frame 1");
        let noisy_b = gate
            .enqueue(&slot, 1, Lane::Data, raw_mb(b'B', CHUNK))
            .await
            .expect("noisy frame 2 within per-session budget");
        // 无关会话在单会话预算打满时仍能接纳
        let quiet = gate
            .enqueue(&slot, 2, Lane::Data, raw_mb(b'Q', CHUNK))
            .await
            .expect("unrelated session admitted while noisy session saturated");

        // 同一会话第 3 帧超单会话上限（180KiB > 128KiB）→ 等待
        let waiting_gate = gate.clone();
        let waiting_slot = Arc::clone(&slot);
        let waiter = tokio::spawn(async move {
            waiting_gate.enqueue(&waiting_slot, 1, Lane::Data, raw_mb(b'C', CHUNK)).await
        });
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(!waiter.is_finished(), "noisy session must be capped at its own byte budget");
        assert!(gate.stats().outstanding_data_bytes <= 4 * CHUNK);

        permits.add_permits(16);
        first.await_write().await.expect("first write");
        noisy_a.await_write().await.expect("noisy a write");
        noisy_b.await_write().await.expect("noisy b write");
        quiet.await_write().await.expect("quiet write");
        let noisy_c = waiter
            .await
            .expect("waiter join")
            .expect("noisy frame 3 admitted after capacity frees");
        noisy_c.await_write().await.expect("noisy c write");

        let done = gate.stats();
        assert_eq!(done.outstanding_data_bytes, 0);
        assert_eq!(done.queued_data_frames, 0);
        assert_eq!(done.written_frames, 5);
    }

    /// 验收：控制洪峰受 burst 限制，满 burst 后数据帧必被调度（不饿死数据）。
    #[tokio::test]
    async fn control_flood_yields_to_data_after_bounded_burst() {
        const EXTRA_CONTROLS: usize = 4;
        let (gate, slot, permits, log, _dropped) = gated_setup();

        let first = gate
            .enqueue(&slot, 0, Lane::Control, raw_mb(b'C', 32))
            .await
            .expect("first control frame");
        wait_until("writer enters first frame", || gate.stats().in_flight).await;

        let mut receipts = vec![first];
        for _ in 0..(CONTROL_BURST as usize + EXTRA_CONTROLS) {
            receipts.push(
                gate.enqueue(&slot, 1, Lane::Control, raw_mb(b'C', 32))
                    .await
                    .expect("control frame admitted within reserved budget"),
            );
        }
        let data = gate
            .enqueue(&slot, 2, Lane::Data, raw_mb(b'D', 32))
            .await
            .expect("data frame admitted alongside control flood");

        permits.add_permits(32);
        for receipt in receipts {
            receipt.await_write().await.expect("control write");
        }
        data.await_write().await.expect("data write");

        let log = log.lock().clone();
        let data_index = log
            .iter()
            .position(|tag| *tag == b'D')
            .unwrap_or_else(|| panic!("data frame was never written: {log:?}"));
        assert!(
            data_index <= CONTROL_BURST as usize,
            "data must be scheduled after at most {CONTROL_BURST} consecutive control frames, \
             got index {data_index} in {log:?}"
        );
        assert!(log[1..].contains(&b'C'), "remaining control frames still drain: {log:?}");
        assert_eq!(
            log.len(),
            1 + CONTROL_BURST as usize + EXTRA_CONTROLS + 1,
            "all accepted frames written once: {log:?}"
        );
    }

    /// 验收 3/4/5/8：每会话 FIFO 保持 New → data → End；控制优先只在跨会话
    /// 生效，同会话 End 不能越过更早入队的数据帧；外部会话可交错。
    #[tokio::test]
    async fn same_session_fifo_preserves_new_data_end_under_control_priority() {
        let (gate, slot, permits, log, _dropped) = gated_setup();

        // 先占住在途写，让所有目标帧在队列里同时存在
        let blocker =
            gate.enqueue(&slot, 0, Lane::Data, raw_mb(b'X', 16)).await.expect("blocker admitted");
        wait_until("writer enters blocker", || gate.stats().in_flight).await;

        let mut session7 = Vec::new();
        session7.push(
            gate.enqueue(&slot, 7, Lane::Control, raw_mb(b'N', 16)).await.expect("New admitted"),
        );
        session7.push(
            gate.enqueue(&slot, 7, Lane::Data, raw_mb(b'A', 16)).await.expect("data A admitted"),
        );
        session7.push(
            gate.enqueue(&slot, 7, Lane::Data, raw_mb(b'B', 16)).await.expect("data B admitted"),
        );
        session7.push(
            gate.enqueue(&slot, 7, Lane::Control, raw_mb(b'E', 16))
                .await
                .expect("End admitted behind data"),
        );
        let foreign_c = gate
            .enqueue(&slot, 8, Lane::Control, raw_mb(b'C', 16))
            .await
            .expect("foreign control admitted");
        let foreign_f = gate
            .enqueue(&slot, 8, Lane::Data, raw_mb(b'F', 16))
            .await
            .expect("foreign data admitted");

        permits.add_permits(16);
        blocker.await_write().await.expect("blocker write");
        for receipt in session7 {
            receipt.await_write().await.expect("session 7 write");
        }
        foreign_c.await_write().await.expect("foreign control write");
        foreign_f.await_write().await.expect("foreign data write");

        let log = log.lock().clone();
        let pos = |tag: u8| {
            log.iter()
                .position(|b| *b == tag)
                .unwrap_or_else(|| panic!("tag {tag:#x} missing from {log:?}"))
        };
        assert!(
            pos(b'N') < pos(b'A') && pos(b'A') < pos(b'B') && pos(b'B') < pos(b'E'),
            "per-session order New -> data A -> data B -> End must hold: {log:?}"
        );
        // 跨会话可交错，但同会话 End 绝不越过更早的数据
        assert!(pos(b'A') < pos(b'E') && pos(b'B') < pos(b'E'));
        assert_eq!(log.len(), 7, "all frames written exactly once: {log:?}");
    }

    struct PartialFailWriter {
        entered: Arc<AtomicBool>,
        release: Arc<Semaphore>,
        writes: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    }

    impl Writer for PartialFailWriter {
        fn write_multi_buffer<'a>(
            &'a mut self,
            _mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            let entered = Arc::clone(&self.entered);
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                // 模拟已写出部分帧字节后失败：字节提交状态不确定
                entered.store(true, Ordering::SeqCst);
                let _permit = release.acquire().await.expect("release semaphore stays open");
                Err(buf_io::Error::WriteError("disk gone".to_string()))
            })
        }
    }

    impl Drop for PartialFailWriter {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    /// 验收 9：部分写/IO 失败毒化 Carrier，全部在途/排队回执以终态失败，
    /// 不重试失败帧，后续提交一律拒绝。
    #[tokio::test]
    async fn partial_write_failure_poisons_carrier_and_fails_all_pending_receipts() {
        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new(Semaphore::new(0));
        let writes = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(PartialFailWriter {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            writes: Arc::clone(&writes),
            dropped: Arc::clone(&dropped),
        }))));
        let gate = LaneGate::new();

        let first = gate
            .enqueue(&slot, 1, Lane::Data, raw_mb(b'A', 1024))
            .await
            .expect("first frame admitted");
        wait_until("writer enters failing write", || entered.load(Ordering::SeqCst)).await;

        let queued_same = gate
            .enqueue(&slot, 1, Lane::Data, raw_mb(b'B', 1024))
            .await
            .expect("same-session frame queued");
        let queued_other = gate
            .enqueue(&slot, 2, Lane::Control, raw_mb(b'C', 128))
            .await
            .expect("other-session control queued");

        release.add_permits(1);
        let first_err = first.await_write().await.expect_err("partial write must fail");
        assert!(
            matches!(first_err, WriteFailure::Poisoned(_)),
            "in-flight failure must be CarrierPoisoned, got {first_err:?}"
        );
        let same_err =
            queued_same.await_write().await.expect_err("queued same-session frame must fail");
        let other_err = queued_other.await_write().await.expect_err("queued other frame must fail");
        assert!(
            matches!(same_err, WriteFailure::Poisoned(_)),
            "queued receipt must fail poisoned, got {same_err:?}"
        );
        assert!(
            matches!(other_err, WriteFailure::Poisoned(_)),
            "unrelated session receipt must fail poisoned, got {other_err:?}"
        );

        let late = gate.enqueue(&slot, 3, Lane::Data, raw_mb(b'D', 64)).await;
        assert!(
            matches!(late, Err(SubmitError::Poisoned(_))),
            "poisoned carrier must reject all later submissions, got {late:?}"
        );
        gate.wait_task_done().await;
        assert_eq!(writes.load(Ordering::SeqCst), 1, "failed frame must not be retried");
        assert!(dropped.load(Ordering::SeqCst), "poisoned writer must be dropped, not reused");
        let stats = gate.stats();
        assert!(stats.poisoned);
        assert_eq!(stats.queued_data_frames, 0);
        assert_eq!(stats.queued_control_frames, 0);
        assert_eq!(stats.outstanding_data_bytes, 0);
        assert_eq!(stats.outstanding_control_bytes, 0);
        assert_eq!(stats.written_frames, 0, "failed frame is not reported as written");
    }

    struct PendingWriter {
        write_started: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl Writer for PendingWriter {
        fn write_multi_buffer<'a>(
            &'a mut self,
            _mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
            self.write_started.store(true, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
    }

    impl Drop for PendingWriter {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    /// 验收 9/10：底层写永久 pending 时，带外中止取消在途写、失败全部回执，
    /// `close_and_abort` 在限时内 join 任务并释放底层 writer（不抢槽锁）。
    #[tokio::test]
    async fn abort_cancels_pending_write_out_of_band_and_fails_receipts() {
        let write_started = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(PendingWriter {
            write_started: Arc::clone(&write_started),
            dropped: Arc::clone(&dropped),
        }))));
        let gate = LaneGate::new();

        let first = gate
            .enqueue(&slot, 1, Lane::Control, raw_mb(b'N', 64))
            .await
            .expect("first frame admitted");
        wait_until("pending write entered", || {
            write_started.load(Ordering::SeqCst) && gate.stats().in_flight
        })
        .await;
        let queued = gate
            .enqueue(&slot, 2, Lane::Data, raw_mb(b'D', 64))
            .await
            .expect("queued frame admitted");

        tokio::time::timeout(Duration::from_secs(2), gate.close_and_abort())
            .await
            .expect("close_and_abort must not block on a permanently pending carrier write");

        let first_err = first.await_write().await.expect_err("in-flight write aborted");
        assert!(
            matches!(first_err, WriteFailure::Aborted),
            "cancelled in-flight write must report CarrierAborted, got {first_err:?}"
        );
        let queued_err = queued.await_write().await.expect_err("queued frame rejected");
        assert!(
            matches!(queued_err, WriteFailure::Aborted | WriteFailure::Closed),
            "queued frame must be rejected on abort, got {queued_err:?}"
        );
        assert!(dropped.load(Ordering::SeqCst), "aborted carrier writer must be dropped");
        let late = gate.enqueue(&slot, 3, Lane::Data, raw_mb(b'X', 64)).await;
        assert!(
            matches!(late, Err(SubmitError::Aborted)),
            "aborted carrier rejects all later submissions, got {late:?}"
        );
        let stats = gate.stats();
        assert!(stats.aborted);
        assert_eq!(stats.outstanding_data_bytes, 0);
        assert_eq!(stats.outstanding_control_bytes, 0);
        assert_eq!(stats.written_frames, 0);
        assert!(stats.queued_control_frames == 0 && stats.queued_data_frames == 0);
    }
}
