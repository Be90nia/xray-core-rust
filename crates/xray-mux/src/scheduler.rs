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
//! - **身份绑定**：调度键 = [`SessionKey`]（wire id + RegistrationToken，GH #140 残余
//!   3）——不依赖「wire id 本 Carrier 内不复用」（GH #128）这条约定：未来任何 carrier 允许复用 wire
//!   id 时，调度队列/预算也不会同 wire id 撞键；RegistrationToken 的 精确路由/摘除仍在
//!   [`crate::session::SessionManager`] 校验。
//! - **显式 join**：writer 任务的句柄存进 `Carrier`（残余 1），`close_and_abort` /
//!   `close_and_drain` 显式 join 并把 join 结果带回停机报告，不留隐式 detach。
//! - **注入时钟**：队头年龄 / 控制等待指标取时走 `skeleton::clock`（残余 2）， 生产
//!   `SystemClock`，测试注入 `MockClock` 冻结时间线。

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use skeleton::clock::{Clock, SystemClock};
use skeleton_infra::fx::{Spawned, TaskError};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};
use xray_buf::{
    io::{self as buf_io, Writer},
    multi::MultiBuffer,
};
use xray_frame::scope::ScopeRef;

use crate::{
    lanes::{CONTROL_BURST, Lane},
    session::RegistrationToken,
};

/// 调度键：wire id + 注册身份（GH #140 残余 3）。
///
/// wire id 在本 Carrier 内不复用（GH #128），但调度身份不依赖该约定：键内并入
/// [`RegistrationToken`] 后，即使未来某 carrier 允许 wire id 复用，两代会话的
/// 队列与预算也互不串（杜绝调度层撞键）。`UNREGISTERED` = 无注册面的帧
/// （对端未知会话的 End 回执等）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct SessionKey {
    wire: u16,
    registration: RegistrationToken,
}

impl SessionKey {
    pub(crate) const fn new(wire: u16, registration: RegistrationToken) -> Self {
        Self { wire, registration }
    }

    /// 无注册身份的调度键（对端未知会话回帧等）。
    #[cfg(test)]
    pub(crate) const fn unregistered(wire: u16) -> Self {
        Self { wire, registration: RegistrationToken::UNREGISTERED }
    }

    pub(crate) const fn wire(&self) -> u16 {
        self.wire
    }

    pub(crate) const fn registration(&self) -> RegistrationToken {
        self.registration
    }
}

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
    key: SessionKey,
    seq: u64,
    lane: Lane,
    bytes: usize,
    rx: oneshot::Receiver<Result<(), WriteFailure>>,
}

#[allow(dead_code, reason = "入队回执身份字段供调度测试与观测面消费")]
impl EnqueueReceipt {
    pub(crate) fn session(&self) -> u16 {
        self.key.wire()
    }

    pub(crate) fn registration(&self) -> RegistrationToken {
        self.key.registration()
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
                key: self.key,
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
    key: SessionKey,
    seq: u64,
    lane: Lane,
    bytes: usize,
}

#[allow(dead_code, reason = "本地写完成回执身份字段供调度测试与观测面消费")]
impl WriteReceipt {
    pub(crate) fn session(&self) -> u16 {
        self.key.wire()
    }

    pub(crate) fn registration(&self) -> RegistrationToken {
        self.key.registration()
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
    /// 队头年龄（GH #140 残余 2）：仍在排队的最老帧从入队到现在的时长；
    /// 队列为空 = `None`。年龄只覆盖队列内等待（不含在途写）。
    pub oldest_pending_age: Option<Duration>,
    /// 控制帧排队等待计数：经队列被调度落盘的控制帧数（含瞬时排队）。
    pub control_waits: u64,
    /// 控制帧排队等待累计时长（入队 → 被调度取出）。
    pub control_wait_total: Duration,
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
    key: SessionKey,
    lane: Lane,
    bytes: usize,
    /// 入队时刻（注入时钟面）：队头年龄与控制等待计时的起点。
    enqueued_at: Instant,
    mb: MultiBuffer,
    tx: oneshot::Sender<Result<(), WriteFailure>>,
}

struct InFlight {
    key: SessionKey,
    lane: Lane,
    bytes: usize,
}

struct CarrierState {
    status: Status,
    task: TaskState,
    next_seq: u64,
    queues: HashMap<SessionKey, VecDeque<QueuedItem>>,
    /// 有排队帧的会话（每会话至多一项，轮转用）。
    order: VecDeque<SessionKey>,
    /// 含在途帧的全局/每会话占用（准入记账；终态回执才释放）。
    outstanding: Usage,
    session_outstanding: HashMap<SessionKey, Usage>,
    /// 仅在队列里（不含在途）的占用（指标）。
    queued: Usage,
    in_flight: Option<InFlight>,
    control_burst: u32,
    written_frames: u64,
    written_bytes: u64,
    /// 控制帧排队等待计数/累计时长（调度取出时累计，GH #140 残余 2）。
    control_waits: u64,
    control_wait_total: Duration,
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
            control_waits: 0,
            control_wait_total: Duration::ZERO,
        }
    }
}

enum LimitDecision {
    Admit,
    Wait,
    TooLarge(usize),
}

impl CarrierState {
    fn check_limit(&self, key: SessionKey, lane: Lane, bytes: usize) -> LimitDecision {
        let per_session = self.session_outstanding.get(&key).copied().unwrap_or_default();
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
        let key = item.key;
        let lane = item.lane;
        let bytes = item.bytes;
        let entry = self.queues.entry(key).or_insert_with(|| {
            self.order.push_back(key);
            VecDeque::new()
        });
        entry.push_back(item);
        self.outstanding.add(lane, bytes);
        self.queued.add(lane, bytes);
        self.session_outstanding.entry(key).or_default().add(lane, bytes);
    }

    /// 取出下一个待写帧（`now` = 注入时钟取时，控制等待计时用）。
    fn pop_next(&mut self, now: Instant) -> Option<QueuedItem> {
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
            let Some(key) = self.order.remove(index) else {
                continue;
            };
            let mut queue = self.queues.remove(&key)?;
            let item = queue.pop_front()?;
            if !queue.is_empty() {
                self.queues.insert(key, queue);
                self.order.push_back(key);
            }
            if lane == Lane::Control {
                self.control_burst = self.control_burst.saturating_add(1);
                // 控制帧排队等待计时（GH #140 残余 2）：入队 → 被调度取出。
                self.control_waits = self.control_waits.saturating_add(1);
                let waited = now.saturating_duration_since(item.enqueued_at);
                self.control_wait_total = self.control_wait_total.saturating_add(waited);
            } else {
                self.control_burst = 0;
            }
            self.queued.sub(item.lane, item.bytes);

            self.in_flight = Some(InFlight { key: item.key, lane: item.lane, bytes: item.bytes });
            return Some(item);
        }
        None
    }

    fn release_outstanding(&mut self, key: SessionKey, lane: Lane, bytes: usize) {
        self.outstanding.sub(lane, bytes);
        let remove = match self.session_outstanding.get_mut(&key) {
            Some(usage) => {
                usage.sub(lane, bytes);
                usage.is_zero()
            },
            None => false,
        };
        if remove {
            self.session_outstanding.remove(&key);
        }
    }

    /// 取出全部排队帧并释放它们（以及记账）的占用；待在锁外发送失败回执。
    fn drain_queued(&mut self) -> Vec<QueuedItem> {
        let mut drained = Vec::new();
        for (_, mut queue) in self.queues.drain() {
            while let Some(item) = queue.pop_front() {
                self.outstanding.sub(item.lane, item.bytes);
                self.queued.sub(item.lane, item.bytes);
                let remove = match self.session_outstanding.get_mut(&item.key) {
                    Some(usage) => {
                        usage.sub(item.lane, item.bytes);
                        usage.is_zero()
                    },
                    None => false,
                };
                if remove {
                    self.session_outstanding.remove(&item.key);
                }
                drained.push(item);
            }
        }
        self.order.clear();
        drained
    }

    fn release_in_flight(&mut self) {
        if let Some(inflight) = self.in_flight.take() {
            self.release_outstanding(inflight.key, inflight.lane, inflight.bytes);
        }
    }

    #[allow(dead_code, reason = "观测快照仅由指标/测试面读取")]
    fn stats(&self, now: Instant) -> CarrierStats {
        // 队头年龄 = 各会话队头中最老帧的排队时长（order 与非空队列一一对应）。
        let oldest_pending_age = self
            .order
            .iter()
            .filter_map(|key| self.queues.get(key).and_then(VecDeque::front))
            .map(|item| item.enqueued_at)
            .min()
            .map(|enqueued_at| now.saturating_duration_since(enqueued_at));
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
            oldest_pending_age,
            control_waits: self.control_waits,
            control_wait_total: self.control_wait_total,
        }
    }
}

/// carrier writer 任务 join 结果（停机报告面，GH #140 残余 1）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WriterJoinOutcome {
    /// 未启动过 writer 任务（无帧提交过）。
    NotStarted,
    /// 任务收束且 join 成功（正常退出：写完收束 / abort 取消收束 / 毒化收束）。
    Finished,
    /// 任务被账本 abort（cancel 档经 AbortHandle 生效）。
    Cancelled,
    /// 任务体 panic（消息已由 udf 归一为 String）。
    Panicked(String),
    /// 排空截止已过 ⇒ 升级取消档（abort_now），任务终止已确认。
    TimedOut,
}

/// carrier 关闭停机报告：`close_and_abort` / `close_and_drain` 的 join 结果
/// （GH #140 残余 1：停机报告含 join 结果）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CarrierShutdownReport {
    pub join: WriterJoinOutcome,
}

/// 单 carrier 的调度器共享状态。`changed` 是容量/队列/状态变更唤醒源，
/// `abort_tx` 是带外中止信号（不触碰 writer 槽）。
pub(crate) struct Carrier {
    state: Mutex<CarrierState>,
    /// 唯一 writer 任务的显式 join 句柄（GH #140 残余 1）：close/done 路径
    /// 显式 join，不留隐式 detach。生命周期仍归 scope 账本托管，本句柄只管
    /// 「等它收束并取回结果」。
    writer_task: Mutex<Option<Spawned<()>>>,
    changed: watch::Sender<u64>,
    abort_tx: watch::Sender<bool>,
    /// 注入时钟（skeleton::clock）：队头年龄/控制等待指标取时唯一源。
    clock: Arc<dyn Clock>,
}

impl Default for Carrier {
    fn default() -> Self {
        let (changed, _) = watch::channel(0u64);
        let (abort_tx, _) = watch::channel(false);
        Self {
            state: Mutex::new(CarrierState::default()),
            writer_task: Mutex::new(None),
            changed,
            abort_tx,
            clock: Arc::new(SystemClock),
        }
    }
}

impl Carrier {
    /// 注入时钟构造（测试面：MockClock 冻结时间线做确定性指标断言）。
    #[cfg(test)]
    pub(crate) fn with_clock(clock: Arc<dyn Clock>) -> Self {
        let (changed, _) = watch::channel(0u64);
        let (abort_tx, _) = watch::channel(false);
        Self {
            state: Mutex::new(CarrierState::default()),
            writer_task: Mutex::new(None),
            changed,
            abort_tx,
            clock,
        }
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
        key: SessionKey,
        lane: Lane,
        mb: MultiBuffer,
    ) -> Result<EnqueueReceipt, SubmitError> {
        let bytes = mb.len();
        cadence::bump(&cadence::CARRIER_ENQUEUE_SUBMITS);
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
                    match state.check_limit(key, lane, bytes) {
                        LimitDecision::TooLarge(limit) => {
                            Err(SubmitError::TooLarge { lane, bytes, limit })
                        },
                        LimitDecision::Wait => Ok(None),
                        LimitDecision::Admit => {
                            let seq = state.next_seq;
                            state.next_seq = state.next_seq.wrapping_add(1);
                            let (tx, rx) = oneshot::channel();
                            let frame = pending_mb.take().unwrap_or_default();
                            let enqueued_at = self.clock.now_instant();
                            state.enqueue_item(QueuedItem {
                                key,
                                lane,
                                bytes,
                                enqueued_at,
                                mb: frame,
                                tx,
                            });
                            if state.task == TaskState::Idle {
                                state.task = TaskState::Running;
                                spawn_needed = true;
                            }
                            enqueued = true;
                            Ok(Some(EnqueueReceipt { key, seq, lane, bytes, rx }))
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
                        self.spawn_writer_task(slot, scope_ref);
                    }
                    return Ok(receipt);
                },
                Ok(None) => {
                    cadence::bump(&cadence::CARRIER_ENQUEUE_WAITED);
                    if wait_rx.changed().await.is_err() {
                        return Err(SubmitError::Closed);
                    }
                },
            }
        }
    }

    /// 创建并登记唯一 writer 任务（句柄存进 Carrier，close/done 路径显式 join）。
    fn spawn_writer_task(
        self: &Arc<Self>,
        slot: &Arc<AsyncMutex<Option<Box<dyn Writer>>>>,
        scope_ref: &ScopeRef,
    ) {
        let carrier = Arc::clone(self);
        let slot = Arc::clone(slot);
        // 句柄存进 Carrier（残余 1）：close/done 路径显式 join，不把 Spawned
        // 丢掉造成「结果无人接收」的隐式 detach。
        match scope_ref.spawn(async move {
            writer_loop(carrier, slot).await;
        }) {
            Ok(handle) => *self.writer_task.lock() = Some(handle),
            Err(err) => self.fail_spawn(format!("mux writer task spawn rejected: {err}")),
        }
    }

    /// 提交完整帧并等待本地写完成。
    ///
    /// 空闲快路径：carrier 无排队/无在途且无活跃 writer 任务时，调用方直接取得
    /// 唯一 writer 槽写本帧（仍经车道预算准入与 in-flight 记账），免去 writer 任务
    /// 唤醒 + oneshot 回执两次任务切换（Go client 直写 / server controlLoop 同型
    /// 的低延迟形态）。发生排队、预算等待或槽不可用时整帧落回 [`Self::enqueue`]
    /// 有界调度路径；控制优先、每会话 FIFO、背压、毒化与取消语义不变。
    pub(crate) async fn write_frame(
        self: &Arc<Self>,
        slot: &Arc<AsyncMutex<Option<Box<dyn Writer>>>>,
        scope_ref: &ScopeRef,
        key: SessionKey,
        lane: Lane,
        mb: MultiBuffer,
    ) -> Result<(), String> {
        let bytes = mb.len();
        let direct_writer = {
            let mut state = self.state.lock();
            let idle = matches!(state.status, Status::Open)
                && state.task == TaskState::Idle
                && state.in_flight.is_none()
                && state.queues.is_empty();
            if idle && matches!(state.check_limit(key, lane, bytes), LimitDecision::Admit) {
                match slot.try_lock() {
                    Ok(mut slot_guard) => match slot_guard.take() {
                        Some(writer) => {
                            state.next_seq = state.next_seq.wrapping_add(1);
                            state.in_flight = Some(InFlight { key, lane, bytes });
                            state.outstanding.add(lane, bytes);
                            state.session_outstanding.entry(key).or_default().add(lane, bytes);
                            state.task = TaskState::Running;
                            Some(writer)
                        },
                        None => None,
                    },
                    Err(_) => None,
                }
            } else {
                None
            }
        };
        let Some(mut writer) = direct_writer else {
            return self.write_frame_via_queue(slot, scope_ref, key, lane, mb).await;
        };

        let mut guard = DirectWriteGuard { carrier: Arc::clone(self), completed: false };
        let mut abort_rx = self.abort_tx.subscribe();
        enum DirectOutcome {
            Write(buf_io::Result<()>),
            Aborted,
        }
        let outcome = tokio::select! {
            biased;
            _ = wait_aborted(&mut abort_rx) => DirectOutcome::Aborted,
            // bd lqvkk 写聚合：carrier 写端套写聚合壳时 poll_write Ok ≠ 已到
            // wire——mux 帧调度是请求-响应因果（对端收不到帧不回帧，writer
            // 任务挂下一帧 select 无人驱动 flush ⇒ 死锁）。每帧写后推净。
            result = async {
                writer.write_multi_buffer(mb).await?;
                writer.flush_pending().await.map_err(buf_io::Error::WriteIo)
            } => DirectOutcome::Write(result),
        };
        guard.completed = true;
        match outcome {
            DirectOutcome::Write(Ok(())) => {
                cadence::write_done(bytes, true);
                cadence::maybe_start_dump();
                self.finish_direct_success(writer, slot, scope_ref, bytes);
                Ok(())
            },
            DirectOutcome::Write(Err(err)) => {
                drop(writer);
                let reason = format!("mux carrier write failed: {err}");
                let (drained, failure) = self.poison_in_flight(reason);
                self.state.lock().task = TaskState::Done;
                self.bump_changed();
                for item in drained {
                    let _ = item.tx.send(Err(failure.clone()));
                }
                Err(failure.to_string())
            },
            DirectOutcome::Aborted => {
                drop(writer);
                let (drained, failure) = self.abort_in_flight();
                self.state.lock().task = TaskState::Done;
                self.bump_changed();
                for item in drained {
                    let _ = item.tx.send(Err(failure.clone()));
                }
                Err(failure.to_string())
            },
        }
    }

    /// 生产回退路径：经 [`Self::enqueue`] 排队并等待写回执（错误文本与旧
    /// `SharedWriter` 映射一致）。
    async fn write_frame_via_queue(
        self: &Arc<Self>,
        slot: &Arc<AsyncMutex<Option<Box<dyn Writer>>>>,
        scope_ref: &ScopeRef,
        key: SessionKey,
        lane: Lane,
        mb: MultiBuffer,
    ) -> Result<(), String> {
        let bytes = mb.len();
        let receipt =
            self.enqueue(slot, scope_ref, key, lane, mb).await.map_err(|e| e.to_string())?;
        receipt
            .await_write()
            .await
            .map(|_| cadence::write_done(bytes, false))
            .map_err(|e| e.to_string())
    }

    /// 直写成功收尾（同步、无 await）：记写入统计、归还 writer 槽并决定停靠
    /// （无排队 ⇒ task Idle 交回空闲快路径）或有排队 ⇒ 接力唯一 writer 任务。
    fn finish_direct_success(
        self: &Arc<Self>,
        writer: Box<dyn Writer>,
        slot: &Arc<AsyncMutex<Option<Box<dyn Writer>>>>,
        scope_ref: &ScopeRef,
        bytes: usize,
    ) {
        let mut writer = Some(writer);
        let mut handoff = false;
        let mut drained = Vec::new();
        let mut failure: Option<WriteFailure> = None;
        {
            let mut state = self.state.lock();
            state.release_in_flight();
            state.written_frames = state.written_frames.wrapping_add(1);
            state.written_bytes = state.written_bytes.wrapping_add(bytes as u64);
            if matches!(state.status, Status::Open) {
                let returned = match slot.try_lock() {
                    Ok(mut slot_guard) if slot_guard.is_none() => {
                        *slot_guard = writer.take();
                        true
                    },
                    _ => false,
                };
                if returned {
                    if state.queues.is_empty() {
                        state.task = TaskState::Idle;
                    } else {
                        handoff = true;
                    }
                } else {
                    let reason =
                        "mux direct writer could not return writer to carrier slot".to_string();
                    state.status = Status::Poisoned(reason);
                    failure = Some(state.status.failure());
                    drained = state.drain_queued();
                    state.task = TaskState::Done;
                }
            } else {
                state.task = TaskState::Done;
            }
        }
        drop(writer);
        if handoff {
            self.spawn_writer_task(slot, scope_ref);
        }
        if let Some(failure) = failure {
            for item in drained {
                let _ = item.tx.send(Err(failure.clone()));
            }
        }
        self.bump_changed();
    }

    /// 带外中止（同步、幂等）：停止准入、取消在途写、拒绝全部排队帧。
    /// **不**请求 writer 槽的锁，因此底层写永久 pending 时也能立即调用。
    /// 中止强于关准入：已关闸（Closed）的 carrier 被中止时升级为 Aborted，
    /// 在途/后续回执统一报 Aborted（取消档语义压过关闸档）。
    pub(crate) fn abort_now(&self) {
        self.abort_tx.send_replace(true);
        let (drained, failure) = {
            let mut state = self.state.lock();
            if matches!(state.status, Status::Open | Status::Closed) {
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

    /// 关准入（ADR-0004 关闸档对应面）：停止接纳新提交、拒绝全部排队帧；
    /// 在途帧继续自然写完（writer 任务随后 Stop 收束）。强制停机走
    /// [`Self::abort_now`]（会取消在途写）。生产停机链经
    /// [`Self::close_and_drain`] 先走本档。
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

    /// 排空 join 面（ADR-0004 drain 档对应面，GH #140 残余 4）：限时等 writer
    /// 任务把在途帧写完并收束；截止已过 ⇒ 升级取消档（abort_now，不抢槽锁）
    /// 并确认任务终止。准入关闭由调用方先走 [`Self::close_admission`]（关闸档）。
    pub(crate) async fn drain_writer_task(&self, drain_timeout: Duration) -> WriterJoinOutcome {
        let join = match self.take_writer_task() {
            Some(handle) => {
                // join 消费句柄；Elapsed 时句柄随 future 丢弃（Drop 不 abort，
                // 账本仍托管），任务终止由下方 abort_now + wait_task_done 确认。
                match tokio::time::timeout(drain_timeout, handle.join()).await {
                    Ok(Ok(())) => WriterJoinOutcome::Finished,
                    Ok(Err(TaskError::Cancelled)) => WriterJoinOutcome::Cancelled,
                    Ok(Err(TaskError::Panicked(msg))) => WriterJoinOutcome::Panicked(msg),
                    // join 无截止面：TimedOut 只可能来自账本侧 abort，归 Cancelled。
                    Ok(Err(TaskError::TimedOut)) => WriterJoinOutcome::Cancelled,
                    Err(_elapsed) => {
                        self.abort_now();
                        self.wait_task_done().await;
                        WriterJoinOutcome::TimedOut
                    },
                }
            },
            None => {
                // 无独立 writer 任务句柄：可能是调用方直写在途（task Running）。
                // 有界等它收束（直写完成回 Idle/Done，或接力 spawn 出新句柄）。
                let wait = async {
                    let mut rx = self.changed.subscribe();
                    let mut saw_running = false;
                    loop {
                        if let Some(handle) = self.take_writer_task() {
                            break match handle.join().await {
                                Ok(()) => WriterJoinOutcome::Finished,
                                Err(TaskError::Cancelled) => WriterJoinOutcome::Cancelled,
                                Err(TaskError::Panicked(msg)) => WriterJoinOutcome::Panicked(msg),
                                Err(TaskError::TimedOut) => WriterJoinOutcome::Cancelled,
                            };
                        }
                        let running = matches!(self.state.lock().task, TaskState::Running);
                        if !running {
                            break if saw_running {
                                WriterJoinOutcome::Finished
                            } else {
                                WriterJoinOutcome::NotStarted
                            };
                        }
                        saw_running = true;
                        if rx.changed().await.is_err() {
                            break WriterJoinOutcome::Finished;
                        }
                    }
                };
                match tokio::time::timeout(drain_timeout, wait).await {
                    Ok(outcome) => outcome,
                    Err(_) => {
                        self.abort_now();
                        self.wait_task_done().await;
                        WriterJoinOutcome::TimedOut
                    },
                }
            },
        };
        self.bump_changed();
        join
    }

    /// 取出 writer 任务句柄（join 消费面）；未启动 = None。
    fn take_writer_task(&self) -> Option<Spawned<()>> {
        self.writer_task.lock().take()
    }

    /// 显式 join 唯一 writer 任务并归一结果（取消档直连收束面，GH #140 残余 1）。
    /// 生产取消档走 `close()` 的 abort_now + done 分支 drain join；本面供
    /// 测试直连验证 join 结果归一。
    #[cfg(test)]
    pub(crate) async fn join_writer_task(&self) -> WriterJoinOutcome {
        let outcome = match self.take_writer_task() {
            None => WriterJoinOutcome::NotStarted,
            Some(handle) => match handle.join().await {
                Ok(()) => WriterJoinOutcome::Finished,
                Err(TaskError::Cancelled) => WriterJoinOutcome::Cancelled,
                Err(TaskError::Panicked(msg)) => WriterJoinOutcome::Panicked(msg),
                // join 无截止面：TimedOut 只可能来自账本侧 abort，归 Cancelled。
                Err(TaskError::TimedOut) => WriterJoinOutcome::Cancelled,
            },
        };
        // join 完成 ⇒ 任务已终局（TaskExitGuard 已落 Done）；补一次唤醒让
        // wait_task_done 的轮询者立即返回。
        self.bump_changed();
        outcome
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

    /// 写任务在途被中止：状态置 Aborted（含关闸后升级）+ 释放在途记账 + 清空排队。
    fn abort_in_flight(&self) -> (Vec<QueuedItem>, WriteFailure) {
        self.abort_tx.send_replace(true);
        let drained = {
            let mut state = self.state.lock();
            if matches!(state.status, Status::Open | Status::Closed) {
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
        let now = self.clock.now_instant();
        let mut state = self.state.lock();
        if !matches!(state.status, Status::Open) {
            return PopOutcome::Stop;
        }
        match state.pop_next(now) {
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
        let now = self.clock.now_instant();
        self.state.lock().stats(now)
    }
}

enum PopOutcome {
    Item(QueuedItem),
    Idle,
    Stop,
}

struct TaskExitGuard(Option<Arc<Carrier>>);

impl TaskExitGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TaskExitGuard {
    fn drop(&mut self) {
        if let Some(carrier) = self.0.take() {
            carrier.on_task_exit();
        }
    }
}

/// 空闲直写保护：直接写 future 在物理写挂起时被取消（可能已写出部分字节）
/// ⇒ 按 carrier 毒化收口并失败全部排队回执（与 writer 任务取消/失败同语义）。
struct DirectWriteGuard {
    carrier: Arc<Carrier>,
    completed: bool,
}

impl Drop for DirectWriteGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let (drained, failure) =
            self.carrier.poison_in_flight("mux direct carrier write cancelled".to_string());
        self.carrier.state.lock().task = TaskState::Done;
        self.carrier.bump_changed();
        for item in drained {
            let _ = item.tx.send(Err(failure.clone()));
        }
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

/// 唯一 writer 任务：只在有排队帧时持有 writer；队列清空即把 writer 归槽、落
/// task Idle 并退出（空闲帧由调用方直写快路径处理）。
async fn writer_loop(carrier: Arc<Carrier>, slot: Arc<AsyncMutex<Option<Box<dyn Writer>>>>) {
    let mut exit_guard = TaskExitGuard(Some(Arc::clone(&carrier)));
    let mut abort_rx = carrier.abort_tx.subscribe();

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
                cadence::bump(&cadence::WRITER_LOOP_ITEMS);
                let QueuedItem { bytes, mb, tx, .. } = item;
                let result = tokio::select! {
                    biased;
                    _ = wait_aborted(&mut abort_rx) => None,
                    // bd lqvkk 写聚合：同 direct 快路径——每帧写后推净下游
                    // 聚合/BufWriter 缓冲，保帧因果。
                    res = async {
                        writer.write_multi_buffer(mb).await?;
                        writer.flush_pending().await.map_err(buf_io::Error::WriteIo)
                    } => Some(res),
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
                // 空闲停靠：归还 writer 槽后若仍 Open 且无排队 ⇒ task Idle 退出，
                // 下一帧可走调用方直写快路径（不长期占 writer 任务）。
                let mut slot_guard = slot.lock().await;
                if slot_guard.is_some() {
                    drop(slot_guard);
                    drop(writer);
                    let (drained, failure) = carrier.poison_in_flight(
                        "mux carrier writer slot is not empty when parking".to_string(),
                    );
                    for item in drained {
                        let _ = item.tx.send(Err(failure.clone()));
                    }
                    return;
                }
                *slot_guard = Some(writer);
                drop(slot_guard);
                let parked = {
                    let mut state = carrier.state.lock();
                    if matches!(state.status, Status::Open) && state.queues.is_empty() {
                        // 本任务即将退出：清掉自身完成句柄，避免后续 drain 误把
                        // 已退出的旧任务当成在途 writer 来 join。
                        carrier.writer_task.lock().take();
                        state.task = TaskState::Idle;
                        true
                    } else {
                        false
                    }
                };
                if parked {
                    carrier.bump_changed();
                    exit_guard.disarm();
                    return;
                }
                // 停靠窗口出现新排队或状态关停/中止：取回 writer 回循环顶收口。
                let mut slot_guard = slot.lock().await;
                match slot_guard.take() {
                    Some(w) => {
                        drop(slot_guard);
                        writer = w;
                    },
                    None => {
                        drop(slot_guard);
                        let (drained, failure) = carrier.poison_in_flight(
                            "mux carrier writer slot is empty after park".to_string(),
                        );
                        for item in drained {
                            let _ = item.tx.send(Err(failure.clone()));
                        }
                        return;
                    },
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

/// mux 节律/唤醒计数面（实验取证：vless_mux 对 Go 差距主导项定位）。
///
/// 默认零成本路径 = Relaxed `fetch_add`（~2ns/事件，语义无影响，与
/// bridge-tax 实验同款口径）；dump 线程仅当 `XRAY_MUX_CADENCE_DUMP`
/// 非空时启动（3s 周期 eprintln 进程累计，进程角色由 log 文件区分）。
// pub：A1 直派归因诊断计数（DIRECT_*）由 xray-core wiring 侧打点（bd 5nzi5），
// instrumentation-only，不构成稳定 API 面。
pub mod cadence {
    use std::sync::{
        LazyLock, OnceLock,
        atomic::{AtomicU64, Ordering},
    };

    /// 字节量直方图桶数：log2(bytes)，覆盖 1B..64MiB。
    const HIST_BYTES: usize = 27;
    /// 间隔直方图桶数：log2(ns)，覆盖 1ns..17s。
    const HIST_GAP: usize = 35;

    pub static CARRIER_WRITE_CALLS: AtomicU64 = AtomicU64::new(0);
    pub static CARRIER_WRITE_BYTES: AtomicU64 = AtomicU64::new(0);
    pub static CARRIER_DIRECT_WRITES: AtomicU64 = AtomicU64::new(0);
    pub static CARRIER_QUEUE_WRITES: AtomicU64 = AtomicU64::new(0);
    /// A1 直派命中数（dispatch_direct 返回直连 Link；bd 5nzi5 归因诊断）。
    pub static DIRECT_DISPATCH_HITS: AtomicU64 = AtomicU64::new(0);
    /// A1 直派分环节回退计数（bd 5nzi5 归因诊断；xray-core wiring 侧打点）。
    pub static DIRECT_FALL_SNIFF: AtomicU64 = AtomicU64::new(0);
    pub static DIRECT_FALL_UDP: AtomicU64 = AtomicU64::new(0);
    pub static DIRECT_FALL_ADMIT: AtomicU64 = AtomicU64::new(0);
    pub static DIRECT_FALL_ROUTE: AtomicU64 = AtomicU64::new(0);
    pub static DIRECT_FALL_NO_DIAL: AtomicU64 = AtomicU64::new(0);
    pub static DIRECT_FALL_DIAL: AtomicU64 = AtomicU64::new(0);
    pub static DIRECT_CALLS: AtomicU64 = AtomicU64::new(0);
    pub static CARRIER_ENQUEUE_SUBMITS: AtomicU64 = AtomicU64::new(0);
    pub static CARRIER_ENQUEUE_WAITED: AtomicU64 = AtomicU64::new(0);
    pub static WRITER_LOOP_ITEMS: AtomicU64 = AtomicU64::new(0);
    pub static BATCH_CALLS: AtomicU64 = AtomicU64::new(0);
    pub static NEW_FRAMES: AtomicU64 = AtomicU64::new(0);
    pub static BATCH_FRAMES: [AtomicU64; 4] = {
        #[allow(clippy::declare_interior_mutable_const)]
        const Z: AtomicU64 = AtomicU64::new(0);
        [Z; 4]
    };
    pub static PUMP_PULLS: AtomicU64 = AtomicU64::new(0);
    pub static PUMP_PULL_BYTES: AtomicU64 = AtomicU64::new(0);
    pub static FRAME_READS: AtomicU64 = AtomicU64::new(0);
    pub static FRAME_PAYLOAD_BYTES: AtomicU64 = AtomicU64::new(0);

    pub static WRITE_BYTES_HIST: [AtomicU64; HIST_BYTES] = hist_zeros();
    pub static PULL_BYTES_HIST: [AtomicU64; HIST_BYTES] = hist_zeros();
    pub static WRITE_GAP_HIST: [AtomicU64; HIST_GAP] = hist_zeros();
    pub static PULL_GAP_HIST: [AtomicU64; HIST_GAP] = hist_zeros();

    const fn hist_zeros<const N: usize>() -> [AtomicU64; N] {
        #[allow(clippy::declare_interior_mutable_const)]
        const Z: AtomicU64 = AtomicU64::new(0);
        [Z; N]
    }

    static LAST_WRITE_NS: AtomicU64 = AtomicU64::new(0);
    static LAST_PULL_NS: AtomicU64 = AtomicU64::new(0);
    // 测量装置取单调原点（Instant）作时间轴，非业务时钟依赖（XRAY_MUX_CADENCE
    // instrumentation-only，bd 5nzi5）。
    #[allow(
        clippy::disallowed_methods,
        reason = "埋点装置（bd 5nzi5 cadence）：dump 时间轴取单调原点 Instant::now，非业务时钟语义；XRAY_MUX_CADENCE_DUMP=1 才激活"
    )]
    static T0: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);

    fn now_ns() -> u64 {
        (*T0).elapsed().as_nanos() as u64
    }

    #[inline]
    pub fn bump(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn add(c: &AtomicU64, n: u64) {
        c.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    fn hist(h: &[AtomicU64], v: u64) {
        let idx = (u64::BITS - v.max(1).leading_zeros()) as usize;
        let idx = idx.min(h.len() - 1);
        h[idx].fetch_add(1, Ordering::Relaxed);
    }

    /// carrier 写回合落盘（`direct` = 空闲快路径，false = 队列/writer 任务）。
    #[inline]
    pub fn write_done(bytes: usize, direct: bool) {
        bump(&CARRIER_WRITE_CALLS);
        add(&CARRIER_WRITE_BYTES, bytes as u64);
        hist(&WRITE_BYTES_HIST, bytes as u64);
        let now = now_ns();
        let prev = LAST_WRITE_NS.swap(now, Ordering::Relaxed);
        if prev != 0 {
            hist(&WRITE_GAP_HIST, now.saturating_sub(prev));
        }
        bump(if direct { &CARRIER_DIRECT_WRITES } else { &CARRIER_QUEUE_WRITES });
    }

    /// 泵一次非空拉取（pipe hop 代理：每秒次数 = 泵被独立唤醒率）。
    #[inline]
    pub fn pump_pull(bytes: usize) {
        bump(&PUMP_PULLS);
        add(&PUMP_PULL_BYTES, bytes as u64);
        hist(&PULL_BYTES_HIST, bytes as u64);
        let now = now_ns();
        let prev = LAST_PULL_NS.swap(now, Ordering::Relaxed);
        if prev != 0 {
            hist(&PULL_GAP_HIST, now.saturating_sub(prev));
        }
    }

    /// 解帧面一帧（4 段读完成）。
    #[inline]
    pub fn frame_read(payload_bytes: usize) {
        bump(&FRAME_READS);
        add(&FRAME_PAYLOAD_BYTES, payload_bytes as u64);
    }

    fn fmt_hist(h: &[AtomicU64], unit: &str) -> String {
        let mut out = String::new();
        for (i, c) in h.iter().enumerate() {
            let n = c.load(Ordering::Relaxed);
            if n != 0 {
                if !out.is_empty() {
                    out.push(',');
                }
                out.push_str(&format!("2^{i}{unit}:{n}"));
            }
        }
        out
    }

    /// dump 线程懒启动（env 门；第一次计数点调用即生效）。
    pub fn maybe_start_dump() {
        static START: OnceLock<()> = OnceLock::new();
        START.get_or_init(|| {
            if std::env::var_os("XRAY_MUX_CADENCE_DUMP").is_none() {
                return;
            }
            let _ = std::thread::Builder::new().name("mux-cadence".into()).spawn(|| {
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    dump_now();
                }
            });
        });
    }

    // dump 走 stderr 是测量 harness 的解析契约（log 文件按角色分流后逐行抓
    // mux-cadence 前缀），非业务日志面（XRAY_MUX_CADENCE_DUMP=1 才激活）。
    #[allow(
        clippy::print_stderr,
        reason = "埋点装置（bd 5nzi5 cadence）：dump 走 stderr 是测量 harness 解析契约；XRAY_MUX_CADENCE_DUMP=1 才激活"
    )]
    pub fn dump_now() {
        let t = (*T0).elapsed().as_secs_f64();
        eprintln!(
            "mux-cadence t={t:.1} directnew={} dcalls={} fsniff={} fudp={} fadmit={} froute={} fnodial={} fdial={} carrier_wr(c={} b={} direct={} queued={}) enqueue(s={} waited={}) wloop_items={} wrb=[{}] wgap_ns=[{}] batch(c={} f1={} f2={} f3={} f4={}) newf={} pump(c={} b={}) pullb=[{}] pullgap_ns=[{}] frames(c={} payb={})",
            DIRECT_DISPATCH_HITS.load(Ordering::Relaxed),
            DIRECT_CALLS.load(Ordering::Relaxed),
            DIRECT_FALL_SNIFF.load(Ordering::Relaxed),
            DIRECT_FALL_UDP.load(Ordering::Relaxed),
            DIRECT_FALL_ADMIT.load(Ordering::Relaxed),
            DIRECT_FALL_ROUTE.load(Ordering::Relaxed),
            DIRECT_FALL_NO_DIAL.load(Ordering::Relaxed),
            DIRECT_FALL_DIAL.load(Ordering::Relaxed),
            CARRIER_WRITE_CALLS.load(Ordering::Relaxed),
            CARRIER_WRITE_BYTES.load(Ordering::Relaxed),
            CARRIER_DIRECT_WRITES.load(Ordering::Relaxed),
            CARRIER_QUEUE_WRITES.load(Ordering::Relaxed),
            CARRIER_ENQUEUE_SUBMITS.load(Ordering::Relaxed),
            CARRIER_ENQUEUE_WAITED.load(Ordering::Relaxed),
            WRITER_LOOP_ITEMS.load(Ordering::Relaxed),
            fmt_hist(&WRITE_BYTES_HIST, "B"),
            fmt_hist(&WRITE_GAP_HIST, "ns"),
            BATCH_CALLS.load(Ordering::Relaxed),
            BATCH_FRAMES[0].load(Ordering::Relaxed),
            BATCH_FRAMES[1].load(Ordering::Relaxed),
            BATCH_FRAMES[2].load(Ordering::Relaxed),
            BATCH_FRAMES[3].load(Ordering::Relaxed),
            NEW_FRAMES.load(Ordering::Relaxed),
            PUMP_PULLS.load(Ordering::Relaxed),
            PUMP_PULL_BYTES.load(Ordering::Relaxed),
            fmt_hist(&PULL_BYTES_HIST, "B"),
            fmt_hist(&PULL_GAP_HIST, "ns"),
            FRAME_READS.load(Ordering::Relaxed),
            FRAME_PAYLOAD_BYTES.load(Ordering::Relaxed),
        );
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

    /// 测试调度键：未注册身份（与既有用例的裸 wire id 等价）。
    fn key(wire: u16) -> SessionKey {
        SessionKey::unregistered(wire)
    }

    /// 测试调度键：显式代际号（键唯一性用例）。
    fn key_reg(wire: u16, generation: u64) -> SessionKey {
        SessionKey::new(wire, RegistrationToken::for_test(generation))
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
            .enqueue(&slot, key(0), Lane::Data, raw_mb(b'0', CHUNK))
            .await
            .expect("first frame admitted");
        wait_until("writer enters first frame", || gate.stats().in_flight).await;

        let mut data_receipts = Vec::new();
        for sid in 1..=7u16 {
            data_receipts.push(
                gate.enqueue(&slot, key(sid), Lane::Data, raw_mb(b'0' + sid as u8, CHUNK))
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
            waiting_gate.enqueue(&waiting_slot, key(8), Lane::Data, raw_mb(b'8', CHUNK)).await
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
            .enqueue(&slot, key(9), Lane::Control, raw_mb(b'E', 64))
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

        let first = gate
            .enqueue(&slot, key(0), Lane::Data, raw_mb(b'0', CHUNK))
            .await
            .expect("first frame");
        wait_until("writer enters first frame", || gate.stats().in_flight).await;

        let noisy_a = gate
            .enqueue(&slot, key(1), Lane::Data, raw_mb(b'A', CHUNK))
            .await
            .expect("noisy frame 1");
        let noisy_b = gate
            .enqueue(&slot, key(1), Lane::Data, raw_mb(b'B', CHUNK))
            .await
            .expect("noisy frame 2 within per-session budget");
        // 无关会话在单会话预算打满时仍能接纳
        let quiet = gate
            .enqueue(&slot, key(2), Lane::Data, raw_mb(b'Q', CHUNK))
            .await
            .expect("unrelated session admitted while noisy session saturated");

        // 同一会话第 3 帧超单会话上限（180KiB > 128KiB）→ 等待
        let waiting_gate = gate.clone();
        let waiting_slot = Arc::clone(&slot);
        let waiter = tokio::spawn(async move {
            waiting_gate.enqueue(&waiting_slot, key(1), Lane::Data, raw_mb(b'C', CHUNK)).await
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
            .enqueue(&slot, key(0), Lane::Control, raw_mb(b'C', 32))
            .await
            .expect("first control frame");
        wait_until("writer enters first frame", || gate.stats().in_flight).await;

        let mut receipts = vec![first];
        for _ in 0..(CONTROL_BURST as usize + EXTRA_CONTROLS) {
            receipts.push(
                gate.enqueue(&slot, key(1), Lane::Control, raw_mb(b'C', 32))
                    .await
                    .expect("control frame admitted within reserved budget"),
            );
        }
        let data = gate
            .enqueue(&slot, key(2), Lane::Data, raw_mb(b'D', 32))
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
        let blocker = gate
            .enqueue(&slot, key(0), Lane::Data, raw_mb(b'X', 16))
            .await
            .expect("blocker admitted");
        wait_until("writer enters blocker", || gate.stats().in_flight).await;

        let mut session7 = Vec::new();
        session7.push(
            gate.enqueue(&slot, key(7), Lane::Control, raw_mb(b'N', 16))
                .await
                .expect("New admitted"),
        );
        session7.push(
            gate.enqueue(&slot, key(7), Lane::Data, raw_mb(b'A', 16))
                .await
                .expect("data A admitted"),
        );
        session7.push(
            gate.enqueue(&slot, key(7), Lane::Data, raw_mb(b'B', 16))
                .await
                .expect("data B admitted"),
        );
        session7.push(
            gate.enqueue(&slot, key(7), Lane::Control, raw_mb(b'E', 16))
                .await
                .expect("End admitted behind data"),
        );
        let foreign_c = gate
            .enqueue(&slot, key(8), Lane::Control, raw_mb(b'C', 16))
            .await
            .expect("foreign control admitted");
        let foreign_f = gate
            .enqueue(&slot, key(8), Lane::Data, raw_mb(b'F', 16))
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
            .enqueue(&slot, key(1), Lane::Data, raw_mb(b'A', 1024))
            .await
            .expect("first frame admitted");
        wait_until("writer enters failing write", || entered.load(Ordering::SeqCst)).await;

        let queued_same = gate
            .enqueue(&slot, key(1), Lane::Data, raw_mb(b'B', 1024))
            .await
            .expect("same-session frame queued");
        let queued_other = gate
            .enqueue(&slot, key(2), Lane::Control, raw_mb(b'C', 128))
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

        let late = gate.enqueue(&slot, key(3), Lane::Data, raw_mb(b'D', 64)).await;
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
            .enqueue(&slot, key(1), Lane::Control, raw_mb(b'N', 64))
            .await
            .expect("first frame admitted");
        wait_until("pending write entered", || {
            write_started.load(Ordering::SeqCst) && gate.stats().in_flight
        })
        .await;
        let queued = gate
            .enqueue(&slot, key(2), Lane::Data, raw_mb(b'D', 64))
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
        let late = gate.enqueue(&slot, key(3), Lane::Data, raw_mb(b'X', 64)).await;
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

    // ========== GH #140 残余 1：writer 任务句柄显式 join，停机报告含 join 结果 ==========

    /// 残余 1a：`close_and_abort` 显式 join 存进 Carrier 的句柄——任务终止
    /// （writer Drop 先于 join 返回）后才报告 Finished，不留隐式 detach。
    #[tokio::test]
    async fn close_and_abort_joins_writer_task_and_reports_finished() {
        let write_started = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(PendingWriter {
            write_started: Arc::clone(&write_started),
            dropped: Arc::clone(&dropped),
        }))));
        let gate = LaneGate::new();

        let _ = gate
            .enqueue(&slot, key(1), Lane::Control, raw_mb(b'N', 64))
            .await
            .expect("frame admitted");
        wait_until("pending write entered", || {
            write_started.load(Ordering::SeqCst) && gate.stats().in_flight
        })
        .await;

        let report = tokio::time::timeout(Duration::from_secs(2), gate.close_and_abort())
            .await
            .expect("close_and_abort joins the writer task in time");
        assert_eq!(report.join, WriterJoinOutcome::Finished, "abort-cancelled task exits normally");
        assert!(dropped.load(Ordering::SeqCst), "join must wait for task exit (writer dropped)");
        // 二次关闭幂等：句柄已被消费，报告 NotStarted（不再悬挂）。
        let again = gate.close_and_abort().await;
        assert_eq!(again.join, WriterJoinOutcome::NotStarted);
    }

    /// 残余 1b：任务体 panic 的 join 结果进停机报告（旧实现句柄丢弃，panic
    /// 结果无人接收）。
    #[tokio::test]
    async fn join_reports_panicked_writer_task() {
        struct PanickingWriter {
            entered: Arc<AtomicBool>,
        }
        impl Writer for PanickingWriter {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
                let entered = Arc::clone(&self.entered);
                Box::pin(async move {
                    entered.store(true, Ordering::SeqCst);
                    panic!("boom-mux-writer");
                })
            }
        }
        let entered = Arc::new(AtomicBool::new(false));
        let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(PanickingWriter {
            entered: Arc::clone(&entered),
        }))));
        let gate = LaneGate::new();

        let _ = gate
            .enqueue(&slot, key(1), Lane::Data, raw_mb(b'D', 64))
            .await
            .expect("frame admitted");
        wait_until("panicking write entered", || entered.load(Ordering::SeqCst)).await;

        let report = tokio::time::timeout(Duration::from_secs(2), gate.close_and_abort())
            .await
            .expect("close_and_abort joins the panicking task in time");
        assert!(
            matches!(&report.join, WriterJoinOutcome::Panicked(msg) if msg.contains("boom-mux-writer")),
            "panic must surface in the shutdown report, got {:?}",
            report.join
        );
    }

    // ========== GH #140 残余 2：队头年龄 + 控制等待指标（注入时钟） ==========

    /// 残余 2：MockClock 冻结时间线——队头年龄随 advance 精确增长；控制帧
    /// 出队时等待计数/时长累计；数据帧不计入控制等待。
    #[tokio::test]
    async fn metrics_report_queue_age_and_control_wait() {
        use skeleton::clock::MockClock;

        let permits = Arc::new(Semaphore::new(0));
        let log = Arc::new(SyncMutex::new(Vec::new()));
        let dropped = Arc::new(AtomicBool::new(false));
        let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(GatedWriter {
            permits: Arc::clone(&permits),
            log: Arc::clone(&log),
            dropped: Arc::clone(&dropped),
        }))));
        let clock = Arc::new(MockClock::new());
        let gate = LaneGate::with_clock(clock.clone());

        let first = gate
            .enqueue(&slot, key(0), Lane::Data, raw_mb(b'0', 1024))
            .await
            .expect("first frame admitted");
        wait_until("writer enters first frame", || gate.stats().in_flight).await;

        let control = gate
            .enqueue(&slot, key(1), Lane::Control, raw_mb(b'E', 64))
            .await
            .expect("control frame queued behind in-flight write");
        assert_eq!(
            gate.stats().oldest_pending_age,
            Some(Duration::ZERO),
            "MockClock frozen: head age starts at zero"
        );
        clock.advance(Duration::from_millis(50));
        let aged = gate.stats();
        assert_eq!(aged.oldest_pending_age, Some(Duration::from_millis(50)));
        assert_eq!(aged.control_waits, 0, "queued frame has not been scheduled yet");
        assert_eq!(aged.control_wait_total, Duration::ZERO);

        permits.add_permits(8);
        first.await_write().await.expect("first write");
        control.await_write().await.expect("control write");
        let done = gate.stats();
        assert_eq!(done.oldest_pending_age, None, "queue drained");
        assert_eq!(done.control_waits, 1, "one control frame went through the queue");
        assert_eq!(done.control_wait_total, Duration::from_millis(50));
    }

    // ========== GH #140 残余 3：调度键 = wire id + RegistrationToken ==========

    /// 残余 3：同 wire id 的两代注册身份是不同调度键——各自独立预算互不串，
    /// 将来 wire id 复用也不会撞键。
    #[tokio::test]
    async fn schedule_key_distinguishes_registrations_on_same_wire_id() {
        assert_ne!(key_reg(7, 1), key_reg(7, 2), "same wire id, different generations");
        assert_ne!(key_reg(7, 1), key(7), "registered vs unregistered");

        const CHUNK: usize = 60 * 1024;
        let (gate, slot, permits, _log, _dropped) = gated_setup();

        let first = gate
            .enqueue(&slot, key(0), Lane::Data, raw_mb(b'0', CHUNK))
            .await
            .expect("first frame admitted");
        wait_until("writer enters first frame", || gate.stats().in_flight).await;

        // 同 wire id(7)、两代身份：gen-1 连入两帧（120KiB ≤ 128KiB 单键预算）。
        let gen1_a = gate
            .enqueue(&slot, key_reg(7, 1), Lane::Data, raw_mb(b'A', CHUNK))
            .await
            .expect("gen-1 frame 1 admitted");
        let gen1_b = gate
            .enqueue(&slot, key_reg(7, 1), Lane::Data, raw_mb(b'B', CHUNK))
            .await
            .expect("gen-1 frame 2 admitted within its own budget");
        // 键唯一 ⇒ gen-2 不受 gen-1 预算影响，立即接纳（若共键则必须 Wait）。
        let gen2 = gate
            .enqueue(&slot, key_reg(7, 2), Lane::Data, raw_mb(b'C', CHUNK))
            .await
            .expect("gen-2 admitted independently of gen-1 budget");
        // gen-1 第三帧超自己键的 128KiB 预算 → 背压等待。
        let waiting_gate = gate.clone();
        let waiting_slot = Arc::clone(&slot);
        let waiter = tokio::spawn(async move {
            waiting_gate
                .enqueue(&waiting_slot, key_reg(7, 1), Lane::Data, raw_mb(b'D', CHUNK))
                .await
        });
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(!waiter.is_finished(), "gen-1 frames must share one per-key budget");

        permits.add_permits(16);
        first.await_write().await.expect("first write");
        gen1_a.await_write().await.expect("gen-1 a write");
        gen1_b.await_write().await.expect("gen-1 b write");
        gen2.await_write().await.expect("gen-2 write");
        let gen1_c = waiter
            .await
            .expect("waiter join")
            .expect("gen-1 frame 3 admitted after its own budget frees");
        gen1_c.await_write().await.expect("gen-1 c write");
    }

    // ========== GH #140 残余 4：close_admission 接生产停机链（close_gate → drain） ==========

    /// 残余 4a：关准入后新提交被拒、排队帧立刻失败、在途帧自然写完；
    /// 随后排空限时 join，报告 Finished。
    #[tokio::test]
    async fn close_gate_rejects_new_enqueue_and_drain_reports_finished() {
        let (gate, slot, permits, _log, _dropped) = gated_setup();

        let first = gate
            .enqueue(&slot, key(0), Lane::Data, raw_mb(b'0', 1024))
            .await
            .expect("first frame admitted");
        wait_until("writer enters first frame", || gate.stats().in_flight).await;
        let queued =
            gate.enqueue(&slot, key(1), Lane::Control, raw_mb(b'E', 64)).await.expect("queued");

        // 关准入（ADR-0004 close_gate 档）：排队帧失败，在途不受影响。
        gate.close_gate();
        let queued_err = queued.await_write().await.expect_err("queued frame rejected on close");
        assert!(matches!(queued_err, WriteFailure::Closed), "got {queued_err:?}");
        let late = gate.enqueue(&slot, key(2), Lane::Data, raw_mb(b'X', 64)).await;
        assert!(
            matches!(late, Err(SubmitError::Closed)),
            "closed admission must reject new submissions, got {late:?}"
        );

        // 在途帧自然写完（不被取消）。
        permits.add_permits(8);
        first.await_write().await.expect("in-flight write finishes after admission close");
        assert!(gate.stats().closed);

        // 排空档：writer 任务写完在途后 Stop 收束，限时 join 成功。
        let report = tokio::time::timeout(
            Duration::from_secs(2),
            gate.close_and_drain(Duration::from_secs(1)),
        )
        .await
        .expect("drain completes in time")
        .join;
        assert_eq!(report, WriterJoinOutcome::Finished);
    }

    /// 残余 4b：排空截止已过 ⇒ 升级取消档（abort_now）：在途回执以 Aborted
    /// 失败、后续提交拒绝、任务终止被确认。
    #[tokio::test]
    async fn drain_timeout_escalates_to_abort_and_reports_timed_out() {
        let write_started = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(PendingWriter {
            write_started: Arc::clone(&write_started),
            dropped: Arc::clone(&dropped),
        }))));
        let gate = LaneGate::new();

        let first = gate
            .enqueue(&slot, key(1), Lane::Control, raw_mb(b'N', 64))
            .await
            .expect("frame admitted");
        wait_until("pending write entered", || {
            write_started.load(Ordering::SeqCst) && gate.stats().in_flight
        })
        .await;

        let report = tokio::time::timeout(
            Duration::from_secs(2),
            gate.close_and_drain(Duration::from_millis(50)),
        )
        .await
        .expect("drain escalation is bounded");
        assert_eq!(report.join, WriterJoinOutcome::TimedOut);
        let first_err = first.await_write().await.expect_err("in-flight write aborted");
        assert!(matches!(first_err, WriteFailure::Aborted), "got {first_err:?}");
        let late = gate.enqueue(&slot, key(2), Lane::Data, raw_mb(b'X', 64)).await;
        assert!(
            matches!(late, Err(SubmitError::Aborted)),
            "escalated abort rejects later submissions, got {late:?}"
        );
        assert!(dropped.load(Ordering::SeqCst), "writer dropped on escalation");
        assert!(gate.stats().aborted);
    }

    /// 空闲首帧走调用方直写：不创建 writer 任务、不排队；写毕 writer 归槽。
    #[tokio::test]
    async fn idle_direct_write_does_not_spawn_writer_task() {
        let (gate, slot, permits, log, _dropped) = gated_setup();
        permits.add_permits(1);
        gate.write_frame(&slot, key(1), Lane::Data, raw_mb(b'A', 64))
            .await
            .expect("direct write succeeds");

        assert_eq!(*log.lock(), vec![b'A'], "direct write reached the writer exactly once");
        let stats = gate.stats();
        assert_eq!(stats.written_frames, 1);
        assert!(!stats.in_flight);
        let report = gate.close_and_drain(Duration::from_secs(1)).await;
        assert_eq!(
            report.join,
            WriterJoinOutcome::NotStarted,
            "idle direct write must not spawn a dedicated writer task"
        );
    }

    /// 直写在途时并发第二帧落回调度队列；首帧完成后接力 writer 任务按序写第二帧。
    #[tokio::test]
    async fn direct_inflight_falls_back_to_queue_and_hands_off_in_order() {
        let (gate, slot, permits, log, _dropped) = gated_setup();
        let first_gate = gate.clone();
        let first_slot = Arc::clone(&slot);
        let first = tokio::spawn(async move {
            first_gate.write_frame(&first_slot, key(1), Lane::Data, raw_mb(b'A', 64)).await
        });
        wait_until("direct write enters", || gate.stats().in_flight).await;

        let second_gate = gate.clone();
        let second_slot = Arc::clone(&slot);
        let second = tokio::spawn(async move {
            second_gate.write_frame(&second_slot, key(2), Lane::Data, raw_mb(b'B', 64)).await
        });
        wait_until("second frame queues behind direct write", || gate.pending_frames() == 1).await;

        permits.add_permits(2);
        first.await.expect("first join").expect("first direct write");
        second.await.expect("second join").expect("second queued write");
        assert_eq!(*log.lock(), vec![b'A', b'B'], "直写→排队接力的线序必须保持");
        let stats = gate.stats();
        assert_eq!(stats.written_frames, 2);
        assert_eq!(stats.queued_data_frames, 0);
        assert!(!stats.in_flight);
    }

    /// 直写 future 在物理写挂起时被取消：writer 丢弃、carrier 毒化、排队回执失败。
    #[tokio::test]
    async fn cancelled_direct_write_poisons_carrier_and_fails_queued_receipt() {
        let write_started = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(PendingWriter {
            write_started: Arc::clone(&write_started),
            dropped: Arc::clone(&dropped),
        }))));
        let gate = LaneGate::new();

        let first_gate = gate.clone();
        let first_slot = Arc::clone(&slot);
        let first = tokio::spawn(async move {
            first_gate.write_frame(&first_slot, key(1), Lane::Data, raw_mb(b'A', 64)).await
        });
        wait_until("direct pending write entered", || {
            write_started.load(Ordering::SeqCst) && gate.stats().in_flight
        })
        .await;

        let second_gate = gate.clone();
        let second_slot = Arc::clone(&slot);
        let second = tokio::spawn(async move {
            second_gate.write_frame(&second_slot, key(2), Lane::Data, raw_mb(b'B', 64)).await
        });
        wait_until("queued frame behind direct write", || gate.pending_frames() == 1).await;

        first.abort();
        let _ = first.await;
        let err = second
            .await
            .expect("second join")
            .expect_err("queued frame must fail when direct writer is cancelled");
        assert!(err.contains("poisoned"), "queued receipt must fail poisoned, got {err}");
        assert!(gate.stats().poisoned, "partial direct write must poison carrier");
        assert!(dropped.load(Ordering::SeqCst), "cancelled direct writer must be dropped");
        assert_eq!(gate.stats().queued_data_frames, 0);
    }

    /// 直写在途时 close_and_drain 无任务句柄也要等它：超时升级 abort 并失败直写 future。
    #[tokio::test]
    async fn drain_waits_direct_write_and_escalates_on_timeout() {
        let write_started = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(PendingWriter {
            write_started: Arc::clone(&write_started),
            dropped: Arc::clone(&dropped),
        }))));
        let gate = LaneGate::new();
        let write_gate = gate.clone();
        let write_slot = Arc::clone(&slot);
        let direct = tokio::spawn(async move {
            write_gate.write_frame(&write_slot, key(1), Lane::Data, raw_mb(b'A', 64)).await
        });
        wait_until("direct pending write entered", || {
            write_started.load(Ordering::SeqCst) && gate.stats().in_flight
        })
        .await;

        let report = gate.close_and_drain(Duration::from_millis(50)).await;
        assert_eq!(report.join, WriterJoinOutcome::TimedOut, "direct in-flight must block drain");
        let err = direct.await.expect("direct join").expect_err("direct write aborted");
        assert!(err.contains("aborted") || err.contains("closed"), "got {err}");
        assert!(dropped.load(Ordering::SeqCst), "aborted direct writer must be dropped");
        assert!(gate.stats().aborted);
    }
}
