//! 中央 UDP dispatch session（bd b2e）。
//!
//! 对应 Go `transport/internet/udp/dispatcher.go`：每个 inbound UDP 会话
//! 创建一个 [`UdpDispatchSession`]，所有数据报经 [`DispatchHandler::dispatch`]
//! 走 routing 规则选择 outbound，不再直连 raw socket。
//!
//! ## Link 语义（与 freedom outbound 的 XUDP 帧约定一致）
//!
//! - `link.reader`：XUDP 帧流（session 写入请求帧，outbound 拆帧发送）
//! - `link.writer`：XUDP 帧流（outbound 装帧写入响应，session 拆帧收回包）
//!
//! ## cone NAT
//!
//! 单 session 只建立一个 dispatch link（首包目标决定 routing 与 outbound
//! default target）；后续帧在帧头携带各自真实目标，由 outbound 侧（如
//! freedom）从同一 socket 发出——天然 cone NAT，与 Go `udp.Dispatcher`
//! 单 connEntry 模型一致。
//!
//! ## 会话级空闲期限（GH #328）
//!
//! 对齐 Go `signal.CancelAfterInactivity(ctx, entry.terminate, time.Minute)`：
//! link 建立即武装 60s 期限（[`UDP_SESSION_IDLE_TIMEOUT`]），只在**响应方向
//! 读成功**时续期（Go `handleInput` 的 `timer.Update()`；`Dispatch` 写不续期）。
//! 到期 = 终态提交一次：拒新数据报（稳定 `TimedOut`）→ 关双向管道 → 排空本会话
//! 的 dispatch 任务 → 归还会话槽位。计时器随会话对象存活，不挂独立任务或全局
//! 表 ⇒ 旧会话的期限不可能误杀替换会话。调用方若需显式关闭该策略，用
//! [`UdpDispatchSession::with_idle_timeout`] 传 `None`。

use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use xray_buf::{
    buffer::Buffer,
    io::{Reader, Writer, new_reader, new_writer},
    multi::MultiBuffer,
};
use xray_common::net::destination::Destination;
use xray_frame::deadline::{Budget, BudgetTimer};
use xray_transport::{connection::Connection, link::Link};
use xray_xudp::packet::{
    FrameMetadata, FrameStatus, OPT_DATA, PacketError, ParsedFrame, classify_frame,
};

use crate::DispatchHandler;

/// duplex 单方向缓冲上限（单包 65535 + 帧头，留多包裕量）。
const DUPLEX_BUF: usize = 256 * 1024;

/// 单个 XUDP 数据报载荷上限：Go `common/xudp/xudp.go:100`
/// `length+666 > buf.Size`（`buf.Size` = 8192）⇒ 载荷 > 7526 即丢。
const MAX_XUDP_DATAGRAM: usize = 8192 - 666;

/// 响应读缓冲（会话期常驻）。取池化 Buffer 档 8KiB 而非 64KiB：帧解析走
/// `accum` 增量重组，大报文天然分多次读入——每会话常驻从 64KiB 降到 8KiB
/// （bd tini5：1200 会话 × 64KiB ≈ 65MB 常驻）。
const RECV_BUF: usize = 8 * 1024;

/// 进程级并发 UDP dispatch 会话上限（bd tini5：会话无上限即内存无上限；bd rmbby：
/// 本值是**实现硬顶**，运行期生效值由预算门按档位写入——
/// `xray_frame::budget::plan::set_effective_max_udp_sessions`，执行点读同一份值，
/// 见 `session_cap`）。超限 fail-visible（调用方拿 io 错误而不是静默丢包）。
pub const MAX_UDP_SESSIONS: usize = 4096;

/// 单会话**常驻**缓冲（字节）= 池化响应读缓冲（`establish` 即分配，会话存活期不放）。
///
/// 预算门按它反解本档装得下的会话条数（`xray-core::memory_budget`）；与
/// [`UDP_SESSION_WORST_CASE_BYTES`] 分开登记，是因为两者的记账面不同：
/// 本项是**稳态占用**（每满一条会话真占一份），duplex 是**惰性瞬态**（见下）。
pub const UDP_SESSION_RESIDENT_BYTES: usize = RECV_BUF;

/// 单会话**瞬态上界**（字节）= 常驻读缓冲 + 双向 duplex 上限。
///
/// duplex 是背压兜底上界而非预约：`tokio::io::duplex` 的缓冲按写入增长
/// （`BytesMut::extend_from_slice`），对端不读时才会涨到上限 ⇒ 预算门把它登记进
/// caps 栏（诚实上界，同 `BRIDGE_BACKPRESSURE_BOUND_PER_CONN_BYTES` 口径），
/// **不**拿它反解会话条数（那样 512MB 档只装得下 ~180 条 = 功能回退）。
pub const UDP_SESSION_WORST_CASE_BYTES: usize = RECV_BUF + 2 * DUPLEX_BUF;

/// 无实例 owner 时回落的历史进程级会话上限（单测/独立装配路径）。
///
/// 生产路径由每 Instance 的 [`UdpSessionOwner`] 两级准入（实例 cap + 进程聚合
/// cap）接管，不再写/读该全局槽（GH #597）。
fn session_cap() -> usize {
    xray_frame::budget::plan::effective_max_udp_sessions().unwrap_or(MAX_UDP_SESSIONS)
}

/// 无实例 owner 时的历史进程级存活会话数（仅 legacy 回落路径使用）。
static LIVE_SESSIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// 单个 Instance 对进程协调器的 UDP 会话预留（GH #597）。
///
/// 两级准入：每次会话建立同时占用本实例会话额度与进程聚合额度；归还只释放
/// 本代 generation 的记录，陈旧 close 无法释放新代预留。
#[derive(Debug)]
pub struct UdpSessionOwner {
    generation: u64,
    instance_cap: usize,
}

/// Instance 侧的预留句柄：`close` 显式关闭本代预留（幂等）；句柄 drop 本身只在
/// **最后一份 owner Arc 一起消失**时经 [`UdpSessionOwner`] 的 Drop 释放——生产
/// 装配里 Dispatcher/handler 链持有 owner，所以丢弃 Instance 句柄不等于停服。
#[derive(Debug)]
pub struct UdpSessionReservation {
    owner: Arc<UdpSessionOwner>,
}

impl UdpSessionReservation {
    /// 所属实例 owner（交给 Dispatcher 随 handler 链下传）。
    #[must_use]
    pub fn owner(&self) -> Arc<UdpSessionOwner> {
        Arc::clone(&self.owner)
    }

    /// 当前准入快照（实例 cap/在途 + 进程聚合 cap/在途 + 活跃预留数）。
    #[must_use]
    pub fn snapshot(&self) -> UdpSessionAdmissionSnapshot {
        self.owner.snapshot()
    }

    /// 关闭本代预留（幂等；在途会话排空后由最后一条 lease 摘除）。
    pub fn close(&mut self) {
        self.owner.close();
    }
}

/// 准入观测快照（测试/诊断读取面）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpSessionAdmissionSnapshot {
    /// 本实例预留代际。
    pub generation: u64,
    /// 本实例会话上限（由本 Instance 配置预算派生）。
    pub instance_cap: usize,
    /// 本实例当前在途会话数。
    pub instance_live: usize,
    /// 进程聚合会话上限（由全部活跃预留的预算与承诺字节派生）。
    pub process_cap: usize,
    /// 进程当前在途会话总数。
    pub process_live: usize,
    /// 进程协调器当前活跃预留数。
    pub reservations: usize,
}

impl UdpSessionOwner {
    /// 本预留代际。
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 本实例会话上限。
    #[must_use]
    pub fn instance_cap(&self) -> usize {
        self.instance_cap
    }

    /// 当前实例/进程准入快照。
    #[must_use]
    pub fn snapshot(&self) -> UdpSessionAdmissionSnapshot {
        let state = PROCESS_UDP_SESSIONS.state.lock();
        let instance_live = state.reservations.get(&self.generation).map_or(0, |r| r.live);
        UdpSessionAdmissionSnapshot {
            generation: self.generation,
            instance_cap: self.instance_cap,
            instance_live,
            process_cap: state.aggregate_cap,
            process_live: state.aggregate_live,
            reservations: state.reservations.len(),
        }
    }

    /// 两级原子准入：实例额度与进程聚合额度同锁内占用（任一超限整笔回滚）。
    fn try_acquire(self: &Arc<Self>) -> Result<UdpSessionLease, io::Error> {
        let mut state = PROCESS_UDP_SESSIONS.state.lock();
        let aggregate_cap = state.aggregate_cap;
        let aggregate_live = state.aggregate_live;
        {
            let Some(reservation) = state.reservations.get_mut(&self.generation) else {
                return Err(io::Error::other("udp dispatch sessions owner released"));
            };
            if reservation.closing {
                return Err(io::Error::other("udp dispatch sessions owner closed"));
            }
            if reservation.live >= reservation.instance_cap {
                return Err(io::Error::other(format!(
                    "udp dispatch sessions exceeded instance cap {}",
                    reservation.instance_cap
                )));
            }
            if aggregate_live >= aggregate_cap {
                return Err(io::Error::other(format!(
                    "udp dispatch sessions exceeded process cap {aggregate_cap}"
                )));
            }
            reservation.live += 1;
        }
        state.aggregate_live = aggregate_live + 1;
        drop(state);
        Ok(UdpSessionLease::Owned(Arc::clone(self)))
    }

    /// 归还一条本代会话占用；本代已 close 且 live==0 ⇒ 摘除预留并重算聚合 cap。
    fn release_lease(&self) {
        let mut state = PROCESS_UDP_SESSIONS.state.lock();
        state.aggregate_live = state.aggregate_live.saturating_sub(1);
        let generation = self.generation;
        let mut remove = false;
        if let Some(reservation) = state.reservations.get_mut(&generation) {
            reservation.live = reservation.live.saturating_sub(1);
            remove = reservation.closing && reservation.live == 0;
        }
        if remove {
            state.reservations.remove(&generation);
            state.recompute_aggregate_cap();
        }
    }

    /// 标记本代预留关闭（幂等）：拒绝新会话；在途归零时摘除记录。
    fn close(&self) {
        let mut state = PROCESS_UDP_SESSIONS.state.lock();
        let generation = self.generation;
        let remove = match state.reservations.get_mut(&generation) {
            Some(reservation) if !reservation.closing => {
                reservation.closing = true;
                reservation.live == 0
            },
            Some(_) => false,
            None => return,
        };
        if remove {
            state.reservations.remove(&generation);
            state.recompute_aggregate_cap();
        }
    }
}

impl Drop for UdpSessionOwner {
    fn drop(&mut self) {
        // 最后一份 owner Arc 消失（Dispatcher/inbound handler/预留句柄全无）⇒
        // 释放本代预留（在途 lease 必已归还——lease 自身持有 owner Arc）。
        self.close();
    }
}

/// 会话占用凭据：归还本代实例/进程计数（legacy 回落路径仍走 `LIVE_SESSIONS`）。
enum UdpSessionLease {
    Legacy,
    Owned(Arc<UdpSessionOwner>),
}

impl Drop for UdpSessionLease {
    fn drop(&mut self) {
        match self {
            Self::Legacy => {
                LIVE_SESSIONS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            },
            Self::Owned(owner) => owner.release_lease(),
        }
    }
}

/// 一条活跃预留（进程协调器账本）。
struct SessionReservation {
    instance_cap: usize,
    base_committed_bytes: usize,
    budget_bytes: usize,
    session_bytes: usize,
    hard_max_sessions: usize,
    live: usize,
    closing: bool,
}

struct ProcessUdpState {
    next_generation: u64,
    reservations: BTreeMap<u64, SessionReservation>,
    aggregate_cap: usize,
    aggregate_live: usize,
}

impl ProcessUdpState {
    /// 进程聚合 cap = （共享进程预算 − Σ 各实例非 UDP 承诺字节）÷ 每会话常驻字节，
    /// 夹到 [0, min(hard_max)]；预算/承诺按预留集合计算 ⇒ 结果与启动顺序无关。
    fn recompute_aggregate_cap(&mut self) {
        if self.reservations.is_empty() {
            self.aggregate_cap = MAX_UDP_SESSIONS;
            return;
        }
        let budget = self.reservations.values().map(|r| r.budget_bytes).min().unwrap_or(0);
        let base_sum = self
            .reservations
            .values()
            .map(|r| r.base_committed_bytes)
            .fold(0usize, usize::saturating_add);
        let session_bytes = self
            .reservations
            .values()
            .map(|r| r.session_bytes)
            .min()
            .filter(|v| *v > 0)
            .unwrap_or(UDP_SESSION_RESIDENT_BYTES);
        let hard_max = self
            .reservations
            .values()
            .map(|r| r.hard_max_sessions)
            .min()
            .unwrap_or(MAX_UDP_SESSIONS);
        self.aggregate_cap = (budget.saturating_sub(base_sum) / session_bytes).min(hard_max);
    }
}

struct ProcessUdpSessions {
    state: parking_lot::Mutex<ProcessUdpState>,
}

impl ProcessUdpSessions {
    fn new() -> Self {
        Self {
            state: parking_lot::Mutex::new(ProcessUdpState {
                next_generation: 1,
                reservations: BTreeMap::new(),
                aggregate_cap: MAX_UDP_SESSIONS,
                aggregate_live: 0,
            }),
        }
    }

    fn reserve(
        &self,
        instance_cap: usize,
        base_committed_bytes: usize,
        budget_bytes: usize,
        session_bytes: usize,
        hard_max_sessions: usize,
    ) -> u64 {
        let mut state = self.state.lock();
        let generation = state.next_generation;
        state.next_generation = state.next_generation.wrapping_add(1);
        state.reservations.insert(
            generation,
            SessionReservation {
                instance_cap: instance_cap.max(1),
                base_committed_bytes,
                budget_bytes,
                session_bytes,
                hard_max_sessions: hard_max_sessions.max(1),
                live: 0,
                closing: false,
            },
        );
        state.recompute_aggregate_cap();
        generation
    }
}

static PROCESS_UDP_SESSIONS: LazyLock<ProcessUdpSessions> = LazyLock::new(ProcessUdpSessions::new);

/// 为一个 Instance 登记 UDP 会话预留（GH #597；生产由预算门在启动期调用）。
///
/// - `instance_cap`：本 Instance 配置派生的会话上限；
/// - `base_committed_bytes`：本 Instance 除 UDP 常驻读缓冲外已承诺的常驻字节
///   （`BudgetReport::projected − udp_sessions × UDP_SESSION_RESIDENT_BYTES`）；
/// - `budget_bytes`：进程档位总预算；
/// - `session_bytes`：单会话常驻缓冲（[`UDP_SESSION_RESIDENT_BYTES`]）；
/// - `hard_max_sessions`：实现硬顶（[`MAX_UDP_SESSIONS`]）。
#[must_use]
pub fn reserve_udp_sessions(
    instance_cap: usize,
    base_committed_bytes: usize,
    budget_bytes: usize,
    session_bytes: usize,
    hard_max_sessions: usize,
) -> UdpSessionReservation {
    let instance_cap = instance_cap.max(1);
    let generation = PROCESS_UDP_SESSIONS.reserve(
        instance_cap,
        base_committed_bytes,
        budget_bytes,
        session_bytes,
        hard_max_sessions,
    );
    UdpSessionReservation { owner: Arc::new(UdpSessionOwner { generation, instance_cap }) }
}

/// 会话级空闲期限 = Go `signal.CancelAfterInactivity(..., time.Minute)`。
pub const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// 空闲终态排空 dispatch 任务的等待上限（drain 会 abort 在途，正常瞬时完成）。
const IDLE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// 稳定错误：空闲终态后所有 send/recv 统一返回它（调用方据此结束会话循环）。
fn idle_timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "udp dispatch session idle timeout")
}

/// 会话级空闲期限（Go `signal.CancelAfterInactivity` 等价面）。
///
/// 计时器随会话对象存活（不挂独立任务、不进全局表）⇒ 旧会话的期限不可能作用
/// 于替换会话。活动点与 Go 一致：只有响应方向读成功才续期（`timer.Update()`），
/// 发送不续期。
struct SessionIdle {
    /// `None` = 显式关闭空闲淘汰（调用方自管生命周期，见 `with_idle_timeout`）。
    limit: Option<Duration>,
    /// link 建立后武装；未建立或已终态为 `None`。
    timer: Option<BudgetTimer>,
    /// 终态提交后恒为 true（幂等；此后 send/recv 稳定返回 `idle_timeout_error`）。
    terminated: bool,
}

impl SessionIdle {
    fn new(limit: Option<Duration>) -> Self {
        Self { limit, timer: None, terminated: false }
    }

    /// link 建立后武装计时（首个期限自建立时刻起算）。
    fn arm(&mut self) {
        self.timer = self.limit.map(|d| Budget::tokio().arm_timer(d));
    }

    /// 响应方向活动：自此刻起重新计时。
    fn refresh(&mut self) {
        if let (Some(limit), Some(timer)) = (self.limit, self.timer.as_mut()) {
            timer.reset(limit);
        }
    }

    /// 是否已到期或已提交终态。
    fn timed_out(&self) -> bool {
        self.terminated || self.timer.as_ref().is_some_and(BudgetTimer::is_expired)
    }

    /// 让一次 send/recv 等待与空闲期限竞争：期限先到 → `None`（终态提交由调用方做，
    /// 因为提交需要 `&mut self` 的整体访问）。`biased` 让到期优先裁决——期限已到
    /// 即便写/读恰好就绪也不得再交付数据报。
    async fn guard<F: Future>(&mut self, fut: F) -> Option<F::Output> {
        let Some(timer) = self.timer.as_mut() else {
            return Some(fut.await);
        };
        tokio::select! {
            biased;
            () = timer.expired() => None,
            out = fut => Some(out),
        }
    }
}

/// 已建立的 dispatch link 状态。
struct Inner {
    /// 首包目标（决定 routing 与 outbound default target）。
    dest: Destination,
    /// inbound → outbound 请求帧流写端。
    req: DuplexStream,
    /// outbound → inbound 响应帧流读端。
    resp: DuplexStream,
    /// 响应方向半帧累积缓冲。
    accum: Vec<u8>,
    /// `accum[..start]` 已消费（垃圾前缀）。
    ///
    /// 逐帧 `drain(..consumed)` 要把剩余字节整段前移：一次读入 K 帧时前 K-1 次
    /// 搬移合计 O(K²)。改读游标 + 惰性 compact（见 [`Inner::consume`]）。
    start: usize,
    /// 响应读缓冲（会话期常驻池化块：栈数组会把本 future 撑到 64KiB，构造期在调用方
    /// poll 栈上留同尺寸临时量 → 击穿 2MiB 线程栈；常驻省掉每包一次分配，池化再省掉
    /// 每会话一次 `vec![0u8; RECV_BUF]` 分配+清零，会话结束 `Drop` 回池复用）。
    buf: Buffer,
    /// 请求帧序列化 scratch（清空复用容量，免每包一次 `Vec` 分配）。
    frame: Vec<u8>,
    /// 首帧 GlobalID（随机 8 字节，对应 Go xudp）。
    global_id: [u8; 8],
    /// 是否已发送 New 帧。
    new_sent: bool,
    /// 会话占用凭据（Drop 归还实例/进程两级计数或 legacy 计数）。
    _lease: UdpSessionLease,
}

impl Inner {
    /// 消费 `accum` 已解析前缀 `n` 字节。
    ///
    /// 只移动读游标，**已消费过半**才真搬一次（惰性 compact）——每帧摊销 O(载荷)
    /// 而非把剩余字节整段前移。残留上界 = 2× 未消费字节（compact 阈值 `len/2`）。
    fn consume(&mut self, n: usize) {
        self.start += n;
        if self.start >= self.accum.len() {
            self.accum.clear();
            self.start = 0;
        } else if self.start > self.accum.len() / 2 {
            self.accum.drain(..self.start);
            self.start = 0;
        }
    }
}

/// UDP dispatch 会话：inbound 包流 ↔ dispatcher XUDP 帧 Link 桥。
///
/// 用法（inbound UDP relay 循环）：
/// 1. `send_packet(&dest, payload)` 转发客户端数据报（首包懒建立 dispatch link）
/// 2. `recv_packet()` 收取 outbound 响应数据报（来源, payload），写回客户端
pub struct UdpDispatchSession {
    dispatcher: Arc<dyn DispatchHandler>,
    /// 所属 Instance 的 UDP 会话准入 owner（GH #597；None = 无实例预算回落 legacy）。
    session_owner: Option<Arc<UdpSessionOwner>>,
    inner: Option<Inner>,
    /// §3.5.6 ①类托管：dispatch link 任务归本会话自持 scope（无双份账本）。
    ///
    /// 档位 = **排空档**（arm/dispatcher/tun 族口径，ADR-0004 §2.2 Q1 档位表）。
    /// stop 面 = 外部（宿主 drop）：本持有件**无 `close_gate` / `drain` 调用面**
    /// ⇒ 不得声称「在途归零」；收口只随会话释放发生——Drop 时 `FxScope` 若为
    /// 最后一份强引用，则 JoinSet drop ⇒ abort 全组（udf 语义，实现事实而非保证）。
    scope: xray_frame::scope::ComponentScope,
    /// 入站 access 上下文（bd kol4a）：`establish` 时经
    /// [`DispatchHandler::dispatch_with_access`] 下传——生产链终点
    /// `MuxBridge::dispatch_with_access` 按它派生 XUDP GlobalID（cone 语义，
    /// Go `xudp.GetGlobalID`）。`None` = 无源 dispatch（等价旧行为）。
    ///
    /// `Mutex` 而非裸 `Option`：socks ASSOCIATE 的入站源是**首个数据报的源
    /// 地址**（Go `handleUDPPayload` 的 `conn.RemoteAddr()`），建会话时未知
    /// → 收包后才装填（[`Self::set_access`]），此时 `establish` 尚未触发
    /// （首包 `send_packet` 才建 link），时序安全。
    access: parking_lot::Mutex<Option<crate::default::AccessContext>>,
    /// GH #328：会话级空闲期限（Go `CancelAfterInactivity(1min)`）。
    idle: SessionIdle,
}

impl UdpDispatchSession {
    /// 创建会话。`dispatcher` 为生产路由 handler 或任意支持 UDP 目标的
    /// [`DispatchHandler`]（outbound 侧须按 XUDP 帧约定消费 link，如 freedom）。
    pub fn new(dispatcher: Arc<dyn DispatchHandler>) -> Self {
        let session_owner = dispatcher.udp_session_owner();
        Self {
            dispatcher,
            session_owner,
            inner: None,
            access: parking_lot::Mutex::new(None),
            scope: xray_frame::scope::ComponentScope::new("udp-dispatch"),
            idle: SessionIdle::new(Some(UDP_SESSION_IDLE_TIMEOUT)),
        }
    }

    /// 显式空闲策略（GH #328）：`Some(d)` 覆盖默认 60s，`None` 关闭会话级淘汰
    /// （调用方自管生命周期）。须在首包 `send_packet`（建 link）前设置。
    #[must_use]
    pub fn with_idle_timeout(mut self, limit: Option<Duration>) -> Self {
        self.idle.limit = limit;
        self
    }

    /// 携带入站 access 上下文（客户端源地址 + 入站协议名）。UDP relay 调用方
    /// 在建会话前链式调用；字段语义见 [`crate::default::AccessContext`]。
    #[must_use]
    pub fn with_access(self, access: crate::default::AccessContext) -> Self {
        self.set_access(access);
        self
    }

    /// 后置装填入站 access 上下文（建会话时源地址未知的入口用，如 socks
    /// ASSOCIATE）。`establish` 会取走它，故必须在首包 `send_packet` 之前调用。
    pub fn set_access(&self, access: crate::default::AccessContext) {
        *self.access.lock() = Some(access);
    }

    /// 发送一个 UDP 数据报。
    ///
    /// 首包懒建立 dispatch link：两条 duplex 管道 + 后台 `dispatch(dest, link)`。
    /// 首帧 XUDP `New`（含随机 GlobalID），后续 `Keep`（帧头带各自真实目标，
    /// 由 outbound per-packet 路由）。
    pub async fn send_packet(&mut self, dest: &Destination, payload: &[u8]) -> io::Result<()> {
        // GH #328：终态会话不再交付任何数据报（含空/超长跳过路径——静默 Ok 会
        // 让调用方误以为会话还活着）。
        if self.idle.timed_out() {
            self.terminate_idle().await;
            return Err(idle_timeout_error());
        }
        // 零长/超长静默跳过 = Go xudp PacketWriter 同款（xudp.go:100
        // `length == 0 || length+666 > buf.Size → continue`，iq1o 核对）。
        // 空 datagram 不进 dispatch link，响应侧照发语义不受影响。
        if payload.is_empty() || payload.len() > MAX_XUDP_DATAGRAM {
            return Ok(());
        }
        if self.inner.is_none() {
            self.establish(dest.clone())?;
        }
        // 字段级拆分借用：`inner` 与 `idle` 互斥，guard 可在写等待期间裁决到期。
        let Self { inner, idle, .. } = self;
        let inner = inner.as_mut().expect("established above");

        let first = !inner.new_sent;
        let meta = if first {
            FrameMetadata::new_udp(dest.address().clone(), dest.port(), inner.global_id)
        } else {
            FrameMetadata::keep_udp(dest.address().clone(), dest.port())
        };
        // 帧序列化进会话常驻 scratch（clear 复用容量，免每包一次分配）。
        // bd 1fm1l W5：`write_bytes_into` 直写替代 `write_to`——后者走
        // `to_bytes()`，每包多「临时 Vec + 32B 地址暂存 Buffer」两次分配；
        // frame 此时为空，clear 语义等价。域名为线格式不可表达的超长值时这里
        // 返回错误（不再 panic），此时 `new_sent` 尚未置位 ⇒ 可原样重试首帧。
        let Inner { frame, req, new_sent, .. } = inner;
        meta.write_bytes_into(frame).map_err(io::Error::other)?;
        *new_sent = true;
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        // 帧头与载荷分两次写（bd x6fkn）：duplex 是字节流，读侧按 `accum` 增量
        // 重组，语义与单次写等价；省掉「payload → frame」整载拷贝，与 Go
        // xudp `PacketWriter` 的单拷贝（MergeBytes 后一次写）同档。
        // ponytail: 极端栈/背压下两次 write_all 之间可被读侧观察，无害（流语义）。
        let write = async {
            req.write_all(frame).await?;
            req.write_all(payload).await
        };
        match idle.guard(write).await {
            Some(result) => result,
            None => {
                self.terminate_idle().await;
                Err(idle_timeout_error())
            },
        }
    }

    /// 接收一个响应数据报 `(来源, payload)`。
    ///
    /// `Ok(None)`：outbound 已关闭，或响应流里读到流结束帧（XUDP End）——会话结束。
    /// 半帧（响应帧跨读边界到达）不算结束：保留已累积字节继续读。
    /// 未建立 link（尚未发包）时永久挂起——供 `select!` 与 inbound socket 读竞争。
    pub async fn recv_packet(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>> {
        // GH #328：终态会话稳定返回 TimedOut（不再挂起、不再交付）。
        if self.idle.timed_out() {
            self.terminate_idle().await;
            return Err(idle_timeout_error());
        }
        let Self { inner, idle, .. } = self;
        let inner = match inner.as_mut() {
            Some(i) => i,
            None => {
                std::future::pending::<()>().await;
                unreachable!()
            },
        };
        loop {
            if inner.start < inner.accum.len() {
                // 借用式就地解析（bd lppdz）：不再为帧头/meta 落中间 Vec（旧的
                // Cursor + PacketReader 路径每帧 2 次分配 + 2 次拷贝）。
                // 载荷仍需**拥有型 Vec** 返回给调用方（本 API 契约：10+ 调用方
                // 依赖 `(Destination, Vec<u8>)`，含 xray-core 红线文件）→ 载荷
                // 一次分配 + 一次拷贝（残留 1 分配，报告登记）。
                match classify_frame(&inner.accum[inner.start..]) {
                    ParsedFrame::Frame(pkt) => {
                        let consumed = pkt.consumed;
                        // 残留 1 分配 + 1 拷贝（bd lppdz 登记）：本 API 的返回契约是
                        // `(Destination, Vec<u8>)`，载荷必须脱开 `accum` 独立存活
                        // （借用与游标前进互斥）→ 拥有型 Vec 无法零拷贝。要归零
                        // 需改 recv_packet 签名（10+ 调用方，含 xray-core
                        // inbound/outbound 红线文件），不属本票。
                        #[allow(
                            clippy::disallowed_methods,
                            reason = "bd lppdz 残留：recv_packet 契约要求拥有型载荷 Vec，借用无法跨 accum 前进存活"
                        )]
                        let data = pkt.data.to_vec();
                        let target = pkt.target;
                        inner.consume(consumed);
                        let source = target.unwrap_or_else(|| inner.dest.clone());
                        return Ok(Some((source, data)));
                    },
                    // 流结束帧（XUDP End）：与内层 EOF 同路径收尾（会话结束）
                    ParsedFrame::Ended => return Ok(None),
                    // 半帧：保留已累积字节，落到下面的读循环继续读
                    ParsedFrame::NeedMore => {},
                    // qyn8：协议解析错误先消费已解析的坏帧字节再报错。
                    // 解析错误发生时至少已消费 2B 长度头，不前进游标
                    // 则坏帧永久滞留 accum，容忍型调用方 continue 即在同一
                    // 字节上无限 Err（同步忙旋 100% CPU）。传输层错误不经
                    // 此路径（resp.read 的 io Err 由下方 `?` 直接传播）。
                    ParsedFrame::Invalid(e, consumed) => {
                        let live = inner.accum.len() - inner.start;
                        inner.consume(consumed.min(live));
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            e.to_string(),
                        ));
                    },
                }
            }
            inner.buf.clear();
            // GH #328：读等待与空闲期限竞争；到期即终态提交（下面统一收尾）。
            let n = match idle.guard(inner.buf.read_from(&mut inner.resp, RECV_BUF)).await {
                Some(n) => n?,
                None => break,
            };
            if n == 0 {
                // 帧边界上的 EOF 才是正常收尾；残留半帧 = 响应流在帧中途截断（#127）
                return if inner.start < inner.accum.len() {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "udp session: truncated xudp response frame at EOF",
                    ))
                } else {
                    Ok(None)
                };
            }
            // Go handleInput：响应读成功即 timer.Update（唯一的续期点）。
            idle.refresh();
            inner.accum.extend_from_slice(inner.buf.bytes());
        }
        self.terminate_idle().await;
        Err(idle_timeout_error())
    }

    /// 空闲终态提交（GH #328，幂等一次）：拒新数据报 → 关双向管道（drop 本地端）
    /// → 排空本会话 dispatch 任务 → 归还会话槽位（`Inner::drop`）。
    ///
    /// 提交后 `scope` 处于闸关态且无在途任务 ⇒ 同一会话不会静默重建 link。
    async fn terminate_idle(&mut self) {
        if self.idle.terminated {
            return;
        }
        self.idle.terminated = true;
        self.idle.timer = None;
        self.inner = None;
        // drain = 关闸 → abort 在途 → 等净（唯一可声称「在途归零」的口；超时由
        // drain 内部上报 error，此处不重复处理）。
        let _ = self.scope.drain(IDLE_DRAIN_TIMEOUT).await;
    }

    /// 半关到 outbound 的请求流（上行结束信号）。
    ///
    /// 对应 Go inbound 的 `task.Close(link.Writer)`（如 vmess
    /// `proxy/vmess/inbound/inbound.go` 的 `requestDonePost`）：上行（请求 chunk
    /// 流）结束后关闭请求方向，让 outbound 感知 EOF 并按自身
    /// `Timeouts.DownlinkOnly` 空闲窗收尾响应方向（freedom UDP 已实现该窗）。
    /// 未建立 link 时无事可做（返回 `Ok`）。半关后不得再调 [`Self::send_packet`]。
    pub async fn close_request(&mut self) -> io::Result<()> {
        match self.inner.as_mut() {
            Some(inner) => inner.req.shutdown().await,
            None => Ok(()),
        }
    }

    /// 建立到 outbound 的 dispatch link（两条 duplex：请求/响应）。
    ///
    /// 并发会话数受 [`session_cap()`]（预算门按档位写入，未写入 = [`MAX_UDP_SESSIONS`]）
    /// 约束：超限返回 `io::Error`（fail-visible，不静默丢弃数据报）。
    fn establish(&mut self, dest: Destination) -> io::Result<()> {
        use std::sync::atomic::Ordering;
        let lease = match &self.session_owner {
            Some(owner) => owner.try_acquire()?,
            None => {
                let cap = session_cap();
                let live = LIVE_SESSIONS.fetch_add(1, Ordering::Relaxed) + 1;
                if live > cap {
                    LIVE_SESSIONS.fetch_sub(1, Ordering::Relaxed);
                    return Err(io::Error::other(format!("udp dispatch sessions exceeded {cap}")));
                }
                UdpSessionLease::Legacy
            },
        };
        let (req_local, req_link) = tokio::io::duplex(DUPLEX_BUF);
        let (resp_link, resp_local) = tokio::io::duplex(DUPLEX_BUF);
        let link = Link::new(new_reader(req_link), new_writer(resp_link));
        let udp_dest = Destination::udp(dest.address().clone(), dest.port());
        let dispatcher = Arc::clone(&self.dispatcher);
        let access = self.access.lock().take();
        // §3.5.6 ①类托管：dispatch link 任务归本会话自持 scope（会话 Drop 即
        // 组件终，随组件停机取消；收口语义见字段注释）。空闲终态后闸已关 ⇒
        // 拒发按 fail-visible 计数回滚处理（禁静默）。
        if self
            .scope
            .spawn(async move {
                // bd kol4a：有源走 dispatch_with_access（GlobalID 派生在出站
                // MuxBridge 终点），无源保持旧 dispatch（语义不变）。
                match access {
                    Some(access) => dispatcher.dispatch_with_access(&udp_dest, link, access).await,
                    None => dispatcher.dispatch(&udp_dest, link).await,
                }
            })
            .is_err()
        {
            // lease 随 Err 返回 drop ⇒ 归还实例/进程或 legacy 计数。
            return Err(io::Error::other("udp dispatch scope closed"));
        }
        self.inner = Some(Inner {
            dest,
            req: req_local,
            resp: resp_local,
            accum: Vec::new(),
            start: 0,
            buf: Buffer::new_pooled(RECV_BUF),
            frame: Vec::with_capacity(666),
            global_id: rand::random(),
            new_sent: false,
            _lease: lease,
        });
        // GH #328：首个空闲期限自 link 建立起算（Go getInboundRay 同点）。
        self.idle.arm();
        Ok(())
    }
}

// ========== Link 表示转换（隧道 / mux 跨实现边界，bd t0ls1） ==========
//
// 两套互不兼容的内部表示：
// - **内部 dispatch link**（本文件 `UdpDispatchSession` 写入、freedom/dns/ hysteria/tuic/ss/wg
//   六族消费）跑的是 **XUDP 帧**（自带 per-packet 目标 + GlobalID）。
// - **隧道 wire / mux carrier** 跑的是 **裸载荷**（Go `transport/internet/udp/dispatcher.go:117`
//   形态；VLESS/VMess plain 模式 `[2B len]` 前缀、Trojan `[addr][len][CRLF]`、mux data 段）。
//
// 旧实现把 link 字节流原样搬到 wire（帧头一起上线 → 对端把整帧当载荷），
// 跨实现双向皆废（见 `reports/audit-2026-10-31-perf-mem-wiring/round4/Verify-XUDP.md`）。
// 本节的四个适配件在**边界**上做表示转换，内部 link 契约不变。

/// 探测到的 XUDP 帧种类与边界。
///
/// 帧线格式（`xray-xudp/src/packet.rs`）：`[2B meta_len][meta][?2B data_len][data]`，
/// data 段仅在 `opt & OPT_DATA` 置位时存在。载荷偏移由 meta_len 直接算出，
/// **不解析地址**——拆帧路径零分配、零摊平。status 走规范解析器同一张表
/// （`FrameStatus::from_byte`），不按 OPT_DATA 推断帧类。
enum FrameHead {
    /// 数据帧（New/Keep 带非空载荷）：`header_len` 字节帧头 + `data_len` 字节载荷
    Data { header_len: usize, data_len: usize },
    /// 整帧消费、不交付的帧：KeepAlive（载荷段一并丢弃）与空数据帧（Go xudp 读端
    /// `length > 0` 才交付，否则跳过）；整帧 `frame_len` 字节
    Skip { frame_len: usize },
    /// 流结束（End）：逻辑流到此为止，其后字节不再解析
    End,
}

/// meta 段上限：XUDP meta 含域名地址时最长 ~270B，512 足量。超限即判流损坏，
/// 避免对垃圾字节无限等一个 64KiB meta。
const MAX_XUDP_META: usize = 512;

/// 在字节切片上探测一个完整 XUDP 帧。`Ok(None)` = 数据不足一帧。
fn probe_xudp_frame(data: &[u8]) -> Result<Option<FrameHead>, PacketError> {
    if data.len() < 6 {
        return Ok(None);
    }
    let meta_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if !(MIN_META_LEN..=MAX_XUDP_META).contains(&meta_len) {
        return Err(PacketError::MetadataTooShort(meta_len));
    }
    if data.len() < 2 + meta_len {
        return Ok(None);
    }
    // meta 布局：[2B len][2B session][1B status][1B opt] → status 在 data[4]、opt 在 data[5]
    let status = FrameStatus::from_byte(data[4]).ok_or(PacketError::InvalidStatus(data[4]))?;
    // End：不读 data 段即流结束（规范解析器同款；Go xudp.go 在看 opt 之前就返回）
    if status == FrameStatus::End {
        return Ok(Some(FrameHead::End));
    }
    let mut frame_len = 2 + meta_len;
    let mut data_len = 0;
    if (data[5] & OPT_DATA) != 0 {
        if data.len() < frame_len + 2 {
            return Ok(None);
        }
        data_len = usize::from(u16::from_be_bytes([data[frame_len], data[frame_len + 1]]));
        frame_len += 2 + data_len;
        if data.len() < frame_len {
            return Ok(None);
        }
    }
    Ok(Some(if status == FrameStatus::KeepAlive || data_len == 0 {
        FrameHead::Skip { frame_len }
    } else {
        FrameHead::Data { header_len: frame_len - data_len, data_len }
    }))
}

/// 在 `data` 上连续切帧，直到数据不足（半帧留给调用方）或遇到 End。
/// 返回停下的偏移，以及是否已读到 End；出错时附带出错前停下的偏移。
fn split_frames<F>(data: &[u8], mut emit: F) -> Result<(usize, bool), (PacketError, usize)>
where
    F: FnMut(&[u8], &[u8]),
{
    let mut off = 0;
    while let Some(h) = probe_xudp_frame(&data[off..]).map_err(|e| (e, off))? {
        match h {
            FrameHead::Data { header_len, data_len } => {
                let frame = &data[off..off + header_len + data_len];
                emit(&frame[..header_len - 2], &frame[header_len..]);
                off += header_len + data_len;
            },
            FrameHead::Skip { frame_len } => off += frame_len,
            FrameHead::End => return Ok((off, true)),
        }
    }
    Ok((off, false))
}

/// XUDP 帧长度字段下界（`[2B session][1B status][1B opt]`）。
const MIN_META_LEN: usize = 4;

/// 池化 Buffer 装一段拷贝（免 `to_vec` 扁平化禁忌；容量按需，超池档走裸分配）。
fn buffer_from_slice(src: &[u8]) -> Buffer {
    // 走分层池取块（`new_pooled` → `alloc(size)` 向上取整到 tier 档）：
    // `with_capacity` 的精确容量（如 100B）在 release 时因 `capacity != TIER_SIZES[tier]`
    // 被丢弃（alloc.rs 的「缓冲池丢弃非标准容量块」分支）→ 每包分配一次丢一次；
    // 池化块容量恒等于 tier 大小，归还即回收。
    let mut b = Buffer::new_pooled(src.len().max(1));
    // 池化块容量 >= 请求量 ⇒ 恒写满；写不满即本函数的构造不变式被破坏，
    // 而载荷截断不报错（debug_assert 在 release 下消失）→ 用 release 也生效的断言。
    let written = b.write_from(src);
    assert_eq!(written, src.len(), "Buffer::new_pooled 已按载荷取块");
    b
}

/// 帧解析错误 → link 读错误（拆帧路径的流损坏一律 fail-visible）。
fn frame_err(e: PacketError) -> xray_buf::io::Error {
    xray_buf::io::Error::ReadError(format!("xudp frame: {e}"))
}

/// 承载在帧中途 EOF：只有帧边界上的 EOF 才是干净结束（#127）。
fn truncated_tail() -> xray_buf::io::Error {
    xray_buf::io::Error::ReadError("xudp frame: truncated tail at EOF".to_string())
}

/// XUDP 上行拆帧器：把 Link 字节流切回逐包裸载荷。
///
/// 帧完整落在单次输入内时**零拷贝**（直接在入参切片上切，仅回调切片）；
/// 只有跨 Buffer 边界的半帧才并入 `accum` 留待下次（一次拷贝）。
/// 帧种类（数据 / KeepAlive·空帧 / End）由 `probe_xudp_frame` 判定：status 与规范
/// 解析器同源校验，读到 End 即流结束（见 `ended()`）。
#[derive(Debug, Default)]
pub struct XudpUnframer {
    /// 跨 Buffer 的半帧残留（常态空）。
    accum: Vec<u8>,
    /// 已读到 End：逻辑流结束，其后字节不再拆帧（feed 为空操作）。
    ended: bool,
    /// 读端遇坏帧后暂存的 typed 错误：下次读入口不等内层直接返回它，只报一次。
    pending_err: Option<PacketError>,
}

impl XudpUnframer {
    /// 新建拆帧器。
    #[must_use]
    pub fn new() -> Self {
        Self { accum: Vec::new(), ended: false, pending_err: None }
    }

    /// 是否有未成帧的残留字节。
    #[must_use]
    pub fn pending(&self) -> bool {
        !self.accum.is_empty()
    }

    /// 是否已读到 End（流结束）。调用方据此以 EOF 收尾，不得继续等更多字节。
    #[must_use]
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// 标记流结束（常态零拷贝路径直接探帧、不经 `feed` 时用）。
    fn set_ended(&mut self) {
        self.ended = true;
    }

    /// 读端遇坏帧：暂存 typed 错误（同批已切出的好帧照常交付，错误留给读入口返回）。
    fn park_error(&mut self, e: PacketError) {
        self.pending_err = Some(e);
    }

    /// 取走暂存的坏帧错误（只报一次），并丢弃已被污染的残留字节——读端状态就此收敛。
    fn take_pending_error(&mut self) -> Option<PacketError> {
        let e = self.pending_err.take();
        if e.is_some() {
            self.accum.clear();
        }
        e
    }

    /// 把一段裸字节并入残留（调用方已自行切走完整帧时用）。
    fn push_tail(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.accum.extend_from_slice(bytes);
        }
    }

    /// 喂入一段字节；每个完整数据帧回调 `(meta 字节, 载荷)`。
    ///
    /// `meta` 为 `[2B meta_len][meta body]`（可直接喂 `FrameMetadata::from_bytes`）。
    /// KeepAlive 与空数据帧整帧消费、不回调；读到 End 即置流结束标志，其后字节
    /// 不再拆帧（再 feed 为空操作）。
    pub fn feed<F>(&mut self, bytes: &[u8], mut emit: F) -> Result<(), PacketError>
    where
        F: FnMut(&[u8], &[u8]),
    {
        if bytes.is_empty() || self.ended {
            return Ok(());
        }
        // 无残留 → 直接在入参切片上切（零拷贝）；有残留 → 并进 accum 一次性切。
        if self.accum.is_empty() {
            let (off, ended) = split_frames(bytes, &mut emit).map_err(|(e, _)| e)?;
            self.ended = ended;
            if !ended {
                self.push_tail(&bytes[off..]);
            }
            return Ok(());
        }
        self.accum.extend_from_slice(bytes);
        let (off, ended) = match split_frames(&self.accum, &mut emit) {
            Ok(split) => split,
            // 出错前已切出的帧已回调过：同样按偏移前进，重入才不会重复交付（M-4）
            Err((e, off)) => {
                self.accum.drain(..off);
                return Err(e);
            },
        };
        self.ended = ended;
        if off > 0 {
            self.accum.drain(..off);
        }
        Ok(())
    }
}

/// 解析帧头里的目标地址（trojan 上行按包目标用；vless/vmess plain 模式忽略）。
pub fn xudp_frame_target(meta: &[u8]) -> Result<Option<Destination>, PacketError> {
    let (m, _) = FrameMetadata::from_bytes(meta)?;
    Ok(m.target().cloned())
}

/// XUDP 下行裹帧器：逐包裸载荷 → XUDP 帧头（New 首帧 → Keep 后续）。
///
/// 回程目标只能取会话目标（wire 上不携带响应来源，与 Go plain 模式同局限）；
/// 支持 per-packet 目标覆盖（trojan 每包自描述地址）。
pub struct XudpReframer {
    dest: Destination,
    global_id: [u8; 8],
    new_sent: bool,
}

impl XudpReframer {
    /// 以会话目标构造；GlobalID 每会话随机（对齐 `UdpDispatchSession`）。
    #[must_use]
    pub fn new(dest: Destination) -> Self {
        Self { dest, global_id: rand::random(), new_sent: false }
    }

    /// 生成下一响应帧头（meta + 2B 载荷长度）写入 `out`（清空后写）。
    pub fn write_header(
        &mut self,
        payload_len: usize,
        target: Option<&Destination>,
        out: &mut Vec<u8>,
    ) -> Result<(), PacketError> {
        let dest = target.unwrap_or(&self.dest);
        let meta = if self.new_sent {
            FrameMetadata::keep_udp(dest.address().clone(), dest.port())
        } else {
            self.new_sent = true;
            FrameMetadata::new_udp(dest.address().clone(), dest.port(), self.global_id)
        };
        out.clear();
        meta.write_to(out)?;
        out.extend_from_slice(&(payload_len.min(usize::from(u16::MAX)) as u16).to_be_bytes());
        Ok(())
    }
}

/// Link 上行剥帧读端：把 XUDP 帧流交付为逐包裸载荷（一包一 Buffer）。
///
/// 一包一 Buffer 是 mux `TransferType::Packet` 写端的硬前提（它按 Buffer
/// 切帧——多包同 Buffer 会被拼进同一帧、单包跨 Buffer 会被拆成多帧）。
///
/// 流结束语义（GH #721）：读到 End 帧先交付此前的载荷，随后返回空（EOF）且其后
/// 恒 EOF，不再回内层等更多字节；内层 EOF 时若仍残留半帧，按截断报错（#127）。
/// 坏帧语义：同批已切出的好帧先交付，错误由本次调用或下次读入口直接返回一次——
/// 不等内层，也不会被随后的承载 EOF 改报成截断；返回后读端状态收敛。
pub struct XudpUnframingReader {
    inner: Box<dyn Reader>,
    unframer: XudpUnframer,
}

impl XudpUnframingReader {
    /// 包装内层读端。
    #[must_use]
    pub fn new(inner: Box<dyn Reader>) -> Self {
        Self { inner, unframer: XudpUnframer::new() }
    }
}

impl Reader for XudpUnframingReader {
    fn close(&mut self) {
        // 转发到内层：包装层不透传会让 `common.Close` 的等价语义中断在半路，
        // 被 detach 的 dispatch link 读端失去回收者（GH #59/#67）。
        self.inner.close();
    }

    fn interrupt(&self) {
        self.inner.interrupt();
    }

    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>> {
        Box::pin(async move {
            loop {
                // End 之后恒 EOF：不再回内层等更多字节
                if self.unframer.ended() {
                    return Ok(MultiBuffer::new());
                }
                // 暂存的坏帧错误：读入口不等内层直接返回一次；承载随后沉默或 EOF 都不改写它
                if let Some(e) = self.unframer.take_pending_error() {
                    return Err(frame_err(e));
                }
                let mut out = MultiBuffer::new();
                // 残留半帧在补入更多字节前切不出东西 → 先读一批
                let mb = match self.inner.read_multi_buffer().await {
                    Ok(mb) => mb,
                    // pipe 形态的 EOF 是 Err(Eof)：与空 MultiBuffer 同义，必须同样先查残留
                    Err(xray_buf::io::Error::Eof) => {
                        return if self.unframer.pending() {
                            Err(truncated_tail())
                        } else {
                            Err(xray_buf::io::Error::Eof)
                        };
                    },
                    Err(e) => return Err(e),
                };
                if mb.is_empty() {
                    // 内层 EOF：只有帧边界上才是干净 EOF；残留半帧 = 承载在帧中途截断（#127）
                    return if self.unframer.pending() {
                        Err(truncated_tail())
                    } else {
                        Ok(MultiBuffer::new())
                    };
                }
                'bufs: for mut buf in mb.into_buffers() {
                    if self.unframer.pending() {
                        // 半帧路径：并入 accum 后整段切（拷贝）
                        let mut target_err = None;
                        if let Err(e) = self.unframer.feed(buf.bytes(), |meta, payload| {
                            match xudp_frame_target(meta) {
                                Ok(target) => {
                                    // 逐包目标随载荷走（#123）：cone-NAT 复用不得改道
                                    let mut payload = buffer_from_slice(payload);
                                    if let Some(t) = target {
                                        payload.set_udp(Some(t.to_udp_target()));
                                    }
                                    out.push(payload);
                                },
                                Err(e) => target_err = Some(e),
                            }
                        }) {
                            // 坏帧：同批已切出的好帧照常交付，错误留给本批结束后返回（N-2）
                            self.unframer.park_error(e);
                            break 'bufs;
                        }
                        if let Some(e) = target_err {
                            self.unframer.park_error(e);
                            break 'bufs;
                        }
                        if self.unframer.ended() {
                            break 'bufs;
                        }
                        continue;
                    }
                    // 常态路径：Buffer 原地剥头 + split_to 取载荷（零拷贝）
                    loop {
                        let head = match probe_xudp_frame(buf.bytes()) {
                            Ok(head) => head,
                            // 坏帧：自坏帧起的字节丢弃、错误暂存；同批已切出的好帧先交付（N-1）
                            Err(e) => {
                                self.unframer.park_error(e);
                                break 'bufs;
                            },
                        };
                        match head {
                            Some(FrameHead::Data { header_len, data_len }) => {
                                // 帧头里的逐包目标跟着载荷走（#123）；meta 段 =
                                // 帧头去掉尾部 2B data_len
                                let target = match xudp_frame_target(&buf.bytes()[..header_len - 2])
                                {
                                    Ok(t) => t,
                                    Err(e) => {
                                        self.unframer.park_error(e);
                                        break 'bufs;
                                    },
                                };
                                buf.advance(header_len);
                                let mut payload = buf.split_to(data_len);
                                if let Some(t) = target {
                                    payload.set_udp(Some(t.to_udp_target()));
                                }
                                out.push(payload);
                            },
                            Some(FrameHead::Skip { frame_len }) => buf.advance(frame_len),
                            Some(FrameHead::End) => {
                                self.unframer.set_ended();
                                break 'bufs;
                            },
                            None => {
                                self.unframer.push_tail(buf.bytes());
                                break;
                            },
                        }
                    }
                }
                if !out.is_empty() {
                    return Ok(out);
                }
                // 同批没有已切出的好帧：本次调用直接报坏帧错误（不留给下次）
                if let Some(e) = self.unframer.take_pending_error() {
                    return Err(frame_err(e));
                }
            }
        })
    }
}

/// Link 下行裹帧写端：每次 `write_multi_buffer` = 一个数据报。
///
/// 调用方按包写（mux Keep 帧 / 隧道 wire 包），故一次调用即一帧；载荷
/// Buffer 原样挂到帧头之后（零拷贝，仅帧头进池化 Buffer）。
pub struct XudpFramingWriter {
    inner: Box<dyn Writer>,
    reframer: XudpReframer,
    scratch: Vec<u8>,
}

impl XudpFramingWriter {
    /// 以会话目标包装内层写端。
    #[must_use]
    pub fn new(inner: Box<dyn Writer>, dest: Destination) -> Self {
        Self { inner, reframer: XudpReframer::new(dest), scratch: Vec::with_capacity(64) }
    }
}

impl Writer for XudpFramingWriter {
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
        Box::pin(async move {
            if mb.is_empty() {
                return Ok(());
            }
            if mb.len() > usize::from(u16::MAX) {
                return Err(xray_buf::io::Error::WriteError(format!(
                    "xudp frame payload {} exceeds u16 length",
                    mb.len()
                )));
            }
            // 逐包目标优先（#123）：mux 边界的会话目标只是关联上下文，
            // 帧目标必须取本数据报携带的目标；缺省才回退会话目标。
            let target = mb.iter().find_map(|b| b.udp()).map(Destination::from_udp_target);
            self.reframer
                .write_header(mb.len(), target.as_ref(), &mut self.scratch)
                .map_err(|e| xray_buf::io::Error::WriteError(format!("xudp frame header: {e}")))?;
            let mut frame = Buffer::new();
            let written = frame.write_from(&self.scratch);
            assert_eq!(written, self.scratch.len(), "xudp frame header exceeds buffer capacity");
            let mut out = MultiBuffer::with_capacity(mb.buffer_count() + 1);
            out.push(frame);
            for buf in mb.into_buffers() {
                out.push(buf);
            }
            self.inner.write_multi_buffer(out).await
        })
    }

    fn shutdown(&self) {
        self.inner.shutdown();
    }

    fn shutdown_flush(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        self.inner.shutdown_flush()
    }

    /// 写聚合积压穿透（bd 1fipc）：包装层藏住 has_pending/flush_pending 会让
    /// 泵回合边界 flush 臂失明（内层 AggWriter 积压永不下发）。
    fn has_pending(&self) -> bool {
        self.inner.has_pending()
    }

    fn flush_pending(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        self.inner.flush_pending()
    }
}

/// 帧 scratch 容量保留下限 = 一次读块（8KiB）：低于它回收会立刻再长回去。
const FRAME_SCRATCH_FLOOR: usize = 8 * 1024;

/// 帧 scratch 的容量保留上限：本次用量 4 倍与下限取大。
///
/// 离群大包（wire 帧上限 64KiB）用完即回收，避免一次尖峰永久抬高每会话常驻；
/// 稳态大包流量下 4× 余量使容量不变（不会每包 realloc）。
fn retained_capacity(used: usize) -> usize {
    used.saturating_mul(4).max(FRAME_SCRATCH_FLOOR)
}

/// 清空帧 scratch 并按 `retained_capacity` 回收离群容量（GH #473/#455）。
pub fn recycle_frame_buf(buf: &mut Vec<u8>, used: usize) {
    buf.clear();
    let keep = retained_capacity(used);
    if buf.capacity() > keep {
        buf.shrink_to(keep);
    }
}

/// 「XUDP link 表示 ↔ `[2B BE len][裸载荷]` wire 表示」适配连接。
///
/// 覆盖两种 wire 帧格式完全相同的承载：
/// - **VLESS UDP**（Go `MultiLengthPacketWriter`/`LengthPacketReader`）；
/// - **AnyTLS UoT v2**（sing `common/uot` `isConnect=true` 模式：`[2B len][payload]`）。
///
/// 上行：link 的 XUDP 帧逐包剥成裸载荷，按 `[2B len][payload]` 写 wire（零额外
/// 拷贝——载荷切片直接进 wire 缓冲）；下行：wire 的 `[2B len][payload]` 逐包裹回
/// XUDP 帧写 link（载荷原地留在读缓冲，按段交付，帧头先行）。
pub struct XudpWireConn<C> {
    inner: C,
    /// 上行剥帧：XUDP 帧流 → 裸载荷
    unframer: XudpUnframer,
    /// 下行裹帧：裸载荷 → XUDP 帧流
    reframer: XudpReframer,
    /// 读侧缓冲：`rpos` 之前为已消费前缀（惰性压实），`rpos..` 起，
    /// `rview == 0` 时为原始 wire 字节（攒帧），`rview > 0` 时紧随其后是当前包
    /// 尚未交付的 payload（`rpos` 是它的起点，部分读只推进游标，GH #473）。
    rbuf: Vec<u8>,
    /// `rbuf` 中未消费数据的起始偏移
    rpos: usize,
    /// 当前帧载荷总长（整帧交付完时按它判定容量回收，见 `retained_capacity`）
    rframe: usize,
    rview: usize,
    /// 待发的 XUDP 帧头（meta + 2B 载荷长度）
    hdr: Vec<u8>,
    hpos: usize,
    /// 待写完的 wire 帧（UDP 帧不可分，部分写时缓存剩余）
    wpending: Vec<u8>,
    wpos: usize,
    /// 本轮 poll_write 已收下的字节数（返回 Pending 后重入不再重复喂）
    fed: usize,
    /// 测试锚（GH #80）：`rbuf` 内部搬移字节数累计——drain 前移未读尾部的量。
    /// 游标读全程不搬移未读尾部；回退逐读 front-drain 则单帧 ≈ N²/2。
    /// 仅测试构建存在，生产零成本。
    #[cfg(test)]
    moved: usize,
}

impl<C> XudpWireConn<C> {
    /// 以会话目标构造（wire 不携带回程来源，回程帧目标取它）。
    #[must_use]
    pub fn new(inner: C, dest: Destination) -> Self {
        Self {
            inner,
            unframer: XudpUnframer::new(),
            reframer: XudpReframer::new(dest),
            rbuf: Vec::new(),
            rpos: 0,
            rframe: 0,
            rview: 0,
            hdr: Vec::with_capacity(64),
            hpos: 0,
            wpending: Vec::new(),
            wpos: 0,
            fed: 0,
            #[cfg(test)]
            moved: 0,
        }
    }

    /// 消费读缓冲已解析前缀 `n` 字节：只推进游标，部分读不搬移未读尾部
    /// （GH #473）；整段交付完才清零并按本帧用量回收离群容量。已消费前缀的
    /// 压实只在需要补读（追加）时做一次，见 `poll_read` 第 4 步。
    fn consume(&mut self, n: usize) {
        self.rpos += n;
        if self.rpos >= self.rbuf.len() {
            self.rbuf.clear();
            self.rpos = 0;
            let keep = retained_capacity(self.rframe);
            if self.rbuf.capacity() > keep {
                self.rbuf.shrink_to(keep);
            }
        }
    }

    /// 计入一次 `rbuf` 前移搬移的字节数（GH #80 性能锚；仅测试构建记账）。
    #[cfg(test)]
    fn account_shift(&mut self, drained: usize) {
        self.moved += self.rbuf.len() - drained;
    }

    /// 生产构建空操作：保持调用点无条件（语句级 `#[cfg]` 属性未稳定）。
    #[cfg(not(test))]
    fn account_shift(&mut self, _drained: usize) {}
}

impl<C: AsyncRead + Unpin> AsyncRead for XudpWireConn<C> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            // 1) 待发的 XUDP 帧头优先（帧头必须排在载荷之前）
            if this.hpos < this.hdr.len() {
                let n = (this.hdr.len() - this.hpos).min(buf.remaining());
                buf.put_slice(&this.hdr[this.hpos..this.hpos + n]);
                this.hpos += n;
                return Poll::Ready(Ok(()));
            }
            // 2) 当前包有未交付 payload → 先交付（只推进游标，不搬移未读尾部）
            if this.rview > 0 {
                let n = this.rview.min(buf.remaining());
                buf.put_slice(&this.rbuf[this.rpos..this.rpos + n]);
                this.consume(n);
                this.rview -= n;
                return Poll::Ready(Ok(()));
            }
            // 3) 攒帧：够帧头且够 payload → 跳过前缀、裹 XUDP 帧头后交付
            let avail = this.rbuf.len() - this.rpos;
            if avail >= 2 {
                let len = usize::from(u16::from_be_bytes([
                    this.rbuf[this.rpos],
                    this.rbuf[this.rpos + 1],
                ]));
                if avail >= 2 + len {
                    this.consume(2);
                    // 空载荷帧会让下游 PacketReader 判流结束，直接跳过
                    if len == 0 {
                        continue;
                    }
                    this.rframe = len;
                    let mut hdr = std::mem::take(&mut this.hdr);
                    let res = this.reframer.write_header(len, None, &mut hdr);
                    this.hdr = hdr;
                    this.hpos = 0;
                    res.map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("udp wire: XUDP 应答帧头: {e}"),
                        )
                    })?;
                    this.rview = len;
                    continue;
                }
            }
            // 4) 不足一帧 → 整帧边界处压实已消费前缀（至多一次搬移），再补读
            if this.rpos > 0 {
                this.account_shift(this.rpos);
                this.rbuf.drain(..this.rpos);
                this.rpos = 0;
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                Poll::Ready(()) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return if this.rbuf.is_empty() {
                            Poll::Ready(Ok(())) // EOF：干净关闭
                        } else {
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "udp wire: truncated frame",
                            )))
                        };
                    }
                    this.rbuf.extend_from_slice(filled);
                },
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for XudpWireConn<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // 上一轮已收下 buf（Pending 重入）→ 只排干，不再重复喂
        if this.fed == 0 {
            // End 之后上行已 EOF 收尾：其后字节不拆帧、不报错（End 前的帧已全部下发）
            if this.unframer.ended() {
                return Poll::Ready(Ok(buf.len()));
            }
            let mut framed = std::mem::take(&mut this.wpending);
            framed.clear();
            this.wpos = 0;
            let fed = buf.len();
            let res = this.unframer.feed(buf, |_, payload| {
                framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                framed.extend_from_slice(payload);
            });
            this.wpending = framed;
            res.map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("udp wire: XUDP 帧解析: {e}"))
            })?;
            this.fed = fed;
        }
        // 排干 pending 帧（UDP 帧不可分）
        while this.wpos < this.wpending.len() {
            let n = std::task::ready!(
                Pin::new(&mut this.inner).poll_write(cx, &this.wpending[this.wpos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "udp wire: frame write stalled",
                )));
            }
            this.wpos += n;
        }
        let fed = this.fed;
        this.fed = 0;
        let used = this.wpending.len();
        recycle_frame_buf(&mut this.wpending, used);
        this.wpos = 0;
        Poll::Ready(Ok(fed))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 写侧半帧残留 = 调用方写入了不完整 XUDP 帧；静默关线会把截断伪装成正常收尾（#127）
        if this.unframer.pending() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "udp wire: truncated xudp frame at shutdown",
            )));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<C: Connection> Connection for XudpWireConn<C> {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.remote_addr()
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;

    use xray_common::net::{address::Address, port::Port};
    // PacketReader 只剩测试在用（生产收包路径已换借用式 classify_frame）
    use xray_xudp::packet::{PacketReader, parse_packet_slice_at};

    use super::*;

    /// Echo handler：读首帧 → 验证 target → 回写一帧（来源 = 请求 target）。
    struct EchoHandler;

    impl std::fmt::Debug for EchoHandler {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("EchoHandler")
        }
    }

    impl DispatchHandler for EchoHandler {
        fn tag(&self) -> &str {
            "echo"
        }

        fn dispatch(&self, dest: &Destination, link: Link) -> crate::default::PinFuture<()> {
            let dest = dest.clone();
            Box::pin(async move {
                use xray_buf::io::Reader;
                // 读首帧（XUDP New 帧）
                let mut reader = link.reader;
                let mb = match reader.read_multi_buffer().await {
                    Ok(mb) => mb,
                    Err(_) => return,
                };
                // q1r4q：首帧直接在 MultiBuffer 片段链上解析——PacketReader 本就
                // 泛型 over R: Read，ChainCursor 把片段链暴露为流，免 to_vec 摊平
                //（原 P1 收口点：UDP 小包 relay bench，oracle §7 Phase 1）。
                let bufs = mb.into_buffers();
                let mut cursor = ChainCursor::new(&bufs);
                let mut pr = PacketReader::new(&mut cursor);
                let pkt = match pr.read_packet() {
                    Ok(Some(p)) => p,
                    _ => return,
                };
                let (data, target) = pkt.into_parts();
                let echo_from = target.unwrap_or(dest);
                // 回写一帧（来源 = 请求目标）
                let mut frame = Vec::new();
                let meta =
                    FrameMetadata::new_udp(echo_from.address().clone(), echo_from.port(), [0u8; 8]);
                meta.write_to(&mut frame).unwrap();
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(&data);
                let mut out = xray_buf::multi::MultiBuffer::new();
                out.merge_bytes(&frame);
                use xray_buf::io::Writer;
                let mut writer = link.writer;
                let _ = writer.write_multi_buffer(out).await;
            })
        }
    }

    /// 每个请求帧都回显的 handler：link 必须长期存活（会话级期限测试需要
    /// 60s 之后仍能写/读，EchoHandler 只回一帧就退出）。
    #[derive(Debug)]
    struct EchoLoopHandler;

    impl DispatchHandler for EchoLoopHandler {
        fn tag(&self) -> &str {
            "echo-loop"
        }

        fn dispatch(&self, dest: &Destination, link: Link) -> crate::default::PinFuture<()> {
            let dest = dest.clone();
            Box::pin(async move {
                use xray_buf::io::{Reader, Writer};
                let mut reader = link.reader;
                let mut writer = link.writer;
                let mut unframer = XudpUnframer::new();
                loop {
                    let Ok(mb) = reader.read_multi_buffer().await else {
                        return;
                    };
                    let mut out = Vec::new();
                    let mut echoed = false;
                    if unframer
                        .feed(&mb.to_vec(), |_meta, payload| {
                            FrameMetadata::new_udp(dest.address().clone(), dest.port(), [0u8; 8])
                                .write_to(&mut out)
                                .expect("frame header fits");
                            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                            out.extend_from_slice(payload);
                            echoed = true;
                        })
                        .is_err()
                    {
                        return;
                    }
                    if echoed {
                        let mut reply = MultiBuffer::new();
                        reply.merge_bytes(&out);
                        if writer.write_multi_buffer(reply).await.is_err() {
                            return;
                        }
                    }
                }
            })
        }
    }

    fn udp_dest(ip: [u8; 4], port: u16) -> Destination {
        Destination::udp(Address::IPv4(Ipv4Addr::from(ip)), Port::new(port))
    }

    // ── t0ls1：Link 表示转换（XUDP 帧 ↔ 裸载荷）──

    fn udp_frame(payload: &[u8], ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut f = Vec::new();
        FrameMetadata::new_udp(udp_dest(ip, port).address().clone(), Port::new(port), [7u8; 8])
            .write_to(&mut f)
            .unwrap();
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// 按 `chunk` 给定的分段长度循环喂入拆帧器，返回切出的载荷。
    fn unframe_in_chunks(stream: &[u8], chunk: impl Fn(usize) -> usize) -> Vec<Vec<u8>> {
        let mut uf = XudpUnframer::new();
        let mut got = Vec::new();
        let mut off = 0;
        let mut i = 0;
        while off < stream.len() {
            let n = chunk(i).clamp(1, stream.len() - off);
            uf.feed(&stream[off..off + n], |_, payload| got.push(payload.to_vec())).unwrap();
            off += n;
            i += 1;
        }
        assert!(!uf.pending(), "完整流喂完后不得留半帧");
        got
    }

    /// 拆帧结果对分段方式不变：整段、1 字节、3 字节碎片、对半切结果一致。
    #[test]
    fn xudp_unframer_segmentation_invariant() {
        let mut stream = udp_frame(b"first-payload", [8, 8, 8, 8], 53);
        stream.extend_from_slice(&udp_frame(b"p2", [1, 0, 0, 1], 443));
        let expect = vec![b"first-payload".to_vec(), b"p2".to_vec()];

        assert_eq!(unframe_in_chunks(&stream, |_| stream.len()), expect, "整段喂入");
        assert_eq!(unframe_in_chunks(&stream, |_| 1), expect, "1 字节碎片");
        assert_eq!(unframe_in_chunks(&stream, |_| 3), expect, "3 字节碎片（错位帧边界）");
        let half = stream.len() / 2;
        assert_eq!(
            unframe_in_chunks(&stream, |i| if i == 0 { half } else { stream.len() }),
            expect
        );
    }

    /// 空载荷帧与残留不串包：喂入半帧时拆帧器只留残留、不吐包。
    #[test]
    fn xudp_unframer_holds_partial_frame() {
        let mut frame = udp_frame(b"abcd", [8, 8, 8, 8], 53);
        let head = frame.len() - 2;
        let mut uf = XudpUnframer::new();
        let mut got = Vec::new();
        uf.feed(&frame[..head], |_, p| got.push(p.to_vec())).unwrap();
        assert!(got.is_empty(), "半帧不得交付");
        assert!(uf.pending(), "半帧必须留残留");
        frame.drain(..head);
        uf.feed(&frame, |_, p| got.push(p.to_vec())).unwrap();
        assert_eq!(got, vec![b"abcd".to_vec()]);
        assert!(!uf.pending());
    }

    /// 写端裹帧 → 读端拆帧往返：首帧 New、后续 Keep，载荷逐字节一致。
    #[tokio::test]
    async fn xudp_framing_writer_roundtrip_new_then_keep() {
        #[derive(Clone)]
        struct Capture(std::sync::Arc<parking_lot::Mutex<Vec<u8>>>);
        impl Writer for Capture {
            fn write_multi_buffer(
                &mut self,
                mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
                Box::pin(async move {
                    let mut g = self.0.lock();
                    for b in mb.iter() {
                        g.extend_from_slice(b.bytes());
                    }
                    Ok(())
                })
            }
        }

        let cap = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let mut w = XudpFramingWriter::new(
            Box::new(Capture(std::sync::Arc::clone(&cap))),
            udp_dest([8, 8, 8, 8], 53),
        );
        for payload in [b"dns-query".as_slice(), b"second".as_slice()] {
            let mut mb = MultiBuffer::new();
            mb.push(xray_buf::buffer::Buffer::from_vec(payload.to_vec()));
            w.write_multi_buffer(mb).await.unwrap();
        }

        let bytes = cap.lock().clone();
        let (first, _) = FrameMetadata::from_bytes(&bytes).unwrap();
        assert_eq!(first.status(), xray_xudp::packet::FrameStatus::New, "首帧必须是 New");
        assert!(first.global_id().is_some(), "New 帧必须带 GlobalID");
        assert_eq!(first.target(), Some(&udp_dest([8, 8, 8, 8], 53)), "帧目标 = 会话目标");
        let FrameHead::Data { header_len, data_len } =
            probe_xudp_frame(&bytes).unwrap().expect("首帧完整")
        else {
            panic!("首帧必须是数据帧");
        };
        let (second, _) = FrameMetadata::from_bytes(&bytes[header_len + data_len..]).unwrap();
        assert_eq!(second.status(), xray_xudp::packet::FrameStatus::Keep, "后续帧必须是 Keep");

        // 拆帧还原：载荷逐字节一致（New/Keep 都是数据帧）
        assert_eq!(
            unframe_in_chunks(&bytes, |_| bytes.len()),
            vec![b"dns-query".to_vec(), b"second".to_vec()]
        );
    }

    /// q1r4q：把不连续 Buffer 片段链暴露为 `io::Read`，让 `PacketReader`
    /// （`R: Read` 泛型）跨片段解析，免 to_vec 摊平拷贝。持 `&[Buffer]`
    /// 单一借用（而非 Vec<&[u8]> scratch）：解析尝试之间会 advance/drain
    /// `accum`，单借用随解析块结束即失效，不与突变冲突。
    struct ChainCursor<'a> {
        bufs: &'a [xray_buf::buffer::Buffer],
        idx: usize,
        off: usize,
        /// 全局已消费字节数（帧累积消费 advance/drain 的依据）。
        pos: usize,
    }

    impl<'a> ChainCursor<'a> {
        fn new(bufs: &'a [xray_buf::buffer::Buffer]) -> Self {
            Self { bufs, idx: 0, off: 0, pos: 0 }
        }
    }

    impl io::Read for ChainCursor<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            // 跳过耗尽的片段（含零长片段）
            while self.idx < self.bufs.len() && self.off >= self.bufs[self.idx].len() {
                self.idx += 1;
                self.off = 0;
            }
            if out.is_empty() || self.idx == self.bufs.len() {
                return Ok(0); // EOF：read_exact 转 UnexpectedEof（半帧语义不变）
            }
            let cur = self.bufs[self.idx].bytes();
            let n = cur.len().saturating_sub(self.off).min(out.len());
            out[..n].copy_from_slice(&cur[self.off..self.off + n]);
            self.off += n;
            self.pos += n;
            Ok(n)
        }
    }

    #[tokio::test]
    async fn send_recv_roundtrip() {
        let mut session = UdpDispatchSession::new(Arc::new(EchoHandler));
        let dest = udp_dest([8, 8, 4, 4], 53);
        session.send_packet(&dest, b"dns-query").await.expect("send failed");

        let (source, payload) =
            session.recv_packet().await.expect("recv failed").expect("session ended");
        assert_eq!(payload, b"dns-query");
        assert_eq!(source, dest, "echo source should carry per-packet target");
    }

    /// ADR-0004 §2.6 A1（账本侧）：首包建立的 dispatch link 任务必须落在本会话
    /// 的账本内（在途可见），且 `drain` 后归零、报告 `timed_out == 0`。
    ///
    /// 生产路径只在**空闲终态提交**时 drain（GH #328 `terminate_idle`）；本断言
    /// 钉的是账本本身可排空，不是站点调用形态。
    #[tokio::test]
    async fn udp_session_scope_a1_drain_zeroes_in_flight() {
        #[derive(Debug)]
        struct Hanging;

        impl DispatchHandler for Hanging {
            fn tag(&self) -> &str {
                "hanging"
            }

            fn dispatch(&self, _dest: &Destination, _link: Link) -> crate::default::PinFuture<()> {
                Box::pin(std::future::pending())
            }
        }

        let mut session = UdpDispatchSession::new(Arc::new(Hanging));
        assert_eq!(session.scope.in_flight(), 0, "新建会话零在途任务");

        session.send_packet(&udp_dest([1, 1, 1, 1], 53), b"first").await.expect("首包建 link");
        assert_eq!(session.scope.in_flight(), 1, "首包后 dispatch link 任务必须在账本内");

        let report = session.scope.drain(std::time::Duration::from_secs(5)).await;
        assert_eq!(report.timed_out, 0, "可中止的在途任务应能等净");
        assert_eq!(session.scope.in_flight(), 0, "排空后归零（泄漏判据）");
    }

    /// GH #328：空闲期限在恰好 60s 边界提交终态——边界前仍可发，边界时刻起
    /// 拒新数据报（稳定 `TimedOut`），终态提交同时排空 dispatch 任务。
    #[tokio::test(start_paused = true)]
    async fn idle_timeout_commits_at_exact_boundary_and_drains_task() {
        let mut session = UdpDispatchSession::new(Arc::new(EchoLoopHandler));
        let dest = udp_dest([8, 8, 4, 4], 53);
        session.send_packet(&dest, b"seed").await.expect("seed send");
        let (source, payload) = session.recv_packet().await.expect("seed recv").expect("echo");
        assert_eq!(source, dest);
        assert_eq!(payload, b"seed");

        // 59.999s：期限未到，仍在服务。
        tokio::time::advance(std::time::Duration::from_millis(59_999)).await;
        session.send_packet(&dest, b"just-in-time").await.expect("must survive before boundary");

        // 恰好 60.000s：终态提交（Go timer 到期语义）。
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        let err = session
            .send_packet(&dest, b"late")
            .await
            .expect_err("idle commit must reject the datagram");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "stable timeout error: {err}");
        assert_eq!(session.scope.in_flight(), 0, "idle commit drains the dispatch task");
        assert!(session.inner.is_none(), "terminal session holds no link");

        // 终态稳定：recv 也一样报超时，不静默重建 link。
        let err = session.recv_packet().await.expect_err("terminal recv must not resume");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    /// GH #328：响应活动续期（Go `handleInput` 的 `timer.Update()`）——每个回复
    /// 把期限重新推后，累计跨度 > 一个期限的活跃会话不判负。
    #[tokio::test(start_paused = true)]
    async fn response_activity_refreshes_idle_deadline() {
        let mut session = UdpDispatchSession::new(Arc::new(EchoLoopHandler));
        let dest = udp_dest([8, 8, 4, 4], 53);
        for round in 0..3 {
            session.send_packet(&dest, b"ping").await.expect("send");
            let (_, payload) = session.recv_packet().await.expect("recv").expect("echo");
            assert_eq!(payload, b"ping", "round {round}");
            // 轮间静置 59s（< 60s 期限）；两轮累计 118s 远超一个期限。
            if round < 2 {
                tokio::time::advance(std::time::Duration::from_secs(59)).await;
            }
        }
    }

    /// GH #328：期限随会话对象存活——旧会话终态后，替换会话的期限独立起算，
    /// 越过旧会话的原始期限不会误杀它（stale timer 隔离）。
    #[tokio::test(start_paused = true)]
    async fn stale_idle_timer_cannot_remove_replacement_session() {
        let dest = udp_dest([8, 8, 4, 4], 53);
        let mut stale = UdpDispatchSession::new(Arc::new(EchoLoopHandler));
        stale.send_packet(&dest, b"old").await.expect("old send");
        tokio::time::advance(std::time::Duration::from_secs(60)).await;
        stale.send_packet(&dest, b"old-late").await.expect_err("old session must commit idle");
        drop(stale);

        // 替换会话：期限自其 link 建立（t=60）起算 60s。
        let mut replacement = UdpDispatchSession::new(Arc::new(EchoLoopHandler));
        replacement.send_packet(&dest, b"new").await.expect("replacement establishes");
        let (_, payload) = replacement.recv_packet().await.expect("recv").expect("echo");
        assert_eq!(payload, b"new");

        // t=90 越过旧会话的原始期限（60），替换会话仍活。
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        replacement
            .send_packet(&dest, b"new-active")
            .await
            .expect("stale timer must not touch replacement");
    }

    /// GH #328：调用方可显式关闭会话级空闲淘汰（`None` = 自管生命周期）。
    #[tokio::test(start_paused = true)]
    async fn idle_timeout_can_be_disabled_explicitly() {
        let mut session =
            UdpDispatchSession::new(Arc::new(EchoLoopHandler)).with_idle_timeout(None);
        let dest = udp_dest([8, 8, 4, 4], 53);
        session.send_packet(&dest, b"one").await.expect("send");
        tokio::time::advance(std::time::Duration::from_secs(3600)).await;
        session.send_packet(&dest, b"two").await.expect("explicitly disabled idle timeout");
    }

    /// GH #541：XUDP 单包上限 = Go `xudp.go:100` 的 `length+666 > buf.Size`（8192）
    /// ⇒ 载荷 7526 通过、7527 丢弃。丢弃发生在 establish 之前（不建 link、不落帧）。
    #[tokio::test]
    async fn oversized_datagram_is_dropped_at_go_boundary() {
        #[derive(Debug)]
        struct Hanging;

        impl DispatchHandler for Hanging {
            fn tag(&self) -> &str {
                "hanging"
            }

            fn dispatch(&self, _dest: &Destination, _link: Link) -> crate::default::PinFuture<()> {
                Box::pin(std::future::pending())
            }
        }

        let mut session = UdpDispatchSession::new(Arc::new(Hanging));
        session
            .send_packet(&udp_dest([8, 8, 8, 8], 53), &vec![0u8; 7527])
            .await
            .expect("超限是静默丢弃（Go 同款），不是错误");
        assert!(session.inner.is_none(), "超限数据报不得建 link / 落帧");

        session.send_packet(&udp_dest([8, 8, 8, 8], 53), &vec![0u8; 7526]).await.expect("上界发");
        assert!(session.inner.is_some(), "上界那一档必须发出");
    }

    /// bd kol4a：`with_access` 的会话 establish 必须走 `dispatch_with_access`
    /// 且原样携带 `from`/`inbound_name`（GlobalID 派生链第一环——生产链终点
    /// `MuxBridge::dispatch_with_access` 按它们算 XUDP GlobalID）；无 access
    /// 的会话保持旧 `dispatch`（不记次数）。
    #[tokio::test]
    async fn with_access_routes_through_dispatch_with_access() {
        #[derive(Debug)]
        struct AccessCapture {
            seen: std::sync::Arc<parking_lot::Mutex<Vec<crate::default::AccessContext>>>,
        }

        impl DispatchHandler for AccessCapture {
            fn tag(&self) -> &str {
                "access-capture"
            }

            fn dispatch(&self, _dest: &Destination, _link: Link) -> crate::default::PinFuture<()> {
                Box::pin(async move {})
            }

            fn dispatch_with_access(
                &self,
                _dest: &Destination,
                _link: Link,
                access: crate::default::AccessContext,
            ) -> crate::default::PinFuture<()> {
                self.seen.lock().push(access);
                Box::pin(async move {})
            }
        }

        let seen = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let handler: Arc<dyn DispatchHandler> =
            Arc::new(AccessCapture { seen: std::sync::Arc::clone(&seen) });
        let mut session =
            UdpDispatchSession::new(handler).with_access(crate::default::AccessContext {
                from: "10.0.0.9:5555".to_string(),
                inbound_name: "socks".to_string(),
                ..crate::default::AccessContext::default()
            });
        session.send_packet(&udp_dest([8, 8, 8, 8], 53), b"probe").await.expect("send failed");

        // establish 的 spawn 与断言并发——按截止时间轮询，不 sleep 固定值
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            {
                // 内层块：MutexGuard 不得跨 await（clippy await_holding_lock）
                let snapshot = seen.lock();
                if !snapshot.is_empty() || std::time::Instant::now() > deadline {
                    assert_eq!(snapshot.len(), 1, "establish 必须恰好 dispatch_with_access 一次");
                    assert_eq!(snapshot[0].from, "10.0.0.9:5555");
                    assert_eq!(snapshot[0].inbound_name, "socks");
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn second_packet_uses_keep_frame_with_target() {
        #[derive(Debug)]
        struct CaptureHandler(std::sync::Arc<parking_lot::Mutex<Vec<(Destination, Vec<u8>)>>>);

        impl DispatchHandler for CaptureHandler {
            fn tag(&self) -> &str {
                "capture"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> crate::default::PinFuture<()> {
                let captured = std::sync::Arc::clone(&self.0);
                Box::pin(async move {
                    use xray_buf::io::{Reader, Writer};
                    let mut reader = link.reader;
                    let mut writer = link.writer;
                    // q1r4q：Buffer 片段链累积（原 Vec 连续化 + to_vec+extend 双拷贝，
                    // P1 收口点：udp relay bench 轮次）
                    let mut accum: Vec<_> = Vec::new();
                    loop {
                        let mb = match reader.read_multi_buffer().await {
                            Ok(mb) => mb,
                            Err(_) => break,
                        };
                        accum.extend(mb.into_buffers());
                        loop {
                            let (r, consumed) = {
                                let mut cursor = ChainCursor::new(&accum);
                                let mut pr = PacketReader::new(&mut cursor);
                                let r = pr.read_packet();
                                (r, cursor.pos)
                            };
                            match r {
                                Ok(Some(pkt)) => {
                                    let (data, target) = pkt.into_parts();
                                    if let Some(t) = target {
                                        captured.lock().push((t, data));
                                        // 每捕获一包回一帧（Keep，来源 = 固定地址）
                                        let mut frame = Vec::new();
                                        FrameMetadata::keep_udp(
                                            Address::IPv4(Ipv4Addr::new(1, 1, 1, 1)),
                                            Port::new(53),
                                        )
                                        .write_to(&mut frame)
                                        .unwrap();
                                        frame.extend_from_slice(&1u16.to_be_bytes());
                                        frame.extend_from_slice(b"x");
                                        let mut out = xray_buf::multi::MultiBuffer::new();
                                        out.merge_bytes(&frame);
                                        if writer.write_multi_buffer(out).await.is_err() {
                                            break;
                                        }
                                    }
                                    // 消费已解析前缀：整 Buffer 弹出、半 Buffer advance
                                    //（指针级前进，免字节级 drain 搬移；qyn8 语义不变）
                                    let mut left = consumed;
                                    let mut done = 0;
                                    while left > 0 {
                                        let l = accum[done].len();
                                        if l <= left {
                                            done += 1;
                                            left -= l;
                                        } else {
                                            accum[done].advance(left);
                                            left = 0;
                                        }
                                    }
                                    accum.drain(..done);
                                },
                                _ => break,
                            }
                        }
                    }
                })
            }
        }

        let store = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let handler: std::sync::Arc<dyn DispatchHandler> =
            std::sync::Arc::new(CaptureHandler(std::sync::Arc::clone(&store)));
        let mut session = UdpDispatchSession::new(handler);
        let d1 = udp_dest([8, 8, 8, 8], 53);
        let d2 = udp_dest([1, 0, 0, 1], 53);
        session.send_packet(&d1, b"first").await.unwrap();
        session.send_packet(&d2, b"second").await.unwrap();
        // 收两个回包（清空响应管道）
        let _ = session.recv_packet().await.unwrap();
        let _ = session.recv_packet().await.unwrap();
        let got = store.lock();
        assert_eq!(got.len(), 2, "both packets should reach outbound");
        assert_eq!(got[0].0, d1);
        assert_eq!(got[1].0, d2, "Keep frame must carry real per-packet target");
        assert_eq!(got[1].1, b"second");
    }

    #[tokio::test]
    async fn recv_before_send_pends() {
        // 未建立 link 时 recv_packet 挂起（不 panic、不返回）
        let mut session = UdpDispatchSession::new(Arc::new(EchoHandler));
        let r =
            tokio::time::timeout(std::time::Duration::from_millis(50), session.recv_packet()).await;
        assert!(r.is_err(), "recv before send must pend");
    }

    /// qyn8：只写坏帧且保持写端打开的 handler。
    #[derive(Debug)]
    struct BadFrameHandler;

    impl DispatchHandler for BadFrameHandler {
        fn tag(&self) -> &str {
            "badframe"
        }

        fn dispatch(&self, _dest: &Destination, link: Link) -> crate::default::PinFuture<()> {
            Box::pin(async move {
                use xray_buf::io::Writer;
                let mut out = xray_buf::multi::MultiBuffer::new();
                // 坏帧：长度头声明 body_len=3 < MIN_META_LEN(4) → MetadataTooShort
                out.merge_bytes(&[0x00u8, 0x03]);
                let mut writer = link.writer;
                let _ = writer.write_multi_buffer(out).await;
                // 保持写端打开：EOF 会把忙旋误判成正常关会话
                std::future::pending::<()>().await;
            })
        }
    }

    #[tokio::test]
    async fn bad_frame_errs_once_then_blocks() {
        // qyn8 回归：坏帧 → recv_packet Err；Err 分支 drain 坏帧后 accum 前进，
        // 下一次 recv 阻塞等新数据。修复前坏帧滞留 accum，重解析同一字节无限
        // Err（调用方 continue 即同步忙旋 100% CPU）。
        let mut session = UdpDispatchSession::new(Arc::new(BadFrameHandler));
        let dest = udp_dest([8, 8, 4, 4], 53);
        session.send_packet(&dest, b"ping").await.expect("send failed");

        let err = session.recv_packet().await.expect_err("bad frame must err");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let spin =
            tokio::time::timeout(std::time::Duration::from_millis(150), session.recv_packet())
                .await;
        assert!(
            spin.is_err(),
            "recv_packet must block after draining bad frame (busy-spin regression)"
        );
    }

    /// 回归钉：一次读入多帧时逐帧前进读游标（`accum[..start]` 留作垃圾前缀），
    /// 已消费字节不再整段前移。断回退：改回 `accum.drain(..consumed)` 后
    /// `start` 恒 0 且 `accum` 每帧缩短 → 本测试红。
    #[tokio::test]
    async fn recv_advances_cursor_without_shifting_consumed_prefix() {
        const FRAMES: usize = 8;
        const PAYLOAD: usize = 4;

        #[derive(Debug)]
        struct MultiFrameHandler;

        impl DispatchHandler for MultiFrameHandler {
            fn tag(&self) -> &str {
                "multiframe"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> crate::default::PinFuture<()> {
                Box::pin(async move {
                    use xray_buf::io::Writer;
                    let mut bytes = Vec::new();
                    for i in 0..FRAMES {
                        FrameMetadata::keep_udp(
                            Address::IPv4(Ipv4Addr::new(9, 9, 9, 9)),
                            Port::new(53),
                        )
                        .write_to(&mut bytes)
                        .unwrap();
                        bytes.extend_from_slice(&(PAYLOAD as u16).to_be_bytes());
                        bytes.extend_from_slice(&(i as u32).to_be_bytes());
                    }
                    let mut out = MultiBuffer::new();
                    out.merge_bytes(&bytes);
                    let mut writer = link.writer;
                    let _ = writer.write_multi_buffer(out).await;
                    // 保持写端打开（EOF 会结束会话）
                    std::future::pending::<()>().await;
                })
            }
        }

        let mut probe = Vec::new();
        FrameMetadata::keep_udp(Address::IPv4(Ipv4Addr::new(9, 9, 9, 9)), Port::new(53))
            .write_to(&mut probe)
            .unwrap();
        probe.extend_from_slice(&(PAYLOAD as u16).to_be_bytes());
        probe.extend_from_slice(&0u32.to_be_bytes());
        let frame_len = probe.len();

        let mut session = UdpDispatchSession::new(Arc::new(MultiFrameHandler));
        let dest = udp_dest([8, 8, 4, 4], 53);
        session.send_packet(&dest, b"ping").await.expect("send failed");

        let mut saw_cursor = false;
        let mut compactions = 0;
        let mut prev_buffered = FRAMES * frame_len;
        for i in 0..FRAMES {
            let (source, payload) = session.recv_packet().await.unwrap().unwrap();
            assert_eq!(source, udp_dest([9, 9, 9, 9], 53), "源 = 帧内 target");
            assert_eq!(payload, (i as u32).to_be_bytes().to_vec(), "第 {i} 帧载荷");
            let (start, buffered) = {
                let inner = session.inner.as_ref().unwrap();
                (inner.start, inner.accum.len())
            };
            if i + 1 < FRAMES {
                assert_eq!(
                    buffered - start,
                    (FRAMES - i - 1) * frame_len,
                    "未消费字节 = 剩余帧数 × 帧长"
                );
                if start > 0 {
                    // 游标路径：已消费前缀原地留着，剩余字节不搬移。
                    saw_cursor = true;
                    assert_eq!(buffered, prev_buffered, "游标前进不得搬移剩余字节");
                    assert!(start <= buffered / 2, "残留上界 = 2× 未消费字节（第 {i} 帧）");
                } else {
                    // 惰性 compact：真搬一次，搬完前缀归零。
                    compactions += 1;
                    assert!(buffered < prev_buffered, "compact 必须真搬移（第 {i} 帧）");
                }
                prev_buffered = buffered;
            } else {
                assert_eq!(buffered, 0, "最后一帧消费完必须清空 accum");
                assert_eq!(start, 0, "清空后游标归零");
            }
        }
        assert!(saw_cursor, "已消费前缀必须靠游标前进（回退到每帧 drain 则 start 恒 0）");
        assert!(compactions >= 1, "越过一半必须 compact，否则 accum 无界增长");
    }

    /// q1r4q 回归钉：同一 UDP 帧流按不同分段方式（单段/碎片边界任意错位）
    /// 经片段链重组解析，结果逐字节相同（帧数/载荷/target 全等）。
    #[test]
    fn chain_parse_reassembly_is_segmentation_invariant() {
        let build_frame = |payload: &[u8], ip: [u8; 4]| -> Vec<u8> {
            let mut f = Vec::new();
            FrameMetadata::new_udp(udp_dest(ip, 53).address().clone(), Port::new(53), [7u8; 8])
                .write_to(&mut f)
                .unwrap();
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            f.extend_from_slice(payload);
            f
        };
        let mut stream = build_frame(b"first-payload", [8, 8, 8, 8]);
        stream.extend_from_slice(&build_frame(b"p2", [1, 0, 0, 1]));

        let to_bufs = |chunks: &[&[u8]]| -> Vec<xray_buf::buffer::Buffer> {
            // from_vec = Frozen 语义：非池来源永不回池，无假池污染面
            chunks.iter().map(|c| xray_buf::buffer::Buffer::from_vec(c.to_vec())).collect()
        };
        let parse_all = |bufs: &[xray_buf::buffer::Buffer]| -> Vec<(Vec<u8>, Option<Destination>)> {
            let mut cursor = ChainCursor::new(bufs);
            let mut pr = PacketReader::new(&mut cursor);
            let mut got = Vec::new();
            while let Ok(Some(pkt)) = pr.read_packet() {
                got.push(pkt.into_parts());
            }
            got
        };

        let whole = parse_all(&to_bufs(&[&stream]));
        assert_eq!(whole.len(), 2, "两条帧都应解出");

        // 3 字节碎片：片段边界与帧边界错位
        let frags: Vec<&[u8]> = stream.chunks(3).collect();
        assert_eq!(parse_all(&to_bufs(&frags)), whole, "3 字节碎片重组必须逐字节一致");

        // 1 字节 + 剩余：切进 2B 长度头内部
        let head1 = [&stream[..1], &stream[1..]];
        assert_eq!(parse_all(&to_bufs(&head1)), whole, "1 字节分段重组必须逐字节一致");

        // 对半切
        let half = stream.len() / 2;
        let halves = [&stream[..half], &stream[half..]];
        assert_eq!(parse_all(&to_bufs(&halves)), whole, "对半分段重组必须逐字节一致");
    }

    // ── q1r4q 分配取证：线程归属计数分配器（libtest 并行下他线程分配不串扰）──

    use std::{
        alloc::{GlobalAlloc, Layout, System},
        cell::Cell,
    };

    thread_local! {
        // pub(crate)：本 crate 其他测试模块复用此计数（一个二进制只能有一个
        // `#[global_allocator]`，故计数源共享而非各造一份）。
        pub(crate) static THREAD_ALLOCS: Cell<usize> = const { Cell::new(0) };
    }

    struct CountingAlloc;

    unsafe impl GlobalAlloc for CountingAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // try_with：TLS 析构期分配无法归属任何线程，跳过记账（分配器内禁 panic）
            let _ = THREAD_ALLOCS.try_with(|c| c.set(c.get() + 1));
            // SAFETY: 透传 System，布局合法性由 GlobalAlloc 契约保证
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: 指针/布局配对由 GlobalAlloc 契约保证
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static Q1R4Q_ALLOC: CountingAlloc = CountingAlloc;

    /// q1r4q 分配取证：同一帧流上旧路径（to_vec 摊平 + Cursor）与新路径
    /// （片段链直读）的每包堆分配次数对比。数据帧到达本身（池化 Buffer
    /// 移交）在两路径下都零分配，已在窗口外构造以排除干扰。
    // lib.rs:8 的 warn(print_stdout) 排在 :7 test 级 allow 之后将其覆盖，
    // 本测试取证数字须打印——按仓规显式 allow + 理由。
    #[allow(clippy::print_stdout)]
    #[test]
    fn chain_parse_allocs_per_packet_drop() {
        const PACKETS: usize = 128;
        let mut stream = Vec::new();
        for i in 0..PACKETS {
            let mut f = Vec::new();
            FrameMetadata::new_udp(
                udp_dest([10, 0, 0, (i % 254 + 1) as u8], 53).address().clone(),
                Port::new(53),
                [i as u8; 8],
            )
            .write_to(&mut f)
            .unwrap();
            f.extend_from_slice(&16u16.to_be_bytes());
            f.extend_from_slice(&[0u8; 16]);
            stream.extend_from_slice(&f);
        }

        let before = THREAD_ALLOCS.with(|c| c.get());
        // 旧路径（改前 CaptureHandler 每读一轮）：to_vec 摊平 + Cursor 重扫
        for _ in 0..PACKETS {
            let flat = stream.clone(); // ≙ mb.to_vec()：整帧堆分配 + 拷贝
            let mut cursor = std::io::Cursor::new(&flat[..]);
            let mut pr = PacketReader::new(&mut cursor);
            assert!(pr.read_packet().is_ok_and(|o| o.is_some()));
        }
        let old_allocs = THREAD_ALLOCS.with(|c| c.get()) - before;

        // 新路径（改后）：到达帧 = Buffer 移交（窗口外预构造），链上直读
        let arrived: Vec<_> =
            (0..PACKETS).map(|_| xray_buf::buffer::Buffer::from_vec(stream.clone())).collect();
        let mut bufs: Vec<xray_buf::buffer::Buffer> = Vec::new();
        let before = THREAD_ALLOCS.with(|c| c.get());
        for buf in arrived {
            bufs.clear();
            bufs.push(buf);
            let parsed = {
                let mut cursor = ChainCursor::new(&bufs);
                let mut pr = PacketReader::new(&mut cursor);
                pr.read_packet().is_ok_and(|o| o.is_some())
            };
            assert!(parsed);
        }
        let new_allocs = THREAD_ALLOCS.with(|c| c.get()) - before;

        let old_pp = old_allocs / PACKETS;
        let new_pp = new_allocs / PACKETS;
        println!("q1r4q per-packet allocs: old(to_vec+Cursor)={old_pp} new(chain)={new_pp}");
        assert_eq!(old_pp, 3, "旧路径每包 3 次分配（to_vec + reader scratch + 载荷 Vec）");
        assert_eq!(new_pp, 2, "新路径每包 2 次分配（摊平分配已删，剩 scratch + 载荷）");
    }

    /// bd lppdz 分配取证：`recv_packet` 收包内层（解析一帧 + 取出载荷 + 前进
    /// accum）的 A/B。旧路径（Cursor + `PacketReader::into_parts`）= 2 次/包
    /// （reader scratch + 载荷 Vec）；新路径（借用式 `parse_packet_slice_at`）
    /// 只剩载荷 `to_vec` 的 1 次——那是 `recv_packet` 返回
    /// `(Destination, Vec<u8>)` 的契约成本（借用活不过 `accum.drain`），
    /// 归零需改 API 签名（10+ 调用方含 xray-core 红线文件），不属本票。
    // 取证数字须打印（同 q1r4q 先例：显式 allow + 理由）。
    #[allow(clippy::print_stdout)]
    #[test]
    fn recv_parse_allocs_per_packet_ab() {
        const PACKETS: usize = 256;
        let mut stream = Vec::new();
        for i in 0..PACKETS {
            let mut f = Vec::new();
            FrameMetadata::new_udp(
                udp_dest([10, 0, 0, (i % 254 + 1) as u8], 53).address().clone(),
                Port::new(53),
                [i as u8; 8],
            )
            .write_to(&mut f)
            .unwrap();
            f.extend_from_slice(&16u16.to_be_bytes());
            f.extend_from_slice(&[0u8; 16]);
            stream.extend_from_slice(&f);
        }

        // A（改前）：Cursor + PacketReader → into_parts → drain(position)
        let mut accum = stream.clone();
        let before = THREAD_ALLOCS.with(|c| c.get());
        while !accum.is_empty() {
            let mut cursor = std::io::Cursor::new(&accum[..]);
            let (data, _target) = {
                let mut pr = PacketReader::new(&mut cursor);
                pr.read_packet().expect("read").expect("packet").into_parts()
            };
            let pos = cursor.position() as usize;
            std::hint::black_box(&data);
            accum.drain(..pos);
        }
        let old_allocs = THREAD_ALLOCS.with(|c| c.get()) - before;

        // B（改后）：借用式解析 → 载荷 to_vec（契约成本）
        let mut accum = stream.clone();
        let before = THREAD_ALLOCS.with(|c| c.get());
        while !accum.is_empty() {
            let pkt = match parse_packet_slice_at(&accum[..]).0 {
                Ok(Some(p)) => p,
                other => panic!("unexpected parse result: {other:?}"),
            };
            let consumed = pkt.consumed;
            let data = pkt.data.to_vec();
            let _target = pkt.target;
            std::hint::black_box(&data);
            accum.drain(..consumed);
        }
        let new_allocs = THREAD_ALLOCS.with(|c| c.get()) - before;

        let old_pp = old_allocs / PACKETS;
        let new_pp = new_allocs / PACKETS;
        println!(
            "lppdz recv per-packet allocs: old(PacketReader)={old_pp} new(slice+to_vec)={new_pp}"
        );
        assert_eq!(old_pp, 2, "旧收包路径每包 2 次分配（reader scratch + 载荷 Vec）");
        assert_eq!(new_pp, 1, "新收包路径每包 1 次分配（仅载荷 to_vec 契约成本）");
    }

    // ── GH #721：End = 流结束；#126 未知 status；#127 截断尾（快路径）──────────

    /// 裸 XUDP 帧：body = session_id(2) + status + opt + tail
    fn raw_frame(status: u8, opt: u8, tail: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8, 0, status, opt];
        body.extend_from_slice(tail);
        let mut w = (body.len() as u16).to_be_bytes().to_vec();
        w.extend_from_slice(&body);
        w
    }

    /// `[port=53][ATYP=1][127.0.0.1]`：IPv4 目标尾
    const V4_ADDR: [u8; 7] = [0x00, 53, 1, 127, 0, 0, 1];

    /// 带 IPv4 目标与 OPT_DATA 的数据帧
    fn data_frame(status: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = raw_frame(status, 0x01, &V4_ADDR);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// End 帧（status 3，无 data 段）
    const END: [u8; 6] = [0x00, 0x04, 0x00, 0x00, 0x03, 0x00];

    /// 脚本化读端：按块交付预置字节；交付完后 `open` 则**永不结束**（End 后仍保持
    /// 打开的承载连接），否则返回空（内层 EOF）。
    struct ScriptedReader {
        chunks: std::collections::VecDeque<Vec<u8>>,
        open: bool,
    }

    impl ScriptedReader {
        fn new(open: bool, chunks: &[&[u8]]) -> Self {
            Self { chunks: chunks.iter().map(|c| c.to_vec()).collect(), open }
        }
    }

    impl Reader for ScriptedReader {
        fn read_multi_buffer(
            &mut self,
        ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>> {
            Box::pin(async move {
                match self.chunks.pop_front() {
                    Some(chunk) => {
                        let mut mb = MultiBuffer::new();
                        mb.push(Buffer::from_vec(chunk));
                        Ok(mb)
                    },
                    None if self.open => std::future::pending().await,
                    None => Ok(MultiBuffer::new()),
                }
            })
        }
    }

    /// 快路径读端的终止结论
    #[derive(Debug, PartialEq, Eq)]
    enum Terminal {
        Eof,
        /// 1 秒内既不交付也不结束（挂起）
        Pending,
        Err(String),
    }

    /// 读到 EOF/错误为止，收集载荷与终止结论；每次读带 1 秒超时（挂起 = 测试失败）。
    async fn drain_fast_reader(reader: &mut XudpUnframingReader) -> (Vec<Vec<u8>>, Terminal) {
        let mut payloads = Vec::new();
        loop {
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(1), reader.read_multi_buffer())
                    .await;
            match read {
                Err(_) => return (payloads, Terminal::Pending),
                Ok(Err(e)) => return (payloads, Terminal::Err(e.to_string())),
                Ok(Ok(mb)) if mb.is_empty() => return (payloads, Terminal::Eof),
                Ok(Ok(mb)) => {
                    for b in mb.into_buffers() {
                        payloads.push(b.bytes().to_vec());
                    }
                },
            }
        }
    }

    /// GH #721：End 帧后承载连接保持打开——读端必须立即 EOF，不等更多字节；其后恒 EOF。
    #[tokio::test]
    async fn end_frame_returns_eof_without_waiting_for_carrier() {
        let mut reader = XudpUnframingReader::new(Box::new(ScriptedReader::new(true, &[&END])));
        assert_eq!(drain_fast_reader(&mut reader).await, (Vec::<Vec<u8>>::new(), Terminal::Eof));
    }

    /// 载荷帧后跟 End：先交付载荷，再 EOF（同批到达与分批到达一致）。
    #[tokio::test]
    async fn payload_then_end_delivers_payload_then_eof() {
        let mut bytes = data_frame(1, b"first");
        bytes.extend_from_slice(&END);
        let (head, end) = bytes.split_at(bytes.len() - END.len());
        for chunks in [vec![bytes.as_slice()], vec![head, end]] {
            let mut reader = XudpUnframingReader::new(Box::new(ScriptedReader::new(true, &chunks)));
            assert_eq!(
                drain_fast_reader(&mut reader).await,
                (vec![b"first".to_vec()], Terminal::Eof)
            );
        }
    }

    /// 同一批里 End 之后还有字节：不得再解析/交付。
    #[tokio::test]
    async fn bytes_after_end_are_not_delivered() {
        let mut bytes = END.to_vec();
        bytes.extend_from_slice(&data_frame(2, b"late"));
        let mut reader = XudpUnframingReader::new(Box::new(ScriptedReader::new(true, &[&bytes])));
        assert_eq!(drain_fast_reader(&mut reader).await, (Vec::<Vec<u8>>::new(), Terminal::Eof));
    }

    /// KeepAlive（含带载荷的变体，#124）后跟合法数据帧：跳过保活，只交付数据。
    #[tokio::test]
    async fn keep_alive_frames_are_skipped_before_data_frame() {
        let mut keep_alive_with_payload = raw_frame(4, 0x01, &[]);
        keep_alive_with_payload.extend_from_slice(&3u16.to_be_bytes());
        keep_alive_with_payload.extend_from_slice(b"bad");
        let mut bytes = raw_frame(4, 0x00, &[]);
        bytes.extend_from_slice(&keep_alive_with_payload);
        bytes.extend_from_slice(&data_frame(2, b"real"));
        for chunk in [bytes.len(), 1, 3, 7] {
            let pieces: Vec<Vec<u8>> = bytes.chunks(chunk).map(<[u8]>::to_vec).collect();
            let refs: Vec<&[u8]> = pieces.iter().map(Vec::as_slice).collect();
            let mut reader = XudpUnframingReader::new(Box::new(ScriptedReader::new(false, &refs)));
            assert_eq!(
                drain_fast_reader(&mut reader).await,
                (vec![b"real".to_vec()], Terminal::Eof),
                "chunk={chunk}"
            );
        }
    }

    /// #126：未知 status（带/不带 OPT_DATA）是协议错误，载荷不得交付——`feed` 入口。
    #[test]
    fn unknown_status_is_a_protocol_error_through_feed() {
        for opt in [0x00, 0x01] {
            let mut bytes = raw_frame(0x7F, opt, &V4_ADDR);
            bytes.extend_from_slice(&[0x00, 0x02, b'x', b'y']);
            let mut unframer = XudpUnframer::new();
            let mut emitted = 0;
            let err = unframer
                .feed(&bytes, |_, payload| emitted += payload.len())
                .expect_err("未知 status 必须报错");
            assert!(matches!(err, PacketError::InvalidStatus(0x7F)), "opt={opt}: {err}");
            assert_eq!(emitted, 0, "opt={opt}：未知 status 的载荷不得交付");
        }
    }

    /// #126：未知 status（带/不带 OPT_DATA）——读端入口同样返回 typed 协议错误。
    #[tokio::test]
    async fn unknown_status_is_a_protocol_error_through_reader() {
        for opt in [0x00, 0x01] {
            let mut bytes = raw_frame(0x7F, opt, &V4_ADDR);
            bytes.extend_from_slice(&[0x00, 0x02, b'x', b'y']);
            let mut reader =
                XudpUnframingReader::new(Box::new(ScriptedReader::new(true, &[&bytes])));
            assert_eq!(
                drain_fast_reader(&mut reader).await,
                (
                    Vec::<Vec<u8>>::new(),
                    Terminal::Err(
                        "read error: xudp frame: invalid session status: 0x7f".to_string()
                    )
                ),
                "opt={opt}"
            );
        }
    }

    /// #127：内层 EOF 时仍残留半帧 = 承载在帧中途截断，必须报错而不是干净 EOF；
    /// 帧边界上的 EOF 才是干净 EOF。
    #[tokio::test]
    async fn truncated_tail_at_inner_eof_is_an_error() {
        let frame = data_frame(2, b"payload");
        for cut in [1, 3, 6, 10, 13, 14, 15, 21] {
            let mut reader =
                XudpUnframingReader::new(Box::new(ScriptedReader::new(false, &[&frame[..cut]])));
            let (got, terminal) = drain_fast_reader(&mut reader).await;
            assert!(got.is_empty(), "cut={cut}");
            assert!(
                matches!(&terminal, Terminal::Err(m) if m.contains("truncated")),
                "cut={cut}: {terminal:?}"
            );
        }
        let mut reader = XudpUnframingReader::new(Box::new(ScriptedReader::new(false, &[&frame])));
        assert_eq!(
            drain_fast_reader(&mut reader).await,
            (vec![b"payload".to_vec()], Terminal::Eof)
        );
    }

    /// #127：pipe 形态的 EOF 是 `Err(Eof)`（不是空 MultiBuffer）——残留半帧同样
    /// 必须报截断，干净边界上的 Eof 原样传播。
    #[tokio::test]
    async fn truncated_tail_with_pipe_eof_is_an_error() {
        let frame = data_frame(2, b"payload");
        for cut in [1, 5, 10, frame.len() - 1] {
            let (r, mut w) = xray_buf::pipe::new();
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(&frame[..cut]);
            w.write_multi_buffer(mb).await.expect("seed partial frame");
            w.close().expect("close pipe");
            let mut reader = XudpUnframingReader::new(Box::new(r));
            let (got, terminal) = drain_fast_reader(&mut reader).await;
            assert!(got.is_empty(), "cut={cut}");
            assert!(
                matches!(&terminal, Terminal::Err(m) if m.contains("truncated")),
                "cut={cut}: {terminal:?}"
            );
        }

        let (r, mut w) = xray_buf::pipe::new();
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        w.write_multi_buffer(mb).await.expect("seed full frame");
        w.close().expect("close pipe");
        let mut reader = XudpUnframingReader::new(Box::new(r));
        let (got, terminal) = drain_fast_reader(&mut reader).await;
        assert_eq!(got, vec![b"payload".to_vec()]);
        assert!(
            matches!(&terminal, Terminal::Err(m) if m == "eof"),
            "clean boundary: {terminal:?}"
        );
    }

    /// GH #721：规范解析器 `read_packet` 与快路径读端对同一字节序列给出同一结论
    /// （载荷序列 + 终止结论），且与字节到达的分片方式无关。
    ///
    /// 覆盖 End / KeepAlive / 零长数据帧（#125）/ 合法 data / 未知 status。
    #[tokio::test]
    async fn fast_path_reaches_the_same_conclusion_as_canonical_reader() {
        fn canonical(bytes: &[u8]) -> (Vec<Vec<u8>>, String) {
            let mut reader = PacketReader::new(std::io::Cursor::new(bytes));
            let mut payloads = Vec::new();
            loop {
                match reader.read_packet() {
                    Ok(Some(p)) => payloads.push(p.data().to_vec()),
                    Ok(None) => return (payloads, "eof".to_string()),
                    Err(e) => return (payloads, e.to_string()),
                }
            }
        }

        async fn fast(bytes: &[u8], chunk: usize) -> (Vec<Vec<u8>>, String) {
            let pieces: Vec<Vec<u8>> = bytes.chunks(chunk).map(<[u8]>::to_vec).collect();
            let refs: Vec<&[u8]> = pieces.iter().map(Vec::as_slice).collect();
            let mut reader = XudpUnframingReader::new(Box::new(ScriptedReader::new(false, &refs)));
            let (payloads, terminal) = drain_fast_reader(&mut reader).await;
            let conclusion = match terminal {
                Terminal::Eof => "eof".to_string(),
                Terminal::Pending => panic!("快路径挂起（chunk={chunk}）"),
                Terminal::Err(msg) => {
                    msg.strip_prefix("read error: xudp frame: ").unwrap_or(&msg).to_string()
                },
            };
            (payloads, conclusion)
        }

        let mut keep_alive_with_payload = raw_frame(4, 0x01, &[]);
        keep_alive_with_payload.extend_from_slice(&3u16.to_be_bytes());
        keep_alive_with_payload.extend_from_slice(b"bad");
        let mut end_with_data = raw_frame(3, 0x01, &[]);
        end_with_data.extend_from_slice(&[0x00, 0x03, b'e', b'n', b'd']);
        let mut bad_without_data = raw_frame(0x7F, 0x00, &V4_ADDR);
        bad_without_data.extend_from_slice(&data_frame(2, b"after-bad"));
        let mut bad_with_data = raw_frame(0x7F, 0x01, &V4_ADDR);
        bad_with_data.extend_from_slice(&[0x00, 0x02, b'x', b'y']);

        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("End", END.to_vec()),
            ("End 带 OPT_DATA 与载荷", end_with_data),
            ("载荷后 End", [data_frame(2, b"a"), END.to_vec()].concat()),
            (
                "End 后还有数据帧",
                [data_frame(2, b"before"), END.to_vec(), data_frame(2, b"late")].concat(),
            ),
            ("KeepAlive", raw_frame(4, 0x00, &[])),
            (
                "KeepAlive 带载荷后接数据帧",
                [keep_alive_with_payload, data_frame(2, b"real")].concat(),
            ),
            ("New + Keep 数据帧", [data_frame(1, b"n"), data_frame(2, b"k")].concat()),
            // #125：零长数据帧必须被跳过，后续合法帧照常交付（Go length == 0 即 continue）
            ("零长 Keep 帧后接数据帧", [data_frame(2, b""), data_frame(2, b"real")].concat()),
            ("零长 New 帧后接数据帧", [data_frame(1, b""), data_frame(2, b"real")].concat()),
            ("未知 status 无 data 段", bad_without_data),
            ("未知 status 带 data 段", bad_with_data),
        ];

        for (name, bytes) in &cases {
            let want = canonical(bytes);
            for chunk in [bytes.len(), 3, 1] {
                assert_eq!(fast(bytes, chunk).await, want, "{name}（chunk={chunk}）");
            }
        }
    }

    /// XudpWireConn 上行：End 之前的帧全部下发；End 之后的写入不拆帧、不报错（EOF 收尾）。
    #[tokio::test]
    async fn wire_conn_uplink_ends_at_end_frame() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut conn = XudpWireConn::new(inner, udp_dest([8, 8, 8, 8], 53));

        let mut bytes = data_frame(2, b"one");
        bytes.extend_from_slice(&data_frame(2, b"two"));
        bytes.extend_from_slice(&END);
        bytes.extend_from_slice(&data_frame(2, b"late"));
        assert_eq!(conn.write(&bytes).await.expect("End 不是写错误"), bytes.len());

        let after = data_frame(2, b"after");
        assert_eq!(conn.write(&after).await.expect("End 之后写入不得报错"), after.len());

        // wire 侧只应收到 End 之前的两包（`[2B len][payload]`）
        let mut want = Vec::new();
        for payload in [b"one".as_slice(), b"two".as_slice()] {
            want.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            want.extend_from_slice(payload);
        }
        let mut got = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(50), peer.read(&mut buf))
                .await
            {
                Ok(Ok(0)) => panic!("duplex 不应 EOF"),
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                Ok(Err(e)) => panic!("peer read: {e}"),
                Err(_) => break,
            }
        }
        assert_eq!(got, want);
    }

    /// GH #473：下行读路径用游标而非逐次 front-drain —— 1 字节 ReadBuf + 两帧
    /// 合并进一次 inner 读，载荷逐字节还原、帧边界不串；整帧消费完容量按本帧
    /// 用量回收（离群大包不永久占住每会话常驻）。
    #[tokio::test]
    async fn wire_conn_bytewise_reads_keep_frame_boundaries() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut wire = Vec::new();
        for payload in [b"first-payload".as_slice(), b"second".as_slice()] {
            wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            wire.extend_from_slice(payload);
        }
        let (mut peer, inner) = tokio::io::duplex(4096);
        peer.write_all(&wire).await.unwrap();
        let mut conn = XudpWireConn::new(inner, udp_dest([8, 8, 8, 8], 53));

        let mut unframer = XudpUnframer::new();
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        let mut one = [0u8; 1];
        while payloads.len() < 2 {
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read(&mut one))
                .await
                .expect("read timed out")
                .expect("read failed");
            assert_eq!(n, 1, "1 字节 ReadBuf 每次只交付 1 字节（0 = 提前 EOF）");
            unframer.feed(&one, |_, payload| payloads.push(payload.to_vec())).expect("合法帧");
        }
        assert_eq!(payloads, vec![b"first-payload".to_vec(), b"second".to_vec()]);
        assert_eq!(conn.rpos, 0, "整段消费完游标必须归零（缓冲已清）");
        assert!(conn.rbuf.is_empty(), "整段消费完缓冲必须清空");
    }

    /// GH #80：最大帧（u16 上限载荷）经 1 字节 ReadBuf 逐字节还原、下一帧边界
    /// 不串；整段消费完缓冲清空且离群容量回收。
    ///
    /// **性能锚（改前红口径）**：尾部 `moved` 断言是本票唯一的「改前红」判据——
    /// 旧行为（每次部分读 `rbuf.drain(..n)` 前移未读尾部）字节结果本就正确，
    /// 字节断言区分不出新旧；但搬移量是 O(N²)（最大帧 ≈ 2.1e9 字节），游标读
    /// 为 O(N)（全程 0）。回退实现后本锚超限红，恢复游标后绿。
    #[tokio::test]
    async fn wire_conn_max_frame_bytewise_reads_exact_and_boundary() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let big: Vec<u8> = (0..usize::from(u16::MAX)).map(|i| (i % 251) as u8).collect();
        let tail = b"next-frame";
        let mut wire = Vec::with_capacity(big.len() + 2 + tail.len() + 2);
        wire.extend_from_slice(&(big.len() as u16).to_be_bytes());
        wire.extend_from_slice(&big);
        wire.extend_from_slice(&(tail.len() as u16).to_be_bytes());
        wire.extend_from_slice(tail);
        let (mut peer, inner) = tokio::io::duplex(256 * 1024);
        peer.write_all(&wire).await.unwrap();
        let mut conn = XudpWireConn::new(inner, udp_dest([8, 8, 8, 8], 53));

        let mut unframer = XudpUnframer::new();
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        let mut one = [0u8; 1];
        while payloads.len() < 2 {
            let n = tokio::time::timeout(std::time::Duration::from_secs(30), conn.read(&mut one))
                .await
                .expect("read timed out")
                .expect("read failed");
            assert_eq!(n, 1, "1 字节 ReadBuf 每次只交付 1 字节");
            unframer.feed(&one, |_, payload| payloads.push(payload.to_vec())).expect("合法帧");
        }
        assert_eq!(payloads[0], big, "最大帧经 1 字节读必须逐字节精确还原");
        assert_eq!(payloads[1], tail.to_vec(), "下一帧不得与大报文串包");
        assert_eq!(conn.rpos, 0, "整段消费完游标必须归零");
        assert!(conn.rbuf.is_empty(), "整段消费完缓冲必须清空");
        // 性能锚（GH #80）：部分读只推进游标、不搬移未读尾部，全程须 O(N)；
        // 回退逐读 front-drain 时单帧搬移 ≈ N²/2 ≈ 2.1e9，必超限红。
        assert!(
            conn.moved <= 2 * wire.len(),
            "部分读不得前移未读尾部：moved={} > O(N) 上限={}（回退 front-drain 即 ≈N²/2）",
            conn.moved,
            2 * wire.len()
        );
        // 内存不增长：大帧之后的下一帧消费完，离群容量按下限回收
        assert!(
            conn.rbuf.capacity() <= FRAME_SCRATCH_FLOOR,
            "离群大包后容量必须收回到下限，实际 {}",
            conn.rbuf.capacity()
        );
    }

    /// GH #80：奇数尺寸 ReadBuf（3/7/17）读多帧大报文逐字节精确、帧边界不串，
    /// 同锚保证游标读不因块尺寸奇偶而退化为前移搬移。
    #[tokio::test]
    async fn wire_conn_odd_size_reads_exact_across_frames() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // 8191 为质数：任何奇数块尺寸都会留下不齐整的帧尾读
        let payloads: Vec<Vec<u8>> = [3usize, 7, 17]
            .iter()
            .map(|&k| (0..8191usize).map(|i| ((i * 31 + k) % 253) as u8).collect())
            .collect();
        let mut wire = Vec::new();
        for p in &payloads {
            wire.extend_from_slice(&(p.len() as u16).to_be_bytes());
            wire.extend_from_slice(p);
        }
        let (mut peer, inner) = tokio::io::duplex(256 * 1024);
        peer.write_all(&wire).await.unwrap();
        let mut conn = XudpWireConn::new(inner, udp_dest([8, 8, 8, 8], 53));

        let mut unframer = XudpUnframer::new();
        let mut got: Vec<Vec<u8>> = Vec::new();
        let sizes = [3usize, 7, 17];
        while got.len() < 3 {
            let mut buf = vec![0u8; sizes[got.len()]];
            let n = conn.read(&mut buf).await.expect("read failed");
            assert!(n > 0, "提前 EOF");
            unframer.feed(&buf[..n], |_, payload| got.push(payload.to_vec())).expect("合法帧");
        }
        assert_eq!(got, payloads, "奇数尺寸读必须逐字节精确还原各帧（帧边界不串）");
        assert_eq!(conn.rpos, 0, "整段消费完游标必须归零");
        assert!(conn.rbuf.is_empty(), "整段消费完缓冲必须清空");
        assert!(
            conn.moved <= 2 * wire.len(),
            "部分读不得前移未读尾部：moved={} > O(N) 上限={}（回退 front-drain 即 ≈N²/2）",
            conn.moved,
            2 * wire.len()
        );
    }

    /// GH #473：写侧部分写（只收前缀 + Pending）重入不得重复喂帧或截断——
    /// 重入只排干同一 pending 帧（`fed` 语义），wire 上恰好一帧。
    #[tokio::test]
    async fn wire_conn_partial_writes_do_not_duplicate_or_truncate_frame() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::AsyncWriteExt as _;

        /// 前 3 字节就绪，之后 Pending 一次（自唤醒）再全收。
        struct StallingWriter {
            out: Vec<u8>,
            accepted: AtomicUsize,
        }

        impl AsyncWrite for StallingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                match this.accepted.load(Ordering::SeqCst) {
                    0 => {
                        let n = buf.len().min(3);
                        this.out.extend_from_slice(&buf[..n]);
                        this.accepted.store(n, Ordering::SeqCst);
                        Poll::Ready(Ok(n))
                    },
                    3 => {
                        this.accepted.store(4, Ordering::SeqCst);
                        cx.waker().wake_by_ref(); // 第一次只收前缀，随后 Pending 自唤醒重入
                        Poll::Pending
                    },
                    _ => {
                        this.out.extend_from_slice(buf);
                        Poll::Ready(Ok(buf.len()))
                    },
                }
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut conn = XudpWireConn::new(
            StallingWriter { out: Vec::new(), accepted: AtomicUsize::new(0) },
            udp_dest([8, 8, 8, 8], 53),
        );
        let frame = udp_frame(b"payload", [8, 8, 8, 8], 53);
        assert_eq!(conn.write(&frame).await.expect("write"), frame.len());
        // 断言写得出的 wire 逐字节 = `[2B len][payload]`（不重不截）
        let wire = &conn.inner.out;
        let len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
        assert_eq!(len, b"payload".len(), "长度前缀必须是单帧载荷长（重复喂会翻倍）");
        assert_eq!(&wire[2..], b"payload", "载荷不得重复或截断");
    }

    /// GH #473：最大帧（u16 上限载荷）跑完后，下一次正常小帧即把读缓冲容量
    /// 收回到下限——一次离群尖峰不变成永久每会话常驻。
    #[tokio::test]
    async fn wire_conn_releases_outlier_read_capacity() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let big = vec![0x5Au8; usize::from(u16::MAX)];
        let (mut peer, inner) = tokio::io::duplex(256 * 1024);
        let mut conn = XudpWireConn::new(inner, udp_dest([8, 8, 8, 8], 53));

        let mut frame = Vec::with_capacity(big.len() + 2);
        frame.extend_from_slice(&(big.len() as u16).to_be_bytes());
        frame.extend_from_slice(&big);
        peer.write_all(&frame).await.unwrap();

        let mut chunk = [0u8; 1024];
        // 读到整帧交付完（帧头先交付、载荷随后；`rview`/`rbuf` 才是交付完成的判据）。
        loop {
            let n = conn.read(&mut chunk).await.expect("read");
            assert!(n > 0, "EOF before payload end");
            if conn.rview == 0 && conn.rbuf.is_empty() {
                break;
            }
        }
        assert!(conn.rbuf.capacity() > FRAME_SCRATCH_FLOOR, "最大帧期间容量确实抬高过");

        // 下一帧（小包）：整帧消费完即按下限回收
        let small = b"next";
        let mut next = (small.len() as u16).to_be_bytes().to_vec();
        next.extend_from_slice(small);
        peer.write_all(&next).await.unwrap();
        loop {
            let n = conn.read(&mut chunk).await.expect("read");
            assert!(n > 0, "EOF before payload end");
            if conn.rview == 0 && conn.rbuf.is_empty() {
                break;
            }
        }
        assert!(
            conn.rbuf.capacity() <= FRAME_SCRATCH_FLOOR,
            "离群大包后容量必须收回到下限，实际 {}",
            conn.rbuf.capacity()
        );
    }

    /// #127（写侧）：半帧留在拆帧器里就收尾 = 截断被伪装成正常关线，必须报错。
    #[tokio::test]
    async fn wire_conn_write_shutdown_surfaces_pending_partial_frame() {
        use tokio::io::AsyncWriteExt;
        let (inner, _peer) = tokio::io::duplex(4096);
        let mut conn = XudpWireConn::new(inner, udp_dest([8, 8, 8, 8], 53));

        let frame = data_frame(2, b"partial");
        assert_eq!(conn.write(&frame[..1]).await.expect("接受半帧字节"), 1);
        let err = conn.shutdown().await.expect_err("半帧收尾必须报截断");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    /// #127（写侧对照）：完整帧后收尾是干净关闭。
    #[tokio::test]
    async fn wire_conn_write_shutdown_after_complete_frame_is_clean() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut conn = XudpWireConn::new(inner, udp_dest([8, 8, 8, 8], 53));

        let frame = data_frame(2, b"whole");
        conn.write_all(&frame).await.expect("整帧写入");
        conn.shutdown().await.expect("整帧收尾是干净关闭");
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while let Ok(n) = peer.read(&mut buf).await {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, [&[0x00, 0x05u8][..], b"whole"].concat(), "wire 帧 `[2B len][payload]`");
    }

    /// #127（读侧）：wire 帧声明长度未满足就 EOF = 截断，不得当干净关闭。
    #[tokio::test]
    async fn wire_conn_read_surfaces_truncated_wire_frame() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut conn = XudpWireConn::new(inner, udp_dest([8, 8, 8, 8], 53));

        peer.write_all(&[0x00, 0x0a, 1, 2, 3]).await.expect("seed truncated wire frame");
        peer.shutdown().await.expect("peer close");
        let mut buf = [0u8; 16];
        let err = conn.read(&mut buf).await.expect_err("截断 wire 帧必须报错");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    /// #127（会话读侧）：响应流在帧中途 EOF 必须报错，不能当 outbound 正常关闭。
    #[tokio::test]
    async fn recv_packet_surfaces_truncated_response_frame_at_eof() {
        struct PartialThenClose;

        impl std::fmt::Debug for PartialThenClose {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("PartialThenClose")
            }
        }

        impl DispatchHandler for PartialThenClose {
            fn tag(&self) -> &str {
                "partial-then-close"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> crate::default::PinFuture<()> {
                Box::pin(async move {
                    use xray_buf::io::{Reader, Writer};
                    let (mut reader, mut writer) = (link.reader, link.writer);
                    let _ = reader.read_multi_buffer().await;
                    // 只发半个响应帧（帧头 6B 的前 3B）后关闭写端
                    let mut out = MultiBuffer::new();
                    let frame = udp_frame(b"reply", [1, 1, 1, 1], 53);
                    out.merge_bytes(&frame[..3]);
                    let _ = writer.write_multi_buffer(out).await;
                    // 半关闭响应写端（SequentialWriter 的 shutdown 是 no-op，
                    // 必须走 shutdown_flush 才真正 poll_shutdown 底层 duplex）
                    let _ = writer.shutdown_flush().await;
                })
            }
        }

        let mut session = UdpDispatchSession::new(Arc::new(PartialThenClose));
        session.send_packet(&udp_dest([8, 8, 8, 8], 53), b"q").await.unwrap();
        let err = tokio::time::timeout(std::time::Duration::from_secs(1), session.recv_packet())
            .await
            .expect("不得挂起")
            .expect_err("半帧 EOF 必须报截断");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    /// GH #721：outbound 在响应流里发了 End 且 link 仍开着——`recv_packet` 必须以
    /// `Ok(None)`（会话结束）立即收尾，不等承载关闭。
    #[tokio::test]
    async fn recv_packet_ends_session_at_end_frame() {
        struct EndThenHold;

        impl std::fmt::Debug for EndThenHold {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("EndThenHold")
            }
        }

        impl DispatchHandler for EndThenHold {
            fn tag(&self) -> &str {
                "end-then-hold"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> crate::default::PinFuture<()> {
                Box::pin(async move {
                    use xray_buf::io::{Reader, Writer};
                    let (mut reader, mut writer) = (link.reader, link.writer);
                    let _ = reader.read_multi_buffer().await;
                    let mut out = MultiBuffer::new();
                    out.merge_bytes(&udp_frame(b"reply", [1, 1, 1, 1], 53));
                    out.merge_bytes(&END);
                    let _ = writer.write_multi_buffer(out).await;
                    // 持有 link 两端直到 dispatch 任务被取消：承载连接保持打开
                    std::future::pending::<()>().await;
                })
            }
        }

        let mut session = UdpDispatchSession::new(Arc::new(EndThenHold));
        session.send_packet(&udp_dest([8, 8, 8, 8], 53), b"q").await.unwrap();
        let first = tokio::time::timeout(std::time::Duration::from_secs(1), session.recv_packet())
            .await
            .expect("首个回包")
            .unwrap()
            .expect("reply");
        assert_eq!(first.1, b"reply");
        let second = tokio::time::timeout(std::time::Duration::from_secs(1), session.recv_packet())
            .await
            .expect("End 后不得等承载关闭")
            .unwrap();
        assert!(second.is_none(), "End = 会话结束");
    }

    /// 复审 C-1 回归：响应帧在 8 KiB 读边界被切开（突发量 > `RECV_BUF`）且承载保持
    /// 打开时，半帧必须继续读——全部载荷按序交付、会话不结束。改前半帧被当成 End ⇒
    /// 第 111 次 `recv_packet` 即 `Ok(None)`、排队回包全丢。
    #[tokio::test]
    async fn recv_packet_keeps_reading_across_split_response_frames() {
        const FRAMES: usize = 300;
        const PAYLOAD: usize = 50;
        struct BurstThenHold;

        impl std::fmt::Debug for BurstThenHold {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("BurstThenHold")
            }
        }

        impl DispatchHandler for BurstThenHold {
            fn tag(&self) -> &str {
                "burst-then-hold"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> crate::default::PinFuture<()> {
                Box::pin(async move {
                    use xray_buf::io::{Reader, Writer};
                    let (mut reader, mut writer) = (link.reader, link.writer);
                    let _ = reader.read_multi_buffer().await;
                    // 300 × 74 B ≈ 21.5 KiB 一次入队：必然在某个 8 KiB 读边界切断一帧
                    let mut out = MultiBuffer::new();
                    for i in 0..FRAMES {
                        // 每帧唯一载荷（4 字节序号 + 填充）：`[i as u8; N]` 在 i ≥ 256
                        // 后重复，断言失效
                        let mut payload = vec![b'x'; PAYLOAD];
                        payload[..4].copy_from_slice(&(i as u32).to_be_bytes());
                        out.merge_bytes(&udp_frame(&payload, [1, 1, 1, 1], 53));
                    }
                    let _ = writer.write_multi_buffer(out).await;
                    // 持有 link 两端：承载连接保持打开
                    std::future::pending::<()>().await;
                })
            }
        }

        let mut session = UdpDispatchSession::new(Arc::new(BurstThenHold));
        session.send_packet(&udp_dest([8, 8, 8, 8], 53), b"q").await.unwrap();
        for i in 0..FRAMES {
            let (_, data) =
                tokio::time::timeout(std::time::Duration::from_secs(1), session.recv_packet())
                    .await
                    .expect("会话不得在半帧处结束或挂起")
                    .unwrap()
                    .unwrap_or_else(|| panic!("第 {i} 个回包之前会话被错误收尾"));
            let mut want = vec![b'x'; PAYLOAD];
            want[..4].copy_from_slice(&(i as u32).to_be_bytes());
            assert_eq!(data, want, "回包必须逐帧精确、按序交付");
        }
        // 承载仍开着且已无回包：应保持等待，而不是报会话结束
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), session.recv_packet())
                .await
                .is_err(),
            "半帧读尽后不得把开着的承载当成会话结束"
        );
    }

    /// 第二轮复审 N-1 / N-2：坏帧的错误既不随 `?` 丢掉同批已切出的好帧，也不等内层——
    /// 同批有已切出的好帧就先交付并暂存 typed 错误，否则本次直接返回；暂存错误在下次
    /// 读入口直接返回一次（对端沉默不挂、承载 EOF 不改报截断），返回后状态收敛。
    /// 同一字节流按整块 / 逐字节 / 首帧跨读边界三种切法必须报同一个错。
    #[tokio::test]
    async fn bad_frame_error_is_stashed_then_returned_once_at_next_read_entry() {
        const WANT: &str = "read error: xudp frame: invalid session status: 0x7f";
        let first = data_frame(2, b"good-a");
        let second = data_frame(2, b"good-b");
        let later = data_frame(2, b"good-c");
        let mut bad = raw_frame(0x7F, 0x00, &V4_ADDR);
        bad.extend_from_slice(&data_frame(2, b"after-bad"));
        let (a_head, a_tail) = first.split_at(first.len() - 3);
        let whole = [first.clone(), second.clone(), bad.clone()].concat();
        let straddle = [a_tail, second.as_slice(), bad.as_slice()].concat();
        let layouts: Vec<(&str, Vec<Vec<u8>>)> = vec![
            ("整块", vec![whole.clone()]),
            ("逐字节", whole.chunks(1).map(<[u8]>::to_vec).collect()),
            ("首帧跨读边界", vec![a_head.to_vec(), straddle]),
        ];
        let want = vec![b"good-a".to_vec(), b"good-b".to_vec()];

        /// 一次读，1 秒超时：`None` = 挂起
        async fn next(
            reader: &mut XudpUnframingReader,
        ) -> Option<xray_buf::io::Result<MultiBuffer>> {
            tokio::time::timeout(std::time::Duration::from_secs(1), reader.read_multi_buffer())
                .await
                .ok()
        }
        fn payloads(mb: &MultiBuffer) -> Vec<Vec<u8>> {
            mb.iter().map(|b| b.bytes().to_vec()).collect()
        }

        let mut failures = Vec::new();
        // open = 承载保持沉默（错误不得等内层）；!open = 坏帧之后承载直接 EOF（不得改报截断）
        for open in [true, false] {
            for (name, chunks) in &layouts {
                let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
                let mut reader =
                    XudpUnframingReader::new(Box::new(ScriptedReader::new(open, &refs)));
                let mut delivered = Vec::new();
                let terminal = loop {
                    match next(&mut reader).await {
                        None => break Terminal::Pending,
                        Some(Err(e)) => {
                            if !matches!(e, xray_buf::io::Error::ReadError(_)) {
                                failures
                                    .push(format!("{name}/open={open}：错误类型应为 ReadError"));
                            }
                            break Terminal::Err(e.to_string());
                        },
                        Some(Ok(mb)) if mb.is_empty() => break Terminal::Eof,
                        Some(Ok(mb)) => delivered.extend(payloads(&mb)),
                    }
                };
                if delivered != want {
                    failures.push(format!(
                        "{name}/open={open}：同批已切出的好帧必须先交付，实际 {delivered:?}"
                    ));
                }
                if terminal != Terminal::Err(WANT.to_string()) {
                    failures.push(format!(
                        "{name}/open={open}：坏帧错误必须立即、原样报出，实际 {terminal:?}"
                    ));
                }
            }
        }
        // 读完暂存错误后状态收敛：其后到达的字节照常解析，不重复报错、不复用已污染的残留。
        // 坏帧矢量里 trailing 的 after-bad：逐字节切法下它在报错之后才到、照常交付；整块 /
        // 跨边界切法下它与坏帧同批、随坏帧丢弃——断言只看「不再报错 + good-c 最终送达」
        for (name, chunks) in &layouts {
            let mut chunks = chunks.clone();
            chunks.push(later.clone());
            let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
            let mut reader = XudpUnframingReader::new(Box::new(ScriptedReader::new(true, &refs)));
            while let Some(Ok(mb)) = next(&mut reader).await {
                assert!(!mb.is_empty(), "{name}：坏帧之前不得 EOF");
            }
            let mut after = Vec::new();
            loop {
                match next(&mut reader).await {
                    None => {
                        failures.push(format!("{name}：读完暂存错误后不得挂起"));
                        break;
                    },
                    Some(Err(e)) => {
                        failures.push(format!("{name}：暂存错误不得重复报：{e}"));
                        break;
                    },
                    Some(Ok(mb)) => {
                        after.extend(payloads(&mb));
                        if after.iter().any(|p| p.as_slice() == b"good-c".as_slice()) {
                            break;
                        }
                    },
                }
            }
            if !after.iter().any(|p| p.as_slice() == b"good-c".as_slice()) {
                failures.push(format!("{name}：收敛后应能交付坏帧之后的数据，实际 {after:?}"));
            }
        }
        assert!(failures.is_empty(), "N-1/N-2：\n{}", failures.join("\n"));
    }
}
