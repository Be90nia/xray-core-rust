//! Mux 客户端
//!
//! 对应 Go 版本 `common/mux/client.go`，实现 Mux 客户端的多路复用调度。
//!
//! # 核心组件
//!
//! - `Link`：传输链路（读写两端）
//! - `ClientManager`：顶层调度入口
//! - `WorkerPicker`：Worker 选择器 trait
//! - `IncrementalWorkerPicker`：增量式选择器（LRU + 30s 清理）
//! - `ClientWorker`：核心工作单元
//! - `ClientWorkerFactory`：Worker 工厂 trait
//! - [`DialingWorkerFactory`]: 拨号式 Worker 工厂

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use tokio::{
    sync::{Mutex, watch},
    time::Duration,
};
use tracing::debug;
use xray_app_dispatcher::udp_session::{XudpFramingWriter, XudpUnframingReader};
use xray_buf::{
    buffer::Buffer,
    io::{Reader, Writer},
    multi::MultiBuffer,
    reader::BufferedReader,
    writer::BufferedWriter,
};
use xray_common::net::{destination::Destination, network::Network};
use xray_frame::scope::ComponentScope;

use crate::{
    frame::{FrameMetadata, MAX_METADATA_LEN, SessionStatus},
    lanes::LaneGate,
    scheduler::cadence,
    session::{ClientStrategy, Session, SessionFailure, SessionManager, TransferType},
    writer::{MuxWriter, SharedWriter},
};

// ========== 常量 ==========

/// Mux 协议识别地址
pub const MUX_COOL_ADDRESS: &str = "v1.mux.cool";

/// Mux 协议识别端口
pub const MUX_COOL_PORT: u16 = 9527;

/// 客户端心跳间隔
pub const CLIENT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(16);

/// 首包超时时间
pub const FIRST_PAYLOAD_TIMEOUT: Duration = Duration::from_millis(100);

/// 最大调度重试次数
pub const MAX_DISPATCH_RETRY: usize = 16;

/// Worker 选择器清理间隔
pub const PICKER_CLEANUP_INTERVAL: Duration = Duration::from_secs(30);

// ========== Link 结构 ==========

/// 传输链路，包含读取端和写入端。
///
/// 对应 Go 版本 `transport.Link`。
pub struct Link {
    /// 读取端
    pub reader: Box<dyn Reader>,
    /// 写入端
    pub writer: Box<dyn Writer>,
}

/// 预提交准入拒绝原因（Link 未被消费，原样归还调用方）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchRejectReason {
    /// 并发会话容量已满（可换 worker 重试）。
    Capacity,
    /// 达到累计连接上限、滚动退役中（可换 worker 重试）。
    Draining,
    /// carrier/worker 在会话预留前已关闭（需退役该 worker，分类单列）。
    Closed,
}

/// 会话已预留后的终端失败原因（Link 已被提交路径消费，禁重试）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchFailureReason {
    /// 会话在 I/O 安装期间已关闭（carrier 关闭竞态）。
    SessionClosed,
}

/// 一次 worker 调度的结果：只有预提交拒绝会归还未触碰的 Link。
pub enum DispatchOutcome {
    /// 会话已提交并接纳该 Link（唯一终结凭据，不可重放）。
    Accepted {
        /// 本 worker 上分配的会话 ID。
        session_id: u16,
    },
    /// 预留前被拒，Link 原样归还，可换 worker 重试。
    Rejected {
        /// 拒绝原因（容量/退役可重试；Closed 需退役该 worker）。
        reason: DispatchRejectReason,
        /// 未被触碰的链路所有权。
        link: Link,
    },
    /// 会话已预留后安装失败——终端失败，不再重试。
    Failed {
        /// 终端失败原因。
        reason: DispatchFailureReason,
        /// 已预留的会话 ID。
        session_id: u16,
    },
}

impl std::fmt::Debug for DispatchOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Accepted { session_id } => {
                f.debug_struct("Accepted").field("session_id", session_id).finish()
            },
            Self::Rejected { reason, .. } => {
                f.debug_struct("Rejected").field("reason", reason).finish()
            },
            Self::Failed { reason, session_id } => f
                .debug_struct("Failed")
                .field("reason", reason)
                .field("session_id", session_id)
                .finish(),
        }
    }
}

/// 是否为**内部（控制面）目标**：域名地址 + 端口 0。
///
/// Xray 的内部通道用「域名 + 端口 0」标记（Go `app/reverse/portal.go:241`
/// `UDP(DomainAddress("reverse"), 0)` 控制流、`bridge.go:116`
/// `TCP(DomainAddress(domain), 0)` bridge 通道）：端口 0 不是可投递的网络目标，
/// 这类会话永不进入 outbound，载荷契约由控制面自己定义——reverse 控制帧就是
/// **裸 protobuf**（Go 对端同款）。
pub(crate) fn is_internal_target(dest: &Destination) -> bool {
    dest.address().as_domain().is_some() && dest.port().value() == 0
}

/// mux wire（裸载荷）↔ 内部 dispatch link（XUDP 帧）的边界转换（bd t0ls1）。
///
/// 客户端（app 侧 link ↔ wire）与服务端（wire ↔ dispatch link）两侧同形：
/// 内部 dispatch link 的契约是 XUDP 帧（freedom/dns/hysteria/tuic/ss/wg 按帧
/// 解析），mux wire 是裸载荷（Go `transport/internet/udp/dispatcher.go` 形态）。
///
/// 两类会话**不做**转换：
/// - 非 UDP（TCP 流无帧概念）；
/// - 内部目标（见 [`is_internal_target`]）：控制面自定义裸载荷语义，裹帧即垃圾。
pub(crate) fn xudp_boundary_link(link: Link, dest: &Destination) -> Link {
    if dest.network() != Network::UDP || is_internal_target(dest) {
        return link;
    }
    Link {
        reader: Box::new(XudpUnframingReader::new(link.reader)),
        writer: Box::new(XudpFramingWriter::new(link.writer, dest.clone())),
    }
}

// ========== WorkerPicker trait ==========

/// Worker 选择器 trait。
///
/// 对应 Go 版本 `WorkerPicker` 接口。
#[async_trait::async_trait]
pub trait WorkerPicker: Send + Sync {
    /// 选择一个可用的 ClientWorker。
    ///
    /// 获取 worker 列表锁必须等待（GH #72）：短暂锁竞争只应推迟选择，不得被
    /// 误判为「无可用 Worker」——Go `pickInternal` 同为阻塞加锁。
    async fn pick_available(&self) -> Option<Arc<ClientWorker>>;
}

// ========== ClientWorkerFactory trait ==========

/// Worker 工厂 trait。
///
/// 对应 Go 版本 `ClientWorkerFactory` 接口。
#[async_trait::async_trait]
pub trait ClientWorkerFactory: Send + Sync {
    /// 创建一个新的 ClientWorker。
    async fn create(&self) -> Arc<ClientWorker>;
}

// ========== ClientManager ==========

/// 客户端管理器，顶层调度入口。
///
/// 对应 Go 版本 `ClientManager`。
pub struct ClientManager {
    /// 是否启用 mux
    pub enabled: bool,
    /// Worker 选择器
    picker: Box<dyn WorkerPicker>,
}

impl ClientManager {
    /// 创建新的客户端管理器。
    pub fn new(enabled: bool, picker: Box<dyn WorkerPicker>) -> Self {
        Self { enabled, picker }
    }

    /// 调度连接到 mux worker。
    ///
    /// 对应 Go 版本 `ClientManager.Dispatch`。
    /// 最多重试 `MAX_DISPATCH_RETRY` 次寻找可用 Worker。
    pub async fn dispatch(&self) -> Result<Arc<ClientWorker>, ClientError> {
        if !self.enabled {
            return Err(ClientError::MuxDisabled);
        }

        for _ in 0..MAX_DISPATCH_RETRY {
            if let Some(worker) = self.picker.pick_available().await {
                if !worker.is_full() {
                    return Ok(worker);
                }
            }
        }

        Err(ClientError::NoAvailableWorker)
    }
}

// ========== IncrementalWorkerPicker ==========

/// 增量式 Worker 选择器。
///
/// 对应 Go 版本 `IncrementalWorkerPicker`。
/// 维护 Worker 列表，优先使用已有可用 Worker，
/// 不可用时通过 Factory 创建新 Worker；在建拨号经 `dial_slot` 串行化
/// （single-flight，Go `Pool.Admit` 的 `p.opening` 同构，bd yxjbo）：
/// 同一时刻至多 1 条在建 carrier。
pub struct IncrementalWorkerPicker {
    factory: Arc<dyn ClientWorkerFactory>,
    /// Arc 化：周期清理 task 持 `Weak` 引用，picker drop 后 task 自行退出（无孤儿）。
    workers: Arc<Mutex<Vec<Arc<ClientWorker>>>>,
    /// 在建拨号槽（bd yxjbo R1）：槽占用者独占 `factory.create()`；判定在
    /// workers 锁内（try_lock 非阻塞）、等待在锁外——禁持锁跨 I/O（GH #140
    /// ingress 纪律 #4 同源）。守卫 RAII 释放覆盖拨号者 future 取消，队首
    /// 等待者接管重试。
    dial_slot: Mutex<()>,
    /// GH #676 兜底计数（bd yxjbo 设计红线 7.3）：拨号完成时二次查命中既有
    /// 可用 worker 而被 close 的猜测 carrier 数。single-flight 下稳态应为 0
    /// （仅会话在拨号途中结束释放容量时 >0）；yxjbo 打点门消费。
    wasted_dials: AtomicUsize,
    cleanup_started: AtomicBool,
    /// B6（bd t975）：清理 task 唯一托管口（坑约束 5）。scope 随 picker drop
    /// 兜底 abort；task 本身持 `Weak`，正常路径先于 scope 退出。
    fx: ComponentScope,
}

impl IncrementalWorkerPicker {
    /// 创建新的增量式 Worker 选择器。
    pub fn new(factory: Arc<dyn ClientWorkerFactory>) -> Self {
        Self {
            factory,
            workers: Arc::new(Mutex::new(Vec::new())),
            dial_slot: Mutex::new(()),
            wasted_dials: AtomicUsize::new(0),
            cleanup_started: AtomicBool::new(false),
            fx: ComponentScope::new("xray_mux::picker"),
        }
    }

    /// 内部选择逻辑：查找可用 Worker 或创建新 Worker。
    ///
    /// 对应 Go 版本 `pickInternal` + `Pool.Admit`（bd yxjbo R1，在建拨号
    /// single-flight）：找不到可用 Worker 时先竞争在建拨号槽 `dial_slot`——
    /// 拿到槽者独占 `factory.create()`，其余调用者锁外排队等槽释放，醒来
    /// 回环重扫复用。并发首波 K 子流的物理拨号从 K 条收紧为
    /// ceil(K/concurrency)，浪费握手归零；同一时刻至多 1 条在建 carrier
    /// （Go `p.opening` 同构）。
    ///
    /// 槽守卫 RAII 释放覆盖拨号者取消：拨号 future 被 drop（Go 侧 ctx 取消
    /// 同位）即释放槽位，队首等待者接管重试——失败不吞错、等待者不永等
    /// （设计红线 7.4）。重新加锁后的二次检查保留：拨号途中既有 worker 可能
    /// 释放容量（会话结束），此刻优先复用并 close 猜测新建的 carrier
    /// （GH #676，计入 `wasted_dials`）。
    ///
    /// 与 Go 的实现差异（红线 7.5）：等待原语用 tokio Mutex 槽位而非
    /// opening chan + 广播——互斥语义等价；RAII 释放覆盖 drop 取消（Go 靠
    /// ctx.Err 闭环）；顺次唤醒，免 Go 广播的整波重扫惊群。
    pub async fn pick_internal(&self) -> Option<Arc<ClientWorker>> {
        loop {
            let mut workers = self.workers.lock().await;
            if let Some(idx) = Self::find_available(&workers) {
                let len = workers.len();
                if idx != len - 1 {
                    workers.swap(idx, len - 1);
                }
                return Some(workers[len - 1].clone());
            }
            // 清理已关闭的 Worker
            workers.retain(|w| !w.is_closed());
            // 在建拨号槽竞争（bd yxjbo R1）：try_lock 非阻塞，锁内判定、
            // 锁外等待（锁临界区内零 await，红线 7.1）。
            let _slot = match self.dial_slot.try_lock() {
                Ok(slot) => slot,
                Err(_) => {
                    // 已有在建拨号：锁外等槽释放（Go 等待者阻塞在 p.opening 上），
                    // 醒来回环重扫；拨号失败/取消时槽由 RAII 释放，队首等待者
                    // 接管重试——失败不吞错、等待者不永等（红线 7.4）。
                    drop(workers);
                    let _guard = self.dial_slot.lock().await;
                    continue;
                },
            };
            // 本调用者独占发起拨号（Go `p.opening = make(chan struct{})`）；
            // 槽守卫持至收尾返回——在建窗口内其余 pick 一律排队，future 被
            // drop 时守卫随之释放（取消无残留）。
            drop(workers);

            // 锁外创建（factory.create 可能耗时：DNS / TCP 拨号）。
            let worker = self.factory.create().await;

            let mut workers = self.workers.lock().await;
            // 二次检查：拨号途中既有 worker 可能释放容量（会话结束），此刻
            // 优先复用现有可用 worker；猜测新建的这条 carrier 显式 close 并
            // 计数（GH #676：连接已建即浪费，必须触发 carrier 任务收尾防泄漏）。
            if let Some(idx) = Self::find_available(&workers) {
                let len = workers.len();
                if idx != len - 1 {
                    workers.swap(idx, len - 1);
                }
                self.wasted_dials.fetch_add(1, Ordering::Relaxed);
                worker.close();
                return Some(workers[len - 1].clone());
            }
            // 真的没有可用 worker → push 本次创建的结果
            workers.push(worker.clone());
            // 首次创建 Worker 时启动周期清理任务（Go client.go:109-122
            // `cleanupTask` Periodic 30s，PICKER_CLEANUP_INTERVAL 对齐）。
            // compare_exchange 保证仅 spawn 一次；修复前只 store 无 reader
            // ——cleanup_started 是死代码，关闭 Worker 永不清理（bd me7k）。
            if self
                .cleanup_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                self.spawn_cleanup_task();
            }

            return Some(worker);
        }
    }

    /// 查找可用的 Worker 索引。
    fn find_available(workers: &[Arc<ClientWorker>]) -> Option<usize> {
        workers.iter().position(|w| !w.is_full() && !w.is_closed())
    }

    /// 清理已关闭的 Worker。
    pub async fn cleanup(&self) {
        let mut workers = self.workers.lock().await;
        let before = workers.len();
        workers.retain(|w| !w.is_closed());
        let removed = before - workers.len();
        if removed > 0 {
            debug!("cleaned up {} closed workers", removed);
        }
    }

    /// 启动周期清理任务（Go client.go:109-122 `cleanupTask.Start()`）。
    ///
    /// task 持 `Weak` 引用 workers 列表：picker drop 后 `upgrade()` 失败，
    /// task 随即退出——清理任务生命周期不超过 picker 自身，无孤儿 task。
    fn spawn_cleanup_task(&self) {
        let workers = Arc::downgrade(&self.workers);
        // 拒发（bd 4l6c6）：计数 + 留痕；未起任务则复位标记供后续重试。
        if self
            .fx
            .spawn(async move {
                loop {
                    tokio::time::sleep(PICKER_CLEANUP_INTERVAL).await;
                    let Some(workers) = workers.upgrade() else {
                        return; // picker 已 drop，无需再清理
                    };
                    let mut list = workers.lock().await;
                    let before = list.len();
                    list.retain(|w| !w.is_closed());
                    let removed = before - list.len();
                    drop(list);
                    if removed > 0 {
                        debug!("periodic cleanup removed {removed} closed workers");
                    }
                }
            })
            .is_err()
        {
            self.cleanup_started.store(false, Ordering::Relaxed);
        }
    }

    /// 获取 Worker 数量。
    pub async fn worker_count(&self) -> usize {
        self.workers.lock().await.len()
    }

    /// 被猜测 close 的 carrier 计数（GH #676 兜底路径，bd yxjbo 红线 7.3）。
    ///
    /// single-flight 稳态应为 0；>0 表示拨号途中既有 worker 释放了容量（会话
    /// 结束），二次查命中后猜测新建的 carrier 被 close 收尾。
    #[must_use]
    pub fn wasted_dial_count(&self) -> usize {
        self.wasted_dials.load(Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl WorkerPicker for IncrementalWorkerPicker {
    /// 锁竞争 = 等待（GH #72）：旧实现的 `try_lock` 把持锁者的正常临界区
    /// 当成「无可用 Worker」，上层 16 次无等待重试会在锁释放前全部跑空。
    async fn pick_available(&self) -> Option<Arc<ClientWorker>> {
        let workers = self.workers.lock().await;
        Self::find_available(&workers).map(|idx| Arc::clone(&workers[idx]))
    }
}

// ========== ClientWorker ==========

/// 客户端工作单元。
///
/// 对应 Go 版本 `ClientWorker`：持有一条 carrier 链路，在其上复用多个子会话。
/// 构造时启动两个数据循环：
/// - `fetch_output`：carrier 读循环（Go `fetchOutput`，client.go:382-419）
/// - `monitor`：16s 定时器，空闲时关闭 worker（Go `monitor`，client.go:226-244）
pub struct ClientWorker {
    session_manager: Arc<SessionManager>,
    closed: AtomicBool,
    done_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
    strategy: ClientStrategy,
    /// carrier 写端共享槽：全部 session 的 [`MuxWriter`] 经 [`SharedWriter`] 共写。
    link_writer: Arc<Mutex<Option<Box<dyn Writer>>>>,
    /// carrier 写端的控制/数据车道闸门（GH #140）：控制帧越过数据洪峰优先落盘。
    lanes: Arc<LaneGate>,
    /// B6（bd t975）：monitor 管理任务唯一托管口（坑约束 5）。scope 随 worker
    /// drop 兜底 abort；读循环（fetch_output/fetch_input）为数据面泵热路径豁免。
    fx: ComponentScope,
}

impl ClientWorker {
    /// 创建新的 ClientWorker 并启动数据循环。
    ///
    /// 对应 Go `NewClientWorker`（`go c.fetchOutput()` / `go c.monitor()`）。
    /// `link` 为 carrier 链路：reader 收服务端下发帧，writer 发客户端上行帧。
    pub fn new(link: Link, strategy: ClientStrategy) -> Arc<Self> {
        let (done_tx, done_rx) = watch::channel(false);
        let worker = Arc::new(Self {
            session_manager: Arc::new(SessionManager::new()),
            closed: AtomicBool::new(false),
            done_tx,
            done_rx,
            strategy,
            link_writer: Arc::new(Mutex::new(Some(link.writer))),
            lanes: Arc::new(LaneGate::default()),
            fx: ComponentScope::new("xray_mux::client-worker"),
        });

        let w = Arc::clone(&worker);
        // 数据面泵：走显式脱管口（bd hj3jf）——任务自持 `Arc<ClientWorker>`，
        // 托管进同一 scope 只会让每 carrier 的条目滞留（上游无 drain），且寿命
        // 本就等于 carrier 连接（读循环 EOF 自终）。
        // 拒发（bd 4l6c6）：计数 + 留痕；未起读循环的 worker 直接关闭（不悬挂）。
        if xray_frame::compat::spawn_detached_graceful(
            worker.fx.fx_scope(),
            &xray_frame::compat::log(),
            "mux fetch_output",
            async move { w.fetch_output(BufferedReader::new(link.reader)).await },
        )
        .is_none()
        {
            worker.close();
            return worker;
        }

        let w = Arc::clone(&worker);
        // 拒发（bd 4l6c6）：计数 + 留痕；监视未起则关闭 worker（无空闲回收悬挂）。
        if worker.fx.spawn(async move { w.monitor().await }).is_err() {
            worker.close();
        }

        worker
    }

    /// 检查是否即将关闭（达到最大连接数）。
    #[must_use]
    pub fn is_closing(&self) -> bool {
        let max_conn = self.strategy.max_connection;
        max_conn > 0 && self.session_manager.count() >= max_conn as u16
    }

    /// 检查是否已满（达到并发或连接上限）。
    #[must_use]
    pub fn is_full(&self) -> bool {
        if self.is_closing() || self.is_closed() {
            return true;
        }
        let max_conc = self.strategy.max_concurrency;
        // Go IsFull（client.go:298-312）用 sm.Size()=活跃会话数；count() 是
        // 单调累计（含已关闭），错用会让 worker 提前饱和、复用退化为逐连接
        // 拨号（bd 4uuo）。
        max_conc > 0 && self.session_manager.active_count() >= max_conc as usize
    }

    /// 检查是否已关闭。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// 关闭 Worker。
    ///
    /// 同时带外中止 carrier writer 任务（GH #140）：不抢 writer 槽的锁，
    /// 因此底层写永久 pending 时也能立即取消在途写并让泵退出。
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.lanes.abort_now();
        let _ = self.done_tx.send(true);
    }

    /// 原子准入一个会话（不触碰调用方 Link）。
    ///
    /// 容量/连接上限判定与会话预留同锁完成（`SessionManager::allocate`）；
    /// 失败分类供 picker 区分「可换 worker 重试」与「carrier 已关闭需退役」。
    pub async fn admit_session(&self) -> Result<Arc<Session>, DispatchRejectReason> {
        if self.is_closed() {
            return Err(DispatchRejectReason::Closed);
        }
        let Some(session) = self.session_manager.allocate(&self.strategy).await else {
            return Err(self.reject_reason());
        };
        // close() 与预留并发：worker 已翻关闭标志但 manager 尚未收尾时，回收
        // 刚预留的空会话（未触碰任何 I/O），按 Closed 上报。
        if self.is_closed() {
            session.close().await;
            return Err(DispatchRejectReason::Closed);
        }
        Ok(session)
    }

    fn reject_reason(&self) -> DispatchRejectReason {
        if self.is_closed() || self.session_manager.is_closed() {
            DispatchRejectReason::Closed
        } else if self.is_closing() {
            DispatchRejectReason::Draining
        } else {
            DispatchRejectReason::Capacity
        }
    }

    /// 分配新会话到此 Worker。
    pub async fn allocate_session(&self) -> Option<Arc<Session>> {
        self.admit_session().await.ok()
    }

    /// 获取会话管理器引用。
    #[must_use]
    pub fn session_manager(&self) -> &Arc<SessionManager> {
        &self.session_manager
    }

    /// 获取策略引用。
    #[must_use]
    pub fn strategy(&self) -> &ClientStrategy {
        &self.strategy
    }

    /// 获取关闭信号接收端。
    pub fn done_rx(&self) -> watch::Receiver<bool> {
        self.done_rx.clone()
    }

    /// 获取会话管理器计数。
    #[must_use]
    pub fn session_count(&self) -> u16 {
        self.session_manager.count()
    }

    /// 创建 mux 目标地址（v1.mux.cool:9527）。
    #[must_use]
    pub fn mux_destination() -> Destination {
        use xray_common::net::{address::Address, port::Port};
        Destination::new(
            Address::new_domain(MUX_COOL_ADDRESS),
            Port::new(MUX_COOL_PORT),
            Network::TCP,
        )
    }

    /// 把 link 的读写端装入 session（GH #70）。
    ///
    /// `allocate` 与安装之间存在窗口：carrier 在此间死亡会让
    /// `SessionManager::close` 先关闭已发布的空会话，关闭路径走过 I/O 槽之后
    /// 再装入的 I/O 不再有清理者。会话已关闭时拒绝安装、显式回收本次 link 的
    /// 两端，并让 dispatch 按失败返回（Go `Allocate` 在管理器锁内连 I/O 一起
    /// 建，无此窗口）。
    async fn install_link(session: &Session, link: Link) -> bool {
        // client demux 直写（Go client.go:363 s.output = 裸 link.Writer，无
        // 缓冲包装）：会话存活期间 Keep 数据必须即时到达 app 端。池化帧
        // payload Buffer（cap 8KB、len 常小）若进 BufferedWriter 缓冲分支
        // （len <= cap/2）会滞留到 close 才落盘，破坏全双工时序。
        let mut output = BufferedWriter::new(link.writer);
        // 新建即空 ⇒ 关档 flush 无 I/O，失败按调度失败处理。
        if output.set_buffered(false).await.is_err() {
            output.shutdown();
            let mut reader = BufferedReader::new(link.reader);
            reader.interrupt();
            reader.close();
            return false;
        }
        if let Err(mut reader) = session.set_input(BufferedReader::new(link.reader)).await {
            output.shutdown();
            reader.interrupt();
            reader.close();
            return false;
        }
        if let Err(writer) = session.set_output(output).await {
            writer.shutdown();
            // 已装上的 reader 也摘回来：关闭路径可能已走过 input 槽。
            if let Some(mut reader) = session.input().await.take() {
                reader.interrupt();
                reader.close();
            }
            return false;
        }
        true
    }

    /// 调度一条子连接到本 worker 的 carrier 上（无源信息变体）。
    ///
    /// `dest` 为子会话真实目标（New 帧携带），`link` 为调用方链路。
    /// New 帧不带 GlobalID——服务端按普通 packet 路径处理（Go ctx 无
    /// inbound/cone 时 `xudp.GetGlobalID` 返回零值的等价）。
    pub async fn dispatch(&self, dest: &Destination, link: Link) -> DispatchOutcome {
        self.dispatch_with_source(dest, link, None, None).await
    }

    /// 带入站源信息的调度（Go client.go:271 `xudp.GetGlobalID(ctx)`）。
    ///
    /// `dest` 为 UDP 且 `input.cone` 时经 `xray_xudp::global_id` 计算源追踪
    /// GlobalID 随 New 帧下发，服务端按 GlobalID 复用 XUDP 会话（cone NAT 下
    /// 同源多目标共享单条 UDP 通道）。计算为零值（非 UDP 源等）或 `input`
    /// 为 None 时不带 GlobalID（兼容）。
    ///
    /// `inbound`：Reverse-mux 入站 (source, local)（txno④，Go client.go:268-271
    /// `IsReverseMuxFromContext` 时 `NewWriter(..., inbound)`）；`Some` 时 New
    /// 帧携带 source/local，与 GlobalID 互斥（Go frame.go:87-100）。
    pub async fn dispatch_with_source(
        &self,
        dest: &Destination,
        link: Link,
        input: Option<&xray_xudp::GlobalIdInput>,
        inbound: Option<(Destination, Destination)>,
    ) -> DispatchOutcome {
        let session = match self.admit_session().await {
            Ok(session) => session,
            Err(reason) => return DispatchOutcome::Rejected { reason, link },
        };
        let session_id = session.id();
        if self.dispatch_on_session(session, dest, link, input, inbound).await {
            DispatchOutcome::Accepted { session_id }
        } else {
            DispatchOutcome::Failed { reason: DispatchFailureReason::SessionClosed, session_id }
        }
    }

    /// 把 link 装进**已分配**的会话并启动上行泵（Go `ClientWorker.Dispatch`
    /// 的 Allocate 之后半段，client.go:316-330）。
    ///
    /// 与 [`Self::dispatch_with_source`] 拆开的意义：`link` 一旦进入安装即被
    /// 消费（安装失败时两端已回收），装完不可再换 worker；而组装前的占位
    /// （[`Self::allocate_session`]，不碰 link）失败是可以换 worker 重试的。
    /// Go `ClientManager.Dispatch`（client.go:30-42）的 16 次重试正是发生在
    /// 占位这一步（`PickAvailable` + `IsFull` 检查 + `Allocate`），此后
    /// `DispatchLink` 只跑一次。
    pub async fn dispatch_on_session(
        &self,
        session: Arc<Session>,
        dest: &Destination,
        link: Link,
        input: Option<&xray_xudp::GlobalIdInput>,
        inbound: Option<(Destination, Destination)>,
    ) -> bool {
        // bd t0ls1：内部 dispatch link 跑 XUDP 帧、mux data 段跑裸载荷。
        // UDP 会话在边界上做表示转换（下行 carrier 载荷 → 裹帧，上行 link 帧 → 剥帧）；
        // 内部目标（reverse 控制流等）保持裸载荷，见 [`xudp_boundary_link`]。
        //
        // Go client.go:316-322：pipe 读端（dispatcher 内部桥）只把会话交出去、
        // dispatch 立即返回；只有真实连接读端才等会话结束（GH #122）。判定必须
        // 在 `xudp_boundary_link` 包裹前做——包裹层不再是 pipe 读端。
        let pipe_backed = link.reader.is_pipe_reader();
        let link = xudp_boundary_link(link, dest);
        if !Self::install_link(&session, link).await {
            // 装不上 = 本会话连同该 carrier 都不可用：占位必须显式摘除，否则
            // 条目滞留在管理器里按"活跃"计，worker 会被假活跃顶到 is_full。
            // （Go 的 Allocate 连 I/O 一起建，无这条失败路径。）
            session.close().await;
            return false;
        }

        let global_id = if dest.network() == Network::UDP && inbound.is_none() {
            input.map(xray_xudp::global_id).filter(|g| *g != [0u8; 8])
        } else {
            None
        };

        let s = Arc::clone(&session);
        let writer_slot = Arc::clone(&self.link_writer);
        let lanes = Arc::clone(&self.lanes);
        let target = dest.clone();
        // 显式脱管（bd hj3jf）：上行泵每会话一条，寿命由 session 输入 EOF 决定；
        // 托管记账会让条目随会话数在 worker scope 内滞留（上游无 drain）。
        // 拒发（bd 4l6c6）：计数 + 留痕；上行泵未起则关闭已装会话（不悬挂）。
        if xray_frame::compat::spawn_detached_graceful(
            self.fx.fx_scope(),
            &xray_frame::compat::log(),
            "mux fetch_input",
            async move {
                Self::fetch_input(s, target, writer_slot, lanes, global_id, inbound).await
            },
        )
        .is_none()
        {
            session.close().await;
            return false;
        }

        if !pipe_backed {
            wait_done(session.done_receiver()).await;
        }
        true
    }

    /// session 上行循环：session.input → [`MuxWriter`] → carrier。
    ///
    /// 对应 Go `fetchInput`（client.go:259-287）。首包试探即 Go
    /// `writeFirstPayload`（client.go:246-257，fetchInput :276 调用）：
    /// [`FIRST_PAYLOAD_TIMEOUT`] 内无首包则发送仅含元数据的空 New 帧——
    /// 服务端收到即 dispatch 目标，服务端先说协议（SSH/FTP/SMTP）不再挂死；
    /// 有首包则随 New 帧同批写出。
    async fn fetch_input(
        session: Arc<Session>,
        dest: Destination,
        link_writer: Arc<Mutex<Option<Box<dyn Writer>>>>,
        lanes: Arc<LaneGate>,
        global_id: Option<[u8; 8]>,
        inbound: Option<(Destination, Destination)>,
    ) {
        let transfer_type = if dest.network() == Network::UDP {
            TransferType::Packet
        } else {
            TransferType::Stream
        };
        let mut writer = MuxWriter::new(
            session.id(),
            dest,
            Box::new(SharedWriter::new(link_writer, lanes)),
            transfer_type,
            global_id,
        )
        // GH #140 残余 3：注册身份随帧进调度键（wire id + token）。
        .with_registration(session.registration_token());
        if let Some((source, local)) = inbound {
            writer = writer.with_inbound(source, local);
        }

        let done = session.done_receiver();
        // Go writeFirstPayload：CopyOnceTimeout(100ms)。超时 → 写空
        // MultiBuffer（write_meta_only：仅元数据 New 帧）；EOF/读错误 →
        // Go 返回 err 走 hasError 收尾（不发首帧）。
        enum First {
            Payload(MultiBuffer),
            Probe,
            Abort,
        }
        let first = {
            let mut input = session.input().await;
            match input.as_mut() {
                None => First::Abort,
                Some(reader) => tokio::select! {
                    r = tokio::time::timeout(FIRST_PAYLOAD_TIMEOUT, reader.read_multi_buffer()) => match r {
                        Ok(Ok(mb)) => First::Payload(mb),
                        Ok(Err(_)) => First::Abort,
                        Err(_elapsed) => First::Probe,
                    },
                    _ = wait_done(done.clone()) => First::Abort,
                },
            }
        };
        let mut errored = matches!(first, First::Abort);
        match first {
            First::Payload(mb) => {
                if !mb.is_empty() {
                    session.add_uplink_bytes(mb.len() as u64);
                    cadence::pump_pull(mb.len());
                }
                if let Err(e) = writer.write(mb).await {
                    session.record_failure(SessionFailure::CarrierWrite(e.to_string()));
                    errored = true;
                }
            },
            First::Probe => {
                if let Err(e) = writer.write(MultiBuffer::new()).await {
                    session.record_failure(SessionFailure::CarrierWrite(e.to_string()));
                    errored = true;
                }
            },
            First::Abort => {
                // Go fetchInput（client.go:276-279）：首包前读失败（含 EOF）→
                // hasError=true，End 帧 option=0x02 传播线级异常
                writer.set_error();
            },
        }

        if !errored {
            loop {
                // input 锁只罩读操作：Go fetchInput 直接读 s.input，不在
                // carrier 写期间持有会话输入锁（GH #69）。持锁跨
                // `writer.write(...)` 会让背压下的 `Session::close`（需拿
                // 同一把锁中断 reader）排在无关的 carrier 写之后，卡住
                // session 拆除乃至 worker 停机。
                let read = {
                    let mut input = session.input().await;
                    let Some(reader) = input.as_mut() else { break };
                    // select session done：Session::close 需先拿 input 锁才能中断，
                    // 持锁阻塞读期间必须可被 done 打断，否则与 close 互相等待死锁
                    tokio::select! {
                        r = reader.read_multi_buffer() => Some(r),
                        _ = wait_done(done.clone()) => None,
                    }
                };
                let mb = match read {
                    Some(Ok(mb)) => mb,
                    Some(Err(e)) => {
                        if !matches!(e, xray_buf::io::Error::Eof) {
                            if !session.is_closed()
                                && !matches!(e, xray_buf::io::Error::Interrupted)
                            {
                                session.record_failure(SessionFailure::Read(e.to_string()));
                            }
                            writer.set_error();
                        }
                        break;
                    },
                    None => break,
                };
                if mb.is_empty() {
                    break;
                }
                session.add_uplink_bytes(mb.len() as u64);
                cadence::pump_pull(mb.len());
                if let Err(e) = writer.write(mb).await {
                    session.record_failure(SessionFailure::CarrierWrite(e.to_string()));
                    writer.set_error();
                    break;
                }
            }
        }
        // Go defer 顺序（client.go:272-273 LIFO）：End 帧先发，session 后关。
        // End 写失败不得忽略（GH #140）：保留终结失败，不把未写出的 End 当成功。
        if let Err(e) = writer.close().await {
            session.record_failure(SessionFailure::EndWrite(e.to_string()));
        }
        session.close().await;
    }

    /// carrier 读循环。
    ///
    /// 对应 Go `fetchOutput`（client.go:382-419）：读帧 → 按 status 分发；
    /// 任何读错/EOF 退出并关闭 worker。
    async fn fetch_output(self: Arc<Self>, mut reader: BufferedReader) {
        let done = self.done_rx();
        let mut stop_reason = String::from("worker closed");
        loop {
            let (meta, data) = tokio::select! {
                _ = wait_done(done.clone()) => break,
                frame = read_frame(&mut reader) => match frame {
                    Ok(f) => f,
                    Err(e) => {
                        stop_reason = if e.is_empty() {
                            "carrier EOF (peer closed connection)".to_string()
                        } else {
                            format!("carrier read error: {e}")
                        };
                        break;
                    }
                },
            };

            match meta.session_status() {
                // 数据已随帧读出，丢弃即可（Go: Copy(NewStreamReader, Discard)）
                SessionStatus::KeepAlive | SessionStatus::New => {},
                SessionStatus::End => {
                    if let Some(session) = self.session_manager.get(meta.session_id()).await {
                        session.close().await;
                    }
                },
                SessionStatus::Keep => {
                    if self.handle_status_keep(&meta, data).await {
                        stop_reason =
                            "carrier write failed while closing unknown session".to_string();
                        break;
                    }
                },
            }
        }
        // carrier 死亡必须可观测（bd txhn）：一条 carrier 承载全部子会话，
        // 死亡即批量断流；旧实现 EOF 零日志、错误仅 debug 级，loss+RTT 下的
        // 载体静默死亡完全不可见。
        let dropped = self.session_manager.active_count();
        if dropped > 0 {
            tracing::error!(
                dropped_sessions = dropped,
                reason = %stop_reason,
                "mux carrier terminated, active sessions dropped"
            );
        } else {
            debug!(reason = %stop_reason, "mux carrier terminated (no active sessions)");
        }
        // Go fetchOutput defer: done.Close()
        self.close();
    }

    /// 处理 Keep 帧：数据写入对应 session 的 output（app 方向）。
    ///
    /// 对应 Go `handleStatusKeep`（client.go:347-370）。
    /// 未知 session：ResponseWriter 发 End 帧通知对端 + 丢弃数据。
    /// 返回 `true` 表示致命错误（fetch_output 应退出）。
    async fn handle_status_keep(&self, meta: &FrameMetadata, mut data: MultiBuffer) -> bool {
        let Some(session) = self.session_manager.get(meta.session_id()).await else {
            let mut closing = MuxWriter::new_response_writer(
                meta.session_id(),
                Box::new(SharedWriter::new(Arc::clone(&self.link_writer), Arc::clone(&self.lanes))),
                TransferType::Stream,
            );
            return closing.close().await.is_err();
        };
        if data.is_empty() {
            return false;
        }
        // 逐包目标随载荷进入 XudpFramingWriter（#123）：Keep 帧目标不是会话首包目标
        if let Some(target) = meta.target() {
            let t = Some(target.to_udp_target());
            for b in data.iter_mut() {
                b.set_udp(t.clone());
            }
        }
        session.add_downlink_bytes(data.len() as u64);
        // PM-13：output 锁不跨 carrier 写——take 出所有权落盘再原样归还（同
        // Session::close 的修法）。持锁写会与该会话 close/interrupt 的 take 窗口
        // 互卡在 carrier 写上；写期间 close 的 take 看到 None 跳过 shutdown 时，
        // put-back 锁内复查 closed 由本侧补齐（两侧必有其一负责，落盘态不变）。
        // ⚠️ scrutinee 的花括号是语义件不是样式：块表达式让 output guard 在
        // take 后立即 drop；裸写 `match session.output().await.take()` 会把
        // guard 活到 match 结束 = 锁又跨回 carrier 写。blocks_in_conditions 建议勿从。
        #[allow(clippy::blocks_in_conditions)]
        let write_failure = match { session.output().await.take() } {
            Some(mut w) => {
                // 整帧一次底层写：payload 可能是多块 MultiBuffer（read_at_most 切片/
                // 底层 piece），impl 会按块拆成多次下游写（对齐服务端 #1093 direct）。
                // bd lqvkk：session.output 直通 link.writer（入站 socks/mixed 响应
                // 写端为 AggWriter 聚合壳）——write Ok ≠ 到 wire，每帧写后
                // flush_pending 推净（vless_mux no_data 实锤）。
                let failed = match w.write_multi_buffer_direct(data).await {
                    Ok(()) => w.flush_pending().await.err().map(|e| e.to_string()),
                    Err(e) => Some(e.to_string()),
                };
                let mut slot = session.output().await;
                if session.is_closed() {
                    w.shutdown();
                }
                *slot = Some(w);
                failed
            },
            None => None,
        };
        if let Some(err) = write_failure {
            // 写下游失败：会话局部终结失败（不毒化 Carrier），关闭 session
            // 并保留原因（Go :363-367；GH #140 错误传播）。
            session.record_failure(SessionFailure::DestinationWrite(err));
            session.close().await;
        }
        false
    }

    /// 16s 定时监控。
    ///
    /// 对应 Go `monitor`（client.go:226-244）：
    /// - done → 关闭全部 session（carrier 管道由 factory 任务中断）
    /// - tick → 无会话且空闲 → 关闭 worker
    #[allow(
        clippy::disallowed_methods,
        reason = "interval_at 首参是 tokio Instant 类型位（非取时语义）：BudgetDeadline 不外露 tokio Instant，改写 deadline+pending 链会改 missed-tick(Burst) 与 done 响应语义；本 crate 无 ctx.clock() 注入面 → 待 Budget 补 timer-arm 面后迁"
    )]
    async fn monitor(self: Arc<Self>) {
        let done = self.done_rx();
        // Go time.Ticker 首 tick 在 16s 后；tokio interval 首次立即触发，需偏移
        // W4 面 3 残余登记：`interval_at` 首参是 **tokio Instant 类型位**（非"取时点"
        // 语义）——`BudgetDeadline` 不暴露 tokio Instant（`BudgetInstant` 私有），且
        // select 臂 ticker 改写成 deadline+pending 链会改变 missed-tick（Burst 补发）
        // 与 done 响应语义 = 非机械替换，方案面 3 风险节明令禁止 → 保留原形态。
        // D8 起 L3 闸已禁 `tokio::time::Instant::now` → 本站由本项 allow 登记。
        let mut ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + CLIENT_KEEPALIVE_INTERVAL,
            CLIENT_KEEPALIVE_INTERVAL,
        );
        // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            // tick 前快照（Go :230-231，容忍 tick 间隙分配-释放的竞态语义）
            let check_size = self.session_manager.size().await;
            let check_count = self.session_manager.count();
            tokio::select! {
                _ = wait_done(done.clone()) => {
                    self.session_manager.close().await;
                    // GH #140 残余 4：停机链先关准入再排空（ADR-0004 close_gate →
                    // drain 三档）；排空限时 join writer 任务（join 结果随报告落
                    // 日志），超时升级取消档。随后丢弃槽内残余 writer（任务已取走
                    // 时槽为 None）；不持有槽锁跨 pending 写。
                    self.lanes.close_and_drain(crate::lanes::CARRIER_DRAIN_TIMEOUT).await;
                    let _ = self.link_writer.lock().await.take();
                    self.fx.reap();
                    return;
                }
                _ = ticker.tick() => {
                    if self.session_manager
                        .close_if_no_session_and_idle(check_size, check_count)
                        .await
                    {
                        debug!("mux client worker idle, closing");
                        self.close();
                    }
                }
            }
        }
    }
}

// ========== 辅助函数 ==========

/// 等待 watch 信号变为 true。
///
/// 先查当前值再订阅变更，容忍「订阅前已关闭」竞态
/// （直接 `changed()` 会错过订阅前的发送）。
pub(crate) async fn wait_done(mut rx: watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// 从 carrier 读取一个完整帧（metadata + 可选 data）。
///
/// 返回 `Err("")` 表示干净 EOF（对端正常关闭），其余为错误描述。
async fn read_frame(reader: &mut BufferedReader) -> Result<(FrameMetadata, MultiBuffer), String> {
    let mut len_buf = [0u8; 2];
    read_exact(reader, &mut len_buf).await?;
    let meta_len = u16::from_be_bytes(len_buf) as usize;
    if meta_len > MAX_METADATA_LEN {
        return Err(format!("meta_len too large: {meta_len}"));
    }
    // length 前缀 + meta 单板顺序读入后原地解析（Go frame.go:126 池化 board；
    // read_from_bytes 需 length 前缀，board.bytes() 天然满足，免 concat Vec）
    let mut board = Buffer::new();
    board.write_from(&len_buf);
    read_exact_buffer(reader, &mut board, meta_len).await?;
    let (meta, _) =
        FrameMetadata::read_from_bytes(board.bytes()).map_err(|e| format!("parse meta: {e:?}"))?;

    // payload 零拷贝直取 MultiBuffer piece（bd tb90u，对齐 #1091 服务端）：
    // read_at_most 缓存命中切 split_bytes 切片、缓存空直传底层 piece，免逐字节
    // 回拷进单 Buffer；下游 write 直接消费本 MultiBuffer。
    let data: MultiBuffer = if meta.has_data() {
        let mut size_buf = [0u8; 2];
        read_exact(reader, &mut size_buf).await?;
        let size = u16::from_be_bytes(size_buf) as usize;
        read_exact_multi(reader, size).await?
    } else {
        MultiBuffer::new()
    };
    cadence::frame_read(data.len());
    cadence::maybe_start_dump();
    Ok((meta, data))
}

/// 精确读满 `buf`。读到 0 字节（EOF）返回 `Err("")`，部分读后 EOF 带偏移描述；
/// 底层读错误原样上抛为非空消息（不得伪装成干净 EOF）。
async fn read_exact(reader: &mut BufferedReader, buf: &mut [u8]) -> Result<(), String> {
    let mut off = 0;
    while off < buf.len() {
        let n = reader.read(&mut buf[off..]).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(if off == 0 {
                String::new()
            } else {
                format!("EOF at offset {off}/{}", buf.len())
            });
        }
        off += n;
    }
    Ok(())
}

/// 精确读取 n 字节追加进池化 Buffer 可写区（直读无中间 Vec）。错误语义同
/// `read_exact`：`Err("")` = 干净 EOF，部分读后 EOF 带偏移描述。
async fn read_exact_buffer(
    reader: &mut BufferedReader,
    dst: &mut Buffer,
    n: usize,
) -> Result<(), String> {
    let mut off = 0;
    while off < n {
        if n - off > dst.free() {
            return Err(format!("read {n} exceeds buffer capacity at offset {off}"));
        }
        let got = reader.read_into(dst, n - off).await.map_err(|e| e.to_string())?;
        if got == 0 {
            return Err(if off == 0 { String::new() } else { format!("EOF at offset {off}/{n}") });
        }
        off += got;
    }
    Ok(())
}

/// 精确读取 n 字节为 MultiBuffer piece（bd tb90u）：复用
/// [`BufferedReader::read_at_most`]——缓存命中走 `split_bytes` 零拷贝切片，缓存空
/// 直传底层 piece，超限部分留在缓存。错误语义同 `read_exact`：`Err("")` = 干净
/// EOF，部分读后 EOF 带偏移描述。
async fn read_exact_multi(reader: &mut BufferedReader, n: usize) -> Result<MultiBuffer, String> {
    let mut out = MultiBuffer::new();
    let mut off = 0;
    while off < n {
        let piece = match reader.read_at_most(n - off).await {
            Ok(p) => p,
            Err(xray_buf::io::Error::Eof) => {
                return Err(if off == 0 {
                    String::new()
                } else {
                    format!("EOF at offset {off}/{n}")
                });
            },
            Err(e) => return Err(e.to_string()),
        };
        let got = piece.len();
        if got == 0 {
            return Err(if off == 0 { String::new() } else { format!("EOF at offset {off}/{n}") });
        }
        off += got;
        out.merge(piece);
    }
    Ok(out)
}

// ========== DialingWorkerFactory ==========

/// 底层 outbound handler 槽。
///
/// 注册流程（xray-core outbound.rs）Phase 1 先建 MuxBridge，
/// Phase 2 才能解析 `via` tag / default handler，故底层 handler 经共享槽延迟注入。
pub type UnderlyingSlot =
    Arc<parking_lot::RwLock<Option<Arc<dyn xray_app_dispatcher::DispatchHandler>>>>;

/// 拨号式 Worker 工厂。
///
/// 对应 Go 版本 `DialingWorkerFactory`（client.go:138-169）：
/// `create` 建立两条 64KB 管道，worker 持内侧，`underlying` 持外侧
/// 作为 carrier 连接发往 `v1.mux.cool:9527`；
/// underlying 返回（carrier 断开）→ 关 worker + 中断管道；
/// worker 关闭（空闲/外部）→ 中断管道终结 underlying。
pub struct DialingWorkerFactory {
    /// 策略
    pub strategy: ClientStrategy,
    /// 底层 outbound（carrier 建立者）
    underlying: UnderlyingSlot,
    /// B6（bd t975）：carrier 结束监视任务唯一托管口（坑约束 5）。
    fx: ComponentScope,
}

impl DialingWorkerFactory {
    /// 创建新的拨号式工厂，直接持有底层 handler。
    pub fn new(
        underlying: Arc<dyn xray_app_dispatcher::DispatchHandler>,
        strategy: ClientStrategy,
    ) -> Self {
        Self {
            strategy,
            underlying: Arc::new(parking_lot::RwLock::new(Some(underlying))),
            fx: ComponentScope::new("xray_mux::dialing-factory"),
        }
    }

    /// 以共享槽创建（延迟注入底层 handler，注册流程 Phase 2 用）。
    #[must_use]
    pub fn with_slot(underlying: UnderlyingSlot, strategy: ClientStrategy) -> Self {
        Self { strategy, underlying, fx: ComponentScope::new("xray_mux::dialing-factory") }
    }
}

#[async_trait::async_trait]
impl ClientWorkerFactory for DialingWorkerFactory {
    async fn create(&self) -> Arc<ClientWorker> {
        // Go client.go:139 pipe.WithSizeLimit(64 * 1024) × 2
        let option = xray_buf::pipe::PipeOption { limit: 64 * 1024, ..Default::default() };
        let (uplink_reader, uplink_writer) = xray_buf::pipe::new_with_option(option);
        let (downlink_reader, downlink_writer) = xray_buf::pipe::new_with_option(option);

        // Go client.go:143-146 NewClientWorker(Link{downlinkReader, upLinkWriter})
        let worker = ClientWorker::new(
            Link { reader: Box::new(downlink_reader), writer: Box::new(uplink_writer.clone()) },
            self.strategy.clone(),
        );

        let Some(underlying) = self.underlying.read().clone() else {
            // 未注入底层 handler：carrier 立即终结
            worker.close();
            uplink_writer.interrupt();
            downlink_writer.interrupt();
            return worker;
        };

        let carrier = xray_transport::link::Link::new(
            Box::new(uplink_reader),
            Box::new(downlink_writer.clone()),
        );
        let dest = ClientWorker::mux_destination();
        let w = Arc::clone(&worker);
        // 每 carrier spawn 前先收割（bd 86i4h 阶段2）：条目不随累计 carrier 数增长。
        // 拒发（bd 4l6c6）：计数 + 留痕；carrier 任务未起则关闭 worker 并断管道。
        let uplink_writer_task = uplink_writer.clone();
        let downlink_writer_task = downlink_writer.clone();
        if self
            .fx
            .spawn(async move {
                let done = w.done_rx();
                tokio::select! {
                    // carrier 结束（underlying.dispatch 返回）→ Go client.go:164 c.Close()
                    _ = underlying.dispatch(&dest, carrier) => {}
                    // worker 关闭（空闲/外部 close）→ 中断管道，终结 underlying
                    _ = wait_done(done.clone()) => {}
                }
                w.close();
                uplink_writer_task.interrupt();
                downlink_writer_task.interrupt();
            })
            .is_err()
        {
            worker.close();
            uplink_writer.interrupt();
            downlink_writer.interrupt();
            return worker;
        }

        worker
    }
}

// ========== 错误类型 ==========

/// 客户端错误。
#[derive(thiserror::Error, Debug)]
pub enum ClientError {
    /// Mux 未启用
    #[error("mux is not enabled")]
    MuxDisabled,
    /// 无可用 Worker
    #[error("no available worker")]
    NoAvailableWorker,
    /// Worker 已满
    #[error("worker is full")]
    WorkerFull,
    /// 达到最大会话数
    #[error("max session reached")]
    MaxSessionReached,
}

// ========== 测试 ==========

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use xray_buf::pipe;

    use super::*;
    /// 回环 carrier 的测试 worker（carrier 管道两端都在 worker 内闭合）。
    fn loop_worker(strategy: ClientStrategy) -> Arc<ClientWorker> {
        let (r, w) = pipe::new();
        ClientWorker::new(Link { reader: Box::new(r), writer: Box::new(w) }, strategy)
    }

    /// 空底层 handler（dispatch 立即返回 = carrier 立即断开）。
    #[derive(Debug)]
    struct NopUnderlying;
    impl xray_app_dispatcher::DispatchHandler for NopUnderlying {
        fn tag(&self) -> &str {
            "nop"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn test_client_worker_new() {
        let worker = loop_worker(ClientStrategy::default());
        assert!(!worker.is_closed());
        assert!(!worker.is_full());
        assert!(!worker.is_closing());
    }

    #[tokio::test]
    async fn test_client_worker_close() {
        let worker = loop_worker(ClientStrategy::default());
        worker.close();
        assert!(worker.is_closed());
    }

    #[tokio::test]
    async fn test_client_worker_is_full_when_closed() {
        let worker = loop_worker(ClientStrategy::default());
        worker.close();
        assert!(worker.is_full());
    }

    #[tokio::test]
    async fn test_client_worker_is_closing_with_max_connection() {
        let strategy = ClientStrategy { max_concurrency: 0, max_connection: 1 };
        let worker = loop_worker(strategy);
        assert!(!worker.is_closing()); // count=0 < max_connection=1
    }

    #[test]
    fn test_mux_cool_constants() {
        assert_eq!(MUX_COOL_ADDRESS, "v1.mux.cool");
        assert_eq!(MUX_COOL_PORT, 9527);
    }

    #[test]
    fn test_mux_destination() {
        let dest = ClientWorker::mux_destination();
        assert_eq!(dest.network(), Network::TCP);
    }

    #[tokio::test]
    async fn test_client_manager_disabled() {
        struct NoopPicker;
        #[async_trait::async_trait]
        impl WorkerPicker for NoopPicker {
            async fn pick_available(&self) -> Option<Arc<ClientWorker>> {
                None
            }
        }
        let mgr = ClientManager::new(false, Box::new(NoopPicker));
        assert!(mgr.dispatch().await.is_err());
    }

    /// GH #72：worker 列表锁被短暂持有（正常临界区）时，dispatch 必须等锁，
    /// 而不是把竞争误判成「无可用 Worker」。旧实现 `try_lock` 失败即 None，
    /// 16 次无等待重试在锁释放前就全部跑空。
    #[tokio::test]
    async fn dispatch_waits_out_picker_lock_contention() {
        struct SharedPicker(Arc<IncrementalWorkerPicker>);
        #[async_trait::async_trait]
        impl WorkerPicker for SharedPicker {
            async fn pick_available(&self) -> Option<Arc<ClientWorker>> {
                self.0.pick_available().await
            }
        }

        let factory =
            Arc::new(DialingWorkerFactory::new(Arc::new(NopUnderlying), ClientStrategy::default()));
        let picker = Arc::new(IncrementalWorkerPicker::new(factory));
        // 直接放入回环 carrier worker：DialingWorkerFactory 的 carrier 在 Nop
        // 底层返回即 EOF，worker 会自行关闭而不再是候选。
        let worker = loop_worker(ClientStrategy::default());
        picker.workers.lock().await.push(Arc::clone(&worker));

        let locked = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let holder = {
            let picker = Arc::clone(&picker);
            let locked = Arc::clone(&locked);
            let release = Arc::clone(&release);
            #[allow(clippy::disallowed_methods, reason = "测试：持锁竞争者")]
            tokio::spawn(async move {
                let _guard = picker.workers.lock().await;
                locked.notify_one();
                release.notified().await;
            })
        };
        locked.notified().await;

        let mgr = Arc::new(ClientManager::new(true, Box::new(SharedPicker(Arc::clone(&picker)))));
        let dispatch = {
            let mgr = Arc::clone(&mgr);
            #[allow(clippy::disallowed_methods, reason = "测试：并发 dispatch")]
            tokio::spawn(async move { mgr.dispatch().await })
        };
        // 让 dispatch 先走到加锁等待点，再放锁（锁竞争窗口才是被测对象）。
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !dispatch.is_finished(),
            "dispatch 必须等待 picker 锁，锁竞争不得当成无可用 Worker"
        );
        release.notify_one();
        let picked = tokio::time::timeout(Duration::from_secs(1), dispatch)
            .await
            .expect("contended dispatch must finish after release")
            .expect("dispatch task must not panic");
        assert!(picked.is_ok(), "锁竞争不得报 NoAvailableWorker");
        assert!(Arc::ptr_eq(&picked.expect("worker"), &worker));
        holder.await.expect("lock holder must not panic");
    }

    /// GH #72 对照：列表为空时仍返回真实无可用 Worker（不伪造成功）。
    #[tokio::test]
    async fn dispatch_reports_no_worker_only_when_list_is_empty() {
        struct EmptyPicker;
        #[async_trait::async_trait]
        impl WorkerPicker for EmptyPicker {
            async fn pick_available(&self) -> Option<Arc<ClientWorker>> {
                None
            }
        }
        let mgr = ClientManager::new(true, Box::new(EmptyPicker));
        assert!(matches!(mgr.dispatch().await, Err(ClientError::NoAvailableWorker)));
    }

    /// GH #70：会话在 allocate 与 I/O 安装之间被关闭（carrier 停机竞态赢了）
    /// 时，安装必须被拒绝并回收本次 link 的两端——不把活 I/O 留在已关闭的
    /// 会话上，也不让 dispatch 假成功后挂死。
    #[tokio::test]
    async fn install_link_rejects_closed_session_and_reclaims_endpoints() {
        let worker = loop_worker(ClientStrategy::default());
        let session = worker.allocate_session().await.expect("session allocated");
        // carrier 死亡路径：SessionManager::close 关闭已发布的空会话（close
        // 已走过 input/output 槽，两槽皆空）并从管理器摘除。
        worker.session_manager().close().await;
        assert!(session.is_closed());

        let (reader, _reader_peer) = pipe::new();
        let mut late_reader = reader.clone();
        let (peer_reader, writer) = pipe::new();

        let link = Link { reader: Box::new(reader), writer: Box::new(writer) };
        assert!(
            !ClientWorker::install_link(&session, link).await,
            "closed session must reject late I/O"
        );
        assert!(session.input().await.is_none(), "closed session must not hold the late reader");
        assert!(session.output().await.is_none(), "closed session must not hold the late writer");

        // 被拒绝的 reader 必须已中断（读不再悬挂）。
        let read =
            tokio::time::timeout(Duration::from_millis(100), late_reader.read_multi_buffer()).await;
        assert!(matches!(read, Ok(Err(_))), "late reader must be interrupted, got {read:?}");

        // 被拒绝的 writer 必须已 shutdown（对端读到 EOF 而不是悬挂）。
        let mut peer_reader = peer_reader;
        let read =
            tokio::time::timeout(Duration::from_millis(100), peer_reader.read_multi_buffer()).await;
        assert!(
            matches!(&read, Ok(Err(xray_buf::io::Error::Eof))),
            "late writer must be shut down, got {read:?}"
        );
    }

    /// GH #720：并发抢占最后一个会话槽时，输家不得丢 Link——准入拒绝必须
    /// 原样归还 Link 且携带原因，调用方可换另一个 worker 重试成功。
    #[tokio::test]
    async fn dispatch_rejection_returns_untouched_link_for_retry() {
        let worker = loop_worker(ClientStrategy { max_concurrency: 1, max_connection: 0 });
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("race.internal".to_string()),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );

        let make_link = || {
            let (req_rd, req_wr) = pipe::new();
            let (resp_rd, resp_wr) = pipe::new();
            (Link { reader: Box::new(req_rd), writer: Box::new(resp_wr) }, req_wr, resp_rd)
        };
        let (link_a, req_a_wr, resp_a_rd) = make_link();
        let (link_b, req_b_wr, resp_b_rd) = make_link();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let d1 = dest.clone();
        let h1 = {
            let w = Arc::clone(&worker);
            let barrier = Arc::clone(&barrier);
            #[allow(clippy::disallowed_methods, reason = "测试：并发准入竞态")]
            tokio::spawn(async move {
                let _ = barrier.wait().await;
                (0usize, w.dispatch(&d1, link_a).await)
            })
        };
        let d2 = dest.clone();
        let h2 = {
            let w = Arc::clone(&worker);
            let barrier = Arc::clone(&barrier);
            #[allow(clippy::disallowed_methods, reason = "测试：并发准入竞态")]
            tokio::spawn(async move {
                let _ = barrier.wait().await;
                (1usize, w.dispatch(&d2, link_b).await)
            })
        };

        let (idx_a, out_a) = h1.await.expect("dispatch task a");
        let (idx_b, out_b) = h2.await.expect("dispatch task b");
        let (rejected_idx, mut rejected_link, reason) = match ((idx_a, out_a), (idx_b, out_b)) {
            (
                (_, DispatchOutcome::Accepted { .. }),
                (idx, DispatchOutcome::Rejected { reason, link }),
            )
            | (
                (idx, DispatchOutcome::Rejected { reason, link }),
                (_, DispatchOutcome::Accepted { .. }),
            ) => (idx, link, reason),
            ((_, a), (_, b)) => {
                panic!("expected one accepted and one capacity rejection, got {a:?} / {b:?}")
            },
        };
        assert_eq!(reason, DispatchRejectReason::Capacity, "输家必须明确报容量拒绝");
        let (mut req_peer, mut resp_peer) =
            if rejected_idx == 0 { (req_a_wr, resp_a_rd) } else { (req_b_wr, resp_b_rd) };

        // 拒绝归还的 Link 两端必须原样可用（未被消费/关闭）。
        req_peer
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(b"probe".to_vec())))
            .await
            .expect("peer write into returned link reader");
        let got =
            tokio::time::timeout(Duration::from_secs(1), rejected_link.reader.read_multi_buffer())
                .await
                .expect("returned link reader must still be readable")
                .expect("read returned link reader");
        assert_eq!(got.to_vec(), b"probe");
        rejected_link
            .writer
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(b"ack".to_vec())))
            .await
            .expect("write returned link writer");
        let ack = tokio::time::timeout(Duration::from_secs(1), resp_peer.read_multi_buffer())
            .await
            .expect("returned link writer must still be writable")
            .expect("read returned link peer");
        assert_eq!(ack.to_vec(), b"ack");

        // 换一个 worker 重试被拒 Link：成功接纳，Link 未丢失。
        let alternate = loop_worker(ClientStrategy::default());
        let retried = alternate.dispatch(&dest, rejected_link).await;
        assert!(
            matches!(retried, DispatchOutcome::Accepted { .. }),
            "retry must accept, got {retried:?}"
        );
        worker.close();
        alternate.close();
    }

    /// GH #720：carrier 在预留前已关闭与容量拒绝分类不同（Closed），Link 原样归还。
    #[tokio::test]
    async fn dispatch_carrier_close_is_classified_separately_and_returns_link() {
        let worker = loop_worker(ClientStrategy::default());
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("closed.internal".to_string()),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );
        let (req_rd, mut req_wr) = pipe::new();
        let (mut resp_rd, resp_wr) = pipe::new();
        worker.close();

        let outcome = worker
            .dispatch(&dest, Link { reader: Box::new(req_rd), writer: Box::new(resp_wr) })
            .await;
        let DispatchOutcome::Rejected { reason, mut link } = outcome else {
            panic!("closed worker must reject before commit, got {outcome:?}");
        };
        assert_eq!(reason, DispatchRejectReason::Closed, "carrier close must be its own reason");

        req_wr
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(b"still-open".to_vec())))
            .await
            .expect("peer write into returned link reader");
        let got = tokio::time::timeout(Duration::from_secs(1), link.reader.read_multi_buffer())
            .await
            .expect("returned link reader must still be readable")
            .expect("read returned link reader");
        assert_eq!(got.to_vec(), b"still-open");
        link.writer
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(
                b"still-writable".to_vec(),
            )))
            .await
            .expect("write returned link writer");
        let echoed = tokio::time::timeout(Duration::from_secs(1), resp_rd.read_multi_buffer())
            .await
            .expect("returned link writer must still be writable")
            .expect("read returned link peer");
        assert_eq!(echoed.to_vec(), b"still-writable");
    }

    /// GH #720：会话预留后安装失败是终端失败（不归还 Link、不可重放重试）。
    #[tokio::test]
    async fn dispatch_on_session_install_failure_is_terminal() {
        let worker = loop_worker(ClientStrategy::default());
        let session = worker.admit_session().await.expect("session admitted");
        worker.session_manager().close().await;
        assert!(session.is_closed());

        let (req_rd, _req_wr) = pipe::new();
        let (_resp_rd, resp_wr) = pipe::new();
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("terminal.internal".to_string()),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );
        let accepted = worker
            .dispatch_on_session(
                session,
                &dest,
                Link { reader: Box::new(req_rd), writer: Box::new(resp_wr) },
                None,
                None,
            )
            .await;
        assert!(!accepted, "closed session must fail after admission");
        assert_eq!(worker.session_manager().active_count(), 0);
    }

    #[test]
    fn test_dialing_worker_factory() {
        let strategy = ClientStrategy { max_concurrency: 10, max_connection: 5 };
        let factory = DialingWorkerFactory::new(Arc::new(NopUnderlying), strategy);
        assert_eq!(factory.strategy.max_concurrency, 10);
    }

    #[tokio::test]
    async fn test_incremental_picker_cleanup() {
        let strategy = ClientStrategy::default();
        let factory = Arc::new(DialingWorkerFactory::new(Arc::new(NopUnderlying), strategy));
        let picker = IncrementalWorkerPicker::new(factory);
        assert_eq!(picker.worker_count().await, 0);
        picker.cleanup().await;
    }

    #[tokio::test]
    async fn test_incremental_picker_pick_internal() {
        let strategy = ClientStrategy::default();
        let factory = Arc::new(DialingWorkerFactory::new(Arc::new(NopUnderlying), strategy));
        let picker = IncrementalWorkerPicker::new(factory);
        let worker = picker.pick_internal().await;
        assert!(worker.is_some());
        assert_eq!(picker.worker_count().await, 1);
    }
    /// F2/me7k：首次创建 Worker 后必须启动周期清理任务——关闭的 Worker 被
    /// 周期任务移除（对齐 Go client.go:109-122 `cleanupTask` 30s Periodic）。
    /// 修复前 cleanup_started 只 store 不 spawn，关闭 Worker 永留列表 → 红。
    #[tokio::test(start_paused = true)]
    async fn test_periodic_cleanup_removes_closed_workers() {
        let strategy = ClientStrategy::default();
        let factory = Arc::new(DialingWorkerFactory::new(Arc::new(NopUnderlying), strategy));
        let picker = Arc::new(IncrementalWorkerPicker::new(factory));
        let worker = picker.pick_internal().await.expect("worker created");
        assert_eq!(picker.worker_count().await, 1);
        worker.close();
        assert!(worker.is_closed());
        // start_paused：虚拟时钟直接跳过一个清理周期（30s），唤醒清理 task；
        // 再以 1ms 步进等它执行完 retain。
        tokio::time::sleep(PICKER_CLEANUP_INTERVAL + std::time::Duration::from_millis(1)).await;
        for _ in 0..100 {
            if picker.worker_count().await == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(
            picker.worker_count().await,
            0,
            "closed worker must be removed by periodic cleanup"
        );
    }

    /// 慢 factory：create 期间人为通知+等待——让并发 pick_internal 有窗口期
    /// 进入 race 区域，验证在建拨号串行化（single-flight）生效。
    /// Notify 不可 clone，外层用 Arc 包装。
    struct SlowFactory {
        strategy: ClientStrategy,
        create_started: Arc<tokio::sync::Notify>,
        create_can_finish: Arc<tokio::sync::Notify>,
    }
    #[async_trait::async_trait]
    impl ClientWorkerFactory for SlowFactory {
        async fn create(&self) -> Arc<ClientWorker> {
            self.create_started.notify_waiters();
            self.create_can_finish.notified().await;
            DialingWorkerFactory::new(Arc::new(NopUnderlying), self.strategy.clone()).create().await
        }
    }

    /// 并发 pick_internal（R1 single-flight）：N 个 task 同时调，首个独占在
    /// 建拨号、其余锁外排队，醒来复扫复用 → worker_count 恰为 1（bd yxjbo）。
    #[tokio::test]
    async fn test_incremental_picker_concurrent_pick_does_not_penetrate() {
        let strategy = ClientStrategy::default();
        let started = Arc::new(tokio::sync::Notify::new());
        let can_finish = Arc::new(tokio::sync::Notify::new());
        let factory: Arc<dyn ClientWorkerFactory> = Arc::new(SlowFactory {
            strategy,
            create_started: Arc::clone(&started),
            create_can_finish: Arc::clone(&can_finish),
        });
        let picker = Arc::new(IncrementalWorkerPicker::new(factory));

        const N: usize = 4;
        let mut handles = Vec::new();
        for _ in 0..N {
            let picker = Arc::clone(&picker);
            #[allow(clippy::disallowed_methods, reason = "测试：并发 picker 压测任务")]
            handles.push(tokio::spawn(async move {
                let _ = picker.pick_internal().await;
            }));
        }

        // 等一小段时间让首个 task 阻塞在 SlowFactory::create 内、其余排队等
        // 在建拨号槽。
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        can_finish.notify_waiters();
        for h in handles {
            let _ = h.await;
        }
        let count = picker.worker_count().await;
        assert_eq!(count, 1, "single-flight must serialize to one dial (N={N}, got {count})");
    }

    /// GH #676 兜底路径（R1 后唯一触发形态，bd yxjbo 设计红线 7.3）：拨号在飞
    /// 期间既有 worker 释放容量（会话结束）→ 拨号完成时二次查命中 → 猜测新建
    /// 的 carrier 不入表、显式 close 收尾并计入浪费。single-flight 稳态波次下
    /// 此计数应为 0（契约①钉死），本测钉死 >0 时的收尾行为。
    #[tokio::test]
    async fn speculative_worker_closed_when_capacity_frees_mid_dial() {
        /// 首次 create 直通，其后挂住拨号（人工 widen 在建窗口）。
        struct GateAfterFirstFactory {
            inner: DialingWorkerFactory,
            creates: Arc<AtomicUsize>,
            gate: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl ClientWorkerFactory for GateAfterFirstFactory {
            async fn create(&self) -> Arc<ClientWorker> {
                let n = self.creates.fetch_add(1, Ordering::SeqCst);
                if n > 0 {
                    // notify_one 存许可：等待者未及注册也不丢唤醒。
                    self.gate.notified().await;
                }
                self.inner.create().await
            }
        }

        let strategy = ClientStrategy { max_concurrency: 1, max_connection: 0 };
        let creates = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let factory = Arc::new(GateAfterFirstFactory {
            inner: DialingWorkerFactory::new(Arc::new(HangingUnderlying), strategy.clone()),
            creates: Arc::clone(&creates),
            gate: Arc::clone(&gate),
        });
        let picker = Arc::new(IncrementalWorkerPicker::new(factory));

        // W0：首建（直通），占满容量（C=1）。
        let w0 = picker.pick_internal().await.expect("bootstrap worker");
        let held = w0.admit_session().await.expect("fill capacity");
        assert!(w0.is_full(), "C=1 with one active session must be full");

        // 在建拨号（第二次 create，挂住）：W0 满 → pick 必然走拨号。
        let dial = {
            let picker = Arc::clone(&picker);
            #[allow(clippy::disallowed_methods, reason = "测试：在建拨号任务")]
            tokio::spawn(async move { picker.pick_internal().await })
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            while creates.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dial must be in flight");

        // 拨号途中 W0 释放容量：会话结束 → is_full 翻假。
        held.close().await;

        // 放行拨号：二次查命中 W0 → 猜测 carrier 被 close（GH #676 计数 +1）。
        gate.notify_one();
        let picked = tokio::time::timeout(Duration::from_secs(2), dial)
            .await
            .expect("dial task join")
            .expect("pick task join")
            .expect("worker picked");
        assert_eq!(creates.load(Ordering::SeqCst), 2, "bootstrap + one gated dial");
        assert!(Arc::ptr_eq(&picked, &w0), "second check must reuse the freed existing worker");
        assert_eq!(
            picker.wasted_dial_count(),
            1,
            "guess-closed speculative carrier must be counted (red line 7.3)"
        );
        assert_eq!(picker.worker_count().await, 1, "speculative worker must not be inserted");
    }

    // ========== bd yxjbo R1：在建拨号 single-flight 契约 ==========

    /// R1 契约①：同目标 K=8 并发子流（concurrency=2）→ 物理拨号恰为
    /// ceil(8/2)=4、浪费 == 0。
    ///
    /// 子流语义对齐 `dispatch_via_picker`：pick → admit，容量触顶回环重 pick。
    /// 确定性论证：第 n 条拨号仅在既有 n-1 条 carrier 全满（(n-1)*C 条活跃
    /// 会话）时发生 → 拨号数恰为 ceil(K/C)；测试期会话只增不关 → 拨号途中
    /// 不会出现可用 worker → 二次查永不命中 → 浪费恒 0。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_subflows_dial_exactly_ceil_k_over_concurrency() {
        use std::sync::atomic::AtomicBool;

        let strategy = ClientStrategy { max_concurrency: 2, max_connection: 0 };
        let creates = Arc::new(AtomicUsize::new(0));
        let factory = Arc::new(CountingFactory {
            inner: DialingWorkerFactory::new(Arc::new(HangingUnderlying), strategy.clone()),
            creates: Arc::clone(&creates),
        });
        let picker = Arc::new(IncrementalWorkerPicker::new(factory));

        const K: usize = 8;
        const C: usize = 2;
        let acquired = Arc::new(AtomicUsize::new(0));
        let released = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for _ in 0..K {
            let picker = Arc::clone(&picker);
            let acquired = Arc::clone(&acquired);
            let released = Arc::clone(&released);
            #[allow(clippy::disallowed_methods, reason = "测试：并发子流任务")]
            handles.push(tokio::spawn(async move {
                let session = loop {
                    let worker = picker.pick_internal().await.expect("worker available");
                    match worker.admit_session().await {
                        Ok(s) => break s,
                        Err(_) => continue, // 容量触顶 → 回环重 pick（对齐重试环）
                    }
                };
                acquired.fetch_add(1, Ordering::SeqCst);
                // 持会话到断言完成：活跃会话撑住 carrier 占用（拨号计数前提）。
                while !released.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
                drop(session);
            }));
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            while acquired.load(Ordering::SeqCst) < K {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all subflows must acquire sessions");

        assert_eq!(
            creates.load(Ordering::SeqCst),
            K.div_ceil(C),
            "physical dials must be exactly ceil(K/concurrency)"
        );
        assert_eq!(
            picker.wasted_dial_count(),
            0,
            "no carrier may be guess-closed while sessions only accumulate"
        );

        released.store(true, Ordering::SeqCst);
        for h in handles {
            h.await.expect("subflow task join");
        }
    }

    /// R1 契约②：不同目标（不同 picker 实例）互不串——A 的在建拨号挂住时，
    /// B 的子流独立完成；single-flight 按实例隔离（Go 一个 handler 一个 Pool，
    /// client.go NewClient 同构）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn independent_pickers_do_not_serialize_each_other() {
        /// 拨号在 gate 放行前挂住（人工 widen A 的在建窗口）。
        struct GatedFactory {
            inner: DialingWorkerFactory,
            creates: Arc<AtomicUsize>,
            gate: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl ClientWorkerFactory for GatedFactory {
            async fn create(&self) -> Arc<ClientWorker> {
                self.creates.fetch_add(1, Ordering::SeqCst);
                // notify_one 存许可：等待者未及注册也不丢唤醒。
                self.gate.notified().await;
                self.inner.create().await
            }
        }

        let strategy = ClientStrategy::default();
        let a_creates = Arc::new(AtomicUsize::new(0));
        let a_gate = Arc::new(tokio::sync::Notify::new());
        let picker_a = Arc::new(IncrementalWorkerPicker::new(Arc::new(GatedFactory {
            inner: DialingWorkerFactory::new(Arc::new(HangingUnderlying), strategy.clone()),
            creates: Arc::clone(&a_creates),
            gate: Arc::clone(&a_gate),
        })));

        let b_creates = Arc::new(AtomicUsize::new(0));
        let picker_b = Arc::new(IncrementalWorkerPicker::new(Arc::new(CountingFactory {
            inner: DialingWorkerFactory::new(Arc::new(HangingUnderlying), strategy.clone()),
            creates: Arc::clone(&b_creates),
        })));

        // A：4 并发子流，首个滞留在 A 的在建拨号窗口内、其余排队。
        let mut a_handles = Vec::new();
        for _ in 0..4 {
            let picker = Arc::clone(&picker_a);
            #[allow(clippy::disallowed_methods, reason = "测试：并发子流任务")]
            a_handles.push(tokio::spawn(async move { picker.pick_internal().await }));
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while a_creates.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("A dial must start");

        // B：4 并发子流在 A 拨号仍挂住时全部完成（互不串的直接证据）。
        let mut b_handles = Vec::new();
        for _ in 0..4 {
            let picker = Arc::clone(&picker_b);
            #[allow(clippy::disallowed_methods, reason = "测试：并发子流任务")]
            b_handles.push(tokio::spawn(async move { picker.pick_internal().await }));
        }
        let b_results = tokio::time::timeout(Duration::from_secs(2), async move {
            let mut out = Vec::new();
            for h in b_handles {
                out.push(h.await.expect("B pick task").expect("B worker"));
            }
            out
        })
        .await
        .expect("B subflows must complete while A dial is in flight");
        assert!(b_results.iter().all(|w| !w.is_closed()));
        assert_eq!(b_creates.load(Ordering::SeqCst), 1, "B stays single-flight");
        assert_eq!(a_creates.load(Ordering::SeqCst), 1, "A has exactly one in-flight dial");

        // 放行 A：等待者醒来复扫复用，4 个 pick 全部成功且不再拨号。
        a_gate.notify_one();
        let a_results = tokio::time::timeout(Duration::from_secs(2), async move {
            let mut out = Vec::new();
            for h in a_handles {
                out.push(h.await.expect("A pick task").expect("A worker"));
            }
            out
        })
        .await
        .expect("A waiters must wake after the dial completes");
        assert!(a_results.iter().all(|w| !w.is_closed()));
        assert_eq!(a_creates.load(Ordering::SeqCst), 1, "A stays single-flight after wake");
        assert_eq!(picker_a.wasted_dial_count(), 0, "no guess-close on plain first wave");
    }

    /// R1 契约③：拨号失败 → 槽位 RAII 释放（清 pending）、队首等待者接管重试
    /// 成功、等待者不死等；失败 carrier 关闭态返回给拨号者自身调用方（A0 既有
    /// 语义，消费方重试环处理）、不入复用面（find_available 跳过 closed，
    /// miss 扫 retain 扫除）——无泄漏。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dial_failure_wakes_waiters_and_clears_pending() {
        /// 首次 create 失败替身：worker 建立即关闭（carrier 断开同型）。
        struct FailOnceFactory {
            inner: DialingWorkerFactory,
            creates: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl ClientWorkerFactory for FailOnceFactory {
            async fn create(&self) -> Arc<ClientWorker> {
                let n = self.creates.fetch_add(1, Ordering::SeqCst);
                let worker = self.inner.create().await;
                if n == 0 {
                    worker.close();
                }
                worker
            }
        }

        let creates = Arc::new(AtomicUsize::new(0));
        let factory = Arc::new(FailOnceFactory {
            inner: DialingWorkerFactory::new(
                Arc::new(HangingUnderlying),
                ClientStrategy::default(),
            ),
            creates: Arc::clone(&creates),
        });
        let picker = Arc::new(IncrementalWorkerPicker::new(factory));

        const K: usize = 4;
        let mut handles = Vec::new();
        for _ in 0..K {
            let picker = Arc::clone(&picker);
            #[allow(clippy::disallowed_methods, reason = "测试：并发子流任务")]
            handles.push(tokio::spawn(async move { picker.pick_internal().await }));
        }
        let results = tokio::time::timeout(Duration::from_secs(2), async move {
            let mut out = Vec::new();
            for h in handles {
                out.push(h.await.expect("pick task").expect("worker picked"));
            }
            out
        })
        .await
        .expect("waiters must not hang on a failed dial");

        assert_eq!(creates.load(Ordering::SeqCst), 2, "failed dial + one takeover retry");
        assert_eq!(picker.wasted_dial_count(), 0, "failed carrier is returned, not guess-closed");
        let usable = results.iter().filter(|w| !w.is_closed()).count();
        assert_eq!(usable, K - 1, "only the failing dialer sees the closed carrier");
        assert_eq!(picker.worker_count().await, 1, "closed carrier must not linger in the list");

        // pending 已清：后续 pick 复用接管者建好的 worker，不再触发拨号。
        let again = picker.pick_internal().await.expect("worker available");
        assert!(!again.is_closed(), "follow-up pick must land on the takeover worker");
        assert_eq!(creates.load(Ordering::SeqCst), 2, "follow-up pick must reuse, not dial");
    }

    #[test]
    fn test_client_error_display() {
        assert_eq!(format!("{}", ClientError::MuxDisabled), "mux is not enabled");
        assert_eq!(format!("{}", ClientError::NoAvailableWorker), "no available worker");
    }

    #[test]
    fn test_link_struct() {
        // Link 结构体的字段类型编译验证
        fn _assert_link_send(reader: Box<dyn Reader>, writer: Box<dyn Writer>) -> Link {
            Link { reader, writer }
        }
    }

    /// bd n6jqu F5：Packet 方向的 >8 KiB 数据帧必须被读侧接受。
    ///
    /// 反锚点：读侧缓冲定长 8 KiB 时 `read_frame` 在「read 32768 exceeds buffer
    /// capacity」处失败 ⇒ 整条 carrier 被 Err 拆除（会话输出泵的 32/64 KiB 读块
    /// 正好走 Packet 帧）。同时锁住写侧形态：Go `writer.go` SplitFirst ⇒ 单 Buffer
    /// 单帧，不做写侧切分（切分会让对端把一个 UDP 报文当成多个）。
    #[tokio::test]
    async fn read_frame_accepts_packet_payload_over_read_buffer_size() {
        const BIG: usize = 32 * 1024;
        let (rd, wr) = pipe::new();
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("udp.internal"),
            xray_common::net::port::Port::new(53),
            Network::UDP,
        );
        let mut mw = MuxWriter::new(7, dest, Box::new(wr), TransferType::Packet, None);
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(vec![0x5A; BIG]));
        mw.write(mb).await.expect("packet frame write");
        mw.close().await.expect("close");

        let mut reader = BufferedReader::new(Box::new(rd));
        let (meta, payload) = read_frame(&mut reader).await.expect("read 32 KiB packet frame");
        assert_eq!(meta.session_id(), 7);
        assert!(meta.has_data());
        assert_eq!(payload.len(), BIG, "32 KiB payload must arrive intact");
        assert!(payload.to_vec().iter().all(|&b| b == 0x5A), "payload corrupted");
        let (end, _) = read_frame(&mut reader).await.expect("End frame");
        assert!(!end.has_data(), "第二个帧只能是 End（无数据 ⇒ 写侧未切分）");
    }

    // ========== E2E：双并发会话 × 单 carrier ==========

    /// 单条 echo 会话：写 payload → 读回显 → 半关闭 → 等 dispatch 返回。
    async fn run_echo_session(
        worker: &Arc<ClientWorker>,
        dest: &Destination,
        payload: &[u8],
    ) -> Vec<u8> {
        let (req_rd, req_wr) = pipe::new();
        let (resp_rd, resp_wr) = pipe::new();
        let link = Link { reader: Box::new(req_rd), writer: Box::new(resp_wr) };
        let w = Arc::clone(worker);
        let dest = dest.clone();
        #[allow(clippy::disallowed_methods, reason = "测试：dispatch 任务句柄")]
        let handle = tokio::spawn(async move { w.dispatch(&dest, link).await });

        let mut req_wr = req_wr;
        let mut resp_rd = resp_rd;
        req_wr
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(payload.to_vec())))
            .await
            .expect("write request");

        // 会话存活期间收响应（全双工时序），读完再半关闭
        let mut got = Vec::with_capacity(payload.len());
        while got.len() < payload.len() {
            let mb = resp_rd.read_multi_buffer().await.expect("read echo");
            assert!(!mb.is_empty(), "unexpected EOF before echo complete");
            got.extend_from_slice(&mb.to_vec());
        }

        // 客户端半关闭 → fetch_input 发 End 帧 → session 关闭 → dispatch 返回
        let _ = req_wr.close();
        assert!(
            matches!(handle.await.expect("dispatch task join"), DispatchOutcome::Accepted { .. }),
            "worker.dispatch should accept the session"
        );
        got
    }

    /// E2E：mux client 双并发 TCP 会话 ↔ ServerWorker echo。
    ///
    /// 拓扑：DialingWorkerFactory(underlying=CarrierHandler) 建单条 carrier
    /// （内存管道）→ ServerWorker.process_frame 解帧 → EchoDispatcher 回显。
    /// 断言：两会话独立 roundtrip + 单 carrier 承载双会话
    /// （server session_manager.count == 2）。
    #[tokio::test]
    async fn e2e_two_concurrent_sessions_over_single_carrier() {
        use crate::worker::{DispatchError, Dispatcher, ServerWorker};

        // ---- 服务端子会话目标：echo ----
        struct EchoDispatcher;
        #[async_trait::async_trait]
        impl Dispatcher for EchoDispatcher {
            async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
                let (r_up, w_up) = pipe::new();
                let (r_down, w_down) = pipe::new();
                #[allow(clippy::disallowed_methods, reason = "测试：EchoDispatcher 回显泵")]
                tokio::spawn(async move {
                    let mut r = r_up;
                    let mut w = w_down;
                    while let Ok(mb) = r.read_multi_buffer().await {
                        if mb.is_empty() {
                            break;
                        }
                        if w.write_multi_buffer(mb).await.is_err() {
                            break;
                        }
                    }
                    let _ = w.close();
                });
                Ok(Link { reader: Box::new(r_down), writer: Box::new(w_up) })
            }
        }

        // ---- carrier：把底层 dispatch 的 carrier link 喂给 ServerWorker ----
        struct CarrierHandler {
            server: Arc<ServerWorker>,
        }
        impl std::fmt::Debug for CarrierHandler {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("CarrierHandler").finish()
            }
        }
        impl xray_app_dispatcher::DispatchHandler for CarrierHandler {
            fn tag(&self) -> &str {
                "e2e-carrier"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                let server = Arc::clone(&self.server);
                Box::pin(async move {
                    let mut reader = BufferedReader::new(link.reader);
                    let writer: Arc<Mutex<Option<Box<dyn Writer>>>> =
                        Arc::new(Mutex::new(Some(link.writer)));
                    let monitor_h = server.spawn_monitor(Arc::clone(&writer));
                    while matches!(server.process_frame(&mut reader, &writer).await, Ok(true)) {}
                    server.close();
                    monitor_h.abort();
                })
            }
        }

        let server = Arc::new(ServerWorker::new(Arc::new(EchoDispatcher)));
        let underlying: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(CarrierHandler { server: Arc::clone(&server) });

        // ---- 客户端：factory → picker → worker（单 carrier）----
        let factory = Arc::new(DialingWorkerFactory::new(underlying, ClientStrategy::default()));
        let picker = IncrementalWorkerPicker::new(factory);
        let worker = picker.pick_internal().await.expect("worker created");

        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("echo.internal"),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );

        let (echo1, echo2) = tokio::join!(
            run_echo_session(&worker, &dest, b"ping-one"),
            run_echo_session(&worker, &dest, b"ping-two"),
        );
        assert_eq!(echo1, b"ping-one".to_vec());
        assert_eq!(echo2, b"ping-two".to_vec());

        assert_eq!(
            server.session_manager().count(),
            2,
            "two sessions multiplexed over one carrier"
        );
    }

    /// E2E：服务端先说协议（SSH/FTP/SMTP）。客户端无首包时 fetch_input
    /// 100ms 超时发空 New 帧触发服务端 dispatch（Go `writeFirstPayload`，
    /// client.go:246-257）；服务端 banner 经 pump 回流到客户端。
    /// 旧实现省略首包试探：无首包 session 永不注册到对端 → 双向挂死。
    #[tokio::test]
    async fn e2e_empty_new_probe_dispatches_server_speaks_first() {
        use crate::worker::{DispatchError as SrvDispatchError, Dispatcher, ServerWorker};

        // 捕获 dispatch 的服务端：立即向"上游→客户端"方向写 banner
        struct BannerDispatcher {
            tx: tokio::sync::mpsc::UnboundedSender<Destination>,
        }
        #[async_trait::async_trait]
        impl Dispatcher for BannerDispatcher {
            async fn dispatch(&self, dest: Destination) -> Result<Link, SrvDispatchError> {
                let _ = self.tx.send(dest.clone());
                let (r_down, w_down) = pipe::new();
                let (_up_r, up_w) = pipe::new();
                let mut w = w_down;
                w.write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(
                    b"SSH-2.0-XRAY\r\n".to_vec(),
                )))
                .await
                .expect("write banner");
                let _ = w.close();
                Ok(Link { reader: Box::new(r_down), writer: Box::new(up_w) })
            }
        }

        let (c_read, s_write) = pipe::new(); // server → client
        let (s_read, c_write) = pipe::new(); // client → server
        let client = ClientWorker::new(
            Link { reader: Box::new(c_read), writer: Box::new(c_write) },
            ClientStrategy::default(),
        );

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let server = Arc::new(ServerWorker::new(Arc::new(BannerDispatcher { tx })));
        let mut reader = BufferedReader::new(Box::new(s_read));
        let link_writer: Arc<Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(Mutex::new(Some(Box::new(s_write))));
        let monitor_h = server.spawn_monitor(Arc::clone(&link_writer));
        let frame_server = Arc::clone(&server);
        #[allow(clippy::disallowed_methods, reason = "测试：帧服务处理泵")]
        tokio::spawn(async move {
            while let Ok(true) = frame_server.process_frame(&mut reader, &link_writer).await {}
            frame_server.close();
            monitor_h.abort();
        });

        // 客户端 dispatch：reader 有写端但永不写数据 → 首包试探超时发空 New
        let (req_rd, req_wr) = pipe::new();
        let (resp_rd, resp_wr) = pipe::new();
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("ssh.internal"),
            xray_common::net::port::Port::new(22),
            Network::TCP,
        );
        let w = Arc::clone(&client);
        let d = dest.clone();
        #[allow(clippy::disallowed_methods, reason = "测试：dispatch 任务句柄")]
        let dispatch_task = tokio::spawn(async move {
            w.dispatch(&d, Link { reader: Box::new(req_rd), writer: Box::new(resp_wr) }).await
        });

        // 核心断言：客户端零 payload，服务端仍收到 New 并 dispatch
        let captured = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("server must dispatch on empty New probe")
            .expect("channel open");
        assert_eq!(captured.address().as_domain(), Some("ssh.internal"));

        // 服务端先说的 banner 回流到客户端 resp 读端
        let mut resp = resp_rd;
        let mb = tokio::time::timeout(std::time::Duration::from_secs(2), resp.read_multi_buffer())
            .await
            .expect("banner within timeout")
            .expect("read ok");
        assert_eq!(mb.to_vec(), b"SSH-2.0-XRAY\r\n");

        // 收尾：关写端 → End → dispatch 返回
        let _ = req_wr.close();
        assert!(
            matches!(dispatch_task.await.expect("join"), DispatchOutcome::Accepted { .. }),
            "dispatch accepted"
        );
    }

    /// E2E 回归（bd txhn 残留）：carrier 读侧死亡必须级联终止全部会话的
    /// app 下行——Go `Session.Close` 的 `common.Close(s.output)` 语义：pipe
    /// close → 读端 EOF。旧实现只 flush 不关，dispatcher 下行 bridge 永久
    /// 悬挂：carrier 死后 app 连接冻结（VPS 形态：8 流 87s 零字节、无
    /// ERROR、无重建）。
    #[tokio::test]
    async fn carrier_death_cascades_app_downlink_eof() {
        // carrier 双向管道：downlink 读端由 worker 持有，测试持写端（close
        // 即注入载体 EOF）；uplink 读端持有不读——End 帧滞留 pipe 而非写
        // 失败提前关会话，保证会话存活到死亡注入时刻。
        let (down_rd, down_wr) = pipe::new();
        let (up_rd, up_wr) = pipe::new();
        let worker = ClientWorker::new(
            Link { reader: Box::new(down_rd), writer: Box::new(up_wr) },
            ClientStrategy::default(),
        );
        let _keep_uplink_reader = up_rd;

        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("echo.internal"),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );

        // 两个活跃会话。dispatch 在会话关闭前不返回（client.rs
        // dispatch_with_source 尾部 wait_done）→ handle 完成即级联生效。
        let mut dispatches = Vec::new();
        let mut downlinks = Vec::new();
        for _ in 0..2 {
            let (up_r, mut up_w) = pipe::new();
            let (dn_r, dn_w) = pipe::new();
            let link = Link { reader: Box::new(up_r), writer: Box::new(dn_w) };
            let w = Arc::clone(&worker);
            let d = dest.clone();
            #[allow(clippy::disallowed_methods, reason = "测试：并发 dispatch 任务")]
            dispatches.push(tokio::spawn(async move { w.dispatch(&d, link).await }));
            up_w.write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(vec![b'x'; 64])))
                .await
                .expect("write first payload");
            downlinks.push(dn_r);
        }

        // 无限缓冲 pipe 的写不 yield：让出调度直到两个 dispatch 注册完会话
        // （注册发生在 dispatch 内 wait_done 停靠之前）。
        for _ in 0..100 {
            if worker.session_manager().active_count() == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }

        assert_eq!(
            worker.session_manager().active_count(),
            2,
            "both sessions active before carrier death"
        );

        // 注入载体死亡：carrier downlink 写端 close → fetch_output 读到 EOF
        let _ = down_wr.close();

        // 全部会话必须有界时间内显式终止（非静默冻结）
        for h in dispatches {
            let accepted = tokio::time::timeout(Duration::from_secs(5), h)
                .await
                .expect("dispatch must terminate after carrier death")
                .expect("dispatch task join");
            assert!(
                matches!(accepted, DispatchOutcome::Accepted { .. }),
                "session was accepted before carrier death"
            );
        }
        // app 下行必须见到 EOF（旧实现：此读永久悬挂 = VPS 87s 冻结形态）
        for mut dn in downlinks {
            let eof = tokio::time::timeout(Duration::from_secs(5), dn.read_multi_buffer())
                .await
                .expect("app downlink must observe EOF within timeout, not hang");
            assert!(eof.is_err(), "downlink read must error (EOF): {:?}", eof);
        }
        assert!(worker.is_closed(), "worker closed after carrier death");
        assert_eq!(worker.session_manager().active_count(), 0, "no leaked sessions");
    }

    /// 验收：首包前 EOF → End 帧 option=0x02（Go fetchInput client.go:276-279
    /// 的 hasError 传播）。旧实现 Abort 路径漏 set_error，End 帧 option=0x00，
    /// 线级异常信号丢失。
    #[tokio::test]
    async fn fetch_input_first_packet_eof_sends_end_with_error_option() {
        use crate::session::{ClientStrategy, SessionManager};

        let (mut carrier_r, carrier_w) = pipe::new();
        let link_writer: Arc<Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(Mutex::new(Some(Box::new(carrier_w))));
        // session input：写端显式 close → 读端 Err(Eof)（首包读之前 EOF）。
        // pipe 仅在显式 close() 时置 Closed，裸 drop 不会唤醒读端
        let (input_r, input_w) = pipe::new();
        let _ = input_w.close();

        let manager = SessionManager::new();
        let session = manager.allocate(&ClientStrategy::default()).await.expect("allocate");
        session
            .set_input(BufferedReader::new(Box::new(input_r)))
            .await
            .ok()
            .expect("fresh session is never closed");

        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("eof.internal".to_string()),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );
        ClientWorker::fetch_input(
            Arc::clone(&session),
            dest,
            Arc::clone(&link_writer),
            Arc::new(LaneGate::default()),
            None,
            None,
        )
        .await;

        // 对拍 End 帧原始字节：len(2B)=4 + id(2B) + status=0x03 + option=0x02
        let mb =
            tokio::time::timeout(std::time::Duration::from_secs(2), carrier_r.read_multi_buffer())
                .await
                .expect("End frame within timeout")
                .expect("read ok");
        let bytes = mb.to_vec();
        assert_eq!(bytes.len(), 6, "End 帧仅元数据：{:02X?}", bytes);
        assert_eq!(&bytes[0..2], &[0x00, 0x04], "meta 长度 4");
        assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]), session.id());
        assert_eq!(bytes[4], 0x03, "status End");
        assert_eq!(bytes[5], 0x02, "option 必须是 0x02（OptionError）");
    }

    /// GH #122：pipe 读端（dispatcher 内部桥）的 dispatch 必须立即返回——
    /// Go client.go:316-322 只对非 pipe 读端等会话结束。
    #[tokio::test]
    async fn dispatch_returns_immediately_for_pipe_reader() {
        let worker = loop_worker(ClientStrategy::default());
        let (req_rd, _req_wr) = pipe::new();
        let (resp_rd, resp_wr) = pipe::new();
        let _keep_resp = resp_rd;
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("pipe.internal"),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );
        // pipe 读端永不写数据、也不 EOF：修复前 dispatch 挂到会话结束。
        let accepted = tokio::time::timeout(
            Duration::from_secs(1),
            worker.dispatch(&dest, Link { reader: Box::new(req_rd), writer: Box::new(resp_wr) }),
        )
        .await
        .expect("pipe-backed dispatch must return without waiting for the session");
        assert!(matches!(accepted, DispatchOutcome::Accepted { .. }));
        assert_eq!(
            worker.session_manager().active_count(),
            1,
            "session is handed off asynchronously and stays active"
        );

        // 收尾：关 worker → 上行泵经 done 退出 → 会话摘除（无泄漏）。
        worker.close();
        for _ in 0..200 {
            if worker.session_manager().active_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(worker.session_manager().active_count(), 0, "input pump exits on worker close");
    }

    /// GH #122：非 pipe 读端保持改动前语义——dispatch 等会话结束才返回。
    #[tokio::test]
    async fn dispatch_waits_for_session_completion_for_non_pipe_reader() {
        /// 真实连接形态的阻塞读端（非 pipe）：读永不就绪。
        struct BlockingReader;
        impl Reader for BlockingReader {
            fn read_multi_buffer(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>>
            {
                Box::pin(std::future::pending())
            }
        }

        let worker = loop_worker(ClientStrategy::default());
        let (resp_rd, resp_wr) = pipe::new();
        let _keep_resp = resp_rd;
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("conn.internal"),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );
        let w = Arc::clone(&worker);
        let d = dest.clone();
        #[allow(clippy::disallowed_methods, reason = "测试：dispatch 任务句柄")]
        let handle = tokio::spawn(async move {
            w.dispatch(&d, Link { reader: Box::new(BlockingReader), writer: Box::new(resp_wr) })
                .await
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!handle.is_finished(), "non-pipe dispatch must wait for session completion");

        // 关会话管理器 → done 触发 → dispatch 返回接受。
        worker.session_manager().close().await;
        let accepted = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("dispatch returns once the session closes")
            .expect("dispatch task join");
        assert!(matches!(accepted, DispatchOutcome::Accepted { .. }));
    }

    /// GH #69：carrier 写背压期间 input 锁必须已释放——`Session::close` 不得
    /// 排在无关的阻塞写之后。
    #[tokio::test]
    async fn session_close_not_blocked_by_pending_carrier_write() {
        /// 首次写（首包 New 帧）立即完成并通知；之后挂起直到测试放行：
        /// 背压必须落在**循环内**的写（首包路径不持 input 锁）。
        struct GateWriter {
            first_done: Arc<tokio::sync::Notify>,
            started: Arc<tokio::sync::Notify>,
            permits: Arc<tokio::sync::Semaphore>,
            writes: std::sync::atomic::AtomicU32,
        }
        impl Writer for GateWriter {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                let first = self.writes.fetch_add(1, Ordering::SeqCst) == 0;
                let first_done = Arc::clone(&self.first_done);
                let started = Arc::clone(&self.started);
                let permits = Arc::clone(&self.permits);
                Box::pin(async move {
                    if first {
                        first_done.notify_one();
                        return Ok(());
                    }
                    started.notify_one();
                    let _permit = permits.acquire().await.expect("semaphore never closed");
                    Ok(())
                })
            }
        }

        let manager = SessionManager::new();
        let session = manager.allocate(&ClientStrategy::default()).await.expect("allocate");
        let (input_r, mut input_w) = pipe::new();
        session
            .set_input(BufferedReader::new(Box::new(input_r)))
            .await
            .ok()
            .expect("fresh session is never closed");
        // 首包走 writeFirstPayload 分支（不持 input 锁）；循环写的 payload 等
        // 首包写完再注入，避免两次读被 pipe 合并成一次写。
        input_w
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(b"x".to_vec())))
            .await
            .expect("queue first payload");

        let first_done = Arc::new(tokio::sync::Notify::new());
        let started = Arc::new(tokio::sync::Notify::new());
        let permits = Arc::new(tokio::sync::Semaphore::new(0));
        let link_writer: Arc<Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(Mutex::new(Some(Box::new(GateWriter {
                first_done: Arc::clone(&first_done),
                started: Arc::clone(&started),
                permits: Arc::clone(&permits),
                writes: std::sync::atomic::AtomicU32::new(0),
            }))));
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("backpressure.internal"),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );
        #[allow(clippy::disallowed_methods, reason = "测试：上行泵任务句柄")]
        let pump = tokio::spawn(ClientWorker::fetch_input(
            Arc::clone(&session),
            dest,
            link_writer,
            Arc::new(LaneGate::default()),
            None,
            None,
        ));
        tokio::time::timeout(Duration::from_secs(2), first_done.notified())
            .await
            .expect("fetch_input must write the first payload");
        input_w
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(b"y".to_vec())))
            .await
            .expect("queue loop payload");
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("fetch_input must reach the loop carrier write");

        let closed = tokio::time::timeout(Duration::from_secs(2), session.close())
            .await
            .expect("session close must not wait for a blocked carrier write (GH #69)");
        assert!(closed);

        // 放行当前写 + 随后的 End 帧写，阻塞泵必须干净退出。
        permits.add_permits(2);
        tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("input pump exits after the carrier write is released")
            .expect("pump task join");
    }

    // ========== bd 4uuo：is_full 活跃数语义 + MaxConnection 滚动退役 ==========

    /// 挂住的底层 handler：dispatch 阻塞在 carrier 读端直到中断，
    /// 保证 worker 存活可复用（Nop 会立即断开 carrier）。
    #[derive(Debug)]
    struct HangingUnderlying;
    impl xray_app_dispatcher::DispatchHandler for HangingUnderlying {
        fn tag(&self) -> &str {
            "hanging"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: xray_transport::link::Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Box::pin(async move {
                let mut reader = BufferedReader::new(link.reader);
                loop {
                    match reader.read_multi_buffer().await {
                        Ok(mb) if !mb.is_empty() => continue,
                        _ => break,
                    }
                }
            })
        }
    }

    /// 包装工厂：统计 create 次数（carrier 建立数）。
    struct CountingFactory {
        inner: DialingWorkerFactory,
        creates: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl ClientWorkerFactory for CountingFactory {
        async fn create(&self) -> Arc<ClientWorker> {
            self.creates.fetch_add(1, Ordering::Relaxed);
            self.inner.create().await
        }
    }

    /// 验收（bd 4uuo）：is_full 用活跃会话数（Go sm.Size()，client.go:298-312）。
    /// 累计 8 次 allocate+close 后 worker 必须仍可复用；活跃满 8 才算满。
    /// 旧实现错用累计 count：8 个累计会话后 is_full 恒真，复用退化为
    /// 逐连接拨号（每连接新 TCP+TLS 握手）。
    #[tokio::test]
    async fn is_full_uses_active_sessions_not_cumulative_count() {
        let strategy = ClientStrategy { max_concurrency: 8, max_connection: 0 };
        let worker = loop_worker(strategy.clone());
        for _ in 0..8 {
            let s = worker
                .session_manager()
                .allocate(&strategy)
                .await
                .expect("allocate below max_concurrency");
            s.close().await;
        }
        assert_eq!(worker.session_count(), 8, "cumulative count keeps growing");
        assert_eq!(worker.session_manager().active_count(), 0, "all closed");
        assert!(
            !worker.is_full(),
            "8 allocate+close → active=0 → worker must stay reusable (bd 4uuo)"
        );
        let mut live = Vec::new();
        for _ in 0..8 {
            live.push(worker.session_manager().allocate(&strategy).await.expect("active slot"));
        }
        assert!(worker.is_full(), "8 active sessions → full");
    }

    /// 验收（bd 4uuo）：12 条短连接（allocate+close 交替）应全程复用单条
    /// carrier（create 计数恒 1）。旧实现累计 8 后 is_full → 每次新建 carrier。
    #[tokio::test]
    async fn twelve_short_lived_sessions_reuse_single_carrier() {
        let strategy = ClientStrategy { max_concurrency: 8, max_connection: 0 };
        let creates = Arc::new(AtomicUsize::new(0));
        let factory = Arc::new(CountingFactory {
            inner: DialingWorkerFactory::new(Arc::new(HangingUnderlying), strategy.clone()),
            creates: Arc::clone(&creates),
        });
        let picker = IncrementalWorkerPicker::new(factory);
        for _ in 0..12 {
            let worker = picker.pick_internal().await.expect("worker available");
            let s = worker.session_manager().allocate(&strategy).await.expect("slot");
            s.close().await;
        }
        assert_eq!(
            creates.load(Ordering::Relaxed),
            1,
            "12 short-lived sessions must reuse one carrier (bd 4uuo)"
        );
    }

    /// GH #140：carrier 写永久 pending 时 `ClientWorker::close` 必须带外中止
    /// writer、释放泵与底层 link（不等待槽锁；泵退出后会话/读者被回收）。
    #[tokio::test]
    async fn worker_close_aborts_blocked_carrier_write_and_pump_exits() {
        use std::sync::atomic::AtomicBool;

        use xray_buf::io::Reader;

        struct PendingCarrier {
            started: Arc<AtomicBool>,
            dropped: Arc<AtomicBool>,
        }

        impl Writer for PendingCarrier {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                self.started.store(true, Ordering::SeqCst);
                Box::pin(std::future::pending())
            }
        }

        impl Drop for PendingCarrier {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        struct DropProbeReader {
            inner: pipe::Reader,
            dropped: Arc<AtomicBool>,
        }

        impl Reader for DropProbeReader {
            fn read_multi_buffer(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>>
            {
                Reader::read_multi_buffer(&mut self.inner)
            }

            fn poll_read_multi_buffer(
                &mut self,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<xray_buf::io::Result<MultiBuffer>> {
                Reader::poll_read_multi_buffer(&mut self.inner, cx)
            }

            fn close(&mut self) {
                Reader::close(&mut self.inner);
            }

            fn interrupt(&self) {
                Reader::interrupt(&self.inner);
            }

            fn is_pipe_reader(&self) -> bool {
                Reader::is_pipe_reader(&self.inner)
            }
        }

        impl Drop for DropProbeReader {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        let write_started = Arc::new(AtomicBool::new(false));
        let writer_dropped = Arc::new(AtomicBool::new(false));
        let carrier_reader_dropped = Arc::new(AtomicBool::new(false));
        let input_reader_dropped = Arc::new(AtomicBool::new(false));

        let (carrier_r, _carrier_w) = pipe::new();
        let worker = ClientWorker::new(
            Link {
                reader: Box::new(DropProbeReader {
                    inner: carrier_r,
                    dropped: Arc::clone(&carrier_reader_dropped),
                }),
                writer: Box::new(PendingCarrier {
                    started: Arc::clone(&write_started),
                    dropped: Arc::clone(&writer_dropped),
                }),
            },
            ClientStrategy::default(),
        );

        let (input_r, mut input_w) = pipe::new();
        let (resp_r, resp_w) = pipe::new();
        drop(resp_r);
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("stall.internal".to_string()),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );
        let outcome = worker
            .dispatch(
                &dest,
                Link {
                    reader: Box::new(DropProbeReader {
                        inner: input_r,
                        dropped: Arc::clone(&input_reader_dropped),
                    }),
                    writer: Box::new(resp_w),
                },
            )
            .await;
        assert!(
            matches!(outcome, DispatchOutcome::Accepted { .. }),
            "pipe-backed dispatch must accept immediately, got {outcome:?}"
        );
        input_w
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(b"hello".to_vec())))
            .await
            .expect("feed session payload");

        tokio::time::timeout(Duration::from_secs(2), async {
            while !(write_started.load(Ordering::SeqCst) && worker.lanes.stats().in_flight) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("input pump must reach the pending carrier write");

        worker.close();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !(writer_dropped.load(Ordering::SeqCst)
                && input_reader_dropped.load(Ordering::SeqCst)
                && carrier_reader_dropped.load(Ordering::SeqCst))
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("worker close must abort pending carrier write and let input/output pumps exit");
        assert!(worker.lanes.stats().aborted);
        assert_eq!(worker.session_manager().active_count(), 0);
    }

    /// GH #140：客户端上行泵的 End 帧写失败必须保留为终止原因，不得
    /// `let _ = writer.close().await` 静默忽略。
    #[tokio::test]
    async fn client_end_write_failure_is_retained_as_terminal_error() {
        struct EofReader;

        impl xray_buf::io::Reader for EofReader {
            fn read_multi_buffer(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>>
            {
                Box::pin(async { Err(xray_buf::io::Error::Eof) })
            }
        }

        struct EndFailWriter;

        impl Writer for EndFailWriter {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                Box::pin(async { Err(xray_buf::io::Error::WriteError("end boom".to_string())) })
            }
        }

        let manager = SessionManager::new();
        let session = manager.allocate(&ClientStrategy::default()).await.expect("allocate");
        session
            .set_input(BufferedReader::new(Box::new(EofReader)))
            .await
            .ok()
            .expect("fresh session");
        let slot: Arc<Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(Mutex::new(Some(Box::new(EndFailWriter))));
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain("end-fail.internal".to_string()),
            xray_common::net::port::Port::new(80),
            Network::TCP,
        );
        ClientWorker::fetch_input(
            Arc::clone(&session),
            dest,
            slot,
            Arc::new(LaneGate::default()),
            None,
            None,
        )
        .await;
        match session.failure() {
            Some(SessionFailure::EndWrite(msg)) => {
                assert!(msg.contains("end boom"), "End write failure must retain cause, got {msg}");
            },
            other => panic!("expected EndWrite terminal cause, got {other:?}"),
        }
    }

    /// GH #140：客户端 Keep 写下游失败 = 会话局部终结失败（记录原因），
    /// 返回 false 不让整条 carrier 退出。
    #[tokio::test]
    async fn client_keep_destination_write_failure_is_session_local_and_recorded() {
        struct FailingDestination;

        impl Writer for FailingDestination {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                Box::pin(async {
                    Err(xray_buf::io::Error::WriteError("client downstream boom".to_string()))
                })
            }
        }

        let worker = loop_worker(ClientStrategy::default());
        let session = worker
            .session_manager()
            .allocate(&ClientStrategy::default())
            .await
            .expect("allocate session");
        let sid = session.id();
        let mut output = BufferedWriter::new(Box::new(FailingDestination));
        output.set_buffered(false).await.expect("disable buffering");
        session.set_output(output).await.ok().expect("fresh session");

        let meta = FrameMetadata::keep_with_udp_target(
            sid,
            Destination::new(
                xray_common::net::address::Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                xray_common::net::port::Port::new(53),
                Network::UDP,
            ),
        );
        let fatal = worker
            .handle_status_keep(
                &meta,
                MultiBuffer::from_buffer(Buffer::from_vec(b"payload".to_vec())),
            )
            .await;
        assert!(!fatal, "session-local destination failure must not tear down carrier");
        assert!(session.is_closed());
        match session.failure() {
            Some(SessionFailure::DestinationWrite(msg)) => {
                assert!(msg.contains("client downstream boom"), "got {msg}");
            },
            other => panic!("expected DestinationWrite terminal cause, got {other:?}"),
        }
        worker.close();
    }
}
