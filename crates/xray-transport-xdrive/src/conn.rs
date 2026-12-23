//! `Conn`——xdrive 连接抽象：WAL 分段路（`walWriter`/`walReader`）或环槽路
//! （`slotWriter`/`slotReader`，B5）。对应 Go `conn.go`（`newConn`/`newSlotConn`）。
//!
//! 与 Go `net.Conn` 的接口差：Rust `Connection` trait 无 SetDeadline 族——
//! deadline 语义按 Go `pipeDeadline` 在本型内部实现，并经固有方法
//! [`Conn::set_deadline`]/[`Conn::set_read_deadline`]/[`Conn::set_write_deadline`]
//! 暴露；`Connection` trait 调用面无法传 deadline，属精确登记的接口差距。
//!
//! 关闭序（Go `Close`）：关 `closing` 闸 + 停 deadline → writer 冲净 + 结尾标记 →
//! 等收净 → 取消任务 → storage 收尾；`slotStallTimeout` 无进展看门狗到点返回
//! `TimedOut` 并让关闭序在托管口后台继续（Go `Close` 看门狗同口径）。
//! `poll_shutdown` 驱动完整序；裸 `Drop` 兜底续跑同一 future（compat 托管口）。
//! 关闭序恰一次（Go `closeOnce`）：future 单一 owner（下方 `ShutdownState`）。

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Instant,
};

use skeleton_infra::fx::{AdmissionError, CancelSource, CancelToken, cancel_pair};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_frame::scope::ComponentScope;
use xray_transport::connection::Connection;

use crate::{
    LOG,
    params::Params,
    slots::{SLOT_STALL_TIMEOUT, SlotTable, SlotWriter, new_slot_reader, new_slot_writer},
    storage::{SlotStore, Storage},
    wal::{WalReader, WalWriter},
};

/// 每会话任务面（Go `context.WithCancel` 的 Rust 对应）：`ComponentScope`
/// 托管账本 + 显式取消对。连接/监听器共用同一形态（§3.5.6 ①类）。
#[derive(Clone)]
pub(crate) struct SessionTasks {
    pub(crate) scope: ComponentScope,
    pub(crate) cancel: Arc<CancelSource>,
    pub(crate) token: CancelToken,
}

impl SessionTasks {
    /// 协作取消（不关闸/不 abort）：通知 token 持有方自行退出——关闭序
    /// （writer 冲净/结尾标记）与读侧收尾投递仍需任务活着完成时使用；
    /// `close()`（取消 + 关闸 abort）只用于真正的终止点。
    pub(crate) fn cancel_pending(&self) {
        self.cancel.cancel();
    }

    pub(crate) fn new(label: &str) -> Self {
        let (cancel, token) = cancel_pair();
        Self { scope: ComponentScope::new(label.to_string()), cancel: Arc::new(cancel), token }
    }

    /// 托管 spawn（唯一口；取消语义由任务体经 `token` 自查）。
    pub(crate) fn spawn(
        &self,
        fut: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), AdmissionError> {
        self.scope.spawn(fut).map(|_| ())
    }

    /// 关闭（Go `cancel()`）：取消 + 关闸，双档一次到位。
    pub(crate) fn close(&self) {
        self.cancel.cancel();
        self.scope.close_gate();
    }
}

/// 关闭序 future 类型（`poll_shutdown` 与裸 Drop 兜底共用；`Connection: Sync`
/// 由外层 `parking_lot::Mutex` 保证，future 本体只需 Send）。
type ShutdownFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// 关闭序状态（Go `Conn.closeOnce` 的 Rust 对应）：future 是**单一 owner**，
/// `Drop` 只能续跑已建 future，禁重建——重建会二次 `writer.close` + 二次
/// `storage.close`（云后端会话 close 被调两次，bd oso1c）。
enum ShutdownState {
    Pending,
    Running {
        future: ShutdownFuture,
        /// 看门狗定时器（到 progress + `SLOT_STALL_TIMEOUT` 重算）。
        timer: Option<Pin<Box<tokio::time::Sleep>>>,
    },
    /// 已跑到 `Ready`（或看门狗已把 future 交给后台）：`Drop` 不得再驱动。
    Done,
}

/// Go `pipeDeadline`：一次性 deadline；重置未到期 deadline 时既有等待者
/// 留在同一等待面（重新注册同一 timer/waker），不产生虚假到期。
struct PipeDeadline {
    state: parking_lot::Mutex<PipeDeadlineState>,
}

struct PipeDeadlineState {
    deadline: Option<Instant>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    waker: Option<Waker>,
    /// `Close` 停掉后永不再触发（Go `pipeDeadline.stop`）。
    stopped: bool,
}

impl PipeDeadline {
    fn new() -> Self {
        Self {
            state: parking_lot::Mutex::new(PipeDeadlineState {
                deadline: None,
                timer: None,
                waker: None,
                stopped: false,
            }),
        }
    }

    fn set(&self, deadline: Option<Instant>) {
        let mut state = self.state.lock();
        if state.stopped {
            return;
        }
        state.deadline = deadline;
        state.timer = None;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    }

    fn stop(&self) {
        let mut state = self.state.lock();
        state.stopped = true;
        state.deadline = None;
        state.timer = None;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    }

    fn expired(&self) -> bool {
        let state = self.state.lock();
        !state.stopped && state.deadline.is_some_and(|deadline| now_instant() >= deadline)
    }

    /// 未到期时注册 timer 并返回 `false`；到期则清 deadline 并返回 `true`。
    fn poll_expired(&self, cx: &mut Context<'_>) -> bool {
        let mut state = self.state.lock();
        if state.stopped {
            return false;
        }
        let Some(deadline) = state.deadline else { return false };
        if now_instant() >= deadline {
            state.deadline = None;
            state.timer = None;
            return true;
        }
        if state.timer.is_none() {
            state.timer =
                Some(Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))));
        }
        let ready = state.timer.as_mut().is_some_and(|timer| timer.as_mut().poll(cx).is_ready());
        if ready {
            state.timer = None;
            state.deadline = None;
            true
        } else {
            state.waker = Some(cx.waker().clone());
            false
        }
    }
}

fn now_instant() -> Instant {
    xray_frame::compat::clock().now_instant()
}

fn closed_pipe_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "io.ErrClosedPipe: xdrive conn closed")
}

fn deadline_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")
}

/// 双路管道（Go `Conn` 的 writer/reader 二元组）：WAL 分段路或环槽路。
enum ConnPipe {
    Wal { writer: Arc<WalWriter>, reader: WalReader },
    Slots { writer: Arc<SlotWriter>, reader: crate::slots::SlotReader },
}

/// xdrive 连接（Go `Conn`：`newConn` 的 WAL 路或 `newSlotConn` 的环槽路）。
pub struct Conn {
    pipe: ConnPipe,
    /// storage 收尾面（两侧路径共有；环槽路 = 会话视图，Go onClose 的 `Close`）。
    storage: Arc<dyn Storage>,
    tasks: SessionTasks,
    /// 关闭回调（Go `onClose`：listener 摘 active 簿记；shutdown/Drop 恰一次）。
    on_close: parking_lot::Mutex<Option<std::sync::Arc<dyn Fn() + Send + Sync>>>,
    /// 上次读未消费完的段残余（Go `readBuf`）。
    read_buf: Vec<u8>,
    /// Go `Conn.closing`：一旦置位读/写立即 `ErrClosedPipe`。
    closing: AtomicBool,
    read_deadline: PipeDeadline,
    write_deadline: PipeDeadline,
    /// Go `Conn.progress`（本型自有进展；环槽路另并 writer/reader 进展）。
    progress: parking_lot::Mutex<Instant>,
    /// 关闭序状态（Go `Close` 的 async 化载体 + `closeOnce`；Mutex 供
    /// `Connection: Sync`——关闭 future 本体只需 Send）。
    shutdown: parking_lot::Mutex<ShutdownState>,
}

impl Conn {
    /// WAL 路径构造（Go `newConn`）并启动双侧 WAL 循环。
    #[must_use]
    pub(crate) fn new_wal(
        storage: Arc<dyn Storage>,
        write_prefix: &str,
        read_prefix: &str,
        params: &Params,
        label: &str,
        discard: bool,
        on_close: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let tasks = SessionTasks::new(label);
        let writer = WalWriter::new(Arc::clone(&storage), write_prefix, params, tasks.clone());
        let reader =
            WalReader::new(Arc::clone(&storage), read_prefix, params, tasks.clone(), discard);
        Self {
            pipe: ConnPipe::Wal { writer, reader },
            storage,
            tasks,
            on_close: parking_lot::Mutex::new(on_close),
            read_buf: Vec::new(),
            closing: AtomicBool::new(false),
            read_deadline: PipeDeadline::new(),
            write_deadline: PipeDeadline::new(),
            progress: parking_lot::Mutex::new(now_instant()),
            shutdown: parking_lot::Mutex::new(ShutdownState::Pending),
        }
    }

    /// 环槽路径构造（Go `newSlotConn`）并启动双侧槽位循环。
    /// `storage` 是会话视图（close 面），`store` 是其槽位能力面。
    #[allow(
        clippy::too_many_arguments,
        reason = "Go newSlotConn(store, write, read, p, first, onClose) 的面展开；打包结构属过度设计"
    )]
    #[must_use]
    pub(crate) fn new_slots(
        store: Arc<dyn SlotStore>,
        storage: Arc<dyn Storage>,
        write: SlotTable,
        read: SlotTable,
        params: &Params,
        first: Option<Vec<u8>>,
        label: &str,
        on_close: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let tasks = SessionTasks::new(label);
        let store_reader = Arc::clone(&store);
        let writer = new_slot_writer(store, write, params, tasks.clone(), None);
        let reader = new_slot_reader(
            store_reader,
            read,
            params,
            tasks.clone(),
            first,
            writer.shared_handle(),
        );
        Self::new_slot_parts(writer, reader, storage, tasks, on_close)
    }

    /// 已建件组装（Dial 路径：announce 任务要抢先持 writer/reader 句柄）。
    #[must_use]
    pub(crate) fn new_slot_parts(
        writer: Arc<SlotWriter>,
        reader: crate::slots::SlotReader,
        storage: Arc<dyn Storage>,
        tasks: SessionTasks,
        on_close: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        Self {
            pipe: ConnPipe::Slots { writer, reader },
            storage,
            tasks,
            on_close: parking_lot::Mutex::new(on_close),
            read_buf: Vec::new(),
            closing: AtomicBool::new(false),
            read_deadline: PipeDeadline::new(),
            write_deadline: PipeDeadline::new(),
            progress: parking_lot::Mutex::new(now_instant()),
            shutdown: parking_lot::Mutex::new(ShutdownState::Pending),
        }
    }

    /// Go `Close` 的关闭序 future（poll_shutdown 与裸 Drop 共用；`on_close` 被
    /// take——关闭序恰触发一次）。
    fn build_shutdown_future(&self) -> ShutdownFuture {
        let storage = Arc::clone(&self.storage);
        let tasks = self.tasks.clone();
        let on_close = self.on_close.lock().take();
        match &self.pipe {
            ConnPipe::Wal { writer, .. } => {
                let writer = Arc::clone(writer);
                Box::pin(async move {
                    let close_result = writer.close().await;
                    tasks.close();
                    if let Some(on_close) = on_close {
                        on_close();
                    }
                    let storage_result = storage.close().await;
                    match close_result {
                        Ok(()) => storage_result,
                        Err(e) => Err(e),
                    }
                })
            },
            ConnPipe::Slots { writer, reader } => {
                let writer = Arc::clone(writer);
                let reader = reader.shared_handle();
                Box::pin(async move {
                    // Go closeOrdered (slot): writer.Close → publishWG / reader.wait → onClose.
                    let close_result = writer.close().await;
                    reader.wait().await;
                    let reader_err = reader.take_err();
                    tasks.close();
                    if let Some(on_close) = on_close {
                        on_close();
                    }
                    let storage_result = storage.close().await;
                    let result = match close_result {
                        Err(e) => Err(e),
                        Ok(()) => match reader_err {
                            Some(e) => Err(e),
                            None => Ok(()),
                        },
                    };
                    match result {
                        Ok(()) => storage_result,
                        Err(e) => {
                            let _ = storage_result;
                            Err(e)
                        },
                    }
                })
            },
        }
    }

    /// Go `Close` 头段：置 `closing`、停 deadline、记进展（幂等）。
    fn begin_close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.read_deadline.stop();
        self.write_deadline.stop();
        self.mark_progress();
    }

    fn mark_progress(&self) {
        *self.progress.lock() = now_instant();
    }

    /// 最近进展时刻：本型读写/关闭 + 环槽 writer 发布/reader 活跃面
    /// （Go 嵌入 `*Conn` 使 `w.markProgress()`/`r.markProgress()` 写到同一字段）。
    fn progress_at(&self) -> Instant {
        let mut latest = *self.progress.lock();
        if let ConnPipe::Slots { writer, reader } = &self.pipe {
            latest = latest.max(writer.last_progress());
            latest = latest.max(reader.last_progress());
        }
        latest
    }

    /// Go `Conn.SetDeadline`（`None` = 零时刻 = 清除）。
    pub fn set_deadline(&self, deadline: Option<Instant>) {
        self.read_deadline.set(deadline);
        self.write_deadline.set(deadline);
    }

    /// Go `Conn.SetReadDeadline`。
    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        self.read_deadline.set(deadline);
    }

    /// Go `Conn.SetWriteDeadline`。
    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        self.write_deadline.set(deadline);
    }

    /// Go `Conn.Interrupt`：`fail(nil)` 取消在途，再驱动关闭序。
    pub fn interrupt(&self) {
        self.begin_close();
        self.tasks.cancel_pending();
        if tokio::runtime::Handle::try_current().is_err() {
            self.tasks.close();
            return;
        }
        let future = {
            let mut state = self.shutdown.lock();
            if matches!(*state, ShutdownState::Pending) {
                let future = self.build_shutdown_future();
                *state = ShutdownState::Done;
                Some(future)
            } else {
                None
            }
        };
        if let Some(future) = future {
            let tasks = self.tasks.clone();
            let spawned = xray_frame::compat::spawn(async move {
                let _ = future.await;
                tasks.cancel_pending();
            });
            if let Err(e) = spawned {
                LOG.warn(format!("xdrive conn: interrupt shutdown rejected: {e}"));
                self.tasks.close();
            }
        }
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // Go Read 顺序：closing → deadline → 空缓冲 → 取 chunk。
        if this.closing.load(Ordering::SeqCst) {
            return Poll::Ready(Err(closed_pipe_error()));
        }
        if this.read_deadline.expired() {
            return Poll::Ready(Err(deadline_error()));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.read_buf.is_empty() {
            let next = match &mut this.pipe {
                ConnPipe::Wal { reader, .. } => reader.poll_chunk(cx),
                ConnPipe::Slots { reader, .. } => reader.poll_chunk(cx),
            };
            match next {
                Poll::Ready(Some(chunk)) => {
                    if this.read_deadline.expired() {
                        return Poll::Ready(Err(deadline_error()));
                    }
                    this.read_buf = chunk;
                    this.mark_progress();
                },
                Poll::Ready(None) => {
                    let err = match &this.pipe {
                        ConnPipe::Wal { reader, .. } => reader.take_err(),
                        ConnPipe::Slots { reader, .. } => reader.take_err(),
                    };
                    return match err {
                        Some(e) => Poll::Ready(Err(e)),
                        // 通道闭且无错误 = 对端结尾标记（Go io.EOF）
                        None => Poll::Ready(Ok(())),
                    };
                },
                Poll::Pending => {
                    if this.read_deadline.poll_expired(cx) {
                        return Poll::Ready(Err(deadline_error()));
                    }
                    return Poll::Pending;
                },
            }
        }
        let n = buf.remaining().min(this.read_buf.len());
        buf.put_slice(&this.read_buf[..n]);
        this.read_buf.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closing.load(Ordering::SeqCst) {
            return Poll::Ready(Err(closed_pipe_error()));
        }
        if this.write_deadline.expired() {
            return Poll::Ready(Err(deadline_error()));
        }
        let result = match &this.pipe {
            // WAL：写侧按上传闸回压（满段切不动时 Pending，不吞新字节；GH #726）。
            ConnPipe::Wal { writer, .. } => writer.poll_write(cx, buf),
            // 环槽：无空闲槽位即 Pending（读者落后时回压写侧，Go flushLocked 阻塞等价面）。
            ConnPipe::Slots { writer, .. } => writer.poll_write(cx, buf),
        };
        match result {
            // 部分接受（Go writeUntil 返回已接受字节）：本次返 Ok(n)，下一次 poll
            // 看到 deadline 返超时（AsyncWrite 无法同返 n+err，登记为接口差）。
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.wake_reader();
                    this.mark_progress();
                }
                Poll::Ready(Ok(n))
            },
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if this.write_deadline.poll_expired(cx) {
                    return Poll::Ready(Err(deadline_error()));
                }
                Poll::Pending
            },
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 实际落盘由 writer flush 循环按周期/满段推进；无本地半成品可推。
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let mut slot = this.shutdown.lock();
        if matches!(*slot, ShutdownState::Pending) {
            this.begin_close();
            let built = this.build_shutdown_future();
            *slot = ShutdownState::Running { future: built, timer: None };
        }
        match &mut *slot {
            ShutdownState::Running { future, timer } => {
                if let Poll::Ready(result) = future.as_mut().poll(cx) {
                    // 关闭序已跑完：Drop 不得再驱动（Go closeOnce 单次语义）。
                    *slot = ShutdownState::Done;
                    return Poll::Ready(result);
                }
                // Go Close 看门狗：等待窗口 = slotStallTimeout - 距最近进展时长；
                // 进展推进即续窗，到点返回 DeadlineExceeded 并让关闭序在后台续跑。
                let deadline = this.progress_at() + SLOT_STALL_TIMEOUT;
                if now_instant() >= deadline {
                    let previous = std::mem::replace(&mut *slot, ShutdownState::Done);
                    let ShutdownState::Running { future, .. } = previous else {
                        return Poll::Ready(Err(io::Error::other(
                            "xdrive conn: shutdown state vanished",
                        )));
                    };
                    let tasks = this.tasks.clone();
                    let spawned = {
                        let spawned_tasks = tasks.clone();
                        xray_frame::compat::spawn(async move {
                            let _ = future.await;
                            spawned_tasks.cancel_pending();
                        })
                    };
                    if let Err(e) = spawned {
                        LOG.warn(format!("xdrive conn: shutdown watchdog drop rejected: {e}"));
                        tasks.close();
                    }
                    this.tasks.cancel_pending();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "context deadline exceeded",
                    )));
                }
                *timer = Some(Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(
                    deadline,
                ))));
                if let Some(armed) = timer.as_mut() {
                    let _ = armed.as_mut().poll(cx);
                }
                Poll::Pending
            },
            // 已关闭（Go `Close` 幂等：二次调用直接返回；首调已把错误交给调用方）。
            ShutdownState::Done => Poll::Ready(Ok(())),
            ShutdownState::Pending => {
                Poll::Ready(Err(io::Error::other("xdrive conn: shutdown state vanished")))
            },
        }
    }
}

impl Conn {
    /// 本地写后有进展信号（Go `conn.Write` 的 `c.reader.Wake()`）。
    fn wake_reader(&self) {
        match &self.pipe {
            ConnPipe::Wal { reader, .. } => reader.wake(),
            ConnPipe::Slots { reader, .. } => reader.wake(),
        }
    }
}

impl Connection for Conn {
    fn remote_addr(&self) -> io::Result<Option<std::net::SocketAddr>> {
        // Go placeholderAddr：127.0.0.1:0（xdrive 无真实 socket）。
        Ok(Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0))))
    }

    fn local_addr(&self) -> io::Result<Option<std::net::SocketAddr>> {
        Ok(Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0))))
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        // 裸丢弃：关闭序兜底——冲净缓冲 + 落结尾标记 + storage 收尾，**之后**
        // 才收任务面（tasks.close）。顺序不可反：环槽路的 drain 依赖
        // flush_loop/upload 任务仍活着，先 close 会 abort 掉冲净（Go `Close`
        // 同序：writer.Close() 阻塞冲净在先）。runtime 已拆（进程停机尾段）时
        // 无从冲净，只能取消兜底。
        if tokio::runtime::Handle::try_current().is_err() {
            self.tasks.close();
            return;
        }
        // 关闭序单一 owner（Go closeOnce）：已建的 future 只续跑、禁重建——
        // shutdown 已跑完则 Drop 什么都不做（旧实现重建会二次 close 云后端会话）。
        let previous = {
            let mut slot = self.shutdown.lock();
            std::mem::replace(&mut *slot, ShutdownState::Done)
        };
        let fut = match previous {
            ShutdownState::Pending => {
                self.begin_close();
                self.build_shutdown_future()
            },
            ShutdownState::Running { future, .. } => future,
            ShutdownState::Done => return,
        };
        let tasks = self.tasks.clone();
        let spawned = xray_frame::compat::spawn(async move {
            let _ = fut.await;
            // 协作取消而非 close_gate abort：结尾标记落槽后读侧 run 还需把
            // 已完成的段结果消化交付（EOF 传导），强 abort 会让 run 死等
            // 已被丢弃的 fetch 结果（Go `Close`：cancel 在 writer.Close 之后，
            // goroutine 经 ctx.Done 自行退出 → defer close(ch) 同效）。
            tasks.cancel_pending();
        });
        if let Err(e) = spawned {
            LOG.warn(format!("xdrive conn: shutdown on drop rejected: {e}"));
            self.tasks.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::{config::Config, local::LocalStorage, storage::Entry};

    fn test_params() -> Params {
        Params::from_config(&Config {
            service: "local".to_string(),
            poll_interval_ms: 5,
            flush_interval_ms: 5,
            segment_bytes: 4096,
            session_ttl_seconds: 60,
            ..Config::default()
        })
    }

    /// 会话 close 计数后端：真实 local 落盘 + `close()` 计数（不靠日志观测
    /// 关闭序被驱动几次）。
    struct CountingStorage {
        inner: LocalStorage,
        closes: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Storage for CountingStorage {
        async fn put(&self, name: &str, data: &[u8]) -> io::Result<()> {
            self.inner.put(name, data).await
        }

        async fn get(&self, name: &str) -> io::Result<Vec<u8>> {
            self.inner.get(name).await
        }

        async fn delete(&self, name: &str) -> io::Result<()> {
            self.inner.delete(name).await
        }

        async fn list(&self, prefix: &str) -> io::Result<Vec<Entry>> {
            self.inner.list(prefix).await
        }

        async fn close(&self) -> io::Result<()> {
            self.closes.fetch_add(1, Ordering::SeqCst);
            self.inner.close().await
        }
    }

    fn counting_storage(tag: &str) -> (Arc<dyn Storage>, Arc<AtomicUsize>, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!("xdrive-conn-{tag}-{}", std::process::id()));
        let closes = Arc::new(AtomicUsize::new(0));
        let storage: Arc<dyn Storage> = Arc::new(CountingStorage {
            inner: LocalStorage::new(root.to_string_lossy().as_ref()).unwrap(),
            closes: Arc::clone(&closes),
        });
        (storage, closes, root)
    }

    /// 等关闭序在托管 spawn 里跑完（Drop 路径异步）：等不到即计数不足，判失败。
    async fn wait_closed(counter: &AtomicUsize) {
        for _ in 0..500 {
            if counter.load(Ordering::SeqCst) >= 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(counter.load(Ordering::SeqCst), 1, "session close never ran");
    }

    /// Go `SetReadDeadline`：无数据时到期返 `TimedOut`；`SetWriteDeadline`
    /// 到期拒写且清除后恢复写入（Go `pipeDeadline` 可重置语义）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deadlines_reject_then_clear() {
        let (storage, _closes, root) = counting_storage("deadline");
        let params = test_params();
        let mut conn = Conn::new_wal(
            storage,
            "streams/t1/c2s",
            "streams/t1/s2c",
            &params,
            "xdrive-test-deadline",
            false,
            None,
        );
        conn.set_read_deadline(Some(now_instant() + Duration::from_millis(20)));
        let mut buf = [0u8; 8];
        let err = conn.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        conn.set_read_deadline(None);

        conn.set_write_deadline(Some(now_instant() - Duration::from_millis(1)));
        let err = conn.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        conn.set_write_deadline(None);
        conn.write_all(b"ok").await.unwrap();
        conn.shutdown().await.unwrap();

        let _ = std::fs::remove_dir_all(root);
    }

    /// Go `Interrupt`：取消在途 + 驱动关闭序；读写立刻 `ErrClosedPipe`，
    /// 会话 close 恰一次且随后 Drop 不重复。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interrupt_closes_connection_once() {
        let (storage, closes, root) = counting_storage("interrupt");
        let params = test_params();
        let mut conn = Conn::new_wal(
            storage,
            "streams/t1/c2s",
            "streams/t1/s2c",
            &params,
            "xdrive-test-interrupt",
            false,
            None,
        );
        conn.interrupt();
        let err = conn.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "{err}");
        wait_closed(&closes).await;
        drop(conn);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(closes.load(Ordering::SeqCst), 1, "interrupt must close session once");
        let _ = std::fs::remove_dir_all(root);
    }

    /// 关闭序单一 owner（Go `closeOnce`）：shutdown 跑完 + 二次 shutdown 幂等 +
    /// 随后 Drop，会话 close 恰一次。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_then_drop_closes_session_once() {
        let (storage, closes, root) = counting_storage("close1");
        let params = test_params();
        let mut conn = Conn::new_wal(
            storage,
            "streams/t1/c2s",
            "streams/t1/s2c",
            &params,
            "xdrive-test-close1",
            false,
            None,
        );
        conn.write_all(b"hello").await.unwrap();

        conn.shutdown().await.unwrap();
        assert_eq!(closes.load(Ordering::SeqCst), 1, "shutdown must close session exactly once");
        conn.shutdown().await.unwrap();
        assert_eq!(closes.load(Ordering::SeqCst), 1, "repeated shutdown must not re-close");

        drop(conn);
        // Drop 曾重建关闭序 ⇒ 200ms 内计数会变 2。
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(closes.load(Ordering::SeqCst), 1, "drop after shutdown must not re-close");

        let _ = std::fs::remove_dir_all(root);
    }

    /// 裸 Drop（未经 poll_shutdown）：兜底关闭序跑完，会话 close 恰一次。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drop_alone_closes_session_once() {
        let (storage, closes, root) = counting_storage("close2");
        let params = test_params();
        let mut conn = Conn::new_wal(
            storage,
            "streams/t2/c2s",
            "streams/t2/s2c",
            &params,
            "xdrive-test-close2",
            false,
            None,
        );
        conn.write_all(b"hello").await.unwrap();

        drop(conn);
        wait_closed(&closes).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(closes.load(Ordering::SeqCst), 1, "drop must close session exactly once");

        let _ = std::fs::remove_dir_all(root);
    }

    /// shutdown 只 poll 一次（半途）就 Drop：Drop 续跑同一 future（不重建），
    /// 会话 close 仍恰一次（覆盖 Drop 的 `Running` 分支）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drop_after_partial_shutdown_closes_session_once() {
        let (storage, closes, root) = counting_storage("close3");
        let params = test_params();
        let mut conn = Conn::new_wal(
            storage,
            "streams/t3/c2s",
            "streams/t3/s2c",
            &params,
            "xdrive-test-close3",
            false,
            None,
        );
        // 跨多段写入 ⇒ 关闭序要等在飞上传收净，首轮 poll 大概率 Pending。
        conn.write_all(&vec![7u8; 40_000]).await.unwrap();

        let mut pinned = Box::pin(conn);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        // 实测首轮恒 Pending（等 40KB 的在飞上传收净）⇒ 走到 Drop 的 `Running`
        // 续跑分支；机器足够快时首轮即 Ready 也走同一断言（关闭序仍恰一次）。
        if let Poll::Ready(result) = pinned.as_mut().poll_shutdown(&mut cx) {
            result.unwrap();
        }
        drop(pinned);

        wait_closed(&closes).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(closes.load(Ordering::SeqCst), 1, "partial shutdown then drop must close once");

        let _ = std::fs::remove_dir_all(root);
    }

    /// 同进程双 Conn 经 LocalStorage 往返：写侧 c2s → 读侧 c2s；EOF 经 `.end`。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn conn_wal_roundtrip_between_two_conns() {
        let root = std::env::temp_dir().join(format!("xdrive-conn-{}", std::process::id()));
        let storage: Arc<dyn Storage> =
            Arc::new(LocalStorage::new(root.to_string_lossy().as_ref()).unwrap());
        let params = test_params();

        let mut writer_conn = Conn::new_wal(
            Arc::clone(&storage),
            "streams/t1/c2s",
            "streams/t1/s2c",
            &params,
            "xdrive-test-writer",
            false,
            None,
        );
        let mut reader_conn = Conn::new_wal(
            Arc::clone(&storage),
            "streams/t1/s2c",
            "streams/t1/c2s",
            &params,
            "xdrive-test-reader",
            true,
            None,
        );

        // 写侧写入（跨段：>1 个 segment_bytes），读侧读出全部。
        let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        writer_conn.write_all(&payload).await.unwrap();

        let mut received = Vec::new();
        let mut chunk = [0u8; 1024];
        while received.len() < payload.len() {
            let n = reader_conn.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);

        // 关闭写侧 → `.end` → 读侧 EOF。
        writer_conn.shutdown().await.unwrap();
        let n = reader_conn.read(&mut chunk).await.unwrap();
        assert_eq!(n, 0, "closed writer must surface EOF");
        reader_conn.shutdown().await.unwrap();

        let _ = std::fs::remove_dir_all(root);
    }
}
