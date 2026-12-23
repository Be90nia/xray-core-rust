//! `Conn`——xdrive 连接抽象：WAL 分段路（`walWriter`/`walReader`）或环槽路
//! （`slotWriter`/`slotReader`，B5）。对应 Go `conn.go`（`newConn`/`newSlotConn`）。
//!
//! 与 Go `net.Conn` 的接口差：Rust `Connection` trait 无 SetDeadline 族——
//! 读阻塞由 WAL 空洞超时/环槽判停兜底，语义等价于 Go 未设 deadline 的调用面。
//!
//! 关闭序（Go `Close`）：writer 冲净 + 结尾标记 → 取消任务 → storage 收尾。
//! `poll_shutdown` 驱动完整序；裸 `Drop` 兜底续跑同一 future（compat 托管口）。
//! 关闭序恰一次（Go `closeOnce`）：future 单一 owner（下方 `ShutdownState`）。

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use skeleton_infra::fx::{AdmissionError, CancelSource, CancelToken, cancel_pair};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_frame::scope::ComponentScope;
use xray_transport::connection::Connection;

use crate::{
    LOG,
    params::Params,
    slots::{SlotTable, SlotWriter, new_slot_reader, new_slot_writer},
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
    Running(ShutdownFuture),
    /// 已跑到 `Ready`：`Drop` 不得再驱动。
    Done,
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
    on_close: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    /// 上次读未消费完的段残余（Go `readBuf`）。
    read_buf: Vec<u8>,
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
            on_close,
            read_buf: Vec::new(),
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
            on_close,
            read_buf: Vec::new(),
            shutdown: parking_lot::Mutex::new(ShutdownState::Pending),
        }
    }

    /// Go `Close` 的关闭序 future（poll_shutdown 与裸 Drop 共用；`on_close` 被
    /// take——关闭序恰触发一次）。
    fn build_shutdown_future(&mut self) -> ShutdownFuture {
        let storage = Arc::clone(&self.storage);
        let tasks = self.tasks.clone();
        let on_close = self.on_close.take();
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
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.read_buf.is_empty() {
            let next = match &mut this.pipe {
                ConnPipe::Wal { reader, .. } => reader.poll_chunk(cx),
                ConnPipe::Slots { reader, .. } => reader.poll_chunk(cx),
            };
            match next {
                Poll::Ready(Some(chunk)) => this.read_buf = chunk,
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
                Poll::Pending => return Poll::Pending,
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
        match &this.pipe {
            // WAL：写侧按上传闸回压（满段切不动时 Pending，不吞新字节；GH #726）。
            ConnPipe::Wal { writer, .. } => match writer.poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    this.wake_reader();
                    Poll::Ready(Ok(n))
                },
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            },
            // 环槽：无空闲槽位即 Pending（读者落后时回压写侧，Go flushLocked 阻塞等价面）。
            ConnPipe::Slots { writer, .. } => match writer.poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    this.wake_reader();
                    Poll::Ready(Ok(n))
                },
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 实际落盘由 writer flush 循环按周期/满段推进；无本地半成品可推。
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // 先判断再独占构建（build 需要独占 self，须在持锁窗口外完成）。
        if matches!(*this.shutdown.lock(), ShutdownState::Pending) {
            let built = this.build_shutdown_future();
            *this.shutdown.lock() = ShutdownState::Running(built);
        }
        let mut slot = this.shutdown.lock();
        match &mut *slot {
            ShutdownState::Running(fut) => match fut.as_mut().poll(cx) {
                Poll::Ready(result) => {
                    // 关闭序已跑完：Drop 不得再驱动（Go closeOnce 单次语义）。
                    *slot = ShutdownState::Done;
                    Poll::Ready(result)
                },
                Poll::Pending => Poll::Pending,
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
            ShutdownState::Pending => self.build_shutdown_future(),
            ShutdownState::Running(fut) => fut,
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
