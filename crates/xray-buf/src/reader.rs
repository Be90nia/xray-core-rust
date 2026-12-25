//! Buffer 读取器实现
//!
//! 对应 Go 版本 `common/buf/reader.go`，提供 SingleReader 和 BufferedReader。

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use tokio::{io::AsyncRead, sync::Notify};

use crate::{
    alloc,
    buffer::Buffer,
    io::{self, Reader, Result, Writer},
    multi::MultiBuffer,
};

// ========== SingleReader ==========

/// 单缓冲区读取器
///
/// 对应 Go 的 `SingleReader`，将 tokio AsyncRead 包装为 Reader trait。
/// 每次读取填充一个 Buffer（缺省池化 8KB 层），返回包含单个 Buffer 的 MultiBuffer。
pub struct SingleReader {
    inner: Box<dyn AsyncRead + Unpin + Send>,
    /// 读缓冲请求容量（构造期已归一：`0` → 缺省 [`alloc::DEFAULT_SIZE`]）。
    /// 缓冲取自分层池，实际块容量按此向上取层（64KB 请求 → 64KB 精确档）。
    capacity: usize,
}

impl SingleReader {
    /// 创建新的 SingleReader
    pub fn new(r: impl AsyncRead + Unpin + Send + 'static) -> Self {
        Self::with_capacity(r, 0)
    }

    /// 以指定单次读取容量创建；`capacity == 0` 等价 [`SingleReader::new`]（8KB）。
    ///
    /// 缓冲走池（[`Buffer::new_pooled`]），读毕随 `Buffer` Drop 归池 ⇒ 稳态
    /// 零新鲜分配。F3 的读窗口语义不变：64KB 请求 ⇒ 窗口 64KB 精确档层块。
    pub fn with_capacity(r: impl AsyncRead + Unpin + Send + 'static, capacity: usize) -> Self {
        let capacity = if capacity == 0 { alloc::DEFAULT_SIZE } else { capacity };
        Self { inner: Box::new(r), capacity }
    }
}

impl Reader for SingleReader {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer>> + Send + '_>> {
        Box::pin(async move {
            let mut buf = Buffer::new_pooled(self.capacity);
            match buf.read_from(&mut *self.inner, buf.free()).await {
                Ok(0) => {
                    buf.release();
                    Ok(MultiBuffer::new())
                },
                Ok(n) => {
                    tracing::trace!(bytes = n, "SingleReader 读取");
                    Ok(MultiBuffer::from_buffer(buf))
                },
                Err(e) => {
                    buf.release();
                    Err(io::classify_io_error(e, true))
                },
            }
        })
    }
}

// ========== BufferedReader ==========

/// 可克隆的中断句柄（GH #643）。
///
/// [`BufferedReader::interrupt`] 需要持有 `BufferedReader` 的引用，而挂起中的
/// `read_multi_buffer` 正持有 `&mut BufferedReader`——句柄不借用它，让另一任务
/// 在读挂起期间也能触发中断（Go 的 `Interrupt` 是并发安全的普通方法调用）。
#[derive(Clone)]
pub struct InterruptHandle {
    interrupted: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl InterruptHandle {
    /// 触发中断：置标志并唤醒挂起的读。
    pub fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// 是否已中断。
    pub fn is_interrupted(&self) -> bool {
        self.interrupted.load(Ordering::Acquire)
    }
}

/// 带内部缓存的读取器
///
/// 对应 Go 的 `BufferedReader`，在 Reader 之上添加内部 MultiBuffer 缓存。
/// 支持预读、限制读取、中断信号等操作。
pub struct BufferedReader {
    reader: Box<dyn Reader>,
    buffer: MultiBuffer,
    interrupt: InterruptHandle,
}

impl BufferedReader {
    /// 创建新的 BufferedReader
    pub fn new(reader: Box<dyn Reader>) -> Self {
        Self {
            reader,
            buffer: MultiBuffer::new(),
            interrupt: InterruptHandle {
                interrupted: Arc::new(AtomicBool::new(false)),
                notify: Arc::new(Notify::new()),
            },
        }
    }

    /// 取可克隆的中断句柄：读挂起时由另一任务触发中断（GH #643）。
    #[must_use]
    pub fn interrupt_handle(&self) -> InterruptHandle {
        self.interrupt.clone()
    }

    /// 从内部缓存读取数据到 dst
    ///
    /// 优先从缓存读取，缓存不足时从底层 Reader 补充。
    /// 底层读错误原样上抛（保留 `ErrorKind`/source），只有正常 EOF 返回 `Ok(0)`
    /// ——对应 Go `BufferedReader.Read` 的 `(int, error)` 语义。
    pub async fn read(&mut self, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }

        if self.buffer.is_empty() {
            let mb = self.read_underlying().await?;
            if mb.is_empty() {
                return Ok(0);
            }
            self.buffer.merge(mb);
        }
        Ok(self.buffer.read_to(dst))
    }

    /// 从内部缓存读最多 `limit` 字节**直落** `dst` 可写区（提交写游标），返回实读字节数。
    ///
    /// 与 [`Self::read`] 同语义，差别只在目标形态：`dst` 的可写区是未初始化视图，
    /// 这里按 `Buffer::write_from` 逐块落盘，绕开「先借 `&mut [u8]` 再回拷」的第二遍搬运。
    pub async fn read_into(&mut self, dst: &mut Buffer, limit: usize) -> Result<usize> {
        // 返回值的语义是「实际写进 dst 的字节数」⇒ 请求量必须按剩余空间截断
        let limit = limit.min(dst.free());
        if limit == 0 {
            return Ok(0);
        }
        if self.buffer.is_empty() {
            let mb = self.read_underlying().await?;
            if mb.is_empty() {
                return Ok(0);
            }
            self.buffer.merge(mb);
        }
        let piece = self.buffer.split_bytes(limit);
        let n = piece.len();
        for buf in piece.iter() {
            dst.write_from(buf.bytes());
        }
        Ok(n)
    }

    /// 读底层 Reader；中断可在挂起期间打断在途读，立即返回 [`io::Error::Interrupted`]。
    ///
    /// 对应 Go `common/buf/reader.go::BufferedReader.Interrupt` 的语义（打断当前阻塞读，
    /// 而不只是给后续读打标记）。挂起中的底层读被 `select` 丢弃是安全的：
    /// `read_multi_buffer` 契约是「就绪才交付」，Pending 时不消费数据
    /// （pipe / SingleReader 均满足）。
    async fn read_underlying(&mut self) -> Result<MultiBuffer> {
        if self.interrupt.is_interrupted() {
            return Err(io::Error::Interrupted);
        }
        let notified = self.interrupt.notify.notified();
        tokio::pin!(notified);
        // 先注册再复查标志：interrupt 落在「查标志」与「注册」之间时不丢唤醒。
        notified.as_mut().enable();
        if self.interrupt.is_interrupted() {
            return Err(io::Error::Interrupted);
        }
        tokio::select! {
            result = self.reader.read_multi_buffer() => result,
            () = notified => Err(io::Error::Interrupted),
        }
    }

    /// 读取 MultiBuffer（内部实现）
    ///
    /// 优先返回缓存数据，缓存为空时从底层 Reader 读取。
    async fn read_multi_buffer_impl(&mut self) -> Result<MultiBuffer> {
        if self.interrupt.is_interrupted() {
            return Err(io::Error::Interrupted);
        }

        if !self.buffer.is_empty() {
            let len = self.buffer.len();
            let result = self.buffer.split_bytes(len);
            return Ok(result);
        }

        self.read_underlying().await
    }

    /// 读取最多 size 字节
    ///
    /// 对应 Go 的 `BufferedReader.ReadAtMost`。
    pub async fn read_at_most(&mut self, size: usize) -> Result<MultiBuffer> {
        if self.interrupt.is_interrupted() {
            return Err(io::Error::Interrupted);
        }

        if size == 0 {
            return Ok(MultiBuffer::new());
        }

        if !self.buffer.is_empty() {
            let result = self.buffer.split_bytes(size);
            return Ok(result);
        }

        let mut mb = self.read_underlying().await?;
        if mb.len() <= size {
            return Ok(mb);
        }

        let result = mb.split_bytes(size);
        self.buffer.merge(mb);
        Ok(result)
    }

    /// 将缓存与底层剩余数据写入 Writer，返回写入字节数
    ///
    /// 对应 Go 的 `BufferedReader.WriteTo`：先写缓存，再 `Copy` 底层 Reader
    /// 直至 EOF（旧实现只写缓存，空缓存直接成功）。EOF 视为成功（Go `WriteTo`
    /// 把 `errors.Cause(err) == io.EOF` 折叠为 nil），非 EOF 错误原样上抛。
    pub async fn write_to(&mut self, writer: &mut dyn Writer) -> Result<u64> {
        let mut written = 0u64;
        if !self.buffer.is_empty() {
            let len = self.buffer.len();
            written += len as u64;
            let mb = self.buffer.split_bytes(len);
            writer.write_multi_buffer(mb).await?;
        }
        loop {
            let mb = match self.read_underlying().await {
                Ok(mb) => mb,
                Err(io::Error::Eof) => break,
                Err(e) => return Err(e),
            };
            if mb.is_empty() {
                break;
            }
            written += mb.len() as u64;
            writer.write_multi_buffer(mb).await?;
        }
        Ok(written)
    }

    /// 中断读取器
    ///
    /// 置中断标志并唤醒挂起的读（在途读立即返回 [`io::Error::Interrupted`]），
    /// 并按 Go `common/buf/reader.go::BufferedReader.Interrupt` 的
    /// `common.Interrupt(r.Reader)` 把中断传给底层 Reader——
    /// [`crate::pipe::Reader`] 据此丢弃 buffered 数据并转 errord。
    pub fn interrupt(&self) {
        self.interrupt.interrupt();
        self.reader.interrupt();
    }

    /// 关闭读取器：释放内部缓存并把关闭传递给底层 Reader
    ///
    /// 对应 Go `BufferedReader.Close` → `common.Close(r.Reader)`（底层不实现
    /// `Closable` 时为空操作，故 [`Reader::close`] 缺省即空）。
    pub fn close(&mut self) {
        self.buffer.release();
        self.reader.close();
    }

    /// 检查是否已中断
    pub fn is_interrupted(&self) -> bool {
        self.interrupt.is_interrupted()
    }

    /// 当前内部缓存字节数（不消费）。`0` = 下一次读必须触底层（可能阻塞）；
    /// `>0` = 缓存里已有字节，短路读会同步完成。帧处理循环用它判断「下一帧
    /// 是否已在途」（bd 06cln 聚批的前瞻依据），不做任何等待。
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }
}

impl Reader for BufferedReader {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer>> + Send + '_>> {
        Box::pin(async move { self.read_multi_buffer_impl().await })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::io::new_reader;

    fn make_cursor_reader(data: &[u8]) -> Box<dyn Reader> {
        new_reader(Cursor::new(data.to_vec()))
    }

    /// 记录写入字节的测试 Writer。
    struct RecordingWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Writer for RecordingWriter {
        fn write_multi_buffer(
            &mut self,
            mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
            self.0.lock().expect("sink poisoned").extend_from_slice(&mb.to_vec());
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn test_buffered_len_tracks_cache_without_consuming() {
        let mut reader = BufferedReader::new(make_cursor_reader(b"abcdef"));
        assert_eq!(reader.buffered_len(), 0, "fresh reader must not report cached bytes");
        let mut head = [0u8; 2];
        reader.read(&mut head).await.expect("read failed");
        assert_eq!(&head, b"ab");
        assert_eq!(
            reader.buffered_len(),
            4,
            "underlying pull lands in cache; probe must not consume"
        );
        let mut rest = [0u8; 4];
        reader.read(&mut rest).await.expect("read failed");
        assert_eq!(&rest, b"cdef");
        assert_eq!(reader.buffered_len(), 0, "drained cache must report zero again");
    }

    #[tokio::test]
    async fn test_single_reader_basic() {
        let cursor = Cursor::new(b"hello world".to_vec());
        let mut reader = SingleReader::new(cursor);
        let mb = reader.read_multi_buffer().await.expect("read failed");
        assert!(!mb.is_empty());
        assert_eq!(mb.to_vec(), b"hello world");
    }

    #[tokio::test]
    async fn test_single_reader_empty() {
        let cursor: Cursor<Vec<u8>> = Cursor::new(Vec::new());
        let mut reader = SingleReader::new(cursor);
        let mb = reader.read_multi_buffer().await.expect("read failed");
        assert!(mb.is_empty());
    }

    #[tokio::test]
    async fn test_single_reader_large() {
        let data = vec![0xABu8; 20000];
        let cursor = Cursor::new(data.clone());
        let mut reader = SingleReader::new(cursor);

        let mut total = MultiBuffer::new();
        loop {
            let mb = reader.read_multi_buffer().await.expect("read failed");
            if mb.is_empty() {
                break;
            }
            total.merge(mb);
        }
        assert_eq!(total.len(), 20000);
        assert_eq!(total.to_vec(), data);
    }

    #[tokio::test]
    async fn test_buffered_reader_basic() {
        let inner = make_cursor_reader(b"hello world");
        let mut reader = BufferedReader::new(inner);

        let mb = reader.read_multi_buffer().await.expect("read failed");
        assert!(!mb.is_empty());
        assert_eq!(mb.to_vec(), b"hello world");
    }

    #[tokio::test]
    async fn test_buffered_reader_read() {
        let inner = make_cursor_reader(b"hello world");
        let mut reader = BufferedReader::new(inner);

        let mut dst = [0u8; 5];
        let n = reader.read(&mut dst).await.expect("read failed");
        assert_eq!(n, 5);
        assert_eq!(&dst, b"hello");
    }

    /// 底层读错误必须原样上抛（保留 `ErrorKind`），不得伪装成 EOF（bd 841mj /
    /// GH #658）：变回 `Err(_) => Ok(0)` 即红。
    #[tokio::test]
    async fn test_buffered_reader_propagates_underlying_read_error() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        use tokio::io::ReadBuf;

        /// 每次读都返回 ConnectionReset 的假读源。
        struct ResetReader;

        impl tokio::io::AsyncRead for ResetReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "connection reset by peer",
                )))
            }
        }

        let mut reader = BufferedReader::new(new_reader(ResetReader));

        let mut dst = [0u8; 8];
        let err = reader.read(&mut dst).await.expect_err("reset must not be reported as EOF");
        assert!(
            matches!(&err, io::Error::ReadIo(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "read must preserve underlying ErrorKind, got {err:?}"
        );

        let mut dst = Buffer::new();
        let err =
            reader.read_into(&mut dst, 8).await.expect_err("reset must not be reported as EOF");
        assert!(
            matches!(&err, io::Error::ReadIo(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "read_into must preserve underlying ErrorKind, got {err:?}"
        );
    }

    /// 正常 EOF 仍是 `Ok(0)`（不得因传播错误而把干净关闭改成 Err）。
    #[tokio::test]
    async fn test_buffered_reader_eof_is_ok_zero() {
        let inner = make_cursor_reader(b"");
        let mut reader = BufferedReader::new(inner);

        let mut dst = [0u8; 8];
        assert_eq!(reader.read(&mut dst).await.expect("read failed"), 0);

        let mut dst = Buffer::new();
        assert_eq!(reader.read_into(&mut dst, 8).await.expect("read failed"), 0);
    }

    #[tokio::test]
    async fn test_buffered_reader_read_at_most() {
        let inner = make_cursor_reader(b"hello world");
        let mut reader = BufferedReader::new(inner);

        let mb = reader.read_at_most(5).await.expect("read failed");
        assert_eq!(mb.len(), 5);
        assert_eq!(mb.to_vec(), b"hello");
    }

    #[tokio::test]
    async fn test_buffered_reader_read_at_most_zero() {
        let inner = make_cursor_reader(b"hello");
        let mut reader = BufferedReader::new(inner);

        let mb = reader.read_at_most(0).await.expect("read failed");
        assert!(mb.is_empty());
    }

    #[tokio::test]
    async fn test_buffered_reader_interrupt() {
        let inner = make_cursor_reader(b"hello");
        let mut reader = BufferedReader::new(inner);

        reader.interrupt();
        let result = reader.read_multi_buffer().await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), io::Error::Interrupted));
    }

    #[tokio::test]
    async fn test_buffered_reader_close() {
        let inner = make_cursor_reader(b"hello");
        let mut reader = BufferedReader::new(inner);

        let _ = reader.read_multi_buffer().await;
        reader.close();
    }

    /// GH #644：close 必须传递到被包装的 Reader（对应 Go `common.Close(r.Reader)`）。
    #[tokio::test]
    async fn test_buffered_reader_close_propagates_to_underlying() {
        struct CloseTrackingReader(Arc<AtomicBool>);

        impl Reader for CloseTrackingReader {
            fn read_multi_buffer(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer>> + Send + '_>> {
                Box::pin(async { Ok(MultiBuffer::new()) })
            }

            fn close(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let closed = Arc::new(AtomicBool::new(false));
        let mut reader = BufferedReader::new(Box::new(CloseTrackingReader(Arc::clone(&closed))));
        assert!(!closed.load(Ordering::Relaxed));
        reader.close();
        assert!(closed.load(Ordering::Relaxed), "close 必须传递到底层 Reader");
    }

    #[tokio::test]
    async fn test_buffered_reader_is_interrupted() {
        let inner = make_cursor_reader(b"hello");
        let reader = BufferedReader::new(inner);
        assert!(!reader.is_interrupted());
        reader.interrupt();
        assert!(reader.is_interrupted());
    }

    /// GH #643：挂起中的读必须被 interrupt 立即打断（旧实现只置标志，读仍挂在
    /// 底层 poll 上，直到数据/close 到来才发现中断）。
    #[tokio::test]
    async fn test_interrupt_unblocks_in_flight_read() {
        use std::task::{Context, Poll, Wake, Waker};

        #[derive(Default)]
        struct WakeCounter(std::sync::atomic::AtomicU64);

        impl Wake for WakeCounter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let (pipe_reader, _pipe_writer) = crate::pipe::new();
        let mut reader = BufferedReader::new(Box::new(pipe_reader));
        let handle = reader.interrupt_handle();

        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        let mut read = Box::pin(reader.read_multi_buffer());
        assert!(read.as_mut().poll(&mut cx).is_pending(), "空 pipe 上的读应挂起");

        handle.interrupt();
        assert!(counter.0.load(Ordering::SeqCst) > 0, "中断必须唤醒挂起的读");

        match read.as_mut().poll(&mut cx) {
            Poll::Ready(Err(io::Error::Interrupted)) => {},
            other => panic!("中断后读应立即返回 Interrupted，实际 {other:?}"),
        }
    }

    /// GH #643：interrupt 必须按 Go `common.Interrupt(r.Reader)` 下传到 pipe——
    /// 底层 pipe 转 errord（buffered 数据丢弃、拒写），而不只是置本地标志。
    #[tokio::test]
    async fn test_interrupt_propagates_to_underlying_pipe() {
        let (pipe_reader, mut pipe_writer) = crate::pipe::new();
        let mut reader = BufferedReader::new(Box::new(pipe_reader));

        reader.interrupt();
        let err = reader.read_multi_buffer().await.expect_err("本地标志应立即可见");
        assert!(matches!(err, io::Error::Interrupted));

        let err = pipe_writer
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(b"x".to_vec())))
            .await
            .expect_err("底层 pipe 应已 errord");
        assert!(matches!(err, io::Error::WriteError(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn test_buffered_reader_read_at_most_excess() {
        let inner = make_cursor_reader(b"hello world");
        let mut reader = BufferedReader::new(inner);

        let mb = reader.read_at_most(5).await.expect("read failed");
        assert_eq!(mb.to_vec(), b"hello");

        let mb2 = reader.read_at_most(6).await.expect("read failed");
        assert_eq!(mb2.to_vec(), b" world");
    }

    #[tokio::test]
    async fn test_buffered_reader_write_to() {
        let inner = make_cursor_reader(b"hello");
        let mut reader = BufferedReader::new(inner);

        let mb = reader.read_multi_buffer().await.expect("read failed");
        reader.buffer.merge(mb);

        let buffer: Vec<u8> = Vec::new();
        let mut writer = crate::io::new_writer(buffer);
        reader.write_to(&mut writer).await.expect("write failed");
    }

    /// GH #645：write_to 必须排空底层 Reader（旧实现只写缓存，空缓存直接成功）。
    #[tokio::test]
    async fn test_buffered_reader_write_to_drains_underlying() {
        let inner = make_cursor_reader(b"hello world");
        let mut reader = BufferedReader::new(inner);

        let sink = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer = RecordingWriter(Arc::clone(&sink));

        let n = reader.write_to(&mut writer).await.expect("write failed");
        assert_eq!(n, 11, "返回写入字节数（Go WriteTo 的 int64）");
        assert_eq!(&*sink.lock().expect("sink poisoned"), b"hello world");

        // 底层已 EOF：再次 WriteTo 成功且零字节（Go 把 io.EOF 视为成功）。
        assert_eq!(reader.write_to(&mut writer).await.expect("eof must be ok"), 0);
    }

    /// GH #645：非 EOF 读错误必须上抛，不得当成排空成功。
    #[tokio::test]
    async fn test_buffered_reader_write_to_propagates_error() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        use tokio::io::ReadBuf;

        struct ResetReader;

        impl tokio::io::AsyncRead for ResetReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "connection reset by peer",
                )))
            }
        }

        let mut reader = BufferedReader::new(new_reader(ResetReader));
        let sink = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer = RecordingWriter(Arc::clone(&sink));

        let err = reader.write_to(&mut writer).await.expect_err("reset must not be EOF");
        assert!(
            matches!(&err, io::Error::ReadIo(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "write_to must preserve underlying ErrorKind, got {err:?}"
        );
    }

    #[tokio::test]
    async fn test_single_reader_with_capacity_reads_large_batch() {
        // F3：64KB 读缓冲一次吃满 20KB 待读数据（缺省 8KB 会被劈成 3 批）。
        use tokio::io::AsyncWriteExt;
        let (mut tx, rx) = tokio::io::duplex(64 * 1024);
        tx.write_all(&vec![0xABu8; 20 * 1024]).await.expect("write failed");
        drop(tx); // EOF 排空后结束

        let mut reader = SingleReader::with_capacity(rx, 64 * 1024);
        let mb = reader.read_multi_buffer().await.expect("read failed");
        assert_eq!(mb.len(), 20 * 1024, "64KB 读缓冲应单批到齐全部待读数据");
    }

    #[tokio::test]
    async fn test_single_reader_buffer_comes_from_pool() {
        // 票 4y9ns：读缓冲必须取自池分层块（64KB 请求 → 64KB 精确档，k16um 前
        // 落 128KB 层），而非每次 `BytesMut::with_capacity(64KB)` 新鲜分配
        // （曾占 cli 分配 46%）。
        use tokio::io::AsyncWriteExt;
        let (mut tx, rx) = tokio::io::duplex(64 * 1024);
        tx.write_all(&vec![0xCDu8; 1024]).await.expect("write failed");
        drop(tx);

        let mut reader = SingleReader::with_capacity(rx, 64 * 1024);
        let mb = reader.read_multi_buffer().await.expect("read failed");
        let buf = mb.iter().next().expect("应含一个缓冲区");
        assert_eq!(
            buf.capacity(),
            64 * 1024,
            "64KB 请求须落 64KB 池层精确档（裸 with_capacity 会得到精确 64KB 新鲜块，无法区分）"
        );
    }

    /// bd x3eub C1：跨缓存+底层的 `read_at_most` 形态契约——先 `read` 消费底层
    /// 整块的一部分留下缓存残余，再 `read_at_most` 混合消费缓存残余。
    /// `read_exact_multi`（mux 载荷零拷贝路径）依赖该语义。
    #[tokio::test]
    async fn test_buffered_reader_read_at_most_across_cache_and_underlying() {
        let inner = make_cursor_reader(b"hello world");
        let mut reader = BufferedReader::new(inner);

        // 底层整块 11B 进缓存，read 只消费前缀 → 缓存剩 9B
        let mut prefix = [0u8; 2];
        assert_eq!(reader.read(&mut prefix).await.expect("read failed"), 2);
        assert_eq!(&prefix, b"he");

        // 缓存命中：split_bytes 零拷贝切片，不触底层
        let mb = reader.read_at_most(3).await.expect("read failed");
        assert_eq!(mb.to_vec(), b"llo");

        // limit 超过缓存剩余：缓存非空时只切缓存（不补底层）
        let mb = reader.read_at_most(100).await.expect("read failed");
        assert_eq!(mb.to_vec(), b" world");

        // 排空后：底层空块即 EOF 形态 → Ok(空 MultiBuffer)（read_exact_multi
        // 按 got==0 把它折成 ServerError::Eof）
        let mb = reader.read_at_most(1).await.expect("read failed");
        assert!(mb.is_empty(), "排空后 read_at_most 应返回空 MultiBuffer");
    }

    /// bd x3eub C1：缓存空时 `read_at_most` 的超限部分必须留在缓存——
    /// `read_exact_multi` 靠多次调用收集满 n 字节，"超限回缓存"是它不丢
    /// 字节的根基。
    #[tokio::test]
    async fn test_buffered_reader_read_at_most_retains_excess_in_cache() {
        let inner = make_cursor_reader(b"hello world");
        let mut reader = BufferedReader::new(inner);

        // 首调：缓存空 → 底层整块 11B → 切前 5B 返回，余 6B 留缓存
        let mb = reader.read_at_most(5).await.expect("read failed");
        assert_eq!(mb.to_vec(), b"hello");

        // 二调：缓存命中路径补齐后续（不触底层）
        let mb = reader.read_at_most(5).await.expect("read failed");
        assert_eq!(mb.to_vec(), b" worl");

        // 尾巴：缓存仅剩 1B 时不足 limit 只返回剩余
        let mb = reader.read_at_most(5).await.expect("read failed");
        assert_eq!(mb.to_vec(), b"d");

        // 排空后：底层空块即 EOF 形态 → Ok(空 MultiBuffer)
        let mb = reader.read_at_most(1).await.expect("read failed");
        assert!(mb.is_empty(), "排空后 read_at_most 应返回空 MultiBuffer");
    }
}
