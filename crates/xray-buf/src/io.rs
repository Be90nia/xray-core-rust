//! IO 抽象层
//!
//! 对应 Go 版本 `common/buf` 的 io.go，定义异步 Reader/Writer trait、
//! 错误类型和工厂函数。所有 IO 操作均为异步，基于 tokio AsyncRead/AsyncWrite。

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncWrite};

use crate::multi::MultiBuffer;

// ========== 错误类型 ==========

/// IO 错误类型
///
/// 对应 Go 的 io.EOF 和各类 IO 错误分类。
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// 读取失败
    #[error("read error: {0}")]
    ReadError(String),

    /// 写入失败
    #[error("write error: {0}")]
    WriteError(String),

    /// 读取失败的底层 std 错误：保留 `kind`（`ReadError` 只剩 string，
    /// 诊断面无法区分 ConnectionReset / UnexpectedEof / BrokenPipe）。
    #[error("read error: {0}")]
    ReadIo(std::io::Error),

    /// 写入失败的底层 std 错误：同 [`Error::ReadIo`] 保留 `kind`。
    #[error("write error: {0}")]
    WriteIo(std::io::Error),

    /// 超时
    #[error("timeout")]
    TimeoutError,

    /// 中断（用于 BufferedReader 的中断信号）
    #[error("interrupted")]
    Interrupted,

    /// EOF（流结束）
    #[error("eof")]
    Eof,
}

/// 判断是否为读取错误
#[inline]
pub fn is_read_error(err: &Error) -> bool {
    matches!(err, Error::ReadError(_) | Error::ReadIo(_))
}

/// 判断是否为写入错误
#[inline]
pub fn is_write_error(err: &Error) -> bool {
    matches!(err, Error::WriteError(_) | Error::WriteIo(_))
}

/// 将 std::io::Error 转换为本模块的 Error，自动分类读写
///
/// 保留底层 `err`（`ReadIo`/`WriteIo`）而不降级成 string——`kind` 是诊断面
/// 上区分「对端 Reset」与「正常 EOF」的唯一信息。
pub fn classify_io_error(err: std::io::Error, is_read: bool) -> Error {
    if err.kind() == std::io::ErrorKind::TimedOut {
        return Error::TimeoutError;
    }
    if err.kind() == std::io::ErrorKind::Interrupted {
        return Error::Interrupted;
    }
    if is_read { Error::ReadIo(err) } else { Error::WriteIo(err) }
}

/// 保 `kind` 转回 std 错误（[`Error::ReadIo`]/[`Error::WriteIo`] 原样归还）。
impl From<Error> for std::io::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::ReadIo(e) | Error::WriteIo(e) => e,
            Error::TimeoutError => std::io::ErrorKind::TimedOut.into(),
            Error::Interrupted => std::io::ErrorKind::Interrupted.into(),
            Error::Eof => std::io::ErrorKind::UnexpectedEof.into(),
            Error::ReadError(_) | Error::WriteError(_) => std::io::Error::other(err.to_string()),
        }
    }
}

// ========== Result 类型 ==========

/// IO 操作结果类型
pub type Result<T> = std::result::Result<T, Error>;

// ========== Reader trait ==========

/// 异步多缓冲区读取接口
///
/// 对应 Go 的 `buf.Reader` 接口，读取返回 `MultiBuffer`。
/// 使用 `Pin<Box<dyn Future>>` 返回类型以支持动态分发。
pub trait Reader: Send {
    /// 异步读取数据，返回 MultiBuffer
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer>> + Send + '_>>;

    /// poll 形态读取：一次 poll 判定就绪并注册 waker。
    ///
    /// 默认实现 = 建 future 轮询一次（等价既有 async 路径「每次 poll 重建
    /// future」的语义）。**依赖跨 poll 存活的等待注册的实现必须覆写**：默认
    /// 实现丢弃 future 时其内部 waiter 注册随之销毁，后到的数据不再唤醒读端
    /// （丢唤醒 → 读端一直挂到外部超时才轮询到数据，bd 34nk）。
    fn poll_read_multi_buffer(&mut self, cx: &mut Context<'_>) -> Poll<Result<MultiBuffer>> {
        let mut fut = self.read_multi_buffer();
        fut.as_mut().poll(cx)
    }

    /// 关闭读取器（对应 Go `common.Close`）。
    ///
    /// 默认空操作——与 Go 一致：只有底层实现 `Closable` 时 `common.Close` 才真正
    /// 传递关闭；Rust 侧需要关闭资源的读取器覆写本方法（[`crate::reader::BufferedReader`]
    /// 会把关闭传给被包装的 Reader）。
    fn close(&mut self) {}

    /// 中断读取器（对应 Go `common.Interruptible`）。
    ///
    /// 默认空操作——与 Go 一致：只有底层实现 interruptible 契约时 `common.Interrupt`
    /// 才真正传递；[`crate::reader::BufferedReader`] 会把中断传给被包装的 Reader，
    /// [`crate::pipe::Reader`] 覆写为中断 pipe（丢弃 buffered 数据并转 errord，GH #643）。
    fn interrupt(&self) {}

    /// 是否为 in-memory pipe 读端（对应 Go `*pipe.Reader` 类型断言）。
    ///
    /// 供需要区分「dispatcher 内部管道桥」与真实连接读端的调用方使用（mux
    /// client `Dispatch` 的返回契约，GH #122）。默认 `false`；只有
    /// [`crate::pipe::Reader`] 覆写为 `true`。
    fn is_pipe_reader(&self) -> bool {
        false
    }
}

// ========== Writer trait ==========

/// 异步多缓冲区写入接口
///
/// 对应 Go 的 `buf.Writer` 接口，接受 `MultiBuffer` 写入。
/// 使用 `Pin<Box<dyn Future>>` 返回类型以支持动态分发。
pub trait Writer: Send {
    /// 异步写入 MultiBuffer
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>;

    /// poll 形态写入：就地消费 `mb` 直到写完（Ready）或底层阻塞（Pending）。
    ///
    /// 默认实现把 `mb` 所有权交给 [`Writer::write_multi_buffer`] 并轮询一次；
    /// Pending 时数据随 future 丢弃——**需要跨 poll 保活的实现必须覆写**
    /// （如 `pipe::Writer`：管道满时数据留在 `mb` 里，waker 持久注册于共享槽）。
    fn poll_write_multi_buffer(
        &mut self,
        cx: &mut Context<'_>,
        mb: &mut MultiBuffer,
    ) -> Poll<Result<()>> {
        let owned = std::mem::take(mb);
        let mut fut = self.write_multi_buffer(owned);
        fut.as_mut().poll(cx)
    }

    /// 通知读端 EOF（对应 Go pipe.Close）。
    /// 默认空操作；pipe.Writer override 为实际 close。
    /// bridge 结束时调用，确保下游 reader 收到 EOF。
    fn shutdown(&self) {}

    /// 写半部收尾：排空底层缓冲并半关闭写向（flush + poll_shutdown）。
    ///
    /// 对应 Go 收尾链的显式 CloseWrite+排空（freedom.go internalClose /
    /// tls.Conn.Close 语义）。默认退化为 [`Writer::shutdown`]（EOF 信号，不
    /// 排空）——直接包裹 AsyncWrite 的实现（如 SequentialWriter）应覆写为
    /// `poll_shutdown`，否则 TLS 层 BufWriter 语义下滞留 sendable_tls 的尾巴
    /// 会随 drop 静默蒸发：对端 deframer 停在半条记录上永久 Pending，直到
    /// FIN 报 "peer closed without close_notify" 断链（bd VISIONMAC 截断根因，
    /// VPS netem r6 实锤滞留 65,383B = sendable_tls 64KB 上限）。
    fn shutdown_flush(&mut self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        self.shutdown();
        Box::pin(std::future::ready(Ok(())))
    }

    /// 写聚合器是否有未下发积压（`writeagg::AggWriter` 覆写）。
    ///
    /// 泵回合边界的 flush 判据：读腿无货（Pending）且积压非空 → 推积压，
    /// 避免「攒预算才发」在串行因果链上退化为死等（bd 7choj 锁步同型）。
    /// 默认 false：无聚合的 Writer 恒无积压。
    fn has_pending(&self) -> bool {
        false
    }

    /// 推净写聚合积压（`writeagg::AggWriter` 覆写；其他实现恒 Ready）。
    ///
    /// 只推 [`Self::has_pending`] 报告的聚合缓冲，不触底层 TLS 内部缓冲
    /// （那是 [`Self::shutdown_flush`] 的职责）。
    fn flush_pending(&mut self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

// ========== Box<dyn> 实现 ==========

impl Reader for Box<dyn Reader> {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer>> + Send + '_>> {
        (**self).read_multi_buffer()
    }

    /// 必须转发到内层：否则经 Box 调用会退回 trait 默认实现，丢掉内层
    /// （如 `pipe::Reader`）的 poll 覆写 → 又变回「每次 poll 重建 future」。
    fn poll_read_multi_buffer(&mut self, cx: &mut Context<'_>) -> Poll<Result<MultiBuffer>> {
        (**self).poll_read_multi_buffer(cx)
    }

    fn close(&mut self) {
        (**self).close();
    }

    fn interrupt(&self) {
        (**self).interrupt();
    }

    fn is_pipe_reader(&self) -> bool {
        (**self).is_pipe_reader()
    }
}

impl Writer for Box<dyn Writer> {
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        (**self).write_multi_buffer(mb)
    }

    /// 同 [`Reader::poll_read_multi_buffer`]：转发到内层实现。
    fn poll_write_multi_buffer(
        &mut self,
        cx: &mut Context<'_>,
        mb: &mut MultiBuffer,
    ) -> Poll<Result<()>> {
        (**self).poll_write_multi_buffer(cx, mb)
    }

    fn shutdown(&self) {
        (**self).shutdown();
    }

    fn shutdown_flush(&mut self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        (**self).shutdown_flush()
    }

    fn has_pending(&self) -> bool {
        (**self).has_pending()
    }

    fn flush_pending(&mut self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        (**self).flush_pending()
    }
}

// ========== TimeoutReader trait ==========

/// 带超时的异步多缓冲区读取接口
///
/// 对应 Go 的 `buf.TimeoutReader` 接口。
pub trait TimeoutReader: Send {
    /// 带超时异步读取数据，返回 MultiBuffer
    fn read_multi_buffer_timeout(
        &mut self,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer>> + Send + '_>>;
}

// ========== 工厂函数 ==========

/// 将 tokio AsyncRead 包装为 Reader
///
/// 对应 Go 的 `buf.NewReader(io.Reader)`，使用 SingleReader 实现。
pub fn new_reader(r: impl AsyncRead + Unpin + Send + 'static) -> Box<dyn Reader> {
    Box::new(crate::reader::SingleReader::new(r))
}

/// 将 tokio AsyncRead 包装为 Reader，以指定单次读取容量（F3：rustls 客户端
/// TLS 流读缓冲放大；`capacity == 0` 等价 [`new_reader`] 缺省池化 8KB）。
pub fn new_reader_with_capacity(
    r: impl AsyncRead + Unpin + Send + 'static,
    capacity: usize,
) -> Box<dyn Reader> {
    Box::new(crate::reader::SingleReader::with_capacity(r, capacity))
}

/// 将 TCP 读半部包装为 Reader，按 `xray.buf.readv` 闸门选择实现。
///
/// 对应 Go `buf.NewReader` 的 readv 分支（io.go:124-140）：TCP socket + env 启用
/// → [`crate::readv::ReadVReader`]（scatter-gather 聚合读）；env 禁用 →
/// `SingleReader`（顺序读）。
#[must_use]
pub fn new_readv_reader(r: tokio::net::tcp::OwnedReadHalf) -> Box<dyn Reader> {
    if crate::readv::use_readv() {
        Box::new(crate::readv::ReadVReader::new(r))
    } else {
        Box::new(crate::reader::SingleReader::new(r))
    }
}

/// [`new_readv_reader`] 的整流变体（dup 读腿装配）。
///
/// 读源是整条 TcpStream：drop 只关闭该句柄，不 shutdown 共享 socket 的任一
/// 方向——桥接 dup 读腿必须走这里（`into_split` 对偶写半 drop 会
/// `shutdown(WR)` 打断共享 socket 写向，bd VISIONMAC e2e early-eof 实锤）。
#[must_use]
pub fn new_readv_reader_whole(r: tokio::net::TcpStream) -> Box<dyn Reader> {
    if crate::readv::use_readv() {
        Box::new(crate::readv::ReadVReader::new_whole(r))
    } else {
        // readv 禁用时退顺序读；整流直接顺序读等价读半。
        Box::new(crate::reader::SingleReader::new(r))
    }
}

/// 将 tokio AsyncWrite 包装为 Writer
///
/// 对应 Go 的 `buf.NewWriter(io.Writer)`，使用 SequentialWriter 实现。
pub fn new_writer(w: impl AsyncWrite + Unpin + Send + 'static) -> Box<dyn Writer> {
    Box::new(crate::writer::SequentialWriter::new(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_variants() {
        let read_err = Error::ReadError("connection reset".to_string());
        let write_err = Error::WriteError("broken pipe".to_string());
        let timeout_err = Error::TimeoutError;
        let interrupted_err = Error::Interrupted;

        assert!(is_read_error(&read_err));
        assert!(!is_read_error(&write_err));
        assert!(is_write_error(&write_err));
        assert!(!is_write_error(&read_err));
        assert!(!is_read_error(&timeout_err));
        assert!(!is_write_error(&interrupted_err));
    }

    #[test]
    fn test_classify_io_error_read() {
        let io_err = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
        let err = classify_io_error(io_err, true);
        assert!(is_read_error(&err));
    }

    #[test]
    fn test_classify_io_error_write() {
        let io_err = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe");
        let err = classify_io_error(io_err, false);
        assert!(is_write_error(&err));
    }

    /// 诊断面回归门：分类后的错误必须仍能还出原始 `io::ErrorKind`，
    /// 否则 bridge 侧只能看到字符串「read error: …」，无法区分 Reset 与 EOF。
    #[test]
    fn test_classify_io_error_preserves_kind() {
        let read = classify_io_error(
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset by peer"),
            true,
        );
        assert!(is_read_error(&read));
        let read: std::io::Error = read.into();
        assert_eq!(read.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(read.to_string(), "reset by peer");

        let write = classify_io_error(
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken pipe"),
            false,
        );
        assert!(is_write_error(&write));
        assert_eq!(std::io::Error::from(write).kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn test_classify_io_error_timeout() {
        let io_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout");
        let err = classify_io_error(io_err, true);
        assert!(matches!(err, Error::TimeoutError));
    }

    #[test]
    fn test_classify_io_error_interrupted() {
        let io_err = std::io::Error::new(std::io::ErrorKind::Interrupted, "interrupted");
        let err = classify_io_error(io_err, false);
        assert!(matches!(err, Error::Interrupted));
    }

    #[test]
    fn test_error_display() {
        let err = Error::ReadError("test error".to_string());
        assert_eq!(format!("{err}"), "read error: test error");
        let err = Error::TimeoutError;
        assert_eq!(format!("{err}"), "timeout");
    }

    #[tokio::test]
    async fn test_new_reader() {
        use std::io::Cursor;
        let cursor = Cursor::new(b"hello".to_vec());
        let mut reader = new_reader(cursor);
        let mb = reader.read_multi_buffer().await.expect("read should succeed");
        assert!(!mb.is_empty());
    }

    #[tokio::test]
    async fn test_new_writer() {
        let buffer: Vec<u8> = Vec::new();
        let mut writer = new_writer(buffer);
        let mb = MultiBuffer::from_buffer(crate::buffer::Buffer::from_vec(b"hello".to_vec()));
        writer.write_multi_buffer(mb).await.expect("write should succeed");
    }
}
