//! SplitHTTP 服务端 hub（inbound listener）。
//!
//! 对应 Go `transport/internet/splithttp/hub.go` 的 `Listen` + `requestHandler`。
//!
//! ## 架构
//!
//! ```text
//! HTTP client ──POST──→ [hub handler] ──push──→ UploadQueue (per session)
//!                                               ↓
//!                          [forwarder task] ←───┘
//!                               ↓
//!                    ServerConn.reader ──→ dispatcher
//!                    ServerConn.writer ←── dispatcher
//!                               ↓
//!                    [response task] ──→ HTTP GET response ──→ client download
//! ```
//!
//! 三种模式：
//! - **packet-up**：POST `{path}/{session}/{seq}`，body = 单包 payload → push 到 UploadQueue
//! - **stream-up**：POST `{path}/{session}` (无 seq)，body = 流式上传 → push 流式 Reader
//! - **stream-down**：GET `{path}/{session}` → 创建 ServerConn 交给 dispatcher，
//!   reader=UploadQueue（上行数据），writer=HTTP response body（下行数据）
//! - **stream-one**：GET `{path}` (无 session) → 类似 stream-down 但无 session

pub mod dl_stream;
pub mod handler;
pub mod meta;
pub mod session;

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

pub use meta::RequestMetaInfo;
pub use session::{HttpSession, SessionMap};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_transport::connection::Connection;

/// 服务端连接：reader（上行数据）+ writer（下行数据）+ 地址元数据。
///
/// 对应 Go `splitConn`。dispatcher 通过 reader 读客户端上传数据（来自 UploadQueue），
/// 通过 writer 写下行数据（转发到 HTTP GET response body）。
///
/// 直接实现 [`Connection`]（bd n8b4e）：两条管道即 dispatcher 的读写端，不再经
/// `tokio::io::duplex` + 泵任务中转（原形态每 64 KiB 白付一次 read+write + 一次
/// 任务唤醒）。
///
/// `close_signal`：服务端 GET 断开（会话终结）时置位，ServerConn 的 poll_read
/// 随即注入 EOF——对齐 Go hub.go:399 GET handler 退出时的 `conn.Close()`：
/// 客户端断开后整个 splitConn 必须立即终结，而非滞留至 dispatcher 的
/// ConnectionIdle（默认 300s）超时。
/// 机制（issue #22）：粘滞 `AtomicBool` + `AtomicWaker`——close 先发布标志再唤醒
/// 已注册读侧；旧 `Notify` 每次 poll 重建 `Notified` 并在 Pending 时 drop，waiter
/// 被注销后 `notify_waiters` 不保 permit，close 后 pending 读侧唤不醒（丢唤醒）。
#[derive(Clone)]
pub struct ServerConnCloseSignal {
    flag: Arc<std::sync::atomic::AtomicBool>,
    waker: Arc<futures_util::task::AtomicWaker>,
}

impl ServerConnCloseSignal {
    /// 创建配对的关闭信号（一个给 ServerConn，一个给守护方）。
    #[must_use]
    pub fn new() -> (Self, Self) {
        let a = Self {
            flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            waker: Arc::new(futures_util::task::AtomicWaker::new()),
        };
        let b = a.clone();
        (a, b)
    }

    /// 触发关闭（幂等）：先发布粘滞标志，再唤醒已注册的等待者。
    pub fn close(&self) {
        self.flag.store(true, std::sync::atomic::Ordering::Release);
        self.waker.wake();
    }

    fn poll_closed(&mut self, cx: &mut Context<'_>) -> bool {
        if self.flag.load(std::sync::atomic::Ordering::Acquire) {
            return true;
        }
        // 注册后二次检查标志：close 可能落在首次检查与注册之间（其 wake 扑空），
        // store(Release) 先于 wake 发生 ⇒ 二次 Acquire 必能捕获，不会永久 Pending。
        self.waker.register(cx.waker());
        if self.flag.load(std::sync::atomic::Ordering::Acquire) {
            return true;
        }
        false
    }
}

pub struct ServerConn {
    /// 上行数据 reader（UploadQueue → dispatcher）。
    pub reader: Box<dyn AsyncRead + Unpin + Send + Sync>,
    /// 下行数据 writer（dispatcher → HTTP response body）。
    pub writer: Box<dyn AsyncWrite + Unpin + Send + Sync>,
    /// 远端地址。
    pub remote_addr: SocketAddr,
    /// 本地地址。
    pub local_addr: SocketAddr,
    /// 会话终结信号（server GET 断开 → 上行读注入 EOF）。
    pub close_signal: ServerConnCloseSignal,
}

impl AsyncRead for ServerConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.close_signal.poll_closed(cx) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for ServerConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.writer).poll_write(cx, buf)
    }

    /// 向量写转发：`MpscDownlinkWriter` 以此把 `write_multi_buffer` 批（8×8KiB）聚成
    /// 单帧 ≤64 KiB（bd e02mh）。`tokio::io::split` 在 split 时缓存本标志，协议侧
    /// `SequentialWriter` 据此选 vectored 批写路径。
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.writer).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.writer.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.writer).poll_shutdown(cx)
    }
}

impl Connection for ServerConn {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(Some(self.remote_addr))
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(Some(self.local_addr))
    }

    fn tls_readbuf_size(&self) -> usize {
        // bd h8apu：上传流按批交付（hyper h2 chunk ≤16KiB），与 TLS 同档 64KiB
        // 读窗——缺省 8KiB 会把每 16KiB 上传 chunk 劈两次读（R1b 传号后生效）。
        64 * 1024
    }
}

/// 新连接回调（对应 Go `internet.ConnHandler`）。
///
/// 每次 GET（stream-down / stream-one）请求到达时调用，把 ServerConn 交给上层 dispatcher。
pub trait HubConnHandler: Send + Sync {
    /// 接收新连接。dispatcher 在此方法返回后开始读写 ServerConn。
    fn add_conn(&self, conn: ServerConn);
}

#[cfg(test)]
mod vectored_tests {
    use tokio::io::AsyncWriteExt as _;

    use super::*;

    /// bd e02mh 接线锚点：协议层经 `Box<dyn Connection>` → `split` 读到的
    /// `is_write_vectored()` 必须为真，且一次向量批写落在单条池化帧里（否则
    /// `SequentialWriter` 退回逐 8KiB `write_all`，聚合失效）。
    #[tokio::test]
    async fn server_conn_forwards_vectored_writes_as_single_frame() {
        use bytes::Bytes;
        use hyper::body::Frame;

        let (tx, mut rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let (close, _guard) = ServerConnCloseSignal::new();
        let mut conn = ServerConn {
            reader: Box::new(tokio::io::empty()),
            writer: Box::new(crate::hub::dl_stream::MpscDownlinkWriter::new(tx)),
            remote_addr: "127.0.0.1:1".parse().expect("addr"),
            local_addr: "127.0.0.1:2".parse().expect("addr"),
            close_signal: close,
        };
        assert!(conn.is_write_vectored(), "ServerConn 必须转发 vectored capability");

        let a = [0xAAu8; 8 * 1024];
        let b = [0xBBu8; 8 * 1024];
        let slices = [io::IoSlice::new(&a), io::IoSlice::new(&b)];
        let n = conn.write_vectored(&slices).await.expect("vectored write");
        assert_eq!(n, 16 * 1024);
        conn.shutdown().await.expect("shutdown");

        let frame = rx.recv().await.expect("frame").expect("io ok").into_data().expect("data");
        assert_eq!(frame.len(), 16 * 1024);
        assert!(frame[..8 * 1024].iter().all(|&x| x == 0xAA));
        assert!(frame[8 * 1024..].iter().all(|&x| x == 0xBB));
        assert!(rx.recv().await.is_none(), "同一批只产一帧");
    }

    /// bd h8apu：ServerConn 必须报告 64KiB 读窗（VLESS 入站经 R1b 传号按此建读器；
    /// 不实现则缺省 0 → 8KiB 批粒度，16KiB 上传 chunk 被劈两批）。
    #[tokio::test]
    async fn server_conn_reports_read_window() {
        let (tx, _rx) =
            tokio::sync::mpsc::channel::<io::Result<hyper::body::Frame<bytes::Bytes>>>(1);
        let (close, _guard) = ServerConnCloseSignal::new();
        let conn = ServerConn {
            reader: Box::new(tokio::io::empty()),
            writer: Box::new(crate::hub::dl_stream::MpscDownlinkWriter::new(tx)),
            remote_addr: "127.0.0.1:1".parse().expect("addr"),
            local_addr: "127.0.0.1:2".parse().expect("addr"),
            close_signal: close,
        };
        assert_eq!(
            conn.tls_readbuf_size(),
            64 * 1024,
            "ServerConn 读窗口必须为 64KiB（缺省 0 → 8KiB 劈批）"
        );
    }
}

#[cfg(test)]
mod tests {
    /// bd xzg3x：明文/unix `serve` 取窗 = 服务端静态保底（无握手 → 无 RTT 信号，
    /// 不探针）；send_buf 按内存档位（tiny 8MiB、small/medium/large 32MiB，逐档值
    /// 由 `flow_window` 单测四档断言钉住）。削弱窗值必红。
    #[test]
    fn plaintext_serve_windows_equal_pre_fix_static() {
        let win = crate::flow_window::server_windows();
        assert_eq!(win.stream_window, 16 * 1024 * 1024, "修前 initial_stream_window_size");
        assert_eq!(win.connection_window, 32 * 1024 * 1024, "修前 initial_connection_window_size");
        assert_eq!(
            win,
            crate::flow_window::server_fallback(
                xray_frame::budget::plan::MemoryPlan::cached().tier
            )
        );
    }
}
