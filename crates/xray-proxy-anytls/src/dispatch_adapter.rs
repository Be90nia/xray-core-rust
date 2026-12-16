//! AnyTLS 服务端 `DispatchHandler` 适配器：把 fire-and-forget 调度翻译成
//! 「Link 双侧都结束」的阻塞完成语义（GH #602）。
//!
//! 生产 default handler（`InboundDispatchHandler`）调 `dispatch_link` 后
//! 立即返回（内部已 spawn）。AnyTLS 服务端把 `dispatch(..).await` 的返回当
//! 作整条 session 结束（随后 `finish_session` 发 FIN + 关 TCP）。共享 bridge
//! 对 TCP 半关闭是方向性的：一侧 EOF 只 `shutdown_flush()` 对向 writer 并
//! 继续保留另一侧的 `uplink_only` / `downlink_only` 宽限窗，因此单个 writer
//! 的 `shutdown`/`shutdown_flush` **不是**整条 Link 完成。
//!
//! 本适配器给 Link 两侧各套一个 Drop 哨兵：reader 归 bridge 上行读泵、
//! writer 归下行写泵；bridge 的 `join!` 四腿结束或任务取消后两侧都会 drop。
//! 只有双侧都结束（每侧恰好记一次）才触发完成信号，避免首半关闭提前收尾。

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use parking_lot::Mutex;
use tokio::sync::oneshot;
use xray_app_dispatcher::{DispatchHandler, default::PinFuture};
use xray_buf::{
    io::{Reader, Writer},
    multi::MultiBuffer,
};
use xray_common::net::destination::Destination;
use xray_transport::link::Link;

/// 把 fire-and-forget 的 [`DispatchHandler`] 适配成「Link 双侧完成才
/// resolve」的阻塞语义（Go `Handler.Dispatch` 契约）。
pub struct DispatchUntilLinkClosed {
    inner: Arc<dyn DispatchHandler>,
}

impl DispatchUntilLinkClosed {
    /// 包装 inner handler（通常是生产 fire-and-forget default handler）。
    #[must_use]
    pub fn new(inner: Arc<dyn DispatchHandler>) -> Self {
        Self { inner }
    }
}

impl std::fmt::Debug for DispatchUntilLinkClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DispatchUntilLinkClosed").field("tag", &self.inner.tag()).finish()
    }
}

impl DispatchHandler for DispatchUntilLinkClosed {
    fn tag(&self) -> &str {
        self.inner.tag()
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        let inner = Arc::clone(&self.inner);
        let dest = dest.clone();
        Box::pin(async move {
            let (tx, rx) = oneshot::channel::<()>();
            let completion = Arc::new(LinkCompletion::new(tx));
            let link = Link::new(
                Box::new(SignalReader { inner: link.reader, completion: Arc::clone(&completion) }),
                Box::new(SignalWriter { inner: link.writer, completion }),
            );
            inner.dispatch(&dest, link).await;
            // inner 是 fire-and-forget（已 spawn）；等 Link 双侧都结束再返回。
            let _ = rx.await;
        })
    }
}

/// Link 双侧完成状态：每侧只记一次，双侧齐了才 fire 一次。
struct LinkCompletion {
    state: Mutex<LinkCompletionState>,
}

struct LinkCompletionState {
    reader_done: bool,
    writer_done: bool,
    tx: Option<oneshot::Sender<()>>,
}

impl LinkCompletion {
    fn new(tx: oneshot::Sender<()>) -> Self {
        Self {
            state: Mutex::new(LinkCompletionState {
                reader_done: false,
                writer_done: false,
                tx: Some(tx),
            }),
        }
    }

    fn mark_reader_done(&self) {
        self.mark(true);
    }

    fn mark_writer_done(&self) {
        self.mark(false);
    }

    fn mark(&self, is_reader: bool) {
        let mut state = self.state.lock();
        let done = if is_reader { &mut state.reader_done } else { &mut state.writer_done };
        if *done {
            return;
        }
        *done = true;
        if state.reader_done && state.writer_done {
            if let Some(tx) = state.tx.take() {
                let _ = tx.send(());
            }
        }
    }
}

/// reader 哨兵：转发全部读语义，Drop 时记 reader 侧结束。
struct SignalReader {
    inner: Box<dyn Reader>,
    completion: Arc<LinkCompletion>,
}

impl Reader for SignalReader {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>> {
        self.inner.read_multi_buffer()
    }

    fn poll_read_multi_buffer(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<xray_buf::io::Result<MultiBuffer>> {
        self.inner.poll_read_multi_buffer(cx)
    }

    fn close(&mut self) {
        self.inner.close();
    }

    fn interrupt(&self) {
        self.inner.interrupt();
    }

    fn is_pipe_reader(&self) -> bool {
        self.inner.is_pipe_reader()
    }
}

impl Drop for SignalReader {
    fn drop(&mut self) {
        self.completion.mark_reader_done();
    }
}

/// writer 哨兵：转发全部写语义，Drop 时记 writer 侧结束。
///
/// `shutdown`/`shutdown_flush` 只是本向半关闭（bridge 对端读侧 EOF 时会
/// 调用），不触发完成。
struct SignalWriter {
    inner: Box<dyn Writer>,
    completion: Arc<LinkCompletion>,
}

impl Writer for SignalWriter {
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
        self.inner.write_multi_buffer(mb)
    }

    fn poll_write_multi_buffer(
        &mut self,
        cx: &mut Context<'_>,
        mb: &mut MultiBuffer,
    ) -> Poll<xray_buf::io::Result<()>> {
        self.inner.poll_write_multi_buffer(cx, mb)
    }

    fn shutdown(&self) {
        self.inner.shutdown();
    }

    fn shutdown_flush(&mut self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        self.inner.shutdown_flush()
    }
}

impl Drop for SignalWriter {
    fn drop(&mut self) {
        self.completion.mark_writer_done();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use xray_common::net::{address::Address, network::Network, port::Port};

    use super::*;

    #[derive(Debug, Default)]
    struct CaptureLink {
        link: Mutex<Option<Link>>,
    }

    impl DispatchHandler for CaptureLink {
        fn tag(&self) -> &str {
            "capture"
        }

        fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
            *self.link.lock() = Some(link);
            Box::pin(async {})
        }
    }

    fn dest() -> Destination {
        Destination::new(Address::new_domain("example.com"), Port::new(443), Network::TCP)
    }

    fn dummy_link() -> Link {
        Link::new(
            xray_buf::io::new_reader(std::io::Cursor::new(Vec::<u8>::new())),
            xray_buf::io::new_writer(Vec::<u8>::new()),
        )
    }

    async fn assert_pending(fut: &mut PinFuture<()>, why: &str) {
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut *fut).await.is_err(),
            "dispatch resolved early: {why}"
        );
    }

    /// 远端半关闭 → bridge 对 link.writer 调 shutdown_flush，但 reader 仍
    /// 在 pump 上行：dispatch 不得 resolve，直到 reader 也结束（GH #602）。
    #[tokio::test]
    async fn writer_half_close_waits_for_reader_side() {
        let capture = Arc::new(CaptureLink::default());
        let adapter = DispatchUntilLinkClosed::new(capture.clone());
        let mut fut = adapter.dispatch(&dest(), dummy_link());
        assert_pending(&mut fut, "inner dispatch stores link and waits").await;

        let link = capture.link.lock().take().expect("inner consumed link");
        let Link { reader, mut writer } = link;
        writer.shutdown();
        writer.shutdown_flush().await.expect("inner shutdown_flush ok");
        assert_pending(&mut fut, "writer shutdown_flush must not complete").await;
        drop(writer);
        assert_pending(&mut fut, "writer drop alone must not complete").await;
        drop(reader);
        tokio::time::timeout(Duration::from_secs(1), fut)
            .await
            .expect("both sides terminal must resolve dispatch");
    }

    /// 反向半关闭对称：reader 先结束（客户端 EOF），writer 仍在下行排空时
    /// dispatch 保持 pending；writer drop 后才完成。
    #[tokio::test]
    async fn reader_side_finish_waits_for_writer_side() {
        let capture = Arc::new(CaptureLink::default());
        let adapter = DispatchUntilLinkClosed::new(capture.clone());
        let mut fut = adapter.dispatch(&dest(), dummy_link());
        assert_pending(&mut fut, "inner dispatch stores link and waits").await;

        let link = capture.link.lock().take().expect("inner consumed link");
        let Link { reader, mut writer } = link;
        drop(reader);
        assert_pending(&mut fut, "reader drop alone must not complete").await;
        writer.shutdown();
        writer.shutdown_flush().await.expect("inner shutdown_flush ok");
        assert_pending(&mut fut, "writer shutdown_flush still must not complete").await;
        drop(writer);
        tokio::time::timeout(Duration::from_secs(1), fut)
            .await
            .expect("both sides terminal must resolve dispatch");
    }
}
