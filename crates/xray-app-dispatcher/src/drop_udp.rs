//! Go `proxy.DropUDP`（Xray v26.12.22 5d8b2023）移植。
//!
//! VLESS outbound（flow=XRV 且未配 `-udp443`）与 mux XUDP 拒绝 UDP/443 后，
//! 不立即断链，而是先排水入向数据至不活动窗（30+rand(60) 秒）到期再关闭/中断；
//! 否则 QUIC 客户端立刻重连的新 UDP 流可能绕过嗅探。

use std::time::Duration;

use xray_buf::io::{Reader, Writer};

/// VLESS outbound 拒绝 UDP/443 的错误文本（Go `proxy/vless/outbound/outbound.go`）。
///
/// `DialBridge` 据此在拨号失败分支触发 [`drop_udp`]（与 Go `process` 内调用
/// `proxy.DropUDP` 同序）。
pub const XTLS_REJECTED_UDP443: &str = "XTLS rejected UDP/443 traffic";

/// 拒绝 UDP/443 后的不活动窗：Go `time.Duration(30+rand.N(60))*time.Second`。
#[must_use]
pub fn udp443_drop_window() -> Duration {
    Duration::from_secs(30 + rand::random_range(0..60u64))
}

/// 排水 `reader` 直到不活动超过 `window`（每次读到数据重置窗口）或读端结束，
/// 随后中断 `reader` 并关闭 `writer`（Go `DropUDP` + handler 收口）。
///
/// 取消安全：future 被丢弃时 `LinkCloser` 的 `Drop` 实现仍中断 reader、关闭 writer
/// （对应 Go `context.AfterFunc(ctx, common.Interrupt(reader))`）。
pub async fn drop_udp(reader: Box<dyn Reader>, writer: Box<dyn Writer>, window: Duration) {
    let mut closer = LinkCloser { reader: Some(reader), writer: Some(writer) };
    while let Some(reader) = closer.reader.as_mut() {
        match tokio::time::timeout(window, reader.read_multi_buffer()).await {
            Ok(Ok(_discarded)) => {}, // 活动重置不活动窗（Go buf.UpdateActivity）
            Ok(Err(_)) | Err(_) => break,
        }
    }
    closer.close();
}

struct LinkCloser {
    reader: Option<Box<dyn Reader>>,
    writer: Option<Box<dyn Writer>>,
}

impl LinkCloser {
    fn close(&mut self) {
        if let Some(writer) = self.writer.take() {
            writer.shutdown();
        }
        if let Some(reader) = self.reader.take() {
            reader.interrupt();
        }
    }
}

impl Drop for LinkCloser {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        task::{Context, Poll},
    };

    use xray_buf::multi::MultiBuffer;

    use super::*;

    fn mb(data: &[u8]) -> MultiBuffer {
        let mut m = MultiBuffer::new();
        m.merge_bytes(data);
        m
    }

    #[test]
    fn udp443_drop_window_matches_go_bounds() {
        for _ in 0..128 {
            let secs = udp443_drop_window().as_secs();
            assert!((30..=89).contains(&secs), "window outside Go 30+rand(60): {secs}");
        }
    }

    /// 不活动窗到期后中断 reader、关闭 writer；读出的数据被丢弃且重置窗口。
    #[tokio::test(start_paused = true)]
    async fn drop_udp_drains_until_inactivity_then_closes_both_legs() {
        let (up_r, mut up_w) = xray_buf::pipe::new();
        let (mut dn_r, dn_w) = xray_buf::pipe::new();
        let window = Duration::from_secs(10);
        let task = tokio::spawn(drop_udp(Box::new(up_r), Box::new(dn_w), window));

        up_w.write_multi_buffer(mb(b"quic-1")).await.expect("write drained while rejecting");
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(6)).await;
        up_w.write_multi_buffer(mb(b"quic-2")).await.expect("write drained while rejecting");
        tokio::task::yield_now().await;
        // 距末次活动 6s（总 12s > 10s）：活动已重置窗口，任务仍存活。
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(!task.is_finished(), "activity must reset the inactivity window");

        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("drain task must finish after inactivity")
            .expect("join ok");

        let read = dn_r.read_multi_buffer().await;
        assert!(read.is_err(), "writer must shut down after window: {read:?}");
        let write = up_w.write_multi_buffer(mb(b"late")).await;
        assert!(write.is_err(), "reader must interrupt after window: {write:?}");
    }

    /// 取消（future 被丢弃）：仍须中断 reader、关闭 writer。
    #[tokio::test]
    async fn drop_udp_cancel_closes_both_legs() {
        let (up_r, mut up_w) = xray_buf::pipe::new();
        let (mut dn_r, dn_w) = xray_buf::pipe::new();
        let mut fut = Box::pin(drop_udp(Box::new(up_r), Box::new(dn_w), Duration::from_secs(30)));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        drop(fut);

        let read = dn_r.read_multi_buffer().await;
        assert!(read.is_err(), "writer must shut down on cancel: {read:?}");
        let write = up_w.write_multi_buffer(mb(b"late")).await;
        assert!(write.is_err(), "reader must interrupt on cancel: {write:?}");
    }
}
