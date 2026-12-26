//! VLESS ENC 输出连接适配器。
//!
//! 把 `Box<dyn EncryptionConn>` 包成 `Box<dyn xray_transport::connection::Connection>`，
//! 使生产路径 make_dial_fn 套上 ENC 层后仍能返回 transport `Connection`。
//!
//! 对应 Go `encryption.Handshake` 返回 `*CommonConn`（即 `net.Conn`），Go 端直接用；
//! Rust 端因 transport 层用 trait object，需要 adapter。
//!
//! 地址信息：底层可能不知道（ws/grpc/httpupgrade 包装后丢原始 SocketAddr），
//! 返回 Ok(None)（与 VisionConn 同样保守，见 encryption/vision_conn.rs:249）。
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_transport::connection::Connection;

use crate::encryption::EncryptionConn;

/// 把 `Box<dyn EncryptionConn>` 适配为 `xray_transport::connection::Connection`。
///
/// 注意：tokio 提供 `impl<T: AsyncRead + ?Sized> AsyncRead for Box<T>` 的 blanket impl，
/// 因此 `&mut Box<dyn EncryptionConn>` 本身已是 `AsyncRead + AsyncWrite`。
/// 这里再加 Connection 的 addr/close_* 方法即可。
pub struct EncConnectionAdapter {
    inner: Box<dyn EncryptionConn>,
}

impl EncConnectionAdapter {
    pub fn new(inner: Box<dyn EncryptionConn>) -> Self {
        Self { inner }
    }
}

impl AsyncRead for EncConnectionAdapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // EncryptionConn: Unpin → &mut self.inner is Unpin → Pin::new is safe.
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for EncConnectionAdapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        // 转发 vectored 写（bd 64wlg）：CommonConn 把整批切片合并成一条 ENC record，
        // 不转发则默认逐片 poll_write 把 2×8KiB 拆成两条 8KiB record。
        Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl Connection for EncConnectionAdapter {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn tls_readbuf_size(&self) -> usize {
        // 转发 ENC 层的读批窗口（bd 64wlg）：CommonConn 承接握手时捕获的内层
        // 连接窗口；不转发时桥层读器退回 8KiB，批内多 record 合并无窗可填。
        self.inner.tls_readbuf_size()
    }

    fn close_read(&mut self) -> io::Result<()> {
        // 加密层没有原生 shutdown 读半边的概念；默认 no-op 与 tls 等高层一致。
        Ok(())
    }

    fn close_write(&mut self) -> io::Result<()> {
        // 同上；上层若需要 shutdown 请调 AsyncWrite::poll_shutdown。
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use xray_buf::io::new_reader_with_capacity;

    use super::*;
    use crate::{
        encoding::{VERSION, client::ResponseHeaderReader},
        encryption::{aead::Aead, common_conn::CommonConn, vision_conn::VisionConn},
    };

    fn common_conn(io: DuplexStream, readbuf: usize) -> CommonConn<DuplexStream> {
        CommonConn::new(
            io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        )
        .with_inner_readbuf(readbuf)
    }

    /// bd 64wlg 负向对照：删掉 `EncConnectionAdapter::tls_readbuf_size` 转发 →
    /// 64KiB 断言回落缺省 0 必红（桥层读器退回 8KiB）。
    #[tokio::test]
    async fn enc_adapter_forwards_readbuf_window() {
        let (io, _peer) = tokio::io::duplex(64 * 1024);
        let adapter = EncConnectionAdapter::new(Box::new(common_conn(io, 64 * 1024)));
        assert_eq!(adapter.tls_readbuf_size(), 64 * 1024, "内层 64KiB 读窗必须透传");

        let (io0, _peer0) = tokio::io::duplex(64 * 1024);
        let adapter0 = EncConnectionAdapter::new(Box::new(common_conn(io0, 0)));
        assert_eq!(adapter0.tls_readbuf_size(), 0, "0 窗保持池化 8KiB 缺省");
    }

    /// bd 64wlg：客户端出站链 `VisionConn(ResponseHeaderReader(EncConnectionAdapter(
    /// CommonConn)))` 的读窗逐层透传到最外层（`Connection::tls_readbuf_size`）；
    /// 任一环断链即回归 0 → 桥层退回 8KiB。
    #[tokio::test]
    async fn vision_enc_chain_forwards_readbuf_window() {
        let (io, _peer) = tokio::io::duplex(64 * 1024);
        let adapter: Box<dyn Connection> =
            Box::new(EncConnectionAdapter::new(Box::new(common_conn(io, 64 * 1024))));
        let vision = VisionConn::new(ResponseHeaderReader::new(adapter, VERSION), vec![0xAB; 16]);
        assert_eq!(vision.tls_readbuf_size(), 64 * 1024, "整条客户端链必须透传读窗");

        let (io0, _peer0) = tokio::io::duplex(64 * 1024);
        let adapter0: Box<dyn Connection> =
            Box::new(EncConnectionAdapter::new(Box::new(common_conn(io0, 0))));
        let vision0 = VisionConn::new(ResponseHeaderReader::new(adapter0, VERSION), vec![0xAB; 16]);
        assert_eq!(vision0.tls_readbuf_size(), 0, "0 窗不放大");
    }

    /// 内层连接（模拟 TLS 等报告读窗的传输连接）。
    struct WindowConn {
        inner: DuplexStream,
        window: usize,
    }

    impl AsyncRead for WindowConn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for WindowConn {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl Connection for WindowConn {
        fn remote_addr(&self) -> io::Result<Option<std::net::SocketAddr>> {
            Ok(None)
        }

        fn local_addr(&self) -> io::Result<Option<std::net::SocketAddr>> {
            Ok(None)
        }

        fn tls_readbuf_size(&self) -> usize {
            self.window
        }
    }

    /// bd 64wlg：读窗 0 vs >0 两条路径的首批交付容量——>0 时一次交付两条
    /// 8KiB ENC record（16KiB 一批），0 仍为 8KiB 一批。
    /// 负向对照：删掉窗口透传或 CommonConn 批内合并 → 64KiB 首条断言回落 8192 必红。
    #[tokio::test]
    async fn client_enc_readbuf_wires_into_first_batch() {
        async fn first_batch(window: usize) -> usize {
            let (inner_io, peer_io) = tokio::io::duplex(64 * 1024);
            let enc: Box<dyn EncryptionConn> = Box::new(
                CommonConn::new(
                    WindowConn { inner: inner_io, window },
                    Aead::new(b"ctx", b"k", true),
                    Aead::new(b"ctx", b"k", true),
                    true,
                    b"k".to_vec(),
                )
                .with_inner_readbuf(window),
            );
            let adapter: Box<dyn Connection> = Box::new(EncConnectionAdapter::new(enc));
            let conn = ResponseHeaderReader::new(adapter, VERSION);
            let readbuf = conn.tls_readbuf_size();

            // 对端：VLESS 响应头一条 2B record + 16KiB 载荷两条 8KiB record，
            // 全部写完再让客户端读（下行数据成批到达）。
            let mut peer = CommonConn::new(
                peer_io,
                Aead::new(b"ctx", b"k", true),
                Aead::new(b"ctx", b"k", true),
                true,
                b"k".to_vec(),
            );
            peer.write_all(&[VERSION, 0]).await.unwrap();
            peer.flush().await.unwrap();
            let payload: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
            peer.write_all(&payload).await.unwrap();
            peer.flush().await.unwrap();
            drop(peer);

            let mut reader = new_reader_with_capacity(conn, readbuf);
            let mb = tokio::time::timeout(Duration::from_secs(5), reader.read_multi_buffer())
                .await
                .expect("首批读不得挂死")
                .expect("读首批");
            mb.len()
        }

        assert_eq!(first_batch(64 * 1024).await, 16 * 1024, "64KiB 读窗首批 = 两条 ENC record");
        assert_eq!(first_batch(0).await, 8 * 1024, "0 窗缺省首批 = 单条 8KiB record");
    }

    /// bd 64wlg：适配器转发 vectored 写 → CommonConn 把 2×8KiB 批合并成一条
    /// 16KiB ENC record，对端一次读交付 16KiB（不转发则回落逐片 8KiB）。
    /// 负向对照：删掉适配器 poll_write_vectored/is_write_vectored 转发 →
    /// `is_write_vectored` 断言与 16KiB 断言必红。
    #[tokio::test]
    async fn enc_adapter_forwards_vectored_coalescing_to_common_conn() {
        let (adapter_io, peer_io) = tokio::io::duplex(64 * 1024);
        let enc: Box<dyn EncryptionConn> = Box::new(common_conn(adapter_io, 0));
        let mut adapter = EncConnectionAdapter::new(enc);
        assert!(adapter.is_write_vectored(), "适配器必须转发内层 vectored 能力");

        let mut peer = CommonConn::new(
            peer_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let a = vec![0x11u8; 8 * 1024];
        let b = vec![0x22u8; 8 * 1024];
        let mut out = vec![0u8; 16 * 1024];
        let slices = [std::io::IoSlice::new(&a), std::io::IoSlice::new(&b)];
        let (written, nread) = tokio::join!(adapter.write_vectored(&slices), peer.read(&mut out));
        assert_eq!(written.unwrap(), 16 * 1024, "2×8KiB 切片必须合成一条 16KiB record");
        assert_eq!(nread.unwrap(), 16 * 1024, "对端一批读回整条 16KiB record");
        assert_eq!(&out[..8 * 1024], &a[..]);
        assert_eq!(&out[8 * 1024..], &b[..]);
    }
}
