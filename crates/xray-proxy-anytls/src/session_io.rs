//! `anytls::Session` → `AsyncRead` / `AsyncWrite` 适配（ADR P-6 服务端面）。
//!
//! `anytls::Session` 只暴露 `async fn read/write(&self, ...)`（非 tokio trait），
//! 其 future 借用 caller 的 buf，不能在 `poll_*` 里现起现熄（借用无法存进 self）。
//! 本适配器把在途 future 缓存在自身字段（`HysteriaConn` 同款手法），future 自持
//! 一块 scratch、完成时连缓冲一起归还 → `Pending` 后重入同一 future，稳态零分配。
//!
//! 服务端原先用 `tokio::io::duplex(64KiB) + pump 任务` 桥接：那条路每方向多一次
//! 中转拷贝（duplex 环形缓冲）加一次 task 唤醒，且每 session 常驻 64 KiB 环。
//! 此处直连省掉两者；`poll_shutdown` 不发帧——FIN 与 socket 收尾仍由
//! [`crate::server::finish_session`] 统一执行（与桥接期语义一致）。
//!
//! **单读者纪律**：anytls session 的管道是单读者语义（`PipeReader::read` 等待
//! 期把 receiver 取出），而排水循环会在槽内留在途 future——一个
//! `SessionReader` 实例必须独占读一个 session 管道直到用完，禁与
//! `session.read` 直读或第二个 `SessionReader` 混用（双读者 = 数据被遗弃
//! future 吞掉 /「Pipe reader already in use」，server.rs 回归测试实证）。
//! 同一会话的所有读必须路由过同一个实例（见 `server::run_session` 三分支）。

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use anytls::proxy::session::Session;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 单次搬运上界：与旧 duplex 泵的 8 KiB 块一致（保 wire 上 PSH 帧长分布不变）。
const CHUNK: usize = 8 * 1024;

/// 在途 read future：完成时交出 `(结果, scratch)`——scratch 归还槽内复用。
type ReadFut = Pin<Box<dyn Future<Output = (io::Result<usize>, Vec<u8>)> + Send>>;

/// 在途 write future：完成时交出 `(结果, 缓冲, 已接受字节数)`。
type WriteFut = Pin<Box<dyn Future<Output = (io::Result<usize>, Vec<u8>, usize)> + Send>>;

/// `Session` → `AsyncRead`。
///
/// `Session::read` 只接受 `&mut [u8]`，落不进 `ReadBuf` 的未填充区，故每次读入
/// 常驻 scratch 再拷给 caller（每块 1 次 memcpy，是这条路的下限）。
///
/// 排水循环：管道里已到达的帧在一次 `poll_read` 内连续取净，凑满 caller 的
/// `ReadBuf`（窗口 = [`crate::READ_WINDOW`]）才返回；管道取空后在途 future 留在
/// 槽内，已交付的字节先行返回。帧到达节奏不变、wire 零变化——只是把「一帧一次
/// poll」改成「一批一次 poll」，配对裸 TCP 写腿按批写、系统调用数随批同降。
pub(crate) struct SessionReader {
    session: Arc<Session>,
    reading: Option<ReadFut>,
    scratch: Vec<u8>,
    /// 已读出但尚未交付的字节区间 `scratch[pos..pos + len]`。
    ///
    /// 在途读的尺寸按发起时的 `ReadBuf::remaining()` 定；父 future 被取消后若以更小
    /// 的 `ReadBuf` 重入，多读的部分留在这里下一次交付（否则 `put_slice` 越界 panic）。
    pos: usize,
    len: usize,
    /// 已见 EOF（FIN/关闭）。sticky：pipe 在 StreamEnd 事件被消费后对后续
    /// `read` 只会 Pending，不粘住会把「交付数据的那次 poll 吃掉 EOF」变成
    /// 下次 poll 永久挂起。
    eof: bool,
    /// 已交付过数据后收到的读错误：数据先回给 caller（返回 `Err` 会作废本次
    /// `ReadBuf` 内容），错误留到下一次 `poll_read` 上报。
    pending_err: Option<io::Error>,
}

impl SessionReader {
    pub(crate) fn new(session: Arc<Session>) -> Self {
        Self {
            session,
            reading: None,
            scratch: Vec::new(),
            pos: 0,
            len: 0,
            eof: false,
            pending_err: None,
        }
    }
}

impl AsyncRead for SessionReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }
        let mut delivered = 0usize;
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            // 先交付上一轮遗留字节（父 future 取消后以小 ReadBuf 重入的场景）。
            if this.len > 0 {
                let take = this.len.min(buf.remaining());
                buf.put_slice(&this.scratch[this.pos..this.pos + take]);
                this.pos += take;
                this.len -= take;
                delivered += take;
                if this.len == 0 {
                    this.pos = 0;
                }
                continue;
            }
            if this.reading.is_none() {
                let n = buf.remaining().min(CHUNK);
                let mut scratch = std::mem::take(&mut this.scratch);
                if scratch.len() < n {
                    scratch.resize(n, 0);
                }
                let session = Arc::clone(&this.session);
                this.reading = Some(Box::pin(async move {
                    let read = session.read(&mut scratch[..n]).await;
                    (read, scratch)
                }));
            }
            let polled =
                this.reading.as_mut().expect("reading set above when None").as_mut().poll(cx);
            match polled {
                // 管道暂时取空：已交付的字节先返回，在途 future 留槽内下轮续读。
                Poll::Pending => {
                    return if delivered > 0 { Poll::Ready(Ok(())) } else { Poll::Pending };
                },
                Poll::Ready((read, scratch)) => {
                    this.reading = None;
                    this.scratch = scratch;
                    this.pos = 0;
                    this.len = 0;
                    match read {
                        // 0 字节 = session 已 FIN/关闭 → EOF（不填 buf）
                        Ok(0) => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        },
                        Ok(n) => {
                            let take = n.min(buf.remaining());
                            buf.put_slice(&this.scratch[..take]);
                            this.pos = take;
                            this.len = n - take;
                            delivered += take;
                            if this.len == 0 {
                                this.pos = 0;
                            }
                            // 继续循环：管道里还有已到达的帧就继续凑批。
                        },
                        Err(e) => {
                            return if delivered > 0 {
                                this.pending_err = Some(e);
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Ready(Err(e))
                            };
                        },
                    }
                },
            }
        }
    }
}

/// `Session` → `AsyncWrite`。
///
/// `Session::write` 一次调用 = 一个 PSH 帧，故每次只接受至多 [`CHUNK`] 字节
/// （与桥接期 8 KiB 搬运块同尺寸）；调用方拿到短写后自行续写。
pub(crate) struct SessionWriter {
    session: Arc<Session>,
    writing: Option<WriteFut>,
    scratch: Vec<u8>,
}

impl SessionWriter {
    pub(crate) fn new(session: Arc<Session>) -> Self {
        Self { session, writing: None, scratch: Vec::new() }
    }
}

impl AsyncWrite for SessionWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // 在途写在飞：先驱动它。调用方按短写续传，返回的字节数属于在途那次。
        if this.writing.is_some() {
            let polled = this.writing.as_mut().expect("checked is_some").as_mut().poll(cx);
            return match polled {
                Poll::Pending => Poll::Pending,
                Poll::Ready((res, scratch, n)) => {
                    this.writing = None;
                    this.scratch = scratch;
                    // 在途帧按上一轮 buf 尺寸收下；调用方换更小的 buf 重入 = 违反
                    // 「同一 buffer 续写」契约 → 显式失败，禁静默少报造成数据错位。
                    if res.is_ok() && n > buf.len() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "anytls session write: sticky write retried with a shorter buffer",
                        )));
                    }
                    Poll::Ready(res.map(|_| n))
                },
            };
        }
        let n = buf.len().min(CHUNK);
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut scratch = std::mem::take(&mut this.scratch);
        scratch.clear();
        scratch.extend_from_slice(&buf[..n]);
        let session = Arc::clone(&this.session);
        this.writing = Some(Box::pin(async move {
            let res = session.write(&scratch).await;
            (res, scratch, n)
        }));
        // 首次 poll 立刻驱动一次：帧入队通常即刻完成，省一次额外唤醒。
        let polled = this.writing.as_mut().expect("writing set above").as_mut().poll(cx);
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready((res, scratch, n)) => {
                this.writing = None;
                this.scratch = scratch;
                Poll::Ready(res.map(|_| n))
            },
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // `Session::write` 返回即帧已入 session 发送队列，无本地缓冲可 flush。
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // FIN / 本地半关 / socket 收尾由 `finish_session` 统一执行（单次、有序）。
        Poll::Ready(Ok(()))
    }
}
// 测试经 client role session（recv_loop 已 spawn）+ 原始 PSH 帧注入，直接锁
// 排水循环行为：一帧一 poll 的旧形态被「一次 poll 排净已到达帧」取代。
#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anytls::{
        AsyncReadWrite, DialOutFunc,
        proxy::session::{Client as SessionClient, DEFAULT_SID},
        runtime::DefaultPaddingFactory,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    /// client role session + duplex 对端半：对端写原始 PSH 帧（绕过 TLS/认证面，
    /// 帧边界由测试全权控制），client 侧 recv_loop 把它们送进 session 管道。
    async fn test_session_with_peer() -> (Arc<Session>, tokio::io::DuplexStream) {
        let (client_side, peer_side) = tokio::io::duplex(64 * 1024);
        // Arc<Mutex<Option<_>>>：DialOutFunc 是 Fn（可能多次拨号），async move 内
        // 每次克隆一份 Arc 消费剩余的 duplex 半。
        let cell: std::sync::Arc<std::sync::Mutex<Option<Box<dyn AsyncReadWrite>>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Some(Box::new(client_side))));
        let dial_out: DialOutFunc = Box::new(move || {
            let cell = std::sync::Arc::clone(&cell);
            Box::pin(async move {
                cell.lock().expect("dial cell poisoned").take().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::NotConnected, "dial already used")
                })
            })
        });
        let client = SessionClient::new(
            dial_out,
            DefaultPaddingFactory::load(),
            Duration::from_secs(30),
            Duration::from_secs(60),
            0,
        );
        let session = tokio::time::timeout(Duration::from_secs(5), client.create_stream())
            .await
            .expect("create_stream timed out")
            .expect("create_stream failed");
        (session, peer_side)
    }

    /// 原始 PSH 帧：cmd(1) || sid(4) || len(2) || payload（frame.rs 线格式）。
    fn psh_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(7 + payload.len());
        frame.push(2u8); // Command::Psh
        frame.extend_from_slice(&DEFAULT_SID.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[tokio::test]
    async fn poll_read_drains_multiple_queued_frames_in_one_poll() {
        let (session, mut peer) = test_session_with_peer().await;
        let mut reader = SessionReader::new(Arc::clone(&session));

        // 3 个独立 1KiB PSH 帧全部到齐后再读。
        for i in 0..3u8 {
            peer.write_all(&psh_frame(&[i; 1024])).await.expect("inject frame failed");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut buf = vec![0u8; crate::READ_WINDOW];
        let n = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut buf))
            .await
            .expect("read timed out")
            .expect("read failed");
        assert_eq!(n, 3 * 1024, "一次 poll_read 应排净 3 个已到达帧（旧形态只回 1 帧）");
        for i in 0..3usize {
            assert!(
                buf[i * 1024..(i + 1) * 1024].iter().all(|&b| b == i as u8),
                "帧边界必须保持：第 {i} 帧内容应整体一致"
            );
        }
    }

    #[tokio::test]
    async fn poll_read_delivers_leftover_across_small_reads() {
        let (session, mut peer) = test_session_with_peer().await;
        let mut reader = SessionReader::new(Arc::clone(&session));

        peer.write_all(&psh_frame(&[9u8; 2048])).await.expect("inject frame failed");
        tokio::time::sleep(Duration::from_millis(100)).await;

        // 小 ReadBuf 连读：帧内剩余字节必须按遗留区间正确续交。
        for k in 0..4 {
            let mut small = [0u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut small))
                .await
                .expect("read timed out")
                .expect("read failed");
            assert_eq!(n, 512, "第 {k} 次小读应拿满 512B");
            assert!(small.iter().all(|&b| b == 9), "第 {k} 次小读内容应一致");
        }
    }

    #[tokio::test]
    async fn poll_read_reports_eof_after_drained_frames() {
        let (session, mut peer) = test_session_with_peer().await;
        let mut reader = SessionReader::new(Arc::clone(&session));

        peer.write_all(&psh_frame(&[7u8; 2048])).await.expect("inject frame failed");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut buf = vec![0u8; crate::READ_WINDOW];
        let n = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut buf))
            .await
            .expect("read timed out")
            .expect("read failed");
        assert_eq!(n, 2048, "EOF 前已到达的帧必须先交付");

        drop(peer);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let n2 = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut buf))
            .await
            .expect("second read timed out")
            .expect("second read failed");
        assert_eq!(n2, 0, "排空后下一次读必须回到 EOF（不得永久挂起）");
    }
}
