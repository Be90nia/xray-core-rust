//! 下行 body 直推：dispatcher 写半 → `mpsc<Bytes>` → hyper body `Frame::data`。
//!
//! C3（campaign-plan §4.5）删掉原 `tokio::io::duplex(64KiB)` 中转环后，下行只余
//! `MpscDownlinkWriter`（AsyncWrite → mpsc）→ body 流 → hyper。原中转层的两条职责由
//! 本件接回：
//!
//! - **帧缓冲池化（bd gbtw0）**：每帧从 64 KiB 共享块池（`pool_stream` 的 `UPLINK_CHUNK`
//!   class）借块拷贝、`Bytes::from_owner` 交付——hyper 释放帧时句柄 Drop
//!   按已写区清零并回池，稳态零堆分配（替代每帧 `Bytes::copy_from_slice`）。
//! - **64 KiB 聚批（bd e02mh）**：① `poll_write_vectored`（`is_write_vectored()=true`）
//!   把一次向量写里的全部切片拷进同一条 ≤64 KiB 帧（trojan `SequentialWriter` 的
//!   `write_multi_buffer` 批 / VLESS `CoalescingWriter` 的 vectored 直通 / SS 头+体 两段）；②
//!   `DownlinkFrameStream` 合并 mpsc 里**已就绪**的相邻数据帧到 ≤64 KiB
//!   （单帧直通零拷贝、绝不等待新帧 ⇒ 零新增延迟）——非 vectored 写者（vmess 16 KiB chunk 帧、SS
//!   拆段）在背压积压时并成 64 KiB 帧。wire 字节内容与顺序不变。
//!
//! `PoolStream` 本体（池化读流）仍被 dialer 上行消费（`UPLINK_CHUNK`）；下行帧与其
//! 共享同一 64 KiB class 池（进程级一份，预算 `POOL_BYTE_BUDGET`）。
//!
//! 留主仓（方向件）：依赖 hyper `Frame` / `bytes::Bytes`，不上浮。

use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::Stream;
use hyper::body::Frame;
use skeleton_infra::{ObjectPool, Owned};
use tokio::{
    io::AsyncWrite,
    sync::mpsc::{self, OwnedPermit, error::TrySendError},
};

use crate::pool_stream::{self, UPLINK_CHUNK};

/// 下行单帧字节上限 = 共享块池 class 大小（64 KiB）。
pub(crate) const DOWNLINK_CHUNK: usize = UPLINK_CHUNK;

/// 满仓时的容量预约 future：**必须跨 poll 存活**（bd 34nk 同族——每次 poll 重建会
/// 在 Drop 时撤掉 waker 注册，满仓后容量释放无人唤醒 ⇒ 写半永久停摆）。
/// std Mutex 为满足 `ServerConn.writer` 的 `Sync` 箱子界（future 本身非 Sync）；
/// 单写者独占，锁无争用。
type ReserveOut =
    std::result::Result<OwnedPermit<io::Result<Frame<Bytes>>>, mpsc::error::SendError<()>>;
type ReserveFut = Pin<Box<dyn Future<Output = ReserveOut> + Send>>;

/// `ServerConn.writer` 的 mpsc 载体：dispatcher 侧 AsyncWrite → body 侧 `Frame::data`。
pub(crate) struct MpscDownlinkWriter {
    /// `None` = 已 shutdown（发送半关闭：rx 排空既有帧后 EOF）。
    tx: Option<mpsc::Sender<io::Result<Frame<Bytes>>>>,
    /// 在途容量预约（满仓时挂起等待，waker 注册于 mpsc；Ready 即取即还）。
    reserve: Option<std::sync::Mutex<ReserveFut>>,
    /// 共享 64 KiB 块池（构造期取一次，写路径无表锁）。
    pool: Arc<ObjectPool<Vec<u8>>>,
}

impl MpscDownlinkWriter {
    pub(crate) fn new(tx: mpsc::Sender<io::Result<Frame<Bytes>>>) -> Self {
        Self { tx: Some(tx), reserve: None, pool: pool_stream::downlink_pool() }
    }

    /// 注入缝：测试面隔离池（metrics 读数不被并行测试污染）。
    #[cfg(test)]
    fn with_pool(
        tx: mpsc::Sender<io::Result<Frame<Bytes>>>,
        pool: Arc<ObjectPool<Vec<u8>>>,
    ) -> Self {
        Self { tx: Some(tx), reserve: None, pool }
    }

    /// 等 mpsc 容量就绪：满仓挂起（预约 future 跨 poll 存活，waker 不丢）；
    /// 容量先确认再拷贝 ⇒ body 慢时零复制浪费。
    fn poll_capacity(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.tx.is_none() {
                return Poll::Ready(Err(downlink_closed()));
            }
            if self.reserve.is_some() {
                let polled = {
                    let mut locked =
                        self.reserve.as_ref().expect("reserve checked").lock().expect("poisoned");
                    locked.as_mut().poll(cx)
                };
                match polled {
                    Poll::Pending => return Poll::Pending,
                    // permit 即取即还：单发送者 ⇒ 释放的容量必被本写者 try_send 拿到。
                    Poll::Ready(Ok(_)) => self.reserve = None,
                    Poll::Ready(Err(_)) => {
                        self.reserve = None;
                        return Poll::Ready(Err(downlink_closed()));
                    },
                }
                continue;
            }
            let tx = self.tx.as_ref().expect("tx checked above");
            if tx.capacity() > 0 {
                return Poll::Ready(Ok(()));
            }
            let sender = tx.clone();
            self.reserve =
                Some(std::sync::Mutex::new(Box::pin(sender.reserve_owned()) as ReserveFut));
        }
    }

    /// 发送一帧数据（调用前 [`Self::poll_capacity`] 已确认容量）。
    fn send_frame(&mut self, bytes: Bytes) -> io::Result<()> {
        let Some(tx) = self.tx.as_ref() else {
            return Err(downlink_closed());
        };
        match tx.try_send(Ok(Frame::data(bytes))) {
            Ok(()) => Ok(()),
            // 单发送者不变量：预约到的容量只会被本写者消费，Full 不应达。
            Err(TrySendError::Full(_)) => {
                Err(io::Error::other("downlink mpsc capacity lost after reserve"))
            },
            Err(TrySendError::Closed(_)) => Err(downlink_closed()),
        }
    }

    /// 借一块共享池块、把切片顺序拷入并冻结为 `Bytes`（总长 ≤ [`DOWNLINK_CHUNK`]）。
    fn copy_into_frame(&self, slices: &[&[u8]]) -> Bytes {
        let mut block = pool_stream::acquire_pooled_block(&self.pool);
        let mut off = 0usize;
        for slice in slices {
            let end = off + slice.len();
            block[off..end].copy_from_slice(slice);
            off = end;
        }
        pool_stream::freeze_pooled_block(block, off)
    }
}

impl AsyncWrite for MpscDownlinkWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(this.poll_capacity(cx))?;
        // 单帧 ≤ DOWNLINK_CHUNK（共享块容量）；超长写按部分写返回，由调用方续写。
        let n = buf.len().min(DOWNLINK_CHUNK);
        let frame = this.copy_into_frame(&[&buf[..n]]);
        this.send_frame(frame)?;
        Poll::Ready(Ok(n))
    }

    /// 向量写聚批：一次调用的全部切片拷进同一条 ≤64 KiB 池化帧（`is_write_vectored`
    /// 为真，`SequentialWriter` 的 `write_multi_buffer` 批由此按批成帧而非逐块成帧）。
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bufs.iter().all(|b| b.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(this.poll_capacity(cx))?;
        let mut block = pool_stream::acquire_pooled_block(&this.pool);
        let mut off = 0usize;
        for slice in bufs {
            let remain = DOWNLINK_CHUNK - off;
            if remain == 0 {
                break;
            }
            let take = slice.len().min(remain);
            if take > 0 {
                block[off..off + take].copy_from_slice(&slice[..take]);
                off += take;
            }
        }
        let frame = pool_stream::freeze_pooled_block(block, off);
        this.send_frame(frame)?;
        Poll::Ready(Ok(off))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 每次写已直推队列，写者侧无缓冲可排。
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 关发送半：drop Sender ⇒ rx 排空既有帧后 EOF（对齐 duplex 写半 shutdown 语义）。
        let this = self.get_mut();
        this.tx.take();
        this.reserve = None;
        Poll::Ready(Ok(()))
    }
}

/// 下行队列深度（条目 = 一条 ≤64 KiB 帧）：与桥条目闸同档（`PIPE_BUF_CAP=64`）。
/// 满仓 = hyper 消费不掉，背压传导回 dispatcher 写半。
pub(crate) const DOWNLINK_QUEUE_CAP: usize = 64;

/// body 半已 drop（GET 响应终结/取消）后的写错误。
fn downlink_closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "downlink body dropped")
}

/// 下行 body 帧流：`mpsc<Frame>` → 合并**已就绪**的相邻数据帧到 ≤[`DOWNLINK_CHUNK`]。
///
/// 只合并 `try_recv` 立即可得的帧，绝不等待新帧（不新增延迟）：队首帧单独就绪时原样
/// 直通（零拷贝）；已积压多帧时把字节拷进一块共享池块产单帧（非 vectored 写者的
/// 64 KiB 聚批）。非数据帧/错误帧与放不下的帧进 `deferred`，按原序交付。
pub(crate) struct DownlinkFrameStream {
    rx: mpsc::Receiver<io::Result<Frame<Bytes>>>,
    pool: Arc<ObjectPool<Vec<u8>>>,
    deferred: VecDeque<io::Result<Frame<Bytes>>>,
}

impl DownlinkFrameStream {
    pub(crate) fn new(rx: mpsc::Receiver<io::Result<Frame<Bytes>>>) -> Self {
        Self::with_pool(rx, pool_stream::downlink_pool())
    }

    fn with_pool(
        rx: mpsc::Receiver<io::Result<Frame<Bytes>>>,
        pool: Arc<ObjectPool<Vec<u8>>>,
    ) -> Self {
        Self { rx, pool, deferred: VecDeque::new() }
    }
}

impl Stream for DownlinkFrameStream {
    type Item = io::Result<Frame<Bytes>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(item) = this.deferred.pop_front() {
            return Poll::Ready(Some(item));
        }
        let first = match this.rx.poll_recv(cx) {
            Poll::Ready(Some(item)) => item,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => return Poll::Pending,
        };
        let first_data = match first {
            Ok(frame) => match frame.into_data() {
                Ok(data) => data,
                Err(frame) => return Poll::Ready(Some(Ok(frame))),
            },
            Err(e) => return Poll::Ready(Some(Err(e))),
        };
        if first_data.is_empty() || first_data.len() >= DOWNLINK_CHUNK {
            return Poll::Ready(Some(Ok(Frame::data(first_data))));
        }
        let mut pending_first = Some(first_data);
        let mut merged: Option<(Owned<Vec<u8>>, usize)> = None;
        loop {
            if merged.as_ref().is_some_and(|(_, len)| *len >= DOWNLINK_CHUNK) {
                break;
            }
            match this.rx.try_recv() {
                Ok(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        if data.is_empty() {
                            continue;
                        }
                        let cur_len = match &merged {
                            Some((_, len)) => *len,
                            None => pending_first.as_ref().map_or(0, Bytes::len),
                        };
                        if cur_len + data.len() > DOWNLINK_CHUNK {
                            this.deferred.push_back(Ok(Frame::data(data)));
                            break;
                        }
                        if merged.is_none() {
                            let mut block = pool_stream::acquire_pooled_block(&this.pool);
                            let first =
                                pending_first.take().expect("first frame kept until merge copy");
                            block[..first.len()].copy_from_slice(&first);
                            merged = Some((block, first.len()));
                        }
                        let (block, len) = merged.as_mut().expect("merged just ensured");
                        block[*len..*len + data.len()].copy_from_slice(&data);
                        *len += data.len();
                    },
                    Err(frame) => {
                        this.deferred.push_back(Ok(frame));
                        break;
                    },
                },
                Ok(Err(e)) => {
                    this.deferred.push_back(Err(e));
                    break;
                },
                Err(_) => break,
            }
        }
        match merged {
            Some((block, len)) => {
                Poll::Ready(Some(Ok(Frame::data(pool_stream::freeze_pooled_block(block, len)))))
            },
            None => {
                let first = pending_first.expect("first frame kept when no merge happened");
                Poll::Ready(Some(Ok(Frame::data(first))))
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    use tokio_stream::wrappers::ReceiverStream;

    use super::*;

    #[tokio::test]
    async fn writes_reach_body_frames_in_order_and_shutdown_yields_eof() {
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut writer = MpscDownlinkWriter::new(tx);
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        writer.write_all(&payload).await.expect("write must not fail");
        writer.shutdown().await.expect("shutdown must not fail");

        let mut got = Vec::new();
        let mut stream = ReceiverStream::new(rx);
        while let Some(item) = stream.next().await {
            got.extend_from_slice(item.expect("frames only").data_ref().expect("data frames"));
        }
        assert_eq!(got, payload, "bytes must be complete and in order");
    }

    /// 写入时 body 半已被 drop（模拟 hyper 取消 GET）：写必须报错（fail-visible），
    /// 不许静默吞字节（duplex 写半对已关读半同语义）。
    #[tokio::test]
    async fn write_after_body_drop_errors() {
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut writer = MpscDownlinkWriter::new(tx);
        drop(rx);
        let err = writer.write_all(b"payload").await.expect_err("write to dropped body must fail");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    /// 背压回归（rig probe 实锤 4.0MB 卡死 = 满仓 64 条 ×64KiB）：队列满后写挂起，
    /// body 消费一帧后必须继续——reserve future 跨 poll 存活（waker 不丢）的直接证据。
    /// 初版缺陷：每次 poll 重建 reserve future，Drop 撤掉 waker ⇒ 满仓后永久停摆。
    #[tokio::test]
    async fn write_backpressure_resumes_when_body_consumes() {
        let (tx, mut rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(2);
        let mut writer = MpscDownlinkWriter::new(tx);

        writer.write_all(b"a").await.expect("第一块直接入队");
        writer.write_all(b"b").await.expect("第二块直接入队");

        // 第三块满仓挂起；消费 'a' 后必须被唤醒完成（waker 注册存活才会发生）。
        let third = tokio::spawn(async move {
            writer.write_all(b"c").await.expect("满仓写必须恢复完成")
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!third.is_finished(), "满仓后第三块必须挂起而非已完成/已失败");

        let first = rx.recv().await.expect("帧1");
        assert_eq!(first.expect("帧 io ok").into_data().expect("数据帧").as_ref(), b"a");

        tokio::time::timeout(std::time::Duration::from_secs(2), third)
            .await
            .expect("消费后第三块必须完成——初版缺陷此处超时（waker 丢失）")
            .expect("任务不 panic");
    }

    /// bd gbtw0：4 块在飞只付 4 次池构造；帧释放后块回池、第二轮整批复用（稳态
    /// 零新分配）。**反向自检锚点**：改回 `Bytes::copy_from_slice` 时池计数恒 0，
    /// `constructed == 4` 断言必红。
    #[tokio::test]
    async fn pooled_frames_reuse_blocks_without_new_allocations() {
        let pool = pool_stream::isolated_pool_for_tests(DOWNLINK_CHUNK);
        let (tx, mut rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut writer = MpscDownlinkWriter::with_pool(tx, pool.clone());
        for round in 0..2u8 {
            let mut frames = Vec::new();
            for i in 0..4u8 {
                let chunk = vec![round * 16 + i + 1; 8 * 1024];
                writer.write_all(&chunk).await.expect("write");
                frames.push(
                    rx.recv()
                        .await
                        .expect("frame")
                        .expect("io ok")
                        .into_data()
                        .expect("data frame"),
                );
            }
            assert_eq!(pool.metrics().core.borrowed, 4, "4 帧在飞 = 借 4 块");
            assert_eq!(pool.metrics().constructed, 4, "在飞块全是池块（非逐帧新分配）");
            for (i, frame) in frames.drain(..).enumerate() {
                assert_eq!(frame.len(), 8 * 1024);
                assert!(frame.iter().all(|&b| b == round * 16 + i as u8 + 1), "帧内容必须原样");
                drop(frame);
            }
            assert_eq!(pool.metrics().core.borrowed, 0, "帧释放后块必须回池");
        }
        assert_eq!(pool.metrics().constructed, 4, "第二轮复用同一批块：零新分配（反向锚点）");
        assert!(pool.metrics().reused >= 4, "第二轮必须命中池复用");
    }

    /// bd e02mh：向量写把一批 8×8KiB 切片聚成**单帧 64 KiB**（trojan `SequentialWriter`
    /// 的 `write_multi_buffer` 批路径）。反向锚点：不实现 vectored 时退化成 8 帧。
    #[tokio::test]
    async fn vectored_write_merges_batch_slices_into_single_frame() {
        let (tx, mut rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut writer = MpscDownlinkWriter::new(tx);
        assert!(writer.is_write_vectored(), "向量写 capability 必须上报");
        let data: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 8 * 1024]).collect();
        let slices: Vec<io::IoSlice<'_>> = data.iter().map(|d| io::IoSlice::new(d)).collect();
        let n = writer.write_vectored(&slices).await.expect("vectored write");
        assert_eq!(n, DOWNLINK_CHUNK, "整批 64 KiB 一次吃掉");
        writer.shutdown().await.expect("shutdown");

        let frame = rx.recv().await.expect("frame").expect("io ok").into_data().expect("data");
        assert_eq!(frame.len(), DOWNLINK_CHUNK);
        for (i, d) in data.iter().enumerate() {
            assert_eq!(&frame[i * 8 * 1024..(i + 1) * 8 * 1024], d.as_slice(), "切片 {i} 字节序");
        }
        assert!(rx.recv().await.is_none(), "整批只产一帧");
    }

    /// 向量写超过 64 KiB 上限时按 part 返回（单帧不超块容量，由调用方续写剩余）。
    #[tokio::test]
    async fn vectored_write_caps_frame_at_chunk_and_returns_partial() {
        let (tx, mut rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut writer = MpscDownlinkWriter::new(tx);
        let head = vec![0x11u8; 40 * 1024];
        let tail = vec![0x22u8; 40 * 1024];
        let slices = [io::IoSlice::new(&head), io::IoSlice::new(&tail)];
        let first =
            std::future::poll_fn(|cx| Pin::new(&mut writer).poll_write_vectored(cx, &slices))
                .await
                .expect("vectored write");
        assert_eq!(first, DOWNLINK_CHUNK, "首帧顶满 64 KiB（40 KiB head + 24 KiB tail）");

        let frame = rx.recv().await.expect("frame").expect("io ok").into_data().expect("data");
        assert_eq!(frame.len(), DOWNLINK_CHUNK);
        assert!(frame[..40 * 1024].iter().all(|&b| b == 0x11), "head 段完整");
        assert!(frame[40 * 1024..].iter().all(|&b| b == 0x22), "tail 段前缀进同一帧");
    }

    /// bd e02mh：已就绪的 4×8KiB 帧被 body 流合并为单帧 32 KiB（不等待新帧）。
    #[tokio::test]
    async fn frame_stream_coalesces_ready_frames_in_order() {
        let pool = pool_stream::isolated_pool_for_tests(DOWNLINK_CHUNK);
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut writer = MpscDownlinkWriter::with_pool(tx, pool.clone());
        let payload: Vec<u8> = (0..4 * 8 * 1024u32).map(|i| (i % 251) as u8).collect();
        for part in payload.chunks(8 * 1024) {
            writer.write_all(part).await.expect("write");
        }
        writer.shutdown().await.expect("shutdown");

        let mut stream = DownlinkFrameStream::with_pool(rx, pool);
        let mut frames = Vec::new();
        while let Some(item) = stream.next().await {
            frames.push(item.expect("io ok").into_data().expect("data frame"));
        }
        assert_eq!(frames.len(), 1, "4 帧已就绪 ⇒ 合并成一帧 32 KiB");
        assert_eq!(frames[0].as_ref(), payload.as_slice(), "合并后字节序不变");
    }

    /// 合并受 64 KiB 上限约束：10×16KiB 帧 → 首帧顶满 64 KiB，其余按序交付。
    #[tokio::test]
    async fn frame_stream_caps_merged_frame_at_chunk_and_preserves_order() {
        let pool = pool_stream::isolated_pool_for_tests(DOWNLINK_CHUNK);
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let payload: Vec<u8> = (0..10 * 16 * 1024u32).map(|i| (i % 251) as u8).collect();
        for part in payload.chunks(16 * 1024) {
            tx.try_send(Ok(Frame::data(Bytes::copy_from_slice(part)))).expect("queued");
        }
        drop(tx);

        let mut stream = DownlinkFrameStream::with_pool(rx, pool);
        let mut frames = Vec::new();
        while let Some(item) = stream.next().await {
            let frame = item.expect("io ok").into_data().expect("data frame");
            assert!(frame.len() <= DOWNLINK_CHUNK, "单帧不得超 64 KiB");
            frames.push(frame);
        }
        assert!(frames.len() >= 3, "160 KiB 至少 3 帧（64+64+32）");
        assert_eq!(frames[0].len(), DOWNLINK_CHUNK, "首帧顶满 64 KiB（4×16KiB）");
        let mut joined = Vec::new();
        for f in &frames {
            joined.extend_from_slice(f);
        }
        assert_eq!(joined, payload, "顺序与内容不变");
    }

    /// 队首单帧原样直通：不复制（借出块数保持 1，合并复制会再借一块）。
    #[tokio::test]
    async fn frame_stream_passes_single_frame_through_without_copy() {
        let pool = pool_stream::isolated_pool_for_tests(DOWNLINK_CHUNK);
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut writer = MpscDownlinkWriter::with_pool(tx, pool.clone());
        writer.write_all(b"single-small-frame").await.expect("write");
        writer.shutdown().await.expect("shutdown");
        assert_eq!(pool.metrics().core.borrowed, 1, "写侧借 1 块");

        let mut stream = DownlinkFrameStream::with_pool(rx, pool.clone());
        let frame = stream.next().await.expect("frame").expect("io ok").into_data().expect("data");
        assert_eq!(frame.as_ref(), b"single-small-frame");
        assert_eq!(pool.metrics().core.borrowed, 1, "单帧直通零复制（不得再借块）");
    }
}
