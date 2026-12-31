//! 下行 body 直推：dispatcher 写半 → `mpsc<Bytes>` → hyper body `Frame::data`。
//!
//! C3（campaign-plan §4.5）删掉原 `tokio::io::duplex(64KiB)` 中转环后，下行只余
//! `MpscDownlinkWriter`（AsyncWrite → mpsc）→ body 流 → hyper。原中转层的两条职责由
//! 本件接回：
//!
//! - **帧缓冲池化（bd gbtw0）**：每帧从 64 KiB 共享块池（`pool_stream` 的 `UPLINK_CHUNK`
//!   class）借块拷贝、`Bytes::from_owner` 交付——hyper 释放帧时句柄 Drop
//!   按已写区清零并回池，稳态零堆分配（替代每帧 `Bytes::copy_from_slice`）。
//! - **64 KiB 聚批（bd e02mh）+ 256 KiB 下行攒批（argo-m4 REPORT §4.1 Fix B）**：①
//!   `poll_write_vectored`（`is_write_vectored()=true`）把一次向量写里的全部切片拷进同一条 ≤64 KiB
//!   帧（trojan `SequentialWriter` 的 `write_multi_buffer` 批 / VLESS `CoalescingWriter` 的
//!   vectored 直通 / SS 头+体 两段）；② `DownlinkFrameStream` 双阈值 攒批（MIN 16 KiB 立即吐 / MAX
//!   256 KiB 顶格吐 / LINGER 1 ms 低延迟兜底）把已就绪相邻帧 并到 ≤256
//!   KiB，单帧仍零拷贝直通——两腿语义：h2 腿 hyper 32 MiB send buf 已自行聚合 DATA，攒批层对 h2
//!   无害；h1 腿（argo 隧道）64 KiB chunk 过 cloudflared ≈15 ms/块闸是 本次靶（三协议被旧 64 KiB
//!   合并上限钉成同一 chunk 尺寸 ⇒ 实测 4.3 MB/s，批到 256 KiB 后 chunk 数 ↓~4×）。wire
//!   字节内容与顺序不变。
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
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use futures_util::Stream;
use hyper::body::Frame;
use skeleton_infra::ObjectPool;
use tokio::{
    io::AsyncWrite,
    sync::mpsc::{self, OwnedPermit, error::TrySendError},
    time::Sleep,
};

use crate::pool_stream::{self, UPLINK_CHUNK};

/// 下行单帧字节上限 = 共享块池 class 大小（64 KiB）。
pub(crate) const DOWNLINK_CHUNK: usize = UPLINK_CHUNK;

/// 攒批下限（argo-m4 REPORT §4.1 Fix B）：已攒 ≥ 此值立即吐帧，不等下一帧也不启 linger。
const DOWNLINK_BATCH_MIN: usize = 16 * 1024;
/// 攒批单帧上限（= 旧 64 KiB 合并上限 ×4）：批顶到此必吐；单帧 ≥ 此值零拷贝直通不入批。
const DOWNLINK_BATCH_MAX: usize = 256 * 1024;
/// 已攒 >0 且 <MIN 时的最长等待：到期即吐 ⇒ 低档流量（ping/交互）首字节延迟 ≤ 1 ms
/// （相对 argo 边缘 RTT 163 ms 可忽略）。
const DOWNLINK_BATCH_LINGER: Duration = Duration::from_millis(1);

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

/// 下行 body 帧流：`mpsc<Frame>` → 双阈值攒批（[`DOWNLINK_BATCH_MIN`] /
/// [`DOWNLINK_BATCH_MAX`] / linger [`DOWNLINK_BATCH_LINGER`]），把下行 body 帧（= h1 chunk）
/// 从 64 KiB 提到 ≤256 KiB。
///
/// 两腿语义（argo-m4 REPORT §4.1 Fix B）：直连 CF 腿是 h2——hyper 32 MiB send buf 已自行
/// 聚合 DATA，本层对 h2 无害；argo 隧道腿是明文 h1.1 chunked——cloudflared 逐 chunk 搬运
/// ≈15 ms/64 KiB（实测 4.3 MB/s 钉死三协议），chunk 数是本次靶。批输出用一次性 `BytesMut`
/// （**不进** 64 KiB 共享池、不占池预算）；单帧直通仍零拷贝。
///
/// 不变量（步骤 9 硬约束）：
/// - 字节内容与顺序不变；非数据帧/错误帧相对顺序不变（攒批字节比 `deferred` item 早入队， 交付序 =
///   攒批字节 → `deferred` → 新帧 → EOF 尾 → None）；
/// - `acc` 为空绝不吐空帧；EOF 后不再吐帧；
/// - 两条唤醒源（`rx.poll_recv` 与 linger）都在返回 `Pending` 前注册，poll 不丢 waker。
pub(crate) struct DownlinkFrameStream {
    rx: mpsc::Receiver<io::Result<Frame<Bytes>>>,
    deferred: VecDeque<io::Result<Frame<Bytes>>>,
    /// 队首帧零拷贝暂存（与 `acc` 互斥持字节；`acc` 可为保留容量的空缓冲）。
    pending_first: Option<Bytes>,
    /// 攒批缓冲：一次性 `BytesMut` ≤[`DOWNLINK_BATCH_MAX`]；吐批掏空字节后队列非空则
    /// 保留容量复用，队列已空即 `None` 释放（空闲会话零常驻）。
    acc: Option<BytesMut>,
    /// 当前批已攒帧数（hot_log 观测）。
    batched_frames: usize,
    /// <MIN 挂起等待的兜底时钟：**跨 poll 存活**（每次 poll 重建会丢 waker 注册——
    /// `MpscDownlinkWriter::poll_capacity` 的 reserve 同族教训）。
    linger: Option<Pin<Box<Sleep>>>,
    /// linger 起点（waited_us 观测）。
    linger_since: Option<Instant>,
}

impl DownlinkFrameStream {
    pub(crate) fn new(rx: mpsc::Receiver<io::Result<Frame<Bytes>>>) -> Self {
        Self {
            rx,
            deferred: VecDeque::new(),
            pending_first: None,
            acc: None,
            batched_frames: 0,
            linger: None,
            linger_since: None,
        }
    }

    /// 当前攒批字节数（`pending_first` 或 `acc` 持有，二者互斥）。
    fn batched_len(&self) -> usize {
        if let Some(first) = &self.pending_first {
            return first.len();
        }
        self.acc.as_ref().map_or(0, BytesMut::len)
    }

    /// 追加一帧进攒批：首次合并时物化 `acc`（容量 min(MAX, 2×已攒)），`pending_first`
    /// 一并拷入；上次 flush 保留容量的空 `acc` 直接续用（免重新分配）。
    fn append_to_batch(&mut self, data: Bytes) {
        if let Some(first) = self.pending_first.take() {
            match self.acc.as_mut() {
                Some(acc) => acc.extend_from_slice(&first),
                None => {
                    let total = first.len() + data.len();
                    let mut acc = BytesMut::with_capacity(DOWNLINK_BATCH_MAX.min(total * 2));
                    acc.extend_from_slice(&first);
                    self.acc = Some(acc);
                },
            }
        }
        let acc = self.acc.as_mut().expect("append requires a seeded batch buffer");
        acc.extend_from_slice(&data);
        self.batched_frames += 1;
    }

    /// 吐出当前攒批（调用前提：[`Self::batched_len`] > 0）：解除 linger、发一条 hot_log
    /// 观测（DEBUG，缺省级别不输出）、队列已空即释放批缓冲。
    fn flush_batched(&mut self) -> Frame<Bytes> {
        let frames = std::mem::take(&mut self.batched_frames);
        let waited_us =
            self.linger_since.take().map_or(0, |t: Instant| t.elapsed().as_micros() as u64);
        self.linger = None;
        let data = match self.pending_first.take() {
            Some(first) => first,
            None => {
                let acc = self.acc.as_mut().expect("flush called only with batched bytes");
                // split 掏空字节、保留容量：队列非空时下一批复用（步骤 8）。
                acc.split().freeze()
            },
        };
        let bytes = data.len();
        if self.rx.is_empty() {
            self.acc = None;
        }
        crate::hot_log!(
            DEBUG,
            "dl batch flush frames={frames} bytes={bytes} waited_us={waited_us}"
        );
        Frame::data(data)
    }
}

impl Stream for DownlinkFrameStream {
    type Item = io::Result<Frame<Bytes>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            // 攒批字节最先交付（比 deferred/后续队列帧早入队）：≥MIN 立即吐；<MIN 但
            // deferred 非空时也必须先吐——保序压过 linger 低延迟优化。
            if this.batched_len() >= DOWNLINK_BATCH_MIN
                || (this.batched_len() > 0 && !this.deferred.is_empty())
            {
                return Poll::Ready(Some(Ok(this.flush_batched())));
            }
            if let Some(item) = this.deferred.pop_front() {
                return Poll::Ready(Some(item));
            }
            match this.rx.poll_recv(cx) {
                // EOF：先吐攒批尾巴再 None（步骤 2；linger 一并解除），deferred 交由
                // 后续 poll 按序交付。
                Poll::Ready(None) => {
                    this.linger = None;
                    this.linger_since = None;
                    if this.batched_len() > 0 {
                        return Poll::Ready(Some(Ok(this.flush_batched())));
                    }
                    return Poll::Ready(None);
                },
                Poll::Pending => {
                    // 无新帧：linger 到期 → 立即吐（步骤 7，低档流量延迟上限 = LINGER）；
                    // 未到期 → Pending（rx waker 已由本分支 poll_recv 注册、linger waker
                    // 已在下方 step 7 poll 注册，两条唤醒源都不丢）。
                    if let Some(linger) = this.linger.as_mut() {
                        if linger.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Some(Ok(this.flush_batched())));
                        }
                    }
                    return Poll::Pending;
                },
                Poll::Ready(Some(item)) => match item {
                    Ok(frame) => match frame.into_data() {
                        // 空数据帧不进批：批空时原样直通（同旧路径），在攒时跳过（不产空输出）。
                        Ok(data) if data.is_empty() => {
                            if this.batched_len() == 0 {
                                return Poll::Ready(Some(Ok(Frame::data(data))));
                            }
                            continue;
                        },
                        // 单帧 ≥MAX：永不入批，零拷贝直通（步骤 4）；批已在攒时入 deferred，
                        // 由循环顶先吐攒批字节保序。
                        Ok(data) if data.len() >= DOWNLINK_BATCH_MAX => {
                            if this.batched_len() > 0 {
                                this.deferred.push_back(Ok(Frame::data(data)));
                                continue;
                            }
                            return Poll::Ready(Some(Ok(Frame::data(data))));
                        },
                        // 批空：新批种子——零拷贝暂存，第二帧就绪才物化 acc（步骤 5 前置）。
                        Ok(data) if this.batched_len() == 0 => {
                            this.pending_first = Some(data);
                            this.batched_frames = 1;
                        },
                        Ok(data) => this.append_to_batch(data),
                        // 非数据帧（步骤 3）：无攒批在前立即原样上浮（不延后错误）；有则
                        // deferred 保序（攒批字节在前）。
                        Err(frame) => {
                            if this.batched_len() == 0 {
                                return Poll::Ready(Some(Ok(frame)));
                            }
                            this.deferred.push_back(Ok(frame));
                            continue;
                        },
                    },
                    Err(e) => {
                        if this.batched_len() == 0 {
                            return Poll::Ready(Some(Err(e)));
                        }
                        this.deferred.push_back(Err(e));
                        continue;
                    },
                },
            }
            // 攒批循环（步骤 5）：只取 try_recv 立即可得的帧，直到 MAX / 空 / 非数据帧（保序）。
            loop {
                let Ok(item) = this.rx.try_recv() else { break };
                match item {
                    Ok(frame) => match frame.into_data() {
                        Ok(data) => {
                            if data.is_empty() {
                                continue;
                            }
                            if this.batched_len() + data.len() > DOWNLINK_BATCH_MAX {
                                this.deferred.push_back(Ok(Frame::data(data)));
                                break;
                            }
                            this.append_to_batch(data);
                        },
                        Err(frame) => {
                            this.deferred.push_back(Ok(frame));
                            break;
                        },
                    },
                    Err(e) => {
                        this.deferred.push_back(Err(e));
                        break;
                    },
                }
            }
            // 步骤 6：≥MIN 立即吐，不启 linger。
            if this.batched_len() >= DOWNLINK_BATCH_MIN {
                return Poll::Ready(Some(Ok(this.flush_batched())));
            }
            // 步骤 7：0 < len < MIN——首次进入 arm linger（跨 poll 存活）并 poll 它；
            // 到期吐，未到期回循环顶（rx Pending → 两条 waker 挂齐 → Pending）。
            if this.batched_len() > 0 {
                if this.linger.is_none() {
                    this.linger = Some(Box::pin(tokio::time::sleep(DOWNLINK_BATCH_LINGER)));
                    #[allow(
                        clippy::disallowed_methods,
                        reason = "waited_us 仅 hot_log 观测字段（DEBUG 缺省不输出，不涉行为语义）；linger 行为由 tokio::time::Sleep 运行时时钟驱动；splithttp 传输层无 Clock 注入面（同 mux 池 TTL 缓存锚点判定）"
                    )]
                    let started = Instant::now();
                    this.linger_since = Some(started);
                }
                let fired =
                    this.linger.as_mut().expect("linger armed above").as_mut().poll(cx).is_ready();
                if fired {
                    return Poll::Ready(Some(Ok(this.flush_batched())));
                }
            }
            // batched == 0：无产出，回循环顶（poll_recv Pending → Pending）。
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

        let mut stream = DownlinkFrameStream::new(rx);
        let mut frames = Vec::new();
        while let Some(item) = stream.next().await {
            frames.push(item.expect("io ok").into_data().expect("data frame"));
        }
        assert_eq!(frames.len(), 1, "4 帧已就绪 ⇒ 合并成一帧 32 KiB");
        assert_eq!(frames[0].as_ref(), payload.as_slice(), "合并后字节序不变");
    }

    /// 合并受 256 KiB 攒批上限约束（取代旧 64 KiB 上限，argo-m4 REPORT §4.1）：
    /// 32×16KiB 帧 → 首批顶满 [`DOWNLINK_BATCH_MAX`]，顶格时下一帧入 `deferred`
    /// 保序、余量再攒一批。
    #[tokio::test]
    async fn frame_stream_caps_merged_frame_at_batch_max_and_preserves_order() {
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let payload: Vec<u8> = (0..32 * 16 * 1024u32).map(|i| (i % 251) as u8).collect();
        for part in payload.chunks(16 * 1024) {
            tx.try_send(Ok(Frame::data(Bytes::copy_from_slice(part)))).expect("queued");
        }
        drop(tx);

        let mut stream = DownlinkFrameStream::new(rx);
        let mut frames = Vec::new();
        while let Some(item) = stream.next().await {
            let frame = item.expect("io ok").into_data().expect("data frame");
            assert!(frame.len() <= DOWNLINK_BATCH_MAX, "单帧不得超 256 KiB");
            frames.push(frame);
        }
        assert_eq!(frames[0].len(), DOWNLINK_BATCH_MAX, "首批顶满 256 KiB（16×16KiB）");
        assert_eq!(frames[1].len(), 16 * 1024, "顶格让位的帧经 deferred 原序单吐");
        assert!(frames.len() >= 3, "512 KiB ≥ 3 帧（256+16+240）");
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

        let mut stream = DownlinkFrameStream::new(rx);
        let frame = stream.next().await.expect("frame").expect("io ok").into_data().expect("data");
        assert_eq!(frame.as_ref(), b"single-small-frame");
        assert_eq!(pool.metrics().core.borrowed, 1, "单帧直通零复制（不得再借块）");
    }

    // ===== Fix B 攒批层单测（argo-m4 REPORT §4.4 六条）=====

    /// 1 快生产者：64×1KiB 帧一次性就绪 → 并成单批 64 KiB（≤8 chunk、每 chunk ≥MIN、
    /// 字节完整有序）。反向锚点：攒批退化成逐帧时 64 chunk 直接爆 ≤8 断言。
    #[tokio::test]
    async fn fast_producer_small_frames_coalesce_into_few_chunks() {
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 251) as u8).collect();
        for part in payload.chunks(1024) {
            tx.try_send(Ok(Frame::data(Bytes::copy_from_slice(part)))).expect("queued");
        }
        drop(tx);

        let mut stream = DownlinkFrameStream::new(rx);
        let mut chunks = Vec::new();
        while let Some(item) = stream.next().await {
            chunks.push(item.expect("io ok").into_data().expect("data frame"));
        }
        assert!(chunks.len() <= 8, "64 KiB 必须并成 ≤8 chunk，实际 {}", chunks.len());
        assert!(chunks.iter().all(|c| c.len() >= DOWNLINK_BATCH_MIN), "每 chunk ≥ 16 KiB");
        let mut joined = Vec::new();
        for c in &chunks {
            joined.extend_from_slice(c);
        }
        assert_eq!(joined, payload, "字节完整且顺序正确");
    }

    /// 2 慢生产者：<MIN 单帧在无后续写入时由 linger 兜底吐出——linger 未 arm / 永不
    /// 到期会在此卡死超时（抓「linger 拖死低延迟 / 吐空帧」）。1 ms linger 在 Windows
    /// 计时器粒度（后台进程 ~15.6 ms 漂移）下可能迟到 ~16 ms，超时闸取 50 ms 只拦真回归。
    #[tokio::test]
    async fn slow_producer_frames_flush_within_linger_without_empty_frames() {
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut stream = DownlinkFrameStream::new(rx);
        for i in 0..4u8 {
            let fill = i * 16 + 1;
            tx.send(Ok(Frame::data(Bytes::from(vec![fill; 1024])))).await.expect("send");
            let frame = tokio::time::timeout(std::time::Duration::from_millis(50), stream.next())
                .await
                .expect("单帧必须由 linger 兜底及时吐出（linger 未 arm / 未到期则卡死）")
                .expect("stream item")
                .expect("io ok")
                .into_data()
                .expect("data frame");
            assert_eq!(frame.len(), 1024, "不得吐空帧/丢帧");
            assert!(frame.iter().all(|&b| b == fill), "帧 {i} 内容原样");
        }
        drop(tx);
        assert!(stream.next().await.is_none(), "EOF 后必须收口 None");
    }

    /// 3 单帧 64 KiB（写侧单帧上限 = 旧 ≥64 KiB 直通边界）零拷贝直通：批缓冲不物化、
    /// 池借出块原样交付（借出数不变 = 零复制、无提前回池）。
    #[tokio::test]
    async fn single_64k_frame_passes_through_zero_copy() {
        let pool = pool_stream::isolated_pool_for_tests(DOWNLINK_CHUNK);
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut writer = MpscDownlinkWriter::with_pool(tx, pool.clone());
        let payload: Vec<u8> = (0..DOWNLINK_CHUNK).map(|i| (i % 251) as u8).collect();
        writer.write_all(&payload).await.expect("write");
        writer.shutdown().await.expect("shutdown");
        assert_eq!(pool.metrics().core.borrowed, 1, "写侧借 1 块");

        let mut stream = DownlinkFrameStream::new(rx);
        let frame = stream.next().await.expect("frame").expect("io ok").into_data().expect("data");
        assert_eq!(frame.len(), DOWNLINK_CHUNK, "64 KiB 单帧原样");
        assert_eq!(frame.as_ref(), payload.as_slice(), "内容不变");
        assert_eq!(pool.metrics().core.borrowed, 1, "直通零复制（不得再借块/提前回池）");
    }

    /// 4 非数据帧/错误帧保序：数据 / trailers / 数据 / Err 交错 → 交付顺序与输入一致
    /// （错误不因攒批延后越过更早的数据字节，也不被后续数据越过）。
    #[tokio::test]
    async fn non_data_and_error_frames_keep_order() {
        use http::HeaderMap;
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let data_a = vec![0xAu8; 16 * 1024];
        let data_b = vec![0xBu8; 16 * 1024];
        tx.try_send(Ok(Frame::data(Bytes::from(data_a.clone())))).expect("queued");
        tx.try_send(Ok(Frame::<Bytes>::trailers(HeaderMap::new()))).expect("queued");
        tx.try_send(Ok(Frame::data(Bytes::from(data_b.clone())))).expect("queued");
        tx.try_send(Err(io::Error::other("boom"))).expect("queued");
        drop(tx);

        let mut stream = DownlinkFrameStream::new(rx);
        let first = stream.next().await.expect("item").expect("io ok");
        assert!(first.is_data(), "1: 数据帧在前");
        assert_eq!(first.into_data().expect("data").as_ref(), data_a.as_slice());
        let second = stream.next().await.expect("item").expect("io ok");
        assert!(second.is_trailers(), "2: trailers 原序");
        let third = stream.next().await.expect("item").expect("io ok");
        assert!(third.is_data(), "3: 数据帧原序");
        assert_eq!(third.into_data().expect("data").as_ref(), data_b.as_slice());
        let fourth = stream.next().await.expect("item");
        assert_eq!(fourth.expect_err("io error 原序").to_string(), "boom");
        assert!(stream.next().await.is_none(), "EOF 收口");
    }

    /// 5 EOF 吐尾：shutdown 后 <MIN 尾帧先交付再 None（抓「EOF 吞尾巴」）。
    #[tokio::test]
    async fn eof_flushes_tail_then_none() {
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let mut writer = MpscDownlinkWriter::new(tx);
        writer.write_all(&[0x7u8; 3 * 1024]).await.expect("write");
        writer.shutdown().await.expect("shutdown");

        let mut stream = DownlinkFrameStream::new(rx);
        let tail = stream
            .next()
            .await
            .expect("尾帧必须先于 EOF 交付")
            .expect("io ok")
            .into_data()
            .expect("data");
        assert_eq!(tail.len(), 3 * 1024);
        assert!(tail.iter().all(|&b| b == 0x7));
        assert!(stream.next().await.is_none(), "尾巴之后才是 None");
    }

    /// 6 空闲释放：首批顶格吐出后队列仍有就绪帧 ⇒ 保留容量继续攒（步骤 8）；队列
    /// 排空后 `acc` 释放为 `None`（256 KiB 瞬态、空闲会话零常驻）。
    #[tokio::test]
    async fn idle_session_releases_accumulator() {
        let (tx, rx) = mpsc::channel::<io::Result<Frame<Bytes>>>(DOWNLINK_QUEUE_CAP);
        let payload: Vec<u8> = (0..18 * 16 * 1024u32).map(|i| (i % 251) as u8).collect();
        for part in payload.chunks(16 * 1024) {
            tx.try_send(Ok(Frame::data(Bytes::copy_from_slice(part)))).expect("queued");
        }
        drop(tx);

        let mut stream = DownlinkFrameStream::new(rx);
        let first = stream.next().await.expect("首批").expect("io ok").into_data().expect("data");
        assert_eq!(first.len(), DOWNLINK_BATCH_MAX, "首批顶满 256 KiB");
        assert!(stream.acc.is_some(), "队列仍有就绪帧 ⇒ 保留容量继续攒");

        let mut joined = first.as_ref().to_vec();
        while let Some(item) = stream.next().await {
            joined.extend_from_slice(item.expect("io ok").into_data().expect("data").as_ref());
        }
        assert_eq!(stream.acc, None, "队列空 ⇒ 批缓冲释放（空闲零常驻）");
        assert_eq!(stream.pending_first, None, "种子槽清空");
        assert_eq!(joined, payload, "字节完整且顺序正确");
    }
}
