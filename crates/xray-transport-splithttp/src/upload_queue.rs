//! SplitHTTP upload_queue——分包按 seq 重组为有序字节流。
//!
//! 对应 Go `transport/internet/splithttp/upload_queue.go`。
//!
//! ## 协议层定位
//!
//! SplitHTTP 客户端把上行字节流切片为多个 HTTP POST，每个 POST 携带一个
//! `seq` 编号。服务端收到分包后必须按 seq 顺序交付给上层 proxy handler，
//! 但 HTTP/2 stream 之间不保证到达顺序——upload_queue 是接收侧的 reorder
//! 缓冲区，把乱序 packet 按顺序重组为 `Read` 输出。
//!
//! ## Ponytail 决策
//!
//! 完整 SplitHTTP 还涉及 HTTP server + dialer + xmux + XPadding，依赖
//! hyper/h2 重型栈（>2000 行工程量）。本切片只交付协议层最独立的核心——
//! upload_queue reorder，不依赖任何 HTTP 实现，纯 tokio mpsc + BinaryHeap。
//!
//! 简化点：Packet 不含 `Reader: io.ReadCloser` 字段（Go 端是流式优化路径），
//! 只保留 Payload + Seq。Reader 流式优化留 follow-up（依赖 xray_buf::Reader
//! trait 适配）。

use std::{cmp::Reverse, collections::BinaryHeap};

use bytes::Bytes;
use tokio::sync::{Mutex, Notify, mpsc};

use crate::error::{Result, SplitHttpError};

// hot-log 归口（能力收敛方案 §2 面 4）: split upload 每包 seq 失序丢弃 trace
// —— 经 crate::HOT_LOG 栈缓冲门面（先过滤后格式化，级别未命中零格式化零分配）
/// 单个上传分包。对应 Go `uploadQueue.Packet`。
#[derive(Debug, Clone)]
pub struct Packet {
    /// 分包字节载荷（`Bytes`：hyper chunk / 客户端 freeze 块零拷贝所有权转移）。
    pub payload: Bytes,
    /// 分包序号（从 0 开始严格递增）。
    pub seq: u64,
}

impl Packet {
    /// 构造新 Packet。
    #[must_use]
    pub fn new(payload: impl Into<Bytes>, seq: u64) -> Self {
        Self { payload: payload.into(), seq }
    }
}

/// BinaryHeap 元素包装：按 seq 升序（heap 默认是 max-heap，用 Reverse 转为 min-heap）。
#[derive(Debug)]
struct BySeq(Reverse<u64>, Packet);

impl PartialEq for BySeq {
    fn eq(&self, other: &Self) -> bool {
        self.0.0 == other.0.0
    }
}
impl Eq for BySeq {}
impl PartialOrd for BySeq {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for BySeq {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reverse<u64> 自身就有 reverse 比较，BinaryHeap 取 max 即等价于 seq 升序出队
        self.0.cmp(&other.0)
    }
}

/// 接收侧 reorder 状态（受 Mutex 保护）。
struct Inner {
    /// 待消费的已排序 packet 堆（min-heap by seq）。
    heap: BinaryHeap<BySeq>,
    /// push 端 channel receiver（push 完所有 packet 后 close）。
    pushed: Option<mpsc::Receiver<Packet>>,
    /// 期望的下一个 seq。
    next_seq: u64,
    /// 当前正在 partial read 的 packet（已取部分字节，余下保留）。
    current: Option<Packet>,
    /// 是否已 Close。
    closed: bool,
    /// 上传流在完整结束前的终止错误（HTTP 请求体中途失败）。`read` 在已收字节
    /// 耗尽后返回它而不是干净 EOF——截断上传不得被上层当成正常半关闭（issue #42）。
    failed: Option<String>,
    /// reorder 缓冲上限（防恶意客户端耗尽内存）。
    max_packets: usize,
}

/// SplitHTTP 接收侧 reorder 队列。对应 Go `uploadQueue`。
pub struct UploadQueue {
    inner: Mutex<Inner>,
    push_tx: mpsc::Sender<Packet>,
    notify: Notify,
}

impl UploadQueue {
    /// 构造新的 reorder 队列。
    ///
    /// `max_packets` 同时是 ingress channel 容量与 reorder 堆上限（对齐 Go
    /// `NewUploadQueue`：`make(chan Packet, maxPackets)` 一份值管两处）。当乱序
    /// packet 累计超过此值时 `read` 返回 `PacketQueueTooLarge` 错误（对齐 Go
    /// 行为：tear down）。
    #[must_use]
    pub fn new(max_packets: usize) -> Self {
        // tokio mpsc 不接受 0 容量（panic）⇒ 下界取 1；Go 的 0 即无缓冲 channel。
        let (tx, rx) = mpsc::channel(max_packets.max(1));
        Self {
            inner: Mutex::new(Inner {
                heap: BinaryHeap::new(),
                pushed: Some(rx),
                next_seq: 0,
                current: None,
                closed: false,
                failed: None,
                max_packets,
            }),
            push_tx: tx,
            notify: Notify::new(),
        }
    }

    /// 推送一个分包（HTTP server 收到 POST 后调用）。
    ///
    /// # Errors
    /// - [`SplitHttpError::QueueClosed`]：队列已关闭。send 本身成功、但 close
    ///   竞态先落时也返回此错误——被 close 丢弃的包绝不能被 ack 成功（issue #49）。
    pub async fn push(&self, packet: Packet) -> Result<()> {
        // 发送全程不持锁（硬不变量：不得跨有界通道 .await 持锁）。
        self.push_tx.send(packet).await.map_err(|_| SplitHttpError::QueueClosed)?;
        // issue #49 线性化复检：close 的 drain→置位→drop receiver 全程持 inner 锁，
        // 本复检取同一把锁 ⇒ 两者全序。排序点 = 复检读到 `closed == false` 的瞬间：
        // - 复检先拿到锁 ⇒ close 关键区尚未开跑。本包 send 程序序先于复检，亦先于 drain ⇒ drain
        //   必收走本包（或已被 read 侧搬入堆）→ Ok 成立；
        // - close 先拿到锁 ⇒ 本包要么已被 drain 收走（保守报错：与 Go upload_queue.go
        //   同语义，重传的迟到重复由 read 的 stale-seq 路径静默自愈），要么在 drain
        //   观察空之后才入缓冲、已随 receiver 一起被丢弃 → 必须报 QueueClosed，绝不返回 Ok。
        if self.inner.lock().await.closed {
            return Err(SplitHttpError::QueueClosed);
        }
        self.notify.notify_one();
        Ok(())
    }

    /// 关闭 push 端（不再接受新分包）。后续 `read` 在缓冲耗尽后返回 EOF。
    pub async fn close(&self) {
        self.shutdown(None).await;
    }

    /// 标记上传流在完整结束前失败（HTTP 请求体中途读错，issue #42）：已收字节
    /// 仍按序可读，耗尽后 `read` 返回 [`SplitHttpError::StreamBodyError`] 而不是
    /// 干净 EOF。与 [`Self::close`] 一样设置 closed 并唤醒所有等待者。
    pub async fn fail(&self, message: String) {
        self.shutdown(Some(message)).await;
    }

    /// 关闭并（可选）记录终止错误；幂等，已有终止错误不会被 `close` 清掉。
    async fn shutdown(&self, failure: Option<String>) {
        let mut inner = self.inner.lock().await;
        // 先把 channel 里已 push 的 packet drain 出来（避免与 inner.heap 同时 borrow）
        let mut drained: Vec<Packet> = Vec::new();
        if let Some(rx) = inner.pushed.as_mut() {
            while let Ok(packet) = rx.try_recv() {
                drained.push(packet);
            }
        }
        for packet in drained {
            // issue #34：drain 同样丢弃 next_seq 之前的过期重复包（Go Read 先 pop
            // 再比较，stale 项自然落空丢弃；混入堆会堵住堆头）。
            if packet.seq < inner.next_seq {
                continue;
            }
            if packet.seq == inner.next_seq && inner.current.is_none() {
                inner.current = Some(packet);
            } else {
                inner.heap.push(BySeq(Reverse(packet.seq), packet));
            }
        }
        if let Some(failure) = failure {
            inner.failed = Some(failure);
        }
        inner.closed = true;
        inner.pushed = None;
        drop(inner);
        self.notify.notify_one();
    }

    /// 读取已重组的字节流。对应 Go `uploadQueue.Read`。
    ///
    /// - 顺序到达：直接返回 nextSeq 对应 packet 的 payload
    /// - 乱序到达：缓冲到 heap 直到 nextSeq 到来，超过 maxPackets 报错
    /// - partial read：payload 比 buf 大时分多次返回
    ///
    /// # Errors
    /// - [`SplitHttpError::PacketQueueTooLarge`]：乱序 packet 累计超过 max_packets
    pub async fn read(&self, dst: &mut [u8]) -> Result<usize> {
        loop {
            // 1. 优先消费 current（partial read）
            {
                let mut inner = self.inner.lock().await;
                if let Some(packet) = inner.current.take() {
                    let n = std::cmp::min(dst.len(), packet.payload.len());
                    dst[..n].copy_from_slice(&packet.payload[..n]);
                    if n < packet.payload.len() {
                        // 余下保留为 current，下次继续读（Bytes 零拷贝切片）
                        let mut rest = packet;
                        rest.payload = rest.payload.slice(n..);
                        inner.current = Some(rest);
                    } else {
                        // 完整消费，nextSeq++
                        inner.next_seq += 1;
                    }
                    return Ok(n);
                }
            }

            // 2. 检查 heap 中是否已有 nextSeq
            {
                let mut inner = self.inner.lock().await;
                if let Some(by_seq) = inner.heap.peek() {
                    let seq = by_seq.0.0;
                    if seq == inner.next_seq {
                        // 命中 nextSeq，pop 出来
                        let packet = inner.heap.pop().expect("peek() returned Some above").1;
                        drop(inner);
                        {
                            let mut inner = self.inner.lock().await;
                            inner.current = Some(packet);
                        }
                        continue;
                    }
                    if seq < inner.next_seq {
                        // issue #34：堆头是 next_seq 之前的过期重复包。Go Read 先 pop
                        // 最小项再比较，stale 项自然丢弃；这里不弹出会永久堵住堆头
                        // （后续正常 seq 永远轮不到，还会误触 max_packets 拆会话）。
                        let _stale = inner.heap.pop().expect("peek() returned Some above");
                        drop(inner);
                        continue;
                    }
                    if inner.heap.len() > inner.max_packets {
                        return Err(SplitHttpError::PacketQueueTooLarge {
                            max: inner.max_packets,
                            current: inner.heap.len(),
                        });
                    }
                }
                // heap 中没 nextSeq，需要从 channel 拉新 packet
            }

            // 3. 从 channel 拉新 packet
            {
                let mut inner = self.inner.lock().await;
                let closed = inner.closed;
                let receiver_opt = inner.pushed.as_mut();
                match receiver_opt {
                    None => {
                        // 已 close：heap 没匹配 packet → gap（客户端漏发）返 EOF。
                        // 若上传流中途失败，把终止错误交给读侧（issue #42），
                        // 不把截断伪装成干净 EOF。
                        if let Some(message) = inner.failed.take() {
                            return Err(SplitHttpError::StreamBodyError(message));
                        }
                        return Ok(0);
                    },
                    Some(rx) => {
                        // 持锁 await 会有死锁风险，先 try_recv 非阻塞
                        match rx.try_recv() {
                            Ok(packet) => {
                                if packet.seq == inner.next_seq {
                                    inner.current = Some(packet);
                                } else if packet.seq < inner.next_seq {
                                    // 4taf：迟到重复 packet（Go `seq < nextSeq` 静默丢弃自愈）。
                                    // 之前无条件 push 入堆使头位永不就位，直到 max_packets
                                    // 溢出拆会话（恶意客户端发 `seq=0` + 大流量即被打挂）。
                                    crate::hot_log!(
                                        tracing::Level::TRACE,
                                        "packet_seq={} next_seq={} split upload_queue dropping stale packet",
                                        packet.seq,
                                        inner.next_seq
                                    );
                                    drop(packet);
                                } else {
                                    inner.heap.push(BySeq(Reverse(packet.seq), packet));
                                    if inner.heap.len() > inner.max_packets {
                                        return Err(SplitHttpError::PacketQueueTooLarge {
                                            max: inner.max_packets,
                                            current: inner.heap.len(),
                                        });
                                    }
                                }
                                drop(inner);
                                continue;
                            },
                            Err(mpsc::error::TryRecvError::Empty) => {
                                if closed {
                                    drop(inner);
                                    continue;
                                }
                                drop(inner);
                                self.notify.notified().await;
                                continue;
                            },
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                inner.pushed = None;
                                drop(inner);
                                continue;
                            },
                        }
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_returns_payload_in_order() {
        let q = UploadQueue::new(10);
        q.push(Packet::new(b"hello".to_vec(), 0)).await.unwrap();
        let mut buf = [0u8; 32];
        let n = q.read(&mut buf).await.unwrap();
        assert_eq!(n, 5);
        assert_eq!(&buf[..n], b"hello");
    }

    /// close 必须唤醒「正在等待新 packet」的 read（生产路径：forward task 阻塞
    /// 在 queue.read() 等下一个 POST 分包时，session 删除触发 close）。缺失唤醒
    /// 时 forward task 永挂 → 上行管道不 EOF → 服务端桥/direct 链挂死
    /// （bd s10/s12 残余泄漏根因）。
    #[tokio::test]
    async fn close_wakes_pending_read() {
        let q = std::sync::Arc::new(UploadQueue::new(10));
        let q2 = std::sync::Arc::clone(&q);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 8];
            q2.read(&mut buf).await
        });
        // read 进入等待（无 packet 可读）
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        q.close().await;
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
        assert!(res.is_ok(), "close must wake a pending read");
        let n = res.unwrap().unwrap().unwrap();
        assert_eq!(n, 0, "read must return EOF after close");
    }

    #[tokio::test]
    async fn read_zero_byte_payload_returns_one() {
        // Go Test_regression_readzero：seq=0 + payload "x"，buf=20B → n=1
        let q = UploadQueue::new(10);
        q.push(Packet::new(b"x".to_vec(), 0)).await.unwrap();
        let mut buf = [0u8; 20];
        let n = q.read(&mut buf).await.unwrap();
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn read_handles_out_of_order_arrival() {
        let q = UploadQueue::new(10);
        q.push(Packet::new(b"second".to_vec(), 1)).await.unwrap();
        q.push(Packet::new(b"first".to_vec(), 0)).await.unwrap();

        let mut buf = [0u8; 32];
        let n = q.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"first");
        let n = q.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"second");
    }

    #[tokio::test]
    async fn read_partial_returns_remaining_next_call() {
        let q = UploadQueue::new(10);
        q.push(Packet::new(b"hello world".to_vec(), 0)).await.unwrap();
        let mut small = [0u8; 5];
        let n1 = q.read(&mut small).await.unwrap();
        assert_eq!(n1, 5);
        assert_eq!(&small, b"hello");

        let mut rest = [0u8; 32];
        let n2 = q.read(&mut rest).await.unwrap();
        assert_eq!(n2, 6);
        assert_eq!(&rest[..n2], b" world");
    }

    #[tokio::test]
    async fn read_multiple_packets_in_order() {
        let q = UploadQueue::new(20);
        for i in 0..5 {
            q.push(Packet::new(vec![i as u8; 3], i)).await.unwrap();
        }
        let mut buf = [0u8; 32];
        for i in 0..5u8 {
            let n = q.read(&mut buf).await.unwrap();
            assert_eq!(n, 3);
            assert_eq!(&buf[..n], &[i, i, i]);
        }
    }

    #[tokio::test]
    async fn read_eof_after_close_and_drained() {
        let q = UploadQueue::new(10);
        q.push(Packet::new(b"abc".to_vec(), 0)).await.unwrap();
        q.close().await;

        let mut buf = [0u8; 32];
        let n = q.read(&mut buf).await.unwrap();
        assert_eq!(n, 3);
        // 再读 → EOF
        let n = q.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn read_too_large_heap_errors() {
        // max_packets=2 同时是 channel 容量（GH #570）⇒ 4 个乱序包必须边 push
        // 边 read 才能灌满堆（生产形态：push 由 HTTP POST 任务驱动）。
        let q = std::sync::Arc::new(UploadQueue::new(2));
        let pusher = {
            let q = std::sync::Arc::clone(&q);
            tokio::spawn(async move {
                for seq in 1..=4u64 {
                    if q.push(Packet::new(vec![seq as u8], seq)).await.is_err() {
                        break;
                    }
                }
            })
        };
        let mut buf = [0u8; 32];
        let err = q.read(&mut buf).await.unwrap_err();
        pusher.abort();
        match err {
            SplitHttpError::PacketQueueTooLarge { max, current } => {
                assert_eq!(max, 2);
                assert!(current > 2);
            },
            other => panic!("expected PacketQueueTooLarge, got {other:?}"),
        }
    }

    /// GH #570：ingress channel 容量必须取 `max_packets`（Go `make(chan Packet,
    /// maxPackets)`），不是硬编码 64——消费者停摆时第 `cap+1` 个 push 必须挂起。
    /// 确定性判定：手动 poll 一次，channel 满 ⇒ send Pending（无 timing）。
    #[tokio::test]
    async fn push_blocks_at_configured_ingress_capacity() {
        // 1/2/4 = 显式小值；缺省值走 hub 同一消费口（scMaxBufferedPosts 未设 = 30）。
        let default_cap = crate::config::Config::default()
            .sc_max_buffered_posts_limit()
            .expect("default config is valid");
        assert_eq!(default_cap, 30);
        for cap in [1usize, 2, 4, default_cap] {
            let q = UploadQueue::new(cap);
            for i in 0..cap {
                q.push(Packet::new(vec![0u8], i as u64)).await.unwrap();
            }
            // 消费者停摆：channel 已满，第 cap+1 个 push 必须挂起在 send 上。
            let mut racing = Box::pin(q.push(Packet::new(vec![1u8], cap as u64)));
            let waker = futures_util::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                matches!(racing.as_mut().poll(&mut cx), std::task::Poll::Pending),
                "max_packets={cap}：第 {} 个 push 必须阻塞（旧实现恒允许 64）",
                cap + 1
            );
        }
    }

    /// 4taf：迟到重复 packet（seq < nextSeq）静默丢弃自愈。
    /// 之前会被 push 入堆 → 头位永不就位 → max_packets 溢出拆会话。
    #[tokio::test]
    async fn read_drops_stale_seq_does_not_poison_heap() {
        let q = UploadQueue::new(2);
        // 正常 seq=0
        q.push(Packet::new(b"OK".to_vec(), 0)).await.unwrap();
        let mut buf = [0u8; 32];
        let n = q.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"OK");
        // 现在 next_seq=1
        // 1. 迟到重复：seq=0（已消费）→ 必须丢弃不入堆
        q.push(Packet::new(b"STALE".to_vec(), 0)).await.unwrap();
        // 2. 正常：seq=2（gap=1 客户端漏发，Rust 行为）
        q.push(Packet::new(b"TWO".to_vec(), 2)).await.unwrap();
        // seq=1 缺失 + heap 只有 seq=2 + closed → 触发 EOF
        q.close().await;
        // 再读应返回 0（gap，没匹配），且不触发 PacketQueueTooLarge
        let n = q.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }

    /// issue #34：过期重复包若已在 reorder heap 里（乱序到达），堆头是 stale 时
    /// 必须弹出丢弃——修前直接跳过（既不 pop 也不消费），4 次读后堆头恒 stale
    /// 且 channel 已关 → Read 永久空转，会话挂死。
    #[tokio::test]
    async fn read_discards_stale_duplicate_at_heap_head() {
        // 容量取 64（**非**容量语义）：#850 起 `new(max_packets)` 的 ingress channel
        // 容量 = max_packets；本用例没有读端、连推 4 个包，容量给小了第 3 个 push
        // 就会永久阻塞（挂死）。断言只看 stale 丢弃与堆清空，与该值无关。
        let q = UploadQueue::new(64);
        // 先乱序收到两份 seq=2（重复），再补 0、1
        q.push(Packet::new(b"two".to_vec(), 2)).await.unwrap();
        q.push(Packet::new(b"two".to_vec(), 2)).await.unwrap();
        q.push(Packet::new(b"zero".to_vec(), 0)).await.unwrap();
        q.push(Packet::new(b"one".to_vec(), 1)).await.unwrap();
        q.close().await;

        let mut buf = [0u8; 8];
        let mut got = Vec::new();
        for _ in 0..3 {
            let n = q.read(&mut buf).await.unwrap();
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"zeroonetwo".to_vec(), "seq 0,1,2 必须各交付一次");

        // 堆里剩 seq=2 的重复包 → 必须被丢弃并返 EOF（不得挂死 / 不得 PacketQueueTooLarge）
        let n = tokio::time::timeout(std::time::Duration::from_secs(1), q.read(&mut buf))
            .await
            .expect("stale heap head must be discarded, not spin")
            .expect("stale duplicate must not raise PacketQueueTooLarge");
        assert_eq!(n, 0, "stale duplicate discarded → EOF");

        let inner = q.inner.lock().await;
        assert!(inner.heap.is_empty(), "stale duplicate must not remain in the heap");
        assert_eq!(inner.next_seq, 3);
    }

    /// issue #34 对照：stale 堆头被清掉后，其后更大的 seq 仍可被消费
    /// （Go Read 先 pop 最小项再比较的语义）。
    #[tokio::test]
    async fn stale_heap_head_does_not_block_later_seq() {
        // 同上：连推 5 个包、无读端 ⇒ 容量必须给足（非容量语义）。
        let q = UploadQueue::new(64);
        q.push(Packet::new(b"three".to_vec(), 3)).await.unwrap();
        q.push(Packet::new(b"three".to_vec(), 3)).await.unwrap();
        for (seq, payload) in [(0u64, &b"zero"[..]), (1, b"one"), (2, b"two")] {
            q.push(Packet::new(payload.to_vec(), seq)).await.unwrap();
        }
        q.close().await;

        let mut buf = [0u8; 8];
        let mut got = Vec::new();
        for _ in 0..4 {
            let n = q.read(&mut buf).await.unwrap();
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"zeroonetwothree".to_vec());

        let n = tokio::time::timeout(std::time::Duration::from_secs(1), q.read(&mut buf))
            .await
            .expect("stale duplicate must be discarded, not spin")
            .unwrap();
        assert_eq!(n, 0);
    }

    /// issue #42：上传流中途失败 → 已收字节仍按序可读，耗尽后返回终止错误而非
    /// 干净 EOF；错误只呈现一次，随后回到正常 EOF。
    #[tokio::test]
    async fn fail_surfaces_terminal_error_after_buffered_bytes() {
        let q = UploadQueue::new(4);
        q.push(Packet::new(b"abc".to_vec(), 0)).await.unwrap();
        q.fail("request body reset".into()).await;

        let mut buf = [0u8; 8];
        let n = q.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abc");

        match q.read(&mut buf).await {
            Err(SplitHttpError::StreamBodyError(message)) => {
                assert!(message.contains("request body reset"), "got {message}")
            },
            other => panic!("truncated upload must surface StreamBodyError, got {other:?}"),
        }
        assert_eq!(q.read(&mut buf).await.unwrap(), 0, "error is delivered once, then EOF");
    }

    /// issue #42：`fail` 之后的 `close`（stream-up 泵的收尾顺序）不得清掉终止错误。
    #[tokio::test]
    async fn close_after_fail_keeps_terminal_error() {
        let q = UploadQueue::new(4);
        q.fail("boom".into()).await;
        q.close().await;
        let mut buf = [0u8; 8];
        assert!(matches!(
            q.read(&mut buf).await,
            Err(SplitHttpError::StreamBodyError(message)) if message == "boom"
        ));
    }

    /// issue #35 判别：并发 close 下，所有被 ack 成功（`push` 返回 Ok）的分包都必须
    /// 在读侧交付，绝不能被 close 丢弃后仍报成功。
    #[tokio::test]
    async fn acknowledged_pushes_survive_concurrent_close() {
        let q = std::sync::Arc::new(UploadQueue::new(128));
        // 内置 channel cap = 64：顺序填满，全部必然 Ok
        const FILL: u64 = 64;
        for seq in 0..FILL {
            q.push(Packet::new(vec![seq as u8], seq)).await.unwrap();
        }
        // 阻塞生产者：channel 满 → send 挂起，close 后才被唤醒（必然 Err 或保留）
        let blocked = {
            let q = std::sync::Arc::clone(&q);
            tokio::spawn(async move { q.push(Packet::new(vec![0xEE], FILL)).await })
        };
        q.close().await;
        let blocked_result = blocked.await.unwrap();

        let mut buf = [0u8; 8];
        let mut got = Vec::new();
        loop {
            let n = q.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        let mut expected: Vec<u8> = (0..FILL as u8).collect();
        // 前 64 个 ack 成功的包必须全量按序交付
        assert!(got.starts_with(&expected), "acknowledged packets lost: got {got:?}");
        match blocked_result {
            Ok(()) => {
                expected.push(0xEE);
                assert_eq!(got, expected, "acknowledged blocked push must be delivered too");
            },
            Err(_) => assert!(
                got == expected || got.last() == Some(&0xEE),
                "rejected push may be conservatively retained but never reorder: got {got:?}"
            ),
        }
    }

    #[tokio::test]
    async fn push_after_close_errors() {
        let q = UploadQueue::new(10);
        q.close().await;
        let err = q.push(Packet::new(vec![1], 0)).await.unwrap_err();
        assert!(matches!(err, SplitHttpError::QueueClosed));
    }

    #[tokio::test]
    async fn interleaved_push_and_read() {
        // 模拟真实场景：read 在 push 前 await，被 notify 唤醒
        let q = std::sync::Arc::new(UploadQueue::new(20));

        let q2 = std::sync::Arc::clone(&q);
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            let mut buf = [0u8; 8];
            loop {
                let n = q2.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            out
        });

        // 顺序 push 10 个 packet
        for i in 0..10u64 {
            q.push(Packet::new(vec![i as u8; 2], i)).await.unwrap();
        }
        q.close().await;

        let result = reader.await.unwrap();
        assert_eq!(result.len(), 20);
        for (i, &byte) in result.iter().enumerate() {
            assert_eq!(byte, (i / 2) as u8);
        }
    }

    /// issue #49 判别性回归（旧实现此测试红）：push 的 send 在 close 关键区进行中
    /// 完成入缓冲（drain 已观察空、rx 未 drop、flip 未落），旧实现当场返回 Ok——
    /// 包随后随 receiver 一起被丢弃，却被 ack 成功。新实现 send 后必须取 inner 锁
    /// 复检 closed：close 关键区全程持锁 ⇒ 本包复检排在 flip 之后 ⇒ 必报 QueueClosed。
    #[tokio::test]
    async fn push_send_landing_inside_close_critical_section_must_error() {
        let q = std::sync::Arc::new(UploadQueue::new(4));
        // 占住 inner 锁 = 模拟 close 关键区进行中（drain 已过、rx 未 drop）
        let mut guard = q.inner.lock().await;

        let mut racing = Box::pin(q.push(Packet::new(b"raced".to_vec(), 0)));
        let waker = futures_util::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        // channel 有空位 ⇒ 一次 poll 即 send 入缓冲完成；随后复检在锁上排队 →
        // Pending。旧实现此 poll 直接 Ready(Ok(()))（缺陷形态：未复检即 ack）。
        assert!(
            matches!(racing.as_mut().poll(&mut cx), std::task::Poll::Pending),
            "send 完成后必须等 close 关键区结束再复检 closed（旧实现此处已错误返回 Ok）"
        );

        // close 关键区收尾：flip + drop receiver —— 刚入缓冲的包被丢弃
        guard.closed = true;
        guard.pushed = None;
        drop(guard);

        match racing.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Err(SplitHttpError::QueueClosed)) => {},
            other => {
                panic!("close 关键区内入缓冲的包被丢弃，push 必须报 QueueClosed，got {other:?}")
            },
        }
        // 包确实未保留：读侧 EOF
        let mut buf = [0u8; 8];
        assert_eq!(q.read(&mut buf).await.unwrap(), 0, "被丢弃的包绝不能出现在读侧");
    }
}
