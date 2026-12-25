//! 写侧跨调用聚合（bd Xray-core-rust-lqvkk / 6eirh 对症修复）。
//!
//! 现状（诊断 reports/2026-12-25-vmess-ss-tax）：每 hop 每 ~16KiB 一次 socket
//! syscall（满额 1066-1339 ops/MB vs sing-box 128-271），读侧 readv 聚合被写侧
//! 节律钳死（对端 socket 里只有 ~16KiB 可收）。本件把 wire 写攒批到预算
//! （32KiB）再下发，对齐 sing-box「每 syscall ~32KiB」形态。
//!
//! **锁步规避（bd 7choj 教训，硬约束）**：7choj 的失败模式是「攒满 FRAMES 才
//! 写」的**主动等待**——攒批期间泵停摆，对端也停，整链退化成锁步。本件没有
//! 任何主动等待，积压只被四个**进度保底**触发器下发：
//!
//! 1. 预算满（32KiB）：`poll_write` 收下即推，不攒第二窗；
//! 2. 读侧事件（泵回合边界）：`poll_read` 前非阻塞推积压——对端没数据给
//!    我们时正是下发我们积压的时机（echo 串行因果链由此保进度）；
//! 3. 显式 `poll_flush`（协议控制帧/收尾点）；
//! 4. `poll_shutdown`（连接收尾，bd VISIONMAC 教训：收尾必须排空）。
//!
//! 单次下发 ≤32KiB < loopback SNDBUF 一小部分（7choj 判据），一次 `write_all`
//! 不等对端窗口。env 闸门 `xray.buf.writeagg`（alt `XRAY_WRITE_AGG`），缺省开，
//! `0`/`false` 关闭（对照测量用）。

use std::{
    io,
    pin::Pin,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    buffer::Buffer,
    io::{Result as BufResult, Writer as BufWriter},
    multi::MultiBuffer,
};

/// 单次下发预算：积压达到即推（bd 7choj 判据「≤ socket 缓冲一小部分」，
/// sing-box 行为学 = 每 syscall ~32KiB）。
pub const WRITE_AGG_BUDGET: usize = 32 * 1024;

/// 积压硬上限（异常大批兜底，超限强推分段；沿 `CoalescingWriter::MAX_COALESCE`）。
const MAX_PENDING: usize = 256 * 1024;

/// 积压缓冲初始预留（预算 + 一批 readv 上限，避免热路径 realloc）。
const PENDING_RESERVE: usize = WRITE_AGG_BUDGET + 64 * 1024;

/// `xray.buf.writeagg`（alt `XRAY_WRITE_AGG`）解析结果缓存。
/// 缺省 true = 开。`0`/`false`（不分大小写）= 关。
static WRITE_AGG_ENABLED: LazyLock<AtomicBool> = LazyLock::new(|| AtomicBool::new(parse_env()));

fn parse_env() -> bool {
    let v = std::env::var("xray.buf.writeagg").or_else(|_| std::env::var("XRAY_WRITE_AGG")).ok();
    match v.as_deref() {
        None => true,
        Some(s) => !matches!(s.trim(), "0" | "false" | "FALSE" | "False"),
    }
}

/// 进程级闸门（装配点调用；env 启动后变更不回读，语义同 readv 闸门）。
#[must_use]
pub fn enabled() -> bool {
    WRITE_AGG_ENABLED.load(Ordering::Relaxed)
}

/// 聚合积压公共状态。
#[derive(Default)]
struct Pending {
    buf: Vec<u8>,
    /// 已推到内层的字节数（部分写游标）。
    pos: usize,
    /// 读腿推积压时撞到的写错误：先存，下次写路径上报（不吞——读腿还要
    /// 消费对端数据/FIN，不能就地断链）。
    held_err: Option<io::Error>,
}

impl Pending {
    fn extend(&mut self, data: &[u8]) {
        if self.buf.capacity() == 0 {
            self.buf.reserve(PENDING_RESERVE);
        }
        self.buf.extend_from_slice(data);
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.pos = 0;
    }
}

// ========== AggStream：整流包装（读端直通 + 写端积压） ==========

/// 写聚合整流包装器：`poll_write` 收进积压（恒 Ready），四个进度保底触发器
/// 下发（见模块注释）。读端直通内层，仅在调用前**非阻塞**推一把积压。
///
/// 收尾契约：调用方必须走 `poll_shutdown` / `poll_flush`（tokio 收尾链）——
/// 错误路径直接 drop 时积压（≤32KiB）随连接一起作废，与断链语义一致。
pub struct AggStream<S> {
    inner: S,
    pending: Pending,
}

impl<S> AggStream<S> {
    pub fn new(inner: S) -> Self {
        Self { inner, pending: Pending::default() }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    /// 受控内层访问（跨 crate 的 trait 壳转发 addr/alpn 等元信息用；
    /// 读写 poll 一律走 `AsyncRead`/`AsyncWrite`，不从这里绕过聚合）。
    pub fn inner_ref(&self) -> &S {
        &self.inner
    }

    /// 受控内层可变访问（`poll_read_multi` 等 trait 方法转发用）。
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// 积压是否未净（诊断/测试面）。
    #[must_use]
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// 推积压到内层直到净 / 写满（Pending）。`blocking=true`（预算满/flush/
    /// shutdown 路径）时 Pending 传播给调用方等待；`blocking=false`（读腿
    /// 回合边界）时 Pending 就停——读照常进行，写事件唤醒后续推（waker 已
    /// 由 `inner.poll_write` 注册，readiness 为电平语义不丢唤醒）。
    fn drain_pending(&mut self, cx: &mut Context<'_>, blocking: bool) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.pending.pos < self.pending.buf.len() {
            let pos = self.pending.pos;
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending.buf[pos..]) {
                Poll::Ready(Ok(n)) => self.pending.pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending if blocking => return Poll::Pending,
                Poll::Pending => break,
            }
        }
        if self.pending.pos >= self.pending.buf.len() && !self.pending.buf.is_empty() {
            self.pending.reset();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AggStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        rbuf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 泵回合边界：读内层前先非阻塞推积压。推不净不挡读。
        if !this.pending.is_empty() {
            match this.drain_pending(cx, false) {
                Poll::Ready(Ok(())) => {},
                Poll::Ready(Err(e)) => {
                    this.pending.held_err = Some(e);
                },
                Poll::Pending => {},
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, rbuf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AggStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.pending.held_err.take() {
            return Poll::Ready(Err(e));
        }
        // 积压超限（异常大批兜底）或收下本批后达预算 → 先推。
        let need_drain = this.pending.buf.len() >= MAX_PENDING
            || this.pending.buf.len() + buf.len() >= WRITE_AGG_BUDGET;
        if need_drain && !this.pending.is_empty() {
            std::task::ready!(this.drain_pending(cx, true))?;
        }
        this.pending.extend(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.drain_pending(cx, true))?;
        // 推净聚合缓冲后再排内层自身缓冲（TLS record / BufWriter）。
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.drain_pending(cx, true))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        // 聚合缓冲本身就是「攒批」形态：上层分段写进来由本件合并。
        false
    }
}

// ========== AggWriter：写-only 包装（`xray_buf::io::Writer` 形态） ==========

/// 写聚合 Writer 形态：给已 split 的写半用（如 vless inbound F2 装配位——
/// 该处 join 再 split 会回退 bd 32u7q 的单锁教训，只能写-only）。
///
/// 泵回合边界兜底由泵侧 select `Writer::has_pending` + `Writer::flush_pending`
/// 实现（xray-core `relay_pump` down 腿）。
pub struct AggWriter<W> {
    inner: W,
    pending: Pending,
}

impl<W: AsyncWrite + Unpin + Send> AggWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner, pending: Pending::default() }
    }

    /// poll 形态推净积压（部分写游标续传，Pending 时数据留积压里）。
    fn drain_all_poll(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.pending.pos < self.pending.buf.len() {
            let pos = self.pending.pos;
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending.buf[pos..]) {
                Poll::Ready(Ok(n)) => self.pending.pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.pending.buf.is_empty() {
            self.pending.reset();
        }
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin + Send> BufWriter for AggWriter<W> {
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = BufResult<()>> + Send + '_>> {
        Box::pin(async move {
            if let Some(e) = self.pending.held_err.take() {
                return Err(crate::io::classify_io_error(e, false));
            }
            for buf in mb.into_buffers() {
                if buf.is_empty() {
                    continue;
                }
                // 预算满：先阻塞推净旧积压再收新块（write_all 驱动 inner）。
                let need_drain = self.pending.buf.len() >= MAX_PENDING
                    || self.pending.buf.len() + buf.len() >= WRITE_AGG_BUDGET;
                if need_drain && !self.pending.is_empty() {
                    self.inner
                        .write_all(&self.pending.buf[self.pending.pos..])
                        .await
                        .map_err(|e| crate::io::classify_io_error(e, false))?;
                    self.pending.reset();
                }
                self.pending.extend(buf.bytes());
            }
            Ok(())
        })
    }

    fn poll_write_multi_buffer(
        &mut self,
        cx: &mut Context<'_>,
        mb: &mut MultiBuffer,
    ) -> Poll<BufResult<()>> {
        // poll 形态：逐块收进积压（恒可收），预算满时推——推不动（Pending）
        // 时未消费块整体放回 `mb`，等写事件重 poll（跨 poll 保活契约）。
        if let Some(e) = self.pending.held_err.take() {
            return Poll::Ready(Err(crate::io::classify_io_error(e, false)));
        }
        let mut buffers = std::mem::take(mb).into_buffers();
        let mut idx = 0usize;
        loop {
            let next_len = buffers.get(idx).map_or(0, Buffer::len);
            let need_drain = self.pending.buf.len() >= MAX_PENDING
                || self.pending.buf.len() + next_len >= WRITE_AGG_BUDGET;
            if need_drain && !self.pending.is_empty() {
                match self.drain_all_poll(cx) {
                    Poll::Ready(Ok(())) => {},
                    Poll::Ready(Err(e)) => {
                        *mb = MultiBuffer::from_buffers(buffers.split_off(idx));
                        return Poll::Ready(Err(crate::io::classify_io_error(e, false)));
                    },
                    Poll::Pending => {
                        *mb = MultiBuffer::from_buffers(buffers.split_off(idx));
                        return Poll::Pending;
                    },
                }
            }
            match buffers.get(idx) {
                Some(buf) => {
                    if !buf.is_empty() {
                        self.pending.extend(buf.bytes());
                    }
                    idx += 1;
                },
                None => return Poll::Ready(Ok(())),
            }
        }
    }

    fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// poll_fn 形态：future 被 select 丢弃后重建时，从 `pending.pos` 续传
    /// （游标持久化在 self 里）——部分写绝不重发已进内核的字节。
    fn flush_pending(&mut self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        Box::pin(std::future::poll_fn(move |cx| self.drain_all_poll(cx)))
    }

    fn shutdown_flush(&mut self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        Box::pin(async move {
            if self.pending.pos < self.pending.buf.len() {
                self.inner.write_all(&self.pending.buf[self.pending.pos..]).await?;
                self.pending.reset();
            }
            AsyncWriteExt::flush(&mut self.inner).await?;
            self.inner.shutdown().await
        })
    }
}

// ========== 装配入口 ==========

/// 组合流 marker trait：`dyn AsyncRead + AsyncWrite` 不能有两个主 trait
/// （同 `xray-proxy-vless` `VlessStream` 形态）。
pub trait AggDuplexStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AggDuplexStream for T {}

/// env 门控的整流装配：开 → `AggStream`（Box 化统一类型），关 → 直通 Box。
pub fn maybe_wrap_stream<S>(s: S) -> Box<dyn AggDuplexStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if enabled() { Box::new(AggStream::new(s)) } else { Box::new(s) }
}

/// env 门控的写-only 装配（`Writer` 形态）：开 → `AggWriter`，
/// 关 → 直通 [`crate::io::new_writer`]（行为与改前一致）。
pub fn maybe_wrap_writer<W>(w: W) -> Box<dyn BufWriter>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    if enabled() { Box::new(AggWriter::new(w)) } else { Box::new(crate::io::new_writer(w)) }
}

// ========== 测试 ==========

#[cfg(test)]
mod tests {
    use tokio::{
        io::AsyncReadExt,
        time::{Duration, timeout},
    };

    use super::*;

    #[tokio::test]
    async fn stream_preserves_byte_order_across_budget_flush() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mut agg = AggStream::new(client);
        // 三批各 20KiB：批 1 收下（<预算）、批 2 收下后 40KiB≥预算触发推、
        // 批 3 收下进积压，shutdown 排尾巴。字节序必须不变。
        let batch = vec![7u8; 20 * 1024];
        agg.write_all(&batch).await.unwrap();
        agg.write_all(&batch).await.unwrap();
        agg.write_all(&batch).await.unwrap();
        agg.shutdown().await.unwrap();
        drop(agg);
        let mut got = Vec::new();
        let mut srv = server;
        srv.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 60 * 1024);
        assert!(got.iter().all(|&b| b == 7));
    }

    /// 串行因果链：写 16KiB（<预算，不主动发）→ 读腿（对端还没回包，读将
    /// Pending）→ 读腿 flush 必须先把请求发下去，否则对端 read 挂死。
    #[tokio::test]
    async fn read_side_flushes_pending_before_blocking_on_read() {
        let (a_side, mut b_side) = tokio::io::duplex(64 * 1024);
        let mut a = AggStream::new(a_side);
        let req = vec![1u8; 16 * 1024];
        a.write_all(&req).await.unwrap();
        let peer = tokio::spawn(async move {
            let mut got = vec![0u8; 16 * 1024];
            b_side.read_exact(&mut got).await.expect("peer must receive flushed pending");
            got
        });
        // 本端发起一次读（将 Pending）：触发读腿 flush。
        let mut scratch = [0u8; 64];
        let _ = timeout(Duration::from_secs(5), a.read(&mut scratch)).await;
        let got = timeout(Duration::from_secs(5), peer).await.unwrap().unwrap();
        assert_eq!(got, req);
    }

    /// 内层缓冲小（部分写场景）：断言部分写游标续传、字节不丢不重。
    #[tokio::test]
    async fn partial_write_cursor_resumes() {
        let (client, server) = tokio::io::duplex(8 * 1024);
        let mut agg = AggStream::new(client);
        let batch: Vec<u8> = (0..48 * 1024).map(|i| i as u8).collect();
        let expected = batch.clone();
        let write = tokio::spawn(async move {
            agg.write_all(&batch).await.unwrap();
            agg.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        let mut srv = server;
        srv.read_to_end(&mut got).await.unwrap();
        write.await.unwrap();
        assert_eq!(got, expected);
    }

    /// AggWriter：Writer 形态字节序保持 + 预算推。
    #[tokio::test]
    async fn agg_writer_multi_buffer_byte_order() {
        use crate::{buffer::Buffer, io::Writer as _};
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mut w = AggWriter::new(client);
        let mk = |b: u8| Buffer::from_vec(vec![b; 16 * 1024]);
        w.write_multi_buffer(crate::multi::MultiBuffer::from_buffers(vec![mk(1)])).await.unwrap();
        w.write_multi_buffer(crate::multi::MultiBuffer::from_buffers(vec![mk(2)])).await.unwrap();
        w.shutdown_flush().await.unwrap();
        drop(w);
        let mut got = Vec::new();
        let mut srv = server;
        srv.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 32 * 1024);
        assert!(got[..16 * 1024].iter().all(|&b| b == 1));
        assert!(got[16 * 1024..].iter().all(|&b| b == 2));
    }

    #[test]
    fn env_gate_defaults_on() {
        assert!(parse_env());
    }
}
