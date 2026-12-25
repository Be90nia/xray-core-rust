//! SS 直挂连接（出站 + 入站）：读写两半各自直挂 SS wire（**删 duplex 中转层**）。
//!
//! 旧实现（[`crate::dispatcher::SsConnection`] + `pump_ss_stream`）：
//! `tokio::io::duplex(64KiB)` + **单任务 `select!` 泵**——每方向多一遍中转 memcpy
//! （duplex 环）+ 一次 task 唤醒，且**双向被同一任务的 `select!` 串行推进**
//! （`slow-root-cause.md` §R3：本仓 `nanosleep` 3814 次 / 27x futex 的结构指纹）。
//!
//! 新实现（本文件）：直接实现 `AsyncRead`/`AsyncWrite`：
//! - **读半**：wire 字节直落 `BytesMut` spare 区 → `SSStream::try_open_chunk` 原地解密 →
//!   交付调用方（**零中转拷贝**）；
//! - **写半**：明文进 64KiB 暂存（帧头预留 `2 + tag_size` 字节）→ `SSStream::seal_chunk_in_place`
//!   **原地 seal**，sealed size 段填进预留区 → `[sealed_size][ciphertext+tag]`
//!   整帧一段连续内存**单次**写落 wire。
//!
//! 两个方向由 bridge 的上行/下行两个任务**各自独立**驱动（不再有单任务 `select!`
//! 串行推进），读写的 `&mut` 互斥由 `tokio::io::split` 的轮询级锁保证。
//!
//! **wire 不变量**：帧格式 / 序号 / 加密顺序与旧泵**逐字节一致**——seal 逻辑复用
//! `SSStream::seal_chunk_in_place`（与旧 `write_chunk_in_place` 同源同一份代码），
//! SS-2022 请求头复用 `SSStream::build_client_2022_header`（与旧
//! `emit_pending_client_2022` 同源），SS-2022 **响应头**复用
//! `SSStream::build_server_2022_header`（与 `write_chunk` 服务端分支同源）——入站侧
//! 首写必发响应头，漏发客户端整条响应流解不出。

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_buf::buffer::Buffer;
use xray_transport::connection::Connection;

use crate::{
    error::SsError,
    stream::{ChunkOut, SSStream},
};

/// 上行明文暂存块尺寸（与旧 pump 的 `up_buf` 同值 ⇒ 帧长分布不变）。
const STAGE_SIZE: usize = 64 * 1024;

/// 下行 wire 缓冲预留（与旧 pump 的 `pending.reserve` 同值）。
const DOWN_RESERVE: usize = 16 * 1024;

/// 下行读批窗口：桥层按此容量建读缓冲（[`Connection::tls_readbuf_size`] 钩子）。
///
/// 读半一次 `poll_read` 能交付**整 chunk 明文**（wire u16 长度域上限
/// [`SSStream`] 的 65535B）；桥层缺省读缓冲是池化 8KiB，会把一个 64KiB chunk
/// 劈成 8 批（8 次 memcpy + 8 次 mpsc 交接 + 8 次写 syscall）。
const READ_BUF_CAP: usize = 64 * 1024;

/// 待落线的密文输出态。
#[derive(Debug, Clone, Copy)]
enum Out {
    /// 无待落线内容。
    Idle,
    /// SS-2022 请求头：整块字节在 `head`（**单段写出**，等价旧泵的一次 `write_all`）。
    Header {
        /// `head` 已写字节数。
        done: usize,
    },
    /// 常规 chunk：整帧（`[sealed_size][ciphertext][tag]`）已在 `stage` 连续就位。
    Chunk {
        /// 整帧已写字节数。
        done: usize,
    },
}

/// SS 直挂连接：读写两半直挂 SS wire（**删 duplex 中转层**）。
///
/// 取代旧的「duplex + 单任务泵」中转层：上行明文直接进 64KiB 暂存并原地 seal
/// 落线；下行 wire 字节直接解帧交付。双向由调用方（bridge）的两个独立任务驱动。
///
/// 泛型化（票 `7r0vj`）：`C` 是底层字节流，出站用 `Box<dyn Connection>`、入站用
/// accept 出来的裸流（`SSStream<C>` 直接包进来，不复制 poll 机件）。
pub struct SsStreamConn<C> {
    /// SS chunk 流（读写 AEAD/序号分列，见 [`SSStream`]）。
    ss: SSStream<C>,
    /// 下行：已解出的明文待交付（chunk 大于调用方缓冲时保留余量）。
    plain: Bytes,
    /// 下行：未解帧的 wire 字节（`split_to` 切帧为 O(1)）。
    pending: BytesMut,
    /// 上行：明文暂存（起始预留 `head_room` 字节帧头槽；seal 时原地覆写为密文，
    /// 落线完成后由 [`Self::reset_stage`] 复位复用）。
    stage: Buffer,
    /// 上行：暂存区内的明文字节数。
    staged: usize,
    /// 上行：暂存区起始帧头预留字节数（`2 + tag_size`：sealed size 段定长）。
    head_room: usize,
    /// 上行：待落线的头部字节（SS-2022 请求/响应头；常规 chunk 帧头进 `stage` 预留槽）。
    head: Vec<u8>,
    /// 上行：待落线状态。
    out: Out,
}

impl<C: AsyncRead + AsyncWrite + Unpin> SsStreamConn<C> {
    /// 从已写完首帧（addr+port）的 `SSStream` 构造。
    ///
    /// SS-2022 客户端的请求头在此登记为**首写待发**：首次 `poll_write` 就把头与首段
    /// 明文合封成一次写出；首次 `poll_flush`（无明文时）或首次 `poll_read` 立刻发
    /// padding-only 请求头（Go `requestDone` 起始即写头，server-speaks-first 目标
    /// 否则双向等死锁）。`poll_shutdown` 保留兜底。
    #[must_use]
    pub fn new(stream: SSStream<C>) -> Self {
        let head_room = 2 + stream.tag_size();
        let mut me = Self {
            ss: stream,
            plain: Bytes::new(),
            pending: BytesMut::new(),
            stage: Buffer::new_pooled(STAGE_SIZE),
            staged: 0,
            head_room,
            head: Vec::new(),
            out: Out::Idle,
        };
        me.reset_stage();
        me
    }

    /// 复位暂存区为空并重建帧头预留区（`head_room` 字节）。
    ///
    /// `Buffer` 无起始偏移 setter：先写占位字节再 `advance` 把读游标钉在预留区之后，
    /// 后续明文从预留区末尾追加，seal 后 `prepend_head` 即得整帧连续一段。
    fn reset_stage(&mut self) {
        let head_room = self.head_room;
        self.stage.clear();
        self.head.clear();
        self.head.resize(head_room, 0);
        let n = self.stage.write_from(&self.head);
        debug_assert_eq!(n, head_room, "暂存块容量不足以容纳帧头预留区");
        self.stage.advance(head_room);
        self.head.clear();
    }

    /// 单 chunk 明文载荷上限（暂存容量 - 帧头预留 - tag 空间，且 ≤ 互通安全上限
    /// [`SSStream::wire_chunk_payload_cap`]：Go legacy 读侧 uint16 回绕线）。
    fn up_cap(&self) -> usize {
        self.stage
            .capacity()
            .saturating_sub(self.head_room)
            .saturating_sub(self.ss.tag_size())
            .min(self.ss.wire_chunk_payload_cap())
    }

    /// 把暂存明文封成一个待落线单元（原地 seal，零载荷拷贝）。
    fn seal_stage(&mut self) -> Result<(), SsError> {
        // SS-2022 入站首写：响应头（resp_salt + sealed fixed + sealed 首段）必须与
        // 首段数据同块落线（sing `serverConn.writeResponse`）——漏发则客户端
        // `drive_2022_rekey` 解不出任何响应字节。
        if self.ss.has_pending_server_2022() {
            let (wire, used) = self.ss.build_server_2022_header(self.stage.bytes())?;
            self.take_header(&wire, used);
            return Ok(());
        }
        if self.ss.has_pending_client_2022() {
            // SS-2022 首写：请求头（prefix + sealed fixed + sealed var，并入首段
            // payload）**单块写出**（Go `WriteTCPRequest` 的 handshakeBuf 单写语义）。
            let payload = self.stage.bytes();
            let (wire, used) = self.ss.build_client_2022_header(payload)?;
            self.take_header(&wire, used);
        } else {
            self.ss.seal_chunk_in_place(&mut self.stage)?;
            // 整帧连续：sealed size 段填进暂存区预留的帧头槽，[sealed_size][密文][tag]
            // 落在一段连续内存上（Windows loopback 多段 send 成本按段数走，bd 7choj）。
            self.head.clear();
            self.head.extend_from_slice(self.ss.sealed_size_chunk());
            let head_len = self.head.len();
            self.stage.prepend_head(head_len);
            self.stage.as_mut()[..head_len].copy_from_slice(&self.head);
            self.out = Out::Chunk { done: 0 };
            self.staged = 0;
        }
        Ok(())
    }

    /// 登记一个待落线的头部单元（SS-2022 请求/响应头）：头部进 `head`，被并入
    /// 头部的 `used` 字节从暂存区消费；余量前移复位并重建帧头预留区。
    fn take_header(&mut self, wire: &[u8], used: usize) {
        if used > 0 {
            self.stage.advance(used);
            self.staged -= used;
            // 余量前移复位：`Buffer` 的 `advance` 不回卷起点，留着会让后续写入
            // 按 `capacity - end` 算空间 → 少算 `used` 字节。首写一次性拷贝。
            let rest = self.stage.bytes().to_vec();
            self.reset_stage();
            if !rest.is_empty() {
                self.stage.write_from(&rest);
            }
        }
        self.head.clear();
        self.head.extend_from_slice(wire);
        self.out = Out::Header { done: 0 };
    }

    /// 推进待落线内容（写 wire）。返回 `Pending` 表示 wire 未就绪。
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.out {
                Out::Idle => return Poll::Ready(Ok(())),
                Out::Header { done } => {
                    let total = self.head.len();
                    if done >= total {
                        self.out = Out::Idle;
                        continue;
                    }
                    let n = {
                        let (ss, head) = (&mut self.ss, &self.head);
                        match Pin::new(ss.get_mut()).poll_write(cx, &head[done..]) {
                            Poll::Ready(Ok(n)) => n,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    };
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    let Out::Header { done } = &mut self.out else {
                        unreachable!("out 态在 poll 内不变");
                    };
                    *done += n;
                    if *done >= total {
                        self.out = Out::Idle;
                        // 旧泵每块落线后 flush 底层（TLS 记录上线）。
                        match self.poll_flush_inner(cx) {
                            Poll::Ready(Ok(())) => {},
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                },
                Out::Chunk { done } => {
                    let total = self.stage.len();
                    if done >= total {
                        self.out = Out::Idle;
                        self.staged = 0;
                        self.reset_stage();
                        continue;
                    }
                    let n = {
                        let (ss, stage) = (&mut self.ss, &self.stage);
                        match Pin::new(ss.get_mut()).poll_write(cx, &stage.bytes()[done..]) {
                            Poll::Ready(Ok(n)) => n,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    };
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    let Out::Chunk { done } = &mut self.out else {
                        unreachable!("out 态在 poll 内不变");
                    };
                    *done += n;
                    if *done >= total {
                        self.out = Out::Idle;
                        // 落线完成 → 暂存区复位（池化块复用，零新分配）。
                        self.staged = 0;
                        self.reset_stage();
                        match self.poll_flush_inner(cx) {
                            Poll::Ready(Ok(())) => {},
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                },
            }
        }
    }

    /// flush 底层连接（TLS 记录上线；裸 TCP 为空操作）。
    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.ss.get_mut()).poll_flush(cx)
    }

    /// SS-2022 客户端请求头「请求开始即发」（Go `requestDone` 起始写头，payload 可为空）。
    ///
    /// 暂存区有明文时不动——留给 [`Self::seal_stage`] 把请求头与首段 payload 合封成
    /// **一次**写出。无明文则立刻登记 padding-only 请求头待发：不等 `poll_shutdown`
    /// （server-speaks-first 目标否则双向等死锁）。
    ///
    /// 幂等：待发状态由 `build_client_2022_header` 一次性 `take`，重复调用即 no-op。
    fn arm_client_header(&mut self) -> Result<(), SsError> {
        if !matches!(self.out, Out::Idle) || self.staged > 0 || !self.ss.has_pending_client_2022() {
            return Ok(());
        }
        let (wire, _used) = self.ss.build_client_2022_header(&[])?;
        self.take_header(&wire, 0);
        Ok(())
    }
}

impl<C: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsStreamConn<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            // ① 已解出的明文交付（chunk 大于调用方缓冲时保留余量）。
            if !me.plain.is_empty() {
                let n = me.plain.len().min(buf.remaining());
                buf.put_slice(&me.plain[..n]);
                me.plain.advance(n);
                return Poll::Ready(Ok(()));
            }
            // ② SS-2022 请求头「请求开始即发」+ 推进待落线内容（写半由下行任务顺带驱动）。
            if let Err(e) = me.arm_client_header() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())));
            }
            match me.poll_out(cx) {
                Poll::Ready(Ok(())) => {},
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {},
            }
            // ③ 解帧：整帧解出才推进 nonce（半帧不推进，与旧泵同）。
            match me.ss.try_open_chunk(&mut me.pending) {
                Ok(ChunkOut::Message(plain)) => {
                    me.plain = plain;
                    continue;
                },
                Ok(ChunkOut::NeedMore) => {
                    // 需要更多 wire 字节：直读进 pending 的 spare 区（零中转拷贝）。
                    me.pending.reserve(DOWN_RESERVE);
                    let n = {
                        let spare = me.pending.spare_capacity_mut();
                        let mut rb = ReadBuf::uninit(spare);
                        let inner = me.ss.get_mut();
                        match Pin::new(inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => rb.filled().len(),
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    };
                    if n == 0 {
                        // wire EOF：关写向（旧泵同语义），下一次 poll 继续报 EOF。
                        let _ = Pin::new(me.ss.get_mut()).poll_shutdown(cx);
                        return Poll::Ready(Ok(()));
                    }
                    // SAFETY: 刚由底层读入 `n` 个已初始化字节到 pending 的 spare 区，
                    // `n ≤ spare.len()`，写入范围与已初始化范围严格一致。
                    unsafe { me.pending.advance_mut(n) };
                },
                Ok(ChunkOut::End) => {
                    // 0 长度 chunk = 流结束标记。
                    let _ = Pin::new(me.ss.get_mut()).poll_shutdown(cx);
                    return Poll::Ready(Ok(()));
                },
                // 协议/AEAD 解帧错：保 kind（InvalidData），文案不改。
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        e.to_string(),
                    )));
                },
            }
        }
    }
}

impl<C: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsStreamConn<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        // ① 待落线内容先冲刷（wire 未就绪 → 背压，未消费任何明文）。
        match me.poll_out(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        // ② 明文进暂存区（一次 memcpy；密文 seal 原地覆写，载荷零拷贝）。
        let room = me.up_cap() - me.staged;
        let n = buf.len().min(room);
        if n > 0 {
            me.stage.write_from(&buf[..n]);
            me.staged += n;
        }
        // ③ 满块 / SS-2022 请求头待发 → 原地 seal：头与首段 payload 合封成**一次**
        //    写出（Go `WriteTCPRequest(initialPayload)`），头不留在缓冲区里等 flush。
        if me.staged >= me.up_cap() || me.ss.has_pending_client_2022() {
            if let Err(e) = me.seal_stage() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())));
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        // ① 待落线内容先冲刷。
        match me.poll_out(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        // ② 暂存明文封块落线（尾块 = 应用侧批次边界，与旧泵「读到多少封多少」同）；
        //    暂存为空时 SS-2022 请求头**请求开始即发**（不等 shutdown）。
        let step = if me.staged > 0 { me.seal_stage() } else { me.arm_client_header() };
        if let Err(e) = step {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())));
        }
        // ③ 冲刷待落线内容 + flush 底层。
        match me.poll_out(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        me.poll_flush_inner(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        // ① 未发客户端请求头时兜底发出（Go requestDone 恒写请求头，payload 可为空）。
        if me.ss.has_pending_client_2022() {
            let (wire, _used) = me
                .ss
                .build_client_2022_header(&[])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            me.head.clear();
            me.head.extend_from_slice(&wire);
            me.out = Out::Header { done: 0 };
        }
        // ② 暂存明文封块落线。
        if me.staged > 0 {
            if let Err(e) = me.seal_stage() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())));
            }
        }
        // ③ 冲刷待落线内容 + 关底层写向（FIN）。
        match me.poll_out(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(me.ss.get_mut()).poll_shutdown(cx)
    }
}

impl<C: AsyncRead + AsyncWrite + Unpin + Send + Sync> Connection for SsStreamConn<C> {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn tls_readbuf_size(&self) -> usize {
        // 读批窗口信号（F3 钩子的通用用法：钩子语义 = "调用方读缓冲该多大"，
        // 名字里的 tls 只是首个采用方）：本连接一次 `poll_read` 能交付整 chunk
        // 明文（≤65535B），缺省 8KiB 会把 64KiB chunk 劈成 8 批。
        READ_BUF_CAP
    }
}

/// 把直挂连接包成 link 写半：**每次写入后立刻 flush**。
///
/// [`SsStreamConn`] 是缓冲写——明文暂存到 flush 才封帧落线（见 `seal_stage`）；
/// 而 dispatcher 侧的 handler 一律不 flush（Go 语义里 link writer 是直通 sink，
/// 旧实现靠独立泵任务把 duplex 里的字节及时封帧）。入站 link 由本适配器补回
/// 「写到即落线」，等价旧泵的中转时序；缺它时 handler 的响应会永久滞留暂存区
/// （客户端挂到超时，实测 `ss_inbound_wears_finalmask` 超时即此因）。
pub fn new_link_writer<W>(w: W) -> Box<dyn xray_buf::io::Writer>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    Box::new(FlushWriter { inner: w })
}

/// 见 [`new_link_writer`]。
struct FlushWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin + Send> xray_buf::io::Writer for FlushWriter<W> {
    fn write_multi_buffer(
        &mut self,
        mb: xray_buf::multi::MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt;
            for mut buf in mb.into_buffers() {
                {
                    let data = buf.bytes();
                    if !data.is_empty() {
                        self.inner
                            .write_all(data)
                            .await
                            .map_err(|e| xray_buf::io::classify_io_error(e, false))?;
                    }
                }
                buf.release();
            }
            self.inner.flush().await.map_err(|e| xray_buf::io::classify_io_error(e, false))
        })
    }

    fn shutdown_flush(&mut self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        Box::pin(std::future::poll_fn(|cx| Pin::new(&mut self.inner).poll_shutdown(cx)))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use xray_common::net::address::Address;
    use xray_proto::xray::proxy::shadowsocks::Account as ProtoAccount;

    use super::*;
    use crate::{
        config::{CipherType, MemoryAccount},
        ss2022::{
            CipherKind2022, Client2022, Ss2022Inbound, derive_psk, derive_session_subkey,
            psk_from_base64,
        },
    };

    /// 测试用底层连接（duplex 半）。
    struct TestConn(DuplexStream);

    impl AsyncRead for TestConn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TestConn {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl Connection for TestConn {
        fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
            Ok(None)
        }

        fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
            Ok(None)
        }
    }

    fn make_account() -> MemoryAccount {
        let p = ProtoAccount {
            password: "test-password".to_string(),
            cipher_type: CipherType::Aes256Gcm.as_i32(),
            iv_check: false,
        };
        MemoryAccount::from_proto(&p).expect("account")
    }

    /// SS 首帧明文（ATYP=IPv4 + 1.2.3.4:80）。
    const FIRST_FRAME: [u8; 7] = [0x01, 0x01, 0x02, 0x03, 0x04, 0x00, 0x50];

    /// 建一对共享 key/IV 的 SS 流：返回 (客户端直挂连接, 服务端解密读端)。
    ///
    /// 客户端先写 SS 首帧（addr+port，与 `Client::dial_target` 同），再包成直挂连接；
    /// 服务端 nonce 与客户端同起 `[0xFF;n]`，首帧后自然对齐到 body nonce。
    async fn pair() -> (SsStreamConn<Box<dyn Connection>>, SSStream<TestConn>) {
        let account = make_account();
        let iv: Vec<u8> = (0..account.cipher.iv_size()).map(|_| rand::random()).collect();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let mut client = SSStream::new_client(
            Box::new(TestConn(client_io)) as Box<dyn Connection>,
            &account,
            &iv,
        )
        .expect("client stream");
        // SS 首帧：ATYP=IPv4 + 1.2.3.4:80。
        client.write_chunk(&FIRST_FRAME).await.expect("首帧");
        client.flush().await.expect("flush 首帧");

        let server = SSStream::new_client(TestConn(server_io), &account, &iv).expect("server");
        (SsStreamConn::new(client), server)
    }

    /// 帧粒度不回退：1 MiB 负载经直挂连接落线后，帧数仍与改前 duplex 环泵同档。
    ///
    /// 每批 8×8KB = 65536B，而单帧载荷上限 65520B（64KiB 暂存 − 16B tag）⇒ 每批封
    /// 1 整帧 + 1 尾块 = 32 帧/MiB。改前泵同式（抓包实测 33 帧/MiB，见
    /// `reports/audit-2026-11-02/ss-frame-granularity.md` §2），故不回退。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn frames_per_mib_stays_batched() {
        let (mut conn, mut server) = pair().await;

        let writer = tokio::spawn(async move {
            // 模拟 bridge `write_all_mb`：8×8KB 一批，每批一次 flush。
            let batch = vec![0x5Au8; 8 * 1024];
            for _ in 0..16 {
                for _ in 0..8 {
                    conn.write_all(&batch).await.expect("write 8KB");
                }
                conn.flush().await.expect("flush batch");
            }
            conn.shutdown().await.expect("shutdown");
        });

        // 服务端逐帧解密：首帧是 addr+port，其余是负载。
        let mut frames = 0usize;
        let mut total = 0usize;
        while let Some(plain) = server.read_chunk().await.expect("read chunk") {
            if plain.as_slice() != FIRST_FRAME {
                frames += 1;
                total += plain.len();
            }
        }
        writer.await.expect("writer task");

        assert_eq!(total, 1024 * 1024, "1 MiB 负载逐字节送达");
        // 32 帧/MiB = 16 整帧(65520B) + 16 尾块；改前抓包实测 33 帧/MiB 同档。
        // 上限 40 吸收调度抖动，下限 16 = 纯理论满帧帧数（1 MiB / 65520）。
        assert!(frames <= 40, "帧粒度回退：{frames} 帧/MiB（改前 33，上限 40）");
        assert!(frames >= 16, "帧数异常偏少：{frames} 帧/MiB（1 MiB / 65520 = 16）");
    }

    /// 直挂连接读半：一个大 chunk 分多次 `poll_read` 交付，字节与顺序不变。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_splits_large_chunk_without_loss() {
        let (mut conn, mut server) = pair().await;
        let payload: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        let expect = payload.clone();
        let writer = tokio::spawn(async move {
            server.write_chunk(&payload).await.expect("写大 chunk");
            server.flush().await.expect("flush");
        });

        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while got.len() < expect.len() {
            let n = conn.read(&mut buf).await.expect("read");
            assert!(n > 0, "未到预期长度即 EOF");
            got.extend_from_slice(&buf[..n]);
        }
        writer.await.expect("writer task");
        assert_eq!(got, expect);
    }

    /// 读批窗口：桥层按 `tls_readbuf_size` 建 64KiB 读缓冲 ⇒ 一个 chunk 一批交付
    /// （缺省 8KiB 要 7 次才读完 50KB，正是 cli 批粒度 8102B 的来源）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_batch_window_delivers_whole_chunk() {
        let (mut conn, mut server) = pair().await;
        assert_eq!(
            conn.tls_readbuf_size(),
            READ_BUF_CAP,
            "桥层读窗口必须放大到整 chunk 档，否则批粒度退回 8KiB"
        );
        let payload = vec![0x7Au8; 50_000];
        let writer = tokio::spawn(async move {
            server.write_chunk(&payload).await.expect("写大 chunk");
            server.flush().await.expect("flush");
        });
        let mut buf = vec![0u8; READ_BUF_CAP];
        let n = conn.read(&mut buf).await.expect("read");
        writer.await.expect("writer task");
        assert_eq!(n, 50_000, "64KiB 读窗口下单 chunk 必须一次读完");
        assert!(buf[..n].iter().all(|b| *b == 0x7A), "载荷内容错");
    }

    /// SS-2022 **入站**（服务端）专项：响应头必须在首写时随首段数据一起落线。
    ///
    /// 反向自检：删掉 `seal_stage` 的服务端分支 ⇒ 首写退化为普通 chunk（没有
    /// resp_salt / fixed header）⇒ 客户端把密文头当 salt 派生子 key ⇒ `AeadOpen`
    /// 失败，本用例必红。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_2022_response_header_emitted_on_first_write() {
        use crate::ss2022::CipherKind2022;

        let kind = CipherKind2022::Aes128Gcm;
        let psk = vec![7u8; 16];
        let request_salt = vec![1u8; 16];

        // 服务端：入站握手后的形态（读向 aead/nonce 由请求 salt 派生、已续接）。
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let req_subkey = crate::ss2022::derive_session_subkey(&psk, &request_salt, kind);
        let req_aead = crate::ss2022::key::build_aead(kind, &req_subkey).expect("req aead");
        let mut server = SSStream::new_with_aead_and_nonce(
            TestConn(server_io),
            req_aead,
            vec![1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        server.mark_server_response_2022(psk.clone(), kind, request_salt.clone());
        let mut conn = SsStreamConn::new(server);

        // bridge 的写法：write + flush 才把暂存封块落线。
        let payload = b"pong-2022-direct";
        conn.write_all(payload).await.expect("write");
        conn.flush().await.expect("flush");
        conn.shutdown().await.expect("shutdown");

        let mut wire = Vec::new();
        let mut io = client_io;
        io.read_to_end(&mut wire).await.expect("read wire");
        // salt(16) + sealed fixed(11+16+16) + sealed 首段(15+16) 起。
        assert!(wire.len() > 16 + 11 + 16, "wire 缺响应头：{}B", wire.len());

        // 客户端侧走真实响应解码（salt → fixed → 首段），不做手工解帧。
        let placeholder = crate::ss2022::key::build_aead(kind, &[0u8; 16]).expect("placeholder");
        let (ch, _sh) = tokio::io::duplex(64);
        let mut client = SSStream::new_with_aead_and_nonce(ch, placeholder, vec![0xFFu8; 12]);
        client.mark_response_rekey_2022(psk, kind, request_salt);
        let mut pending = BytesMut::from(&wire[..]);
        let mut got = Vec::new();
        while let ChunkOut::Message(m) =
            client.try_open_chunk(&mut pending).expect("响应解码（缺响应头即 AeadOpen）")
        {
            got.extend_from_slice(&m);
        }
        assert!(pending.is_empty(), "wire 应被完整消费，剩 {}B", pending.len());
        assert_eq!(&got[..], payload, "响应头 + 首段必须逐字节还原");
    }

    /// 入站写向 bulk（legacy 非 2022）：8×8KB 批 + 每批 flush（= freedom 侧 readv
    /// 批写形态）落 200KB，对端用**普通 legacy 解帧**（与 Go `AuthenticationReader`
    /// 同构）逐字节还原——钉住「批量落线后帧边界/序号仍自洽」。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_side_bulk_frames_decode_with_legacy_reader() {
        let account = make_account();
        let iv: Vec<u8> = (0..account.cipher.iv_size()).map(|_| rand::random()).collect();
        let (peer_io, server_io) = tokio::io::duplex(64 * 1024);
        // 写侧 = 服务端 body 形态（写 nonce 与 `new_client` 同起 `[0xFF;n]`）。
        let mut conn =
            SsStreamConn::new(SSStream::new_client(TestConn(server_io), &account, &iv).unwrap());
        // 读侧 = 对端普通解帧。
        let mut peer = SSStream::new_client(peer_io, &account, &iv).unwrap();

        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let expect = payload.clone();
        let writer = tokio::spawn(async move {
            for batch in payload.chunks(64 * 1024) {
                for part in batch.chunks(8 * 1024) {
                    conn.write_all(part).await.expect("write 8KB");
                }
                conn.flush().await.expect("flush batch");
            }
            conn.shutdown().await.expect("shutdown");
        });

        let mut got = Vec::new();
        let tag = 16usize; // aes-256-gcm
        while let Some(plain) = peer.read_chunk().await.expect("legacy 解帧") {
            // Go legacy 读侧把「明文长度 + tag」放进 uint16 → 溢出回绕成 0 即整条流
            // 报认证失败。单帧载荷必须守住 `65535 − tag`。
            assert!(
                plain.len() + tag <= u16::MAX as usize,
                "帧载荷 {}B + tag 超出 Go legacy 读侧 uint16 安全线",
                plain.len()
            );
            got.extend_from_slice(&plain);
        }
        writer.await.expect("writer task");
        assert_eq!(got, expect, "批量写向下帧边界/序号必须自洽");
    }

    // ===== bd wxaim：SS-2022 客户端请求头「请求开始即发」=====

    /// SS-2022 客户端 PSK（256-bit / aes-256-gcm，与 `client_new_aes256` 同源）。
    const PSK_2022_B64: &str = "swzPBNUUnCN6/Ply/V90cKtGbQdNf/UK6v1UjIRAsdQ=";

    /// 2022 客户端直挂连接（dispatcher 生产形态）：`dial_target_on` 只登记待发请求头，
    /// 一个 wire 字节都还没落线。
    async fn conn_2022<C>(inner: C) -> SsStreamConn<C>
    where
        C: AsyncRead + AsyncWrite + Unpin,
    {
        let client = Client2022::new(
            "2022-blake3-aes-256-gcm",
            &[PSK_2022_B64.to_string()],
            "127.0.0.1",
            8388,
        )
        .expect("2022 client");
        let stream =
            client.dial_target_on(inner, "example.com", 443).await.expect("dial_target_on");
        SsStreamConn::new(stream)
    }

    /// 写侧捕获连接：记录底层每一次 `poll_write` 的字节段（断言「头 + 首段单次写出」）。
    struct CaptureConn {
        writes: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl AsyncRead for CaptureConn {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for CaptureConn {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.lock().expect("writes lock").push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Connection for CaptureConn {
        fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
            Ok(None)
        }

        fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
            Ok(None)
        }
    }

    /// 上行**无业务数据**时，请求头必须在首个 `poll` 就落线（Go `requestDone`
    /// 起始写头，payload 可为空）：对齐前只在 `poll_shutdown` / 空闲 200ms 兜底发，
    /// 服务端首包被拖住。
    ///
    /// 反向自检：把头退回「只在 shutdown / flush 发」⇒ 服务端握手拿不到任何字节 ⇒
    /// 本用例超时红。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_2022_header_emitted_on_first_poll_without_uplink_data() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut conn = conn_2022(TestConn(client_io)).await;

        // 下行任务的第一个 poll：服务端无数据 ⇒ 读必须 Pending（只驱动一次 poll，
        // 不依赖任何定时器，故「头已落线」与「等待时间」无关）。
        let mut buf = [0u8; 64];
        let mut rb = ReadBuf::new(&mut buf);
        let first =
            std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll_read(cx, &mut rb)))
                .await;
        assert!(first.is_pending(), "服务端未回数据，首个 poll_read 应 Pending");
        assert_eq!(rb.filled().len(), 0, "不应凭空交付明文");

        // 服务端此刻必须已能解出完整请求头（走真实 2022 入站解码）。
        let inbound = Ss2022Inbound::new("2022-blake3-aes-256-gcm", PSK_2022_B64, "u@x.com")
            .expect("inbound");
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            inbound.handle_conn(TestConn(server_io)),
        )
        .await
        .expect("请求头必须首 poll 落线，否则服务端握手挂死到超时")
        .expect("请求头解码");
        assert_eq!(res.port, 443, "目标端口须原样送达");
        assert_eq!(res.address, Address::Domain("example.com".to_string()), "目标地址须原样送达");
    }

    /// 首段业务数据与请求头**合封一次**落线，且请求头只发一次。
    ///
    /// 计数断言：底层 `poll_write` 只被调用一次（头 + 首段 payload 单次写出）；
    /// 解出的 wire = `salt || sealed fixed || sealed var(addr+port+pad+payload)`，
    /// var 尾部即首写内容，且头后无多余字节——重复发头会让 nonce 错位，解密直接失败。
    ///
    /// 关键：**不 flush** 也要落线（`poll_write` 即封块，头不在暂存区里等 flush）——
    /// 反向自检：去掉 `poll_write` 的「头待发即封块」条件 ⇒ 单次 `poll_read` 后
    /// wire 上仍无字节 ⇒ 本用例红。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_2022_header_merged_into_first_write_once() {
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut conn = conn_2022(CaptureConn { writes: std::sync::Arc::clone(&writes) }).await;

        let payload = b"hello-2022-header";
        conn.write_all(payload).await.expect("write");
        // 只驱动一次读（下行任务的首个 poll），不 flush：请求头必须在这次 poll 前
        // 就已随首段合封并落线。
        let mut buf = [0u8; 64];
        let mut rb = ReadBuf::new(&mut buf);
        let first =
            std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll_read(cx, &mut rb)))
                .await;
        assert!(first.is_pending(), "服务端未回数据，读应 Pending");
        // 未 flush 时头 + 首段就必须已经在 wire 上（一次写出，不在暂存区里等 flush）。
        assert_eq!(
            writes.lock().expect("writes lock").len(),
            1,
            "首写后未 flush 也必须已落线（头不留缓冲区）"
        );
        conn.flush().await.expect("flush");

        let captured = writes.lock().expect("writes lock").clone();
        assert_eq!(captured.len(), 1, "请求头 + 首段必须一次写出，实际 {} 次", captured.len());
        let wire = &captured[0];

        let kind = CipherKind2022::Aes256Gcm;
        let psk =
            derive_psk(&psk_from_base64(PSK_2022_B64).expect("psk b64"), kind).expect("derive psk");
        let salt = &wire[..kind.salt_size()];
        let aead = crate::ss2022::key::build_aead(kind, &derive_session_subkey(&psk, salt, kind))
            .expect("session aead");
        let tag = aead.tag_size();
        let mut nonce = vec![0u8; aead.nonce_size()];

        let mut off = kind.salt_size();
        let fixed = aead.open(&nonce, &[], &wire[off..off + 11 + tag]).expect("fixed header");
        off += 11 + tag;
        let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
        nonce[0] = 1;
        let var = aead.open(&nonce, &[], &wire[off..off + var_len + tag]).expect("var header");
        off += var_len + tag;
        assert_eq!(off, wire.len(), "请求头之后不得有重复头或多余字节");

        // var 明文 = ATYP + len + domain + port + padLen + padding + 首段 payload
        assert_eq!(var[0], 0x03, "ATYP=domain");
        assert_eq!(&var[2..13], b"example.com", "目标域名");
        assert_eq!(&var[13..15], &443u16.to_be_bytes(), "目标端口");
        assert!(var.ends_with(payload), "首段 payload 必须合并在请求头同一次写出里");

        // 再次 flush / shutdown 不得补发请求头（幂等）。
        conn.flush().await.expect("second flush");
        conn.shutdown().await.expect("shutdown");
        assert_eq!(
            writes.lock().expect("writes lock").len(),
            1,
            "重复 flush/shutdown 不得补发请求头"
        );
    }

    /// 记录每次底层 `poll_write` 字节段的透传连接（单段写计数断言用）。
    struct RecordingConn {
        inner: DuplexStream,
        writes: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl AsyncRead for RecordingConn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for RecordingConn {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    if n > 0 {
                        self.writes.lock().expect("writes lock").push(buf[..n].to_vec());
                    }
                    Poll::Ready(Ok(n))
                },
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl Connection for RecordingConn {
        fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
            Ok(None)
        }

        fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
            Ok(None)
        }
    }

    /// 每次 `poll_write` 最多接受 `limit` 字节的透传连接（强制部分写状态机）。
    struct TrickleConn {
        inner: DuplexStream,
        limit: usize,
    }

    impl AsyncRead for TrickleConn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TrickleConn {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let n = buf.len().min(self.limit);
            Pin::new(&mut self.inner).poll_write(cx, &buf[..n])
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl Connection for TrickleConn {
        fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
            Ok(None)
        }

        fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
            Ok(None)
        }
    }

    /// 常规 chunk 整帧单次写出：头（sealed size 18B）+ 密文 + tag 拼成连续一段，
    /// 底层只看到 1 次 `poll_write`（对齐 Go 单帧单写 / bd 7choj：Windows loopback
    /// 多段 send 成本按段数走），且对端逐字节解出明文。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chunk_frame_emitted_as_single_write_and_decodes() {
        let account = make_account();
        let iv: Vec<u8> = (0..account.cipher.iv_size()).map(|_| rand::random()).collect();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut stream = SSStream::new_client(
            Box::new(RecordingConn { inner: client_io, writes: std::sync::Arc::clone(&writes) })
                as Box<dyn Connection>,
            &account,
            &iv,
        )
        .expect("client stream");
        stream.write_chunk(&FIRST_FRAME).await.expect("首帧");
        stream.flush().await.expect("flush 首帧");
        writes.lock().expect("writes lock").clear();

        let mut conn = SsStreamConn::new(stream);
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        conn.write_all(&payload).await.expect("write");
        conn.flush().await.expect("flush");

        let captured = writes.lock().expect("writes lock").clone();
        assert_eq!(captured.len(), 1, "整帧必须单次写出，实际 {} 次", captured.len());
        // aes-256-gcm：sealed_size(2+16) + ciphertext + tag(16)
        assert_eq!(captured[0].len(), 18 + payload.len() + 16, "单次写字节数 = 帧头 + 密文 + tag");

        let mut server = SSStream::new_client(TestConn(server_io), &account, &iv).expect("server");
        assert_eq!(server.read_chunk().await.expect("read").expect("first"), FIRST_FRAME);
        let got = server.read_chunk().await.expect("read").expect("body");
        assert_eq!(got, payload, "单写整帧必须逐字节解出原明文");
    }

    /// 部分写状态机：底层每次只接受 7B 且 duplex 仅 4KiB（强制 Pending 重入）时，
    /// 多块（小帧 + 大帧）仍逐字节还原。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn partial_writes_reassemble_multi_chunk_payloads() {
        let account = make_account();
        let iv: Vec<u8> = (0..account.cipher.iv_size()).map(|_| rand::random()).collect();
        let (client_io, server_io) = tokio::io::duplex(4 * 1024);
        let mut stream = SSStream::new_client(
            Box::new(TrickleConn { inner: client_io, limit: 7 }) as Box<dyn Connection>,
            &account,
            &iv,
        )
        .expect("client stream");
        stream.write_chunk(&FIRST_FRAME).await.expect("首帧");
        stream.flush().await.expect("flush 首帧");

        let mut conn = SsStreamConn::new(stream);
        let frames: Vec<Vec<u8>> = vec![
            b"small".to_vec(),
            (0..60_000u32).map(|i| (i % 251) as u8).collect(),
            vec![0xA5; 37],
        ];
        let mut server = SSStream::new_client(TestConn(server_io), &account, &iv).expect("server");
        let serve = tokio::spawn(async move {
            assert_eq!(server.read_chunk().await.expect("read").expect("first"), FIRST_FRAME);
            let mut got = Vec::new();
            while let Some(plain) = server.read_chunk().await.expect("read chunk") {
                got.push(plain);
            }
            got
        });

        for frame in &frames {
            conn.write_all(frame).await.expect("write");
            conn.flush().await.expect("flush");
        }
        conn.shutdown().await.expect("shutdown");
        let got = serve.await.expect("server join");
        assert_eq!(got, frames, "部分写下多块大小帧逐字节还原");
    }

    /// SS-2022 首写（头+首段）后，常规 body chunk 同样整帧单次写出，且真实入站
    /// 解码逐字节一致。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ss2022_body_chunk_emitted_as_single_write() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut conn =
            conn_2022(RecordingConn { inner: client_io, writes: std::sync::Arc::clone(&writes) })
                .await;
        conn.write_all(b"first-payload").await.expect("write first");
        conn.flush().await.expect("flush first");
        assert_eq!(writes.lock().expect("writes lock").len(), 1, "请求头+首段单次写出");
        writes.lock().expect("writes lock").clear();

        let second = vec![0x3Cu8; 2048];
        conn.write_all(&second).await.expect("write second");
        conn.flush().await.expect("flush second");
        let captured = writes.lock().expect("writes lock").clone();
        assert_eq!(captured.len(), 1, "2022 常规 chunk 整帧单次写出，实际 {} 次", captured.len());
        assert_eq!(captured[0].len(), 18 + second.len() + 16, "整帧 = 帧头 + 密文 + tag");

        let inbound = Ss2022Inbound::new("2022-blake3-aes-256-gcm", PSK_2022_B64, "u@x.com")
            .expect("inbound");
        let res = inbound.handle_conn(TestConn(server_io)).await.expect("2022 入站解码");
        let mut stream = res.stream;
        assert_eq!(stream.read_chunk().await.expect("read").expect("first"), b"first-payload");
        assert_eq!(stream.read_chunk().await.expect("read").expect("second"), second);
    }

    /// SS-2022 部分写：请求头（长于 limit）与常规 chunk 都经多轮部分写推进后
    /// 逐字节还原。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ss2022_partial_writes_reassemble_header_and_chunks() {
        let (client_io, server_io) = tokio::io::duplex(4 * 1024);
        let mut conn = conn_2022(TrickleConn { inner: client_io, limit: 5 }).await;
        let inbound = Ss2022Inbound::new("2022-blake3-aes-256-gcm", PSK_2022_B64, "u@x.com")
            .expect("inbound");
        let server = xray_common::testing::spawn("ss2022-partial-writes", async move {
            let res = inbound.handle_conn(TestConn(server_io)).await.expect("handshake");
            let mut stream = res.stream;
            let mut got = Vec::new();
            while let Some(plain) = stream.read_chunk().await.expect("read chunk") {
                got.push(plain);
            }
            got
        });

        let chunks: Vec<Vec<u8>> = vec![
            b"head-and-first".to_vec(),
            (0..4096u32).map(|i| (i % 251) as u8).collect(),
            b"tail".to_vec(),
        ];
        for chunk in &chunks {
            conn.write_all(chunk).await.expect("write");
            conn.flush().await.expect("flush");
        }
        conn.shutdown().await.expect("shutdown");
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("ss2022 partial roundtrip timed out")
            .expect("server task join");
        assert_eq!(got, chunks, "2022 部分写下头+多块逐字节还原");
    }
}
