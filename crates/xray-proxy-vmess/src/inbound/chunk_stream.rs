//! VMess chunk 流的 MultiBuffer 适配（删「duplex 中转层」）。
//!
//! Go `common/crypto/auth.go` 的 `AuthenticationReader`/`AuthenticationWriter` 直接在
//! `buf.Reader`/`buf.Writer`（MultiBuffer）层做 chunk 解码/编码——`proxy/vmess/inbound`
//! 因此**没有**中转缓冲。本文件是等价物：
//!
//! - [`ChunkReader`]：wire → chunk 帧 → **原地**解密 → 明文 MultiBuffer（0 遍用户态 memcpy）
//! - [`ChunkWriter`]：明文 MultiBuffer → 装帧（原地 seal + 帧头回填）→ 一批帧拼成一段
//!   连续字节，一次单缓冲写落 wire
//!
//! 旧实现是「wire ↔ chunk 泵 ↔ `tokio::io::duplex` ↔ dispatch link」，每方向固定多 2 遍
//! 用户态 memcpy（写进环 + 读出环）。直挂后：下行 0 遍、上行 1 遍（明文入装帧块）。

use std::{future::Future, pin::Pin};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use xray_buf::{
    buffer::Buffer,
    io::{Error, Reader, Result, Writer},
    multi::MultiBuffer,
};
use xray_crypto::aead::AeadCipher;

use crate::{
    encoding::{ChunkNonceGenerator, body_chunk::SizeParser},
    inbound::server::BodyCipher,
};

/// 单 chunk 明文上限：8 KiB 池块容量 − AEAD tag（tag 必须与载荷同块相邻，
/// `seal_window` 才成立）。与旧泵的明文读入区同一上界。
const PAYLOAD_MAX: usize = 8 * 1024 - 16;

/// 一次 `read_multi_buffer` 解出并交付的 chunk 上限（对齐 Go
/// `AuthenticationReader.ReadMultiBuffer` 的 `const readSize = 16`）。
const MAX_CHUNKS_PER_BATCH: usize = 16;

/// 读半：wire 上的 chunk 帧 → 明文 MultiBuffer。
pub(crate) struct ChunkReader<R> {
    stream: R,
    cipher: BodyCipher,
    nonce_gen: ChunkNonceGenerator,
    size_parser: Box<dyn SizeParser + Send>,
    global_padding: bool,
    /// 已收未解帧的 wire 字节（跨帧缓冲）：一次 read 吃下聚合写的多帧，
    /// 后续帧从缓冲内切、零额外 read——读侧 2 read/帧（size 2B 独立读 +
    /// payload 8KiB 读）收敛到 ≤1 read/帧（bd lqvkk）。与 vless
    /// `ChunkStreamReader`（持 `BufferedReader`）同构形态。
    pending: Vec<u8>,
    /// 流已结束（终止 chunk / chunk 边界 EOF），下次调用直接交空批。
    done: bool,
}

impl<R> ChunkReader<R> {
    pub(crate) fn new(
        stream: R,
        cipher: BodyCipher,
        iv: [u8; 16],
        size_parser: Box<dyn SizeParser + Send>,
        global_padding: bool,
    ) -> Self {
        Self {
            stream,
            cipher,
            nonce_gen: ChunkNonceGenerator::new(&iv, 12),
            size_parser,
            global_padding,
            pending: Vec::new(),
            done: false,
        }
    }
}

impl<R: AsyncRead + Unpin + Send> ChunkReader<R> {
    /// 从 stream 补读直到 `pending.len() >= at_least`。
    ///
    /// 返回 `false` = 在缓冲为空时撞 EOF（chunk 边界干净 EOF，交空
    /// MultiBuffer，对齐 `SingleReader`）；缓冲非空时撞 EOF = 对端截断，
    /// 必须上报（GH #537）。
    async fn fill_at_least(&mut self, at_least: usize) -> Result<bool> {
        use tokio::io::AsyncReadExt as _;
        while self.pending.len() < at_least {
            if self.pending.capacity() == 0 {
                // 首次：预留一窗聚合读量（readv 8×8KiB 同档），避免热路径 realloc。
                self.pending.reserve(64 * 1024);
            }
            let n = self.stream.read_buf(&mut self.pending).await.map_err(Error::ReadIo)?;
            if n == 0 {
                if self.pending.is_empty() {
                    return Ok(false);
                }
                return Err(Error::ReadError(
                    "truncated vmess chunk stream: early eof mid-frame".into(),
                ));
            }
        }
        Ok(true)
    }
}

impl<R: AsyncRead + Unpin + Send> Reader for ChunkReader<R> {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer>> + Send + '_>> {
        Box::pin(async move {
            // 批读（bd 6eirh，对齐 Go `AuthenticationReader.ReadMultiBuffer` 的
            // soft 批语义）：一次交付 ≤[`MAX_CHUNKS_PER_BATCH`] 个已到齐 chunk。
            // 单 chunk/次交付把 16KiB 应用数据（2 帧）钉成 2 次 dispatch hop
            // （每 hop ≈20-25µs，bd 3qcfi 口径），ping-pong 往返 p50 多 +50µs
            // ≈ 矩阵 −11.7% 吞吐差的主体。pipe（16KiB limit）对批自然回压，
            // 背压语义不变。
            if self.done {
                return Ok(MultiBuffer::new());
            }
            // 1. size 域（Plain/Shake=2B，AuthenticatedLength=18B）：缓冲不足补读。
            // 0 字节 = chunk 边界干净 EOF（交空 MultiBuffer，对齐 `SingleReader`）；
            // 半截 = 截断，必须上报（GH #537）。
            let sb = self.size_parser.size_bytes();
            let mut mb = MultiBuffer::new();
            for _ in 0..MAX_CHUNKS_PER_BATCH {
                // 批内软判（Go errSoft 同构）：批已有数据且连 size 域都不齐 →
                // 停批交付已解部分，不因批而引入等待。size 域一旦解码（SHAKE
                // 流已消耗）就必须等齐帧体，不得中退。
                if !mb.is_empty() && self.pending.len() < sb {
                    break;
                }
                if self.pending.len() < sb && !self.fill_at_least(sb).await? {
                    self.done = true;
                    break;
                }
                // SHAKE128 流消费顺序：next_padding_len → decode（与 encode 侧对称）
                let padding = if self.global_padding {
                    usize::from(self.size_parser.next_padding_len())
                } else {
                    0
                };
                // 认证失败/长度不足必须上报，不得折成 size 0（0 = 已认证的终止信号）
                let total = usize::from(
                    self.size_parser.decode(&self.pending[..sb]).map_err(Error::ReadIo)?,
                );
                if total == 0 {
                    self.pending.drain(..sb);
                    self.done = true;
                    break;
                }
                let frame_len = sb + total;
                // 2. 整帧（size 域 + ct‖tag‖padding）进缓冲——不足补读，帧切读零
                // 额外 syscall；padding 字节随帧消费，独立 read 消失。
                // （此处挂起等齐是唯一安全形态：SHAKE 流已消耗，中退会错位后续全部 chunk。）
                if self.pending.len() < frame_len && !self.fill_at_least(frame_len).await? {
                    return Err(Error::ReadError("truncated vmess chunk body".into()));
                }
                let ct_len = total.saturating_sub(padding);
                // 3. 密文（含 tag）拷进池化块 → 原地解密 → 明文即该块数据区。
                // 拷贝 ≤8KiB/帧，换来 size+payload 两读并一读（syscall 2.0µs ≫ memcpy）。
                let mut buf = Buffer::new_pooled(ct_len.max(1));
                if buf.free() < ct_len {
                    return Err(Error::ReadError(format!(
                        "vmess chunk ciphertext {ct_len} exceeds pooled buffer"
                    )));
                }
                // write_from（append 语义）填充：空池块 `as_mut()` 是零长切片，
                // 直接 `as_mut()[..ct_len]` 切片写会越界（roundtrip e2e 实锤）。
                let written = buf.write_from(&self.pending[sb..sb + ct_len]);
                debug_assert_eq!(
                    written, ct_len,
                    "pooled buffer must fit ct_len after free() check"
                );
                let nonce = self.nonce_gen.next_ref();
                let plaintext_len =
                    match self.cipher.open_in_place(nonce, &[], &mut buf.as_mut()[..ct_len]) {
                        Ok(pt) => pt.len(),
                        Err(e) => {
                            crate::VMESS_LOG
                                .debug(format!("vmess request body chunk open failed error={e}"));
                            // 认证失败 = 流已污染：丢整批返 Err（Go
                            // ReadMultiBuffer 的 ReleaseMulti+err 同构），数据不可信。
                            return Err(Error::ReadError(format!(
                                "vmess request body chunk authentication failed: {e}"
                            )));
                        },
                    };
                self.pending.drain(..frame_len);
                if plaintext_len == 0 {
                    // 终止 chunk（seal([])）→ 请求 body 结束：交付已解部分，
                    // 下次调用交空批（数据先于 EOF 信号，端序不变）。
                    self.done = true;
                    break;
                }
                buf.resize(plaintext_len);
                mb.push(buf);
            }
            Ok(mb)
        })
    }
}

/// 写半：明文 MultiBuffer → chunk 帧 → wire。
pub(crate) struct ChunkWriter<W> {
    stream: W,
    cipher: BodyCipher,
    nonce_gen: ChunkNonceGenerator,
    size_parser: Box<dyn SizeParser + Send>,
    global_padding: bool,
    no_termination: bool,
    /// 写缓冲：本次要发的帧在**同一段连续字节**里（`[size][ct‖tag][padding]`），
    /// `flush` 后 `clear` 复用容量（零 realloc）。
    ///
    /// 一次写带几帧见 [`FRAMES_PER_WRITE`]（bd 7choj：一次一帧——写大了会让服务端
    /// 那次 `write_all` 等对端窗口，流水线退化成锁步）。
    batch: Vec<u8>,
    terminated: std::cell::Cell<bool>,
}

/// 每次 socket 写携带的帧数（bd 7choj 实测定值 = 1）。
///
/// **为什么不是「攒多帧一次写」**：写越大，服务端那一次 `write_all` 要等对端窗口
/// 打开才完成 ⇒ 服务端装帧停摆、`pipe` 读前瞻被抽干 ⇒ 整条链退化成「服务端写一
/// 批 ⇄ 客户端吃一批」的锁步；吞吐 = 客户端单侧速率 × 锁步放大。
///
/// 同机同拓扑交错实测（服务端每次写的字节数 → vmess 下行吞吐中位，128 MiB/轮）：
///
/// | 每次写 | 8 KiB | 16 KiB | 24 KiB | 32 KiB | 48 KiB | 64 KiB（本仓原值） |
/// |---|---|---|---|---|---|---|
/// | MB/s | **302.8** | 265.9 | 207.4 | 207.3 | 174.4 | 228.2 |
///
/// 判据：写 ≤ socket 发送缓冲的一小部分 ⇒ 一次 `write_all` 不等对端窗口，服务端
/// 能继续装帧 + 继续从 `pipe` 取数（读前瞻保持深度），流水线不塌成锁步。
///
/// **保留的部分**（bd 7choj 前一轮交付的收益）：整帧**一段连续字节**
/// （`[size][ct‖tag][padding]`）⇒ 一次单缓冲写（1 个 iovec，不是旧泵的 3 段
/// `write_vectored`）⇒ 内核态每帧 1 次 MDL 处理；缓冲容量复用 ⇒ 每帧零堆分配
/// （帧分配 190.9 → 0.3 /MiB 不回退）。
const FRAMES_PER_WRITE: usize = 1;

impl<W> ChunkWriter<W> {
    pub(crate) fn new(
        stream: W,
        cipher: BodyCipher,
        iv: [u8; 16],
        size_parser: Box<dyn SizeParser + Send>,
        global_padding: bool,
        no_termination: bool,
    ) -> Self {
        // 一批的字节上界：每帧 [size + 明文上限 + tag + padding 上界]
        let frame_wire = size_parser.size_bytes()
            + PAYLOAD_MAX
            + cipher.tag_size()
            + crate::encoding::body_chunk::MAX_PADDING;
        Self {
            stream,
            cipher,
            nonce_gen: ChunkNonceGenerator::new(&iv, 12),
            size_parser,
            global_padding,
            no_termination,
            batch: Vec::with_capacity(FRAMES_PER_WRITE * frame_wire),
            terminated: std::cell::Cell::new(false),
        }
    }

    /// 收尾当前帧：原地 AEAD seal 明文区 → 追加 padding → 回填 size 字段。
    ///
    /// 明文已由调用方写进 `batch[off + sb .. off + sb + n]`（size 字段的 `sb` 字节
    /// 占位也在 `off` 处）。SHAKE128 流顺序：`next_padding_len` → `encode`（与 decode 侧对称）。
    #[allow(clippy::too_many_arguments, reason = "批缓冲原位装帧：每项都是本帧构帧参数")]
    fn finish_frame(
        batch: &mut Vec<u8>,
        off: usize,
        n: usize,
        sb: usize,
        tag_len: usize,
        cipher: &BodyCipher,
        nonce: &[u8],
        size_parser: &mut (dyn SizeParser + Send),
        global_padding: bool,
    ) -> Result<()> {
        let padding_size =
            if global_padding { usize::from(size_parser.next_padding_len()) } else { 0 };
        // 先把 tag/padding 区纳入 len（本帧的线上长度：size ‖ 密文 ‖ tag ‖ padding）
        batch.resize(off + sb + n + tag_len + padding_size, 0);
        {
            // 原地 AEAD：载荷 [off+sb, off+sb+n) 覆写为密文，tag 紧随其后（同一段字节）
            let (head, tail) = batch.split_at_mut(off + sb + n);
            let tag: &mut [std::mem::MaybeUninit<u8>] = {
                // SAFETY: `tail[..tag_len]` 是本次 `resize` 已纳入 len 的连续字节区；
                // `MaybeUninit<u8>` 与 `u8` 同布局，seal 会把它整段写满（只写不读）。
                unsafe {
                    std::slice::from_raw_parts_mut(
                        tail.as_mut_ptr().cast::<std::mem::MaybeUninit<u8>>(),
                        tag_len,
                    )
                }
            };
            cipher
                .seal_in_place_with_tag(nonce, &[], &mut head[off + sb..], tag)
                .map_err(|e| Error::WriteError(e.to_string()))?;
        }
        if padding_size > 0 {
            use rand::RngCore;
            rand::rng().fill_bytes(&mut batch[off + sb + n + tag_len..]);
        }
        // size 字段 u16：超出即显式报错（静默回退 u16::MAX 会致收端按 65535 读、错位）
        let size_value = u16::try_from(n + tag_len + padding_size)
            .map_err(|_| Error::WriteError("vmess chunk size exceeds u16".into()))?;
        size_parser
            .encode(size_value, &mut batch[off..off + sb])
            .map_err(|e| Error::WriteError(e.to_string()))?;
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin> ChunkWriter<W> {
    /// 发出写缓冲（1 次单缓冲写），随后清空复用容量。
    async fn flush_batch(&mut self) -> Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        self.stream.write_all(&self.batch).await.map_err(|e| Error::WriteError(e.to_string()))?;
        self.batch.clear();
        Ok(())
    }

    /// 排空底层写缓冲到 wire（bd lqvkk：响应写端套写聚合壳/BufWriter 型内层
    /// 时，`poll_write` Ok ≠ 已到 wire——响应泵每批写后调用，否则串行因果
    /// 链死锁：cli 等响应不发新请求，泵挂在读上无人再驱动 flush）。
    pub(crate) async fn flush_wire(&mut self) -> Result<()> {
        use tokio::io::AsyncWriteExt as _;
        self.stream.flush().await.map_err(|e| Error::WriteError(e.to_string()))
    }

    /// 错误路径收尾：不写终止 chunk（只有干净 EOF 才允许补终止），只关底层。
    pub(crate) async fn abort(&mut self) {
        let _ = self.stream.shutdown().await;
    }
}

impl<W: AsyncWrite + Unpin + Send> Writer for ChunkWriter<W> {
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        // 站点归集（bd 7choj）：本函数的分配 = 每帧装帧开销的唯一候选面。
        Box::pin(xray_common::alloc_site::scope(xray_common::alloc_site::VMESS_FRAME, async move {
            let tag_len = self.cipher.tag_size();
            let sb = self.size_parser.size_bytes();
            let frame_wire = sb
                + PAYLOAD_MAX
                + tag_len
                + if self.global_padding { crate::encoding::body_chunk::MAX_PADDING } else { 0 };
            let batch_limit = FRAMES_PER_WRITE * frame_wire;
            // 逐帧装填：游标走过源 Buffer，**不切 MultiBuffer**。
            // `split_bytes` 每帧新建 `Vec<Buffer>`（跨块时另有 `drain().collect()`），
            // 即每帧 2 次堆 churn；bd 7choj 实测这笔 churn 在 Windows 上换来每 MiB
            // 上百次缺页、内核态 +4ms/MiB（吞吐 141 vs 基线 262 MB/s）。
            let mut bufs = mb.into_buffers().into_iter();
            let mut cur = bufs.next();
            loop {
                if self.batch.len() + frame_wire > batch_limit {
                    self.flush_batch().await?;
                }
                let off = self.batch.len();
                // size 字段占位（帧末回填），随后是明文区
                self.batch.resize(off + sb, 0);
                let mut n = 0usize;
                while n < PAYLOAD_MAX {
                    let Some(buf) = cur.as_mut() else { break };
                    if buf.is_empty() {
                        cur = bufs.next();
                        continue;
                    }
                    let take = buf.len().min(PAYLOAD_MAX - n);
                    self.batch.extend_from_slice(&buf.bytes()[..take]);
                    buf.advance(take);
                    n += take;
                }
                if n == 0 {
                    // 源已空：撤掉本帧占位（不留半帧）
                    self.batch.truncate(off);
                    break;
                }
                let nonce = self.nonce_gen.next_ref();
                if let Err(e) = Self::finish_frame(
                    &mut self.batch,
                    off,
                    n,
                    sb,
                    tag_len,
                    &self.cipher,
                    nonce,
                    self.size_parser.as_mut(),
                    self.global_padding,
                ) {
                    // size 头编码失败：撤掉本帧残留，后续重试不得把半帧刷出去（GH #578）。
                    self.batch.truncate(off);
                    return Err(e);
                }
            }
            self.flush_batch().await
        }))
    }

    /// 终止 chunk（`seal([])`）由 [`Writer::shutdown_flush`] 写（旧泵在明文源 EOF 时写）。
    /// `shutdown` 是同步钩子（无 await 能力），只作语义占位。
    fn shutdown(&self) {}

    fn shutdown_flush(&mut self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        Box::pin(async move {
            if !self.terminated.get() {
                self.terminated.set(true);
                if !self.no_termination {
                    // 终止 chunk：明文 0 字节，wire 上只余 size + tag（+ padding）
                    let sb = self.size_parser.size_bytes();
                    let tag_len = self.cipher.tag_size();
                    let off = self.batch.len();
                    self.batch.resize(off + sb, 0);
                    let nonce = self.nonce_gen.next_ref();
                    if let Err(e) = Self::finish_frame(
                        &mut self.batch,
                        off,
                        0,
                        sb,
                        tag_len,
                        &self.cipher,
                        nonce,
                        self.size_parser.as_mut(),
                        self.global_padding,
                    ) {
                        // 同 write 路径：失败帧撤出批缓冲，不得随重试漏出（GH #578）。
                        self.batch.truncate(off);
                        return Err(std::io::Error::other(e));
                    }
                }
                self.flush_batch().await.map_err(std::io::Error::other)?;
            }
            self.stream.flush().await?;
            self.stream.shutdown().await?;
            Ok(())
        })
    }
}

/// 写半包装：`drop` 时关闭底层 pipe。
///
/// `xray-buf::pipe` 的 drop **不**传播 close（只有显式 `shutdown` 才让读端见 EOF）——
/// dispatch 侧直接 drop `link.writer` 时若不兜底，响应方向的读腿会永远挂在
/// `read_multi_buffer` 上（终止 chunk 永不发出 ⇒ 对端挂起）。
pub(crate) struct ClosingPipeWriter {
    inner: xray_buf::pipe::Writer,
}

impl ClosingPipeWriter {
    pub(crate) fn new(inner: xray_buf::pipe::Writer) -> Self {
        Self { inner }
    }
}

impl Drop for ClosingPipeWriter {
    fn drop(&mut self) {
        self.inner.shutdown();
    }
}

impl Writer for ClosingPipeWriter {
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move { self.inner.write_multi_buffer(mb).await })
    }

    fn shutdown(&self) {
        self.inner.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;
    use xray_crypto::aead::Aes128Gcm;

    use super::*;
    use crate::encoding::body_chunk::{
        ChunkFrame, ChunkNonceAdapter, PlainSizeParser, encode_single_chunk, write_chunk_frame,
    };

    fn aes_cipher(key: &[u8; 16]) -> BodyCipher {
        BodyCipher::Aes(Aes128Gcm::new(key).expect("aes key"))
    }

    /// wire 不变量 W1：写半产出的字节与 [`write_chunk_frame`]（单帧参考构帧路径）
    /// **逐字节相同**。写半现在走「攒批连续字节 + 一次 write_all」，本测试把
    /// 「同一明文 + 同一 nonce 序列 + 同一 size parser」的参考字节钉死 ⇒ 攒批不得改 wire。
    #[tokio::test]
    async fn chunk_writer_bytes_match_write_chunk_frame() {
        let key = [7u8; 16];
        let iv = [3u8; 16];
        let plaintext = b"vmess chunk wire parity payload";

        let (mut wire_r, wire_w) = tokio::io::duplex(4096);
        let mut writer =
            ChunkWriter::new(wire_w, aes_cipher(&key), iv, Box::new(PlainSizeParser), false, false);
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(plaintext);
        writer.write_multi_buffer(mb).await.expect("write chunk");

        let mut got = vec![0u8; 512];
        let n = wire_r.read(&mut got).await.expect("read wire");

        // 旧路径：同一份 write_chunk_frame + 同一 nonce 序号
        let mut want = Vec::new();
        let mut frame = ChunkFrame::new(2);
        let mut nonce_gen = ChunkNonceGenerator::new(&iv, 12);
        let mut sp = PlainSizeParser;
        frame.write_plaintext(plaintext);
        write_chunk_frame(
            &mut want,
            &mut frame,
            plaintext.len(),
            &aes_cipher(&key),
            nonce_gen.next_ref(),
            &mut sp,
            false,
        )
        .await
        .expect("write_chunk_frame");

        assert_eq!(&got[..n], &want[..], "写半字节必须与旧泵逐字节相同");
    }

    /// GH #578：size 头编码失败 ⇒ 本帧撤出批缓冲，不写任何字节；重试也不得把
    /// 半帧刷出去（改前 `encode` 不可失败，这条路径不存在）。
    #[tokio::test]
    async fn chunk_writer_size_encode_failure_emits_no_frame() {
        struct FailingEncodeParser;
        impl SizeParser for FailingEncodeParser {
            fn encode(&mut self, _size: u16, _out: &mut [u8]) -> std::io::Result<()> {
                Err(std::io::Error::other("injected size encode failure"))
            }

            fn decode(&mut self, _input: &[u8]) -> std::io::Result<u16> {
                Err(std::io::Error::other("FailingEncodeParser is encode-only"))
            }
        }

        let key = [7u8; 16];
        let iv = [3u8; 16];
        let (mut wire_r, wire_w) = tokio::io::duplex(4096);
        let mut writer = ChunkWriter::new(
            wire_w,
            aes_cipher(&key),
            iv,
            Box::new(FailingEncodeParser),
            false,
            false,
        );

        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"must not leak");
        let err = writer.write_multi_buffer(mb).await.expect_err("encode failure must surface");
        assert!(
            format!("{err}").contains("injected size encode failure"),
            "original error must surface: {err}"
        );

        // 重试：半帧已撤出批缓冲 ⇒ 仍失败，且 wire 上没有任何字节。
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"retry must not flush a stale frame");
        assert!(writer.write_multi_buffer(mb).await.is_err());
        drop(writer);
        let mut out = Vec::new();
        wire_r.read_to_end(&mut out).await.expect("read wire");
        assert!(out.is_empty(), "no frame bytes may escape: {out:?}");
    }

    /// 帧边界不变式：同一明文按**任意 Buffer 切分**喂入，产出必须与「单块喂入」
    /// 逐字节相同——逐帧装填走游标而非 `split_bytes`，不得改变分帧边界或 nonce 序号。
    #[tokio::test]
    async fn chunk_writer_multibuffer_framing_matches_contiguous() {
        async fn wire_of(parts: &[&[u8]], key: &[u8; 16], iv: [u8; 16]) -> Vec<u8> {
            let (mut wire_r, wire_w) = tokio::io::duplex(64 * 1024);
            let mut writer = ChunkWriter::new(
                wire_w,
                aes_cipher(key),
                iv,
                Box::new(PlainSizeParser),
                false,
                false,
            );
            let mut mb = MultiBuffer::new();
            for p in parts {
                mb.merge_bytes(p);
            }
            writer.write_multi_buffer(mb).await.expect("write chunk");
            writer.shutdown_flush().await.expect("flush");
            let mut out = Vec::new();
            wire_r.read_to_end(&mut out).await.expect("read wire");
            out
        }

        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let one = wire_of(&[&payload[..]], &key, iv).await;
        let parts: [&[u8]; 4] =
            [&payload[..7], &payload[7..9000], &payload[9000..30001], &payload[30001..]];
        let many = wire_of(&parts, &key, iv).await;
        assert_eq!(one.len(), many.len(), "分块喂入不得改变帧长序列");
        assert_eq!(one, many, "分块喂入不得改变帧边界/nonce 序号");
    }

    /// wire 不变量 W2：写半 → 读半往返，明文逐字节相同（多批 + 跨 chunk 边界）。
    #[tokio::test]
    async fn chunk_writer_reader_roundtrip() {
        let key = [9u8; 16];
        let iv = [5u8; 16];
        let (wire_r, wire_w) = tokio::io::duplex(64 * 1024);
        let mut writer =
            ChunkWriter::new(wire_w, aes_cipher(&key), iv, Box::new(PlainSizeParser), false, false);
        let mut reader =
            ChunkReader::new(wire_r, aes_cipher(&key), iv, Box::new(PlainSizeParser), false);

        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        // 写：分 3 批（跨 chunk 边界）
        let writer_task = tokio::spawn(async move {
            for part in payload.chunks(9_000) {
                let mut mb = MultiBuffer::new();
                mb.merge_bytes(part);
                writer.write_multi_buffer(mb).await.expect("write");
            }
            writer.shutdown_flush().await.expect("flush");
        });

        // 读：直到空 MultiBuffer（终止 chunk / EOF）
        let mut got: Vec<u8> = Vec::new();
        loop {
            let mb = reader.read_multi_buffer().await.expect("read");
            if mb.is_empty() {
                break;
            }
            got.extend_from_slice(&mb.to_vec());
        }
        writer_task.await.expect("writer task");
        assert_eq!(got, expected, "往返明文必须逐字节相同");
    }

    // ---- 批读（bd 6eirh）----

    /// 批读：一次 `read_multi_buffer` 解出缓冲内所有完整帧（≤16/批，对齐 Go
    /// `readSize=16`）——不等待 EOF；终止 chunk 只把批在此截断，已解部分先交付。
    #[tokio::test]
    async fn chunk_reader_batches_complete_frames() {
        let key = [0x21u8; 16];
        let iv = [0x33u8; 16];
        // 预填 wire：3 个数据 chunk + 终止 chunk（同一 nonce 序列供解密侧递增）
        let mut wire = Vec::new();
        let mut nonce = ChunkNonceAdapter::new(&iv, 12);
        let mut sp = PlainSizeParser;
        for p in [&b"alpha"[..], &b"beta!!"[..], &b"gamma"[..]] {
            encode_single_chunk(&mut wire, p, &aes_cipher(&key), &mut nonce, &mut sp, false)
                .expect("encode chunk");
        }
        encode_single_chunk(&mut wire, b"", &aes_cipher(&key), &mut nonce, &mut sp, false)
            .expect("encode termination");

        let mut reader = ChunkReader::new(
            std::io::Cursor::new(wire),
            aes_cipher(&key),
            iv,
            Box::new(PlainSizeParser),
            false,
        );

        let mb = reader.read_multi_buffer().await.expect("batch read");
        assert_eq!(mb.buffer_count(), 3, "三个已到齐帧必须一次批交付（不得等待 EOF）");
        assert_eq!(mb.len(), 16, "一次调用必须拿齐全部三帧字节（单帧交付最多 6B）");
        assert_eq!(mb.to_vec(), b"alphabeta!!gamma");

        // 终止 chunk 已随批消费 ⇒ 下次调用交空批（数据先于 EOF 信号）
        assert!(reader.read_multi_buffer().await.expect("eof read").is_empty());
    }

    /// 批读认证失败：解到坏帧时丢整批返 Err（Go `ReleaseMulti`+err 同构），
    /// 已解出的 chunk 不得伪装成成功交付。
    #[tokio::test]
    async fn chunk_reader_auth_failure_drops_batch() {
        let key = [0x21u8; 16];
        let iv = [0x33u8; 16];
        let mut wire = Vec::new();
        let mut nonce = ChunkNonceAdapter::new(&iv, 12);
        let mut sp = PlainSizeParser;
        encode_single_chunk(&mut wire, b"good", &aes_cipher(&key), &mut nonce, &mut sp, false)
            .expect("encode chunk1");
        encode_single_chunk(&mut wire, b"evil", &aes_cipher(&key), &mut nonce, &mut sp, false)
            .expect("encode chunk2");
        // 篡改 chunk2 密文首字节（chunk1 帧 = 2B size + 4B ct + 16B tag = 22B）
        let tamper_at = 22 + 2;
        wire[tamper_at] ^= 0xff;

        let mut reader = ChunkReader::new(
            std::io::Cursor::new(wire),
            aes_cipher(&key),
            iv,
            Box::new(PlainSizeParser),
            false,
        );
        assert!(
            reader.read_multi_buffer().await.is_err(),
            "chunk2 认证失败必须上抛，不得静默丢帧后返回成功批"
        );
    }
}
