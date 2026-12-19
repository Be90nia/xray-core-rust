//! VMess body chunk 同步编解码（对应 Go `crypto.AuthenticationWriter/Reader`）。
//!
//! # 设计
//!
//! VMess body 用 chunk framing 传输：每个 chunk 格式
//! ```text
//! [2B size][encrypted_payload][padding]
//! ```
//! - `2B size`：BE u16，值为 `encrypted_payload.len() + padding.len()`
//!   - 默认明文（PlainChunkSizeParser）
//!   - RequestOptionChunkMasking 时与 SHAKE128 流异或（ShakeSizeParser）
//! - `encrypted_payload`：AEAD seal(plaintext)（AES-128-GCM 默认）
//! - `padding`：默认无；RequestOptionGlobalPadding 时随机长度
//!
//! 流终止：写 size=0 的 chunk。
//!
//! # 实现范围
//!
//! 同步 IO（`std::io::Read/Write`），复用 `xray_crypto::aead::AeadCipher` trait。
//! 支持 PlainChunkSizeParser + NoPadding（默认）+ ShakeSizeParser + ShakePadding（chunk masking）
//! 支持 Plain + Shake + AEAD（AuthenticatedLength）三条路径。

use std::io::{Read, Write};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use xray_buf::{buffer::Buffer, writer::write_segments};
use xray_common::protocol::SecurityType;
use xray_crypto::{
    aead::{AeadCipher, Aes128Gcm, ChaCha20Poly1305Aead},
    authenticator::{Authenticator, BytesGenerator, DynamicAEADAuthenticator},
    chunk::{AEADChunkSizeParser, ChunkSizeDecoder, ChunkSizeEncoder},
};

use crate::{
    aead,
    encoding::{
        AUTHENTICATED_LENGTH_PATH, ChunkNonceGenerator, ShakeSizeParser,
        generate_chacha20poly1305_key,
    },
    error::{Result, VmessError},
};

/// 默认 chunk payload 上限（VMess 用 0x3FFF = 16383，对应 2B length 字段最高位 0）。
const DEFAULT_PAYLOAD_SIZE: usize = 8192;

// ============================================================================
// SizeParser trait（同步、可状态化）
// ============================================================================

/// chunk size 编解码器（同步、可能持状态，如 ShakeSizeParser）。
///
/// `size_bytes()` 返回 wire 上 size 字段的长度：
/// - Plain / Shake = 2
/// - AEAD（AuthenticatedLength）= 2 + overhead（如 AES-GCM = 18）
pub trait SizeParser {
    /// 返回编码后 size 字段的字节数。
    fn size_bytes(&self) -> usize {
        2
    }

    /// 编码 size 到 out（长度 ≥ `size_bytes()`）。
    ///
    /// # Errors
    ///
    /// AEAD（AuthenticatedLength）后端 seal 失败（如 nonce 长度错）。失败时
    /// `out` 不留半张 size 头，调用方须丢弃本帧（GH #578）。
    fn encode(&mut self, size: u16, out: &mut [u8]) -> std::io::Result<()>;

    /// 从 input 解码 size（长度 ≥ `size_bytes()`）。
    ///
    /// # Errors
    ///
    /// 长度不足，或 AEAD（AuthenticatedLength）认证失败。**不得**折成 0——
    /// 0 是**已认证**的终止信号，折成 0 会把篡改/截断当成干净 EOF（GH #503）。
    fn decode(&mut self, input: &[u8]) -> std::io::Result<u16>;

    /// 下一个 padding 长度（0 表示无 padding）。
    fn next_padding_len(&mut self) -> u16 {
        0
    }
}

/// 明文 BE u16 size parser，无 padding。
pub struct PlainSizeParser;
impl SizeParser for PlainSizeParser {
    fn encode(&mut self, size: u16, out: &mut [u8]) -> std::io::Result<()> {
        let bytes = size.to_be_bytes();
        if out.len() >= 2 {
            out[0] = bytes[0];
            out[1] = bytes[1];
        }
        Ok(())
    }

    fn decode(&mut self, input: &[u8]) -> std::io::Result<u16> {
        if input.len() < 2 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "vmess chunk size field shorter than 2 bytes",
            ));
        }
        Ok(u16::from_be_bytes([input[0], input[1]]))
    }
}

/// SHAKE128 流异或 size parser + Shake padding。
pub struct ShakeSizeParserAdapter {
    inner: ShakeSizeParser,
}
impl ShakeSizeParserAdapter {
    #[must_use]
    pub fn new(nonce: &[u8]) -> Self {
        Self { inner: ShakeSizeParser::new(nonce) }
    }
}
impl SizeParser for ShakeSizeParserAdapter {
    fn encode(&mut self, size: u16, out: &mut [u8]) -> std::io::Result<()> {
        let mut buf = [0u8; 2];
        self.inner.encode_mut(size, &mut buf);
        if out.len() >= 2 {
            out[0] = buf[0];
            out[1] = buf[1];
        }
        Ok(())
    }

    fn decode(&mut self, input: &[u8]) -> std::io::Result<u16> {
        if input.len() < 2 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "vmess chunk size field shorter than 2 bytes",
            ));
        }
        let buf = [input[0], input[1]];
        Ok(self.inner.decode_mut(&buf))
    }

    fn next_padding_len(&mut self) -> u16 {
        self.inner.next_padding_len_mut()
    }
}

/// AEAD 加密的 size parser（VMess `RequestOptionAuthenticatedLength`）。
///
/// 对应 Go `AEADSizeParser` = `crypto.AEADChunkSizeParser` wrapper。
/// size 字段用 AEAD 加密：wire = seal(2B plaintext) → 2 + tag 字节。
/// size 值含 overhead（与 xray-crypto `AEADChunkSizeParser` 语义一致）。
pub struct AEADSizeParserAdapter {
    inner: AEADChunkSizeParser,
}

impl AEADSizeParserAdapter {
    /// 从 `Box<dyn Authenticator>` 创建 AEAD size parser。
    ///
    /// 调用方负责构造 Authenticator：
    /// - key = `KDF16(bodyKey, "auth_len")`
    /// - nonce = `GenerateChunkNonce(bodyIV, nonceSize)`
    #[must_use]
    pub fn new(auth: Box<dyn Authenticator>) -> Self {
        Self { inner: AEADChunkSizeParser::new(auth) }
    }
}

impl SizeParser for AEADSizeParserAdapter {
    fn size_bytes(&self) -> usize {
        ChunkSizeEncoder::size_bytes(&self.inner) as usize
    }

    fn encode(&mut self, size: u16, out: &mut [u8]) -> std::io::Result<()> {
        ChunkSizeEncoder::encode(&self.inner, size, out)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    }

    fn decode(&mut self, input: &[u8]) -> std::io::Result<u16> {
        ChunkSizeDecoder::decode(&self.inner, input)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    }
}

/// 构造 AuthenticatedLength 的 AEAD size parser（对应 Go
/// `NewAEADSizeParser(NewAEADAuthenticator(...))`）。
///
/// key 始终用 request_body_key 派生（KDF16 "auth_len"），iv 始终用 request_body_iv。
/// 这两个参数在 encode/decode 双向都相同（Go 端也是这样）。
///
/// # Errors
///
/// - [`VmessError::Crypto`]：AEAD cipher 创建失败
/// - [`VmessError::Other`]：security 类型不支持
pub fn make_authenticated_length_size_parser(
    key: &[u8; 16],
    iv: &[u8; 16],
    security: SecurityType,
) -> Result<AEADSizeParserAdapter> {
    let auth_key = aead::kdf16(key, &[AUTHENTICATED_LENGTH_PATH]);
    let nonce_gen = generate_chunk_nonce_bytes(iv, 12);
    let cipher: Box<dyn AeadCipher + Send + Sync> = match security {
        SecurityType::Aes128Gcm => Box::new(Aes128Gcm::new(&auth_key)?),
        SecurityType::Chacha20Poly1305 => {
            let k32 = generate_chacha20poly1305_key(&auth_key);
            Box::new(ChaCha20Poly1305Aead::new(&k32)?)
        },
        other => {
            return Err(VmessError::Other(format!(
                "authenticated_length: unsupported security {:?}",
                other
            )));
        },
    };
    let auth = DynamicAEADAuthenticator::new(cipher, nonce_gen, None);
    Ok(AEADSizeParserAdapter::new(Box::new(auth)))
}

// ============================================================================
// NonceGenerator trait（同步、可状态化）
// ============================================================================

/// chunk nonce 生成器（每次 seal/open 一个 chunk 调一次）。
pub trait ChunkNonce {
    /// 生成下一个 nonce（自增 count）。
    fn next(&mut self) -> Vec<u8>;

    /// 把下一个 nonce 写入 `out` 并返回实际长度；默认回落 [`Self::next`]，
    /// 热路径实现可覆写为零分配版本。
    fn next_into(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let nonce = self.next();
        if nonce.len() > out.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "vmess nonce exceeds scratch buffer",
            ));
        }
        out[..nonce.len()].copy_from_slice(&nonce);
        Ok(nonce.len())
    }
}

/// 包装 `ChunkNonceGenerator` 为 `ChunkNonce`。
pub struct ChunkNonceAdapter {
    inner: ChunkNonceGenerator,
}
impl ChunkNonceAdapter {
    #[must_use]
    pub fn new(iv: &[u8], nonce_size: usize) -> Self {
        Self { inner: ChunkNonceGenerator::new(iv, nonce_size) }
    }
}
impl ChunkNonce for ChunkNonceAdapter {
    fn next(&mut self) -> Vec<u8> {
        self.inner.next()
    }

    fn next_into(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let nonce = self.inner.next_ref();
        if nonce.len() > out.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "vmess nonce exceeds scratch buffer",
            ));
        }
        out[..nonce.len()].copy_from_slice(nonce);
        Ok(nonce.len())
    }
}

/// 构造 chunk nonce 的 `BytesGenerator`（对应 Go `GenerateChunkNonce(iv, size)`）。
///
/// 包装 `ChunkNonceGenerator` 为 `Fn() -> Vec<u8>` 闭包，用 `Mutex` 提供内部可变性。
pub fn generate_chunk_nonce_bytes(iv: &[u8], nonce_size: usize) -> BytesGenerator {
    let nonce_gen = Mutex::new(ChunkNonceGenerator::new(iv, nonce_size));
    Box::new(move || nonce_gen.lock().next())
}

// ============================================================================
// encode_chunk_stream：把明文 data 编码为 chunk 流写入 writer
// ============================================================================

/// 把明文 data 编码为 chunk 流写入 writer。
///
/// 算法（对应 Go `AuthenticationWriter.WriteMultiBuffer` Stream 模式）：
/// 1. 按 `payload_chunk_size = DEFAULT_PAYLOAD_SIZE - tag - size_field - max_padding` 分块
/// 2. 每块 seal + 写入
/// 3. 写入终止 chunk（size = 0 + tag）
///
/// # Errors
///
/// - IO 错误
/// - AEAD 加密失败
pub fn encode_chunk_stream<W: Write>(
    writer: &mut W,
    data: &[u8],
    cipher: &dyn AeadCipher,
    nonce_gen: &mut dyn ChunkNonce,
    size_parser: &mut dyn SizeParser,
    global_padding: bool,
    no_termination: bool,
) -> std::io::Result<()> {
    let max_padding = usize::from(size_parser_max_padding_hint(size_parser));
    let payload_chunk_size = DEFAULT_PAYLOAD_SIZE
        .saturating_sub(cipher.tag_size())
        .saturating_sub(size_parser.size_bytes())
        .saturating_sub(max_padding);

    if payload_chunk_size == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "payload_chunk_size underflow",
        ));
    }

    // 分块编码
    let mut start = 0usize;
    let mut frame = Vec::with_capacity(DEFAULT_PAYLOAD_SIZE);
    while start < data.len() {
        let end = (start + payload_chunk_size).min(data.len());
        let chunk = &data[start..end];
        write_one_chunk(writer, chunk, cipher, nonce_gen, size_parser, global_padding, &mut frame)?;
        start = end;
    }

    // 写入终止 chunk：seal 空数据（带 tag）。NoTerminationSignal 时跳过。
    if !no_termination {
        write_one_chunk(writer, &[], cipher, nonce_gen, size_parser, global_padding, &mut frame)?;
        writer.flush()?;
    }
    Ok(())
}

/// 写单个 chunk：[size_field][encrypted][padding]。
///
/// `frame` 由调用方跨 chunk 复用（零中间 Vec：sealed/padding 追加进 frame，
/// size_field 前缀预留后回填，整 chunk 单次 `write_all`——对齐 dispatcher.rs
/// pump 侧同名函数形态）。
fn write_one_chunk<W: Write>(
    writer: &mut W,
    data: &[u8],
    cipher: &dyn AeadCipher,
    nonce_gen: &mut dyn ChunkNonce,
    size_parser: &mut dyn SizeParser,
    global_padding: bool,
    frame: &mut Vec<u8>,
) -> std::io::Result<()> {
    // SHAKE128 流消费顺序：next_padding_len → encode（与 decode 侧对称）
    let nonce = nonce_gen.next();
    let sb = size_parser.size_bytes();
    let padding_size = if global_padding { usize::from(size_parser.next_padding_len()) } else { 0 };
    frame.clear();
    frame.resize(sb, 0);
    cipher
        .seal_into(&nonce, &[], data, frame)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    if padding_size > 0 {
        use rand::RngCore;
        let start = frame.len();
        frame.resize(start + padding_size, 0);
        // 随机 padding（ ponytail: 用 rand 直接，不引 crate）
        rand::rng().fill_bytes(&mut frame[start..]);
    }
    // size 字段 u16：超出即显式报错（静默回退 u16::MAX 会致收端按 65535 读、错位）
    let size_value = u16::try_from(frame.len() - sb).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "vmess chunk size exceeds u16")
    })?;
    size_parser.encode(size_value, &mut frame[..sb])?;
    writer.write_all(frame)
}

// ============================================================================
// decode_chunk_stream：从 reader 读取并解码 chunk 流，返回所有明文
// ============================================================================

/// 读 size 字段，对齐 Go `io.ReadFull` 的 EOF 语义：
/// - 0 字节即 EOF（chunk 边界干净关闭）→ `Ok(false)`（调用方按流结束处理）
/// - 读到部分字节后 EOF → `Err`（截断 chunk，真实错误）
fn read_size_field_or_eof<R: Read>(reader: &mut R, size_field: &mut [u8]) -> std::io::Result<bool> {
    let mut filled = 0usize;
    while filled < size_field.len() {
        match reader.read(&mut size_field[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "early eof in chunk size field",
                ));
            },
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// [`read_size_field_or_eof`] 的 async 版。
pub(crate) async fn read_size_field_or_eof_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    size_field: &mut [u8],
) -> std::io::Result<bool> {
    use tokio::io::AsyncReadExt;
    let mut filled = 0usize;
    while filled < size_field.len() {
        match reader.read(&mut size_field[filled..]).await {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "early eof in chunk size field",
                ));
            },
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// 从 reader 读取 chunk 流并解码，返回拼接后的所有明文。
///
/// 算法（对应 Go `AuthenticationReader.ReadMultiBuffer`）：
/// 1. 读 size_field（长度 = `size_parser.size_bytes()`）
/// 2. 解码 size = encrypted_payload_size + padding_size
/// 3. 读 size 字节
/// 4. padding_size 由 size_parser.next_padding_len() 给出（与 encoder 同步）
/// 5. AEAD open 前 (size - padding_size) 字节，丢弃 padding
/// 6. plaintext 为空 → 流结束（终止 chunk）
/// 7. size_field 起点处干净 EOF（0 字节）→ 流结束 （Go 端 `buf.Copy` 吞 `io.EOF`；服务端在请求无
///    CHUNK_STREAM 时 不写终止 chunk，靠 EOF 结束流——对齐 Go 客户端语义）
///
/// # Errors
///
/// - IO 错误（chunk 边界干净 EOF 除外——那是正常流结束）
/// - AEAD 解密失败
pub fn decode_chunk_stream<R: Read>(
    reader: &mut R,
    cipher: &dyn AeadCipher,
    nonce_gen: &mut dyn ChunkNonce,
    size_parser: &mut dyn SizeParser,
    global_padding: bool,
) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    // size_field/ciphertext 跨 chunk 复用；open_in_place 就地解密，消每 chunk
    // 的 size_field/ciphertext/plaintext 三个中间分配
    let mut size_field = Vec::new();
    let mut ciphertext = Vec::new();
    loop {
        // SHAKE128 流顺序对齐 Go auth.go:127-131 readSize：先 NextPaddingLen 再 Decode。
        // ShakeSizeParser 的 SHAKE128 流必须 encoder/decoder 同序消费，否则流错位。
        // global_padding=false 时两端都不调 NextPaddingLen，流仍同步（只靠 encode/decode 推进）。
        let padding_size =
            if global_padding { usize::from(size_parser.next_padding_len()) } else { 0 };

        let sb = size_parser.size_bytes();
        size_field.clear();
        size_field.resize(sb, 0);
        match read_size_field_or_eof(reader, &mut size_field) {
            Ok(true) => {},
            Ok(false) => {
                // chunk 边界干净 EOF = 对端关闭流（Go buf.Copy 吞 io.EOF 视为正常结束）。
                // Go 服务端在请求无 CHUNK_STREAM option 时不写终止 chunk，靠 EOF 结束响应流。
                return Ok(output);
            },
            Err(e) => return Err(e),
        }
        let total_size = size_parser.decode(&size_field)?;

        // ponytail: PlainChunkSizeParser 不会输出 size==0，但 Go 端 AuthenticationReader
        // 也检查 size==0 → EOF，这里保持一致
        if total_size == 0 {
            return Ok(output);
        }

        let ciphertext_size = usize::from(total_size).saturating_sub(padding_size);

        ciphertext.clear();
        ciphertext.resize(usize::from(total_size), 0);
        reader.read_exact(&mut ciphertext)?;

        // 终止 chunk：ciphertext 是 seal([]) → 解密后为空
        let nonce = nonce_gen.next();
        let plaintext = cipher
            .open_in_place(&nonce, &[], &mut ciphertext[..ciphertext_size])
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

        // 终止 chunk：解密后 plaintext 为空 → 流结束
        // （Go 端 AuthenticationWriter::write_multi_buffer 对空输入 seal([]) 写终止）
        if plaintext.is_empty() {
            return Ok(output);
        }
        output.extend_from_slice(plaintext);
    }
}

/// 单 chunk 明文容量上限（UDP 模式 packet 截断预算；与 [`encode_chunk_stream`]
/// 的 `payload_chunk_size` 同源——tag + size_field + max_padding 全扣）。
#[must_use]
pub fn single_chunk_capacity(cipher: &dyn AeadCipher, size_parser: &dyn SizeParser) -> usize {
    let max_padding = usize::from(size_parser_max_padding_hint(size_parser));
    DEFAULT_PAYLOAD_SIZE
        .saturating_sub(cipher.tag_size())
        .saturating_sub(size_parser.size_bytes())
        .saturating_sub(max_padding)
}

// ============================================================================
// 流式零拷贝装帧（TCP 泵）：明文原地覆写为密文 + 2~3 段向量写
// ============================================================================

/// chunk size 字段最大长度（Plain/Shake = 2；AuthenticatedLength = 2 + AEAD tag 16）。
#[cfg(test)]
const MAX_SIZE_FIELD: usize = 18;

/// padding 段最大长度（`ShakeSizeParser::next_padding_len` = mask % 64）。
pub(crate) const MAX_PADDING: usize = 64;

/// 一帧的装帧状态，跨 chunk 复用 ⇒ 稳态零分配。
///
/// 块内布局（`head_len` = size 字段宽度，Plain/Shake 2B，AuthenticatedLength 18B）：
/// 1. `[0, head_len)`：size 字段预留区，帧末由 [`write_chunk_frame`] 回填
/// 2. `[head_len, head_len + n)`：明文区，被 [`Buffer::seal_window`] **原地**覆写为密文， AEAD tag
///    落在同一分配紧随其后的尾部 ⇒ `[size‖ciphertext‖tag]` 一段连续字节
/// 3. `padding`：随机填充（`global_padding` 时才有；独立段，合并会多搬一遍全量）
///
/// **整帧一段连续字节**是有意的：`write_chunk_frame` 因此可以用一次单缓冲写发出整帧
/// （`write_all`），而不是 `write_vectored` 拼 2~3 段——后者在 Windows 上每段 iovec
/// 都是一份内核 MDL，实测每帧 3 段 = 内核态 +4ms/MiB（bd 7choj，141 vs 262 MB/s）。
///
/// 生产写侧不走本条路径（它要攒批，见 `inbound::chunk_stream::ChunkWriter`）；本件与
/// `write_chunk_frame` 是**单帧参考构帧器**，作为测试的 wire 对拍基准保留。
#[cfg(test)]
pub(crate) struct ChunkFrame {
    payload: Buffer,
    /// size 字段预留区宽度（构造期定，随 size parser 而变）。
    head_len: usize,
    padding: [u8; MAX_PADDING],
    /// 本帧实际 padding 长度（装帧时定；`clear` 归零）。
    padding_len: usize,
}

#[cfg(test)]
impl ChunkFrame {
    /// `head_len` = size 字段宽度（`SizeParser::size_bytes()`）——预留不足时
    /// [`write_chunk_frame`] 显式报错，不会静默把帧头挤进正文。
    pub(crate) fn new(head_len: usize) -> Self {
        let mut frame = Self {
            payload: Buffer::new_pooled(DEFAULT_PAYLOAD_SIZE),
            head_len,
            padding: [0; MAX_PADDING],
            padding_len: 0,
        };
        frame.clear();
        frame
    }

    /// 丢弃上一帧（游标归零到帧头预留区之后，池化块保留复用）。
    pub(crate) fn clear(&mut self) {
        self.padding_len = 0;
        self.payload.clear();
        if self.head_len > 0 {
            // 预留区先占位（内容由 write_chunk_frame 回填）：不占位则正文从块首开始，
            // 帧头无处安放。
            let zeros = [0u8; MAX_SIZE_FIELD];
            self.payload.write_from(&zeros[..self.head_len]);
            self.payload.advance(self.head_len);
        }
    }

    /// 明文读入区长度上限 = 块剩余空间 − tag 区（tag 与载荷同块相邻，必须留位）。
    pub(crate) fn plaintext_max(&self, tag_len: usize) -> usize {
        self.payload.free().saturating_sub(tag_len)
    }

    /// 把 `data` 拷进明文区（写侧；提交写游标）。返回实拷字节数。
    ///
    /// 容量不足即 `write_from` 静默少写：调用方按 `piece.len()` 传
    /// [`write_chunk_frame`] 装帧时，未写入的尾部字节会被当明文加密上线
    /// （脏数据外发）。容量由调用方 [`Self::plaintext_max`] 给出 ⇒ 写不满
    /// 就是调用方算错，故此处 release 也断言写满。
    pub(crate) fn write_plaintext(&mut self, data: &[u8]) -> usize {
        let written = self.payload.write_from(data);
        assert_eq!(written, data.len(), "明文区剩余空间装不下 {} 字节", data.len());
        written
    }

    /// 装帧后的整帧字节 `[size‖ciphertext‖tag]`（[`seal_chunk_frame`] 之后有效）。
    pub(crate) fn frame_bytes(&self) -> &[u8] {
        self.payload.bytes()
    }

    /// 本帧 padding 字节（`global_padding` 关闭时为空）。
    pub(crate) fn padding_bytes(&self) -> &[u8] {
        &self.padding[..self.padding_len]
    }
}

/// 装帧：原地 seal 正文 + 回填 size 字段，**不发 IO**。
///
/// 返回后 [`ChunkFrame::frame_bytes`] 即整帧 `[size‖ciphertext‖tag]` 连续字节，
/// padding（`global_padding` 时才有）由 [`ChunkFrame::padding_bytes`] 单独给。
///
/// 与写分离是为了让写侧把多帧攒成**一次**向量写：每帧一次 send 在 Windows 上实测
/// 128 次/MiB ≈ 内核态 4ms/MiB（bd 7choj）。
///
/// SHAKE128 流消费顺序：`next_padding_len` → `encode`（与 decode 侧对称）。
#[cfg(test)]
pub(crate) fn seal_chunk_frame<C>(
    frame: &mut ChunkFrame,
    plaintext_len: usize,
    cipher: &C,
    nonce: &[u8],
    size_parser: &mut (dyn SizeParser + Send),
    global_padding: bool,
) -> std::io::Result<()>
where
    C: AeadCipher + ?Sized,
{
    let padding_size = if global_padding { usize::from(size_parser.next_padding_len()) } else { 0 };
    let sb = size_parser.size_bytes();
    let tag_len = cipher.tag_size();
    // size 字段预留不足 = 构造期给的宽度与 parser 不一致（调用方算错，显式失败）
    if frame.head_len != sb {
        return Err(std::io::Error::other(format!(
            "vmess chunk frame: head reservation {} != size field {sb}",
            frame.head_len
        )));
    }
    {
        // 尾部不足 ⇒ None（读入区已按 tag_len 预留，走到这里即读入界失效）
        let window = frame.payload.seal_window(tag_len).ok_or_else(|| {
            std::io::Error::other("vmess chunk frame: rear headroom < tag (read bound violated)")
        })?;
        debug_assert_eq!(window.payload.len(), plaintext_len);
        cipher
            .seal_in_place_with_tag(nonce, &[], window.payload, window.tag)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    }
    frame.payload.advance_write(tag_len);
    // size 字段 u16：超出即显式报错（静默回退 u16::MAX 会致收端按 65535 读、错位）
    let size_value = u16::try_from(plaintext_len + tag_len + padding_size).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "vmess chunk size exceeds u16")
    })?;
    // 回填帧头 → 整帧连续
    frame.payload.prepend_head(sb);
    size_parser.encode(size_value, &mut frame.payload.as_mut()[..sb])?;
    if padding_size > 0 {
        use rand::RngCore;
        rand::rng().fill_bytes(&mut frame.padding[..padding_size]);
    }
    frame.padding_len = padding_size;
    Ok(())
}

/// 把一帧 `[size_field][ciphertext‖tag][padding]` 装帧后发出。
///
/// 前置：`plaintext_len` 字节明文已落在 `frame` 的读入区并经
/// [`ChunkFrame::write_plaintext`] 提交；`frame` 的块首已按 size 字段宽度预留
/// （[`ChunkFrame::new`] / [`ChunkFrame::clear`] 完成）。
/// `plaintext_len == 0` 即终止 chunk
/// （Go `seal([])` 语义）：wire 上只余 size + tag。
///
/// **单缓冲写**：size 字段回填进块首预留区后，整帧是 `[start, end)` 一段连续字节
/// ⇒ 无 `global_padding` 时一次 `write_all`（每帧 1 个 iovec，与旧泵形态一致）。
/// padding 开启时 padding 仍是独立段（合进载荷 = 用户态多搬一遍全量）⇒ 2 段一次
/// `write_segments`（1 次 `poll_write_vectored`）；TLS 包装层不支持 vectored 时退化为
/// 逐段顺序写，字节序不变。
///
/// 注意：写侧热路径（[`crate::inbound::chunk_stream::ChunkWriter`]）**不走本函数**
/// ——它用 [`seal_chunk_frame`] + 多帧一次向量写（每帧一次 send 太贵，bd 7choj）。
#[cfg(test)]
pub(crate) async fn write_chunk_frame<W, C>(
    writer: &mut W,
    frame: &mut ChunkFrame,
    plaintext_len: usize,
    cipher: &C,
    nonce: &[u8],
    size_parser: &mut (dyn SizeParser + Send),
    global_padding: bool,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
    C: AeadCipher + ?Sized,
{
    seal_chunk_frame(frame, plaintext_len, cipher, nonce, size_parser, global_padding)?;
    if frame.padding_len > 0 {
        return write_segments(writer, &[frame.frame_bytes(), frame.padding_bytes()])
            .await
            .map_err(std::io::Error::other);
    }
    writer.write_all(frame.frame_bytes()).await
}

// ============================================================================
// 单 chunk 原语（UDP 模式：chunk 即 packet，Go 非 cone 语义）
// ============================================================================

/// 从 reader 读取并解码**恰好一个** chunk，返回其明文。
///
/// UDP 语义（对齐 Go vmess server `UDPSession`/client 非 cone）：每个 chunk 的
/// payload 就是一个 UDP 数据报——写侧每次 `poll_write` 一包（复用
/// `write_one_chunk` 构帧），读侧每解一个 chunk 交付一包。
///
/// 返回 `Ok(None)`：chunk 边界干净 EOF（流结束）或终止 chunk（空明文）。
///
/// # Errors
///
/// - IO 错误（截断 chunk）
/// - AEAD 解密失败
pub async fn decode_single_chunk_async<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    cipher: &(dyn AeadCipher + Send + Sync),
    nonce_gen: &mut (dyn ChunkNonce + Send),
    size_parser: &mut (dyn SizeParser + Send),
    global_padding: bool,
) -> std::io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    // SHAKE128 流顺序对齐 decode_chunk_stream：next_padding_len 先于 decode。
    let padding_size = if global_padding { usize::from(size_parser.next_padding_len()) } else { 0 };

    // Plain/Shake = 2B；AuthenticatedLength = 2B + 16B AEAD length；栈上零分配。
    let mut size_field = [0u8; 18];
    let sb = size_parser.size_bytes();
    if sb > size_field.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "vmess chunk size field exceeds 18 bytes",
        ));
    }
    match read_size_field_or_eof_async(reader, &mut size_field[..sb]).await {
        Ok(true) => {},
        Ok(false) => return Ok(None), // 干净 EOF = 流结束
        Err(e) => return Err(e),
    }
    let total_size = size_parser.decode(&size_field[..sb])?;
    if total_size == 0 {
        return Ok(None); // 终止信号（对齐 Go AuthenticationReader size==0）
    }

    let ciphertext_size = usize::from(total_size).saturating_sub(padding_size);
    // 唯一一次分配交给交付给调用方的 packet Vec；原地解密后截掉 tag/padding。
    let mut ciphertext = vec![0u8; usize::from(total_size)];
    reader.read_exact(&mut ciphertext).await?;

    let mut nonce_buf = [0u8; 24];
    let nonce_len = nonce_gen.next_into(&mut nonce_buf)?;
    let plaintext_len = {
        let plaintext = cipher
            .open_in_place(&nonce_buf[..nonce_len], &[], &mut ciphertext[..ciphertext_size])
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        plaintext.len()
    };
    if plaintext_len == 0 {
        return Ok(None); // 终止 chunk（seal([])）
    }
    ciphertext.truncate(plaintext_len);
    Ok(Some(ciphertext))
}

/// 把一个明文 packet 编码为**恰好一个** chunk 写入 `std::io::Write`（同步，
/// 供 poll_write 侧构帧复用）。调用方须保证 `data.len()` 不超过单 chunk 容量
/// （`DEFAULT_PAYLOAD_SIZE - tag - size_field - max_padding`）。
///
/// # Errors
///
/// - IO 错误
/// - AEAD 加密失败
pub fn encode_single_chunk<W: Write>(
    writer: &mut W,
    data: &[u8],
    cipher: &dyn AeadCipher,
    nonce_gen: &mut dyn ChunkNonce,
    size_parser: &mut dyn SizeParser,
    global_padding: bool,
) -> std::io::Result<()> {
    // 单次调用无法跨包复用，就地构帧；仍消 sealed/size_field/pad 三个中间 Vec
    let mut frame = Vec::with_capacity(DEFAULT_PAYLOAD_SIZE);
    write_one_chunk(writer, data, cipher, nonce_gen, size_parser, global_padding, &mut frame)
}

// ============================================================================
// async 版本（tokio::io::AsyncRead/AsyncWrite）
// ============================================================================

/// 把明文 data 编码为 chunk 流异步写入 writer。
///
/// 逻辑与 [`encode_chunk_stream`] 相同，IO 用 `tokio::io::AsyncWrite`。
/// AEAD seal/open 是 CPU 密集型操作，不涉及 IO，直接调用同步 API。
///
/// # Errors
///
/// - IO 错误
/// - AEAD 加密失败
pub async fn encode_chunk_stream_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    cipher: &dyn AeadCipher,
    nonce_gen: &mut dyn ChunkNonce,
    size_parser: &mut dyn SizeParser,
    global_padding: bool,
    no_termination: bool,
) -> std::io::Result<()> {
    let max_padding = usize::from(size_parser_max_padding_hint(size_parser));
    let payload_chunk_size = DEFAULT_PAYLOAD_SIZE
        .saturating_sub(cipher.tag_size())
        .saturating_sub(size_parser.size_bytes())
        .saturating_sub(max_padding);

    if payload_chunk_size == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "payload_chunk_size underflow",
        ));
    }

    let mut start = 0usize;
    let mut frame = Vec::with_capacity(DEFAULT_PAYLOAD_SIZE);
    while start < data.len() {
        let end = (start + payload_chunk_size).min(data.len());
        let chunk = &data[start..end];
        write_one_chunk_async(
            writer,
            chunk,
            cipher,
            nonce_gen,
            size_parser,
            global_padding,
            &mut frame,
        )
        .await?;
        start = end;
    }

    if !no_termination {
        write_one_chunk_async(
            writer,
            &[],
            cipher,
            nonce_gen,
            size_parser,
            global_padding,
            &mut frame,
        )
        .await?;
        writer.flush().await?;
    }
    Ok(())
}

/// 写单个 chunk（async 版）：[size_field][encrypted][padding]。
///
/// `frame` 由调用方跨 chunk 复用，语义与同步版 [`write_one_chunk`] 一致。
async fn write_one_chunk_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    cipher: &dyn AeadCipher,
    nonce_gen: &mut dyn ChunkNonce,
    size_parser: &mut dyn SizeParser,
    global_padding: bool,
    frame: &mut Vec<u8>,
) -> std::io::Result<()> {
    // SHAKE128 流消费顺序：next_padding_len → encode（与 decode 侧对称）
    let nonce = nonce_gen.next();
    let sb = size_parser.size_bytes();
    let padding_size = if global_padding { usize::from(size_parser.next_padding_len()) } else { 0 };
    frame.clear();
    frame.resize(sb, 0);
    cipher
        .seal_into(&nonce, &[], data, frame)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    if padding_size > 0 {
        use rand::RngCore;
        let start = frame.len();
        frame.resize(start + padding_size, 0);
        // 随机 padding（ ponytail: 用 rand 直接，不引 crate）
        rand::rng().fill_bytes(&mut frame[start..]);
    }
    let size_value = u16::try_from(frame.len() - sb).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "vmess chunk size exceeds u16")
    })?;
    size_parser.encode(size_value, &mut frame[..sb])?;
    writer.write_all(frame).await
}

/// 从 reader 异步读取 chunk 流并解码，返回拼接后的所有明文。
///
/// 逻辑与 [`decode_chunk_stream`] 相同（含 chunk 边界干净 EOF = 流结束语义），
/// IO 用 `tokio::io::AsyncRead`。
///
/// # Errors
///
/// - IO 错误（chunk 边界干净 EOF 除外——那是正常流结束）
/// - AEAD 解密失败
pub async fn decode_chunk_stream_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: &dyn AeadCipher,
    nonce_gen: &mut dyn ChunkNonce,
    size_parser: &mut dyn SizeParser,
    global_padding: bool,
) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    // size_field/ciphertext 跨 chunk 复用；open_in_place 就地解密（与同步版一致）
    let mut size_field = Vec::new();
    let mut ciphertext = Vec::new();
    loop {
        let padding_size =
            if global_padding { usize::from(size_parser.next_padding_len()) } else { 0 };

        let sb = size_parser.size_bytes();
        size_field.clear();
        size_field.resize(sb, 0);
        match read_size_field_or_eof_async(reader, &mut size_field).await {
            Ok(true) => {},
            Ok(false) => {
                // chunk 边界干净 EOF = 对端关闭流（Go buf.Copy 吞 io.EOF 视为正常结束）。
                // Go 服务端在请求无 CHUNK_STREAM option 时不写终止 chunk，靠 EOF 结束响应流。
                return Ok(output);
            },
            Err(e) => return Err(e),
        }
        let total_size = size_parser.decode(&size_field)?;

        if total_size == 0 {
            return Ok(output);
        }

        let ciphertext_size = usize::from(total_size).saturating_sub(padding_size);

        ciphertext.clear();
        ciphertext.resize(usize::from(total_size), 0);
        reader.read_exact(&mut ciphertext).await?;

        let nonce = nonce_gen.next();
        let plaintext = cipher
            .open_in_place(&nonce, &[], &mut ciphertext[..ciphertext_size])
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

        if plaintext.is_empty() {
            return Ok(output);
        }
        output.extend_from_slice(plaintext);
    }
}

// ============================================================================
// 辅助：SizeParser 最大 padding 提示（用于计算 payload_chunk_size）
// ============================================================================

/// 返回 size_parser 可能的最大 padding 长度（用于 payload 分块）。
/// PlainSizeParser=0，ShakeSizeParser=64。
fn size_parser_max_padding_hint(_p: &dyn SizeParser) -> u16 {
    // ponytail: trait object 不能直接调关联常量，统一返回 64（ShakeSizeParser 上限）
    // PlainSizeParser 实际为 0，差 64B 不影响正确性，仅 payload_chunk_size 略小
    64
}

// ============================================================================
// 测试
// ============================================================================

#[cfg(test)]
pub(crate) mod tests {
    use xray_crypto::aead::{Aes128Gcm, ChaCha20Poly1305Aead};

    use super::*;

    fn make_cipher() -> Aes128Gcm {
        Aes128Gcm::new(&[0x42u8; 16]).expect("aes")
    }

    fn make_nonce_gen() -> ChunkNonceAdapter {
        ChunkNonceAdapter::new(&[0xAAu8; 16], 12)
    }

    /// 写不满必须显式失败，不得静默少写（qgdgh）：明文区容量由调用方按
    /// `plaintext_max` 给出，超量写入 = 调用方算错 ⇒ release 下同样 panic
    /// （`--release` 跑此用例即证明「写不满」不再是静默失败面）。
    #[test]
    #[should_panic(expected = "明文区剩余空间装不下")]
    fn write_plaintext_panics_instead_of_silent_short_write() {
        let mut frame = ChunkFrame::new(2);
        let cap = frame.payload.free();
        assert_eq!(frame.write_plaintext(&vec![0u8; cap]), cap, "写满容量内应成功");
        assert_eq!(frame.payload.free(), 0, "前置：明文区已无剩余空间");
        frame.write_plaintext(&[0u8; 1]);
    }

    #[test]
    fn plain_roundtrip_empty() {
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = make_nonce_gen();
        let mut nr = make_nonce_gen();
        let mut sp_w = PlainSizeParser;
        let mut sp_r = PlainSizeParser;

        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream(&mut buf, b"", &cipher_w, &mut nw, &mut sp_w, false, false)
            .expect("encode");
        assert!(!buf.is_empty()); // 至少有终止 chunk

        let decoded = decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
            .expect("decode");
        assert!(decoded.is_empty());
    }

    #[test]
    fn plain_roundtrip_small() {
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = make_nonce_gen();
        let mut nr = make_nonce_gen();
        let mut sp_w = PlainSizeParser;
        let mut sp_r = PlainSizeParser;

        let data = b"hello vmess body chunk";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, false, false)
            .expect("encode");

        let decoded = decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
            .expect("decode");
        assert_eq!(decoded, data);
    }

    #[test]
    fn plain_roundtrip_large_multi_chunk() {
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = make_nonce_gen();
        let mut nr = make_nonce_gen();
        let mut sp_w = PlainSizeParser;
        let mut sp_r = PlainSizeParser;

        // payload_chunk_size ≈ 8192 - 16 - 2 - 64 = 8110；写 20000 字节 → 3 个 chunk
        let data: Vec<u8> = (0..20000).map(|i| (i % 251) as u8).collect();
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream(&mut buf, &data, &cipher_w, &mut nw, &mut sp_w, false, false)
            .expect("encode");

        let decoded = decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
            .expect("decode");
        assert_eq!(decoded, data);
    }

    #[test]
    fn shake_roundtrip_with_padding() {
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut nr = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut sp_w = ShakeSizeParserAdapter::new(&[0x11u8; 16]);
        let mut sp_r = ShakeSizeParserAdapter::new(&[0x11u8; 16]);

        let data = b"shake padded payload for vmess chunk masking";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, false, false)
            .expect("encode");

        let decoded = decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
            .expect("decode");
        assert_eq!(decoded, data);
    }

    #[test]
    fn decode_wrong_key_fails() {
        let cipher_w = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let cipher_r = Aes128Gcm::new(&[0x99u8; 16]).expect("aes"); // 不同 key
        let mut nw = make_nonce_gen();
        let mut nr = make_nonce_gen();
        let mut sp_w = PlainSizeParser;
        let mut sp_r = PlainSizeParser;
        let mut buf = Vec::new();
        encode_chunk_stream(&mut buf, b"secret", &cipher_w, &mut nw, &mut sp_w, false, false)
            .expect("encode");

        let err =
            decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn cipher_aes128gcm_seal_open_roundtrip() {
        // 验证 Aes128Gcm 基础接口
        let c = Aes128Gcm::new(&[1u8; 16]).expect("aes");
        let nonce = vec![0u8; 12];
        let sealed = c.seal(&nonce, &[], b"test").expect("seal");
        assert_eq!(sealed.len(), 4 + c.tag_size());
        let opened = c.open(&nonce, &[], &sealed).expect("open");
        assert_eq!(opened, b"test");
    }

    #[test]
    fn chacha20poly1305_roundtrip() {
        // 验证 ChaCha20-Poly1305 通过 &dyn AeadCipher 泛化路径 round-trip
        let cipher_w = ChaCha20Poly1305Aead::new(&[0x42u8; 32]).expect("chacha");
        let cipher_r = ChaCha20Poly1305Aead::new(&[0x42u8; 32]).expect("chacha");
        let mut nw = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut nr = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut sp_w = PlainSizeParser;
        let mut sp_r = PlainSizeParser;

        let data = b"chacha20 poly1305 vmess body";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, false, false)
            .expect("encode");

        let decoded = decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
            .expect("decode");
        assert_eq!(decoded, data);
    }

    #[test]
    fn chacha20poly1305_multi_cipher_dispatch() {
        // 验证同一 encode/decode 函数可 dispatch 不同 cipher（Aes128Gcm vs ChaCha20）
        let aes_w = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let aes_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let data = b"dispatch test";
        let mut buf: Vec<u8> = Vec::new();
        let mut nw = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut nr = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut sp_w = PlainSizeParser;
        let mut sp_r = PlainSizeParser;
        encode_chunk_stream(&mut buf, data, &aes_w, &mut nw, &mut sp_w, false, false)
            .expect("aes encode");
        let decoded = decode_chunk_stream(&mut &buf[..], &aes_r, &mut nr, &mut sp_r, false)
            .expect("aes decode");
        assert_eq!(decoded, data);

        // ChaCha20 独立流
        let chacha_w = ChaCha20Poly1305Aead::new(&[0x99u8; 32]).expect("chacha");
        let chacha_r = ChaCha20Poly1305Aead::new(&[0x99u8; 32]).expect("chacha");
        let mut buf2: Vec<u8> = Vec::new();
        let mut nw2 = ChunkNonceAdapter::new(&[0xBBu8; 16], 12);
        let mut nr2 = ChunkNonceAdapter::new(&[0xBBu8; 16], 12);
        encode_chunk_stream(&mut buf2, data, &chacha_w, &mut nw2, &mut sp_w, false, false)
            .expect("chacha encode");
        let decoded2 = decode_chunk_stream(&mut &buf2[..], &chacha_r, &mut nr2, &mut sp_r, false)
            .expect("chacha decode");
        assert_eq!(decoded2, data);
    }

    #[test]
    fn aead_size_parser_roundtrip() {
        // 验证 AEADSizeParserAdapter（AuthenticatedLength）完整 encode→decode round-trip
        // size 字段从 2B 变为 2+16=18B（AEAD 加密）
        use xray_crypto::{
            aead::Aes128Gcm as CryptoAes128Gcm,
            authenticator::{AEADAuthenticator, generate_static_bytes},
        };

        fn make_aead_sp() -> AEADSizeParserAdapter {
            let cipher = CryptoAes128Gcm::new(&[0u8; 16]).expect("aes");
            let auth: Box<dyn Authenticator> = Box::new(AEADAuthenticator::new(
                cipher,
                generate_static_bytes(vec![0u8; 12]),
                None,
            ));
            AEADSizeParserAdapter::new(auth)
        }

        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = make_nonce_gen();
        let mut nr = make_nonce_gen();
        let mut sp_w = make_aead_sp();
        let mut sp_r = make_aead_sp();

        // 验证 size_bytes = 2 + 16 = 18
        assert_eq!(sp_w.size_bytes(), 18);

        let data = b"aead authenticated length payload for vmess";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, false, false)
            .expect("encode");

        let decoded = decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
            .expect("decode");
        assert_eq!(decoded, data);
    }

    #[test]
    fn aead_size_parser_size_field_is_18_bytes() {
        // 验证 AEAD size 字段编码后是 18 字节（2 plaintext + 16 tag）
        use xray_crypto::{
            aead::Aes128Gcm as CryptoAes128Gcm,
            authenticator::{AEADAuthenticator, generate_static_bytes},
        };

        let cipher = CryptoAes128Gcm::new(&[0u8; 16]).expect("aes");
        let auth: Box<dyn Authenticator> =
            Box::new(AEADAuthenticator::new(cipher, generate_static_bytes(vec![0u8; 12]), None));
        let mut sp = AEADSizeParserAdapter::new(auth);

        let mut out = vec![0u8; 18];
        sp.encode(100 + 16, &mut out).expect("encode"); // size 含 overhead（100 payload + 16 tag）

        // 解码验证 round-trip
        let decoded = sp.decode(&out).expect("authenticated size decodes");
        assert_eq!(decoded, 100 + 16);
        assert_eq!(sp.size_bytes(), 18);
    }

    /// GH #503：AuthenticatedLength size 字段任一位被改 → AEAD 认证失败必须上报
    /// 错误，不得折成 size 0（0 是已认证的终止信号 = 干净 EOF）。
    #[test]
    fn aead_size_parser_rejects_tampered_field() {
        use xray_crypto::{
            aead::Aes128Gcm as CryptoAes128Gcm,
            authenticator::{AEADAuthenticator, generate_static_bytes},
        };

        fn make_aead_sp() -> AEADSizeParserAdapter {
            let cipher = CryptoAes128Gcm::new(&[0u8; 16]).expect("aes");
            let auth: Box<dyn Authenticator> = Box::new(AEADAuthenticator::new(
                cipher,
                generate_static_bytes(vec![0u8; 12]),
                None,
            ));
            AEADSizeParserAdapter::new(auth)
        }

        let mut sp = make_aead_sp();
        let mut wire = vec![0u8; sp.size_bytes()];
        sp.encode(100, &mut wire).expect("encode");
        sp.decode(&wire).expect("authentic size field decodes");

        for i in 0..wire.len() {
            let mut tampered = wire.clone();
            tampered[i] ^= 0x01;
            let err = make_aead_sp().decode(&tampered).unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::InvalidData,
                "tampered byte {i} must fail authentication, never decode as size 0"
            );
        }
    }

    #[test]
    fn authenticated_length_dynamic_nonce_roundtrip() {
        // 验证 make_authenticated_length_size_parser（KDF16 + DynamicAEADAuthenticator +
        // ChunkNonceGenerator via Mutex）
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = make_nonce_gen();
        let mut nr = make_nonce_gen();
        let mut sp_w = make_authenticated_length_size_parser(
            &[0x42u8; 16],
            &[0xAAu8; 16],
            SecurityType::Aes128Gcm,
        )
        .expect("make sp");
        let mut sp_r = make_authenticated_length_size_parser(
            &[0x42u8; 16],
            &[0xAAu8; 16],
            SecurityType::Aes128Gcm,
        )
        .expect("make sp");

        assert_eq!(sp_w.size_bytes(), 18);

        let data = b"authenticated length dynamic nonce payload";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, false, false)
            .expect("encode");

        let decoded = decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
            .expect("decode");
        assert_eq!(decoded, data);
    }

    #[tokio::test]
    async fn async_plain_roundtrip() {
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = make_nonce_gen();
        let mut nr = make_nonce_gen();
        let mut sp_w = PlainSizeParser;
        let mut sp_r = PlainSizeParser;

        let data = b"async chunk stream test payload";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream_async(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, false, false)
            .await
            .expect("encode");

        let decoded =
            decode_chunk_stream_async(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
                .await
                .expect("decode");
        assert_eq!(decoded, data);
    }

    #[tokio::test]
    async fn async_authenticated_length_roundtrip() {
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = make_nonce_gen();
        let mut nr = make_nonce_gen();
        let mut sp_w = make_authenticated_length_size_parser(
            &[0x42u8; 16],
            &[0xAAu8; 16],
            SecurityType::Aes128Gcm,
        )
        .expect("make sp");
        let mut sp_r = make_authenticated_length_size_parser(
            &[0x42u8; 16],
            &[0xAAu8; 16],
            SecurityType::Aes128Gcm,
        )
        .expect("make sp");

        let data = b"async authenticated length payload";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream_async(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, false, false)
            .await
            .expect("encode");

        let decoded =
            decode_chunk_stream_async(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
                .await
                .expect("decode");
        assert_eq!(decoded, data);
    }

    #[tokio::test]
    async fn async_no_termination_signal_skips_termination_chunk() {
        // NoTerminationSignal=true：encode 不写终止 chunk，decode 靠 EOF 结束
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = make_nonce_gen();
        let mut nr = make_nonce_gen();
        let mut sp_w = PlainSizeParser;
        let mut sp_r = PlainSizeParser;

        let data = b"no term signal payload";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream_async(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, false, true)
            .await
            .expect("encode");
        // 没有终止 chunk：buf 只有数据 chunk

        let decoded =
            decode_chunk_stream_async(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
                .await
                .expect("decode via EOF");
        assert_eq!(decoded, data);
    }

    #[test]
    fn global_padding_disabled_skips_padding_with_shake_parser() {
        // global_padding=false + ShakeSizeParser：不写 padding，SHAKE128 流仍同步
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut nr = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut sp_w = ShakeSizeParserAdapter::new(&[0x11u8; 16]);
        let mut sp_r = ShakeSizeParserAdapter::new(&[0x11u8; 16]);

        let data = b"shake without global padding";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, false, false)
            .expect("encode");

        // 验证 encode+decode round-trip 正确（无 padding，SHAKE128 流同步）
        let decoded = decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, false)
            .expect("decode");
        assert_eq!(decoded, data);
    }

    #[test]
    fn global_padding_enabled_with_shake_parser_roundtrip() {
        // global_padding=true + ShakeSizeParser：写 padding，decode 消费 padding
        let cipher_w = make_cipher();
        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nw = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut nr = ChunkNonceAdapter::new(&[0xAAu8; 16], 12);
        let mut sp_w = ShakeSizeParserAdapter::new(&[0x11u8; 16]);
        let mut sp_r = ShakeSizeParserAdapter::new(&[0x11u8; 16]);

        let data = b"shake with global padding enabled";
        let mut buf: Vec<u8> = Vec::new();
        encode_chunk_stream(&mut buf, data, &cipher_w, &mut nw, &mut sp_w, true, false)
            .expect("encode");

        let decoded = decode_chunk_stream(&mut &buf[..], &cipher_r, &mut nr, &mut sp_r, true)
            .expect("decode");
        assert_eq!(decoded, data);
    }

    /// golden wire 对拍（改前/改后判别器）：encode_chunk_stream 输出必须逐字节等于
    /// 分配式 seal 版本的产物（改前锁定）——in-place/组帧单写不得改 wire。
    /// nonce 为确定性流（固定 IV），无 pad 场景输出可复现；padding 随机字节面由
    /// roundtrip 测试保障。
    #[test]
    fn golden_wire_unchanged() {
        let cipher = make_cipher();
        let mut nonce_gen = make_nonce_gen();
        let mut sp = PlainSizeParser;
        let mut buf = Vec::new();
        encode_chunk_stream(
            &mut buf,
            b"golden wire bytes",
            &cipher,
            &mut nonce_gen,
            &mut sp,
            false,
            false,
        )
        .expect("encode");
        let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "0021369c0c0754a1c339a23a916ac1b7d844d7d1bf1e1137a0f5a7418f6750aa03a5950010ec7f18424f3905ca37eb170e0fb1e44a",
            "wire bytes drifted from pre-change allocation-based encoder"
        );
    }

    // ===== B7 判别器：组帧单写 + 分配预算（改前/改后硬指标）=====

    /// 线程局部分配计数探针：`measure` 区间内只计当前线程的 alloc/realloc 调用，
    /// libtest 并发下其他测试线程不计数。TLS 析构期 with 会 panic，分配器内必须
    /// try_with（分配器内 panic = abort）。
    pub(crate) mod alloc_probe {
        use std::{
            alloc::{GlobalAlloc, Layout, System},
            cell::Cell,
        };

        thread_local! {
            static COUNT: Cell<u64> = const { Cell::new(0) };
            static ARMED: Cell<bool> = const { Cell::new(false) };
        }

        fn bump() {
            let _ = ARMED.try_with(|a| {
                if a.get() {
                    let _ = COUNT.try_with(|c| c.set(c.get() + 1));
                }
            });
        }

        pub struct CountingAlloc;
        unsafe impl GlobalAlloc for CountingAlloc {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                bump();
                unsafe { System.alloc(layout) }
            }

            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                unsafe { System.dealloc(ptr, layout) }
            }

            unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
                bump();
                unsafe { System.realloc(ptr, layout, new_size) }
            }
        }

        #[global_allocator]
        static GLOBAL: CountingAlloc = CountingAlloc;

        /// 统计 `f` 执行期间本线程的 alloc/realloc 次数（Drop guard 保证 panic 时复位）。
        pub fn measure<T>(f: impl FnOnce() -> T) -> (u64, T) {
            struct Guard;
            impl Drop for Guard {
                fn drop(&mut self) {
                    ARMED.with(|a| a.set(false));
                }
            }
            ARMED.with(|a| a.set(true));
            COUNT.with(|c| c.set(0));
            let _guard = Guard;
            let out = f();
            (COUNT.with(|c| c.get()), out)
        }
    }

    /// write_all 计数 sink（零分配；write/flush 消费丢弃，仅记账）。
    struct CountingWriter {
        calls: std::cell::Cell<usize>,
    }
    impl CountingWriter {
        fn new() -> Self {
            Self { calls: std::cell::Cell::new(0) }
        }
    }
    impl std::io::Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
            self.calls.set(self.calls.get() + 1);
            Ok(())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// 判别器（A3 组帧单写）：每 chunk 恰好 1 次 `write_all`（改前 pad=0 为 2 次、
    /// pad>0 为 3 次）。wire 字节等价由 roundtrip + golden 测试保障。
    #[test]
    fn encode_chunk_stream_single_write_per_chunk() {
        let cipher = make_cipher();
        let mut nonce_gen = make_nonce_gen();
        let mut sp = PlainSizeParser;
        let mut w = CountingWriter::new();

        // PlainSizeParser max_padding_hint=64 → payload_chunk_size = 8192-16-2-64 = 8110；
        // 24430B = 3 满 chunk + 1 尾 chunk(100B) + 1 终止 chunk
        let payload = vec![7u8; 8110 * 3 + 100];
        encode_chunk_stream(&mut w, &payload, &cipher, &mut nonce_gen, &mut sp, false, false)
            .expect("encode");
        assert_eq!(w.calls.get(), 5, "3 full + 1 tail + 1 termination, one write_all each");

        // pad>0 场景（Shake parser + global_padding）：改前 3 写/chunk，改后恒 1
        let mut nonce_gen2 = make_nonce_gen();
        let mut sp2 = ShakeSizeParserAdapter::new(&[0x11u8; 16]);
        let mut w2 = CountingWriter::new();
        encode_chunk_stream(
            &mut w2,
            b"padded payload",
            &cipher,
            &mut nonce_gen2,
            &mut sp2,
            true,
            false,
        )
        .expect("encode padded");
        assert_eq!(w2.calls.get(), 2, "1 data chunk + 1 termination");
    }

    /// 判别器（A1 写侧分配预算）：稳态每 chunk 仅 nonce 1 次分配（ChunkNonce trait
    /// 返回 Vec，pub API 面限制）+ frame 首次分配。改前每 chunk 4 次
    /// （sealed + size_field + pad + nonce）。
    #[test]
    fn encode_chunk_stream_alloc_budget() {
        let cipher = make_cipher();
        let mut nonce_gen = make_nonce_gen();
        let mut sp = PlainSizeParser;
        let mut w = CountingWriter::new();

        let payload = vec![9u8; 8110 * 4]; // 4 数据 chunk + 1 终止
        let (allocs, ()) = alloc_probe::measure(|| {
            encode_chunk_stream(&mut w, &payload, &cipher, &mut nonce_gen, &mut sp, false, false)
                .expect("encode");
        });
        // 构成：frame with_capacity 1 次 + nonce 5 次（4 数据 + 1 终止）
        assert_eq!(allocs, 6, "1 frame + 5 nonce; got {allocs}");
    }

    /// 判别器（A1 读侧分配预算）：size_field/ciphertext 复用 + open_in_place 就地，
    /// 消每 chunk 的 plaintext 中间分配。改前每 chunk 3 次（size_field+ciphertext+
    /// plaintext）+ nonce；改后稳态 nonce 1 次/chunk + 缓冲首次分配。
    #[test]
    fn decode_chunk_stream_alloc_budget() {
        // 先正常 encode 出 wire（measure 区间外）
        let cipher_w = make_cipher();
        let mut nonce_gen = make_nonce_gen();
        let mut sp_w = PlainSizeParser;
        let payload = vec![5u8; 8110 * 2 + 300];
        let mut buf = Vec::new();
        encode_chunk_stream(&mut buf, &payload, &cipher_w, &mut nonce_gen, &mut sp_w, false, false)
            .expect("encode");

        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nr = make_nonce_gen();
        let mut sp_r = PlainSizeParser;
        let mut src = &buf[..];
        let (allocs, decoded) = alloc_probe::measure(|| {
            decode_chunk_stream(&mut src, &cipher_r, &mut nr, &mut sp_r, false).expect("decode")
        });
        assert_eq!(decoded.len(), payload.len());
        // 构成（实测锁定）：nonce 4 次（3 数据 + 1 终止）+ size_field/ciphertext
        // 复用缓冲首次各 1 + output Vec 增长 3 次（8110→16220→16520 doubling）
        assert_eq!(allocs, 9, "4 nonce + 2 buffers + 3 output growth; got {allocs}");
    }

    // ===== NF-1 判别器：vmess UDP poll_write 单包构帧分配预算（改前/改后）=====

    /// 判别器（NF-1）：UDP 单包构帧的每包堆分配数。
    ///
    /// 改前（`VmessUdpConn::poll_write`）：每包 `Vec::with_capacity` 新建 frame，
    /// 加上 `encode_single_chunk` 的内部 frame 与 `nonce.next()` 各 1 → 3 alloc/包。
    /// 改后：持久 frame、`next_ref()`、`dispatcher::encode_frame_into` → 0 alloc/包。
    ///
    /// 与 TCP 泵 `write_chunk_frame` 是两条构帧路径（Vec 构帧 / 原地 seal+分段写），
    /// wire 不漂移由 `dispatcher::tests::write_one_chunk_in_place_matches_seal_and_vec_path`
    /// 三路对拍钉住。
    #[test]
    fn udp_single_packet_frame_alloc_budget() {
        const PACKETS: u64 = 8;
        let cipher = make_cipher();
        let payload = [7u8; 1200];

        // 改前形态：每包新建 frame + 分配式构帧
        let run_before = |nonce: &mut ChunkNonceAdapter, sp: &mut PlainSizeParser| {
            let mut frame = Vec::with_capacity(payload.len() + 96);
            encode_single_chunk(&mut frame, &payload, &cipher, nonce, sp, false).expect("encode");
            std::hint::black_box(frame);
        };
        let mut nonce = make_nonce_gen();
        let mut sp = PlainSizeParser;
        run_before(&mut nonce, &mut sp); // 预热：一次性内部缓冲分配落在计数窗外
        let (before, ()) = alloc_probe::measure(|| {
            for _ in 0..PACKETS {
                run_before(&mut nonce, &mut sp);
            }
        });
        assert_eq!(before, PACKETS * 3, "改前 3 alloc/包（frame+内部 frame+nonce）; got {before}");

        // 改后形态：持久 frame + next_ref + 共享构帧
        let mut frame = Vec::with_capacity(payload.len() + 96);
        let mut nonce = ChunkNonceGenerator::new(&[0xAAu8; 16], 12);
        let mut sp = PlainSizeParser;
        let run_after =
            |frame: &mut Vec<u8>, nonce: &mut ChunkNonceGenerator, sp: &mut PlainSizeParser| {
                let n = nonce.next_ref();
                crate::dispatcher::encode_frame_into(frame, &payload, &cipher, n, sp, false)
                    .expect("encode");
            };
        run_after(&mut frame, &mut nonce, &mut sp); // 预热（同上）
        let (after, ()) = alloc_probe::measure(|| {
            for _ in 0..PACKETS {
                run_after(&mut frame, &mut nonce, &mut sp);
            }
        });
        assert_eq!(after, 0, "改后 0 alloc/包（持久缓冲 + next_ref）; got {after}");
    }

    /// 判别器（NF-2）：UDP 单包解码路径每包堆分配数。
    ///
    /// 改前 4 alloc/包（size_field Vec + ciphertext Vec + nonce Vec + `open()`
    /// 返回的 plaintext Vec）；改后 1 alloc/包（仅交付所有权的 packet Vec）——
    /// size field / nonce 走栈，`open_in_place` 就地解密后 truncate 掉 tag/padding
    /// 直接复用该 Vec。
    #[test]
    fn udp_single_packet_decode_alloc_budget() {
        const PACKETS: u64 = 8;
        const PAYLOAD_LEN: usize = 1200;
        let cipher_w = make_cipher();
        let mut nw = make_nonce_gen();
        let mut sp_w = PlainSizeParser;
        let payload = vec![3u8; PAYLOAD_LEN];
        let mut wire = Vec::new();
        for _ in 0..PACKETS {
            encode_single_chunk(&mut wire, &payload, &cipher_w, &mut nw, &mut sp_w, false)
                .expect("encode");
        }

        let cipher_r = Aes128Gcm::new(&[0x42u8; 16]).expect("aes");
        let mut nr = make_nonce_gen();
        let mut sp_r = PlainSizeParser;
        let rt = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
        let mut cursor = std::io::Cursor::new(wire);
        let (allocs, ()) = alloc_probe::measure(|| {
            rt.block_on(async {
                for _ in 0..PACKETS {
                    let pkt = decode_single_chunk_async(
                        &mut cursor,
                        &cipher_r,
                        &mut nr,
                        &mut sp_r,
                        false,
                    )
                    .await
                    .expect("decode")
                    .expect("packet");
                    assert_eq!(pkt.len(), PAYLOAD_LEN);
                    std::hint::black_box(pkt);
                }
            });
        });
        assert_eq!(allocs, PACKETS, "改后 1 alloc/包（仅 packet Vec）; got {allocs}");
    }
}
