//! Chunk-based size encoding and stream I/O.
//!
//! 对应 Go 版本 `common/crypto/chunk.go`，提供分块大小编解码和流式读写。

use xray_buf::{
    buffer::Buffer,
    io::{self, Writer},
    multi::MultiBuffer,
    reader::BufferedReader,
};

use crate::{aead::CryptoError, authenticator::Authenticator};

// ========== ChunkSizeDecoder ==========

/// 分块大小解码器。
///
/// 对应 Go 版本的 `ChunkSizeDecoder` 接口。
pub trait ChunkSizeDecoder: Send + Sync {
    /// 返回编码后的大小字节数。
    fn size_bytes(&self) -> i32;

    /// 从字节解码出大小值。
    fn decode(&self, b: &[u8]) -> Result<u16, CryptoError>;
}

// ========== ChunkSizeEncoder ==========

/// 分块大小编码器。
///
/// 对应 Go 版本的 `ChunkSizeEncoder` 接口。
pub trait ChunkSizeEncoder: Send + Sync {
    /// 返回编码后的大小字节数。
    fn size_bytes(&self) -> i32;

    /// 将大小值编码到字节缓冲区。
    ///
    /// 对应 Go 的 `Encode(size uint16, b []byte) []byte`。
    /// 将编码结果写入 `b` 的前 `size_bytes()` 字节。
    ///
    /// 失败（如 AEAD size 字段 seal 出错）必须回 `Err` 且**不**在 `b` 里留下
    /// 半张 size 头——调用方据此丢弃整帧，而不是把零/陈旧字节当合法头发出
    /// （GH #578）。
    fn encode(&self, size: u16, b: &mut [u8]) -> Result<(), CryptoError>;
}

// ========== PaddingLengthGenerator ==========

/// 填充长度生成器。
///
/// 对应 Go 版本的 `PaddingLengthGenerator` 接口。
pub trait PaddingLengthGenerator: Send + Sync {
    /// 返回最大填充长度。
    fn max_padding_len(&self) -> u16;

    /// 返回下一个填充长度。
    fn next_padding_len(&self) -> u16;
}

// ========== PlainChunkSizeParser ==========

/// 明文分块大小解析器（2字节大端序）。
///
/// 对应 Go 版本的 `PlainChunkSizeParser`。
/// 零大小结构体，与 Go 的 `struct{}` 一致。
pub struct PlainChunkSizeParser;

impl ChunkSizeDecoder for PlainChunkSizeParser {
    fn size_bytes(&self) -> i32 {
        2
    }

    fn decode(&self, b: &[u8]) -> Result<u16, CryptoError> {
        if b.len() < 2 {
            return Err(CryptoError::EncryptionError("insufficient bytes for chunk size".into()));
        }
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
}

impl ChunkSizeEncoder for PlainChunkSizeParser {
    fn size_bytes(&self) -> i32 {
        2
    }

    fn encode(&self, size: u16, b: &mut [u8]) -> Result<(), CryptoError> {
        let bytes = size.to_be_bytes();
        b[0] = bytes[0];
        b[1] = bytes[1];
        Ok(())
    }
}

// ========== AEADChunkSizeParser ==========

/// AEAD 加密的分块大小解析器。
///
/// 对应 Go 版本的 `AEADChunkSizeParser`。
/// 将大小值用 AEAD 加密后传输。
/// 使用 `Box<dyn Authenticator>` 支持动态分发。
pub struct AEADChunkSizeParser {
    auth: Box<dyn Authenticator>,
}

impl AEADChunkSizeParser {
    /// 创建新的 AEAD 分块大小解析器。
    pub fn new(auth: Box<dyn Authenticator>) -> Self {
        Self { auth }
    }
}

impl ChunkSizeDecoder for AEADChunkSizeParser {
    fn size_bytes(&self) -> i32 {
        2 + self.auth.overhead() as i32
    }

    fn decode(&self, b: &[u8]) -> Result<u16, CryptoError> {
        let decrypted = self.auth.open(&mut [], b)?;
        if decrypted.len() < 2 {
            return Err(CryptoError::EncryptionError("decrypted chunk size too short".into()));
        }
        let plain = u16::from_be_bytes([decrypted[0], decrypted[1]]);
        // wire 契约（Go `AEADChunkSizeParser.Decode` = uint16 回绕）：size 字段存
        // `payload − overhead`，读侧按 uint16 模加还原 payload。映射是 u16 上的
        // 加减常量双射 ⇒ payload 0..=65535 全部合法（0..15 与 65520..65535 编码后
        // 落在 plain 0xFFF0..=0xFFFF；payload 0 = terminator (终止帧)）。这里用 wrapping_add
        // 显式复刻 Go 的模语义，debug/release 同结果（普通加法在 debug 会 panic）。
        // 拒绝越界会把 Go 的 0..15 字节小帧和终止帧判成畸形 ⇒ 流 desync，故不 reject。
        let total = plain.wrapping_add(self.auth.overhead() as u16);
        Ok(total)
    }
}

impl ChunkSizeEncoder for AEADChunkSizeParser {
    fn size_bytes(&self) -> i32 {
        2 + self.auth.overhead() as i32
    }

    fn encode(&self, size: u16, b: &mut [u8]) -> Result<(), CryptoError> {
        // Go `/common/crypto/chunk.go` 是 `size - uint16(overhead)`：写侧传裸载荷
        // 长度（`ChunkStreamWriter` 传 slice.Len()），0..15 字节小帧与终止帧的
        // size < overhead，Go 回绕成 0xFFF0..=0xFFFF 再封。这里用 wrapping_sub
        // 逐字节复刻（不是 debug panic），读侧 wrapping_add 是同一双射的逆。
        let plain_size = size.wrapping_sub(self.auth.overhead() as u16);
        let bytes = plain_size.to_be_bytes();
        // Go 在这里是 `common.Must(err)`。本仓改为上抛原错误：静默留零会让
        // size 字段变成终止符（整条流静默截断），panic 则会带走 async 泵线程
        // （GH #578 / GH #737 G6：seal 失败 = 本帧终止，不得发出半帧）。
        // 注意 seal 失败可能已消费 nonce（生成器前进）⇒ 本帧不可重试，调用方
        // 只能关连接，不能拿同一 nonce 换明文重封。
        let sealed = self.auth.seal(&mut [], &bytes)?;
        let sb = ChunkSizeEncoder::size_bytes(self) as usize;
        if sealed.len() != sb {
            return Err(CryptoError::EncryptionError(format!(
                "sealed chunk size field is {} bytes, expected {sb}",
                sealed.len()
            )));
        }
        b[..sb].copy_from_slice(&sealed);
        Ok(())
    }
}

// ========== ChunkStreamReader ==========

pub struct ChunkStreamReader<'a> {
    size_decoder: Box<dyn ChunkSizeDecoder>,
    reader: &'a mut BufferedReader,
    size_buffer: Vec<u8>,
    left_over_size: i32,
    max_num_chunk: u32,
    num_chunk: u32,
}

impl<'a> ChunkStreamReader<'a> {
    pub fn new(size_decoder: Box<dyn ChunkSizeDecoder>, reader: &'a mut BufferedReader) -> Self {
        Self::with_chunk_count(size_decoder, reader, 0)
    }

    pub fn with_chunk_count(
        size_decoder: Box<dyn ChunkSizeDecoder>,
        reader: &'a mut BufferedReader,
        max_num_chunk: u32,
    ) -> Self {
        let sb = size_decoder.size_bytes() as usize;
        Self {
            size_decoder,
            reader,
            size_buffer: vec![0u8; sb],
            left_over_size: 0,
            max_num_chunk,
            num_chunk: 0,
        }
    }

    /// 读满 size 字段并解码（对齐 Go `io.ReadFull` + `Decode`）。
    ///
    /// 边界处 0 字节 = 干净 EOF；帧内截断 = `ReadError`；底层读错误原样上抛
    /// （保留 `ErrorKind`/source）；认证失败/越界尺寸 = `ReadError`。
    /// **不得**折成 EOF——否则被篡改的尺寸头会伪装成正常流结束（静默截断）。
    async fn read_size(&mut self) -> io::Result<u16> {
        let want = self.size_buffer.len();
        let mut read = 0;
        while read < want {
            let n = self.reader.read(&mut self.size_buffer[read..]).await?;
            if n == 0 {
                return Err(if read == 0 {
                    io::Error::Eof
                } else {
                    io::Error::ReadError(format!("truncated chunk size field: {read}/{want} bytes"))
                });
            }
            read += n;
        }
        self.size_decoder
            .decode(&self.size_buffer)
            .map_err(|e| io::Error::ReadError(format!("chunk size field decode failed: {e}")))
    }

    pub async fn read_multi_buffer(&mut self) -> io::Result<MultiBuffer> {
        let mut size = self.left_over_size;
        if size == 0 {
            self.num_chunk += 1;
            if self.max_num_chunk > 0 && self.num_chunk > self.max_num_chunk {
                return Err(io::Error::Eof);
            }
            let next_size = self.read_size().await?;
            if next_size == 0 {
                return Err(io::Error::Eof);
            }
            size = next_size as i32;
        }
        self.left_over_size = size;

        let mb = self.reader.read_at_most(size as usize).await?;
        if !mb.is_empty() {
            self.left_over_size -= mb.len() as i32;
            return Ok(mb);
        }
        Err(io::Error::Eof)
    }
}

/// chunk size 字段上限：Plain = 2B；AEAD = 2B + 16B tag。
const MAX_SIZE_FIELD: usize = 18;

// ========== ChunkStreamWriter ==========

pub struct ChunkStreamWriter<'a> {
    size_encoder: Box<dyn ChunkSizeEncoder>,
    writer: &'a mut dyn Writer,
    /// 已向底层写出（可能只有半个）帧后写失败 ⇒ 不能再续写：新帧接在坏帧
    /// 后面会让对端按坏 size 头读、整条流错位。失败保持可见（GH #578）。
    terminal: bool,
}

impl<'a> ChunkStreamWriter<'a> {
    pub fn new(size_encoder: Box<dyn ChunkSizeEncoder>, writer: &'a mut dyn Writer) -> Self {
        Self { size_encoder, writer, terminal: false }
    }

    pub async fn write_multi_buffer(&mut self, mb: MultiBuffer) -> io::Result<()> {
        if self.terminal {
            return Err(io::Error::WriteError(
                "chunk stream writer is terminal: a previous write failed mid-frame".into(),
            ));
        }
        const SLICE_SIZE: usize = 8192;
        let mb_len = mb.len();
        let mut mb2_write = MultiBuffer::with_capacity(mb_len / 8192 + mb_len / SLICE_SIZE + 2);
        let mut remaining = mb;

        loop {
            let slice = remaining.split_size(SLICE_SIZE);
            let mut size_buf = Buffer::new();
            let sb = self.size_encoder.size_bytes() as usize;
            if sb > MAX_SIZE_FIELD {
                return Err(io::Error::WriteError(format!(
                    "chunk size field {sb} exceeds MAX_SIZE_FIELD {MAX_SIZE_FIELD}"
                )));
            }
            // size 字段先编码进栈上数组再整段落盘：≤ 18B（2B size + 16B AEAD tag），
            // 免去为未初始化尾部造 `&mut [u8]`（可写区视图已是 `MaybeUninit` 形态）。
            let mut head = [0u8; MAX_SIZE_FIELD];
            // 单片 ≤ SLICE_SIZE(8192) ⇒ 恒在 u16 域内；显式转换把上界写进代码，
            // 而不是靠 `as` 静默截断（截断会让 wire 尺寸与实际载荷不一致）。
            let chunk_len = u16::try_from(slice.len()).map_err(|_| {
                io::Error::WriteError(format!("chunk slice {} exceeds u16 size field", slice.len()))
            })?;
            // 编码失败 = 本帧终止：此刻还没有任何字节交给底层 writer（整批最后
            // 一次性写），直接回错即可，不会漏出半帧或零 size 头。
            self.size_encoder.encode(chunk_len, &mut head[..sb]).map_err(|e| {
                io::Error::WriteError(format!("chunk size field encode failed: {e}"))
            })?;
            size_buf.write_from(&head[..sb]);
            mb2_write.push(size_buf);
            for buf in slice.into_buffers() {
                mb2_write.push(buf);
            }
            // 空 MultiBuffer 也走一轮：size=0 即终止帧（Go `WriteMultiBuffer` 同）。
            if remaining.is_empty() {
                break;
            }
        }

        let res = self.writer.write_multi_buffer(mb2_write).await;
        if res.is_err() {
            self.terminal = true;
        }
        res
    }
}

// ========== NoPadding ==========

pub struct NoPadding;

impl PaddingLengthGenerator for NoPadding {
    fn max_padding_len(&self) -> u16 {
        0
    }

    fn next_padding_len(&self) -> u16 {
        0
    }
}

// ========== ShufflePadding ==========

pub struct ShufflePadding {
    max_padding_len: u16,
}

impl ShufflePadding {
    pub fn new(max_padding_len: u16) -> Self {
        Self { max_padding_len }
    }
}

impl PaddingLengthGenerator for ShufflePadding {
    fn max_padding_len(&self) -> u16 {
        self.max_padding_len
    }

    fn next_padding_len(&self) -> u16 {
        if self.max_padding_len == 0 {
            return 0;
        }
        crate::rand_between(0, self.max_padding_len as i64) as u16
    }
}
#[cfg(test)]
mod tests {
    use std::{future::Future, pin::Pin};

    use super::*;
    use crate::{
        aead::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305Aead},
        authenticator::{AEADAuthenticator, generate_aead_nonce_with_size, generate_static_bytes},
    };

    #[test]
    fn test_plain_chunk_size_parser_size_bytes() {
        let parser = PlainChunkSizeParser;
        assert_eq!(ChunkSizeEncoder::size_bytes(&parser), 2);
        assert_eq!(ChunkSizeDecoder::size_bytes(&parser), 2);
    }

    #[test]
    fn test_plain_chunk_size_encode_decode() {
        let parser = PlainChunkSizeParser;
        let mut buf = [0u8; 2];
        parser.encode(0x1234, &mut buf).expect("plain encode");
        assert_eq!(buf, [0x12, 0x34]);
        let decoded = parser.decode(&buf).unwrap();
        assert_eq!(decoded, 0x1234);
    }

    #[test]
    fn test_plain_chunk_size_decode_insufficient() {
        let parser = PlainChunkSizeParser;
        assert!(parser.decode(&[0x12]).is_err());
    }

    #[test]
    fn test_plain_chunk_size_roundtrip() {
        let parser = PlainChunkSizeParser;
        for size in [0u16, 1, 100, 8192, 65535] {
            let mut buf = [0u8; 2];
            parser.encode(size, &mut buf).expect("plain encode");
            assert_eq!(parser.decode(&buf).unwrap(), size);
        }
    }

    fn make_aead_parser() -> AEADChunkSizeParser {
        let cipher = Aes128Gcm::new(&[0u8; 16]).unwrap();
        let auth: Box<dyn Authenticator> =
            Box::new(AEADAuthenticator::new(cipher, generate_static_bytes(vec![0u8; 12]), None));
        AEADChunkSizeParser::new(auth)
    }

    fn make_aead_parser_pair() -> (AEADChunkSizeParser, AEADChunkSizeParser) {
        let c1 = Aes128Gcm::new(&[0u8; 16]).unwrap();
        let a1: Box<dyn Authenticator> =
            Box::new(AEADAuthenticator::new(c1, generate_static_bytes(vec![0u8; 12]), None));
        let c2 = Aes128Gcm::new(&[0u8; 16]).unwrap();
        let a2: Box<dyn Authenticator> =
            Box::new(AEADAuthenticator::new(c2, generate_static_bytes(vec![0u8; 12]), None));
        (AEADChunkSizeParser::new(a1), AEADChunkSizeParser::new(a2))
    }

    #[test]
    fn test_aead_chunk_size_parser_size_bytes() {
        let parser = make_aead_parser();
        assert_eq!(ChunkSizeEncoder::size_bytes(&parser), 18);
        assert_eq!(ChunkSizeDecoder::size_bytes(&parser), 18);
    }

    #[test]
    fn test_aead_chunk_size_encode_decode_roundtrip() {
        let (encoder, decoder) = make_aead_parser_pair();
        let sb = ChunkSizeEncoder::size_bytes(&encoder) as usize;
        let size: u16 = 100 + 16;
        let mut buf = vec![0u8; sb];
        encoder.encode(size, &mut buf).expect("aead encode");
        let decoded = decoder.decode(&buf).unwrap();
        assert_eq!(decoded, size);
    }

    #[test]
    fn test_aead_chunk_size_encode_decode_multiple() {
        let c1 = Aes128Gcm::new(&[0u8; 16]).unwrap();
        let a1: Box<dyn Authenticator> =
            Box::new(AEADAuthenticator::new(c1, generate_aead_nonce_with_size(12), None));
        let encoder = AEADChunkSizeParser::new(a1);
        let c2 = Aes128Gcm::new(&[0u8; 16]).unwrap();
        let a2: Box<dyn Authenticator> =
            Box::new(AEADAuthenticator::new(c2, generate_aead_nonce_with_size(12), None));
        let decoder = AEADChunkSizeParser::new(a2);
        let sb = ChunkSizeEncoder::size_bytes(&encoder) as usize;
        for payload in [0u16, 1, 100, 8192] {
            let size = payload + 16;
            let mut buf = vec![0u8; sb];
            encoder.encode(size, &mut buf).expect("aead encode");
            let decoded = decoder.decode(&buf).unwrap();
            assert_eq!(decoded, size);
        }
    }

    #[test]
    fn test_aead_chunk_size_decode_garbage() {
        let decoder = make_aead_parser();
        let garbage = vec![0xFFu8; 18];
        assert!(decoder.decode(&garbage).is_err());
    }

    #[test]
    fn test_no_padding() {
        let p = NoPadding;
        assert_eq!(p.max_padding_len(), 0);
        assert_eq!(p.next_padding_len(), 0);
    }

    #[test]
    fn test_shuffle_padding_zero() {
        let p = ShufflePadding::new(0);
        assert_eq!(p.max_padding_len(), 0);
        assert_eq!(p.next_padding_len(), 0);
    }

    #[test]
    fn test_shuffle_padding_in_range() {
        let p = ShufflePadding::new(255);
        assert_eq!(p.max_padding_len(), 255);
        for _ in 0..100 {
            let len = p.next_padding_len();
            assert!(len <= 255);
        }
    }

    // ===== Go 基线 KAT（bd 398mr / GH #668）=====
    //
    // 下列字节由 pinned 基准 XTLS/Xray-core@676eaf66 的 `common/crypto` 生成：
    // - size 字段：`AEADChunkSizeParser` + AES-128-GCM 零 key + 静态 12B 零 nonce
    //   （`GenerateStaticBytes`，封出确定），与 `make_aead_parser()` 逐字对应；
    // - 流帧：Go `NewChunkStreamWriter`/`NewChunkStreamReader` + `PlainChunkSizeParser`，
    //   payload(n) = byte(i)。
    // Rust 侧产出必须与这些字节/摘要逐一相等（Go 写 → Rust 读 与 Rust 写 → Go 读）。

    fn hex_bytes(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "odd hex length: {s}");
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn payload(n: usize) -> Vec<u8> {
        (0..n).map(|i| i as u8).collect()
    }

    /// 收集写入字节的 Writer（同 `auth_writer::tests::VecWriter`）。
    struct VecWriter {
        data: Vec<u8>,
    }

    impl Writer for VecWriter {
        fn write_multi_buffer(
            &mut self,
            mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
            Box::pin(async move {
                for buf in mb.into_buffers() {
                    self.data.extend_from_slice(buf.bytes());
                }
                Ok(())
            })
        }
    }

    /// Go `dumpStream` 同款：写 payload 一次、再写空 MultiBuffer（终止帧）。
    async fn write_plain_stream(mb: MultiBuffer) -> Vec<u8> {
        let mut out = VecWriter { data: Vec::new() };
        let mut writer = ChunkStreamWriter::new(Box::new(PlainChunkSizeParser), &mut out);
        writer.write_multi_buffer(mb).await.unwrap();
        writer.write_multi_buffer(MultiBuffer::new()).await.unwrap();
        out.data
    }

    fn parse_size_fields(raw: &[u8]) -> Vec<u16> {
        let mut sizes = Vec::new();
        let mut i = 0;
        while i + 2 <= raw.len() {
            let size = u16::from_be_bytes([raw[i], raw[i + 1]]);
            sizes.push(size);
            i += 2 + usize::from(size);
        }
        assert_eq!(i, raw.len(), "size fields must tile the stream exactly");
        sizes
    }

    #[tokio::test]
    async fn chunk_stream_boundary_frames_match_go() {
        // (payload len, 总字节数, size 序列, 整个流的 sha256) —— 全部取自 Go 基准。
        let vectors: &[(usize, usize, &[u16], &str)] = &[
            (0, 4, &[0, 0], "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"),
            (1, 5, &[1, 0], "86f9649499b0080656c014aa244f654864bad4145c8513e9c8409f437d4a2b3b"),
            (15, 19, &[15, 0], "ccf597da107c7b0a4b8c2d66e907e4844c36f1b02b78e109e7cb82577dd6d8a5"),
            (16, 20, &[16, 0], "7b92548dca052dff73c1205746fb645fff05f875ed9bf229993665aab969eb82"),
            (17, 21, &[17, 0], "ed4fe21461e4b2c7c156237c1dd677b407b5d23dc743b9d35e9e66e94a287562"),
            (
                8191,
                8195,
                &[8191, 0],
                "d87a5db0a0522b32633615b106d283e968cc3e07139d80dd31e7814c681f503f",
            ),
            (
                8192,
                8196,
                &[8192, 0],
                "cd90110d5e133315054d50236bdf68de9cae2c30c019738ff8e6b7b055d5d99a",
            ),
            (
                8193,
                8199,
                &[8192, 1, 0],
                "7099492502d74ea198ae8e4eae01c48ae3c22964c8491cfbaad35a6622e473ee",
            ),
            (
                65519,
                65537,
                &[8192, 8192, 8192, 8192, 8192, 8192, 8192, 8175, 0],
                "3ab5eaa1c062711ba8712d4e58a1683854abe636040869f78359ba71d4862c65",
            ),
            (
                65520,
                65538,
                &[8192, 8192, 8192, 8192, 8192, 8192, 8192, 8176, 0],
                "ce7263d243dc80848cc7d93eddc5e6f2eea4fc807452b3320fbea6e959e4576b",
            ),
            (
                65535,
                65553,
                &[8192, 8192, 8192, 8192, 8192, 8192, 8192, 8191, 0],
                "8cd472f4b4e0ea5a0092bcd81ea5535255e13fb47cf4c57682c6742a5831cdb3",
            ),
        ];

        for &(n, want_total, want_sizes, want_sha256) in vectors {
            let raw =
                write_plain_stream(MultiBuffer::from_buffer(Buffer::from_vec(payload(n)))).await;
            assert_eq!(raw.len(), want_total, "n={n} stream length");
            assert_eq!(parse_size_fields(&raw).as_slice(), want_sizes, "n={n} size sequence");
            let sum = ring::digest::digest(&ring::digest::SHA256, &raw);
            assert_eq!(to_hex(sum.as_ref()), want_sha256, "n={n} stream sha256");

            // 反向：Rust reader 还原同一份（Go 写 / Rust 读）。
            let (pipe_r, mut pipe_w) = xray_buf::pipe::new();
            pipe_w
                .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(raw)))
                .await
                .unwrap();
            pipe_w.shutdown();
            let mut br = BufferedReader::new(Box::new(pipe_r));
            let mut reader = ChunkStreamReader::new(Box::new(PlainChunkSizeParser), &mut br);
            let mut got = Vec::new();
            loop {
                match reader.read_multi_buffer().await {
                    Ok(mb) => got.extend_from_slice(&mb.to_vec()),
                    Err(io::Error::Eof) => break,
                    Err(e) => panic!("n={n} read failed: {e}"),
                }
            }
            assert_eq!(got, payload(n), "n={n} payload roundtrip");
        }
    }

    #[tokio::test]
    async fn chunk_stream_matches_go_fixture_bytes() {
        // Go chunk_test.go 的 13 字节 fixture：写 "abcd"、"efg"、空 MB（终止帧）。
        let mut out = VecWriter { data: Vec::new() };
        {
            let mut writer = ChunkStreamWriter::new(Box::new(PlainChunkSizeParser), &mut out);
            for part in [&b"abcd"[..], &b"efg"[..], &b""[..]] {
                writer
                    .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(part.to_vec())))
                    .await
                    .unwrap();
            }
        }
        assert_eq!(to_hex(&out.data), "00046162636400036566670000");

        // Go 生成的那份字节由 Rust reader 逐字节还原。
        let (pipe_r, mut pipe_w) = xray_buf::pipe::new();
        pipe_w
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(hex_bytes(
                "00046162636400036566670000",
            ))))
            .await
            .unwrap();
        pipe_w.shutdown();
        let mut br = BufferedReader::new(Box::new(pipe_r));
        let mut reader = ChunkStreamReader::new(Box::new(PlainChunkSizeParser), &mut br);
        let first = reader.read_multi_buffer().await.unwrap().to_vec();
        let second = reader.read_multi_buffer().await.unwrap().to_vec();
        assert_eq!((first.as_slice(), second.as_slice()), (&b"abcd"[..], &b"efg"[..]));
        assert!(matches!(reader.read_multi_buffer().await, Err(io::Error::Eof)));
    }

    #[test]
    fn aead_size_field_matches_go_kat() {
        // (size, Go `Encode` 产出的 18B wire)。size = 终止帧(16) / 1B 载荷(17) /
        // 2B(18) / SLICE_SIZE / SLICE_SIZE+overhead / u16::MAX。
        let vectors: [(u16, &str); 6] = [
            (16, "038893dcdd26f79ec1dd9bff57204d9b33f5"),
            (17, "0389ab6d23f5d7a9a8be89f2bd2b77d3bf4c"),
            (18, "038ae2bf2080b7f0131bbfe48336390a2a87"),
            (8192, "1c781f9fa5caada8920def75ea76216e6975"),
            (8208, "2388ca06b9201ab2a39c26be30695c0c17e6"),
            (65535, "fc67f31d7a48cc247ec91323b85284bc9c79"),
        ];
        let parser = make_aead_parser();
        let sb = ChunkSizeEncoder::size_bytes(&parser) as usize;
        assert_eq!(sb, MAX_SIZE_FIELD);
        for (size, wire_hex) in vectors {
            let wire = hex_bytes(wire_hex);
            let mut buf = vec![0u8; sb];
            ChunkSizeEncoder::encode(&parser, size, &mut buf).expect("aead encode");
            assert_eq!(to_hex(&buf), wire_hex, "encode(size={size})");
            assert_eq!(
                ChunkSizeDecoder::decode(&parser, &wire).unwrap(),
                size,
                "decode(size={size})"
            );
        }
    }

    #[test]
    fn aead_size_field_wrapped_payloads_match_go_kat() {
        // Go 基准（`AEADChunkSizeParser` + AES-128-GCM 零 key/静态零 nonce，同
        // `make_aead_parser`）逐字节生成的 wire：payload 0..=15 < overhead ⇒ 写侧
        // uint16 回绕成 0xFFF0..=0xFFFF，读侧同域回绕还原；payload 0 = 终止帧。
        // 拒绝这些值会把 Go 的小帧/终止帧判成畸形（GH #668 修正）。
        let parser = make_aead_parser();
        let sb = ChunkSizeEncoder::size_bytes(&parser) as usize;
        let vectors: [(u16, &str); 17] = [
            (0, "fc78509899da2e6dbdc9ddb3de89558b950d"),
            (1, "fc79682967090e5ad4aacfbe34826fc319b4"),
            (2, "fc7a21fb647c6e036f0ff9a80a9f211a8c7f"),
            (3, "fc7b194a9aaf4e34066ceba5e0941b5200c6"),
            (4, "fc7cb25f6296aeb01845958476a5bca9a7e9"),
            (5, "fc7d8aee9c458e87712687899cae86e12b50"),
            (6, "fc7ec33c9f30eedeca83b19fa2b3c838be9b"),
            (7, "fc7ffb8d61e3cee9a3e0a39248b8f2703222"),
            (8, "fc7057176f432fd6f6d14ddc8ed087cff0c4"),
            (9, "fc716fa691900fe19fb25fd164dbbd877c7d"),
            (10, "fc72267492e56fb8241769c75ac6f35ee9b6"),
            (11, "fc731ec56c364f8f4d747bcab0cdc916650f"),
            (12, "fc74b5d0940faf0b535d05eb26fc6eedc220"),
            (13, "fc758d616adc8f3c3a3e17e6ccf754a54e99"),
            (14, "fc76c4b369a9ef65819b21f0f2ea1a7cdb52"),
            (15, "fc77fc02977acf52e8f833fd18e1203457eb"),
            (65519, "fc57e23d4d1ec9bfc49a724059866925c0cf"),
        ];
        for (size, wire_hex) in vectors {
            let wire = hex_bytes(wire_hex);
            let mut buf = vec![0u8; sb];
            ChunkSizeEncoder::encode(&parser, size, &mut buf).expect("aead encode");
            assert_eq!(to_hex(&buf), wire_hex, "encode(size={size})");
            assert_eq!(
                ChunkSizeDecoder::decode(&parser, &wire).unwrap(),
                size,
                "decode(size={size})"
            );
        }
    }

    /// 空 MultiBuffer 写一轮 size=0 终止帧（Go `WriteMultiBuffer` 同）；AEAD 写侧
    /// 回绕封 0xFFF0，Rust 读侧回绕还原 0 → 干净 EOF（debug/release 一致，GH #668）。
    #[tokio::test]
    async fn aead_empty_stream_writes_terminal_frame_and_reads_as_eof() {
        let (encoder, decoder) = make_aead_parser_pair();
        let mut out = VecWriter { data: Vec::new() };
        ChunkStreamWriter::new(Box::new(encoder), &mut out)
            .write_multi_buffer(MultiBuffer::new())
            .await
            .unwrap();
        assert_eq!(to_hex(&out.data), "fc78509899da2e6dbdc9ddb3de89558b950d");

        let (pipe_r, mut pipe_w) = xray_buf::pipe::new();
        pipe_w
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(out.data)))
            .await
            .unwrap();
        pipe_w.shutdown();
        let mut br = BufferedReader::new(Box::new(pipe_r));
        let mut reader = ChunkStreamReader::new(Box::new(decoder), &mut br);
        assert!(matches!(reader.read_multi_buffer().await, Err(io::Error::Eof)));
    }

    #[test]
    fn aead_size_field_bytes_within_max_size_field() {
        // MAX_SIZE_FIELD(18) = 2B size + 16B AEAD tag；reader/writer 的栈上 size
        // 缓冲按此常量分配，所有后端都必须落在界内。
        let aes256: Box<dyn Authenticator> = Box::new(AEADAuthenticator::new(
            Aes256Gcm::new(&[0u8; 32]).unwrap(),
            generate_static_bytes(vec![0u8; 12]),
            None,
        ));
        let chacha: Box<dyn Authenticator> = Box::new(AEADAuthenticator::new(
            ChaCha20Poly1305Aead::new(&[0u8; 32]).unwrap(),
            generate_static_bytes(vec![0u8; 12]),
            None,
        ));
        for parser in [AEADChunkSizeParser::new(aes256), AEADChunkSizeParser::new(chacha)] {
            assert_eq!(ChunkSizeEncoder::size_bytes(&parser), MAX_SIZE_FIELD as i32);
            assert_eq!(ChunkSizeDecoder::size_bytes(&parser), MAX_SIZE_FIELD as i32);
        }
    }

    #[tokio::test]
    async fn chunk_stream_reader_rejects_tampered_authenticated_size() {
        // 翻 size 字段 tag 的 1 bit：必须报错，不能伪装成干净 EOF，也不能 panic。
        let mut wire = hex_bytes("038893dcdd26f79ec1dd9bff57204d9b33f5");
        wire[17] ^= 0x01;
        let (pipe_r, mut pipe_w) = xray_buf::pipe::new();
        pipe_w.write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(wire))).await.unwrap();
        pipe_w.shutdown();
        let mut br = BufferedReader::new(Box::new(pipe_r));
        let mut reader = ChunkStreamReader::new(Box::new(make_aead_parser()), &mut br);
        let err = reader.read_multi_buffer().await.unwrap_err();
        assert!(
            !matches!(err, io::Error::Eof),
            "tampered size field must not look like a clean EOF: {err}"
        );
    }

    #[tokio::test]
    async fn chunk_stream_reader_bounded_on_declared_oversize() {
        // 声明 65535 字节但只给 10 字节：读到 10 字节后确定 EOF，不 panic、不按
        // 声明值预分配（size 域为 u16 ⇒ 上限 64KiB，读侧按需流式读）。
        let mut raw = 0xFFFFu16.to_be_bytes().to_vec();
        raw.extend_from_slice(&payload(10));
        let (pipe_r, mut pipe_w) = xray_buf::pipe::new();
        pipe_w.write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(raw))).await.unwrap();
        pipe_w.shutdown();
        let mut br = BufferedReader::new(Box::new(pipe_r));
        let mut reader = ChunkStreamReader::new(Box::new(PlainChunkSizeParser), &mut br);
        assert_eq!(reader.read_multi_buffer().await.unwrap().len(), 10);
        assert!(matches!(reader.read_multi_buffer().await, Err(io::Error::Eof)));
    }

    // ===== GH #578：size 字段 seal 失败必须可见，且不得发出半帧 =====

    /// seal 恒失败的 authenticator（模拟后端/nonce 契约错）。
    struct FailingSealAuth;

    impl Authenticator for FailingSealAuth {
        fn nonce_size(&self) -> usize {
            12
        }

        fn overhead(&self) -> usize {
            16
        }

        fn open(&self, _dst: &mut [u8], _ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
            Err(CryptoError::AuthenticationFailed)
        }

        fn seal(&self, _dst: &mut [u8], _plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
            Err(CryptoError::EncryptionError("injected seal failure".into()))
        }
    }

    /// seal 失败：encode 回原始错误，输出缓冲逐字节不变（不留零头）。
    #[test]
    fn aead_size_field_propagates_seal_failure_without_touching_output() {
        let parser = AEADChunkSizeParser::new(Box::new(FailingSealAuth));
        let mut buf = [0xAAu8; MAX_SIZE_FIELD];
        let err = parser.encode(16, &mut buf).expect_err("seal failure must surface");
        assert_eq!(err, CryptoError::EncryptionError("injected seal failure".into()));
        assert_eq!(buf, [0xAAu8; MAX_SIZE_FIELD], "failed encode must not write a header");
    }

    /// nonce 长度与 cipher 不符：encode 回 InvalidNonceLength（不是 panic/零头）。
    #[test]
    fn aead_size_field_wrong_nonce_length_fails_visibly() {
        let cipher = Aes128Gcm::new(&[0u8; 16]).unwrap();
        let auth = AEADAuthenticator::new(cipher, generate_static_bytes(vec![0u8; 8]), None);
        let parser = AEADChunkSizeParser::new(Box::new(auth));
        let mut buf = [0xAAu8; MAX_SIZE_FIELD];
        let err = parser.encode(16, &mut buf).expect_err("short nonce must fail");
        assert_eq!(err, CryptoError::InvalidNonceLength { expected: 12, actual: 8 });
        assert_eq!(buf, [0xAAu8; MAX_SIZE_FIELD]);
    }

    /// writer：size 头 seal 失败 ⇒ 回 Err，底层 writer 一个字节都没收到。
    #[tokio::test]
    async fn chunk_writer_seal_failure_emits_no_frame() {
        let parser = AEADChunkSizeParser::new(Box::new(FailingSealAuth));
        let mut out = VecWriter { data: Vec::new() };
        let mut writer = ChunkStreamWriter::new(Box::new(parser), &mut out);
        let err = writer
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(vec![1, 2, 3])))
            .await
            .expect_err("seal failure must fail the write");
        assert!(matches!(err, io::Error::WriteError(_)), "got: {err}");
        assert!(out.data.is_empty(), "no header/payload bytes may escape: {:?}", out.data);
    }

    /// writer：底层写失败后必须进入终态——不把后续帧接在坏帧后面。
    #[tokio::test]
    async fn chunk_writer_terminal_after_underlying_write_failure() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        struct FailingWriter {
            calls: Arc<AtomicUsize>,
        }

        impl Writer for FailingWriter {
            fn write_multi_buffer(
                &mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Err(io::Error::WriteError("injected write failure".into())) })
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let mut sink = FailingWriter { calls: Arc::clone(&calls) };
        let mut writer = ChunkStreamWriter::new(Box::new(PlainChunkSizeParser), &mut sink);
        assert!(
            writer
                .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(vec![1, 2, 3])))
                .await
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let err = writer.write_multi_buffer(MultiBuffer::new()).await.expect_err("terminal");
        assert!(format!("{err}").contains("terminal"), "got: {err}");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "terminal writer must not touch the sink");
    }
}
