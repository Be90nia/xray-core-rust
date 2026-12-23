//! Minecraft compression framing（对应 Go `xmc/compression.go`）。
//!
//! Login 的 Set Compression 包协商后，帧格式变为
//! `Packet Length (VarInt) + Data Length (VarInt) + body/zlib`：
//! - `Data Length = 0`：body 原样（即使超过协商 threshold，vanilla 也接受）；
//! - `Data Length > 0`：body 是 zlib 压缩流，解压后长度必须等于 `Data Length`。
//!
//! 读侧 [`CompressionReader`] 把该格式还原成普通帧（`VarInt body 长度 + body`），
//! 因此 `read_packet_async`、padding 调度与数据面读循环无需感知压缩层。写侧
//! [`CompressionWriter`] / [`compress_plain_frames`] 永不压缩（Go a32023be 终态）：
//! padding 依赖 wire 体积，代理字节本身已压缩或加密；vanilla 对 `Data Length = 0`
//! 的任意长度 body 都接受。

use std::{
    io::{self, Read},
    pin::Pin,
    task::{Context, Poll},
};

use flate2::read::ZlibDecoder;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::protocol;

/// Packet Length 是 VarInt，单帧上限 2^21-1 字节（Go `maxCompressedFrameLength`）。
const MAX_COMPRESSED_FRAME_LENGTH: i32 = (1 << 21) - 1;
/// vanilla 对服务端收到的未压缩包体上限 2^23 字节（Go `maxUncompressedFrameBody`）。
const MAX_UNCOMPRESSED_FRAME_BODY: i32 = 1 << 23;

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Go `varintSize`：按 uint32 位移，负值（补码 5 字节）也有确定结果。
fn varint_size(value: i32) -> usize {
    let mut uint = value as u32;
    let mut size = 0;
    loop {
        size += 1;
        uint >>= 7;
        if uint == 0 {
            return size;
        }
    }
}

/// 逐字节累加 Minecraft VarInt（对齐 Go `readVarintWithLength`：int32 5 字节上限、
/// 第 5 字节高 4 位必须为 0、拒绝非规范编码）。
#[derive(Default)]
struct VarintAccum {
    value: i32,
    index: usize,
}

impl VarintAccum {
    fn push(&mut self, byte: u8) -> io::Result<Option<i32>> {
        let index = self.index;
        if index == 4 && byte & 0xf0 != 0 {
            return Err(io_err("read varint: too large"));
        }
        self.value |= i32::from(byte & 0x7f) << (7 * index);
        self.index += 1;
        if byte & 0x80 == 0 {
            let parsed = self.value;
            if self.index != varint_size(parsed) {
                return Err(io_err("read varint: non-canonical encoding"));
            }
            return Ok(Some(parsed));
        }
        if self.index == 5 {
            return Err(io_err("read varint: too large"));
        }
        Ok(None)
    }
}

/// 解析缓冲区头部的一个规范 VarInt：`Ok(None)` 表示字节不足需要继续读。
fn decode_varint_go_prefix(buf: &[u8]) -> io::Result<Option<(i32, usize)>> {
    let mut acc = VarintAccum::default();
    for &byte in buf {
        if let Some(value) = acc.push(byte)? {
            return Ok(Some((value, acc.index)));
        }
    }
    Ok(None)
}

/// 解析完整 buffer 头部的一个规范 VarInt（对应 Go `Varint.readFrom`）。
pub(super) fn read_varint_canonical(data: &[u8]) -> io::Result<i32> {
    match decode_varint_go_prefix(data)? {
        Some((value, _)) => Ok(value),
        None => Err(io_err("read varint: unexpected eof")),
    }
}

/// 普通帧：`VarInt(body.len()) + body`。
fn frame_plain(body: &[u8]) -> io::Result<Vec<u8>> {
    let body_len =
        i32::try_from(body.len()).map_err(|_| io_err("read compressed packet: bad length"))?;
    let mut out = Vec::with_capacity(varint_size(body_len) + body.len());
    protocol::write_varint(&mut out, body_len)?;
    out.extend_from_slice(body);
    Ok(out)
}

/// 压缩协商后的帧：`VarInt(1 + body.len()) + 0x00 (Data Length) + body`。
fn frame_compressed(body: &[u8]) -> io::Result<Vec<u8>> {
    let body_len =
        i32::try_from(body.len()).map_err(|_| io_err("read frame: bad length: body too large"))?;
    let packet_length = body_len
        .checked_add(1)
        .ok_or_else(|| io_err(format!("read frame: bad length: {body_len}")))?;
    let mut out = Vec::with_capacity(varint_size(packet_length) + 1 + body.len());
    protocol::write_varint(&mut out, packet_length)?;
    out.push(0);
    out.extend_from_slice(body);
    Ok(out)
}

/// 把一段完整的普通帧（一个或多个 `VarInt 长度 + body`）转成压缩协商后的帧。
///
/// 对应 Go `compressionWriter.Write` 的完整帧路径：永不压缩，只加 Data Length=0。
/// 调用方传入的都是已编码完整帧（登录包 / padding 包 / tick 批次）。
pub(super) fn compress_plain_frames(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() + 16);
    let mut remaining = input;
    while !remaining.is_empty() {
        let (body_length, prefix_length) = match decode_varint_go_prefix(remaining) {
            Ok(Some(parsed)) => parsed,
            Ok(None) => return Err(io_err("read frame: incomplete frame")),
            Err(e) => return Err(io_err(format!("read frame length: {e}"))),
        };
        if body_length < 1 {
            return Err(io_err(format!("read frame: bad length: {body_length}")));
        }
        let body_len = usize::try_from(body_length)
            .map_err(|_| io_err(format!("read frame: bad length: {body_length}")))?;
        let end = prefix_length
            .checked_add(body_len)
            .ok_or_else(|| io_err(format!("read frame: bad length: {body_length}")))?;
        if end > remaining.len() {
            return Err(io_err("read frame: incomplete frame"));
        }
        out.extend_from_slice(&frame_compressed(&remaining[prefix_length..end])?);
        remaining = &remaining[end..];
    }
    Ok(out)
}

fn decompress_zlib(payload: &[u8], expected: usize) -> io::Result<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(payload);
    let mut body = vec![0u8; expected];
    decoder.read_exact(&mut body).map_err(|e| io_err(format!("decompress packet: {e}")))?;
    Ok(body)
}

/// 读侧压缩帧转换器（对应 Go `compressionReader`）：读取协商后的帧格式，
/// 对外输出普通帧字节流（`VarInt body 长度 + body`）。
pub(crate) struct CompressionReader<R> {
    inner: R,
    plain: Vec<u8>,
    plain_offset: usize,
    state: DecodeState,
}

enum DecodeState {
    PacketLength { acc: VarintAccum },
    DataLength { packet_length: i32, acc: VarintAccum },
    Payload { data_length: i32, payload: Vec<u8>, filled: usize },
}

impl<R: AsyncRead + Unpin> CompressionReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            plain: Vec::new(),
            plain_offset: 0,
            state: DecodeState::PacketLength { acc: VarintAccum::default() },
        }
    }

    pub(crate) fn into_inner(self) -> R {
        self.inner
    }

    fn copy_plain(&mut self, out: &mut ReadBuf<'_>) {
        let available = &self.plain[self.plain_offset..];
        let n = available.len().min(out.remaining());
        out.put_slice(&available[..n]);
        self.plain_offset += n;
        if self.plain_offset == self.plain.len() {
            self.plain.clear();
            self.plain_offset = 0;
        }
    }

    fn reset_state() -> DecodeState {
        DecodeState::PacketLength { acc: VarintAccum::default() }
    }

    fn poll_decode_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let state = std::mem::replace(&mut self.state, Self::reset_state());
            match state {
                DecodeState::PacketLength { mut acc } => {
                    let byte = match poll_read_byte(&mut self.inner, cx) {
                        Poll::Pending => {
                            self.state = DecodeState::PacketLength { acc };
                            return Poll::Pending;
                        },
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(None)) => {
                            return Poll::Ready(Err(io_err(
                                "read compressed packet length: unexpected eof",
                            )));
                        },
                        Poll::Ready(Ok(Some(byte))) => byte,
                    };
                    match acc.push(byte) {
                        Ok(None) => {
                            self.state = DecodeState::PacketLength { acc };
                        },
                        Ok(Some(packet_length)) => {
                            if !(1..=MAX_COMPRESSED_FRAME_LENGTH).contains(&packet_length) {
                                return Poll::Ready(Err(io_err(format!(
                                    "read compressed packet: bad length: {packet_length}"
                                ))));
                            }
                            self.state = DecodeState::DataLength {
                                packet_length,
                                acc: VarintAccum::default(),
                            };
                        },
                        Err(e) => {
                            return Poll::Ready(Err(io_err(format!(
                                "read compressed packet length: {e}"
                            ))));
                        },
                    }
                },
                DecodeState::DataLength { packet_length, mut acc } => {
                    let byte = match poll_read_byte(&mut self.inner, cx) {
                        Poll::Pending => {
                            self.state = DecodeState::DataLength { packet_length, acc };
                            return Poll::Pending;
                        },
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(None)) => {
                            return Poll::Ready(Err(io_err(
                                "read compressed data length: unexpected eof",
                            )));
                        },
                        Poll::Ready(Ok(Some(byte))) => byte,
                    };
                    match acc.push(byte) {
                        Ok(None) => {
                            self.state = DecodeState::DataLength { packet_length, acc };
                        },
                        Ok(Some(data_length)) => {
                            if !(0..=MAX_UNCOMPRESSED_FRAME_BODY).contains(&data_length) {
                                return Poll::Ready(Err(io_err(format!(
                                    "read compressed packet: bad uncompressed length: {data_length}"
                                ))));
                            }
                            let Ok(data_len_size) = i32::try_from(acc.index) else {
                                return Poll::Ready(Err(io_err(
                                    "read compressed data length: varint length overflow",
                                )));
                            };
                            let payload_length = packet_length
                                .checked_sub(data_len_size)
                                .filter(|length| *length >= 0)
                                .ok_or_else(|| {
                                    io_err(format!(
                                        "read compressed packet: bad length: {packet_length}"
                                    ))
                                })?;
                            let payload = vec![0u8; payload_length as usize];
                            self.state = DecodeState::Payload { data_length, payload, filled: 0 };
                        },
                        Err(e) => {
                            return Poll::Ready(Err(io_err(format!(
                                "read compressed data length: {e}"
                            ))));
                        },
                    }
                },
                DecodeState::Payload { data_length, mut payload, mut filled } => {
                    if filled < payload.len() {
                        let mut buf = ReadBuf::new(&mut payload[filled..]);
                        match Pin::new(&mut self.inner).poll_read(cx, &mut buf) {
                            Poll::Pending => {
                                self.state = DecodeState::Payload { data_length, payload, filled };
                                return Poll::Pending;
                            },
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = buf.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io_err(
                                        "read compressed packet data: unexpected eof",
                                    )));
                                }
                                filled += n;
                                if filled < payload.len() {
                                    self.state =
                                        DecodeState::Payload { data_length, payload, filled };
                                    continue;
                                }
                            },
                        }
                    }
                    // 帧体读完：解压（如声明了 Data Length）并还原成普通帧。
                    let body = if data_length > 0 {
                        let Ok(expected) = usize::try_from(data_length) else {
                            return Poll::Ready(Err(io_err(
                                "read compressed packet: bad uncompressed length",
                            )));
                        };
                        match decompress_zlib(&payload, expected) {
                            Ok(body) => body,
                            Err(e) => return Poll::Ready(Err(e)),
                        }
                    } else {
                        payload
                    };
                    if body.is_empty() {
                        return Poll::Ready(Err(io_err("read compressed packet: empty body")));
                    }
                    match frame_plain(&body) {
                        Ok(plain) => {
                            self.plain = plain;
                            self.plain_offset = 0;
                            // self.state 已在循环开头重置为 PacketLength。
                            return Poll::Ready(Ok(()));
                        },
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                },
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for CompressionReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.plain_offset < this.plain.len() {
            this.copy_plain(out);
            return Poll::Ready(Ok(()));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match this.poll_decode_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                this.copy_plain(out);
                Poll::Ready(Ok(()))
            },
        }
    }
}

fn poll_read_byte<R: AsyncRead + Unpin>(
    inner: &mut R,
    cx: &mut Context<'_>,
) -> Poll<io::Result<Option<u8>>> {
    let mut buf = [0u8; 1];
    let mut read_buf = ReadBuf::new(&mut buf);
    match Pin::new(inner).poll_read(cx, &mut read_buf) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Ready(Ok(())) => {
            let filled = read_buf.filled();
            Poll::Ready(Ok(if filled.is_empty() { None } else { Some(filled[0]) }))
        },
    }
}

/// 写侧压缩帧转换器（对应 Go `compressionWriter`）：缓冲不完整普通帧，遇到完整帧
/// 就写 Data Length=0 的协商帧，永不压缩。
pub(crate) struct CompressionWriter<W> {
    inner: W,
    pending: Vec<u8>,
    output: Vec<u8>,
    output_offset: usize,
}

impl<W: AsyncWrite + Unpin> CompressionWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self { inner, pending: Vec::new(), output: Vec::new(), output_offset: 0 }
    }

    fn flush_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.output_offset < self.output.len() {
            let buf = &self.output[self.output_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "xmc compressed write returned zero",
                    )));
                },
                Poll::Ready(Ok(n)) => self.output_offset += n,
            }
        }
        self.output.clear();
        self.output_offset = 0;
        Poll::Ready(Ok(()))
    }

    /// 从 pending 中切出完整普通帧并转成协商帧放进 output。
    fn frame_complete_frames(&mut self) -> io::Result<()> {
        loop {
            let (body_length, prefix_length) = match decode_varint_go_prefix(&self.pending) {
                Ok(Some(parsed)) => parsed,
                Ok(None) => return Ok(()),
                Err(e) => return Err(io_err(format!("read frame length: {e}"))),
            };
            if body_length < 1 {
                return Err(io_err(format!("read frame: bad length: {body_length}")));
            }
            let body_len = usize::try_from(body_length)
                .map_err(|_| io_err(format!("read frame: bad length: {body_length}")))?;
            let end = prefix_length
                .checked_add(body_len)
                .ok_or_else(|| io_err(format!("read frame: bad length: {body_length}")))?;
            if end > self.pending.len() {
                return Ok(());
            }
            let compressed = frame_compressed(&self.pending[prefix_length..end])?;
            self.output.extend_from_slice(&compressed);
            self.pending.drain(..end);
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CompressionWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this.flush_output(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {},
        }
        this.pending.extend_from_slice(buf);
        if let Err(e) = this.frame_complete_frames() {
            return Poll::Ready(Err(e));
        }
        match this.flush_output(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.flush_output(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.flush_output(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::finalmask::xmc::conn::read_packet_async;

    /// Go `compress/zlib` 默认级别对 body `[0x02,0x01,0x02,0x03,0x04]` 的输出。
    const GO_ZLIB_SMALL: &[u8] = &[
        0x78, 0x9c, 0x62, 0x62, 0x64, 0x62, 0x66, 0x01, 0x04, 0x00, 0x00, 0xff, 0xff, 0x00, 0x23,
        0x00, 0x0d,
    ];
    /// Go zlib 对 `[0x04] + 255 个 0x00`（256 字节）的输出。
    const GO_ZLIB_ZEROS_256: &[u8] = &[
        0x78, 0x9c, 0x62, 0x61, 0x18, 0xd9, 0x00, 0x10, 0x00, 0x00, 0xff, 0xff, 0x05, 0x00, 0x00,
        0x05,
    ];
    /// Go zlib 对 `[0x01] + 99 个 0x00`（100 字节）的输出。
    const GO_ZLIB_ZEROS_100: &[u8] = &[
        0x78, 0x9c, 0x62, 0x64, 0xa0, 0x3d, 0x00, 0x04, 0x00, 0x00, 0xff, 0xff, 0x00, 0xc8, 0x00,
        0x02,
    ];

    fn compressed_wire_hex(payload: &[u8], data_length: i32) -> Vec<u8> {
        let data_length_varint = encode_varint(data_length);
        let packet_length =
            i32::try_from(data_length_varint.len() + payload.len()).expect("length fits");
        let mut wire = encode_varint(packet_length);
        wire.extend_from_slice(&data_length_varint);
        wire.extend_from_slice(payload);
        wire
    }

    fn encode_varint(value: i32) -> Vec<u8> {
        let mut out = Vec::new();
        protocol::write_varint(&mut out, value).expect("varint");
        out
    }

    async fn read_frame(wire: &[u8]) -> io::Result<(i32, Vec<u8>)> {
        let mut reader = CompressionReader::new(wire);
        read_packet_async(&mut reader).await
    }

    #[tokio::test]
    async fn reader_decodes_go_zlib_vector() {
        let body = [0x02, 0x01, 0x02, 0x03, 0x04];
        let wire = compressed_wire_hex(GO_ZLIB_SMALL, body.len() as i32);
        let (packet_id, payload) = read_frame(&wire).await.expect("decode go zlib frame");
        assert_eq!(packet_id, 0x02);
        assert_eq!(payload, vec![0x01, 0x02, 0x03, 0x04]);
    }

    #[tokio::test]
    async fn reader_decodes_uncompressed_frame_above_threshold() {
        // Data Length=0 表示未压缩；body 超过任何协商阈值也合法（Go 注释）。
        let mut body = vec![0x04];
        body.extend(std::iter::repeat_n(0x5a, 300));
        let wire = frame_compressed(&body).expect("frame");
        let (packet_id, payload) = read_frame(&wire).await.expect("decode uncompressed frame");
        assert_eq!(packet_id, 0x04);
        assert_eq!(payload, vec![0x5a; 300]);
    }

    #[tokio::test]
    async fn reader_decodes_compressed_frames_on_both_sides_of_threshold() {
        // 256 字节解压体（>= threshold 256，压缩后只有 16 字节）与 100 字节体
        // （< threshold 256）都以 Data Length>0 发送；读侧按帧头解压、忽略本地阈值。
        let zeros_256 = compressed_wire_hex(GO_ZLIB_ZEROS_256, 256);
        let (packet_id, payload) = read_frame(&zeros_256).await.expect("256-byte vector");
        assert_eq!(packet_id, 0x04);
        assert_eq!(payload, vec![0x00; 255]);

        let zeros_100 = compressed_wire_hex(GO_ZLIB_ZEROS_100, 100);
        let (packet_id, payload) = read_frame(&zeros_100).await.expect("100-byte vector");
        assert_eq!(packet_id, 0x01);
        assert_eq!(payload, vec![0x00; 99]);
    }

    #[tokio::test]
    async fn reader_rejects_malformed_frames() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("zero packet length", vec![0x00]),
            ("packet length above cap", encode_varint(1 << 21)),
            ("negative data length", {
                let mut wire = encode_varint(2);
                wire.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]);
                wire
            }),
            ("data length above body cap", {
                let mut wire = encode_varint(5);
                wire.extend_from_slice(&encode_varint((1 << 23) + 1));
                wire
            }),
            ("data length varint longer than packet", {
                let mut wire = encode_varint(1);
                wire.extend_from_slice(&encode_varint(128));
                wire
            }),
            ("empty body", compressed_wire_hex(&[], 0)),
            ("truncated payload", {
                let mut wire = encode_varint(5);
                wire.push(0x00);
                wire.extend_from_slice(&[0x01, 0x02]);
                wire
            }),
            ("invalid zlib payload", compressed_wire_hex(&[0x00, 0x01, 0x02], 5)),
            ("zlib body shorter than data length", compressed_wire_hex(GO_ZLIB_SMALL, 6)),
            ("non-canonical data length", {
                let mut wire = encode_varint(3);
                wire.extend_from_slice(&[0x80, 0x00, 0x00]);
                wire
            }),
        ];
        for (name, wire) in cases {
            let err = read_frame(&wire).await.expect_err(name);
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{name}: {err}");
        }
    }

    #[tokio::test]
    async fn writer_frames_with_zero_data_length_and_never_compresses() {
        let plain = {
            let mut buf = Vec::new();
            protocol::write_packet(&mut buf, 0x01, &[]).unwrap();
            buf
        };
        assert_eq!(plain, vec![0x01, 0x01]);
        assert_eq!(compress_plain_frames(&plain).unwrap(), vec![0x02, 0x00, 0x01]);

        let payload = vec![0xab; 1000];
        let mut first = Vec::new();
        protocol::write_packet(&mut first, 0x04, &payload).unwrap();
        let mut second = Vec::new();
        protocol::write_packet(&mut second, 0x05, &[0x01, 0x02]).unwrap();
        let mut batch = first.clone();
        batch.extend_from_slice(&second);

        let framed = compress_plain_frames(&batch).unwrap();
        // 大包（1000 字节 > 常见阈值）仍是 Data Length=0，绝不出现 zlib 头。
        let mut expected = {
            let mut body = encode_varint(0x04);
            body.extend_from_slice(&payload);
            frame_compressed(&body).unwrap()
        };
        let mut second_body = encode_varint(0x05);
        second_body.extend_from_slice(&[0x01, 0x02]);
        expected.extend_from_slice(&frame_compressed(&second_body).unwrap());
        assert_eq!(framed, expected);

        let mut reader = CompressionReader::new(framed.as_slice());
        let (id, data) = read_packet_async(&mut reader).await.unwrap();
        assert_eq!(id, 0x04);
        assert_eq!(data, payload);
    }

    #[test]
    fn writer_rejects_malformed_plain_frames() {
        assert!(compress_plain_frames(&[]).unwrap().is_empty());
        assert!(compress_plain_frames(&[0x00, 0x00]).is_err());
        assert!(compress_plain_frames(&[0x05, 0x01]).is_err());
        assert!(compress_plain_frames(&[0x80, 0x00, 0x01]).is_err());
        assert!(compress_plain_frames(&[0x80, 0x80, 0x80, 0x80, 0x80]).is_err());
    }

    #[test]
    fn canonical_varint_matches_go_rules() {
        assert_eq!(read_varint_canonical(&[0x00]).unwrap(), 0);
        assert_eq!(read_varint_canonical(&[0x80, 0x01]).unwrap(), 128);
        assert_eq!(read_varint_canonical(&[0xff, 0xff, 0xff, 0xff, 0x0f]).unwrap(), -1);
        assert!(read_varint_canonical(&[]).is_err());
        assert!(read_varint_canonical(&[0x80, 0x00]).is_err());
        assert!(read_varint_canonical(&[0x80]).is_err());
        assert!(read_varint_canonical(&[0x80, 0x80, 0x80, 0x80, 0x80]).is_err());
    }

    #[tokio::test]
    async fn writer_buffers_split_frames_across_writes() {
        let plain = {
            let mut buf = Vec::new();
            protocol::write_packet(&mut buf, 0x03, &[0x0a, 0x0b, 0x0c]).unwrap();
            buf
        };
        let want = compress_plain_frames(&plain).unwrap();

        let (writer, mut reader) = tokio::io::duplex(1024);
        let mut writer = CompressionWriter::new(writer);
        writer.write_all(&plain[..1]).await.unwrap();
        writer.flush().await.unwrap();
        writer.write_all(&plain[1..]).await.unwrap();
        writer.flush().await.unwrap();
        writer.shutdown().await.unwrap();

        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut got).await.unwrap();
        assert_eq!(got, want);
    }
}
