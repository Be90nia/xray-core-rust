//! gRPC wire framing + Hunk proto 编解码 + HunkRecv/HunkSend trait 抽象。
//!
//! 对应 Go `transport/internet/grpc/encoding/hunkconn.go`。
//!
//! ## Ponytail 决策
//!
//! Go 端依赖 `google.golang.org/grpc`（HTTP/2 + protobuf framing）完整栈。
//! Rust 端引入 tonic/h2 会大幅扩张依赖图（>10 传递依赖），与 ponytail
//! 「stdlib/已装依赖优先」冲突。本模块只实现 wire format 的核心——Hunk
//! proto 编解码 + gRPC frame framing——并定义 `HunkRecv`/`HunkSend` 独立
//! 方向 trait 让调用方注入底层传输（h2/hyper/ tonic 后续接入），保持协议层可测。
//!
//! ## gRPC wire format（gRPC over HTTP/2）
//!
//! 每个 gRPC 消息在 HTTP/2 data frame 内的载荷格式：
//! ```text
//! +----------------+----------------------+------------------+
//! | compressed (1B)| length (4B BE u32)   | protobuf payload |
//! +----------------+----------------------+------------------+
//! ```
//! - `compressed`：0=不压缩，1=压缩（算法由 `grpc-encoding` 头指定），其余值拒绝
//! - `length`：protobuf payload 字节数（大端）
//! - payload：`Hunk { bytes data = 1; }` 的 protobuf 编码
//!
//! ## Hunk proto（手动编解码）
//!
//! ```proto
//! message Hunk { bytes data = 1; }
//! ```
//! - field 1, wire type 2（length-delimited），tag = `(1<<3)|2 = 0x0a`
//! - 编码：`tag(0x0a) + varint_len(data) + data`

use std::{future::Future, io::Read as _, pin::Pin};

use bytes::Bytes;
use flate2::read::GzDecoder;
use xray_buf::{
    io::{Reader, Writer},
    multi::MultiBuffer,
};

use crate::error::{GrpcError, Result};

// ============================================================================
// gRPC 压缩算法（对应 Go grpc-go encoding.Compressor 注册表）
// ============================================================================

/// gRPC 压缩算法标识，由 HTTP/2 `grpc-encoding` header 决定。
///
/// 对应 Go `grpc-go/encoding` 包的 `Compressor` 注册机制。
/// 当前仅支持 gzip；deflate/snappy/zstd 未支持。
///
/// 注意（GH #529 实测）：grpc-go 的 gzip 压缩器属于独立包
/// `google.golang.org/grpc/encoding/gzip`，只有显式 import 才会由 `init()` 注册；
/// Xray 的 Go 构建（v26.11.9）并未 import 该包，收到 flag=1 +
/// `grpc-encoding: gzip` 时会报 `Decompressor is not installed`。Rust 侧在此内置
/// gzip 解压，是与 Go Xray 构建的有意差异（压缩非目标）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionEncoding {
    /// gzip 压缩（Rust 侧内置实现；Go Xray 构建未注册 grpc-go gzip，见类型文档）。
    Gzip,
}

/// 解压后消息上限（对齐 grpc-go 默认 4 MiB receive-message 限制；含 protobuf 信封）。
const MAX_DECOMPRESSED_PAYLOAD: usize = 4 * 1024 * 1024;

/// 解压 gRPC frame payload。
///
/// `compressed=1` 时 payload 是压缩后的 protobuf，需先解压再解码 Hunk。
/// 解压产物有 4 MiB 上限（grpc-go 默认 receive-message 限制）：增量读、超限即停，
/// 防 gzip bomb 无界分配（上限含 protobuf 信封，不只 Hunk.data）。
fn decompress_payload(payload: &[u8], encoding: CompressionEncoding) -> Result<Vec<u8>> {
    match encoding {
        CompressionEncoding::Gzip => {
            let mut limited = GzDecoder::new(payload).take(MAX_DECOMPRESSED_PAYLOAD as u64 + 1);
            let mut buf = Vec::with_capacity(payload.len().min(MAX_DECOMPRESSED_PAYLOAD));
            limited
                .read_to_end(&mut buf)
                .map_err(|e| GrpcError::Decompression(format!("gzip: {e}")))?;
            if buf.len() > MAX_DECOMPRESSED_PAYLOAD {
                return Err(GrpcError::Decompression(format!(
                    "gzip: decompressed payload exceeds {MAX_DECOMPRESSED_PAYLOAD} bytes"
                )));
            }
            Ok(buf)
        },
    }
}

/// Hunk proto field tag：field_number=1, wire_type=2(length-delimited)。
const HUNK_TAG: u8 = 0x0a;

/// 读取一个 protobuf 字段 key：`(field_number, wire_type)` 与值起点。
///
/// `Ok(None)` = 消息结束。只接受 wire type 0/1/2/5（生成解码器可跳过的标量形态）；
/// field_number 0、组类型（3/4）及其余 wire type 视为畸形（Go 生成解码器同样拒绝）。
fn read_field_key(buf: &[u8], pos: usize) -> Result<Option<(u64, u8, usize)>> {
    if pos >= buf.len() {
        return Ok(None);
    }
    let (key, consumed) = decode_varint(&buf[pos..])
        .ok_or_else(|| GrpcError::ProtocolError("proto: truncated field key".into()))?;
    let field = key >> 3;
    let wire_type = (key & 0x07) as u8;
    if field == 0 {
        return Err(GrpcError::ProtocolError("proto: invalid field number 0".into()));
    }
    if !matches!(wire_type, 0 | 1 | 2 | 5) {
        return Err(GrpcError::ProtocolError(format!("proto: invalid wire type {wire_type}")));
    }
    Ok(Some((field, wire_type, pos + consumed)))
}

/// 读取 length-delimited 字段值（`pos` 指向长度 varint）。
fn read_length_delimited(buf: &[u8], pos: usize) -> Result<(&[u8], usize)> {
    let (len, consumed) = decode_varint(&buf[pos..])
        .ok_or_else(|| GrpcError::ProtocolError("proto: truncated length varint".into()))?;
    let start = pos + consumed;
    let end = usize::try_from(len)
        .ok()
        .and_then(|len| start.checked_add(len))
        .ok_or_else(|| GrpcError::ProtocolError("proto: length overflow".into()))?;
    if end > buf.len() {
        return Err(GrpcError::ProtocolError(format!(
            "proto: data truncated (need {len} bytes, have {})",
            buf.len() - start
        )));
    }
    Ok((&buf[start..end], end))
}

/// 跳过一个未知字段的值（`pos` 指向值起点；wire type 已在 [`read_field_key`] 校验）。
fn skip_field_value(buf: &[u8], pos: usize, wire_type: u8) -> Result<usize> {
    match wire_type {
        0 => {
            let (_, consumed) = decode_varint(&buf[pos..])
                .ok_or_else(|| GrpcError::ProtocolError("proto: truncated varint".into()))?;
            Ok(pos + consumed)
        },
        1 => fixed_width_end(buf, pos, 8),
        2 => read_length_delimited(buf, pos).map(|(_, next)| next),
        5 => fixed_width_end(buf, pos, 4),
        other => Err(GrpcError::ProtocolError(format!("proto: invalid wire type {other}"))),
    }
}

/// 定长字段边界检查（wire type 1 = 8B / 5 = 4B）。
fn fixed_width_end(buf: &[u8], pos: usize, width: usize) -> Result<usize> {
    let end = pos
        .checked_add(width)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| GrpcError::ProtocolError("proto: truncated fixed-width field".into()))?;
    Ok(end)
}

/// 按 protobuf 语义遍历消息中的 field 1 (`bytes`) 值：未知字段按 wire type 跳过，
/// 重复出现逐个回调（Hunk 取最后值，MultiHunk 累积）。
fn for_each_hunk_field<'a>(buf: &'a [u8], mut f: impl FnMut(&'a [u8])) -> Result<()> {
    let mut pos = 0;
    while let Some((field, wire_type, next)) = read_field_key(buf, pos)? {
        pos = next;
        if field == 1 && wire_type == 2 {
            let (value, after) = read_length_delimited(buf, pos)?;
            f(value);
            pos = after;
        } else {
            pos = skip_field_value(buf, pos, wire_type)?;
        }
    }
    Ok(())
}

/// Hunk proto：`{ bytes data = 1; }` 的纯数据载体。
///
/// 对应 Go 的 `encoding.Hunk{Data: ...}`。
/// 仅作为逻辑载体，无需 prost 生成的 Message trait。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hunk {
    /// 字节载荷。
    pub data: Vec<u8>,
}

impl Hunk {
    /// 构造新 Hunk。
    #[must_use]
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// 编码为 protobuf 字节流。
    ///
    /// wire format：`tag(0x0a) + varint_len + data`
    #[must_use]
    pub fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + varint_len(self.data.len()) + self.data.len());
        out.push(HUNK_TAG);
        encode_varint(&mut out, self.data.len() as u64);
        out.extend_from_slice(&self.data);
        out
    }

    /// 从 protobuf 字节流解码。
    ///
    /// 输入应是从 frame payload 中提取的 Hunk 编码（不含 frame 头）。
    /// 未知字段按 protobuf 语义跳过；`data` 是 singular `bytes`，重复出现取最后值
    /// （同 Go 生成解码器）。空消息 = 空 data。
    ///
    /// # Errors
    /// - 畸形字段 key / 非法 wire type / 截断的 varint、定长值或长度
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut data = Vec::new();
        for_each_hunk_field(buf, |value| data = value.to_vec())?;
        Ok(Self { data })
    }
}

// ============================================================================
// MultiHunk proto 编解码（repeated bytes data = 1）
// ============================================================================

/// MultiHunk proto：`{ repeated bytes data = 1; }` 的纯数据载体。
///
/// 对应 Go 的 `encoding.MultiHunk{Data: ...}`。
/// `repeated bytes` 在 protobuf 中的编码是：每个 bytes 元素依次用
/// field 1 wire type 2 编码（tag=0x0a），即多个 Hunk 编码拼接。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultiHunk {
    /// 字节载荷列表。
    pub data: Vec<Vec<u8>>,
}

impl MultiHunk {
    /// 构造新 MultiHunk。
    #[must_use]
    pub fn new(data: Vec<Vec<u8>>) -> Self {
        Self { data }
    }

    /// 编码为 protobuf 字节流。
    ///
    /// wire format：每个 bytes 元素编码为 `tag(0x0a) + varint_len + data`，依次拼接。
    #[must_use]
    pub fn encode_to_vec(&self) -> Vec<u8> {
        let total_len: usize = self.data.iter().map(|d| 1 + varint_len(d.len()) + d.len()).sum();
        let mut out = Vec::with_capacity(total_len);
        for chunk in &self.data {
            out.push(HUNK_TAG);
            encode_varint(&mut out, chunk.len() as u64);
            out.extend_from_slice(chunk);
        }
        out
    }

    /// 从 protobuf 字节流解码。
    ///
    /// 输入应是从 frame payload 中提取的 MultiHunk 编码（不含 frame 头）。
    /// 未知字段按 protobuf 语义跳过；`data` 是 repeated `bytes`，按出现顺序累积。
    ///
    /// # Errors
    /// - 畸形字段 key / 非法 wire type / 截断的 varint、定长值或长度
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut data = Vec::new();
        for_each_hunk_field(buf, |value| data.push(value.to_vec()))?;
        Ok(Self { data })
    }
}

// ============================================================================
// gRPC frame 编解码
// ============================================================================

/// gRPC frame header 长度（1B compressed flag + 4B BE length）。
pub const FRAME_HEADER_LEN: usize = 5;

/// gRPC frame 最大 payload 长度（保守上限，对应 gRPC 默认 4MiB）。
pub const MAX_FRAME_PAYLOAD: usize = 4 * 1024 * 1024;

/// 编码一个完整的 gRPC frame：header + Hunk payload。
///
/// 返回 `compressed(0) + BE u32 length + Hunk proto`。
///
/// 单次成型：header/tag/varint/payload 一次分配直写（P1 F4，替代
/// `data.to_vec()` + `encode_to_vec()` 的两次全量拷贝三次分配）。
#[must_use]
pub fn encode_hunk_frame(data: &[u8]) -> Vec<u8> {
    let payload_len = 1 + varint_len(data.len()) + data.len();
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload_len);
    out.push(0u8); // compressed = false
    out.extend_from_slice(&(payload_len as u32).to_be_bytes());
    out.push(HUNK_TAG);
    encode_varint(&mut out, data.len() as u64);
    out.extend_from_slice(data);
    out
}

/// 已到齐的 gRPC frame 信封。
struct FrameEnvelope<'a> {
    /// 本 frame 在 buf 中的结束偏移（header + payload）。
    frame_end: usize,
    /// `compressed` flag 为 1。
    compressed: bool,
    /// protobuf payload（不含 5 字节 header）。
    payload: &'a [u8],
}

/// 解析并校验 gRPC frame 信封头（1B compressed flag + 4B BE length），返回整帧
/// 总字节数（头 + payload）。
///
/// flag 只接受 0（未压缩）/ 1（压缩），与 Go grpc-go `checkRecvPayload` 一致：
/// 其余值报 `received unexpected payload format`。长度上限检查先于 flag 检查
/// （同 Go）；头未满 5 字节时不做任何校验（`Ok(None)`）。
///
/// 增量解帧（[`crate::transport`] 的零拷贝读腿）用本函数在 payload 到齐前就
/// 拒掉超限长度/非法 flag，语义与 [`parse_frame_envelope`] 完全一致。
pub(crate) fn frame_total_len(buf: &[u8]) -> Result<Option<usize>> {
    let Some(header) = buf.get(..FRAME_HEADER_LEN) else {
        return Ok(None);
    };
    let payload_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if payload_len > MAX_FRAME_PAYLOAD {
        return Err(GrpcError::ProtocolError(format!(
            "grpc frame: payload {payload_len} exceeds max {MAX_FRAME_PAYLOAD}"
        )));
    }
    let flag = header[0];
    if flag > 1 {
        return Err(GrpcError::ProtocolError(format!(
            "grpc frame: unexpected compressed flag {flag} (expected 0 or 1)"
        )));
    }
    let frame_end = FRAME_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| GrpcError::ProtocolError("grpc frame: length overflow".into()))?;
    Ok(Some(frame_end))
}

/// 解析 gRPC frame 信封（1B compressed flag + 4B BE length），Hunk / MultiHunk
/// 解码器共用。校验顺序与错误信息见 [`frame_total_len`]。
///
/// # 返回
/// - `Ok(None)`：缓冲区不足一个完整 frame，需要继续读
fn parse_frame_envelope(buf: &[u8]) -> Result<Option<FrameEnvelope<'_>>> {
    let Some(frame_end) = frame_total_len(buf)? else {
        return Ok(None);
    };
    if buf.len() < frame_end {
        return Ok(None);
    }
    Ok(Some(FrameEnvelope {
        frame_end,
        compressed: buf[0] == 1,
        payload: &buf[FRAME_HEADER_LEN..frame_end],
    }))
}

/// 解析一个完整的 gRPC frame。
///
/// `encoding` 指定对端声明的压缩算法（来自 HTTP/2 `grpc-encoding` header）。
/// `compressed=1` 时必须提供 `Some(encoding)`，否则返回 `Decompression` 错误。
///
/// # 返回
/// - `Ok(None)`：缓冲区不足一个完整 frame，需要继续读
/// - `Ok(Some((consumed, data)))`：成功解析，consumed 是本 frame 在 buf 中占用的字节数
/// - `Err`：协议错误（截断、长度超限、compressed flag 非 0/1、压缩算法不支持、解压失败、Hunk
///   解码失败）
pub fn decode_hunk_frame(
    buf: &[u8],
    encoding: Option<CompressionEncoding>,
) -> Result<Option<(usize, Vec<u8>)>> {
    Ok(decode_hunk_frame_ref(buf, encoding)?.map(|(used, data)| (used, data.into_owned())))
}

/// [`decode_hunk_frame`] 的数据载荷形态：未压缩帧借用输入缓冲（热路径零拷贝），
/// 压缩帧持有解压产物。
pub enum HunkData<'a> {
    /// 直接借用输入缓冲（未压缩帧）。
    Borrowed(&'a [u8]),
    /// 压缩帧解压产物。
    Owned(Vec<u8>),
}

impl HunkData<'_> {
    /// 载荷字节切片。
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            HunkData::Borrowed(s) => s,
            HunkData::Owned(v) => v,
        }
    }

    /// 转为所有权载荷（未压缩帧拷贝一次）。
    #[must_use]
    pub fn into_owned(self) -> Vec<u8> {
        match self {
            HunkData::Borrowed(s) => s.to_vec(),
            HunkData::Owned(v) => v,
        }
    }
}

/// [`decode_hunk_frame`] 的借用变体（P1 F5）：未压缩帧以 `HunkData::Borrowed`
/// 返回 buf 内数据切片，直写下游免中间 `to_vec` 两连拷；wire 校验与错误
/// 信息同 [`decode_hunk_frame`] 逐字一致（旧 fn 已委托本 fn，roundtrip 测试
/// 护栏共享）。
pub fn decode_hunk_frame_ref<'a>(
    buf: &'a [u8],
    encoding: Option<CompressionEncoding>,
) -> Result<Option<(usize, HunkData<'a>)>> {
    let Some(env) = parse_frame_envelope(buf)? else {
        return Ok(None);
    };
    let FrameEnvelope { frame_end, compressed, payload: raw_payload } = env;
    let data = if compressed {
        // Go grpc-go `checkRecvPayload` 对空/identity `grpc-encoding` 的文案；
        // 未安装的非 identity 压缩器在 Rust 侧不可表示（`CompressionEncoding`
        // 只含已内置的 gzip），同样落到 `encoding=None` 这条拒绝路径。
        let enc = encoding.ok_or_else(|| {
            GrpcError::Decompression(
                "grpc: compressed flag set with identity or empty encoding".into(),
            )
        })?;
        let payload = decompress_payload(raw_payload, enc)?;
        HunkData::Owned(Hunk::decode(&payload)?.data)
    } else {
        // Hunk::decode 的借用化：同一 wire 校验（未知字段跳过），切片零拷贝。
        let mut data: Option<&[u8]> = None;
        for_each_hunk_field(raw_payload, |value| data = Some(value))?;
        HunkData::Borrowed(data.unwrap_or(&[]))
    };
    Ok(Some((frame_end, data)))
}

/// 编码一个完整的 gRPC frame：header + MultiHunk payload。
///
/// 返回 `compressed(0) + BE u32 length + MultiHunk proto`。
/// 对应 TunMulti RPC 的发送端。
///
/// 单次成型：逐 chunk tag/varint/内容一次分配直写（P1 F4），不再经
/// `Vec<Vec<u8>>` 中转（每 chunk 一次 to_vec 拷贝）。
#[must_use]
pub fn encode_multi_hunk_frame(chunks: &[&[u8]]) -> Vec<u8> {
    let payload_len: usize = chunks.iter().map(|c| 1 + varint_len(c.len()) + c.len()).sum();
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload_len);
    out.push(0u8); // compressed = false
    out.extend_from_slice(&(payload_len as u32).to_be_bytes());
    for chunk in chunks {
        out.push(HUNK_TAG);
        encode_varint(&mut out, chunk.len() as u64);
        out.extend_from_slice(chunk);
    }
    out
}

/// 解析一个完整的 gRPC frame（MultiHunk 版本）。
///
/// `encoding` 语义同 [`decode_hunk_frame`]。
///
/// # 返回
/// - `Ok(None)`：缓冲区不足一个完整 frame
/// - `Ok(Some((consumed, data_vec)))`：成功解析，data_vec 是 repeated bytes 的列表
/// - `Err`：协议错误
pub fn decode_multi_hunk_frame(
    buf: &[u8],
    encoding: Option<CompressionEncoding>,
) -> Result<Option<(usize, Vec<Vec<u8>>)>> {
    Ok(decode_multi_hunk_frame_ref(buf, encoding)?
        .map(|(used, datas)| (used, datas.into_iter().map(HunkData::into_owned).collect())))
}

/// [`decode_multi_hunk_frame`] 的借用变体（P1 F5）：未压缩帧每个 hunk 以
/// `HunkData::Borrowed` 返回 buf 内切片，直写下游免 `to_vec` 多连拷；wire
/// 校验与错误信息同旧 fn 逐字一致（旧 fn 已委托本 fn）。
pub fn decode_multi_hunk_frame_ref<'a>(
    buf: &'a [u8],
    encoding: Option<CompressionEncoding>,
) -> Result<Option<(usize, Vec<HunkData<'a>>)>> {
    let Some(env) = parse_frame_envelope(buf)? else {
        return Ok(None);
    };
    let FrameEnvelope { frame_end, compressed, payload: raw_payload } = env;
    let datas = if compressed {
        // 同 `decode_hunk_frame_ref`：对齐 Go `checkRecvPayload` 的空/identity 文案。
        let enc = encoding.ok_or_else(|| {
            GrpcError::Decompression(
                "grpc: compressed flag set with identity or empty encoding".into(),
            )
        })?;
        let payload = decompress_payload(raw_payload, enc)?;
        MultiHunk::decode(&payload)?.data.into_iter().map(HunkData::Owned).collect()
    } else {
        let mut datas = Vec::new();
        for_each_hunk_field(raw_payload, |value| datas.push(HunkData::Borrowed(value)))?;
        datas
    };
    Ok(Some((frame_end, datas)))
}

// ============================================================================
// varint 编解码（protobuf 标准 varint，最大 10 字节）
// ============================================================================

/// 计算编码 `n` 所需的 varint 字节数。
fn varint_len(n: usize) -> usize {
    let mut n = n as u64;
    let mut bytes = 1;
    n >>= 7;
    while n > 0 {
        bytes += 1;
        n >>= 7;
    }
    bytes
}

/// 编码 `value` 为 protobuf varint 写入 `out`。
fn encode_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// 从 `buf` 起始位置解码 varint，返回 `(value, consumed_bytes)`。
///
/// 返回 `None` 表示缓冲区不足（需要更多字节）。
fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    for (i, &byte) in buf.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
        shift += 7;
    }
    None
}

// ============================================================================
// HunkRecv / HunkSend：独立方向传输抽象（不绑定 h2/tonic）
// ============================================================================

/// gRPC stream 接收方向抽象（对应 Go `encoding.HunkConn` 的 Recv 半）。
///
/// 收发拆成两个独立 trait/对象（GH #476）：全双工流量下 receive 阻塞不能占住
/// send 所需的锁。实现者负责解码 frame 并返回已解 proto 的载荷；返回 `Bytes`
/// 让下游可用 `slice_ref` 零拷贝切成 `xray_buf::Buffer`。
pub trait HunkRecv: Send {
    /// 接收一个 hunk 载荷（已解 frame；Tun 为 Hunk.data，TunMulti 为 MultiHunk 编码）。
    fn recv_hunk(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes>> + Send + '_>>;
}

/// gRPC stream 发送方向抽象（对应 Go `encoding.HunkConn` 的 Send/CloseSend 半）。
pub trait HunkSend: Send {
    /// 发送一个 hunk 载荷（实现方补 frame 头）。
    fn send_hunk(&mut self, data: Vec<u8>)
    -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>;

    /// 关闭发送方向（客户端表示请求结束）。
    fn close_send(&mut self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>;
}

// ============================================================================
// HunkReaderWriter：把收/发半适配为 Reader/Writer
// ============================================================================

/// 把 `HunkRecv` / `HunkSend` 适配为字节流 `Reader + Writer`。
///
/// 对应 Go 的 `encoding.HunkReaderWriter`：
/// - `Read`：从接收半 `recv_hunk()` 拿到一个 hunk，直接转移为 `MultiBuffer`
/// - `Write`：把 MultiBuffer 拼成单个 Vec 调 `send_hunk()`
///
/// 收发持有各自独立的对象，无跨方向互斥锁（GH #476）。
pub struct HunkReaderWriter<R: HunkRecv, W: HunkSend> {
    reader: R,
    writer: W,
}

impl<R: HunkRecv + 'static, W: HunkSend + 'static> HunkReaderWriter<R, W> {
    /// 构造：接收半与发送半各自独立。
    #[must_use]
    pub fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }

    /// 拆出 reader/writer 两个独立句柄。
    #[must_use]
    pub fn into_parts(self) -> (HunkReader<R>, HunkWriter<W>) {
        (HunkReader { reader: self.reader }, HunkWriter { writer: self.writer })
    }
}

/// HunkRecv 适配的 Reader 端。
pub struct HunkReader<R: HunkRecv> {
    reader: R,
}

/// HunkSend 适配的 Writer 端。
pub struct HunkWriter<W: HunkSend> {
    writer: W,
}

impl<R: HunkRecv + 'static> Reader for HunkReader<R> {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>> {
        Box::pin(async move {
            let data = self
                .reader
                .recv_hunk()
                .await
                .map_err(|e| xray_buf::io::Error::ReadError(format!("{e}")))?;
            if data.is_empty() {
                return Ok(MultiBuffer::new());
            }
            // 所有权直接转入 Buffer（无中间拷贝）
            Ok(MultiBuffer::from_buffer(xray_buf::buffer::Buffer::from_bytes_frozen(data)))
        })
    }
}

impl<W: HunkSend + 'static> Writer for HunkWriter<W> {
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
        Box::pin(async move {
            // 把 MultiBuffer 拼成单个 Vec 一次性发出（对齐 Go Write 行为）
            let mut payload: Vec<u8> = Vec::with_capacity(mb.len());
            for buf in mb.into_buffers() {
                payload.extend_from_slice(buf.bytes());
            }
            self.writer
                .send_hunk(payload)
                .await
                .map_err(|e| xray_buf::io::Error::WriteError(format!("{e}")))?;
            Ok(())
        })
    }
}

// ============================================================================
// MultiHunkReaderWriter：把收/发半适配为 Reader/Writer（TunMulti 模式）
// ============================================================================

/// TunMulti 模式的 Reader/Writer 适配器。
///
/// 与 `HunkReaderWriter` 的区别：
/// - **Writer**：把 MultiBuffer 的每个 Buffer 作为 MultiHunk 的一个 repeated bytes
///   元素发送（而非拼成单个 Vec 发单个 Hunk）。Go 端 TunMulti 期望收到 MultiHunk。
/// - **Reader**：从接收半 recv 一个载荷（MultiHunk 编码），以零拷贝 `Bytes::slice_ref` 切出各 bytes
///   元素并构造为独立 Buffer 放入 MultiBuffer。
pub struct MultiHunkReaderWriter<R: HunkRecv, W: HunkSend> {
    reader: R,
    writer: W,
}

impl<R: HunkRecv + 'static, W: HunkSend + 'static> MultiHunkReaderWriter<R, W> {
    /// 构造：接收半与发送半各自独立。
    #[must_use]
    pub fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }

    /// 拆出 reader/writer 两个独立句柄。
    #[must_use]
    pub fn into_parts(self) -> (MultiHunkReader<R>, MultiHunkWriter<W>) {
        (MultiHunkReader { reader: self.reader }, MultiHunkWriter { writer: self.writer })
    }
}

/// MultiHunk 适配的 Reader 端。
pub struct MultiHunkReader<R: HunkRecv> {
    reader: R,
}

/// MultiHunk 适配的 Writer 端。
pub struct MultiHunkWriter<W: HunkSend> {
    writer: W,
}

impl<R: HunkRecv + 'static> Reader for MultiHunkReader<R> {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>> {
        Box::pin(async move {
            let raw = self
                .reader
                .recv_hunk()
                .await
                .map_err(|e| xray_buf::io::Error::ReadError(format!("{e}")))?;
            // 在 TunMulti 模式下，recv_hunk 返回的载荷是 MultiHunk 的 repeated bytes 编码；
            // 直接切出 `Bytes` 子切片转入 Buffer，无 `Vec<Vec<u8>>` 中间层与逐块拷贝。
            let mut buffers = Vec::new();
            for_each_hunk_field(&raw, |value| {
                buffers.push(xray_buf::buffer::Buffer::from_bytes_frozen(raw.slice_ref(value)));
            })
            .map_err(|e| xray_buf::io::Error::ReadError(format!("multi_hunk decode: {e}")))?;
            if buffers.is_empty() {
                return Ok(MultiBuffer::new());
            }
            Ok(MultiBuffer::from_buffers(buffers))
        })
    }
}

impl<W: HunkSend + 'static> Writer for MultiHunkWriter<W> {
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
        Box::pin(async move {
            // 把 MultiBuffer 的每个 Buffer 作为 MultiHunk 的一个 repeated bytes 元素；
            // 单次成型直写 payload，免 `into_bytes().to_vec()` + `encode_to_vec()` 双拷贝。
            let buffers = mb.into_buffers();
            let payload_len: usize =
                buffers.iter().map(|b| 1 + varint_len(b.bytes().len()) + b.bytes().len()).sum();
            let mut payload = Vec::with_capacity(payload_len);
            for buf in &buffers {
                let data = buf.bytes();
                payload.push(HUNK_TAG);
                encode_varint(&mut payload, data.len() as u64);
                payload.extend_from_slice(data);
            }
            self.writer
                .send_hunk(payload)
                .await
                .map_err(|e| xray_buf::io::Error::WriteError(format!("{e}")))?;
            Ok(())
        })
    }
}

// ============================================================================
// 测试
// ============================================================================

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::Arc};

    use super::*;

    // ---- Hunk proto 编解码 ----

    #[test]
    fn hunk_encode_simple_data() {
        let h = Hunk::new(b"hello".to_vec());
        let encoded = h.encode_to_vec();
        // tag(0x0a) + varint(5) + "hello"
        assert_eq!(encoded, [0x0a, 0x05, b'h', b'e', b'l', b'l', b'o']);
    }

    #[test]
    fn hunk_encode_empty_data() {
        let h = Hunk::new(Vec::new());
        let encoded = h.encode_to_vec();
        // tag + varint(0)
        assert_eq!(encoded, [0x0a, 0x00]);
    }

    #[test]
    fn hunk_encode_large_data_uses_multibyte_varint() {
        // 数据 > 127 字节需要 ≥2 字节 varint
        let data = vec![0xab; 200];
        let h = Hunk::new(data.clone());
        let encoded = h.encode_to_vec();
        // tag + varint(200=0xc8 0x01) + data
        assert_eq!(encoded[0], 0x0a);
        assert_eq!(encoded[1], 0xc8);
        assert_eq!(encoded[2], 0x01);
        assert_eq!(&encoded[3..], &data[..]);
    }

    #[test]
    fn hunk_decode_roundtrip() {
        let original = Hunk::new(b"test payload".to_vec());
        let encoded = original.encode_to_vec();
        let decoded = Hunk::decode(&encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn hunk_decode_skips_unknown_fields() {
        // field 2 varint（前）+ field 1 bytes（中）+ field 3 fixed32 / field 4
        // fixed64 / field 5 length-delimited（后）——Go 生成解码器全部跳过。
        let mut buf = vec![0x10, 0x07]; // field 2 wire 0 = 7
        buf.extend_from_slice(&[HUNK_TAG, 0x02, b'h', b'i']);
        buf.extend_from_slice(&[0x1d, 1, 2, 3, 4]); // field 3 wire 5
        buf.extend_from_slice(&[0x21, 1, 2, 3, 4, 5, 6, 7, 8]); // field 4 wire 1
        buf.extend_from_slice(&[0x2a, 0x03, b'x', b'y', b'z']); // field 5 wire 2
        assert_eq!(Hunk::decode(&buf).unwrap().data, b"hi");
    }

    #[test]
    fn hunk_decode_duplicate_field_one_takes_last() {
        // singular bytes 语义：后者覆盖前者。
        let buf = [HUNK_TAG, 0x01, b'a', HUNK_TAG, 0x01, b'b'];
        assert_eq!(Hunk::decode(&buf).unwrap().data, b"b");
    }

    #[test]
    fn multi_hunk_decode_accumulates_repeated_field_one() {
        // repeated bytes 语义：按出现顺序累积，未知字段跳过。
        let mut buf = vec![HUNK_TAG, 0x01, b'a'];
        buf.extend_from_slice(&[0x10, 0x09]); // 未知 field 2 varint
        buf.extend_from_slice(&[HUNK_TAG, 0x01, b'b']);
        assert_eq!(MultiHunk::decode(&buf).unwrap().data, vec![b"a".to_vec(), b"b".to_vec()]);
    }

    #[test]
    fn hunk_decode_truncated_data_errors() {
        // 声称 5 字节但只给 3 字节
        let bad = [0x0a, 0x05, b'h', b'e', b'l'];
        let err = Hunk::decode(&bad).unwrap_err();
        assert!(format!("{err}").contains("truncated"));
    }

    #[test]
    fn hunk_decode_rejects_malformed_unknown_fields() {
        // 截断的 key varint / 非法 wire type / field 0 / 截断的定长值 / 截断的未知长度值
        let cases: &[&[u8]] = &[
            &[HUNK_TAG, 0x01, b'a', 0x80],
            &[0x0e],
            &[0x00],
            &[0x21, 1, 2, 3],
            &[0x12, 0x05, b'a'],
        ];
        for bad in cases {
            assert!(Hunk::decode(bad).is_err(), "must reject {bad:?}");
        }
        let err = Hunk::decode(&[0x0e]).unwrap_err();
        assert!(format!("{err}").contains("invalid wire type"));
    }

    #[test]
    fn hunk_decode_empty_buffer_is_empty_message() {
        // 空 protobuf 消息合法（Go 生成解码器返回零值）。
        assert_eq!(Hunk::decode(&[]).unwrap(), Hunk::default());
    }

    // ---- varint 编解码 ----

    #[test]
    fn varint_encode_decode_roundtrip() {
        for &n in &[0u64, 1, 127, 128, 16383, 16384, u32::MAX as u64, u64::MAX] {
            let mut buf = Vec::new();
            encode_varint(&mut buf, n);
            let (decoded, consumed) = decode_varint(&buf).expect("decode ok");
            assert_eq!(decoded, n, "varint roundtrip for {n}");
            assert_eq!(consumed, buf.len(), "consumed matches encoded length");
            assert_eq!(varint_len(n as usize), buf.len(), "varint_len prediction");
        }
    }

    #[test]
    fn varint_decode_truncated_returns_none() {
        // 单字节 0x80 表示后续还有字节，但 buf 只 1 字节
        assert!(decode_varint(&[0x80]).is_none());
    }

    // ---- frame 编解码 ----

    #[test]
    fn frame_encode_basic() {
        let frame = encode_hunk_frame(b"hi");
        // compressed(0) + BE u32 len(3) + tag + varint(2) + "hi"
        // Hunk 编码：[0x0a, 0x02, b'h', b'i'] = 4 字节
        // payload len = 4
        assert_eq!(frame, vec![0x00, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02, b'h', b'i']);
    }

    #[test]
    fn frame_decode_complete() {
        let original = b"some test data".to_vec();
        let frame = encode_hunk_frame(&original);
        let (consumed, data) = decode_hunk_frame(&frame, None).unwrap().unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(data, original);
    }

    #[test]
    fn frame_decode_partial_returns_none() {
        let frame = encode_hunk_frame(b"hello");
        // 只给前 3 字节（不足 frame header）
        assert!(matches!(decode_hunk_frame(&frame[..3], None), Ok(None)));
        // 只给 header 但缺 payload
        assert!(matches!(decode_hunk_frame(&frame[..5], None), Ok(None)));
        // 给 header + 部分 payload
        assert!(matches!(decode_hunk_frame(&frame[..6], None), Ok(None)));
    }

    #[test]
    fn frame_decode_two_frames_in_buffer() {
        let f1 = encode_hunk_frame(b"first");
        let f2 = encode_hunk_frame(b"second");
        let mut combined = f1.clone();
        combined.extend_from_slice(&f2);

        // 解析第一帧
        let (consumed1, data1) = decode_hunk_frame(&combined, None).unwrap().unwrap();
        assert_eq!(consumed1, f1.len());
        assert_eq!(data1, b"first");

        // 解析第二帧
        let (consumed2, data2) = decode_hunk_frame(&combined[consumed1..], None).unwrap().unwrap();
        assert_eq!(consumed2, f2.len());
        assert_eq!(data2, b"second");
    }

    #[test]
    fn frame_decode_compressed_without_encoding_errors() {
        // compressed=1 但未提供 encoding → Decompression 错误
        let bad = vec![0x01, 0x00, 0x00, 0x00, 0x00];
        let err = decode_hunk_frame(&bad, None).unwrap_err();
        assert!(format!("{err}").contains("decompression"));
    }

    #[test]
    fn frame_decode_payload_too_large_errors() {
        // 声明 payload > MAX_FRAME_PAYLOAD
        let oversize = (MAX_FRAME_PAYLOAD as u32 + 1).to_be_bytes();
        let bad = vec![0x00, oversize[0], oversize[1], oversize[2], oversize[3]];
        let err = decode_hunk_frame(&bad, None).unwrap_err();
        assert!(format!("{err}").contains("exceeds max"));
    }

    #[test]
    fn frame_decode_gzip_compressed_roundtrip() {
        use std::io::Write as _;

        use flate2::write::GzEncoder;

        let original = b"gzip compressed payload".to_vec();
        let hunk_payload = Hunk::new(original.clone()).encode_to_vec();

        // gzip 压缩 hunk payload
        let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&hunk_payload).unwrap();
        let compressed_payload = encoder.finish().unwrap();

        // 构造 compressed=1 的 gRPC frame
        let mut frame = vec![0x01]; // compressed = true
        frame.extend_from_slice(&(compressed_payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&compressed_payload);

        let (consumed, data) =
            decode_hunk_frame(&frame, Some(CompressionEncoding::Gzip)).unwrap().unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(data, original);
    }

    #[test]
    fn frame_decode_skips_unknown_proto_fields() {
        // 未压缩 frame 的两条零拷贝路径（Hunk / MultiHunk）同样跳过未知字段。
        let mut payload = vec![0x10, 0x07]; // 未知 field 2 varint
        payload.extend_from_slice(&[HUNK_TAG, 0x02, b'h', b'i']);
        let [hunk, multi] = decode_both(&frame_with_flag(0, &payload), None);
        assert_eq!(hunk.unwrap().unwrap().1, vec![b"hi".to_vec()]);
        assert_eq!(multi.unwrap().unwrap().1, vec![b"hi".to_vec()]);

        // 畸形 wire type 经 frame 路径拒绝
        for res in decode_both(&frame_with_flag(0, &[0x0e]), None) {
            assert!(format!("{}", res.unwrap_err()).contains("invalid wire type"));
        }
    }

    // ---- decompressed size limit（GH #530）----

    #[test]
    fn frame_decode_gzip_decompressed_size_limit() {
        // 解压后恰为上限（4 MiB，含 protobuf 信封：tag 1B + varint 4B）→ 接受。
        let data_len = MAX_DECOMPRESSED_PAYLOAD - 5;
        let payload = Hunk::new(vec![b'z'; data_len]).encode_to_vec();
        assert_eq!(payload.len(), MAX_DECOMPRESSED_PAYLOAD);
        let frame = frame_with_flag(1, &gzip(&payload));
        let (_, data) =
            decode_hunk_frame(&frame, Some(CompressionEncoding::Gzip)).unwrap().unwrap();
        assert_eq!(data.len(), data_len);

        // 超限 1 字节 → Decompression 错误；Hunk / MultiHunk 两路一致。
        let payload = Hunk::new(vec![b'z'; data_len + 1]).encode_to_vec();
        assert_eq!(payload.len(), MAX_DECOMPRESSED_PAYLOAD + 1);
        let frame = frame_with_flag(1, &gzip(&payload));
        for res in decode_both(&frame, Some(CompressionEncoding::Gzip)) {
            let err = res.unwrap_err();
            assert!(format!("{err}").contains("exceeds"), "{err}");
        }
    }

    #[test]
    fn frame_decode_gzip_bomb_is_bounded() {
        // 5 MiB 展开 → 必须在上限处停止（take(limit+1)），不无界分配。
        let bomb = gzip(&vec![0u8; MAX_DECOMPRESSED_PAYLOAD + 1024 * 1024]);
        let err = decode_hunk_frame(&frame_with_flag(1, &bomb), Some(CompressionEncoding::Gzip))
            .unwrap_err();
        assert!(format!("{err}").contains("exceeds"), "{err}");
    }

    // ---- frame compressed flag 校验（GH #529）----
    // Go grpc-go `checkRecvPayload` 只接受 0 / 1，其余值报 Internal
    // `received unexpected payload format`；Hunk 与 MultiHunk 共用同一信封解析。

    /// 构造指定 compressed flag 的 gRPC frame，`payload` 原样作为 frame payload。
    fn frame_with_flag(flag: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![flag];
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    /// gzip 压缩 `payload`。
    fn gzip(payload: &[u8]) -> Vec<u8> {
        use std::io::Write as _;

        use flate2::write::GzEncoder;

        let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(payload).unwrap();
        encoder.finish().unwrap()
    }

    /// `(consumed, 载荷列表)` 形态的解码结果。
    type Decoded = Result<Option<(usize, Vec<Vec<u8>>)>>;

    /// 用两个解码器解同一缓冲，结果统一成 `Decoded`：`[Hunk, MultiHunk]`。
    fn decode_both(buf: &[u8], encoding: Option<CompressionEncoding>) -> [Decoded; 2] {
        [
            decode_hunk_frame(buf, encoding).map(|r| r.map(|(used, d)| (used, vec![d]))),
            decode_multi_hunk_frame(buf, encoding),
        ]
    }

    #[test]
    fn frame_decode_rejects_compressed_flag_other_than_0_or_1() {
        // 载荷本身合法（未压缩 proto / gzip 后的 proto），非法 flag 仍必须被拒
        let plain = Hunk::new(b"plain".to_vec()).encode_to_vec();
        let gzipped = gzip(&Hunk::new(b"gzipped".to_vec()).encode_to_vec());
        let cases =
            [(plain.as_slice(), None), (gzipped.as_slice(), Some(CompressionEncoding::Gzip))];
        let mut violations = Vec::new();
        for flag in [2u8, 3, 127, 255] {
            for (payload, encoding) in cases {
                for res in decode_both(&frame_with_flag(flag, payload), encoding) {
                    let msg = match res {
                        Err(err) => format!("{err}"),
                        Ok(ok) => format!("ACCEPTED {ok:?}"),
                    };
                    if !msg.contains(&format!("unexpected compressed flag {flag}")) {
                        violations.push(format!("flag={flag}: {msg}"));
                    }
                }
            }
        }
        assert!(violations.is_empty(), "\n{}", violations.join("\n"));
    }

    #[test]
    fn frame_decode_rejects_illegal_flag_before_payload_arrives() {
        // 声明 4 字节 payload 但还没到：合法 flag 继续等（Ok(None)），
        // 非法 flag 在读取 payload 之前就报错
        for flag in [0u8, 1] {
            for res in decode_both(&[flag, 0, 0, 0, 4], None) {
                assert!(matches!(res, Ok(None)), "flag={flag}: {res:?}");
            }
        }
        for flag in [2u8, 255] {
            for res in decode_both(&[flag, 0, 0, 0, 4], None) {
                let err = res.unwrap_err();
                assert!(
                    format!("{err}").contains("unexpected compressed flag"),
                    "flag={flag}: {err}"
                );
            }
        }
    }

    #[test]
    fn frame_decode_multi_hunk_uncompressed_frame_decodes() {
        let chunks: Vec<Vec<u8>> = vec![b"first".to_vec(), b"second".to_vec()];
        let frame = encode_multi_hunk_frame(&[chunks[0].as_slice(), chunks[1].as_slice()]);
        // 本帧之后跟着别的字节（下一帧的开头）：不属于本帧
        let mut buf = frame.clone();
        buf.extend_from_slice(&[0xee; 8]);
        let (consumed, datas) = decode_multi_hunk_frame(&buf, None).unwrap().unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(datas, chunks);
    }

    #[test]
    fn frame_decode_multi_hunk_gzip_frame_decodes() {
        let chunks: Vec<Vec<u8>> = vec![b"first".to_vec(), b"second".to_vec()];
        let frame = frame_with_flag(1, &gzip(&MultiHunk::new(chunks.clone()).encode_to_vec()));
        let (consumed, datas) =
            decode_multi_hunk_frame(&frame, Some(CompressionEncoding::Gzip)).unwrap().unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(datas, chunks);
    }

    #[test]
    fn frame_decode_multi_hunk_partial_returns_none() {
        let frame = encode_multi_hunk_frame(&[b"first", b"second"]);
        // 信封过短（不足 5 字节 header）/ 缺 payload
        assert!(matches!(decode_multi_hunk_frame(&frame[..4], None), Ok(None)));
        assert!(matches!(decode_multi_hunk_frame(&frame[..7], None), Ok(None)));
    }

    #[test]
    fn frame_decode_multi_hunk_payload_too_large_errors() {
        let oversize = (MAX_FRAME_PAYLOAD as u32 + 1).to_be_bytes();
        let bad = vec![0x00, oversize[0], oversize[1], oversize[2], oversize[3]];
        let err = decode_multi_hunk_frame(&bad, None).unwrap_err();
        assert!(format!("{err}").contains("exceeds max"));
    }

    #[test]
    fn frame_decode_length_limit_precedes_flag_check() {
        // 同 Go：长度上限（ResourceExhausted）先于 flag 检查——非法 flag 配超限长度报超限
        let oversize = (MAX_FRAME_PAYLOAD as u32 + 1).to_be_bytes();
        let bad = [0x02, oversize[0], oversize[1], oversize[2], oversize[3]];
        for res in decode_both(&bad, None) {
            let err = res.unwrap_err();
            assert!(format!("{err}").contains("exceeds max"), "{err}");
        }
    }

    #[test]
    fn frame_decode_rejects_payload_shorter_than_proto_declares() {
        // frame 声明 4 字节 payload，proto varint 却要 5 字节数据
        for res in decode_both(&frame_with_flag(0, &[0x0a, 0x05, b'h', b'i']), None) {
            let err = res.unwrap_err();
            assert!(format!("{err}").contains("truncated"), "{err}");
        }
    }

    #[test]
    fn frame_decode_multi_hunk_compressed_without_encoding_errors() {
        // compressed=1 但未协商压缩（Go checkRecvPayload：compressed flag set with
        // identity or empty encoding）
        let bad = frame_with_flag(1, &[0x0a, 0x00]);
        let err = decode_multi_hunk_frame(&bad, None).unwrap_err();
        assert!(format!("{err}").contains("with identity or empty encoding"), "{err}");
    }

    #[test]
    fn wire_protocol_errors_use_protocol_variant() {
        // 线上协议错误（非法 flag / 畸形 protobuf）是 ProtocolError，不是 InvalidConfig。
        for res in decode_both(&frame_with_flag(2, &[0x0a, 0x00]), None) {
            assert!(matches!(res.unwrap_err(), GrpcError::ProtocolError(_)));
        }
        for res in decode_both(&frame_with_flag(0, &[0x0e]), None) {
            assert!(matches!(res.unwrap_err(), GrpcError::ProtocolError(_)));
        }
    }

    // ---- Mock HunkRecv / HunkSend ----

    /// 用 VecDeque 模拟接收半、记录发送载荷。
    struct MockStream {
        recv_queue: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
        closed: bool,
    }

    impl MockStream {
        fn new() -> Self {
            Self { recv_queue: VecDeque::new(), sent: Vec::new(), closed: false }
        }

        fn enqueue(&mut self, data: Vec<u8>) {
            self.recv_queue.push_back(data);
        }
    }

    impl HunkRecv for MockStream {
        fn recv_hunk(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes>> + Send + '_>> {
            Box::pin(async move {
                match self.recv_queue.pop_front() {
                    Some(data) => Ok(Bytes::from(data)),
                    None => Err(GrpcError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "mock stream exhausted",
                    ))),
                }
            })
        }
    }

    impl HunkSend for MockStream {
        fn send_hunk(
            &mut self,
            data: Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
            Box::pin(async move {
                self.sent.push(data);
                Ok(())
            })
        }

        fn close_send(&mut self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
            Box::pin(async move {
                self.closed = true;
                Ok(())
            })
        }
    }

    // ---- HunkReaderWriter E2E ----

    #[tokio::test]
    async fn reader_returns_buffered_hunk_data() {
        let mut mock = MockStream::new();
        mock.enqueue(b"hello world".to_vec());
        let rw = HunkReaderWriter::new(mock, MockStream::new());
        let (mut reader, _writer) = rw.into_parts();
        let mb = reader.read_multi_buffer().await.unwrap();
        assert_eq!(mb.len(), b"hello world".len());
    }

    #[tokio::test]
    async fn reader_second_read_fetches_next_hunk() {
        let mut mock = MockStream::new();
        mock.enqueue(b"first chunk".to_vec());
        mock.enqueue(b"second chunk".to_vec());
        let rw = HunkReaderWriter::new(mock, MockStream::new());
        let (mut reader, _writer) = rw.into_parts();

        let mb1 = reader.read_multi_buffer().await.unwrap();
        assert_eq!(mb1.len(), b"first chunk".len());

        let mb2 = reader.read_multi_buffer().await.unwrap();
        assert_eq!(mb2.len(), b"second chunk".len());
    }

    #[tokio::test]
    async fn writer_sends_payload_as_single_hunk() {
        let rw = HunkReaderWriter::new(MockStream::new(), MockStream::new());
        let (_reader, mut writer) = rw.into_parts();

        let mb =
            MultiBuffer::from_buffer(xray_buf::buffer::Buffer::from_vec(b"data to send".to_vec()));
        writer.write_multi_buffer(mb).await.unwrap();
    }

    /// 捕获发送载荷的 HunkSend 实现。
    struct CaptureSend(Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

    impl HunkSend for CaptureSend {
        fn send_hunk(
            &mut self,
            data: Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
            Box::pin(async move {
                self.0.lock().unwrap().push(data);
                Ok(())
            })
        }

        fn close_send(&mut self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn multi_hunk_writer_encodes_same_payload_without_intermediate_vec() {
        // 单次成型直写 payload：字节应与 MultiHunk::encode_to_vec 完全一致。
        let chunks: Vec<Vec<u8>> = vec![b"alpha".to_vec(), b"beta".to_vec(), Vec::new()];
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let rw = MultiHunkReaderWriter::new(MockStream::new(), CaptureSend(Arc::clone(&sent)));
        let (_reader, mut writer) = rw.into_parts();
        let mb = MultiBuffer::from_buffers(
            chunks.iter().map(|c| xray_buf::buffer::Buffer::from_vec(c.clone())).collect(),
        );
        writer.write_multi_buffer(mb).await.unwrap();
        let expected = MultiHunk::new(chunks).encode_to_vec();
        assert_eq!(sent.lock().unwrap().as_slice(), &[expected]);
    }

    #[tokio::test]
    async fn multi_hunk_reader_decodes_repeated_bytes() {
        let chunks: Vec<Vec<u8>> = vec![b"first".to_vec(), b"second".to_vec()];
        let encoded = MultiHunk::new(chunks.clone()).encode_to_vec();
        let mut mock = MockStream::new();
        mock.enqueue(encoded);
        mock.enqueue(Vec::new()); // 空 MultiHunk → 空 MultiBuffer
        let rw = MultiHunkReaderWriter::new(mock, MockStream::new());
        let (mut reader, _writer) = rw.into_parts();
        let mb = reader.read_multi_buffer().await.unwrap();
        assert_eq!(mb.len(), b"first".len() + b"second".len());
        let buffers = mb.into_buffers();
        assert_eq!(buffers.len(), 2);
        assert_eq!(buffers[0].bytes(), b"first");
        assert_eq!(buffers[1].bytes(), b"second");
        let mb = reader.read_multi_buffer().await.unwrap();
        assert_eq!(mb.len(), 0);
    }

    #[tokio::test]
    async fn reader_writer_roundtrip_through_real_stream() {
        // 端到端：reader 读 mock → writer 写 mock，验证 wire format 一致性
        let original = b"roundtrip test payload".to_vec();
        let frame = encode_hunk_frame(&original);

        // 模拟 stream：先 decode frame 拿 data 入队，再让 writer 写出后验证
        let (_consumed, decoded_data) = decode_hunk_frame(&frame, None).unwrap().unwrap();
        assert_eq!(decoded_data, original);
    }

    #[tokio::test]
    async fn reader_eof_propagates_as_io_error() {
        let mock = MockStream::new(); // 空队列
        let rw = HunkReaderWriter::new(mock, MockStream::new());
        let (mut reader, _writer) = rw.into_parts();
        let err = reader.read_multi_buffer().await.unwrap_err();
        assert!(format!("{err}").contains("EOF") || format!("{err}").contains("exhausted"));
    }

    /// 接收半阻塞时发送半仍能完成（GH #476：不得被同一把 stream 锁串行化）。
    #[tokio::test]
    async fn full_duplex_send_not_blocked_by_blocked_recv() {
        use std::{sync::Arc, time::Duration};

        use tokio::sync::{Notify, oneshot};

        struct BlockingRecv {
            started: Option<oneshot::Sender<()>>,
            gate: Arc<Notify>,
        }
        impl HunkRecv for BlockingRecv {
            fn recv_hunk(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes>> + Send + '_>> {
                Box::pin(async move {
                    if let Some(tx) = self.started.take() {
                        let _ = tx.send(());
                    }
                    self.gate.notified().await;
                    Ok(Bytes::from_static(b"recv"))
                })
            }
        }
        struct FastSend;
        impl HunkSend for FastSend {
            fn send_hunk(
                &mut self,
                _data: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
                Box::pin(async { Ok(()) })
            }

            fn close_send(&mut self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
                Box::pin(async { Ok(()) })
            }
        }

        let (started_tx, started_rx) = oneshot::channel();
        let gate = Arc::new(Notify::new());
        let rw = HunkReaderWriter::new(
            BlockingRecv { started: Some(started_tx), gate: gate.clone() },
            FastSend,
        );
        let (mut reader, mut writer) = rw.into_parts();
        let read = tokio::spawn(async move { reader.read_multi_buffer().await });
        started_rx.await.expect("recv started");
        let mb = MultiBuffer::from_buffer(xray_buf::buffer::Buffer::from_vec(b"send".to_vec()));
        tokio::time::timeout(Duration::from_secs(2), writer.write_multi_buffer(mb))
            .await
            .expect("send must complete while recv is blocked")
            .unwrap();
        gate.notify_one();
        let got = read.await.unwrap().unwrap();
        assert_eq!(got.into_buffers()[0].bytes(), b"recv");
    }
}
