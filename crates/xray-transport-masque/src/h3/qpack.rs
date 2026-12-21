//! 最小 QPACK 编解码（RFC 9204）：静态表 + 字面量表示，动态表恒禁用（容量 0）。
//!
//! 供 [`super`] 手工 HTTP/3 请求/响应头读写使用；h3 crate 0.0.8 的 `Protocol` 枚举
//! 只含 webtransport/connect-udp，无法承载 CONNECT-IP 的 `:protocol=connect-ip`，
//! 故本 crate 自行实现 HTTP/3 帧与 QPACK 头块（复用 quinn 做 QUIC 传输）。
//!
//! - 编码：全部走字面量名/字面量值（H 位 0），无动态表。
//! - 解码：静态索引、静态名引用、字面量名（含 Huffman 名称/值）三种轨道；动态表 任何引用（Required
//!   Insert Count ≠ 0 / T=0）即协议违规硬错（本端广告容量 0）。

use std::sync::LazyLock;

use crate::error::{MasqueError, Result};

/// RFC 9204 Appendix A 静态表（99 条，index = 数组下标）。
pub(super) static STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// HPACK/QPACK 共享 Huffman 码表（RFC 7541 Appendix B；256 符号）。
const HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFFMAN_CODE_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// `(码长, 码值) → 符号` 查找表（规范码前缀性质；构建一次）。
static HUFFMAN_LOOKUP: LazyLock<std::collections::HashMap<(u8, u32), u8>> = LazyLock::new(|| {
    let mut map = std::collections::HashMap::with_capacity(256);
    for (sym, (&code, &len)) in HUFFMAN_CODES.iter().zip(HUFFMAN_CODE_LENGTHS.iter()).enumerate() {
        map.insert((len, code), sym as u8);
    }
    map
});

fn qpack_err(msg: impl Into<String>) -> MasqueError {
    MasqueError::Protocol(format!("masque h3: qpack: {}", msg.into()))
}

/// RFC 9000 varint 解析（H3 帧类型/长度、胶囊帧头、QUIC DATAGRAM qsid 同形）。
pub(crate) fn read_varint(cur: &mut &[u8]) -> Option<u64> {
    let first = *cur.first()?;
    *cur = &cur[1..];
    let total = 1usize << usize::from(first >> 6);
    if cur.len() < total - 1 {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &cur[..total - 1] {
        value = (value << 8) | u64::from(*byte);
    }
    *cur = &cur[total - 1..];
    Some(value)
}

/// RFC 9000 varint 编码（最短形态）。
pub(crate) fn write_varint(out: &mut Vec<u8>, value: u64) {
    if value < 0x40 {
        out.push(value as u8);
    } else if value < 0x4000 {
        out.push(0x40 | (value >> 8) as u8);
        out.push(value as u8);
    } else if value < 0x4000_0000 {
        out.push(0x80 | (value >> 24) as u8);
        out.extend_from_slice(&(value as u32).to_be_bytes()[1..]);
    } else {
        out.push(0xc0 | (value >> 56) as u8);
        out.extend_from_slice(&value.to_be_bytes()[1..]);
    }
}

pub(crate) fn varint_len(value: u64) -> usize {
    if value < 0x40 {
        1
    } else if value < 0x4000 {
        2
    } else if value < 0x4000_0000 {
        4
    } else {
        8
    }
}

/// HPACK/QPACK 前缀整数解析（RFC 7541 §5.1 / RFC 9204 §4.1.1）。
///
/// `first` 的首字节已取出（其低位 `prefix_bits` 位为前缀），`cur` 指向后续字节。
fn read_prefixed_int(mut value: u64, prefix_bits: u8, cur: &mut &[u8]) -> Option<u64> {
    let max = (1u64 << prefix_bits) - 1;
    if value < max {
        return Some(value);
    }
    let mut shift = 0u32;
    loop {
        let byte = *cur.first()?;
        *cur = &cur[1..];
        let chunk = u64::from(byte & 0x7f);
        value = value.checked_add(chunk << shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn write_prefixed_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut value: u64) {
    let max = (1u64 << prefix_bits) - 1;
    if value < max {
        out.push(first_mask | value as u8);
        return;
    }
    out.push(first_mask | max as u8);
    value -= max;
    while value >= 128 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// 读一个带 H 位与 7 位前缀长度的字符串（RFC 9204 §4.1.2）。
fn read_string(cur: &mut &[u8]) -> Result<String> {
    let first = *cur.first().ok_or_else(|| qpack_err("truncated string"))?;
    *cur = &cur[1..];
    let huffman = first & 0x80 != 0;
    let len = usize::try_from(
        read_prefixed_int(u64::from(first & 0x7f), 7, cur)
            .ok_or_else(|| qpack_err("truncated string length"))?,
    )
    .map_err(|_| qpack_err("string length overflow"))?;
    if cur.len() < len {
        return Err(qpack_err("truncated string payload"));
    }
    let raw = &cur[..len];
    *cur = &cur[len..];
    let bytes = if huffman { huffman_decode(raw)? } else { raw.to_vec() };
    String::from_utf8(bytes).map_err(|_| qpack_err("non-utf8 string"))
}

fn write_string(out: &mut Vec<u8>, s: &[u8]) {
    write_prefixed_int(out, 0x00, 7, s.len() as u64);
    out.extend_from_slice(s);
}

/// 头部块编码：全部「字面量字段行（字面量名）」，H 位 0。
/// 前缀 = Required Insert Count 0 + Delta Base 0（动态表禁用形态）。
pub(super) fn encode_header_block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + fields.len() * 24);
    out.push(0x00); // Required Insert Count = 0
    out.push(0x00); // Delta Base = 0, S = 0
    for (name, value) in fields {
        // Literal Field Line With Literal Name: 001 N H NameLen(3+)
        write_prefixed_int(&mut out, 0x20, 3, name.len() as u64);
        out.extend_from_slice(name.as_bytes());
        write_string(&mut out, value.as_bytes());
    }
    out
}

/// 头部块解码：静态索引 / 静态名引用 / 字面量（Huffman 支持）。
/// 动态表任何引用（RIC ≠ 0 / T=0 的索引）= 协议违规 Err。
pub(super) fn decode_header_block(mut block: &[u8]) -> Result<Vec<(String, String)>> {
    let Some(ric_first) = block.first().copied() else {
        return Err(qpack_err("empty field section"));
    };
    block = &block[1..];
    let ric = read_prefixed_int(u64::from(ric_first), 8, &mut block)
        .ok_or_else(|| qpack_err("truncated required insert count"))?;
    if ric != 0 {
        return Err(qpack_err("dynamic table in use (required insert count != 0)"));
    }
    let Some(delta_first) = block.first().copied() else {
        return Err(qpack_err("truncated delta base"));
    };
    block = &block[1..];
    let _delta = read_prefixed_int(u64::from(delta_first & 0x7f), 7, &mut block)
        .ok_or_else(|| qpack_err("truncated delta base"))?;

    let mut fields = Vec::new();
    while !block.is_empty() {
        let first = block[0];
        block = &block[1..];
        if first & 0x80 != 0 {
            // Indexed Field Line: 1 T Index(6+)
            if first & 0x40 == 0 {
                return Err(qpack_err("dynamic table index reference"));
            }
            let idx = usize::try_from(
                read_prefixed_int(u64::from(first & 0x3f), 6, &mut block)
                    .ok_or_else(|| qpack_err("truncated index"))?,
            )
            .map_err(|_| qpack_err("index overflow"))?;
            let (name, value) =
                STATIC_TABLE.get(idx).ok_or_else(|| qpack_err("static index out of range"))?;
            fields.push(((*name).to_owned(), (*value).to_owned()));
        } else if first & 0xc0 == 0x40 {
            // Literal Field Line With Name Reference: 01 N T NameIndex(4+)
            if first & 0x10 == 0 {
                return Err(qpack_err("dynamic table name reference"));
            }
            let idx = usize::try_from(
                read_prefixed_int(u64::from(first & 0x0f), 4, &mut block)
                    .ok_or_else(|| qpack_err("truncated name index"))?,
            )
            .map_err(|_| qpack_err("name index overflow"))?;
            let (name, _) =
                STATIC_TABLE.get(idx).ok_or_else(|| qpack_err("static name index out of range"))?;
            let value = read_string(&mut block)?;
            fields.push(((*name).to_owned(), value));
        } else if first & 0xe0 == 0x20 {
            // Literal Field Line With Literal Name: 001 N H NameLen(3+)
            let huffman = first & 0x08 != 0;
            let raw_len = read_prefixed_int(u64::from(first & 0x07), 3, &mut block)
                .ok_or_else(|| qpack_err("truncated name length"))?;
            let name_len =
                usize::try_from(raw_len).map_err(|_| qpack_err("name length overflow"))?;
            if block.len() < name_len {
                return Err(qpack_err("truncated literal name"));
            }
            let raw_name = &block[..name_len];
            block = &block[name_len..];
            let name_bytes = if huffman { huffman_decode(raw_name)? } else { raw_name.to_vec() };
            let name =
                String::from_utf8(name_bytes).map_err(|_| qpack_err("non-utf8 literal name"))?;
            let value = read_string(&mut block)?;
            fields.push((name, value));
        } else {
            // 动态表后续表示（post-base 索引/名字引用）：容量 0，出现即违约。
            return Err(qpack_err("unsupported field line representation (dynamic table)"));
        }
    }
    Ok(fields)
}

/// HPACK/QPACK Huffman 解码（RFC 7541 Appendix B 规范码）。
fn huffman_decode(src: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len().saturating_mul(2));
    let mut code = 0u32;
    let mut len = 0u8;
    for &byte in src {
        for bit in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> bit) & 1);
            len = len.saturating_add(1);
            if let Some(&sym) = HUFFMAN_LOOKUP.get(&(len, code)) {
                out.push(sym);
                code = 0;
                len = 0;
            } else if len >= 30 {
                return Err(qpack_err("invalid huffman code"));
            }
        }
    }
    // 余数必须为 EOS 前缀填充：≤7 位且全 1（RFC 7541 §6.2）。
    if len > 0 {
        let pad = (1u32 << len) - 1;
        if code != pad || len > 7 {
            return Err(qpack_err("huffman bad padding"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用 Huffman 编码（生产编码器恒 H=0）。
    fn huffman_encode(src: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc = 0u64;
        let mut len = 0u32;
        for &sym in src {
            let l = u32::from(HUFFMAN_CODE_LENGTHS[usize::from(sym)]);
            acc = (acc << l) | u64::from(HUFFMAN_CODES[usize::from(sym)]);
            len += l;
            while len >= 8 {
                len -= 8;
                out.push((acc >> len) as u8);
                acc &= (1u64 << len) - 1;
            }
        }
        if len > 0 {
            out.push(((acc << (8 - len)) | ((1u64 << (8 - len)) - 1)) as u8);
        }
        out
    }

    #[test]
    fn static_table_is_rfc9204_appendix_a() {
        assert_eq!(STATIC_TABLE.len(), 99);
        assert_eq!(STATIC_TABLE[0], (":authority", ""));
        assert_eq!(STATIC_TABLE[15], (":method", "CONNECT"));
        assert_eq!(STATIC_TABLE[25], (":status", "200"));
        assert_eq!(STATIC_TABLE[95], ("user-agent", ""));
    }

    #[test]
    fn varint_roundtrip_all_widths() {
        for value in [0u64, 63, 64, 16383, 16384, 1_048_575, 1_048_576, 0xffff_ffff] {
            let mut buf = Vec::new();
            write_varint(&mut buf, value);
            let mut cur = buf.as_slice();
            let back = read_varint(&mut cur).expect("parse");
            assert_eq!(back, value, "varint roundtrip {value}");
            assert!(cur.is_empty(), "varint consumed fully");
            assert_eq!(varint_len(value), buf.len());
        }
    }

    #[test]
    fn prefixed_int_roundtrip_small_and_large() {
        for (bits, values) in [
            (3u8, vec![0u64, 6, 7, 8, 200]),
            (4, vec![0, 14, 15, 16, 5000]),
            (6, vec![0, 62, 63, 64, 100000]),
            (7, vec![0, 126, 127, 128, 999999]),
        ] {
            for v in values {
                let mut buf = Vec::new();
                write_prefixed_int(&mut buf, 0, bits, v);
                let first = buf[0];
                let mut cur = &buf[1..];
                let got = read_prefixed_int(
                    u64::from(first & ((1u16 << bits) - 1) as u8),
                    bits,
                    &mut cur,
                )
                .expect("decode");
                assert_eq!(got, v, "bits={bits} value={v}");
                assert!(cur.is_empty());
            }
        }
    }

    #[test]
    fn header_block_roundtrip() {
        let fields = [
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "masque.example:443"),
            (":path", "/.well-known/masque/ip/*/*/"),
            (":protocol", "connect-ip"),
            ("capsule-protocol", "?1"),
            ("user-agent", "chrome"),
            ("x-long", &"a".repeat(200)),
            ("x-empty", ""),
        ];
        let block = encode_header_block(&fields);
        let decoded = decode_header_block(&block).expect("decode");
        let expect: Vec<(String, String)> =
            fields.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect();
        assert_eq!(decoded, expect);
        assert!(fields.iter().any(|(n, _)| n.len() == 7), "exercise multi-byte name length");
    }

    #[test]
    fn huffman_value_roundtrip_via_static_name_ref() {
        // Literal Field Line With Name Reference: 01 0 1 (static, N=0) idx 95 (user-agent)
        let mut block = vec![0x00, 0x00];
        write_prefixed_int(&mut block, 0x50, 4, 95);
        let encoded = huffman_encode(b"chrome");
        assert!(encoded.len() < b"chrome".len());
        write_prefixed_int(&mut block, 0x80, 7, encoded.len() as u64);
        block.extend_from_slice(&encoded);
        let decoded = decode_header_block(&block).expect("decode");
        assert_eq!(decoded, vec![("user-agent".to_owned(), "chrome".to_owned())]);
    }

    #[test]
    fn huffman_literal_name_and_value_roundtrip() {
        let name_enc = huffman_encode(b":protocol");
        let val_enc = huffman_encode(b"connect-ip");
        let mut block = vec![0x00, 0x00];
        // 001 N H NameLen(3+): N=0, H=1 => 0x20|0x08|...
        write_prefixed_int(&mut block, 0x28, 3, name_enc.len() as u64);
        block.extend_from_slice(&name_enc);
        write_prefixed_int(&mut block, 0x80, 7, val_enc.len() as u64);
        block.extend_from_slice(&val_enc);
        let decoded = decode_header_block(&block).expect("decode");
        assert_eq!(decoded, vec![(":protocol".to_owned(), "connect-ip".to_owned())]);
    }

    #[test]
    fn static_indexed_line_decodes() {
        let mut block = vec![0x00, 0x00];
        write_prefixed_int(&mut block, 0xc0, 6, 15); // :method CONNECT
        write_prefixed_int(&mut block, 0xc0, 6, 25); // :status 200
        let decoded = decode_header_block(&block).expect("decode");
        assert_eq!(
            decoded,
            vec![
                (":method".to_owned(), "CONNECT".to_owned()),
                (":status".to_owned(), "200".to_owned())
            ]
        );
    }

    #[test]
    fn dynamic_reference_rejected() {
        let err = decode_header_block(&[0x01, 0x00]).expect_err("ric!=0 rejected");
        assert!(err.to_string().contains("dynamic table"), "{err}");
        let err =
            decode_header_block(&[0x00, 0x00, 0x80 | 15]).expect_err("dynamic index rejected");
        assert!(err.to_string().contains("dynamic"), "{err}");
        // Literal name ref with T=0 (dynamic): 01 N T = 0x40.
        let err =
            decode_header_block(&[0x00, 0x00, 0x40, 0x01, 0x00]).expect_err("dynamic name ref");
        assert!(err.to_string().contains("dynamic"), "{err}");
    }
}
