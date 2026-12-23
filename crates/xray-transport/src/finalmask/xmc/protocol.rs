//! # Minecraft 协议原语（对应 Go `xmc/protocol.go`）
//!
//! 提供 VarInt / String / Bytes / UnsignedShort / Long / UUID 读写函数 + packet IO。
//! 不用 trait 抽象，直接函数对 `io::Read`/`io::Write` 操作。

use std::io::{self, Read, Write};

/// VarInt 上限 5 字节（int32, 7-bit 编码）。
const VARINT_MAX_BYTES: usize = 5;
/// String 长度上限（MC 协议约束）。
const STRING_MAX: i32 = 4096;
/// Bytes 长度上限。
const BYTES_MAX: i32 = 1024;
/// 单包 payload 上限（1 MiB，对应 Go f781c687 `1024*1024`）。
pub(crate) const PACKET_DATA_MAX: i32 = 1024 * 1024;

#[inline]
fn read_byte<R: Read>(r: &mut R) -> io::Result<u8> {
    let mut buf = [0u8; 1];
    r.read_exact(&mut buf)?;
    Ok(buf[0])
}

/// 读 Minecraft VarInt（带符号 int32，7-bit 编码，最多 5 字节）。
pub fn read_varint<R: Read>(r: &mut R) -> io::Result<i32> {
    const SEGMENT_BITS: u8 = 0x7F;
    const CONTINUE_BIT: u8 = 0x80;

    let mut value: i32 = 0;
    let mut position: i32 = 0;
    for _ in 0..VARINT_MAX_BYTES {
        let b = read_byte(r)?;
        value |= i32::from(b & SEGMENT_BITS) << position;
        if b & CONTINUE_BIT == 0 {
            return Ok(value);
        }
        position += 7;
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "xmc varint too large"))
}

/// 写 Minecraft VarInt。
pub fn write_varint<W: Write>(w: &mut W, mut value: i32) -> io::Result<()> {
    const SEGMENT_BITS: u8 = 0x7F;
    const CONTINUE_BIT: u8 = 0x80;
    loop {
        let mut b = (value & i32::from(SEGMENT_BITS)) as u8;
        value >>= 7;
        if value != 0 {
            b |= CONTINUE_BIT;
        }
        w.write_all(&[b])?;
        if value == 0 {
            return Ok(());
        }
    }
}

/// VarInt 编码后字节数。
pub fn varint_size(mut value: i32) -> usize {
    let mut size = 0;
    loop {
        size += 1;
        value >>= 7;
        if value == 0 {
            return size;
        }
    }
}

/// 读 MC String（VarInt 长度前缀 + UTF-8 字节）。
pub fn read_string<R: Read>(r: &mut R) -> io::Result<String> {
    let len = read_varint(r)?;
    if !(0..=STRING_MAX).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("xmc string bad length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// 写 MC String。
pub fn write_string<W: Write>(w: &mut W, s: &str) -> io::Result<()> {
    let bytes = s.as_bytes();
    write_varint(w, bytes.len() as i32)?;
    w.write_all(bytes)
}

/// 读 MC Bytes（VarInt 长度前缀；对齐 Go `Bytes.readFrom` 拒绝 length >= 1024）。
pub fn read_bytes<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let len = read_varint(r)?;
    if !(0..BYTES_MAX).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("xmc bytes bad length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// 写 MC Bytes。
pub fn write_bytes<W: Write>(w: &mut W, b: &[u8]) -> io::Result<()> {
    write_varint(w, b.len() as i32)?;
    w.write_all(b)
}

/// 读 MC UnsignedShort（2 字节大端）。
pub fn read_u16_be<R: Read>(r: &mut R) -> io::Result<u16> {
    let mut buf = [0u8; 2];
    r.read_exact(&mut buf)?;
    Ok(u16::from_be_bytes(buf))
}

/// 写 MC UnsignedShort。
pub fn write_u16_be<W: Write>(w: &mut W, v: u16) -> io::Result<()> {
    w.write_all(&v.to_be_bytes())
}

/// 读 MC Long（8 字节大端 i64；Keep Alive id / Status Ping payload）。
pub fn read_i64_be<R: Read>(r: &mut R) -> io::Result<i64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(i64::from_be_bytes(buf))
}

/// 读 MC Int（4 字节大端 i32；Configuration Ping/Pong id，不是 VarInt）。
pub fn read_i32_be<R: Read>(r: &mut R) -> io::Result<i32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(i32::from_be_bytes(buf))
}

/// 写 MC Int（4 字节大端 i32）。
pub fn write_i32_be<W: Write>(w: &mut W, v: i32) -> io::Result<()> {
    w.write_all(&v.to_be_bytes())
}

/// 写 MC Long。
pub fn write_i64_be<W: Write>(w: &mut W, v: i64) -> io::Result<()> {
    w.write_all(&v.to_be_bytes())
}

/// 读 MC Boolean（1 字节，仅 0/1；对应 Go `Boolean.readFrom` 拒绝 >1）。
pub fn read_bool<R: Read>(r: &mut R) -> io::Result<bool> {
    let b = read_byte(r)?;
    if b > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("xmc boolean invalid value: {b}"),
        ));
    }
    Ok(b == 1)
}

/// 写 MC Boolean（1 字节）。
pub fn write_bool<W: Write>(w: &mut W, v: bool) -> io::Result<()> {
    w.write_all(&[u8::from(v)])
}

/// 读 MC UUID（16 字节固定长度）。
pub fn read_uuid<R: Read>(r: &mut R) -> io::Result<[u8; 16]> {
    let mut buf = [0u8; 16];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// 写 MC UUID。
pub fn write_uuid<W: Write>(w: &mut W, u: &[u8; 16]) -> io::Result<()> {
    w.write_all(u)
}

/// 读 MC packet（VarInt 总长 + VarInt ID + payload）。
///
/// 返回 `(packet_id, payload)`，payload 长度已校验 ≤ 32 KiB。
pub fn read_packet<R: Read>(r: &mut R) -> io::Result<(i32, Vec<u8>)> {
    let packet_length = read_varint(r)?;
    let packet_id = read_varint(r)?;
    let id_size = varint_size(packet_id) as i32;
    // 同步版与异步版（conn.rs）同款 checked_sub：packet_length < id_size 时
    // i32 减法在 debug 构建会 panic（未认证可得路径禁 panic）。
    let data_length = packet_length
        .checked_sub(id_size)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "xmc packet length underflow"))?;
    if !(0..=PACKET_DATA_MAX).contains(&data_length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("xmc packet bad data length: {data_length}"),
        ));
    }
    let mut data = vec![0u8; data_length as usize];
    r.read_exact(&mut data)?;
    Ok((packet_id, data))
}

/// 写 MC packet（先序列化 fields 到 payload，再写 VarInt 总长 + VarInt ID + payload）。
///
/// `payload` 是已序列化好的字段内容。
pub fn write_packet<W: Write>(w: &mut W, packet_id: i32, payload: &[u8]) -> io::Result<()> {
    let id_size = varint_size(packet_id);
    let total_len = id_size + payload.len();
    write_varint(w, total_len as i32)?;
    write_varint(w, packet_id)?;
    w.write_all(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0i32, 1, 127, 128, 255, 16384, 2147483647] {
            let mut buf = Vec::new();
            write_varint(&mut buf, v).unwrap();
            let mut reader = &buf[..];
            let got = read_varint(&mut reader).unwrap();
            assert_eq!(got, v, "varint roundtrip {v}");
        }
    }

    #[test]
    fn varint_size_matches_encoding() {
        for v in [0i32, 1, 127, 128, 16384, 2097151, 268435455] {
            let mut buf = Vec::new();
            write_varint(&mut buf, v).unwrap();
            assert_eq!(buf.len(), varint_size(v));
        }
    }

    #[test]
    fn string_roundtrip() {
        let mut buf = Vec::new();
        write_string(&mut buf, "hello, 世界").unwrap();
        let mut reader = &buf[..];
        let got = read_string(&mut reader).unwrap();
        assert_eq!(got, "hello, 世界");
    }

    #[test]
    fn packet_roundtrip() {
        let mut buf = Vec::new();
        let payload = b"\x2a\xfe\xed";
        write_packet(&mut buf, 0x42, payload).unwrap();
        let mut reader = &buf[..];
        let (id, data) = read_packet(&mut reader).unwrap();
        assert_eq!(id, 0x42);
        assert_eq!(data, payload);
    }

    #[test]
    fn too_long_string_rejected() {
        // 长度声明 5000（> 4096）
        let mut buf = Vec::new();
        write_varint(&mut buf, 5000).unwrap();
        buf.extend_from_slice(&[0u8; 10]);
        let mut reader = &buf[..];
        let err = read_string(&mut reader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn u16_be_roundtrip() {
        let mut buf = Vec::new();
        write_u16_be(&mut buf, 0x1234).unwrap();
        let mut reader = &buf[..];
        assert_eq!(read_u16_be(&mut reader).unwrap(), 0x1234);
        assert_eq!(buf, vec![0x12, 0x34]);
    }

    #[test]
    fn i64_be_roundtrip() {
        let v = 0x0123_4567_89ab_cdefi64;
        let mut buf = Vec::new();
        write_i64_be(&mut buf, v).unwrap();
        let mut reader = &buf[..];
        assert_eq!(read_i64_be(&mut reader).unwrap(), v);
    }

    #[test]
    fn i32_be_roundtrip_matches_ping_pong_wire() {
        // Go TestPingPongEncoding：Ping id 0x01020304 逐字节 01 02 03 04。
        let v = 0x0102_0304i32;
        let mut buf = Vec::new();
        write_i32_be(&mut buf, v).unwrap();
        assert_eq!(buf, vec![1, 2, 3, 4]);
        assert_eq!(read_i32_be(&mut &buf[..]).unwrap(), v);
    }

    #[test]
    fn bytes_limit_and_boolean_validation_follow_go() {
        for len in [0, 1, 16, 1023] {
            let mut buf = Vec::new();
            write_bytes(&mut buf, &vec![7u8; len]).unwrap();
            assert_eq!(read_bytes(&mut &buf[..]).unwrap(), vec![7u8; len]);
        }
        let mut buf = Vec::new();
        write_bytes(&mut buf, &vec![0u8; 1024]).unwrap();
        assert!(read_bytes(&mut &buf[..]).is_err(), "Bytes length >= 1024 must be rejected");
        assert!(read_bool(&mut &[2u8][..]).is_err(), "boolean >1 must be rejected");
        assert!(!read_bool(&mut &[0u8][..]).unwrap());
        assert!(read_bool(&mut &[1u8][..]).unwrap());
    }
}
