//! Packet Reader（对应 Go `io.go`）。
//!
//! 从 UDP 包字节流读取多个 segment。

use crate::segment::{SegmentKind, read_segment};

/// 包读取器接口（对应 Go `PacketReader interface`）。
pub trait PacketReader: Send + Sync {
    /// 从字节切片读取所有 segment（对应 Go `Read([]byte) []Segment`）。
    fn read(&self, b: &[u8]) -> Vec<SegmentKind>;
}

/// KCP 包读取器（对应 Go `KCPPacketReader struct{}`）。
#[derive(Debug, Default, Clone, Copy)]
pub struct KCPPacketReader;

impl KCPPacketReader {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl PacketReader for KCPPacketReader {
    fn read(&self, mut b: &[u8]) -> Vec<SegmentKind> {
        let mut result = Vec::new();
        while !b.is_empty() {
            match read_segment(b) {
                Some((seg, consumed)) => {
                    if consumed == 0 {
                        break;
                    }
                    result.push(seg);
                    b = &b[consumed..];
                },
                None => break,
            }
        }
        result
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::segment::{CmdOnlySegment, Command, DataSegment, Segment};

    #[test]
    fn empty_input_returns_empty() {
        let reader = KCPPacketReader::new();
        assert!(reader.read(&[]).is_empty());
    }

    #[test]
    fn one_byte_input_returns_empty() {
        let reader = KCPPacketReader::new();
        assert!(reader.read(&[1u8]).is_empty());
    }

    /// 未知 cmd 但 CmdOnly body 不足 12 字节 → Go `CmdOnlySegment.parse` 拒绝。
    #[test]
    fn short_cmd_only_body_returns_empty() {
        let reader = KCPPacketReader::new();
        assert!(reader.read(&[0, 1, 99, 0]).is_empty());
    }

    /// 未知 cmd + 完整 12 字节 body：Go `ReadSegment` default 分支按 CmdOnly 接受
    /// （GH #588 网格：Rust 旧实现刻意拒绝，现对齐 Go）。
    #[test]
    fn unknown_cmd_with_full_body_is_accepted_as_cmd_only() {
        let mut pkt = vec![0u8; 16];
        pkt[0..2].copy_from_slice(&9u16.to_be_bytes());
        pkt[2] = 99;
        pkt[4..8].copy_from_slice(&1u32.to_be_bytes());
        pkt[8..12].copy_from_slice(&2u32.to_be_bytes());
        pkt[12..16].copy_from_slice(&3u32.to_be_bytes());

        let reader = KCPPacketReader::new();
        let segs = reader.read(&pkt);
        assert_eq!(segs.len(), 1, "未知 cmd 必须按 CmdOnly 接受");
        assert_eq!(segs[0].conversation(), 9);
        assert_eq!(segs[0].command(), Command::Unknown(99));
    }

    #[test]
    fn reads_multiple_segments() {
        let mut seg1 = CmdOnlySegment::new();
        seg1.conv = 1;
        seg1.cmd = Command::Ping;

        let mut seg2 = CmdOnlySegment::new();
        seg2.conv = 2;
        seg2.cmd = Command::Terminate;

        let mut packet = vec![0; seg1.byte_size()];
        seg1.serialize(&mut packet);
        let off = seg1.byte_size();
        packet.resize(off + seg2.byte_size(), 0);
        seg2.serialize(&mut packet[off..]);

        let reader = KCPPacketReader::new();
        let segs = reader.read(&packet);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].conversation(), 1);
        assert_eq!(segs[0].command(), Command::Ping);
        assert_eq!(segs[1].conversation(), 2);
        assert_eq!(segs[1].command(), Command::Terminate);
    }

    #[test]
    fn stops_at_corrupted_segment() {
        let mut seg1 = CmdOnlySegment::new();
        seg1.conv = 1;

        let mut packet = vec![0; seg1.byte_size()];
        seg1.serialize(&mut packet);
        packet.extend_from_slice(&[0, 1, 99, 0]);

        let reader = KCPPacketReader::new();
        let segs = reader.read(&packet);
        assert_eq!(segs.len(), 1);
    }

    /// 14 字节零长 Data 头只在「数据报末尾」被拒（body < 15，GH #588）：被拒时余量整体
    /// 丢弃（Go `KCPPacketReader.Read` 遇 `seg == nil` 即 `break`，io.go:13-15）。其后若还有
    /// 字节，Go 同款按空载荷段接受、余量继续解析（`segment.go:61/76`；Go 实跑 `pkt` 行）。
    #[test]
    fn zero_len_data_header_is_rejected_only_at_end_of_packet_like_go() {
        let mut good = DataSegment::new();
        good.conv = 1;
        good.number = 0;
        good.data().write_byte(b'a');
        let mut good_buf = vec![0u8; good.byte_size()];
        good.serialize(&mut good_buf);

        let mut bad = vec![0u8; 18];
        bad[0..2].copy_from_slice(&1u16.to_be_bytes());
        bad[2] = Command::Data.as_u8();

        let reader = KCPPacketReader::new();
        assert_eq!(reader.read(&bad).len(), 0, "仅 14 字节零长头：整包丢弃");

        let mut packet = good_buf.clone();
        packet.extend_from_slice(&bad);
        assert_eq!(reader.read(&packet).len(), 1, "合法段 + 末尾被拒段：只交付合法前缀");

        let mut packet = bad.clone();
        packet.extend_from_slice(&good_buf);
        assert_eq!(reader.read(&packet).len(), 2, "零长头 + 合法段：空载荷段 + 合法段");

        let mut packet = good_buf.clone();
        packet.extend_from_slice(&bad);
        packet.extend_from_slice(&good_buf);
        assert_eq!(reader.read(&packet).len(), 3, "合法段 + 零长头 + 合法段：三段都收");
    }
}
