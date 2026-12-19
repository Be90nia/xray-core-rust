//! IPv4/IPv6 分片重组（GH #130）——TUN 入站 UDP bypass 之前的**有界**资源持有者。
//!
//! smoltcp 以未启用 `proto-ipv4-fragmentation` 构建，且 IPv6 Fragment 扩展头不在
//! UDP 解析器支持面内；分片包要么被整包丢弃、要么把分片首片当完整 UDP 头解析。
//! 本模块在协议分发前按 `(version, src, dst, proto, ident)` 重组完整 IP 载荷，
//! 输出标准 IPv4/IPv6 包（无分片头）交回既定路径。
//!
//! 资源边界（与 FxScope 任务限额、UDP 会话数彼此独立）：
//! - 并发分片集 ≤ [`MAX_FRAGMENT_SETS`]；
//! - 单集载荷 ≤ [`MAX_FRAGMENT_BYTES_PER_SET`]（也受 IP 最大载荷约束）；
//! - 全集保留字节 ≤ [`MAX_FRAGMENT_RETAINED_BYTES`]；
//! - 集寿命 ≤ [`FRAGMENT_SET_TTL`]（调用方传注入时钟读数，测试可用合成 Instant）。
//!
//! 语义校验：重叠/冲突分片整集丢弃（RFC 5722 口径）；完全相同的重复分片幂等
//! 忽略；非末片载荷必须 8 字节对齐；last 分片的终点决定总长，后续分片越界或
//! 第二个 last 冲突即整集丢弃。畸形/超预算均计数并整集拒绝，不并入别的数据报。

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, Ipv6Address, Ipv6Packet, Ipv6Repr,
};

/// 同时保留的分片集上限。
pub(crate) const MAX_FRAGMENT_SETS: usize = 64;
/// 单个分片集（数据报）载荷字节上限。
pub(crate) const MAX_FRAGMENT_BYTES_PER_SET: usize = 65_535;
/// 全部分片集保留字节总和上限。
pub(crate) const MAX_FRAGMENT_RETAINED_BYTES: usize = 512 * 1024;
/// 分片集最长寿命。
pub(crate) const FRAGMENT_SET_TTL: Duration = Duration::from_secs(30);

const IPV6_FRAGMENT_HEADER: u8 = 44;
const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_ROUTING: u8 = 43;
const IPV6_DEST_OPTS: u8 = 60;
const IPV6_AH: u8 = 51;

/// 入站包的分片处理结果。
pub(crate) enum FragmentIngress {
    /// 非分片包：调用方走既有路径（零拷贝/零分配）。
    NotFragmented,
    /// 已暂存，等待其余分片。
    Pending,
    /// 重组完成：完整 IP 包（无分片头），交回正常分发路径。
    Complete(Vec<u8>),
    /// 畸形/重叠/超预算/超时冲突：整包或整集已拒绝（原因已计数）。
    Dropped,
}

/// 分片集统计（测试与观测；不逐包刷日志）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FragmentStats {
    pub completed: u64,
    pub dropped_malformed: u64,
    pub dropped_overlap: u64,
    pub dropped_budget: u64,
    pub dropped_expired: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FragmentKey {
    v6: bool,
    src: IpAddress,
    dst: IpAddress,
    proto: u8,
    ident: u32,
}

struct FragmentSet {
    created: Instant,
    /// 末片给出的总载荷长度（尚未见到末片 = None）。
    total_len: Option<usize>,
    /// offset → 片段字节（BTreeMap 有序，重组时按序遍历）。
    chunks: BTreeMap<usize, Vec<u8>>,
    retained_bytes: usize,
    /// 输出 IP 头所需元数据（重组包沿用首片/统一头字段）。
    key: FragmentKey,
}

/// 有界 IPv4/IPv6 分片重组器（每 TUN Instance/driver 代一份）。
pub(crate) struct FragmentReassembler {
    sets: std::collections::HashMap<FragmentKey, FragmentSet>,
    retained_bytes: usize,
    stats: FragmentStats,
}

impl FragmentReassembler {
    pub(crate) fn new() -> Self {
        Self {
            sets: std::collections::HashMap::new(),
            retained_bytes: 0,
            stats: FragmentStats::default(),
        }
    }

    pub(crate) fn stats(&self) -> FragmentStats {
        self.stats
    }

    #[cfg(test)]
    pub(crate) fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    /// 过期清扫：移除超过 [`FRAGMENT_SET_TTL`] 的分片集并计数（按 key 精确移除，
    /// 不触碰之后新插入的同 key 集——单线程调用无代际混淆）。
    pub(crate) fn expire(&mut self, now: Instant) -> usize {
        let before = self.sets.len();
        let retained = &mut self.retained_bytes;
        self.sets.retain(|_, set| {
            let expired = now.saturating_duration_since(set.created) >= FRAGMENT_SET_TTL;
            if expired {
                *retained -= set.retained_bytes;
            }
            !expired
        });
        let removed = before - self.sets.len();
        self.stats.dropped_expired += removed as u64;
        removed
    }

    /// 处理一个入站原始 IP 包。
    pub(crate) fn push(&mut self, pkt: &[u8], now: Instant) -> FragmentIngress {
        let piece = match parse_fragment_piece(pkt) {
            PieceParse::NotFragmented => return FragmentIngress::NotFragmented,
            PieceParse::Malformed => {
                self.stats.dropped_malformed += 1;
                return FragmentIngress::Dropped;
            },
            PieceParse::Fragment(f) => f,
        };
        self.expire(now);

        // 末片合法性先做：非末片对齐 + 单片/累计不超 IP 载荷上限。
        let end = piece.offset + piece.payload.len();
        if (!piece.more_frags && piece.payload.is_empty())
            || piece.offset % 8 != 0
            || end > MAX_FRAGMENT_BYTES_PER_SET
            || (piece.more_frags && piece.payload.len() % 8 != 0)
        {
            self.discard_key(&piece.key);
            self.stats.dropped_malformed += 1;
            return FragmentIngress::Dropped;
        }

        if !self.sets.contains_key(&piece.key) {
            if self.sets.len() >= MAX_FRAGMENT_SETS
                || self.retained_bytes + piece.payload.len() > MAX_FRAGMENT_RETAINED_BYTES
            {
                self.stats.dropped_budget += 1;
                return FragmentIngress::Dropped;
            }
            self.sets.insert(
                piece.key,
                FragmentSet {
                    created: now,
                    total_len: None,
                    chunks: BTreeMap::new(),
                    retained_bytes: 0,
                    key: piece.key,
                },
            );
        }

        let mut reject = false;
        let mut duplicate = false;
        {
            let set = self.sets.get_mut(&piece.key).expect("set inserted above");
            if let Some(total) = set.total_len {
                if end > total {
                    reject = true;
                }
            }
            if !piece.more_frags {
                match set.total_len {
                    Some(total) if total != end => reject = true,
                    Some(_) => {},
                    None => {
                        // 已到片段若越过新末片终点 ⇒ 冲突（末片不是真正的末端）。
                        if set.chunks.keys().any(|&off| off + set.chunks[&off].len() > end) {
                            reject = true;
                        }
                        set.total_len = Some(end);
                    },
                }
            }
            if !reject {
                for (&off, data) in &set.chunks {
                    let other_end = off + data.len();
                    if off == piece.offset
                        && data.len() == piece.payload.len()
                        && data.as_slice() == piece.payload
                    {
                        duplicate = true;
                        break;
                    }
                    if piece.offset < other_end && off < end {
                        reject = true;
                        break;
                    }
                }
            }
            if !reject && !duplicate {
                if set.retained_bytes + piece.payload.len() > MAX_FRAGMENT_BYTES_PER_SET
                    || self.retained_bytes + piece.payload.len() > MAX_FRAGMENT_RETAINED_BYTES
                {
                    self.stats.dropped_budget += 1;
                    self.discard_key(&piece.key);
                    return FragmentIngress::Dropped;
                }
                set.retained_bytes += piece.payload.len();
                self.retained_bytes += piece.payload.len();
                // 仅通过全部界/预算/重叠校验后才物化副本（畸形/超预算先拒，零分配）。
                set.chunks.insert(piece.offset, piece.payload.to_vec());
            }
        }
        if reject {
            self.discard_key(&piece.key);
            self.stats.dropped_overlap += 1;
            return FragmentIngress::Dropped;
        }
        if duplicate {
            return FragmentIngress::Pending;
        }

        let complete = {
            let Some(set) = self.sets.get(&piece.key) else {
                return FragmentIngress::Pending;
            };
            let Some(total) = set.total_len else {
                return FragmentIngress::Pending;
            };
            let mut next = 0usize;
            for (&off, data) in &set.chunks {
                if off != next {
                    return FragmentIngress::Pending;
                }
                next += data.len();
            }
            next == total
        };
        if !complete {
            return FragmentIngress::Pending;
        }
        let set = self.sets.remove(&piece.key).expect("complete set present");
        self.retained_bytes -= set.retained_bytes;
        let Some(total) = set.total_len else {
            return FragmentIngress::Dropped;
        };
        let mut payload = Vec::with_capacity(total);
        for (_, chunk) in set.chunks {
            payload.extend_from_slice(&chunk);
        }
        self.stats.completed += 1;
        match rebuild_ip_packet(&set.key, &payload) {
            Some(pkt) => FragmentIngress::Complete(pkt),
            None => {
                self.stats.dropped_malformed += 1;
                FragmentIngress::Dropped
            },
        }
    }

    fn discard_key(&mut self, key: &FragmentKey) {
        if let Some(set) = self.sets.remove(key) {
            self.retained_bytes -= set.retained_bytes;
        }
    }
}

struct FragmentPiece<'a> {
    key: FragmentKey,
    offset: usize,
    more_frags: bool,
    payload: &'a [u8],
}

enum PieceParse<'a> {
    /// 非分片包（含非 v4/v6/短包）：交回既有路径，行为不变。
    NotFragmented,
    /// 确认带分片语义但头/长度非法。
    Malformed,
    Fragment(FragmentPiece<'a>),
}

fn parse_fragment_piece<'a>(pkt: &'a [u8]) -> PieceParse<'a> {
    let Some(ver) = pkt.first().map(|b| b >> 4) else {
        return PieceParse::NotFragmented;
    };
    match ver {
        4 => parse_ipv4_piece(pkt),
        6 => parse_ipv6_piece(pkt),
        _ => PieceParse::NotFragmented,
    }
}

fn parse_ipv4_piece(pkt: &[u8]) -> PieceParse<'_> {
    if pkt.len() < 20 {
        return PieceParse::NotFragmented;
    }
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    let more_frags = frag & 0x2000 != 0;
    let offset = usize::from(frag & 0x1fff) * 8;
    if !more_frags && offset == 0 {
        return PieceParse::NotFragmented;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if ihl < 20 || total < ihl || total > pkt.len() {
        return PieceParse::Malformed;
    }
    let key = FragmentKey {
        v6: false,
        src: IpAddress::Ipv4(Ipv4Address::new(pkt[12], pkt[13], pkt[14], pkt[15])),
        dst: IpAddress::Ipv4(Ipv4Address::new(pkt[16], pkt[17], pkt[18], pkt[19])),
        proto: pkt[9],
        ident: u32::from(u16::from_be_bytes([pkt[4], pkt[5]])),
    };
    PieceParse::Fragment(FragmentPiece { key, offset, more_frags, payload: &pkt[ihl..total] })
}

fn parse_ipv6_piece(pkt: &[u8]) -> PieceParse<'_> {
    if pkt.len() < 40 {
        return PieceParse::NotFragmented;
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let end = 40 + payload_len;
    if end > pkt.len() {
        // 头声明长度超出实际缓冲：分片头尚未确认前按非分片交回既有路径。
        return PieceParse::NotFragmented;
    }
    let src = IpAddress::Ipv6(Ipv6Address::from(u128::from_be_bytes(
        pkt[8..24].try_into().expect("8..24 len"),
    )));
    let dst = IpAddress::Ipv6(Ipv6Address::from(u128::from_be_bytes(
        pkt[24..40].try_into().expect("24..40 len"),
    )));
    let mut nh = pkt[6];
    let mut off = 40usize;
    for _ in 0..8 {
        match nh {
            IPV6_FRAGMENT_HEADER => {
                if off + 8 > end {
                    return PieceParse::Malformed;
                }
                let next_header = pkt[off];
                let field = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
                let fragment_offset = usize::from(field >> 3) * 8;
                let more_frags = field & 1 != 0;
                let ident =
                    u32::from_be_bytes([pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]]);
                let payload = &pkt[off + 8..end];
                let key = FragmentKey { v6: true, src, dst, proto: next_header, ident };
                return PieceParse::Fragment(FragmentPiece {
                    key,
                    offset: fragment_offset,
                    more_frags,
                    payload,
                });
            },
            IPV6_HOP_BY_HOP | IPV6_ROUTING | IPV6_DEST_OPTS => {
                if off + 2 > end {
                    return PieceParse::NotFragmented;
                }
                let len = 8 * (1 + usize::from(pkt[off + 1]));
                let next = pkt[off];
                if off + len > end {
                    return PieceParse::NotFragmented;
                }
                off += len;
                nh = next;
            },
            IPV6_AH => {
                if off + 2 > end {
                    return PieceParse::NotFragmented;
                }
                let len = (usize::from(pkt[off + 1]) + 2) * 4;
                let next = pkt[off];
                if off + len > end {
                    return PieceParse::NotFragmented;
                }
                off += len;
                nh = next;
            },
            // 未见 Fragment 头即到传输层：非分片包。
            _ => return PieceParse::NotFragmented,
        }
    }
    PieceParse::NotFragmented
}

/// 重建完整 IP 包（无分片头）：IPv4 20 字节最小头 + 载荷；IPv6 40 字节基本头 +
/// 载荷（next_header = 重组后传输层/扩展头协议）。
fn rebuild_ip_packet(key: &FragmentKey, payload: &[u8]) -> Option<Vec<u8>> {
    let caps = smoltcp::phy::ChecksumCapabilities::default();
    if key.v6 {
        let (IpAddress::Ipv6(s), IpAddress::Ipv6(d)) = (key.src, key.dst) else {
            return None;
        };
        if payload.len() > 65_535 {
            return None;
        }
        let repr = Ipv6Repr {
            src_addr: s,
            dst_addr: d,
            next_header: ip_proto_from_u8(key.proto)?,
            payload_len: payload.len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; repr.buffer_len() + payload.len()];
        let mut pkt = Ipv6Packet::new_unchecked(&mut buf);
        repr.emit(&mut pkt);
        buf[40..].copy_from_slice(payload);
        Some(buf)
    } else {
        let (IpAddress::Ipv4(s), IpAddress::Ipv4(d)) = (key.src, key.dst) else {
            return None;
        };
        if payload.len() > 65_515 {
            return None;
        }
        let repr = Ipv4Repr {
            src_addr: s,
            dst_addr: d,
            next_header: ip_proto_from_u8(key.proto)?,
            payload_len: payload.len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; repr.buffer_len() + payload.len()];
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf);
        repr.emit(&mut pkt, &caps);
        buf[20..].copy_from_slice(payload);
        Some(buf)
    }
}

fn ip_proto_from_u8(b: u8) -> Option<IpProtocol> {
    Some(IpProtocol::from(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4_LOCAL: [u8; 4] = [10, 0, 0, 1];
    const V4_REMOTE: [u8; 4] = [10, 0, 0, 2];
    const V6_LOCAL: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const V6_REMOTE: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    fn v4_frag(ident: u16, offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&ident.to_be_bytes());
        let frag = ((offset / 8) as u16) | if more { 0x2000 } else { 0 };
        pkt[6..8].copy_from_slice(&frag.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&V4_LOCAL);
        pkt[16..20].copy_from_slice(&V4_REMOTE);
        pkt[20..].copy_from_slice(payload);
        pkt
    }

    fn v6_frag(ident: u32, offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + 8 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[6] = 44;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&V6_LOCAL);
        pkt[24..40].copy_from_slice(&V6_REMOTE);
        pkt[40] = 17;
        let field = ((offset / 8) as u16) << 3 | u16::from(more);
        pkt[42..44].copy_from_slice(&field.to_be_bytes());
        pkt[44..48].copy_from_slice(&ident.to_be_bytes());
        pkt[48..].copy_from_slice(payload);
        pkt
    }

    fn udp_payload(len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        v[0..2].copy_from_slice(&12345u16.to_be_bytes());
        v[2..4].copy_from_slice(&53u16.to_be_bytes());
        v[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        for (i, b) in v.iter_mut().enumerate().skip(8) {
            *b = (i % 251) as u8;
        }
        v
    }

    #[test]
    fn ipv4_out_of_order_reassembles_once() {
        let now = Instant::now();
        let payload = udp_payload(2100);
        let first = v4_frag(7, 0, true, &payload[..1024]);
        let second = v4_frag(7, 1024, true, &payload[1024..2048]);
        let last = v4_frag(7, 2048, false, &payload[2048..]);
        let mut r = FragmentReassembler::new();
        assert!(matches!(r.push(&first, now), FragmentIngress::Pending));
        assert!(matches!(r.push(&last, now), FragmentIngress::Pending));
        match r.push(&second, now) {
            FragmentIngress::Complete(pkt) => {
                let ip = Ipv4Packet::new_checked(&pkt).expect("valid ipv4");
                assert_eq!(ip.next_header(), IpProtocol::Udp);
                assert_eq!(&pkt[20..], payload.as_slice());
                assert_eq!(
                    ip.dst_addr(),
                    Ipv4Address::new(V4_REMOTE[0], V4_REMOTE[1], V4_REMOTE[2], V4_REMOTE[3])
                );
            },
            _ => panic!("expected Complete"),
        }
        assert_eq!(r.retained_bytes(), 0);
        assert_eq!(r.stats().completed, 1);
    }

    #[test]
    fn ipv6_out_of_order_reassembles_once() {
        let now = Instant::now();
        let payload = udp_payload(1500);
        let mut r = FragmentReassembler::new();
        assert!(matches!(
            r.push(&v6_frag(0xabcd, 1024, false, &payload[1024..]), now),
            FragmentIngress::Pending
        ));
        assert!(matches!(
            r.push(&v6_frag(0xabcd, 0, true, &payload[..1024]), now),
            FragmentIngress::Complete(_)
        ));
        // complete on second push; verify packet shape
        let payload = udp_payload(1500);
        assert!(matches!(
            r.push(&v6_frag(0xabce, 0, true, &payload[..1024]), now),
            FragmentIngress::Pending
        ));
        let pkt = match r.push(&v6_frag(0xabce, 1024, false, &payload[1024..]), now) {
            FragmentIngress::Complete(pkt) => pkt,
            _ => panic!("expected Complete"),
        };
        let ip = Ipv6Packet::new_checked(&pkt).expect("valid ipv6");
        assert_eq!(ip.next_header(), IpProtocol::Udp);
        assert_eq!(&pkt[40..], payload.as_slice());
        assert_eq!(ip.dst_addr(), Ipv6Address::from(V6_REMOTE));
        assert_eq!(r.stats().completed, 2);
    }

    #[test]
    fn duplicate_fragment_is_ignored_and_set_completes() {
        let now = Instant::now();
        let payload = udp_payload(64);
        let first = v4_frag(9, 0, true, &payload[..32]);
        let mut r = FragmentReassembler::new();
        assert!(matches!(r.push(&first, now), FragmentIngress::Pending));
        assert!(matches!(r.push(&first, now), FragmentIngress::Pending));
        assert!(matches!(
            r.push(&v4_frag(9, 32, false, &payload[32..]), now),
            FragmentIngress::Complete(_)
        ));
    }

    #[test]
    fn overlapping_fragments_discard_whole_set() {
        let now = Instant::now();
        let payload = udp_payload(64);
        let mut r = FragmentReassembler::new();
        assert!(matches!(
            r.push(&v4_frag(10, 0, true, &payload[..32]), now),
            FragmentIngress::Pending
        ));
        // 偏移 16 与已有 [0,32) 重叠（内容不同）⇒ 整集丢弃
        let overlap = v4_frag(10, 16, true, &payload[16..48]);
        assert!(matches!(r.push(&overlap, now), FragmentIngress::Dropped));
        assert_eq!(r.retained_bytes(), 0, "整集释放");
        assert_eq!(r.stats().dropped_overlap, 1);
        // 之后同 key 的首片重新开始，不与旧集合并
        assert!(matches!(
            r.push(&v4_frag(10, 0, true, &payload[..32]), now),
            FragmentIngress::Pending
        ));
    }

    #[test]
    fn missing_fragment_stays_pending_until_expiry() {
        let now = Instant::now();
        let payload = udp_payload(64);
        let mut r = FragmentReassembler::new();
        assert!(matches!(
            r.push(&v4_frag(11, 0, true, &payload[..32]), now),
            FragmentIngress::Pending
        ));
        assert_eq!(r.expire(now + FRAGMENT_SET_TTL - Duration::from_millis(1)), 0);
        assert_eq!(r.expire(now + FRAGMENT_SET_TTL), 1);
        assert_eq!(r.retained_bytes(), 0);
        assert_eq!(r.stats().dropped_expired, 1);
        // 过期后同 key 新分片开启新集（不被旧集合并）
        let now2 = now + FRAGMENT_SET_TTL + Duration::from_secs(1);
        assert!(matches!(
            r.push(&v4_frag(11, 32, false, &payload[32..]), now2),
            FragmentIngress::Pending
        ));
        assert!(matches!(
            r.push(&v4_frag(11, 0, true, &payload[..32]), now2),
            FragmentIngress::Complete(_)
        ));
    }

    #[test]
    fn ipv6_missing_and_expired_does_not_merge_into_new_set() {
        let now = Instant::now();
        let payload = udp_payload(128);
        let mut r = FragmentReassembler::new();
        assert!(matches!(
            r.push(&v6_frag(0x77, 0, true, &payload[..64]), now),
            FragmentIngress::Pending
        ));
        let _ = r.expire(now + FRAGMENT_SET_TTL);
        let now2 = now + FRAGMENT_SET_TTL + Duration::from_millis(1);
        assert!(matches!(
            r.push(&v6_frag(0x77, 64, false, &payload[64..]), now2),
            FragmentIngress::Pending
        ));
    }

    #[test]
    fn oversized_and_malformed_fragments_rejected() {
        let now = Instant::now();
        let mut r = FragmentReassembler::new();
        // 非末片非 8 字节对齐
        assert!(matches!(r.push(&v4_frag(12, 0, true, &[1u8; 30]), now), FragmentIngress::Dropped));
        // 偏移 + 长度越过最大数据报
        let big = v4_frag(13, 65520, true, &[0u8; 32]);
        assert!(matches!(r.push(&big, now), FragmentIngress::Dropped));
        // IPv6 同样：非 8 对齐的非末片
        assert!(matches!(
            r.push(&v6_frag(0x88, 0, true, &[2u8; 12]), now),
            FragmentIngress::Dropped
        ));
        assert!(r.stats().dropped_malformed >= 3);
    }

    #[test]
    fn last_fragment_conflict_and_overrun_rejected() {
        let now = Instant::now();
        let payload = udp_payload(64);
        let mut r = FragmentReassembler::new();
        // 先给末片 [32,64)
        assert!(matches!(
            r.push(&v4_frag(14, 32, false, &payload[32..]), now),
            FragmentIngress::Pending
        ));
        // 再来一个不同的"末片" [16,48) ⇒ 冲突
        assert!(matches!(
            r.push(&v4_frag(14, 16, false, &payload[16..48]), now),
            FragmentIngress::Dropped
        ));
        // 越界分片（end > total=64）
        let mut r = FragmentReassembler::new();
        assert!(matches!(
            r.push(&v4_frag(15, 32, false, &payload[32..]), now),
            FragmentIngress::Pending
        ));
        assert!(matches!(r.push(&v4_frag(15, 64, true, &[0u8; 8]), now), FragmentIngress::Dropped));
    }

    #[test]
    fn budget_limits_reject_new_sets_and_oversized_sets() {
        let now = Instant::now();
        let mut r = FragmentReassembler::new();
        let payload = udp_payload(64);
        for i in 0..MAX_FRAGMENT_SETS {
            let key = v4_frag((i + 1) as u16, 0, true, &payload[..32]);
            assert!(matches!(r.push(&key, now), FragmentIngress::Pending));
        }
        let overflow = v4_frag(0xffff, 0, true, &payload[..32]);
        assert!(matches!(r.push(&overflow, now), FragmentIngress::Dropped));
        assert_eq!(r.stats().dropped_budget, 1);
        assert_eq!(r.sets.len(), MAX_FRAGMENT_SETS);
        // 释放：全部集过期后保留字节归零
        r.expire(now + FRAGMENT_SET_TTL);
        assert_eq!(r.retained_bytes(), 0);
    }

    #[test]
    fn reassembled_ipv4_and_ipv6_udp_datagrams_dispatch_once() {
        let now = Instant::now();
        let udp = udp_payload(1500);
        let mut r = FragmentReassembler::new();
        // IPv4：乱序两片 → Complete → parse_udp_packet 恰好解出一个数据报。
        let parts = [v4_frag(21, 1024, false, &udp[1024..]), v4_frag(21, 0, true, &udp[..1024])];
        let mut complete = None;
        for p in &parts {
            if let FragmentIngress::Complete(pkt) = r.push(p, now) {
                assert!(complete.replace(pkt).is_none(), "only one completion");
            }
        }
        let pkt4 = complete.expect("v4 datagram completed");
        let (meta4, body4) =
            crate::netstack::parse_udp_packet(&pkt4).expect("parse reassembled v4 UDP");
        assert_eq!(meta4.dst.port, 53);
        assert_eq!(meta4.src.port, 12345);
        assert_eq!(body4, &udp[8..], "逐字节一致");
        // 重复送达已重组分片不会再 Complete 第二次。
        assert!(matches!(r.push(&parts[0], now), FragmentIngress::Pending));

        // IPv6：Fragment 头两片乱序（末片先到）→ Complete → parse_udp_packet 解出。
        let mut r = FragmentReassembler::new();
        assert!(matches!(
            r.push(&v6_frag(0x1234, 1024, false, &udp[1024..]), now),
            FragmentIngress::Pending
        ));
        let pkt6 = match r.push(&v6_frag(0x1234, 0, true, &udp[..1024]), now) {
            FragmentIngress::Complete(pkt) => pkt,
            _ => panic!("v6 datagram completed"),
        };
        let (meta6, body6) =
            crate::netstack::parse_udp_packet(&pkt6).expect("parse reassembled v6 UDP");
        assert_eq!(meta6.dst.port, 53);
        assert_eq!(body6, &udp[8..], "逐字节一致");
        assert_eq!(r.stats().completed, 1);
    }

    #[test]
    fn aggregate_retained_bytes_budget_rejects_new_sets() {
        let now = Instant::now();
        let mut r = FragmentReassembler::new();
        let big = vec![7u8; 60_000];
        // 8 个集 × 60000B = 480000B < 512KiB；每集只来首片（缺末片）⇒ Pending。
        for i in 0..8u16 {
            assert!(matches!(
                r.push(&v4_frag(i + 1, 0, true, &big[..60_000]), now),
                FragmentIngress::Pending
            ));
        }
        assert!(r.retained_bytes() > 400_000);
        assert_eq!(r.stats().dropped_budget, 0);
        // 第 9 个集触顶全局限额：整片拒绝且不留空集。
        let overflow = v4_frag(99, 0, true, &big[..60_000]);
        assert!(matches!(r.push(&overflow, now), FragmentIngress::Dropped));
        assert_eq!(r.stats().dropped_budget, 1);
        assert!(!r.sets.contains_key(&FragmentKey {
            v6: false,
            src: IpAddress::Ipv4(Ipv4Address::new(
                V4_LOCAL[0],
                V4_LOCAL[1],
                V4_LOCAL[2],
                V4_LOCAL[3]
            )),
            dst: IpAddress::Ipv4(Ipv4Address::new(
                V4_REMOTE[0],
                V4_REMOTE[1],
                V4_REMOTE[2],
                V4_REMOTE[3]
            )),
            proto: 17,
            ident: 99,
        }));
    }

    #[test]
    fn unfragmented_packets_pass_through_without_allocation() {
        let now = Instant::now();
        let mut r = FragmentReassembler::new();
        // 普通 IPv4 UDP（MF=0 offset=0）
        let mut pkt = v4_frag(1, 0, false, &[0u8; 16]);
        pkt[6..8].copy_from_slice(&0u16.to_be_bytes());
        assert!(matches!(r.push(&pkt, now), FragmentIngress::NotFragmented));
        // 普通 IPv6（next header = UDP，无 Fragment 头）
        let mut pkt6_full = vec![0u8; 40 + 8];
        pkt6_full[0] = 0x60;
        pkt6_full[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt6_full[6] = 17;
        pkt6_full[8..24].copy_from_slice(&V6_LOCAL);
        pkt6_full[24..40].copy_from_slice(&V6_REMOTE);
        assert!(matches!(r.push(&pkt6_full, now), FragmentIngress::NotFragmented));
        assert_eq!(r.retained_bytes(), 0);
    }
}
