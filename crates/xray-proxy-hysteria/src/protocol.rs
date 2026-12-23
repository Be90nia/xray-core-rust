//! Hysteria 协议帧解析 / 序列化（对应 Go `proxy/hysteria/protocol.go`）。
//!
//! 包含：
//! - TCP 请求 / 响应帧（varint 地址 + padding）
//! - UDP 消息帧（session id + packet id + fragment + 地址 + 数据）
//! - UDP 消息分片 / 重组（Defragger）

use std::{
    io::{self, Read, Write},
    time::{Duration, Instant},
};

use xray_common::padding::validate_padding_len;
use xray_transport_hysteria::config::{TcpRequestPadding, TcpResponsePadding};

use crate::error::HysteriaProxyError;

// ===== 常量 =====

/// 地址最大长度（防 DoS）。
///
/// Go `proxy/hysteria/protocol.go:19` `MaxAddressLength = 2048`。
/// 合法地址是 `host:port`：域名 ≤253 + `:` + 端口 ≤5 = ≤259 字节，2048 留足裕量。
pub const MAX_ADDRESS_LENGTH: u64 = 2048;

/// 消息最大长度。
///
/// Go `proxy/hysteria/protocol.go:18` `MaxMessageLength = 2048`。
pub const MAX_MESSAGE_LENGTH: u64 = 2048;

/// Padding 最大长度。
///
/// Go `proxy/hysteria/protocol.go:20` `MaxPaddingLength = 4096`。
/// padding 读取后即丢弃（`discard_exact` 按块读，不按声明值预分配）。
pub const MAX_PADDING_LENGTH: u64 = 4096;

/// 重组后单条 UDP 报文的最大载荷 = 65507 B（IPv4 理论 UDP 载荷上限：
/// 65535 − 20 B IP 头 − 8 B UDP 头）。
///
/// GH #249：`frag_count` 是 u8（≤255）、每片声明独立，Go 的 `Defragger` 不设
/// 上限 ⇒ 对端可保留远超一个 UDP 报文的分片内存再一次性 dispatch。这里按
/// 协议上限截断：合规发送方（含 Go Hysteria）分片源就是一条 UDP 报文，
/// 永远撞不到本上限（仅限畸形/恶意序列）。
pub const MAX_UDP_DATAGRAM_SIZE: usize = 65_507;

/// 单次分片重组的总时限，自**首个**分片起算（重复分片不续期）。
///
/// GH #249：无时限时 `frag_count-1` 片可无限期滞留（对端只需周期性补发重复
/// 分片刷新会话活跃时间）。超时即释放全部已持有分片。
pub const FRAGMENT_ASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

// ===== QUIC varint 读写 =====

// B1.5 上浮（纯移动零行为变化）：实现移至 `xray_transport::wire::varint`（件头
// udf-promotion-candidate）；本模块 `pub use` 保持 `crate::protocol::read_varint`
// 等既有路径不变（规划 docs/architecture/xray-frame-masque-实施计划-2026-11-11.md
// §5 B1.5 / §4.1 判据 2）。
pub use xray_transport::wire::varint::{read_varint, varint_len, write_varint};

/// 按块读丢弃 `n` 字节（不按 `n` 预分配堆缓冲）。
///
/// padding 声明值上限 64 KiB 且读后即弃，固定 4 KiB 栈缓冲循环消化即可，
/// 避免按恶意声明值做大额堆分配。
fn discard_exact<R: Read>(r: &mut R, mut n: u64) -> io::Result<()> {
    let mut chunk = [0u8; 4096];
    while n > 0 {
        let want = chunk.len().min(n as usize);
        r.read_exact(&mut chunk[..want])?;
        n -= want as u64;
    }
    Ok(())
}
// ===== TCP 请求 / 响应 =====

/// 读取 TCP 请求帧（对应 Go `ReadTCPRequest`）。
///
/// 格式：varint(addr_len) + addr + varint(padding_len) + padding。
/// 返回目标地址字符串（如 `example.com:443`）。
pub fn read_tcp_request<R: Read>(r: &mut R) -> Result<String, HysteriaProxyError> {
    let addr_len = read_varint(r)
        .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp request addr len: {e}")))?;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return Err(HysteriaProxyError::ProtocolParse("invalid address length".into()));
    }
    let mut addr_buf = vec![0u8; addr_len as usize];
    r.read_exact(&mut addr_buf)
        .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp request addr: {e}")))?;
    let padding_len = read_varint(r)
        .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp request padding len: {e}")))?;
    validate_padding_len(padding_len, MAX_PADDING_LENGTH)
        .map_err(|_| HysteriaProxyError::ProtocolParse("invalid padding length".into()))?;
    if padding_len > 0 {
        discard_exact(r, padding_len)
            .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp request padding: {e}")))?;
    }
    String::from_utf8(addr_buf)
        .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp request addr utf8: {e}")))
}

/// 写入 TCP 请求帧（对应 Go `WriteTCPRequest`）。
pub fn write_tcp_request<W: Write>(w: &mut W, addr: &str) -> io::Result<()> {
    let padding = TcpRequestPadding.get().generate();
    let addr_bytes = addr.as_bytes();
    let addr_len = addr_bytes.len();
    let padding_len = padding.len();
    let sz = varint_len(addr_len as u64) + addr_len + varint_len(padding_len as u64) + padding_len;
    let mut buf = vec![0u8; sz];
    let mut i = write_varint(&mut buf, addr_len as u64);
    buf[i..i + addr_len].copy_from_slice(addr_bytes);
    i += addr_len;
    i += write_varint(&mut buf[i..], padding_len as u64);
    buf[i..i + padding_len].copy_from_slice(padding.as_bytes());
    w.write_all(&buf)
}

/// 读取 TCP 响应帧（对应 Go `ReadTCPResponse`）。
///
/// 格式：status(1B) + varint(msg_len) + msg + varint(padding_len) + padding。
/// 返回 (ok, message)。
pub fn read_tcp_response<R: Read>(r: &mut R) -> Result<(bool, String), HysteriaProxyError> {
    let mut status = [0u8; 1];
    r.read_exact(&mut status)
        .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp response status: {e}")))?;
    let msg_len = read_varint(r)
        .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp response msg len: {e}")))?;
    if msg_len > MAX_MESSAGE_LENGTH {
        return Err(HysteriaProxyError::ProtocolParse("invalid message length".into()));
    }
    let msg = if msg_len > 0 {
        let mut buf = vec![0u8; msg_len as usize];
        r.read_exact(&mut buf)
            .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp response msg: {e}")))?;
        String::from_utf8(buf)
            .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp response msg utf8: {e}")))?
    } else {
        String::new()
    };
    let padding_len = read_varint(r)
        .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp response padding len: {e}")))?;
    validate_padding_len(padding_len, MAX_PADDING_LENGTH)
        .map_err(|_| HysteriaProxyError::ProtocolParse("invalid padding length".into()))?;
    if padding_len > 0 {
        discard_exact(r, padding_len)
            .map_err(|e| HysteriaProxyError::ProtocolParse(format!("tcp response padding: {e}")))?;
    }
    Ok((status[0] == 0, msg))
}

/// 写入 TCP 响应帧（对应 Go `WriteTCPResponse`）。
pub fn write_tcp_response<W: Write>(w: &mut W, ok: bool, msg: &str) -> io::Result<()> {
    let padding = TcpResponsePadding.get().generate();
    let msg_bytes = msg.as_bytes();
    let msg_len = msg_bytes.len();
    let padding_len = padding.len();
    let sz =
        1 + varint_len(msg_len as u64) + msg_len + varint_len(padding_len as u64) + padding_len;
    let mut buf = vec![0u8; sz];
    buf[0] = if ok { 0 } else { 1 };
    let mut i = 1 + write_varint(&mut buf[1..], msg_len as u64);
    buf[i..i + msg_len].copy_from_slice(msg_bytes);
    i += msg_len;
    i += write_varint(&mut buf[i..], padding_len as u64);
    buf[i..i + padding_len].copy_from_slice(padding.as_bytes());
    w.write_all(&buf)
}
// ===== UDP 消息 =====

/// UDP 消息帧（对应 Go `UDPMessage`）。
///
/// 格式：session_id(4B BE) + packet_id(2B BE) + frag_id(1B) + frag_count(1B)
///       + varint(addr_len) + addr + data。
#[derive(Debug, Clone)]
pub struct UdpMessage {
    /// 会话 ID。
    pub session_id: u32,
    /// 包 ID（用于分片重组）。
    pub packet_id: u16,
    /// 分片 ID。
    pub frag_id: u8,
    /// 分片总数。
    pub frag_count: u8,
    /// 目标地址（如 `8.8.8.8:53`）。
    pub addr: String,
    /// 数据负载。
    pub data: Vec<u8>,
}

impl UdpMessage {
    /// 头部字节数（不含 data）。
    #[must_use]
    pub fn header_size(&self) -> usize {
        let addr_len = self.addr.len();
        4 + 2 + 1 + 1 + varint_len(addr_len as u64) + addr_len
    }

    /// 总字节数。
    #[must_use]
    pub fn size(&self) -> usize {
        self.header_size() + self.data.len()
    }

    /// 序列化到 buf，返回写入字节数；buf 不够返回 0。
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        if buf.len() < self.size() {
            return 0;
        }
        // session_id: Go 注释掉写入，但保留 4 字节偏移
        buf[0..4].copy_from_slice(&self.session_id.to_be_bytes());
        buf[4..6].copy_from_slice(&self.packet_id.to_be_bytes());
        buf[6] = self.frag_id;
        buf[7] = self.frag_count;
        let addr_bytes = self.addr.as_bytes();
        let addr_len = addr_bytes.len();
        let mut i = 8 + write_varint(&mut buf[8..], addr_len as u64);
        buf[i..i + addr_len].copy_from_slice(addr_bytes);
        i += addr_len;
        buf[i..i + self.data.len()].copy_from_slice(&self.data);
        i += self.data.len();
        i
    }

    /// 从字节切片解析 UDP 消息（对应 Go `ParseUDPMessage`）。
    pub fn parse(msg: &[u8]) -> Result<Self, HysteriaProxyError> {
        if msg.len() < 8 {
            return Err(HysteriaProxyError::ProtocolParse("udp message too short".into()));
        }
        let session_id = u32::from_be_bytes([msg[0], msg[1], msg[2], msg[3]]);
        let body = parse_body(&msg[4..])?;
        Ok(Self {
            session_id,
            packet_id: body.packet_id,
            frag_id: body.frag_id,
            frag_count: body.frag_count,
            addr: body.addr.to_string(),
            data: body.data.to_vec(),
        })
    }
}

/// 借用式 UDP 消息体（session id 已剥离的 4 字节头布局）——零拷贝解析。
///
/// 布局 = `packet_id(2) + frag_id(1) + frag_count(1) + varint(addr_len) + addr + data`，
/// 与 [`UdpMessage::serialize`] 去掉前 4 字节 session id 占位后的字节一一对应
/// （[`UdpMessage::parse`] 的入参则是补回 4 字节哑元后的整帧）。
pub(crate) struct UdpMessageBody<'a> {
    /// 包 ID（分片重组用）。
    pub packet_id: u16,
    /// 分片 ID。
    pub frag_id: u8,
    /// 分片总数。
    pub frag_count: u8,
    /// 目标地址（借用）。
    pub addr: &'a str,
    /// 数据负载（借用）。
    pub data: &'a [u8],
}

/// 解析 session id 已剥离的 UDP 消息体（零拷贝：addr/data 均借用入参）。
///
/// 判定与 [`UdpMessage::parse`] 对同一字节序列逐条一致（长度 / 地址长度 / utf8），
/// 仅省掉拥有型拷贝。
pub(crate) fn parse_body(body: &[u8]) -> Result<UdpMessageBody<'_>, HysteriaProxyError> {
    if body.len() < 4 {
        return Err(HysteriaProxyError::ProtocolParse("udp message too short".into()));
    }
    let packet_id = u16::from_be_bytes([body[0], body[1]]);
    let frag_id = body[2];
    let frag_count = body[3];
    // 从偏移 4 开始读 varint addr_len
    let mut cursor = io::Cursor::new(&body[4..]);
    let addr_len = read_varint(&mut cursor)
        .map_err(|e| HysteriaProxyError::ProtocolParse(format!("udp msg addr len: {e}")))?;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return Err(HysteriaProxyError::ProtocolParse("invalid address length".into()));
    }
    let consumed = cursor.position() as usize;
    let rest = &body[4 + consumed..];
    if rest.len() <= addr_len as usize {
        // 需要 addr + 至少 1 字节 data
        return Err(HysteriaProxyError::ProtocolParse("invalid message length".into()));
    }
    let addr = std::str::from_utf8(&rest[..addr_len as usize])
        .map_err(|e| HysteriaProxyError::ProtocolParse(format!("udp msg addr utf8: {e}")))?;
    Ok(UdpMessageBody { packet_id, frag_id, frag_count, addr, data: &rest[addr_len as usize..] })
}

/// 分片 UDP 消息（对应 Go `FragUDPMessage`）。
///
/// 若消息 <= max_size 直接返回单元素，否则按 max_payload_size 切片。
pub fn frag_udp_message(m: &UdpMessage, max_size: usize) -> Vec<UdpMessage> {
    if m.size() <= max_size {
        return vec![m.clone()];
    }
    let header_size = m.header_size();
    let max_payload = max_size.saturating_sub(header_size);
    if max_payload == 0 {
        return vec![];
    }
    let full = &m.data;
    let frag_count = full.len().div_ceil(max_payload);
    if frag_count > usize::from(u8::MAX) {
        // FragCount 线上是 uint8：超过 255 片直接丢弃（对应 Go 61fc41d2）。
        return Vec::new();
    }
    let frag_count = frag_count as u8;
    let mut frags = Vec::with_capacity(frag_count as usize);
    let mut off = 0;
    let mut frag_id: u8 = 0;
    while off < full.len() {
        let end = (off + max_payload).min(full.len());
        frags.push(UdpMessage {
            session_id: m.session_id,
            packet_id: m.packet_id,
            frag_id,
            frag_count,
            addr: m.addr.clone(),
            data: full[off..end].to_vec(),
        });
        off = end;
        frag_id = frag_id.saturating_add(1);
    }
    frags
}
/// UDP 消息重组器（对应 Go `Defragger`）。
///
/// 当前实现一次只处理一个 packet_id 的分片。
/// 新 packet_id 到达时丢弃之前状态。
pub struct Defragger {
    /// 当前正在重组的 packet_id。
    pkt_id: u16,
    /// 当前重组所属 session（分片间必须一致）。
    session_id: u32,
    /// 当前重组的目标地址（分片间必须一致）。
    addr: String,
    /// 已收到的分片。
    frags: Vec<Option<UdpMessage>>,
    /// 已收到分片数。
    count: u8,
    /// 已收到数据总长。
    data_size: usize,
    /// 本次重组起点（绝对时限锚点；重复分片不续期）。
    started: Instant,
    /// 本次重组时限。
    timeout: Duration,
}

impl Defragger {
    /// 构造空重组器。
    #[must_use]
    #[allow(clippy::disallowed_methods, reason = "分片重组绝对时限锚点；Clock 端口注入待 bd 39hko")]
    pub fn new() -> Self {
        Self {
            pkt_id: 0,
            session_id: 0,
            addr: String::new(),
            frags: Vec::new(),
            count: 0,
            data_size: 0,
            started: Instant::now(),
            timeout: FRAGMENT_ASSEMBLY_TIMEOUT,
        }
    }

    /// 覆盖重组时限（测试用：免等真实 [`FRAGMENT_ASSEMBLY_TIMEOUT`]）。
    #[cfg(test)]
    fn with_assembly_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// 投入一个分片，若所有分片齐备返回完整消息。
    ///
    /// 对应 Go `Defragger.Feed`（入参按值传入：非 frag 快路原样交还，分片路径
    /// 直接收进重组表——两条路径都不留 clone）。
    ///
    /// GH #249 加固（畸形态才触发，合规发送方含 Go 不感知）：
    /// - 聚合载荷超 [`MAX_UDP_DATAGRAM_SIZE`] ⇒ 整组丢弃（不按声明值预分配）；
    /// - 同一报文的分片必须同地址 / 同 session，冲突 ⇒ 整组丢弃；
    /// - 单次重组有绝对时限，重复分片不续期，超时释放全部已持有分片。
    #[allow(clippy::disallowed_methods, reason = "分片重组绝对时限锚点；Clock 端口注入待 bd 39hko")]
    pub fn feed(&mut self, m: UdpMessage) -> Option<UdpMessage> {
        // 无分片或单分片直接返回
        if m.frag_count <= 1 {
            return Some(m);
        }
        if m.frag_id >= m.frag_count {
            return None;
        }
        let (packet_id, frag_count) = (m.packet_id, m.frag_count);
        // 续接当前重组：同 packet_id、同分片数、未超绝对时限
        let continuing = packet_id == self.pkt_id
            && frag_count as usize == self.frags.len()
            && self.started.elapsed() <= self.timeout;
        if continuing && (m.addr != self.addr || m.session_id != self.session_id) {
            // 地址/会话元数据冲突 ⇒ 无法判定回包目的地，整组丢弃（不以此片重启）
            self.clear();
            return None;
        }
        if !continuing {
            // 新报文 / 分片数变化 / 上一组超时：丢弃旧状态（释放已持有分片）
            self.clear();
            self.pkt_id = packet_id;
            self.session_id = m.session_id;
            self.addr.push_str(&m.addr);
            self.frags = vec![None; frag_count as usize];
            self.started = Instant::now();
        }
        let frag_id = m.frag_id as usize;
        if self.frags[frag_id].is_some() {
            return None; // 重复分片：忽略（不续期、不计字节）
        }
        if self.data_size + m.data.len() > MAX_UDP_DATAGRAM_SIZE {
            self.clear();
            return None;
        }
        self.data_size += m.data.len();
        self.frags[frag_id] = Some(m);
        self.count += 1;
        if self.count < frag_count {
            return None;
        }
        let mut data = Vec::with_capacity(self.data_size);
        for f in self.frags.iter().flatten() {
            data.extend_from_slice(&f.data);
        }
        let result = UdpMessage {
            session_id: self.session_id,
            packet_id,
            frag_id: 0,
            frag_count: 1,
            addr: std::mem::take(&mut self.addr),
            data,
        };
        self.clear();
        Some(result)
    }

    /// 丢弃当前重组状态并释放已持有的分片。
    fn clear(&mut self) {
        self.frags.clear();
        self.count = 0;
        self.data_size = 0;
        self.addr.clear();
    }
}

impl Default for Defragger {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_request_roundtrip() {
        let addr = "example.com:443";
        let mut buf = Vec::new();
        write_tcp_request(&mut buf, addr).expect("write should succeed");
        let mut cursor = io::Cursor::new(&buf);
        let decoded = read_tcp_request(&mut cursor).expect("read should succeed");
        assert_eq!(decoded, addr);
    }

    #[test]
    fn tcp_response_roundtrip_ok() {
        let mut buf = Vec::new();
        write_tcp_response(&mut buf, true, "").expect("write should succeed");
        let mut cursor = io::Cursor::new(&buf);
        let (ok, msg) = read_tcp_response(&mut cursor).expect("read should succeed");
        assert!(ok);
        assert!(msg.is_empty());
    }

    #[test]
    fn tcp_response_roundtrip_err() {
        let mut buf = Vec::new();
        write_tcp_response(&mut buf, false, "rejected").expect("write should succeed");
        let mut cursor = io::Cursor::new(&buf);
        let (ok, msg) = read_tcp_response(&mut cursor).expect("read should succeed");
        assert!(!ok);
        assert_eq!(msg, "rejected");
    }

    #[test]
    fn udp_message_parse_roundtrip() {
        let m = UdpMessage {
            session_id: 42,
            packet_id: 7,
            frag_id: 0,
            frag_count: 1,
            addr: "8.8.8.8:53".into(),
            data: vec![1, 2, 3, 4],
        };
        let sz = m.size();
        let mut buf = vec![0u8; sz + 16];
        let n = m.serialize(&mut buf);
        assert_eq!(n, sz);
        let parsed = UdpMessage::parse(&buf[..n]).expect("parse should succeed");
        assert_eq!(parsed.session_id, 42);
        assert_eq!(parsed.packet_id, 7);
        assert_eq!(parsed.addr, "8.8.8.8:53");
        assert_eq!(parsed.data, vec![1, 2, 3, 4]);
    }

    #[test]
    fn frag_and_defrag_roundtrip() {
        let m = UdpMessage {
            session_id: 1,
            packet_id: 100,
            frag_id: 0,
            frag_count: 1,
            addr: "1.2.3.4:53".into(),
            data: vec![0xAA; 200],
        };
        // 强制小 max_size 触发分片
        let frags = frag_udp_message(&m, 80);
        assert!(frags.len() > 1, "should fragment");
        let mut defrag = Defragger::new();
        let mut result = None;
        for frag in frags {
            if let Some(complete) = defrag.feed(frag) {
                result = Some(complete);
            }
        }
        let complete = result.expect("should defrag");
        assert_eq!(complete.data, vec![0xAA; 200]);
        assert_eq!(complete.addr, "1.2.3.4:53");
    }

    /// 分片数边界（对齐 Go `TestFragUDPMessageFragCountBoundary`）：255 片合法，
    /// 256 片超过 uint8 上限必须丢弃而不回绕。
    #[test]
    fn frag_udp_message_frag_count_boundary() {
        let mut msg = UdpMessage {
            session_id: 0,
            packet_id: 1,
            frag_id: 0,
            frag_count: 1,
            addr: "a.example:443".into(),
            data: vec![0u8; 255 * 10],
        };
        let max_size = 10 + msg.header_size();
        let frags = frag_udp_message(&msg, max_size);
        assert_eq!(frags.len(), 255);
        for (i, frag) in frags.iter().enumerate() {
            assert_eq!(frag.frag_id, i as u8);
            assert_eq!(frag.frag_count, 255);
        }
        assert_eq!(frags[254].data.len(), 10);

        msg.data = vec![0u8; 256 * 10];
        assert!(frag_udp_message(&msg, max_size).is_empty(), "256 片必须丢弃");
    }

    #[test]
    fn defragger_single_frag_returns_immediately() {
        let m = UdpMessage {
            session_id: 0,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            addr: "a:1".into(),
            data: vec![1],
        };
        let mut d = Defragger::new();
        let r = d.feed(m).expect("single frag should return");
        assert_eq!(r.data, vec![1]);
    }

    /// 构造一个分片（`data` 全部填 `frag_id`，便于校验拼接顺序）。
    fn frag_msg(packet_id: u16, frag_id: u8, frag_count: u8, addr: &str, len: usize) -> UdpMessage {
        UdpMessage {
            session_id: 0,
            packet_id,
            frag_id,
            frag_count,
            addr: addr.into(),
            data: vec![frag_id; len],
        }
    }

    /// GH #249：聚合载荷超 UDP 上限 ⇒ 整组丢弃，且已持有分片全部释放（不按声明值分配）。
    #[test]
    fn defragger_rejects_assembly_over_max_udp_payload() {
        let mut d = Defragger::new();
        // 4 × 20000B = 80000 > 65507：第 4 片越过上限
        for frag_id in 0..4u8 {
            assert!(
                d.feed(frag_msg(1, frag_id, 4, "1.2.3.4:53", 20_000)).is_none(),
                "超限序列不得产出报文"
            );
        }
        assert_eq!(d.data_size, 0, "超限后已持有分片必须释放");

        // 状态已清：后续正常报文照常重组
        assert!(d.feed(frag_msg(2, 0, 2, "1.2.3.4:53", 10)).is_none());
        let done = d.feed(frag_msg(2, 1, 2, "1.2.3.4:53", 10)).expect("正常报文应重组");
        assert_eq!(done.data.len(), 20);
    }

    /// GH #249：重组有绝对时限——超时释放已持有分片，迟到/重复分片不得续命旧状态。
    #[test]
    fn defragger_drops_assembly_after_absolute_deadline() {
        let mut d = Defragger::new().with_assembly_timeout(Duration::from_millis(50));
        assert!(d.feed(frag_msg(1, 0, 3, "1.2.3.4:53", 1000)).is_none());
        let started = d.started;
        assert_eq!(d.data_size, 1000);

        // 重复分片：忽略且不续期（起点与已持有字节都不变）
        assert!(d.feed(frag_msg(1, 0, 3, "1.2.3.4:53", 1000)).is_none());
        assert_eq!(d.started, started, "重复分片不得延长装配时限");
        assert_eq!(d.data_size, 1000);

        std::thread::sleep(Duration::from_millis(200));
        // 迟到分片：旧状态已过期释放，只保留本片（不得累计成 2000）
        assert!(d.feed(frag_msg(1, 2, 3, "1.2.3.4:53", 1000)).is_none());
        assert_eq!(d.data_size, 1000, "超时后旧分片必须释放");

        // 补齐其余分片仍可重组（时限自新的首片起算）
        assert!(d.feed(frag_msg(1, 0, 3, "1.2.3.4:53", 1000)).is_none());
        let done = d.feed(frag_msg(1, 1, 3, "1.2.3.4:53", 1000)).expect("补齐后应重组");
        assert_eq!(done.data.len(), 3000);
    }

    /// GH #249：同一报文的分片必须同地址 / 同 session，冲突 ⇒ 整组丢弃。
    #[test]
    fn defragger_rejects_conflicting_fragment_metadata() {
        // 地址冲突
        let mut d = Defragger::new();
        assert!(d.feed(frag_msg(1, 0, 2, "1.2.3.4:53", 100)).is_none());
        assert!(d.feed(frag_msg(1, 1, 2, "5.6.7.8:53", 100)).is_none(), "地址冲突不得产出报文");
        assert_eq!(d.data_size, 0, "冲突后整组释放");
        // 冲突不污染后续：正确地址可重新组装
        assert!(d.feed(frag_msg(1, 0, 2, "1.2.3.4:53", 100)).is_none());
        let done = d.feed(frag_msg(1, 1, 2, "1.2.3.4:53", 100)).expect("冲突后应可重组");
        assert_eq!(done.addr, "1.2.3.4:53");

        // session 冲突
        let mut d = Defragger::new();
        let mut a = frag_msg(2, 0, 2, "1.2.3.4:53", 100);
        a.session_id = 1;
        let mut b = frag_msg(2, 1, 2, "1.2.3.4:53", 100);
        b.session_id = 2;
        assert!(d.feed(a).is_none());
        assert!(d.feed(b).is_none(), "session 冲突不得产出报文");
        assert_eq!(d.data_size, 0);
    }

    /// GH #249 正常路径：60KB UDP 报文按发送侧同一算法分片 → 重组逐字节一致
    /// （Go `FragUDPMessage`/`Defragger` 同算法，合规分片永远撞不到加固上限）。
    #[test]
    fn defragger_reassembles_max_sized_datagram() {
        let payload = vec![0x5Au8; 60_000];
        let m = UdpMessage {
            session_id: 0,
            packet_id: 77,
            frag_id: 0,
            frag_count: 1,
            addr: "8.8.8.8:53".into(),
            data: payload.clone(),
        };
        let frags = frag_udp_message(&m, 1187);
        assert!(frags.len() > 1 && frags.len() <= 255, "分片数 {}", frags.len());
        let mut d = Defragger::new();
        let mut out = None;
        for f in frags {
            if let Some(done) = d.feed(f) {
                out = Some(done);
            }
        }
        let done = out.expect("应重组");
        assert_eq!(done.data, payload);
        assert_eq!(done.addr, "8.8.8.8:53");
        assert_eq!((done.frag_id, done.frag_count), (0, 1));
    }

    // ===== varint 限幅回归（超限帧被拒） =====

    /// varint → bytes（测试辅助；`write_varint` 需要预分配缓冲，不增长 Vec）。
    fn varint_bytes(v: u64) -> Vec<u8> {
        let mut b = [0u8; 8];
        let n = write_varint(&mut b, v);
        b[..n].to_vec()
    }

    #[test]
    fn tcp_request_rejects_oversize_addr_len() {
        let buf = varint_bytes(MAX_ADDRESS_LENGTH + 1);
        let err = read_tcp_request(&mut io::Cursor::new(&buf)).unwrap_err();
        assert!(err.to_string().contains("invalid address length"), "got {err}");
    }

    // ===== Go 26.10.17 `proxy/hysteria/protocol.go:17-19` 上限逐条对拍 =====
    //
    // Go: MaxAddressLength = 2048 / MaxMessageLength = 2048 / MaxPaddingLength = 4096。
    // 下面用**写死数值**（不引用本 crate 常量）断言行为，红绿不随常量漂移。

    /// Go `MaxAddressLength = 2048`：界内（恰 2048）收。
    #[test]
    fn tcp_request_accepts_addr_len_at_go_limit_2048() {
        let addr = vec![b'a'; 2048];
        let mut buf = varint_bytes(2048);
        buf.extend_from_slice(&addr);
        buf.extend(varint_bytes(0)); // padding_len = 0
        let decoded =
            read_tcp_request(&mut io::Cursor::new(&buf)).expect("2048B addr should be accepted");
        assert_eq!(decoded.len(), 2048);
    }

    /// Go `MaxAddressLength = 2048`：超限（2049）拒。
    #[test]
    fn tcp_request_rejects_addr_len_above_go_limit_2048() {
        let buf = varint_bytes(2049);
        let err = read_tcp_request(&mut io::Cursor::new(&buf)).unwrap_err();
        assert!(err.to_string().contains("invalid address length"), "got {err}");
    }

    /// Go `MaxMessageLength = 2048`：界内（恰 2048）收。
    #[test]
    fn tcp_response_accepts_msg_len_at_go_limit_2048() {
        let msg = "x".repeat(2048);
        let mut buf = vec![0u8]; // status = ok
        buf.extend(varint_bytes(2048));
        buf.extend_from_slice(msg.as_bytes());
        buf.extend(varint_bytes(0)); // padding_len = 0
        let (ok, decoded) =
            read_tcp_response(&mut io::Cursor::new(&buf)).expect("2048B msg should be accepted");
        assert!(ok);
        assert_eq!(decoded.len(), 2048);
    }

    /// Go `MaxMessageLength = 2048`：超限（2049）拒。
    #[test]
    fn tcp_response_rejects_msg_len_above_go_limit_2048() {
        let mut buf = vec![0u8]; // status = ok
        buf.extend(varint_bytes(2049));
        buf.extend(varint_bytes(0));
        let err = read_tcp_response(&mut io::Cursor::new(&buf)).unwrap_err();
        assert!(err.to_string().contains("invalid message length"), "got {err}");
    }

    /// Go `MaxPaddingLength = 4096`：界内（恰 4096）收。
    #[test]
    fn tcp_request_accepts_padding_len_at_go_limit_4096() {
        let addr = b"example.com:443";
        let mut buf = varint_bytes(addr.len() as u64);
        buf.extend_from_slice(addr);
        buf.extend(varint_bytes(4096));
        buf.extend(std::iter::repeat_n(0u8, 4096));
        let mut cursor = io::Cursor::new(&buf);
        let decoded = read_tcp_request(&mut cursor).expect("4096B padding should be accepted");
        assert_eq!(decoded, "example.com:443");
        assert_eq!(cursor.position() as usize, buf.len(), "padding fully consumed");
    }

    /// Go `MaxPaddingLength = 4096`：超限（4097）拒。
    #[test]
    fn tcp_request_rejects_padding_len_above_go_limit_4096() {
        let addr = b"example.com:443";
        let mut buf = varint_bytes(addr.len() as u64);
        buf.extend_from_slice(addr);
        buf.extend(varint_bytes(4097));
        let err = read_tcp_request(&mut io::Cursor::new(&buf)).unwrap_err();
        assert!(err.to_string().contains("invalid padding length"), "got {err}");
    }

    /// Go `MaxPaddingLength = 4096`（响应面同一常量）：超限（4097）拒。
    #[test]
    fn tcp_response_rejects_padding_len_above_go_limit_4096() {
        let mut buf = vec![0u8]; // status = ok
        buf.extend(varint_bytes(0)); // msg_len = 0
        buf.extend(varint_bytes(4097));
        let err = read_tcp_response(&mut io::Cursor::new(&buf)).unwrap_err();
        assert!(err.to_string().contains("invalid padding length"), "got {err}");
    }

    /// Go `ParseUDPMessage` 拒 `lAddr > MaxMessageLength`（Go 用 MessageLength
    /// 判地址长度；与 MaxAddressLength 同为 2048，数值等价）。
    /// 界内（2048）收。
    #[test]
    fn udp_message_accepts_addr_len_at_go_limit_2048() {
        let mut m = vec![0u8; 8];
        m.extend(varint_bytes(2048));
        m.extend(vec![b'a'; 2048]);
        m.push(0x42); // 至少 1 字节 data
        let parsed = UdpMessage::parse(&m).expect("2048B addr should be accepted");
        assert_eq!(parsed.addr.len(), 2048);
        assert_eq!(parsed.data, vec![0x42]);
    }

    /// Go `ParseUDPMessage`：超限（2049）拒。
    #[test]
    fn udp_message_rejects_addr_len_above_go_limit_2048() {
        let mut m = vec![0u8; 8];
        m.extend(varint_bytes(2049));
        let err = UdpMessage::parse(&m).unwrap_err();
        assert!(err.to_string().contains("invalid address length"), "got {err}");
    }

    #[test]
    fn tcp_request_rejects_oversize_padding_len() {
        let addr = b"example.com:443";
        let mut buf = varint_bytes(addr.len() as u64);
        buf.extend_from_slice(addr);
        buf.extend(varint_bytes(MAX_PADDING_LENGTH + 1));
        let err = read_tcp_request(&mut io::Cursor::new(&buf)).unwrap_err();
        assert!(err.to_string().contains("invalid padding length"), "got {err}");
    }

    #[test]
    fn tcp_request_discards_padding_up_to_limit() {
        // 上限值 64 KiB padding 合法，且被块读完整消化（位置=总长证明无残留）
        let addr = b"example.com:443";
        let mut buf = varint_bytes(addr.len() as u64);
        buf.extend_from_slice(addr);
        buf.extend(varint_bytes(MAX_PADDING_LENGTH));
        buf.extend(std::iter::repeat_n(0u8, MAX_PADDING_LENGTH as usize));
        let mut cursor = io::Cursor::new(&buf);
        let decoded = read_tcp_request(&mut cursor).expect("64KiB padding should be accepted");
        assert_eq!(decoded, "example.com:443");
        assert_eq!(cursor.position() as usize, buf.len(), "padding fully consumed");
    }

    #[test]
    fn tcp_response_rejects_oversize_msg_len() {
        let mut buf = vec![0u8]; // status
        buf.extend(varint_bytes(MAX_MESSAGE_LENGTH + 1));
        buf.extend(varint_bytes(0));
        let err = read_tcp_response(&mut io::Cursor::new(&buf)).unwrap_err();
        assert!(err.to_string().contains("invalid message length"), "got {err}");
    }

    #[test]
    fn tcp_response_rejects_oversize_padding_len() {
        let mut buf = vec![0u8]; // status
        buf.extend(varint_bytes(0)); // msg_len
        buf.extend(varint_bytes(MAX_PADDING_LENGTH + 1));
        let err = read_tcp_response(&mut io::Cursor::new(&buf)).unwrap_err();
        assert!(err.to_string().contains("invalid padding length"), "got {err}");
    }

    #[test]
    fn tcp_response_rejects_msg_over_go_limit_2048() {
        // Go `MaxMessageLength = 2048`：2049 字节消息必须被拒。
        //
        // 【旧断言更新说明】本测试旧版断言"2049B msg 应被接受"（锁定 64 KiB
        // 放宽口径），与 Go 26.10.17 `MaxMessageLength = 2048` 不符，按新口径
        // 改为拒——**收紧**，不是放宽。
        let msg = "x".repeat(2049);
        let mut buf = vec![0u8]; // status
        buf.extend(varint_bytes(msg.len() as u64));
        buf.extend_from_slice(msg.as_bytes());
        buf.extend(varint_bytes(0));
        let err = read_tcp_response(&mut io::Cursor::new(&buf)).unwrap_err();
        assert!(err.to_string().contains("invalid message length"), "got {err}");
    }

    #[test]
    fn udp_message_rejects_oversize_addr_len() {
        let mut m = vec![0u8; 8];
        m.extend(varint_bytes(MAX_ADDRESS_LENGTH + 1));
        let err = UdpMessage::parse(&m).unwrap_err();
        assert!(err.to_string().contains("invalid address length"), "got {err}");
    }
}
