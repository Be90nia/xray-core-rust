//! TURN / STUN wire 原语（对齐 Go `pion/stun/v3` + `finalmask/turn/protocol.go`）。
//!
//! 只实现 TURN 客户端用到的子集：消息头/属性编解码、XOR 地址、MESSAGE-INTEGRITY
//! （RFC 5389 §15.4 长期凭证：key = MD5(username:realm:password)；HMAC-SHA1）、
//! FINGERPRINT（CRC32-IEEE ^ 0x5354554e）、ERROR-CODE、DATA、CHANNEL-NUMBER 与
//! TURN ChannelData 帧；以及 [`parse_server`]（Go `ParseServer` 逐例对齐）。

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use md5::{Digest, Md5};
use ring::hmac;

/// RFC 5389 magic cookie。
pub(crate) const MAGIC_COOKIE: u32 = 0x2112_A442;
/// STUN 头长度（20 字节）。
pub(crate) const HEADER_LEN: usize = 20;
/// Transaction ID 长度（12 字节）。
pub(crate) const TXID_LEN: usize = 12;
/// Transaction ID。
pub(crate) type TxId = [u8; TXID_LEN];

const CLASS_REQUEST: u16 = 0;
const CLASS_INDICATION: u16 = 1;
const CLASS_SUCCESS: u16 = 2;
const CLASS_ERROR: u16 = 3;

/// STUN message class（2-bit）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Request,
    Indication,
    Success,
    Error,
}

impl Class {
    fn bits(self) -> u16 {
        match self {
            Self::Request => CLASS_REQUEST,
            Self::Indication => CLASS_INDICATION,
            Self::Success => CLASS_SUCCESS,
            Self::Error => CLASS_ERROR,
        }
    }

    fn from_bits(v: u16) -> Self {
        match v {
            CLASS_REQUEST => Self::Request,
            CLASS_INDICATION => Self::Indication,
            CLASS_SUCCESS => Self::Success,
            _ => Self::Error,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Indication => "indication",
            Self::Success => "success response",
            Self::Error => "error response",
        }
    }
}

pub(crate) const METHOD_BINDING: u16 = 0x001;
pub(crate) const METHOD_ALLOCATE: u16 = 0x003;
pub(crate) const METHOD_REFRESH: u16 = 0x004;
pub(crate) const METHOD_SEND: u16 = 0x006;
pub(crate) const METHOD_DATA: u16 = 0x007;
pub(crate) const METHOD_CREATE_PERMISSION: u16 = 0x008;
pub(crate) const METHOD_CHANNEL_BIND: u16 = 0x009;

pub(crate) const ATTR_USERNAME: u16 = 0x0006;
pub(crate) const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub(crate) const ATTR_ERROR_CODE: u16 = 0x0009;
pub(crate) const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
pub(crate) const ATTR_LIFETIME: u16 = 0x000D;
pub(crate) const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
pub(crate) const ATTR_DATA: u16 = 0x0013;
pub(crate) const ATTR_REALM: u16 = 0x0014;
pub(crate) const ATTR_NONCE: u16 = 0x0015;
pub(crate) const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
pub(crate) const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
pub(crate) const ATTR_FINGERPRINT: u16 = 0x8028;

/// REQUESTED-TRANSPORT 值：UDP（17）在最高字节（`transportUDP << 24`）。
pub(crate) const REQUESTED_TRANSPORT_UDP: u32 = 17 << 24;
/// 长期凭证默认 realm 请求失败错误码（401）。
pub(crate) const CODE_UNAUTHORIZED: u16 = 401;
/// stale nonce（438）。
pub(crate) const CODE_STALE_NONCE: u16 = 438;
/// TURN ChannelNumber 范围。
pub(crate) const CHANNEL_MIN: u16 = 0x4000;
pub(crate) const CHANNEL_MAX: u16 = 0x7FFF;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// STUN message type（method 12-bit + class 2-bit，RFC 5389 §6 位布置）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MessageType {
    pub method: u16,
    pub class: Class,
}

impl MessageType {
    /// 编码为 16-bit wire 值（pion `MessageType.Value` 同式）。
    pub(crate) fn value(self) -> u16 {
        let m = self.method;
        let a = m & 0x000F;
        let b = m & 0x0070;
        let d = m & 0x0F80;
        let method = a + (b << 1) + (d << 2);
        let c = self.class.bits();
        let class = ((c & 1) << 4) + ((c & 2) << 7);
        method + class
    }

    fn from_value(v: u16) -> Self {
        let c0 = (v >> 4) & 1;
        let c1 = (v >> 7) & 2;
        let class = Class::from_bits(c0 + c1);
        let method = (v & 0x000F) + ((v >> 1) & 0x0070) + ((v >> 2) & 0x0F80);
        Self { method, class }
    }

    fn display(self) -> String {
        format!("{} {}", method_name(self.method), self.class.name())
    }
}

fn method_name(m: u16) -> String {
    match m {
        METHOD_BINDING => "Binding".into(),
        METHOD_ALLOCATE => "Allocate".into(),
        METHOD_REFRESH => "Refresh".into(),
        METHOD_SEND => "Send".into(),
        METHOD_DATA => "Data".into(),
        METHOD_CREATE_PERMISSION => "CreatePermission".into(),
        METHOD_CHANNEL_BIND => "ChannelBind".into(),
        other => format!("0x{other:x}"),
    }
}

fn padded_len(len: usize) -> usize {
    (len + 3) & !3
}

/// 已解码 STUN 消息（属性值按类型首次查找语义与 pion `Message.Get` 一致）。
#[derive(Debug, Clone)]
pub(crate) struct Message {
    pub typ: MessageType,
    pub txid: TxId,
    pub attrs: Vec<(u16, Vec<u8>)>,
}

impl Message {
    /// 解码 wire 字节；cookie/长度/属性越界返回 `None`（不 panic）。
    pub(crate) fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < HEADER_LEN {
            return None;
        }
        let mtype = u16::from_be_bytes([raw[0], raw[1]]);
        let length = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        let cookie = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if cookie != MAGIC_COOKIE {
            return None;
        }
        let full = HEADER_LEN.checked_add(length)?;
        if raw.len() < full {
            return None;
        }
        let mut txid = [0u8; TXID_LEN];
        txid.copy_from_slice(&raw[8..HEADER_LEN]);
        let mut attrs = Vec::new();
        let mut b = &raw[HEADER_LEN..full];
        while !b.is_empty() {
            if b.len() < 4 {
                return None;
            }
            let mut t = u16::from_be_bytes([b[0], b[1]]);
            // pion compatAttrType：旧 MS-TURN XOR-MAPPED-ADDRESS 别名。
            if t == 0x8020 {
                t = 0x0020;
            }
            let l = usize::from(u16::from_be_bytes([b[2], b[3]]));
            let padded = padded_len(l);
            if b.len() < 4 + padded {
                return None;
            }
            attrs.push((t, b[4..4 + l].to_vec()));
            b = &b[4 + padded..];
        }
        Some(Self { typ: MessageType::from_value(mtype), txid, attrs })
    }

    /// 首个指定类型属性值（pion `Message.Get` 同语义：找不到返回 `None`）。
    pub(crate) fn get(&self, t: u16) -> Option<&[u8]> {
        self.attrs.iter().find(|(k, _)| *k == t).map(|(_, v)| v.as_slice())
    }
}

/// 判断字节流是否 STUN 消息（pion `stun.IsMessage`：仅 cookie 判据）。
pub(crate) fn is_stun_message(b: &[u8]) -> bool {
    b.len() >= HEADER_LEN && u32::from_be_bytes([b[4], b[5], b[6], b[7]]) == MAGIC_COOKIE
}

/// 随机 transaction ID（与 Go 客户端零 txid 不同：RFC 5389 要求每条请求唯一，
/// 避免并发请求在 `txs` 表上互相覆盖；服务端仅原样回显 txid，不影响 wire 互操作）。
pub(crate) fn new_txid() -> TxId {
    let mut txid = [0u8; TXID_LEN];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut txid);
    txid
}

/// 消息构造属性项；`Peer` 的 XOR 地址在构建时用当前 txid 计算（对应 Go
/// `peerAttr` setter 延迟到 `stun.Build` 阶段读取 `m.TransactionID`）。
pub(crate) enum AttrRef<'a> {
    Raw(u16, &'a [u8]),
    Peer(SocketAddr),
}

/// 长期凭证请求的认证视图。
pub(crate) struct AuthView<'a> {
    pub key: &'a [u8; 16],
    pub username: &'a str,
    pub realm: &'a [u8],
    pub nonce: &'a [u8],
}

fn push_attr(raw: &mut Vec<u8>, t: u16, v: &[u8]) {
    raw.extend_from_slice(&t.to_be_bytes());
    raw.extend_from_slice(&(v.len() as u16).to_be_bytes());
    raw.extend_from_slice(v);
    let pad = (4 - (v.len() % 4)) % 4;
    raw.resize(raw.len() + pad, 0);
}

/// 构造 STUN 消息（对齐 pion `Message.Build` + `MessageIntegrity.AddTo` +
/// `Fingerprint.AddTo` 的长度字段/顺序语义）。
///
/// 属性顺序：调用方 `attrs` → （auth 时）USERNAME/REALM/NONCE/MESSAGE-INTEGRITY →
/// FINGERPRINT。auth 与 fingerprint 写入前先按 RFC 5389 调整头部 length 字段。
pub(crate) fn build_packet(
    method: u16,
    class: Class,
    txid: &TxId,
    attrs: &[AttrRef<'_>],
    auth: Option<&AuthView<'_>>,
    fingerprint: bool,
) -> io::Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(128);
    raw.extend_from_slice(&MessageType { method, class }.value().to_be_bytes());
    raw.extend_from_slice(&[0, 0]);
    raw.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    raw.extend_from_slice(txid);
    for attr in attrs {
        match attr {
            AttrRef::Raw(t, v) => push_attr(&mut raw, *t, v),
            AttrRef::Peer(addr) => {
                let v = xor_address(*addr, txid);
                push_attr(&mut raw, ATTR_XOR_PEER_ADDRESS, &v);
            },
        }
    }
    if let Some(a) = auth {
        // pion TextAttribute.AddToAs 长度上限（USERNAME 513 / REALM,NONCE 763）。
        if a.username.len() > 513 {
            return Err(invalid("turn: username too long"));
        }
        if a.realm.len() > 763 {
            return Err(invalid("turn: realm too long"));
        }
        if a.nonce.len() > 763 {
            return Err(invalid("turn: nonce too long"));
        }
        push_attr(&mut raw, ATTR_USERNAME, a.username.as_bytes());
        push_attr(&mut raw, ATTR_REALM, a.realm);
        push_attr(&mut raw, ATTR_NONCE, a.nonce);
        let length = (raw.len() - HEADER_LEN + 24) as u16;
        raw[2..4].copy_from_slice(&length.to_be_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, a.key);
        let tag = hmac::sign(&key, &raw);
        push_attr(&mut raw, ATTR_MESSAGE_INTEGRITY, tag.as_ref());
    }
    if fingerprint {
        let length = (raw.len() - HEADER_LEN + 8) as u16;
        raw[2..4].copy_from_slice(&length.to_be_bytes());
        let value = crc32_ieee(&raw) ^ 0x5354_554E;
        push_attr(&mut raw, ATTR_FINGERPRINT, &value.to_be_bytes());
    } else {
        let length = (raw.len() - HEADER_LEN) as u16;
        raw[2..4].copy_from_slice(&length.to_be_bytes());
    }
    Ok(raw)
}

/// CRC-32/IEEE（STUN FINGERPRINT 用；逐位实现避免引额外依赖）。
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// 长期凭证 key：`MD5(username ":" realm ":" password)`（pion `NewLongTermIntegrity`）。
pub(crate) fn long_term_key(username: &str, realm: &[u8], password: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(username.as_bytes());
    h.update(b":");
    h.update(realm);
    h.update(b":");
    h.update(password.as_bytes());
    let out = h.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&out);
    key
}

/// 校验消息中的 MESSAGE-INTEGRITY（按 RFC 5389 把头部 length 调整为包含 MI）。
#[cfg(test)]
pub(crate) fn check_integrity(raw: &[u8], key: &[u8; 16]) -> bool {
    if raw.len() < HEADER_LEN {
        return false;
    }
    let mut off = HEADER_LEN;
    let mut found = None;
    while off + 4 <= raw.len() {
        let t = u16::from_be_bytes([raw[off], raw[off + 1]]);
        let l = usize::from(u16::from_be_bytes([raw[off + 2], raw[off + 3]]));
        let padded = padded_len(l);
        if off + 4 + padded > raw.len() {
            return false;
        }
        if t == ATTR_MESSAGE_INTEGRITY && l == 20 {
            found = Some((off, &raw[off + 4..off + 24]));
            break;
        }
        off += 4 + padded;
    }
    let Some((mi_off, value)) = found else {
        return false;
    };
    let mut prefix = raw[..mi_off].to_vec();
    let length = (mi_off - HEADER_LEN + 24) as u16;
    prefix[2..4].copy_from_slice(&length.to_be_bytes());
    let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = hmac::sign(&k, &prefix);
    tag.as_ref() == value
}

/// 校验消息 FINGERPRINT 属性值（测试/协议自检用）。
#[cfg(test)]
pub(crate) fn check_fingerprint(raw: &[u8]) -> bool {
    let Some(msg) = Message::decode(raw) else {
        return false;
    };
    let Some(v) = msg.get(ATTR_FINGERPRINT) else {
        return false;
    };
    if v.len() != 4 || raw.len() < HEADER_LEN + 8 {
        return false;
    }
    let attr_start = raw.len() - 8;
    let mut prefix = raw[..attr_start].to_vec();
    let length = (attr_start - HEADER_LEN + 8) as u16;
    prefix[2..4].copy_from_slice(&length.to_be_bytes());
    let expected = crc32_ieee(&prefix) ^ 0x5354_554E;
    let actual = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
    expected == actual
}

/// XOR-地址属性值编码（IPv4 8 字节 / IPv6 20 字节；pion `XORMappedAddress.AddToAs`）。
pub(crate) fn xor_address(addr: SocketAddr, txid: &TxId) -> Vec<u8> {
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    key[4..].copy_from_slice(txid);
    let port = addr.port() ^ ((MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            let mut out = Vec::with_capacity(8);
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            for (byte, mask) in octets.iter().zip(key.iter()) {
                out.push(byte ^ mask);
            }
            out
        },
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            let mut out = Vec::with_capacity(20);
            out.extend_from_slice(&2u16.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            for (byte, mask) in octets.iter().zip(key.iter()) {
                out.push(byte ^ mask);
            }
            out
        },
    }
}

/// XOR-地址属性值解码（family 仅 1/2，长度严格为 8/20）。
pub(crate) fn decode_xor_address(value: &[u8], txid: &TxId) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = u16::from_be_bytes([value[0], value[1]]);
    let port = u16::from_be_bytes([value[2], value[3]]) ^ ((MAGIC_COOKIE >> 16) as u16);
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    key[4..].copy_from_slice(txid);
    match family {
        1 => {
            if value.len() != 8 {
                return None;
            }
            let mut octets = [0u8; 4];
            for (i, slot) in octets.iter_mut().enumerate() {
                *slot = value[4 + i] ^ key[i];
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        },
        2 => {
            if value.len() != 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            for (i, slot) in octets.iter_mut().enumerate() {
                *slot = value[4 + i] ^ key[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        },
        _ => None,
    }
}

/// XOR-PEER-ADDRESS → `SocketAddr`（Go `parsePeer`）。
pub(crate) fn parse_peer(m: &Message) -> Option<SocketAddr> {
    decode_xor_address(m.get(ATTR_XOR_PEER_ADDRESS)?, &m.txid)
}

/// XOR-RELAYED-ADDRESS → `SocketAddr`（Go `parseRelayed`）。
pub(crate) fn parse_relayed(m: &Message) -> Option<SocketAddr> {
    decode_xor_address(m.get(ATTR_XOR_RELAYED_ADDRESS)?, &m.txid)
}

/// LIFETIME 属性（必须 4 字节，Go `parseLifetime`）。
pub(crate) fn parse_lifetime(m: &Message) -> Option<u32> {
    let v = m.get(ATTR_LIFETIME)?;
    if v.len() != 4 {
        return None;
    }
    Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
}

/// ERROR-CODE 属性 → `(code, reason)`（Go `errorCode`；缺失/畸形回退消息类型名）。
pub(crate) fn error_code(m: &Message) -> (u16, String) {
    let Some(v) = m.get(ATTR_ERROR_CODE) else {
        return (0, m.typ.display());
    };
    if v.len() < 4 {
        return (0, m.typ.display());
    }
    let class = u16::from(v[2] & 0x7);
    let number = u16::from(v[3]);
    let code = class * 100 + number;
    let reason = String::from_utf8_lossy(&v[4..]).into_owned();
    (code, reason)
}

/// `requested_transport()` 属性值字节（4 字节大端）。
pub(crate) fn requested_transport_value() -> [u8; 4] {
    REQUESTED_TRANSPORT_UDP.to_be_bytes()
}

/// `channelAttr(ch)` 属性值字节：`uint32(ch) << 16`。
pub(crate) fn channel_number_value(ch: u16) -> [u8; 4] {
    (u32::from(ch) << 16).to_be_bytes()
}

/// 是否 ChannelData 帧（首两 bit = 01）。
pub(crate) fn is_channel_data(b: &[u8]) -> bool {
    b.len() >= 4 && (b[0] & 0xC0) == 0x40
}

/// 解析 ChannelData 帧 → `(channel, payload)`（Go `parseChannel`）。
pub(crate) fn parse_channel(b: &[u8]) -> Option<(u16, &[u8])> {
    if b.len() < 4 {
        return None;
    }
    let ch = u16::from_be_bytes([b[0], b[1]]);
    if !(CHANNEL_MIN..=CHANNEL_MAX).contains(&ch) {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([b[2], b[3]]));
    if 4 + len > b.len() {
        return None;
    }
    Some((ch, &b[4..4 + len]))
}

/// 编码 ChannelData 帧（4 字节头 + payload + 零填充到 4 字节对齐）。
pub(crate) fn encode_channel(ch: u16, payload: &[u8]) -> Vec<u8> {
    let len = 4 + payload.len();
    let pad = (4 - (len & 3)) & 3;
    let mut out = Vec::with_capacity(len + pad);
    out.extend_from_slice(&ch.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(len + pad, 0);
    out
}

/// 解析 TURN server 地址并规范化（Go `ParseServer` 逐分支对齐）：去掉
/// `turn:`/`turn://` 前缀、端口缺省 3478；拒绝 `turns:`/`stun:`/其他 scheme、
/// 非 udp transport 查询参数、userinfo/路径、非法端口与非法 IPv6。
pub(crate) fn parse_server(s: &str) -> io::Result<String> {
    let v = s.trim();
    if v.is_empty() {
        return Err(invalid("empty server"));
    }
    let low = v.to_ascii_lowercase();
    let mut v = v;
    if low.starts_with("turns:") {
        return Err(invalid("TURN over TLS is not supported"));
    } else if low.starts_with("stun:") || low.starts_with("stuns:") {
        return Err(invalid("a STUN server cannot allocate a relay"));
    } else if low.starts_with("turn://") {
        v = &v["turn://".len()..];
    } else if low.starts_with("turn:") {
        v = &v["turn:".len()..];
    } else if low.contains("://") {
        return Err(invalid("unsupported scheme"));
    }
    if let Some(i) = v.find('?') {
        for kv in v[i + 1..].split('&') {
            if let Some((k, val)) = kv.split_once('=') {
                if k == "transport" && !val.eq_ignore_ascii_case("udp") {
                    return Err(invalid(r#"only "transport=udp" is supported"#));
                }
            }
        }
        v = &v[..i];
    }
    if v.contains('/') || v.contains('@') {
        return Err(invalid("unexpected server address"));
    }
    let (host, port) = match split_host_port_strict(v) {
        Some((h, p)) => (h, p),
        None => (v, "3478"),
    };
    let host = host.strip_suffix(']').unwrap_or(host);
    let host = host.strip_prefix('[').unwrap_or(host);
    if host.is_empty() {
        return Err(invalid("empty server host"));
    }
    if host.parse::<IpAddr>().is_err() && host.contains(':') {
        return Err(invalid(format!("invalid server address: {host}")));
    }
    let p = port.parse::<u32>().map_err(|_| invalid(format!("invalid server port: {port}")))?;
    if p == 0 || p > 65535 {
        return Err(invalid(format!("invalid server port: {port}")));
    }
    if host.contains(':') { Ok(format!("[{host}]:{p}")) } else { Ok(format!("{host}:{p}")) }
}

/// Go `net.SplitHostPort` 的严格子集（端口只接受空串或数字、方括号 IPv6）。
fn split_host_port_strict(v: &str) -> Option<(&str, &str)> {
    if let Some(rest) = v.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after.strip_prefix(':')?;
        if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((host, port));
    }
    let idx = v.rfind(':')?;
    let (host, port) = (&v[..idx], &v[idx + 1..]);
    if host.contains(':') {
        return None;
    }
    if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn parse_server_matches_go_table() {
        let valid = [
            ("turn.example.com", "turn.example.com:3478"),
            ("turn.example.com:3479", "turn.example.com:3479"),
            ("turn:turn.example.com:3478", "turn.example.com:3478"),
            ("turn://turn.example.com", "turn.example.com:3478"),
            ("turn:1.2.3.4:3478?transport=udp", "1.2.3.4:3478"),
            ("[::1]:3478", "[::1]:3478"),
            ("2001:db8::1", "[2001:db8::1]:3478"),
            (" turn.example.com:3478 ", "turn.example.com:3478"),
        ];
        for (input, expected) in valid {
            assert_eq!(parse_server(input).unwrap(), expected, "input={input:?}");
        }
        let invalid = [
            "",
            "turn:",
            "turns:example.com:5349",
            "stun:example.com:3478",
            "turn:example.com:3478?transport=tcp",
            "http://example.com:3478",
            "turn:user:pass@example.com:3478",
            "example.com:0",
            "example.com:70000",
        ];
        for input in invalid {
            assert!(parse_server(input).is_err(), "must reject {input:?}");
        }
    }

    /// 消息类型位编码（pion `MessageType.Value`）覆盖 TURN 方法 × 四 class。
    #[test]
    fn message_type_roundtrip() {
        for method in [
            METHOD_BINDING,
            METHOD_ALLOCATE,
            METHOD_REFRESH,
            METHOD_SEND,
            METHOD_DATA,
            METHOD_CREATE_PERMISSION,
            METHOD_CHANNEL_BIND,
        ] {
            for class in [Class::Request, Class::Indication, Class::Success, Class::Error] {
                let t = MessageType { method, class };
                let encoded = t.value();
                let decoded = MessageType::from_value(encoded);
                assert_eq!(decoded, t);
            }
        }
        assert_eq!(MessageType { method: METHOD_ALLOCATE, class: Class::Request }.value(), 0x0003);
        assert_eq!(MessageType { method: METHOD_ALLOCATE, class: Class::Success }.value(), 0x0103);
        assert_eq!(MessageType { method: METHOD_ALLOCATE, class: Class::Error }.value(), 0x0113);
        assert_eq!(MessageType { method: METHOD_SEND, class: Class::Indication }.value(), 0x0016);
        assert_eq!(MessageType { method: METHOD_DATA, class: Class::Indication }.value(), 0x0017);
    }

    /// wire 向量 A：Allocate 请求（REQUESTED-TRANSPORT + LIFETIME + 长期凭证 MI + FP）。
    /// 期望 hex 由 Python 按 pion/stun 同式（MD5 key / HMAC-SHA1 / CRC32^0x5354554e）生成。
    #[test]
    fn wire_allocate_request_with_integrity_and_fingerprint() {
        let txid: TxId = core::array::from_fn(|i| i as u8);
        let key = long_term_key("user", b"xray.test", "pass");
        let auth = AuthView { key: &key, username: "user", realm: b"xray.test", nonce: b"nonce1" };
        let rt = requested_transport_value();
        let life = 600u32.to_be_bytes();
        let raw = build_packet(
            METHOD_ALLOCATE,
            Class::Request,
            &txid,
            &[AttrRef::Raw(ATTR_REQUESTED_TRANSPORT, &rt), AttrRef::Raw(ATTR_LIFETIME, &life)],
            Some(&auth),
            true,
        )
        .unwrap();
        assert_eq!(
            hex(&raw),
            "000300542112a442000102030405060708090a0b0019000411000000\
             000d000400000258000600047573657200140009787261792e74657374000000001500066e6f6e6365310000000800140f5864d466ca80e113cd5ca1654552d96722f33d8028000455439d20"
        );
        assert!(check_integrity(&raw, &key));
        assert!(check_fingerprint(&raw));
        let msg = Message::decode(&raw).unwrap();
        assert_eq!(msg.typ, MessageType { method: METHOD_ALLOCATE, class: Class::Request });
        assert_eq!(msg.txid, txid);
        assert_eq!(msg.get(ATTR_USERNAME), Some(b"user".as_slice()));
        assert_eq!(msg.get(ATTR_REALM), Some(b"xray.test".as_slice()));
        assert_eq!(msg.get(ATTR_NONCE), Some(b"nonce1".as_slice()));
        // 篡改 payload 必须破坏 MI
        let mut bad = raw.clone();
        bad[30] ^= 0x01;
        assert!(!check_integrity(&bad, &key));
    }

    /// wire 向量 B：Send Indication（DATA + XOR-PEER-ADDRESS + FP；无认证属性）。
    #[test]
    fn wire_send_indication_vector() {
        let txid: TxId = core::array::from_fn(|i| 0x10 + i as u8);
        let peer: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let raw = build_packet(
            METHOD_SEND,
            Class::Indication,
            &txid,
            &[AttrRef::Raw(ATTR_DATA, b"hello turn"), AttrRef::Peer(peer)],
            None,
            true,
        )
        .unwrap();
        assert_eq!(
            hex(&raw),
            "001600242112a442101112131415161718191a1b0013000a68656c6c6f207475726e0000001200080001061d5e12a443802800042c754417"
        );
        assert!(check_fingerprint(&raw));
        let msg = Message::decode(&raw).unwrap();
        assert_eq!(msg.get(ATTR_DATA), Some(b"hello turn".as_slice()));
        assert_eq!(parse_peer(&msg), Some(peer));
        assert_eq!(error_code(&msg).0, 0);
        assert_eq!(error_code(&msg).1, "Send indication");
    }

    /// IPv6 XOR 地址属性向量与往返。
    #[test]
    fn xor_address_ipv6_roundtrip() {
        let txid: TxId = core::array::from_fn(|i| 0x20 + i as u8);
        let addr: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
        let value = xor_address(addr, &txid);
        assert_eq!(hex(&value), "00022c840113a9fa202122232425262728292a2a");
        assert_eq!(decode_xor_address(&value, &txid), Some(addr));
        // 畸形 family/长度拒绝
        assert_eq!(decode_xor_address(&[0, 3, 0, 0, 0, 0, 0, 0], &txid), None);
        assert_eq!(decode_xor_address(&value[..8], &txid), None);
    }

    /// pion testdata `rfc5769_test.go` 长期凭证向量：decode + 长期 key 校验 MI。
    #[test]
    fn rfc5769_long_term_integrity_vector() {
        let raw = hex_decode(
            "00010060\
             2112a442\
             78ad3433c6ad72c029da412e\
             00060012\
             e3839ee38388e383aae38383e382afe382b90000\
             0015001c\
             662f2f3439396b39353464364f4c33346f4c39465354767936347341\
             0014000b\
             6578616d706c652e6f726700\
             00080014\
             f67024656dd64a3e02b8e0712e85c9a28ca89666",
        );
        let msg = Message::decode(&raw).unwrap();
        assert_eq!(msg.get(ATTR_REALM), Some(b"example.org".as_slice()));
        assert_eq!(msg.get(ATTR_NONCE), Some(b"f//499k954d6OL34oL9FSTvy64sA".as_slice()));
        let username = "マトリックス";
        let key = long_term_key(username, b"example.org", "TheMatrIX");
        assert!(check_integrity(&raw, &key));
        assert!(!check_integrity(&raw, &long_term_key(username, b"example.org", "wrong")));
    }

    /// pion testdata `rfc5769_test.go` IPv4/IPv6 响应向量：decode + XOR 地址 + FP。
    #[test]
    fn rfc5769_response_vectors() {
        let v4 = hex_decode(
            "0101003c\
             2112a442\
             b7e7a701bc34d686fa87dfae\
             8022000b7465737420766563746f7220\
             002000080001a147e112a643\
             000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7\
             80280004c07d4c96",
        );
        let msg = Message::decode(&v4).unwrap();
        assert_eq!(msg.typ, MessageType { method: METHOD_BINDING, class: Class::Success });
        assert!(check_fingerprint(&v4));
        let mapped = decode_xor_address(msg.get(0x0020).unwrap(), &msg.txid).unwrap();
        assert_eq!(mapped, "192.0.2.1:32853".parse::<SocketAddr>().unwrap());

        let v6 = hex_decode(
            "01010048\
             2112a442\
             b7e7a701bc34d686fa87dfae\
             8022000b7465737420766563746f7220\
             002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9\
             00080014a382954e4be67bf11784c97c8292c275bfe3ed41\
             80280004c8fb0b4c",
        );
        let msg = Message::decode(&v6).unwrap();
        assert!(check_fingerprint(&v6));
        let mapped = decode_xor_address(msg.get(0x0020).unwrap(), &msg.txid).unwrap();
        assert_eq!(
            mapped,
            "[2001:db8:1234:5678:11:2233:4455:6677]:32853".parse::<SocketAddr>().unwrap()
        );
    }

    /// 解码健壮性：坏 cookie/截断/属性越界一律拒绝。
    #[test]
    fn decode_rejects_malformed() {
        assert!(Message::decode(&[]).is_none());
        assert!(Message::decode(&[0u8; 19]).is_none());
        let mut bad_cookie = vec![0u8; 20];
        bad_cookie[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        assert!(Message::decode(&bad_cookie).is_none());
        // 声明长度超出实际
        let mut short = vec![0u8; 20];
        short[2..4].copy_from_slice(&8u16.to_be_bytes());
        short[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        assert!(Message::decode(&short).is_none());
        // 属性长度越过消息尾
        let mut bad_attr = vec![0u8; 24];
        bad_attr[2..4].copy_from_slice(&4u16.to_be_bytes());
        bad_attr[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        bad_attr[20..22].copy_from_slice(&ATTR_DATA.to_be_bytes());
        bad_attr[22..24].copy_from_slice(&8u16.to_be_bytes());
        assert!(Message::decode(&bad_attr).is_none());
    }

    /// ChannelData 帧编码/解析（含 4 字节对齐填充）与向量。
    #[test]
    fn channel_data_framing() {
        assert_eq!(requested_transport_value(), [0x11, 0, 0, 0]);
        assert_eq!(channel_number_value(0x4000), [0x40, 0, 0, 0]);
        let frame = encode_channel(0x4000, b"hi");
        assert_eq!(hex(&frame), "4000000268690000");
        assert!(is_channel_data(&frame));
        assert_eq!(parse_channel(&frame), Some((0x4000, b"hi".as_slice())));
        // 边界：0x4000 最小 / 0x7fff 最大；范围外不是 channel
        let min = encode_channel(CHANNEL_MIN, b"");
        assert_eq!(parse_channel(&min), Some((CHANNEL_MIN, b"".as_slice())));
        let max = encode_channel(CHANNEL_MAX, b"abcd");
        assert_eq!(parse_channel(&max), Some((CHANNEL_MAX, b"abcd".as_slice())));
        assert_eq!(parse_channel(&encode_channel(0x3fff, b"x")), None);
        assert!(!is_channel_data(&[0x00, 0x01, 0, 0]));
        // 长度越界拒绝
        assert_eq!(parse_channel(&[0x40, 0x00, 0x00, 0x05, 1, 2, 3]), None);
        assert_eq!(parse_channel(&[0x40, 0x00, 0x00]), None);
    }

    /// ERROR-CODE 解码：class*100+number + reason；畸形回退类型名。
    #[test]
    fn error_code_decoding() {
        let txid = [0u8; 12];
        let mut value = vec![0, 0, 4, 1];
        value.extend_from_slice(b"Unauthorized");
        let raw = build_packet(
            METHOD_ALLOCATE,
            Class::Error,
            &txid,
            &[AttrRef::Raw(ATTR_ERROR_CODE, &value)],
            None,
            false,
        )
        .unwrap();
        let msg = Message::decode(&raw).unwrap();
        assert_eq!(error_code(&msg), (CODE_UNAUTHORIZED, "Unauthorized".to_string()));
        let raw = build_packet(
            METHOD_REFRESH,
            Class::Error,
            &txid,
            &[AttrRef::Raw(ATTR_ERROR_CODE, &[0, 0, 4])],
            None,
            false,
        )
        .unwrap();
        let msg = Message::decode(&raw).unwrap();
        assert_eq!(error_code(&msg), (0, "Refresh error response".to_string()));
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
