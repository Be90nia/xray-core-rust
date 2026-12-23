//! 网络地址类型定义
//!
//! 对应 Go 版本 `common/net/address.go`，定义 IPv4/IPv6/域名地址类型。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// 网络地址：IPv4、IPv6 或域名。
///
/// 对应 Go 版本的 `Address` 接口和 `IPOrDomain` 结构体。
/// 使用枚举实现零开销的类型安全。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Address {
    /// IPv4 地址
    IPv4(Ipv4Addr),
    /// IPv6 地址
    IPv6(Ipv6Addr),
    /// 域名地址
    Domain(String),
}

impl Address {
    /// 从 IPv4 地址创建。
    #[must_use]
    pub fn ipv4(addr: Ipv4Addr) -> Self {
        Self::IPv4(addr)
    }

    /// 从 IPv6 地址创建。
    ///
    /// 显式构造保留 IPv6 形态（含 `::ffff:a.b.c.d`）；归一化只发生在字节/字符串/`IpAddr`
    /// 边界（Go `net.IPAddress` 的对应面，见 [`Self::from_ipv6_bytes`]）。
    #[must_use]
    pub fn ipv6(addr: Ipv6Addr) -> Self {
        Self::IPv6(addr)
    }

    /// 从域名字符串创建。
    #[must_use]
    pub fn new_domain(domain: impl Into<String>) -> Self {
        Self::Domain(domain.into())
    }

    /// 从 4 字节原始数据创建 IPv4 地址。
    #[must_use]
    pub fn from_ipv4_bytes(b: [u8; 4]) -> Self {
        Self::IPv4(Ipv4Addr::from(b))
    }

    /// 从 16 字节原始数据创建地址。
    ///
    /// 对齐 Go `net.IPAddress`（`common/net/address.go`）的 16 字节分支：IPv4-mapped
    /// （`::ffff:a.b.c.d`）归一化为 IPv4，其余保留 IPv6。线格式解析出来的地址因此
    /// 与 Go 同族（GH #71）——否则路由/匹配/拨号按地址族分叉。
    #[must_use]
    pub fn from_ipv6_bytes(b: [u8; 16]) -> Self {
        let v6 = Ipv6Addr::from(b);
        match v6.to_ipv4_mapped() {
            Some(v4) => Self::IPv4(v4),
            None => Self::IPv6(v6),
        }
    }

    /// 是否为 IPv4 地址。
    #[must_use]
    pub fn is_ipv4(&self) -> bool {
        matches!(self, Self::IPv4(_))
    }

    /// 是否为 IPv6 地址。
    #[must_use]
    pub fn is_ipv6(&self) -> bool {
        matches!(self, Self::IPv6(_))
    }

    /// 是否为域名地址。
    #[must_use]
    pub fn is_domain(&self) -> bool {
        matches!(self, Self::Domain(_))
    }

    /// 获取 IP 地址（IPv4 或 IPv6），域名返回 `None`。
    #[must_use]
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::IPv4(addr) => Some(IpAddr::from(*addr)),
            Self::IPv6(addr) => Some(IpAddr::from(*addr)),
            Self::Domain(_) => None,
        }
    }

    /// 获取域名字符串引用，IP 地址返回 `None`。
    #[must_use]
    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Self::Domain(d) => Some(d),
            _ => None,
        }
    }

    /// 获取 IPv4 原始字节数组，非 IPv4 返回 `None`。
    #[must_use]
    pub fn ipv4_bytes(&self) -> Option<[u8; 4]> {
        match self {
            Self::IPv4(addr) => Some(addr.octets()),
            _ => None,
        }
    }

    /// 获取 IPv6 原始字节数组，非 IPv6 返回 `None`。
    #[must_use]
    pub fn ipv6_bytes(&self) -> Option<[u8; 16]> {
        match self {
            Self::IPv6(addr) => Some(addr.octets()),
            _ => None,
        }
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IPv4(addr) => write!(f, "{addr}"),
            Self::IPv6(addr) => write!(f, "[{addr}]"),
            Self::Domain(domain) => write!(f, "{domain}"),
        }
    }
}

impl From<Ipv4Addr> for Address {
    fn from(addr: Ipv4Addr) -> Self {
        Self::IPv4(addr)
    }
}

impl From<Ipv6Addr> for Address {
    fn from(addr: Ipv6Addr) -> Self {
        Self::IPv6(addr)
    }
}

impl From<IpAddr> for Address {
    fn from(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(v4) => Self::IPv4(v4),
            // 同 Go `net.IPAddress`：`IpAddr` 是 `net.IP` 的等价边界，v4-mapped 归一化为 IPv4。
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::IPv4(v4),
                None => Self::IPv6(v6),
            },
        }
    }
}

/// 域名字段携带的 IP 字面量 → [`IpAddr`]；不是 IP 形态返回 `None`。
///
/// 对应 Go `protocol.maybeIPPrefix` + `net.ParseAddress`
/// （`common/protocol/address.go:213-217` 的 Domain 分支）：线格式用
/// `ATYP=Domain`（VLESS/SOCKS5 同）送来 `"1.2.3.4"` / `"[::1]"` 时必须归一化成
/// IP，否则 routing `ip` 条件永不命中（屏蔽/分流规则被绕过，bd f2ap9）。
///
/// 语义逐条对齐 Go：首字节非 `[` 且非数字 → 不是 IP（快速排除普通域名）；
/// `[v6]` 去括号；首/尾非字母数字时 `TrimSpace`（Go `ParseAddress` 同款）。
#[must_use]
pub fn ip_literal(s: &str) -> Option<IpAddr> {
    let first = *s.as_bytes().first()?;
    if first != b'[' && !first.is_ascii_digit() {
        return None;
    }
    let inner = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')).unwrap_or(s);
    let inner = match inner.as_bytes() {
        [f, .., l] if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() => inner,
        _ => inner.trim(),
    };
    let ip = inner.parse::<IpAddr>().ok()?;
    // 同 Go `ParseAddress` → `net.IPAddress`：`::ffff:a.b.c.d` 归一化为 IPv4（GH #71）。
    Some(match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    })
}

impl std::str::FromStr for Address {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err("address string is empty".to_string());
        }

        // 对齐 Go `ParseAddress`：只剥一对首尾方括号（`[::1]` → `::1`），
        // 不是逐字符 trim——`[[::1]]` 剥成 `[::1]` 后解析失败，退回域名而非 loopback。
        let mut addr = s;
        if addr.len() > 1 && addr.starts_with('[') && addr.ends_with(']') {
            addr = &addr[1..addr.len() - 1];
        }

        // 首/尾非字母数字 ⇒ TrimSpace（Go 同款；普通 `[v6]`/域名不受影响）。
        if let (Some(first), Some(last)) = (addr.as_bytes().first(), addr.as_bytes().last()) {
            if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
                addr = addr.trim();
            }
        }

        if let Ok(ip) = addr.parse::<IpAddr>() {
            return Ok(Self::from(ip));
        }

        // 解析失败即域名（Go `DomainAddress(addr)`：保留剥括号/trim 后的文本）。
        Ok(Self::Domain(addr.to_string()))
    }
}

/// 用于 protobuf 序列化兼容的地址包装类型。
///
/// 对应 Go 版本的 `common/net.IPOrDomain` proto 消息。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IPOrDomain {
    address: Address,
}

impl IPOrDomain {
    /// 从 Address 创建。
    #[must_use]
    pub fn new(address: Address) -> Self {
        Self { address }
    }

    /// 获取内部地址的引用。
    #[must_use]
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// 消费自身，返回内部 Address。
    #[must_use]
    pub fn into_address(self) -> Address {
        self.address
    }

    /// 如果内部是 IP 地址则返回，否则返回 `None`。
    #[must_use]
    pub fn as_ip(&self) -> Option<IpAddr> {
        self.address.ip()
    }

    /// 如果内部是域名则返回，否则返回 `None`。
    #[must_use]
    pub fn as_domain(&self) -> Option<&str> {
        self.address.as_domain()
    }
}

impl From<Address> for IPOrDomain {
    fn from(address: Address) -> Self {
        Self::new(address)
    }
}

impl From<IPOrDomain> for Address {
    fn from(val: IPOrDomain) -> Self {
        val.into_address()
    }
}

impl std::fmt::Display for IPOrDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipv4_constructor() {
        let addr = Address::ipv4(Ipv4Addr::new(192, 168, 1, 1));
        assert!(addr.is_ipv4());
        assert!(!addr.is_ipv6());
        assert!(!addr.is_domain());
    }

    #[test]
    fn test_ipv6_constructor() {
        let addr = Address::ipv6(Ipv6Addr::LOCALHOST);
        assert!(!addr.is_ipv4());
        assert!(addr.is_ipv6());
        assert!(!addr.is_domain());
    }

    #[test]
    fn test_domain_constructor() {
        let addr = Address::new_domain("example.com");
        assert!(!addr.is_ipv4());
        assert!(!addr.is_ipv6());
        assert!(addr.is_domain());
    }

    #[test]
    fn test_from_ipv4_bytes() {
        let addr = Address::from_ipv4_bytes([127, 0, 0, 1]);
        assert!(addr.is_ipv4());
        assert_eq!(addr.ip(), Some(IpAddr::from([127, 0, 0, 1])));
    }

    #[test]
    fn test_from_ipv6_bytes() {
        let bytes: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let addr = Address::from_ipv6_bytes(bytes);
        assert!(addr.is_ipv6());
        assert_eq!(addr.ip(), Some(IpAddr::from(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn test_ip_accessor_ipv4() {
        let addr = Address::ipv4(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(addr.ip(), Some(IpAddr::from([1, 2, 3, 4])));
        assert_eq!(addr.as_domain(), None);
    }

    #[test]
    fn test_ip_accessor_ipv6() {
        let addr = Address::ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        assert!(addr.ip().is_some());
        assert_eq!(addr.as_domain(), None);
    }

    #[test]
    fn test_ip_accessor_domain() {
        let addr = Address::new_domain("example.com");
        assert_eq!(addr.ip(), None);
        assert_eq!(addr.as_domain(), Some("example.com"));
    }

    #[test]
    fn test_ipv4_bytes_accessor() {
        let addr = Address::ipv4(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(addr.ipv4_bytes(), Some([10, 0, 0, 1]));
        assert_eq!(addr.ipv6_bytes(), None);
    }

    #[test]
    fn test_ipv6_bytes_accessor() {
        let addr = Address::ipv6(Ipv6Addr::LOCALHOST);
        assert_eq!(addr.ipv4_bytes(), None);
        let expected: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(addr.ipv6_bytes(), Some(expected));
    }

    #[test]
    fn test_domain_bytes_accessors() {
        let addr = Address::new_domain("test.com");
        assert_eq!(addr.ipv4_bytes(), None);
        assert_eq!(addr.ipv6_bytes(), None);
    }

    #[test]
    fn test_display_ipv4() {
        let addr = Address::ipv4(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(format!("{addr}"), "1.2.3.4");
    }

    #[test]
    fn test_display_ipv6() {
        let addr = Address::ipv6(Ipv6Addr::LOCALHOST);
        assert_eq!(format!("{addr}"), "[::1]");
    }

    #[test]
    fn test_display_domain() {
        let addr = Address::new_domain("example.com");
        assert_eq!(format!("{addr}"), "example.com");
    }

    #[test]
    fn test_from_ipv4addr() {
        let addr: Address = Ipv4Addr::new(127, 0, 0, 1).into();
        assert!(addr.is_ipv4());
    }

    #[test]
    fn test_from_ipv6addr() {
        let addr: Address = Ipv6Addr::LOCALHOST.into();
        assert!(addr.is_ipv6());
    }

    #[test]
    fn test_from_ipaddr() {
        let addr: Address = IpAddr::from([192, 168, 0, 1]).into();
        assert!(addr.is_ipv4());

        let addr: Address = IpAddr::from(Ipv6Addr::LOCALHOST).into();
        assert!(addr.is_ipv6());
    }

    #[test]
    fn test_from_str_ipv4() {
        let addr: Address = "192.168.1.1".parse().expect("parse should succeed");
        assert!(addr.is_ipv4());
        assert_eq!(format!("{addr}"), "192.168.1.1");
    }

    #[test]
    fn test_from_str_ipv6_bare() {
        let addr: Address = "::1".parse().expect("parse should succeed");
        assert!(addr.is_ipv6());
    }

    #[test]
    fn test_from_str_ipv6_bracketed() {
        let addr: Address = "[::1]".parse().expect("parse should succeed");
        assert!(addr.is_ipv6());
    }

    #[test]
    fn test_from_str_domain() {
        let addr: Address = "example.com".parse().expect("parse should succeed");
        assert!(addr.is_domain());
    }

    #[test]
    fn test_from_str_empty_fails() {
        let result: Result<Address, _> = "".parse();
        assert!(result.is_err());
    }

    /// Go `ParseAddress` 只剥一对首尾方括号：`[[::1]]` → `[::1]` → IP 解析失败
    /// ⇒ 域名（不得被逐字符 trim 成 loopback IPv6）。
    #[test]
    fn test_from_str_double_bracketed_ipv6_is_domain() {
        let addr: Address = "[[::1]]".parse().expect("parse should succeed");
        assert!(addr.is_domain());
        assert_eq!(addr.as_domain(), Some("[::1]"));
    }

    #[test]
    fn test_from_str_unmatched_brackets_are_domains() {
        for text in ["[::1", "::1]", "[", "]"] {
            let addr: Address = text.parse().expect("parse should succeed");
            assert!(addr.is_domain(), "{text:?} should stay a domain, got {addr:?}");
        }
    }

    /// 首/尾非字母数字 ⇒ TrimSpace（Go 同款）。
    #[test]
    fn test_from_str_trims_surrounding_whitespace() {
        let domain: Address = "  example.com  ".parse().expect("parse");
        assert_eq!(domain.as_domain(), Some("example.com"));

        // Go：空格包裹的 `[::1]` 不满足首尾方括号条件 ⇒ trim 后仍带括号 ⇒ 域名。
        let bracketed: Address = " [::1] ".parse().expect("parse");
        assert_eq!(bracketed.as_domain(), Some("[::1]"));
    }

    #[test]
    fn test_ip_or_domain_new() {
        let addr = Address::ipv4(Ipv4Addr::new(1, 2, 3, 4));
        let iod = IPOrDomain::new(addr);
        assert!(iod.address().is_ipv4());
        assert_eq!(iod.as_ip(), Some(IpAddr::from([1, 2, 3, 4])));
        assert_eq!(iod.as_domain(), None);
    }

    #[test]
    fn test_ip_or_domain_domain() {
        let addr = Address::new_domain("test.com");
        let iod = IPOrDomain::new(addr);
        assert_eq!(iod.as_ip(), None);
        assert_eq!(iod.as_domain(), Some("test.com"));
    }

    #[test]
    fn test_ip_or_domain_into_address() {
        let addr = Address::new_domain("test.com");
        let iod = IPOrDomain::new(addr.clone());
        let recovered = iod.into_address();
        assert_eq!(recovered, addr);
    }

    #[test]
    fn test_ip_or_domain_from_conversions() {
        let addr = Address::ipv4(Ipv4Addr::LOCALHOST);
        let iod: IPOrDomain = addr.clone().into();
        assert_eq!(*iod.address(), addr);

        let back: Address = iod.into();
        assert_eq!(back, addr);
    }

    #[test]
    fn test_ip_or_domain_display() {
        let iod = IPOrDomain::new(Address::new_domain("example.com"));
        assert_eq!(format!("{iod}"), "example.com");
    }

    /// GH #71：16 字节 `::ffff:a.b.c.d` 按 Go `net.IPAddress` 归一化为 IPv4。
    #[test]
    fn test_ipv4_mapped_ipv6_bytes_normalize_to_ipv4() {
        let mapped = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets();
        assert_eq!(Address::from_ipv6_bytes(mapped), Address::from_ipv4_bytes([192, 0, 2, 1]));
    }

    /// 真 IPv6（含 `::fffe:a.b.c.d` 这种映射近邻）不得被归一化。
    #[test]
    fn test_genuine_ipv6_is_not_normalized() {
        for text in ["::1", "2001:db8::1", "::fffe:192.0.2.1"] {
            let addr: Address = text.parse().expect("parse");
            assert!(addr.is_ipv6(), "{text} 应保留 IPv6，got {addr:?}");
        }
        let near_miss = Ipv6Addr::new(0, 0, 0, 0, 0, 0xfffe, 0xc000, 0x0201);
        assert_eq!(Address::from_ipv6_bytes(near_miss.octets()), Address::ipv6(near_miss));
    }

    /// 字符串解析同 Go `ParseAddress`：映射形式归一化为 IPv4，且输出 IPv4 形态。
    #[test]
    fn test_from_str_ipv4_mapped_normalizes_like_go() {
        // 末条取自 Go `common/net/address_test.go`：`ParseAddress("[::ffff:123.151.71.143]")`
        // → IPv4 且 `String()` 为 `123.151.71.143`。
        for (text, octets) in [
            ("::ffff:192.0.2.1", [192, 0, 2, 1]),
            ("[::ffff:192.0.2.1]", [192, 0, 2, 1]),
            ("::ffff:c000:201", [192, 0, 2, 1]),
            ("[::ffff:123.151.71.143]", [123, 151, 71, 143]),
        ] {
            let addr: Address = text.parse().expect("parse");
            let expected = Address::ipv4(Ipv4Addr::from(octets));
            assert_eq!(addr, expected, "{text}");
            assert_eq!(format!("{addr}"), Ipv4Addr::from(octets).to_string(), "{text}");
        }
    }

    /// `IpAddr` 转换同属 Go `net.IPAddress` 边界：映射形式归一化。
    #[test]
    fn test_from_ipaddr_ipv4_mapped_normalizes() {
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped());
        assert_eq!(Address::from(mapped), Address::ipv4(Ipv4Addr::new(198, 51, 100, 7)));
    }

    /// `ip_literal`（Go `maybeIPPrefix` + `ParseAddress`）对 `[::ffff:a.b.c.d]` 归一化。
    #[test]
    fn test_ip_literal_normalizes_ipv4_mapped() {
        assert_eq!(ip_literal("[::ffff:192.0.2.1]"), Some(IpAddr::from([192, 0, 2, 1])));
        let real = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        assert_eq!(ip_literal("[2001:db8::1]"), Some(IpAddr::from(real)));
    }

    #[test]
    fn test_serde_roundtrip_ipv4() {
        let addr = Address::ipv4(Ipv4Addr::new(10, 0, 0, 1));
        let json = serde_json::to_string(&addr).expect("serialize");
        let deserialized: Address = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(addr, deserialized);
    }

    #[test]
    fn test_serde_roundtrip_domain() {
        let addr = Address::new_domain("example.com");
        let json = serde_json::to_string(&addr).expect("serialize");
        let deserialized: Address = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(addr, deserialized);
    }

    #[test]
    fn test_equality() {
        let a1 = Address::ipv4(Ipv4Addr::new(1, 2, 3, 4));
        let a2 = Address::ipv4(Ipv4Addr::new(1, 2, 3, 4));
        let a3 = Address::ipv6(Ipv6Addr::LOCALHOST);
        assert_eq!(a1, a2);
        assert_ne!(a1, a3);
    }

    #[test]
    fn test_clone() {
        let a1 = Address::new_domain("test.com");
        let a2 = a1.clone();
        assert_eq!(a1, a2);
    }
}
