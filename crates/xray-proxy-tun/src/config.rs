//! TUN 配置与抽象。
//!
//! 对应 Go `proxy/tun/config.go` + `tun.go` + `stack.go`。
//!
//! ## 切片边界（P6-6 切片1）
//!
//! TUN 没有独立 proto Config（配置在 `infra/conf` 中作为 `TunConfig`，仅 name+MTU）。
//! 切片1 实现纯逻辑部分：
//!
//! - [`score`] — 网络接口评分（用于选择默认出口接口），对应 Go `config.go::score`
//! - [`StackOptions`] — netstack 配置，对应 Go `stack.go::StackOptions`
//! - [`Tun`] / [`Stack`] trait — 设备与协议栈抽象，对应 Go `tun.go::Tun` / `stack.go::Stack`
//!
//! 切片2 待办：平台 TUN 设备实现（Linux /dev/net/tun、Windows wintun、macOS utun、FreeBSD tun）+
//! gVisor netstack / smoltcp-netstack 集成 + TCP/UDP 包处理。
//!
//! 网络接口动态查找（Go `InterfaceUpdater`）已落地：`sysroute::resolve_outbound_interface`
//! 选卡，Windows 侧另由 `sysroute::notify` 在路由/接口变化时重选（票 67q6o）。

use std::time::Duration;

use xray_proto::xray::proxy::tun::Config as ProtoConfig;

use crate::error::{Result, TunError};

/// 网络接口评分。用于 [`InterfaceUpdater`](crate#切片边界) 在未指定接口名时
/// 自动选择最可能的默认出口接口。
///
/// 评分规则（与 Go `config.go::score` 一致）：
/// - 接口名（小写）包含 `"wlan"` 或 `"wi-fi"` → +2（无线网卡优先）
/// - 任一地址以 `"192.168."` 开头 → +1（典型家庭/办公网关）
///
/// # 参数
///
/// - `iface_name`：接口名（如 `"wlan0"`、`"eth0"`、`"Wi-Fi"`）。
/// - `addr_strs`：接口绑定的地址字符串列表（如 `["192.168.1.100/24", "fe80::1"]`）。
///
/// # 返回
///
/// 总分（≥0）。分数越高越优先被选为出口接口。
///
/// 对应 Go `score(iface *net.Interface, addrs []net.Addr) int`。
#[must_use]
pub fn score(iface_name: &str, addr_strs: &[&str]) -> i32 {
    let mut s = 0;
    let name_lower = iface_name.to_ascii_lowercase();
    if name_lower.contains("wlan") || name_lower.contains("wi-fi") {
        s += 2;
    }
    for addr in addr_strs {
        if addr.starts_with("192.168.") {
            s += 1;
            break;
        }
    }
    s
}

/// TUN 设备抽象。对应 Go `tun.go::Tun` interface。
///
/// 实现者负责平台特定的 TUN 设备创建与读写：
/// - **Linux**：`/dev/net/tun` + ioctl
/// - **Windows**：`wintun.dll`
/// - **macOS/iOS**：`utun`（NetworkExtension / 系统调用）
/// - **FreeBSD**：`tun(4)` 设备
/// - **Android**：`VpnService` API（fd 通过环境变量 `XRAY_TUN_FD` 传入）
///
/// 切片2 提供具体实现。
pub trait Tun: Send + Sync {
    /// 启动设备（打开 fd / 注册适配器）。
    fn start(&self) -> Result<()>;

    /// 关闭设备（释放 fd / 适配器）。
    fn close(&self) -> Result<()>;

    /// 设备名（如 `"xray0"`、`"utun10"`）。
    fn name(&self) -> Result<String>;

    /// 设备接口索引（OS 级 ifindex）。
    fn index(&self) -> Result<i32>;
    // new_endpoint() 留切片2：依赖 gVisor stack.LinkEndpoint 或 smoltcp 等价品。
}

/// IP 协议栈抽象。对应 Go `stack.go::Stack` interface。
///
/// 实现者负责把 TUN 设备的原始 IP 包桥接到 Xray 的 TCP/UDP stream：
/// - **Go 端**：gVisor netstack（`gvisor.dev/gvisor/pkg/tcpip/stack`）
/// - **Rust 端候选**：`smoltcp` + `netstack-smoltcp` crate
///
/// 切片2 提供具体实现。
pub trait Stack: Send + Sync {
    /// 启动协议栈（开始处理 TUN 输入的 IP 包）。
    fn start(&self) -> Result<()>;

    /// 关闭协议栈（释放所有连接资源）。
    fn close(&self) -> Result<()>;
}

/// 协议栈配置。对应 Go `stack.go::StackOptions` + `infra/conf/tun.go::TunConfig`。
pub struct StackOptions {
    /// TUN 设备（trait object）。
    ///
    /// 切片1 不强制具体实现，调用方在切片2 注入平台特定设备。
    pub tun: Option<Box<dyn Tun>>,
    /// 空闲连接超时。Rust 扩展（Go `TunConfig` 无此字段）。治理 TUN 运行期两处
    /// 空闲回收：UDP full-cone 会话（sweeper）与 TCP 中继（双方向无数据即关）。
    /// 0 = 立即到期（Go `signal.SetTimeout(0)` 语义）；超大值按 `i64` 纳秒饱和。
    pub idle_timeout: Duration,
    /// 设备名。JSON `"name"`，空/缺省 → 系统可用的 `utun10`–`utun1024`
    /// （Go `infra/conf/tun.go::GetAvailableTunName`）。
    pub name: String,
    /// 设备描述。JSON `"desc"`，空/缺省 → `"Wintun"`（Go infra/conf/tun.go:16/49-51；
    /// 此前 JSON 键被静默忽略，hfwq）。
    pub desc: String,
    /// Windows Wintun 适配器 GUID。JSON `"guid"`，空/缺省 → 由 tun-rs 交系统选取；
    /// 非空必须是规范 `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`，全平台校验后存小写
    /// （Go `infra/conf/tun.go` d9131d38：`ParseGUID` + `strings.ToLower`）。运行时仅
    /// Windows 新建适配器时透传（已有同名适配器复用并保留其 GUID，Go 同）。
    /// 仅 JSON 配置面（`protos/` 镜像只读，未同步 Go config.proto field 11）。
    pub guid: String,
    /// MTU。JSON `"mtu"`，0/缺省 → 1500（Go infra/conf/tun.go:37-39）。
    pub mtu: u32,
    /// 接口地址 CIDR 列表（如 `"10.0.0.1/24"`）。JSON `"gateway"`——Go 侧即接口地址
    /// （Windows `SetIPAddresses`，tun_windows.go:117-123；Darwin
    /// `setIPAddress`，tun_darwin.go:248）。
    pub gateway: Vec<String>,
    /// DNS 服务器。JSON `"dns"`（Go tun_windows.go:163-175 SetDNS；Linux 由外部配置）。
    pub dns: Vec<String>,
    /// 用户级别。JSON `"userLevel"`。
    pub user_level: u32,
    /// 自动路由表。JSON `"autoSystemRoutingTable"`。
    pub auto_system_routing_table: Vec<String>,
    /// 自动出口接口。JSON `"autoOutboundsInterface"`；
    /// autoSystemRoutingTable 非空而**未指定**时归一化为 `"auto"`（Go
    /// infra/conf/tun.go:30-32）。显式空串保留为 `Some("")` = 禁用绑定
    /// （Go handler.go:130 只对非空值装 updater；GH #179）。
    pub auto_outbounds_interface: Option<String>,
    /// 系统 DNS 接管开关。JSON `"autoSystemDnsToGateway"`，默认 `false`
    /// （Go config.proto field 9；Linux/FreeBSD 语义，Windows 运行时忽略——Go 同）。
    /// Rust proto 镜像为 7 字段（bd v5g）未含此键，仅 JSON 入。
    pub auto_system_dns_to_gateway: bool,
    /// Windows WFP 泄漏阻断开关。JSON `"autoSystemWfpBlockLeak"`，值文法见
    /// [`crate::wfp::leak`]（`dns` / `windnsclient` / `misconfigtun` / `all` /
    /// `allexceptlan` / `icmp` / `tcp` / `udp` + 端口 + CIDR）；存的是展开后的规范写法
    /// （Go infra/conf/tun.go 的 `ExpandWfpBlockLeak`），未知值拒启。
    /// Rust proto 镜像为 7 字段（bd v5g）未含此键，仅 JSON 入。
    pub auto_system_wfp_block_leak: Vec<String>,
}

impl Default for StackOptions {
    fn default() -> Self {
        Self {
            tun: None,
            // 与 Go 默认一致：30 秒空闲超时（Go 端在实际使用时由上层设置）。
            idle_timeout: Duration::from_secs(30),
            // Go `TunConfig` 零值 Name 为空，由 Build 阶段解析可用名（见
            // `parse_json`/`from_proto`）。
            name: String::new(),
            desc: "Wintun".to_string(),
            guid: String::new(),
            mtu: 1500,
            gateway: Vec::new(),
            dns: Vec::new(),
            user_level: 0,
            auto_system_routing_table: Vec::new(),
            auto_outbounds_interface: None,
            auto_system_dns_to_gateway: false,
            auto_system_wfp_block_leak: Vec::new(),
        }
    }
}

/// 有类型的配置字段读取（GH #162 / bd mrl42）。
///
/// 三态分明：字段缺失 / `null` → `Ok(None)`（调用方用默认值）；present 且类型
/// 正确 → `Ok(Some(..))`；present 但类型不符 → `InvalidConfig("<key>: expected …")`。
/// Go 的 `TunConfig` 是有类型结构体，JSON 解码遇类型不符即报错——静默落默认会把
/// 手误（`"mtu":"1280"`）变成「配置没生效」的隐性故障。
fn field<'a, T>(
    value: &'a serde_json::Value,
    key: &str,
    expected: &str,
    conv: impl FnOnce(&'a serde_json::Value) -> Option<T>,
) -> Result<Option<T>> {
    match value.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(raw) => conv(raw)
            .map(Some)
            .ok_or_else(|| TunError::InvalidConfig(format!("{key}: expected {expected}"))),
    }
}

impl StackOptions {
    /// 从 inbound settings JSON 解析设备参数。
    ///
    /// 对应 Go `infra/conf/tun.go::TunConfig.Build`（JSON 字段与默认值逐一对齐）；
    /// `tun` 设备 trait 不来自 JSON，由调用方注入。
    pub fn parse_json(data: &[u8]) -> Result<Self> {
        let mut opts = Self::default();
        let v: serde_json::Value = if data.is_empty() {
            serde_json::Value::Object(serde_json::Map::new())
        } else {
            serde_json::from_slice(data)
                .map_err(|e| TunError::InvalidConfig(format!("tun config: {e}")))?
        };
        if let Some(s) = field(&v, "name", "string", |x| x.as_str())? {
            opts.name = s.to_string();
        }
        if let Some(s) = field(&v, "desc", "string", |x| x.as_str())? {
            opts.desc = s.to_string();
        }
        if let Some(s) = field(&v, "guid", "string", |x| x.as_str())? {
            opts.guid = normalize_guid(s)?;
        }
        if let Some(n) = field(&v, "mtu", "integer", |x| x.as_u64())? {
            if n > u64::from(u16::MAX) {
                return Err(TunError::InvalidConfig(format!("mtu: {n} exceeds 65535")));
            }
            opts.mtu = n as u32;
        }
        if let Some(arr) = field(&v, "gateway", "string array", |x| x.as_array())? {
            opts.gateway = str_list(arr, "gateway")?;
            validate_gateway(&opts.gateway)?;
        }
        if let Some(arr) = field(&v, "dns", "string array", |x| x.as_array())? {
            opts.dns = str_list(arr, "dns")?;
        }
        if let Some(n) = field(&v, "userLevel", "integer", |x| x.as_u64())? {
            // Go 字段为 uint32：超界拒绝而非静默截断（GH #161）
            opts.user_level = u32::try_from(n).map_err(|_| {
                TunError::InvalidConfig(format!("userLevel: {n} exceeds {}", u32::MAX))
            })?;
        }
        if let Some(arr) = field(&v, "autoSystemRoutingTable", "string array", |x| x.as_array())? {
            opts.auto_system_routing_table = str_list(arr, "autoSystemRoutingTable")?;
        }
        if let Some(s) = field(&v, "autoOutboundsInterface", "string", |x| x.as_str())? {
            // 显式空串保留（Go 只把 `nil` 当未设置）——运行期按禁用绑定处理，
            // 不参与下面的 "auto" 归一化（GH #179）。
            opts.auto_outbounds_interface = Some(s.to_string());
        }
        // 系统 DNS 接管开关（Go config.proto field 9；默认 false=不接管）。
        if let Some(b) = field(&v, "autoSystemDnsToGateway", "boolean", |x| x.as_bool())? {
            opts.auto_system_dns_to_gateway = b;
        }
        // autoSystemWfpBlockLeak（Go tun.go:26-49，Windows WFP 防泄漏过滤器）：值文法
        // 见 `wfp::leak`（`dns`/`misconfigtun`/`all`/`allexceptlan`/`windnsclient`/
        // `icmp`/`tcp`/`udp` + 端口 + CIDR）。未知值拒启（fail-visible）；合法值按 Go
        // 展开成规范写法后存（`dns` → 53/853/windnsclient，CIDR 归一，端口归一）。
        // 空数组/null 在 Go 侧同为无操作，放行；非数组类型手误按"已设置"拒启
        // （bd zl5t 惯例）。
        if let Some(arr) = field(&v, "autoSystemWfpBlockLeak", "string array", |x| x.as_array())? {
            opts.auto_system_wfp_block_leak = str_list(arr, "autoSystemWfpBlockLeak")?;
        }
        // 值文法展开 + 平台交叉校验（Go tun.go:51-60；JSON/proto 同口径，GH #172）。
        normalize_wfp_leak(&mut opts)?;
        // idleTimeout：Rust 扩展（Go TunConfig 无此字段）；数字（秒）或 "30s"/"5m"。
        if let Some(val) = v.get("idleTimeout") {
            opts.idle_timeout = parse_duration_value(val, "idleTimeout")?;
        }
        // Build 归一化（Go infra/conf/tun.go:30-39）
        if !opts.auto_system_routing_table.is_empty() && opts.auto_outbounds_interface.is_none() {
            opts.auto_outbounds_interface = Some("auto".to_string());
        }
        if opts.name.is_empty() {
            opts.name = get_available_tun_name()?;
        }
        // Go infra/conf/tun.go:49-51：desc 空归一化 "Wintun"。
        if opts.desc.is_empty() {
            opts.desc = "Wintun".to_string();
        }
        if opts.mtu == 0 {
            opts.mtu = 1500;
        }
        // Go infra/conf/tun.go:62-65：接管需要 gateway（仅 linux/freebsd 校验；
        // Windows 侧 Go 同样不校验、运行时忽略）。
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        if opts.auto_system_dns_to_gateway && opts.gateway.is_empty() {
            return Err(TunError::InvalidConfig(
                "autoSystemDnsToGateway needs gateway to be set".into(),
            ));
        }
        Ok(opts)
    }

    /// gateway 中全部 IPv4 CIDR（保持配置顺序，去重）。
    ///
    /// 消费点：设备 IPv4 地址下发与关闭清理（Go `SetIPAddressesForFamily(AF_INET)`
    /// 遍历全部 gateway，tun_windows.go:192-204 / tun_linux.go setInterfaceAddresses）。
    #[must_use]
    pub fn ipv4_gateways(&self) -> Vec<(std::net::Ipv4Addr, u8)> {
        let mut out: Vec<(std::net::Ipv4Addr, u8)> = Vec::new();
        for g in &self.gateway {
            if let Some((std::net::IpAddr::V4(a), p)) = parse_ip_cidr(g) {
                if !out.contains(&(a, p)) {
                    out.push((a, p));
                }
            }
        }
        out
    }

    /// 首个 IPv4 gateway CIDR → (addr, prefix)。
    #[must_use]
    pub fn ipv4_gateway(&self) -> Option<(std::net::Ipv4Addr, u8)> {
        self.ipv4_gateways().into_iter().next()
    }

    /// 设备 IPv4 地址（首个）：gateway 首个 v4 CIDR；无 v4 gateway 时默认 10.0.0.1/24
    /// （Go 无此默认——Linux 由外部配置地址；smoltcp netstack 需要本地地址）。
    #[must_use]
    pub fn device_ipv4(&self) -> (std::net::Ipv4Addr, u8) {
        self.ipv4_gateway().unwrap_or((std::net::Ipv4Addr::new(10, 0, 0, 1), 24))
    }

    /// 设备要安装的全部 IPv4 地址：gateway 全部 v4 CIDR；无 v4 gateway 时回落到
    /// `device_ipv4()`（与 netstack `local_cidrs` 的 IPv4 集合一致）。
    #[must_use]
    pub fn device_ipv4_addrs(&self) -> Vec<(std::net::Ipv4Addr, u8)> {
        let addrs = self.ipv4_gateways();
        if addrs.is_empty() { vec![self.device_ipv4()] } else { addrs }
    }

    /// gateway 中全部 IPv6 CIDR（保持配置顺序）。
    ///
    /// 消费点：Windows 适配器地址（Go `SetIPAddressesForFamily(AF_INET6)`，
    /// tun_windows.go:192-204）。非 Windows 不消费——地址归宿主/外部配置
    /// （Go Linux 同，tun_linux.go 不设地址）。
    #[must_use]
    pub fn ipv6_gateways(&self) -> Vec<(std::net::Ipv6Addr, u8)> {
        self.gateway
            .iter()
            .filter_map(|g| match parse_ip_cidr(g) {
                Some((std::net::IpAddr::V6(a), p)) => Some((a, p)),
                _ => None,
            })
            .collect()
    }

    /// netstack 本地地址列表：gateway 全部 CIDR（v4+v6）。
    ///
    /// GH #173：无任何 IPv4 gateway 时补设备默认 v4（10.0.0.1/24）——设备侧
    /// `device_ipv4()` 恒有 v4 兜底（OS TUN 适配器必有该地址），改前 netstack
    /// 只在 gateway **全空**时才含它，v6-only 配置下 OS 设备与 netstack 地址
    /// 集合分叉：设备上的 IPv4 包在 netstack 无本地地址可落、无 v4 路由。
    /// 配置了 v4 gateway 则不重复补。
    #[must_use]
    pub fn local_cidrs(&self) -> Vec<smoltcp::wire::IpCidr> {
        let mut cidrs: Vec<_> = self
            .gateway
            .iter()
            .filter_map(|g| parse_ip_cidr(g))
            .map(|(addr, prefix)| match addr {
                std::net::IpAddr::V4(a) => smoltcp::wire::IpCidr::new(
                    smoltcp::wire::IpAddress::Ipv4(crate::netstack::to_smoltcp_v4(a)),
                    prefix,
                ),
                std::net::IpAddr::V6(a) => smoltcp::wire::IpCidr::new(
                    smoltcp::wire::IpAddress::Ipv6(crate::netstack::to_smoltcp_v6(a)),
                    prefix,
                ),
            })
            .collect();
        if !cidrs.iter().any(|c| matches!(c.address(), smoltcp::wire::IpAddress::Ipv4(_))) {
            let (v4, prefix) = self.device_ipv4();
            cidrs.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv4(crate::netstack::to_smoltcp_v4(v4)),
                prefix,
            ));
        }
        cidrs
    }
}

// ===== proto Config 互转（bd v5g：proxy.tun.Config 7 字段） =====

impl StackOptions {
    /// 从 prost `Config` 构造（7 字段 + Go `TunConfig.Build()` 归一化）。
    ///
    /// 对应 Go `infra/conf/tun.go:18-40`：
    /// - `auto_system_routing_table` 非空且 interface 为空串 → `"auto"` （proto3 无
    ///   nil/空串区分，空串按未设置处理；GH #179）
    /// - `name` 空 → `"xray0"`
    /// - `MTU` 0 → 1500
    ///
    /// `tun` 设备与 `idle_timeout` 不来自 proto，保持默认（由调用方注入/覆盖）。
    ///
    /// # Errors
    ///
    /// `mtu` 超 `u16::MAX`（GH #169）、`gateway` 含不可解析 CIDR（GH #168）或
    /// 非 unicast/unspecified 地址（GH #180）→ [`TunError::InvalidConfig`]。
    pub fn from_proto(p: &ProtoConfig) -> Result<Self> {
        let mut name = p.name.clone();
        let mut desc = p.desc.clone();
        let mut mtu = p.mtu;
        let auto_outbounds_interface = if p.auto_outbounds_interface.is_empty() {
            None
        } else {
            Some(p.auto_outbounds_interface.clone())
        };
        // Build 归一化（Go infra/conf/tun.go:30-39）
        let auto_outbounds_interface =
            if !p.auto_system_routing_table.is_empty() && auto_outbounds_interface.is_none() {
                Some("auto".to_string())
            } else {
                auto_outbounds_interface
            };
        if name.is_empty() {
            name = get_available_tun_name()?;
        }
        if desc.is_empty() {
            desc = "Wintun".to_string();
        }
        if mtu == 0 {
            mtu = 1500;
        }
        if mtu > u32::from(u16::MAX) {
            return Err(TunError::InvalidConfig(format!("mtu: {mtu} exceeds 65535")));
        }
        validate_gateway(&p.gateway)?;
        let mut opts = Self {
            name,
            mtu,
            gateway: p.gateway.clone(),
            dns: p.dns.clone(),
            user_level: p.user_level,
            auto_system_routing_table: p.auto_system_routing_table.clone(),
            auto_outbounds_interface,
            // GH #172：schema fields 8–10 原样映射（改前静默丢弃，proto 调用方
            // 无法启用 DNS 接管 / WFP 泄漏阻断，round trip 还会抹掉 desc）。
            desc,
            auto_system_dns_to_gateway: p.auto_system_dns_to_gateway,
            auto_system_wfp_block_leak: p.auto_system_wfp_block_leak.clone(),
            ..Self::default()
        };
        // JSON 同口径：值文法展开 + 平台交叉校验（GH #172）。
        normalize_wfp_leak(&mut opts)?;
        Ok(opts)
    }

    /// 转换为 prost `Config`（10 字段；`auto_outbounds_interface` None → `""`）。
    ///
    /// 已归一化的运行时值（name/mtu 默认、interface "auto"）按当前值写回。
    /// GH #172：desc/auto_system_dns_to_gateway/auto_system_wfp_block_leak
    /// （Go tag8-10）原样写回——round trip 无损，默认值由调用方缺省即可。
    #[must_use]
    pub fn to_proto(&self) -> ProtoConfig {
        ProtoConfig {
            name: self.name.clone(),
            mtu: self.mtu,
            gateway: self.gateway.clone(),
            dns: self.dns.clone(),
            user_level: self.user_level,
            auto_system_routing_table: self.auto_system_routing_table.clone(),
            auto_outbounds_interface: self.auto_outbounds_interface.clone().unwrap_or_default(),
            desc: self.desc.clone(),
            auto_system_dns_to_gateway: self.auto_system_dns_to_gateway,
            auto_system_wfp_block_leak: self.auto_system_wfp_block_leak.clone(),
        }
    }
}

/// `autoSystemWfpBlockLeak` 归一化 + 平台交叉校验（JSON 与 proto 共用，GH #172）。
///
/// Windows：值文法展开后非空须有 `autoSystemRoutingTable`，把系统 DNS 留在 TUN
/// 内时还须有 `dns` 列表（Go tun.go:51-60）。非 Windows：WFP 是 Windows 专有
/// 机制，非空即拒（票 5std M7：静默忽略 = 用户以为有防泄漏保护实际裸奔）。
fn normalize_wfp_leak(opts: &mut StackOptions) -> Result<()> {
    opts.auto_system_wfp_block_leak = crate::wfp::leak::expand(&opts.auto_system_wfp_block_leak)
        .map_err(TunError::InvalidConfig)?;
    #[cfg(windows)]
    if !opts.auto_system_wfp_block_leak.is_empty() {
        if opts.auto_system_routing_table.is_empty() {
            return Err(TunError::InvalidConfig(
                "autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set".into(),
            ));
        }
        if crate::wfp::leak::blocks_system_dns(&opts.auto_system_wfp_block_leak)
            && opts.dns.is_empty()
        {
            return Err(TunError::InvalidConfig(
                "autoSystemWfpBlockLeak \"all\", \"allexceptlan\", \"dns\", \"windnsclient\", \
                 or TCP or UDP port 53, needs dns to be set"
                    .into(),
            ));
        }
    }
    #[cfg(not(windows))]
    if !opts.auto_system_wfp_block_leak.is_empty() {
        return Err(TunError::InvalidConfig(format!(
            "autoSystemWfpBlockLeak is only implemented on Windows (current platform={}); remove the key to run without",
            std::env::consts::OS
        )));
    }
    Ok(())
}

/// `GetAvailableTunName`（Go `infra/conf/tun.go:72-106`）：从既有接口名中选一个
/// 未占用的 `utun10`–`utun1024`。上游在范围内随机起点；此处按最小下标确定性
/// 扫描——冲突语义相同（不撞已有名），测试可复现。
pub fn available_tun_name<'a, I>(used_names: I) -> Result<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let used: std::collections::HashSet<&str> = used_names.into_iter().collect();
    for index in 10..=1024u32 {
        let name = format!("utun{index}");
        if !used.contains(name.as_str()) {
            return Ok(name);
        }
    }
    Err(TunError::InvalidConfig("no available TUN interface name in range utun10-utun1024".into()))
}

/// 从本机接口表选取可用 TUN 名（Go `GetAvailableTunName`，配置构建阶段）。
pub fn get_available_tun_name() -> Result<String> {
    let interfaces = xray_common::net::interface::interfaces().map_err(|e| {
        TunError::InvalidConfig(format!("fail to get system interface information: {e}"))
    })?;
    available_tun_name(interfaces.iter().map(|i| i.name.as_str()))
}

/// 解析规范文本 GUID（`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`）为 16 字节。
///
/// 对齐 Go `proxy/tun/guid.go::ParseGUID`（d9131d38）：只接受 36 字符规范形式
/// （大写十六进制可），拒绝无连字符 / 花括号 / `urn:uuid:` 等扩展形式。
pub fn parse_guid(s: &str) -> Result<[u8; 16]> {
    const WANT: &str = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx";
    let invalid = || TunError::InvalidConfig(format!("invalid guid: {s}, want {WANT}"));
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return Err(invalid());
    }
    let mut raw = [0u8; 16];
    let mut nibbles = 0usize;
    let mut hi = 0u8;
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return Err(invalid());
            }
            continue;
        }
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(invalid()),
        };
        if nibbles % 2 == 0 {
            hi = v;
        } else {
            raw[nibbles / 2] = (hi << 4) | v;
        }
        nibbles += 1;
    }
    Ok(raw)
}

/// 配置 GUID → Windows `GUID` 的 128 位值（空串 → `None` = 未配置）。
///
/// 规范文本按大端字节序排列恰好等于 `windows_sys::core::GUID::from_u128`
/// 期望的整数（其字段序与 Go `adapterGUID` / `windows.GUID` 一致）。
pub fn guid_to_u128(s: &str) -> Result<Option<u128>> {
    if s.is_empty() {
        return Ok(None);
    }
    Ok(Some(u128::from_be_bytes(parse_guid(s)?)))
}

/// 校验并规范化为小写（Go `TunConfig.Build`：`ParseGUID` + `strings.ToLower`）。
fn normalize_guid(s: &str) -> Result<String> {
    if s.is_empty() {
        return Ok(String::new());
    }
    parse_guid(s)?;
    Ok(s.to_ascii_lowercase())
}

/// JSON 字符串数组 → Vec<String>。
fn str_list(arr: &[serde_json::Value], field: &str) -> Result<Vec<String>> {
    arr.iter()
        .map(|x| {
            x.as_str()
                .map(String::from)
                .ok_or_else(|| TunError::InvalidConfig(format!("{field}: expected string array")))
        })
        .collect()
}

/// 解析 duration 值：数字=秒，字符串="30s"/"5m"/"1h"。
fn parse_duration_value(val: &serde_json::Value, field: &str) -> Result<Duration> {
    match val {
        serde_json::Value::Number(n) => {
            let secs = n.as_u64().ok_or_else(|| {
                TunError::InvalidConfig(format!("{field}: not a positive integer"))
            })?;
            Ok(Duration::from_secs(secs))
        },
        serde_json::Value::String(s) => parse_duration_suffix(s, field),
        _ => Err(TunError::InvalidConfig(format!("{field}: expected number or string"))),
    }
}

/// 解析 CIDR（`"10.0.0.1/24"` / `"fd00::1/64"`）→ (addr, prefix)。
///
/// prefix 超界（v4 >32 / v6 >128）或格式非法返回 None。
/// 对应 Go `netip.ParsePrefix`（tun_windows.go:120、tun_darwin.go:248）。
#[must_use]
pub fn parse_ip_cidr(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (addr, prefix) = s.split_once('/')?;
    let addr: std::net::IpAddr = addr.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (prefix <= max).then_some((addr, prefix))
}

/// gateway 地址必须是 unicast 或 unspecified。
///
/// smoltcp 0.12 `InterfaceInner::check_ip_addrs`（iface/interface/mod.rs:814-818）
/// 对其它地址直接 panic；配置期用同一谓词拒启（GH #180）。
fn gateway_addr_supported(addr: std::net::IpAddr) -> bool {
    let smoltcp_addr = match addr {
        std::net::IpAddr::V4(a) => {
            smoltcp::wire::IpAddress::Ipv4(crate::netstack::to_smoltcp_v4(a))
        },
        std::net::IpAddr::V6(a) => {
            smoltcp::wire::IpAddress::Ipv6(crate::netstack::to_smoltcp_v6(a))
        },
    };
    smoltcp_addr.is_unicast() || smoltcp_addr.is_unspecified()
}

/// 逐个校验 gateway CIDR：可解析 + prefix 在界内 + unicast/unspecified。
///
/// 任一非空条目非法即整配置拒启（GH #168）：不再 `filter_map` 静默丢弃后
/// 回落到合成 `10.0.0.1/24`。合成默认只在 gateway 列表**确实为空**时生效。
fn validate_gateway(gateway: &[String]) -> Result<()> {
    for (i, g) in gateway.iter().enumerate() {
        let (addr, _) = parse_ip_cidr(g).ok_or_else(|| {
            TunError::InvalidConfig(format!(
                "gateway[{i}]: invalid CIDR {g:?} (expected address/prefix)"
            ))
        })?;
        if !gateway_addr_supported(addr) {
            return Err(TunError::InvalidConfig(format!(
                "gateway[{i}]: {addr} is not a unicast or unspecified address"
            )));
        }
    }
    Ok(())
}

/// 解析带后缀的 duration 字符串（"30s"/"5m"/"1h"/"2h30m"）。
fn parse_duration_suffix(s: &str, field: &str) -> Result<Duration> {
    let mut total_secs: u64 = 0;
    let mut num_buf = String::new();
    let overflow = || TunError::InvalidConfig(format!("{field}: duration '{s}' overflows"));
    for ch in s.chars() {
        match ch {
            '0'..='9' => num_buf.push(ch),
            's' | 'm' | 'h' => {
                let n: u64 = num_buf.parse().map_err(|_| {
                    TunError::InvalidConfig(format!("{field}: bad number in '{s}'"))
                })?;
                let mult = match ch {
                    's' => 1,
                    'm' => 60,
                    _ => 3600,
                };
                let secs = n.checked_mul(mult).ok_or_else(overflow)?;
                total_secs = total_secs.checked_add(secs).ok_or_else(overflow)?;
                num_buf.clear();
            },
            _ => {
                return Err(TunError::InvalidConfig(format!(
                    "{field}: unknown suffix '{ch}' in '{s}'"
                )));
            },
        }
    }
    // 无后缀的尾部数字视为秒
    if !num_buf.is_empty() {
        let n: u64 = num_buf
            .parse()
            .map_err(|_| TunError::InvalidConfig(format!("{field}: trailing number in '{s}'")))?;
        total_secs = total_secs.checked_add(n).ok_or_else(overflow)?;
    }
    Ok(Duration::from_secs(total_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ===== score 函数 =====

    #[test]
    fn score_wlan_interface_gets_bonus() {
        assert_eq!(score("wlan0", &["192.168.1.100/24"]), 3); // +2 wlan +1 192.168
        assert_eq!(score("WLAN0", &[]), 2); // 大小写不敏感
        assert_eq!(score("Wi-Fi", &[]), 2); // 连字符变体
        assert_eq!(score("wi-fi-adapter", &[]), 2);
    }

    #[test]
    fn score_ethernet_with_192168() {
        assert_eq!(score("eth0", &["192.168.0.5/24"]), 1);
        assert_eq!(score("en0", &["10.0.0.1/8"]), 0); // 非 192.168 不加分
    }

    #[test]
    fn score_no_match_returns_zero() {
        assert_eq!(score("lo", &["127.0.0.1/8"]), 0);
        assert_eq!(score("tun0", &["10.0.0.1/30"]), 0);
    }

    #[test]
    fn score_192168_only_counted_once() {
        // 多个 192.168 地址也只 +1（与 Go break 一致）
        assert_eq!(score("eth0", &["192.168.1.1/24", "192.168.2.1/24"]), 1);
    }

    #[test]
    fn score_empty_addrs() {
        assert_eq!(score("wlan0", &[]), 2);
        assert_eq!(score("eth0", &[]), 0);
    }

    // ===== StackOptions =====

    #[test]
    fn stack_options_default_idle_timeout_30s() {
        let opts = StackOptions::default();
        assert_eq!(opts.idle_timeout, Duration::from_secs(30));
        assert!(opts.tun.is_none());
    }

    #[test]
    fn stack_options_custom_idle_timeout() {
        let opts = StackOptions { idle_timeout: Duration::from_secs(120), ..Default::default() };
        assert_eq!(opts.idle_timeout, Duration::from_secs(120));
    }

    // ===== parse_json（Go infra/conf/tun.go 对齐） =====

    #[test]
    fn parse_json_empty_data_returns_defaults() {
        let opts = StackOptions::parse_json(b"").unwrap();
        assert!(
            opts.name.starts_with("utun"),
            "empty config must resolve an available utun name: {}",
            opts.name
        );
        assert_eq!(opts.mtu, 1500); // Go tun.go:37-39
        assert_eq!(opts.idle_timeout, Duration::from_secs(30));
        assert!(opts.gateway.is_empty());
        assert!(opts.auto_outbounds_interface.is_none());
    }

    #[test]
    fn parse_json_full_fields() {
        let json = br#"{
            "name": "utun10",
            "mtu": 1280,
            "gateway": ["172.16.0.1/24", "fd00::1/64"],
            "dns": ["1.1.1.1"],
            "userLevel": 2,
            "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
            "autoOutboundsInterface": "eth0",
            "idleTimeout": "2m"
        }"#;
        let opts = StackOptions::parse_json(json).unwrap();
        assert_eq!(opts.name, "utun10");
        assert_eq!(opts.mtu, 1280);
        assert_eq!(opts.gateway, vec!["172.16.0.1/24", "fd00::1/64"]);
        assert_eq!(opts.dns, vec!["1.1.1.1"]);
        assert_eq!(opts.user_level, 2);
        assert_eq!(opts.auto_system_routing_table, vec!["0.0.0.0/0", "::/0"]);
        assert_eq!(opts.auto_outbounds_interface.as_deref(), Some("eth0"));
        assert_eq!(opts.idle_timeout, Duration::from_secs(120));
    }

    #[test]
    fn parse_json_guid_canonical_lowercased_and_empty_default() {
        let lower = StackOptions::parse_json(
            br#"{"name":"xray0","guid":"6ba7b810-9dad-11d1-80b4-00c04fd430c8"}"#,
        )
        .unwrap();
        assert_eq!(lower.guid, "6ba7b810-9dad-11d1-80b4-00c04fd430c8");
        let upper = StackOptions::parse_json(
            br#"{"name":"xray0","guid":"6BA7B810-9DAD-11D1-80B4-00C04FD430C8"}"#,
        )
        .unwrap();
        assert_eq!(upper.guid, "6ba7b810-9dad-11d1-80b4-00c04fd430c8");
        for json in [
            br#"{"name":"xray0"}"#.as_slice(),
            br#"{"name":"xray0","guid":""}"#.as_slice(),
            br#"{"name":"xray0","guid":null}"#.as_slice(),
        ] {
            let opts = StackOptions::parse_json(json).unwrap();
            assert_eq!(opts.guid, "", "缺省/空/null 均表示未配置 GUID");
        }
    }

    #[test]
    #[allow(clippy::err_expect)] // StackOptions 无 Debug，禁 expect_err
    fn parse_json_rejects_invalid_guid() {
        for guid in [
            "xray0",
            "6ba7b810-9dad-11d1-80b4-00c04fd430c",
            "6ba7b8109dad11d180b400c04fd430c8",
            "{6ba7b810-9dad-11d1-80b4-00c04fd430c8}",
            "urn:uuid:6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            "6ba7b810-9dad-11d1-80b4-00c04fd430cg",
            "6ba7b8109-dad-11d1-80b4-00c04fd430c8",
            "6ba7b810-9dad-11d1-80b4_00c04fd430c8",
            "6ba7b810-9dad-11d1-80b4-00c04fd430c8 ",
        ] {
            let json = format!(r#"{{"name":"xray0","guid":"{guid}"}}"#);
            let err =
                StackOptions::parse_json(json.as_bytes()).err().expect("invalid guid must reject");
            assert!(
                err.to_string().contains("invalid guid"),
                "{guid}: expected invalid guid error, got {err}"
            );
        }
        let err = StackOptions::parse_json(br#"{"name":"xray0","guid":42}"#)
            .err()
            .expect("non-string guid must reject");
        assert!(err.to_string().contains("guid"), "{err}");
    }

    #[test]
    fn parse_guid_matches_go_bytes_and_u128() {
        assert_eq!(
            parse_guid("00010203-0405-0607-0809-0a0b0c0d0e0f").unwrap(),
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        assert_eq!(
            parse_guid("6BA7B810-9DAD-11D1-80B4-00C04FD430C8").unwrap(),
            [
                0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4,
                0x30, 0xc8
            ]
        );
        assert_eq!(guid_to_u128("").unwrap(), None);
        assert_eq!(
            guid_to_u128("01020304-0506-0708-090a-0b0c0d0e0f10").unwrap(),
            Some(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10)
        );
        assert_eq!(guid_to_u128("ffffffff-ffff-ffff-ffff-ffffffffffff").unwrap(), Some(u128::MAX));
        assert!(parse_guid("xray0").is_err());
        assert!(guid_to_u128("urn:uuid:6ba7b810-9dad-11d1-80b4-00c04fd430c8").is_err());
    }

    #[test]
    fn parse_json_empty_name_and_zero_mtu_normalized() {
        // Go Build()：name==""→可用名、MTU==0→1500（tun.go:34-39）
        let opts = StackOptions::parse_json(br#"{"name":"","mtu":0}"#).unwrap();
        assert!(
            opts.name.starts_with("utun"),
            "empty name resolves to available utunN: {}",
            opts.name
        );
        assert_eq!(opts.mtu, 1500);
    }

    #[test]
    fn available_tun_name_skips_occupied_and_reports_exhaustion() {
        assert_eq!(available_tun_name([]).unwrap(), "utun10");
        assert_eq!(available_tun_name(["utun10", "utun11"]).unwrap(), "utun12");
        let all: Vec<String> = (10..=1024).map(|i| format!("utun{i}")).collect();
        let all_refs: Vec<&str> = all.iter().map(String::as_str).collect();
        let err = available_tun_name(all_refs).unwrap_err();
        assert!(err.to_string().contains("utun10-utun1024"), "{err}");
    }

    #[test]
    fn empty_name_resolution_is_shared_by_json_and_proto() {
        let json = StackOptions::parse_json(br#"{"name":""}"#).unwrap();
        let proto = StackOptions::from_proto(&ProtoConfig::default()).unwrap();
        assert!(json.name.starts_with("utun"));
        assert!(proto.name.starts_with("utun"));
        assert_eq!(json.desc, proto.desc);
    }

    #[test]
    fn parse_json_routing_table_implies_auto_interface() {
        // Go tun.go:30-32：autoSystemRoutingTable 非空且未指定 interface → "auto"
        let opts =
            StackOptions::parse_json(br#"{"autoSystemRoutingTable":["0.0.0.0/0"]}"#).unwrap();
        assert_eq!(opts.auto_outbounds_interface.as_deref(), Some("auto"));
        // 显式指定则不覆盖
        let opts = StackOptions::parse_json(
            br#"{"autoSystemRoutingTable":["0.0.0.0/0"],"autoOutboundsInterface":"wlan0"}"#,
        )
        .unwrap();
        assert_eq!(opts.auto_outbounds_interface.as_deref(), Some("wlan0"));
    }

    #[test]
    fn parse_json_dns_takeover_flag() {
        // 默认 false（Go config.proto field 9 缺省=不接管）
        let opts = StackOptions::parse_json(br#"{"name":"xray0"}"#).unwrap();
        assert!(!opts.auto_system_dns_to_gateway);
        // 显式 true（Go tun_test.go:24-28 同款输入）
        let opts = StackOptions::parse_json(
            br#"{"name":"xray0","gateway":["10.0.0.1/24"],"autoSystemDnsToGateway":true}"#,
        )
        .unwrap();
        assert!(opts.auto_system_dns_to_gateway);
    }

    /// 票 5std M7 后续：autoSystemWfpBlockLeak 由「一律硬错」改为「解析 + 校验」
    /// （Go infra/conf/tun.go:42-60）。值合法性判定在平台分支之前，故两个平台同款。
    #[test]
    #[allow(clippy::err_expect)] // 存量清零批次：测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn parse_json_wfp_block_leak_parses_and_validates() {
        // 非法值 → Go 同款错误（Go tun.go:47）
        let err = StackOptions::parse_json(br#"{"autoSystemWfpBlockLeak":["bogus"]}"#)
            .err()
            .expect("unknown autoSystemWfpBlockLeak value must reject");
        let msg = err.to_string();
        assert!(msg.contains("unknown autoSystemWfpBlockLeak value: bogus"), "{msg}");
        // 非数组类型手误 → 拒启，不静默丢
        assert!(StackOptions::parse_json(br#"{"autoSystemWfpBlockLeak":"dns"}"#).is_err());
        // 空数组 / 缺省 = 无操作，放行（Go 侧同为无操作）
        assert!(StackOptions::parse_json(br#"{"autoSystemWfpBlockLeak":[]}"#).is_ok());
        assert!(StackOptions::parse_json(b"{}").is_ok());
    }

    /// Windows 平台：合法值 + 必备设置 → 解析成功（值按 Go 展开）。
    /// Go infra/conf/tun.go:40-60（ExpandWfpBlockLeak + 交叉校验）。
    #[cfg(windows)]
    #[test]
    #[allow(clippy::err_expect)] // 存量清零批次：测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn parse_json_wfp_block_leak_windows_platform_rules() {
        // Go tun_test.go:30-32 同款输入（大小写归一 + dns 展开）
        let opts = StackOptions::parse_json(
            br#"{"dns":["1.1.1.1"],"autoSystemRoutingTable":["0.0.0.0/0"],"autoSystemWfpBlockLeak":["DNS","MisconfigTun"]}"#,
        )
        .unwrap();
        assert_eq!(
            opts.auto_system_wfp_block_leak,
            vec!["53", "853", "windnsclient", "misconfigtun"]
        );
        // 仅 misconfigtun：不需 dns 列表
        let opts = StackOptions::parse_json(
            br#"{"autoSystemRoutingTable":["0.0.0.0/0"],"autoSystemWfpBlockLeak":["misconfigtun"]}"#,
        )
        .unwrap();
        assert_eq!(opts.auto_system_wfp_block_leak, vec!["misconfigtun"]);
        // 新文法：CIDR + 端口区间 + 全端口归一（Go tun_test.go:55-57 同款输入）
        let opts = StackOptions::parse_json(
            br#"{"autoSystemRoutingTable":["0.0.0.0/0"],"autoSystemWfpBlockLeak":["1.1.1.1/24:TCP/853","[2001:DB8::/32]:udp/10-20","[::/0]:ICMP","853"]}"#,
        )
        .unwrap();
        assert_eq!(
            opts.auto_system_wfp_block_leak,
            vec!["1.1.1.0/24:tcp/853", "[2001:db8::/32]:udp/10-20", "[::/0]:icmp", "853"]
        );
        // `tcp/1-65535` 与 `tcp` 同义；`tcp` 覆盖 53，故需要 dns 列表。
        let opts = StackOptions::parse_json(
            br#"{"dns":["1.1.1.1"],"autoSystemRoutingTable":["0.0.0.0/0"],"autoSystemWfpBlockLeak":["tcp/1-65535","udp/1-65535"]}"#,
        )
        .unwrap();
        assert_eq!(opts.auto_system_wfp_block_leak, vec!["tcp", "udp"]);
        // 非空但缺 autoSystemRoutingTable → 拒（Go tun.go:53-55）
        let err = StackOptions::parse_json(br#"{"autoSystemWfpBlockLeak":["misconfigtun"]}"#)
            .err()
            .expect("non-empty without autoSystemRoutingTable must reject");
        let msg = err.to_string();
        assert!(
            msg.contains("autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set"),
            "{msg}"
        );
        // 把系统 DNS 留在 TUN 内但缺 dns 列表 → 拒（Go tun.go:56-58）：端口写法同样命中
        for value in ["dns", "udp/53", "windnsclient", "all", "allexceptlan"] {
            let json = format!(
                r#"{{"autoSystemRoutingTable":["0.0.0.0/0"],"autoSystemWfpBlockLeak":["{value}"]}}"#
            );
            let err = StackOptions::parse_json(json.as_bytes())
                .err()
                .unwrap_or_else(|| panic!("{value} 缺 dns 列表必须拒"));
            let msg = err.to_string();
            assert!(msg.contains("needs dns to be set"), "{value}: {msg}");
        }
    }

    /// 非 Windows 平台：WFP 是 Windows 专有机制，非空即报错（票 5std M7：
    /// 静默忽略 = 用户以为有防护实际裸奔）；空数组/缺省仍放行。
    #[cfg(not(windows))]
    #[test]
    #[allow(clippy::err_expect)] // 存量清零批次：测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn parse_json_wfp_block_leak_rejected_on_non_windows() {
        let err = StackOptions::parse_json(br#"{"autoSystemWfpBlockLeak":["dns"]}"#)
            .err()
            .expect("non-empty autoSystemWfpBlockLeak must reject off Windows");
        let msg = err.to_string();
        assert!(msg.contains("only implemented on Windows"), "{msg}");
        assert!(msg.contains(std::env::consts::OS), "{msg}");
        // 空数组 / 缺省 = 无操作，放行
        assert!(StackOptions::parse_json(br#"{"autoSystemWfpBlockLeak":[]}"#).is_ok());
        assert!(StackOptions::parse_json(b"{}").is_ok());
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err/unwrap_err）
    fn parse_json_dns_takeover_requires_gateway_on_linux() {
        // Go infra/conf/tun.go:62-65 + tun_test.go:52（错误表 linux/freebsd 行）
        let err = StackOptions::parse_json(br#"{"autoSystemDnsToGateway":true}"#)
            .err()
            .expect("autoSystemDnsToGateway without gateway must reject");
        let msg = err.to_string();
        assert!(msg.contains("needs gateway"), "{msg}");
        // 有 gateway 则通过
        let ok = StackOptions::parse_json(
            br#"{"gateway":["10.0.0.1/24"],"autoSystemDnsToGateway":true}"#,
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn parse_json_invalid() {
        assert!(StackOptions::parse_json(b"not json").is_err());
        // mtu 超 u16（设备 MTU 上限 65535）
        assert!(StackOptions::parse_json(br#"{"mtu":70000}"#).is_err());
        // gateway 非字符串数组
        assert!(StackOptions::parse_json(br#"{"gateway":[42]}"#).is_err());
        // idleTimeout 非法后缀
        assert!(StackOptions::parse_json(br#"{"idleTimeout":"3x"}"#).is_err());
    }

    /// GH #162：识别字段存在但类型不符必须拒绝（错误带字段名），不再静默落默认。
    #[test]
    fn parse_json_rejects_wrong_types() {
        for (json, key) in [
            (r#"{"mtu":"1280"}"#, "mtu"),
            (r#"{"gateway":"10.0.0.1/24"}"#, "gateway"),
            (r#"{"dns":53}"#, "dns"),
            (r#"{"userLevel":"2"}"#, "userLevel"),
            (r#"{"autoSystemRoutingTable":{}}"#, "autoSystemRoutingTable"),
            (r#"{"autoOutboundsInterface":7}"#, "autoOutboundsInterface"),
            (r#"{"autoSystemDnsToGateway":"true"}"#, "autoSystemDnsToGateway"),
            (r#"{"name":1}"#, "name"),
            (r#"{"desc":[]}"#, "desc"),
            (r#"{"guid":1}"#, "guid"),
        ] {
            let err = StackOptions::parse_json(json.as_bytes())
                .err()
                .unwrap_or_else(|| panic!("{json} must reject"));
            assert!(err.to_string().contains(key), "{json}: 错误须带字段名，实际 {err}");
        }
        // 缺失 / null 仍走默认（optional 语义不变）。
        for json in [r#"{}"#, r#"{"mtu":null,"gateway":null,"autoSystemDnsToGateway":null}"#] {
            assert!(StackOptions::parse_json(json.as_bytes()).is_ok(), "{json} 不得误拒");
        }
    }

    // ===== 设备参数派生 =====

    #[test]
    fn device_ipv4_addrs_keeps_every_configured_ipv4_gateway() {
        let opts =
            StackOptions::parse_json(br#"{"gateway":["10.0.0.1/24","10.0.1.1/24","fd00::1/64"]}"#)
                .unwrap();
        assert_eq!(
            opts.device_ipv4_addrs(),
            vec![
                (std::net::Ipv4Addr::new(10, 0, 0, 1), 24),
                (std::net::Ipv4Addr::new(10, 0, 1, 1), 24)
            ]
        );
        let cidrs = opts.local_cidrs();
        assert_eq!(cidrs.len(), 3, "netstack must keep all configured CIDRs: {cidrs:?}");
    }

    #[test]
    fn device_ipv4_addrs_falls_back_to_default_without_v4_gateway() {
        let opts = StackOptions::parse_json(br#"{"gateway":["fd00::1/64"]}"#).unwrap();
        assert_eq!(opts.device_ipv4_addrs(), vec![(std::net::Ipv4Addr::new(10, 0, 0, 1), 24)]);
    }

    #[test]
    fn device_ipv4_from_gateway() {
        let opts =
            StackOptions::parse_json(br#"{"gateway":["172.16.0.1/24","fd00::1/64"]}"#).unwrap();
        let (addr, prefix) = opts.device_ipv4();
        assert_eq!(addr, std::net::Ipv4Addr::new(172, 16, 0, 1));
        assert_eq!(prefix, 24);
    }

    #[test]
    fn device_ipv4_default_without_v4_gateway() {
        for json in ["{}", r#"{"gateway":["fd00::1/64"]}"#] {
            let opts = StackOptions::parse_json(json.as_bytes()).unwrap();
            let (addr, prefix) = opts.device_ipv4();
            assert_eq!(addr, std::net::Ipv4Addr::new(10, 0, 0, 1));
            assert_eq!(prefix, 24);
        }
    }

    #[test]
    fn ipv6_gateways_only_v6_keeps_order() {
        let opts = StackOptions::parse_json(
            br#"{"gateway":["172.16.0.1/24","fd00::1/64","10.0.0.1/8","2001:db8::1/32"]}"#,
        )
        .unwrap();
        assert_eq!(
            opts.ipv6_gateways(),
            vec![
                (std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1), 64),
                (std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 32),
            ]
        );
        // 无 v6 gateway → 空（不是默认地址：Windows 只下发配置过的族，Go 同）。
        let v4_only = StackOptions::parse_json(br#"{"gateway":["10.0.0.1/24"]}"#).unwrap();
        assert!(v4_only.ipv6_gateways().is_empty());
        assert!(StackOptions::parse_json(b"{}").unwrap().ipv6_gateways().is_empty());
    }

    #[test]
    fn local_cidrs_all_gateways() {
        let opts =
            StackOptions::parse_json(br#"{"gateway":["172.16.0.1/24","fd00::1/64"]}"#).unwrap();
        let cidrs = opts.local_cidrs();
        assert_eq!(cidrs.len(), 2);
        assert_eq!(
            cidrs[0],
            smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(172, 16, 0, 1)),
                24
            )
        );
        assert_eq!(
            cidrs[1],
            smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv6(smoltcp::wire::Ipv6Address::new(
                    0xfd00, 0, 0, 0, 0, 0, 0, 1
                )),
                64
            )
        );
    }

    /// GH #173 语义覆盖空 gateway（全空 → 唯一合成 v4）。
    #[test]
    fn local_cidrs_empty_falls_back_to_device_default() {
        let opts = StackOptions::parse_json(b"{}").unwrap();
        let cidrs = opts.local_cidrs();
        assert_eq!(cidrs.len(), 1);
        assert_eq!(
            cidrs[0],
            smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 1)),
                24
            )
        );
    }

    // ===== parse_ip_cidr =====

    #[test]
    fn parse_ip_cidr_valid() {
        let (a4, p4) = parse_ip_cidr("10.1.2.3/24").unwrap();
        assert_eq!(a4, std::net::IpAddr::from(std::net::Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(p4, 24);
        let (a6, p6) = parse_ip_cidr("fd00::1/64").unwrap();
        assert_eq!(
            a6,
            std::net::IpAddr::from(std::net::Ipv6Addr::from_segments([
                0xfd00, 0, 0, 0, 0, 0, 0, 1
            ]))
        );
        assert_eq!(p6, 64);
    }

    #[test]
    fn parse_ip_cidr_invalid() {
        assert!(parse_ip_cidr("10.0.0.1").is_none()); // 无前缀
        assert!(parse_ip_cidr("10.0.0.1/33").is_none()); // v4 前缀超界
        assert!(parse_ip_cidr("fd00::1/129").is_none()); // v6 前缀超界
        assert!(parse_ip_cidr("not-an-ip/24").is_none());
        assert!(parse_ip_cidr("10.0.0.1/abc").is_none());
    }

    // ===== trait 声明编译验证 =====

    struct DummyTun;
    impl Tun for DummyTun {
        fn start(&self) -> Result<()> {
            Ok(())
        }

        fn close(&self) -> Result<()> {
            Ok(())
        }

        fn name(&self) -> Result<String> {
            Ok("dummy0".into())
        }

        fn index(&self) -> Result<i32> {
            Ok(0)
        }
    }

    #[test]
    fn tun_trait_can_be_implemented() {
        let tun = DummyTun;
        assert_eq!(tun.name().unwrap(), "dummy0");
        assert_eq!(tun.index().unwrap(), 0);
        tun.start().unwrap();
        tun.close().unwrap();
    }

    struct DummyStack;
    impl Stack for DummyStack {
        fn start(&self) -> Result<()> {
            Ok(())
        }

        fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stack_trait_can_be_implemented() {
        let s = DummyStack;
        s.start().unwrap();
        s.close().unwrap();
    }

    // ===== from_proto/to_proto（bd v5g：proxy.tun.Config 7 字段 + G7 对齐新增 tag8-10） =====

    fn full_proto_config() -> ProtoConfig {
        ProtoConfig {
            name: "tun0".into(),
            mtu: 1400,
            gateway: vec!["10.0.0.1/24".into(), "fd00::1/64".into()],
            dns: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            user_level: 1,
            auto_system_routing_table: vec!["60".into()],
            auto_outbounds_interface: "wlan0".into(),
            // GH #172：fields 8–10 非默认值——round trip 必须无损
            desc: "test-adapter".into(),
            auto_system_dns_to_gateway: true,
            // 非 Windows 平台 WFP 键不可用（GH #172 与 JSON 同口径）。
            auto_system_wfp_block_leak: if cfg!(windows) {
                vec!["tcp".into(), "udp".into()]
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn stack_options_proto_roundtrip_all_fields() {
        let p = full_proto_config();
        let opts = StackOptions::from_proto(&p).expect("valid proto config");
        // 字段映射完整性（7 字段逐一断言）
        assert_eq!(opts.name, "tun0");
        assert_eq!(opts.mtu, 1400);
        assert_eq!(opts.gateway, vec!["10.0.0.1/24".to_string(), "fd00::1/64".to_string()]);
        assert_eq!(opts.dns, vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]);
        assert_eq!(opts.user_level, 1);
        assert_eq!(opts.auto_system_routing_table, vec!["60".to_string()]);
        assert_eq!(opts.auto_outbounds_interface.as_deref(), Some("wlan0"));
        // GH #172：fields 8–10 原样映射（改前被静默丢弃）
        assert_eq!(opts.desc, "test-adapter");
        assert!(opts.auto_system_dns_to_gateway);
        if cfg!(windows) {
            assert_eq!(opts.auto_system_wfp_block_leak, vec!["tcp".to_string(), "udp".to_string()]);
        } else {
            assert!(opts.auto_system_wfp_block_leak.is_empty());
        }
        // 双向 round-trip（proto 等价断言：StackOptions 含 dyn Tun 不可 derive）
        let back = StackOptions::from_proto(&opts.to_proto()).expect("roundtrip");
        assert_eq!(back.desc, "test-adapter", "desc 不得被 round trip 抹掉");
        assert!(back.auto_system_dns_to_gateway, "DNS 接管不得被 round trip 抹掉");
        assert_eq!(
            back.auto_system_wfp_block_leak, opts.auto_system_wfp_block_leak,
            "WFP 泄漏规则不得被 round trip 抹掉"
        );
        assert_eq!(opts.to_proto(), back.to_proto());
    }

    /// GH #172：proto 路径的 WFP 值文法校验/展开必须与 JSON 同口径。
    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn from_proto_rejects_malformed_wfp_value() {
        let p =
            ProtoConfig { auto_system_wfp_block_leak: vec!["bogus".into()], ..Default::default() };
        let err = StackOptions::from_proto(&p).err().expect("unknown WFP value must reject");
        assert!(err.to_string().contains("unknown autoSystemWfpBlockLeak value: bogus"), "{err}");
    }

    #[cfg(windows)]
    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn from_proto_wfp_matches_json_expansion_and_platform_rules() {
        let p = ProtoConfig {
            auto_system_routing_table: vec!["0.0.0.0/0".into()],
            dns: vec!["1.1.1.1".into()],
            auto_system_wfp_block_leak: vec!["DNS".into()],
            ..ProtoConfig::default()
        };
        let from_proto = StackOptions::from_proto(&p).expect("valid WFP proto");
        let from_json = StackOptions::parse_json(
            br#"{"autoSystemRoutingTable":["0.0.0.0/0"],"dns":["1.1.1.1"],"autoSystemWfpBlockLeak":["DNS"]}"#,
        )
        .expect("valid WFP json");
        assert_eq!(
            from_proto.auto_system_wfp_block_leak, from_json.auto_system_wfp_block_leak,
            "proto 与 JSON 展开必须一致"
        );
        assert_eq!(from_proto.auto_system_wfp_block_leak, vec!["53", "853", "windnsclient"]);
        // 缺 autoSystemRoutingTable 与 JSON 同拒。
        let missing_routes = ProtoConfig {
            auto_system_wfp_block_leak: vec!["misconfigtun".into()],
            ..ProtoConfig::default()
        };
        let err = StackOptions::from_proto(&missing_routes)
            .err()
            .expect("WFP without routing table must reject");
        assert!(err.to_string().contains("needs autoSystemRoutingTable"), "{err}");
    }

    #[cfg(not(windows))]
    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn from_proto_rejects_wfp_on_non_windows_like_json() {
        let p =
            ProtoConfig { auto_system_wfp_block_leak: vec!["tcp".into()], ..Default::default() };
        let err = StackOptions::from_proto(&p).err().expect("WFP must reject off Windows");
        assert!(err.to_string().contains("only implemented on Windows"), "{err}");
    }

    /// GH #173：v6-only gateway 配置下 netstack 必须补合成 v4（设备侧
    /// `device_ipv4()` 恒有 v4 兜底，两侧地址集合不得分叉）。
    #[test]
    fn local_cidrs_v6_only_includes_synthetic_v4() {
        let opts = StackOptions::parse_json(br#"{"gateway":["fd00::1/64"]}"#).unwrap();
        let cidrs = opts.local_cidrs();
        assert_eq!(cidrs.len(), 2, "v6 gateway + 合成 v4");
        assert!(matches!(cidrs[0].address(), smoltcp::wire::IpAddress::Ipv6(_)), "配置的 v6 在前");
        assert_eq!(
            cidrs[1],
            smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 1)),
                24
            ),
            "合成 v4 兜底"
        );
        // 已配置 v4 gateway 时不重复补
        let v4_first =
            StackOptions::parse_json(br#"{"gateway":["172.16.0.1/24","fd00::1/64"]}"#).unwrap();
        assert_eq!(v4_first.local_cidrs().len(), 2, "已有 v4 不得重复补");
    }

    #[test]
    fn from_proto_applies_go_build_defaults() {
        // Go infra/conf/tun.go:30-39：name 空→可用 utunN（GetAvailableTunName）、
        // mtu 0→1500、routing table 非空且未指定 interface→auto
        let p =
            ProtoConfig { auto_system_routing_table: vec!["60".into()], ..ProtoConfig::default() };
        let opts = StackOptions::from_proto(&p).expect("valid proto config");
        assert!(
            opts.name.starts_with("utun"),
            "empty proto name resolves available utunN: {}",
            opts.name
        );
        assert_eq!(opts.mtu, 1500);
        assert_eq!(opts.auto_outbounds_interface.as_deref(), Some("auto"));
    }

    #[test]
    fn from_proto_none_interface_stays_none_without_routing_table() {
        let opts = StackOptions::from_proto(&ProtoConfig::default()).expect("valid proto config");
        assert_eq!(opts.auto_outbounds_interface, None);
        assert_eq!(opts.to_proto().auto_outbounds_interface, "");
    }

    // ===== 配置越界/非法语义值（GH #161 / #169 / #180） =====

    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn parse_json_user_level_out_of_u32_range_rejected() {
        let err = StackOptions::parse_json(br#"{"userLevel":4294967296}"#)
            .err()
            .expect("userLevel above u32::MAX must reject");
        assert!(err.to_string().contains("userLevel"), "{err}");
        // uint32 上界仍合法（Go 字段 uint32）
        let opts =
            StackOptions::parse_json(br#"{"userLevel":4294967295}"#).expect("u32::MAX userLevel");
        assert_eq!(opts.user_level, u32::MAX);
    }

    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn parse_json_idle_timeout_overflow_rejected() {
        // 单分量乘法溢出（u64::MAX 分钟）
        let err = StackOptions::parse_json(br#"{"idleTimeout":"18446744073709551615m"}"#)
            .err()
            .expect("component overflow must reject");
        assert!(err.to_string().contains("idleTimeout"), "{err}");
        // 跨分量累加溢出
        assert!(StackOptions::parse_json(br#"{"idleTimeout":"18446744073709551615s1s"}"#).is_err());
        // u64::MAX 秒仍在边界内
        let opts = StackOptions::parse_json(br#"{"idleTimeout":"18446744073709551615s"}"#)
            .expect("u64::MAX seconds");
        assert_eq!(opts.idle_timeout, Duration::from_secs(u64::MAX));
    }

    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn from_proto_rejects_mtu_above_u16_range() {
        for mtu in [65536, 70000, u32::MAX] {
            let p = ProtoConfig { mtu, ..ProtoConfig::default() };
            let err = StackOptions::from_proto(&p).err().expect("mtu above 65535 must reject");
            let msg = err.to_string();
            assert!(msg.contains("mtu"), "{mtu}: {msg}");
        }
    }

    #[test]
    fn from_proto_accepts_supported_mtu_range() {
        // 0 归一化 1500（Go Build）；1500/65535 原样保留且都能收窄到设备 u16
        for (mtu, expected) in [(0u32, 1500u32), (1500, 1500), (65535, 65535)] {
            let p = ProtoConfig { mtu, ..ProtoConfig::default() };
            let opts = StackOptions::from_proto(&p).expect("supported mtu");
            assert_eq!(opts.mtu, expected);
            assert!(u16::try_from(opts.mtu).is_ok(), "{mtu} must fit device MTU");
        }
    }

    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn parse_json_rejects_non_unicast_gateway() {
        for gateway in ["224.0.0.1/24", "255.255.255.255/32", "ff02::1/64"] {
            let json = format!(r#"{{"gateway":["{gateway}"]}}"#);
            let err = StackOptions::parse_json(json.as_bytes())
                .err()
                .expect("non-unicast gateway must reject");
            assert!(err.to_string().contains("gateway[0]"), "{gateway}: {err}");
        }
        // 下标定位：非首条目
        let err = StackOptions::parse_json(br#"{"gateway":["10.0.0.1/24","ff02::1/64"]}"#)
            .err()
            .expect("non-unicast gateway must reject");
        assert!(err.to_string().contains("gateway[1]"), "{err}");
        // 普通 unicast / unspecified 地址放行（smoltcp 对 unspecified 不 panic）
        for json in
            [r#"{"gateway":["10.0.0.1/24","fd00::1/64"]}"#, r#"{"gateway":["0.0.0.0/0","::/0"]}"#]
        {
            assert!(StackOptions::parse_json(json.as_bytes()).is_ok(), "{json}");
        }
    }

    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn parse_json_rejects_malformed_gateway_cidr() {
        // GH #168：坏条目整配置拒启，不再静默丢弃后回落到合成 10.0.0.1/24。
        for bad in ["not-a-cidr", "10.0.0.1", "10.0.0.1/33", "fd00::1/129", "10.0.0.1/abc"] {
            let json = format!(r#"{{"gateway":["{bad}"]}}"#);
            let err = StackOptions::parse_json(json.as_bytes())
                .err()
                .expect("malformed gateway CIDR must reject");
            let msg = err.to_string();
            assert!(msg.contains("gateway[0]"), "{bad}: {msg}");
            assert!(msg.contains("invalid CIDR"), "{bad}: {msg}");
        }
        // 混合列表：坏条目在非首位也点名下标与原文
        let err = StackOptions::parse_json(br#"{"gateway":["10.0.0.1/24","not-a-cidr"]}"#)
            .err()
            .expect("malformed entry among valid ones must reject");
        let msg = err.to_string();
        assert!(msg.contains("gateway[1]") && msg.contains("not-a-cidr"), "{msg}");
        // 空列表 = 没有配置网关 → 合成设备地址（仅此时回退）
        let opts = StackOptions::parse_json(br#"{"gateway":[]}"#).expect("empty gateway list");
        assert_eq!(opts.device_ipv4(), (std::net::Ipv4Addr::new(10, 0, 0, 1), 24));
        assert_eq!(opts.local_cidrs().len(), 1, "empty gateway uses the synthetic device address");
    }

    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn from_proto_rejects_malformed_gateway_cidr() {
        let p = ProtoConfig { gateway: vec!["not-a-cidr".into()], ..ProtoConfig::default() };
        let err = StackOptions::from_proto(&p).err().expect("malformed gateway must reject");
        let msg = err.to_string();
        assert!(msg.contains("gateway[0]") && msg.contains("invalid CIDR"), "{msg}");
    }

    #[test]
    fn auto_outbounds_interface_empty_is_disabled_but_kept_distinct_from_absent() {
        // GH #179：显式空串保留 Some("")（= 禁用），不被 routing table 归一化成 auto。
        for json in [
            r#"{"autoOutboundsInterface":""}"#,
            r#"{"autoOutboundsInterface":"","autoSystemRoutingTable":["0.0.0.0/0"]}"#,
        ] {
            let opts = StackOptions::parse_json(json.as_bytes()).expect("empty interface");
            assert_eq!(opts.auto_outbounds_interface.as_deref(), Some(""), "{json}");
        }
        // "auto" 与固定网卡名原样保留；缺省 + routing table 仍归一化为 "auto"
        let auto = StackOptions::parse_json(br#"{"autoOutboundsInterface":"auto"}"#).unwrap();
        assert_eq!(auto.auto_outbounds_interface.as_deref(), Some("auto"));
        let fixed = StackOptions::parse_json(br#"{"autoOutboundsInterface":"eth0"}"#).unwrap();
        assert_eq!(fixed.auto_outbounds_interface.as_deref(), Some("eth0"));
        let implied =
            StackOptions::parse_json(br#"{"autoSystemRoutingTable":["0.0.0.0/0"]}"#).unwrap();
        assert_eq!(implied.auto_outbounds_interface.as_deref(), Some("auto"));
    }

    #[test]
    fn from_proto_interface_values_are_build_normalized() {
        // proto3 无 nil/空串区分：空串 = 未设置，按 Go Build 归一化（routing
        // table 非空 → auto）；"auto" 与固定名原样。
        let empty = StackOptions::from_proto(&ProtoConfig::default()).unwrap();
        assert_eq!(empty.auto_outbounds_interface, None);
        let empty_with_routes = StackOptions::from_proto(&ProtoConfig {
            auto_system_routing_table: vec!["0.0.0.0/0".into()],
            ..ProtoConfig::default()
        })
        .unwrap();
        assert_eq!(empty_with_routes.auto_outbounds_interface.as_deref(), Some("auto"));
        for mode in ["auto", "eth0"] {
            let p = ProtoConfig { auto_outbounds_interface: mode.into(), ..ProtoConfig::default() };
            let opts = StackOptions::from_proto(&p).unwrap();
            assert_eq!(opts.auto_outbounds_interface.as_deref(), Some(mode));
        }
    }

    #[test]
    #[allow(clippy::err_expect)] // 测试断言期 expect（StackOptions 无 Debug，禁 expect_err）
    fn from_proto_rejects_non_unicast_gateway() {
        let p = ProtoConfig { gateway: vec!["224.0.0.1/24".into()], ..ProtoConfig::default() };
        let err = StackOptions::from_proto(&p).err().expect("multicast gateway must reject");
        assert!(err.to_string().contains("gateway[0]"), "{err}");
    }

    #[test]
    fn json_and_proto_produce_equivalent_options() {
        // JSON（Go infra/conf TunConfig JSON tag）与 proto（Build 产物）
        // 表达同一配置 → 运行时 StackOptions 等价（proto 侧含 Build 归一化）
        let json = br#"{
            "name": "tun0", "mtu": 1400,
            "gateway": ["10.0.0.1/24", "fd00::1/64"],
            "dns": ["1.1.1.1", "8.8.8.8"],
            "userLevel": 1,
            "autoSystemRoutingTable": ["60"],
            "autoOutboundsInterface": "wlan0"
        }"#;
        let from_json = StackOptions::parse_json(json).unwrap();
        let from_proto = StackOptions::from_proto(&full_proto_config()).expect("valid proto");
        assert_eq!(from_json.name, from_proto.name);
        assert_eq!(from_json.mtu, from_proto.mtu);
        assert_eq!(from_json.gateway, from_proto.gateway);
        assert_eq!(from_json.dns, from_proto.dns);
        assert_eq!(from_json.user_level, from_proto.user_level);
        assert_eq!(from_json.auto_system_routing_table, from_proto.auto_system_routing_table);
        assert_eq!(from_json.auto_outbounds_interface, from_proto.auto_outbounds_interface);
    }
}
