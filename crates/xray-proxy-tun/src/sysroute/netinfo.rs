//! 默认路由表与适配器 DNS 平台事实（GH #165 / #185）。
//!
//! - [`DefaultRoute`] 是纯数据，[`select_default_route_interface`] 按平台策略选
//!   `autoOutboundsInterface = "auto"` 的物理出口（Linux：默认路由 metric 最小、v4
//!   优先；Windows：路由 metric + 接口 metric 最小、Wi-Fi 显式优先），不再用地址启发式。
//! - [`tun_only_dns`] 是纯函数：只跳过「其他 Up 且带网关的接口也不使用」的 TUN DNS 服务器（Go
//!   `tunOnlyDNS`，tun_windows.go:468-489）。

use std::net::IpAddr;

use xray_common::net::interface::Interface;

use super::Platform;

/// 一条默认路由（目的地前缀长度为 0）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DefaultRoute {
    /// 出口接口索引（`net.Interface.Index`）。
    pub interface_index: u32,
    /// 路由度量（Linux `/proc/net/route` metric / Windows `MIB_IPFORWARD_ROW2.Metric`）。
    pub metric: u32,
    /// 接口度量（Windows `MIB_IPINTERFACE_ROW.Metric`；Linux 恒 0）。
    pub interface_metric: u32,
    /// Windows `IF_TYPE_IEEE80211`（Go `findOutboundInterface` 的 Wi-Fi 显式优先）。
    pub is_wifi: bool,
    /// 路由地址族（Linux 先 v4 后 v6 的两轮选择）。
    pub family_v4: bool,
}

/// 按平台策略从默认路由表选物理出口接口。
#[must_use]
pub(crate) fn select_default_route_interface<'a>(
    platform: Platform,
    interfaces: &'a [Interface],
    tun_index: u32,
    routes: &[DefaultRoute],
) -> Option<&'a Interface> {
    let usable = |index: u32| -> Option<&'a Interface> {
        if index == 0 || index == tun_index {
            return None;
        }
        let iface = interfaces.iter().find(|i| i.index == index)?;
        (iface.is_up() && !iface.is_loopback()).then_some(iface)
    };
    match platform {
        Platform::Linux => {
            for family_v4 in [true, false] {
                let mut best: Option<(&Interface, u32)> = None;
                for route in routes.iter().filter(|r| r.family_v4 == family_v4) {
                    let Some(iface) = usable(route.interface_index) else { continue };
                    if best.is_none_or(|(_, metric)| route.metric < metric) {
                        best = Some((iface, route.metric));
                    }
                }
                if let Some((iface, _)) = best {
                    return Some(iface);
                }
            }
            None
        },
        Platform::Windows => {
            let mut best_non_wifi: Option<(&Interface, u32)> = None;
            let mut best_wifi: Option<(&Interface, u32)> = None;
            for route in routes {
                let Some(iface) = usable(route.interface_index) else { continue };
                let effective = route.metric.saturating_add(route.interface_metric);
                let slot = if route.is_wifi { &mut best_wifi } else { &mut best_non_wifi };
                if slot.is_none_or(|(_, metric)| effective < metric) {
                    *slot = Some((iface, effective));
                }
            }
            best_wifi.or(best_non_wifi).map(|(iface, _)| iface)
        },
        Platform::Other => None,
    }
}

/// 该绑定接口在已枚举的接口表中是否仍可用作物理出口（GH #155 失联判定）。
#[must_use]
pub(crate) fn bound_interface_eligible(
    interfaces: &[Interface],
    tun_index: u32,
    bound: &(u32, String),
) -> bool {
    let (index, name) = bound;
    *index != 0
        && *index != tun_index
        && interfaces
            .iter()
            .any(|i| i.index == *index && i.name == *name && i.is_up() && !i.is_loopback())
}

/// Linux `/proc/net/route` 默认路由（`Destination/Mask == 00000000`）→ `(接口名, metric)`。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_route_table(table: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8
            || fields[1] != "00000000"
            || fields[7] != "00000000"
            || fields[0].is_empty()
        {
            continue;
        }
        let Ok(metric) = fields[6].parse::<u32>() else { continue };
        out.push((fields[0].to_string(), metric));
    }
    out
}

/// Linux `/proc/net/ipv6_route` 默认路由（目的前缀长度 0）→ `(接口名, metric)`。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_ipv6_route_table(table: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for line in table.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 || fields[0] != "00000000000000000000000000000000" || fields[1] != "00"
        {
            continue;
        }
        let Ok(metric) = u32::from_str_radix(fields[5], 16) else { continue };
        out.push((fields[9].to_string(), metric));
    }
    out
}

/// 当前平台的默认路由表（供 `auto` 出口选择）。
///
/// 目标平台 ≠ 当前编译目标（仅离线单测会这样传）时返回空表——非本机平台
/// 的路由表不可知，调用方据空表返回可见的无候选/选择失败，不拿接口列表启发式兜底。
pub(crate) fn default_routes(
    platform: Platform,
    interfaces: &[Interface],
) -> Result<Vec<DefaultRoute>, String> {
    if platform != Platform::current() {
        return Ok(Vec::new());
    }
    match platform {
        Platform::Linux => linux_default_routes(interfaces),
        Platform::Windows => windows_default_routes(),
        Platform::Other => Ok(Vec::new()),
    }
}

#[cfg(target_os = "linux")]
fn linux_default_routes(interfaces: &[Interface]) -> Result<Vec<DefaultRoute>, String> {
    let v4 = std::fs::read_to_string("/proc/net/route")
        .map_err(|e| format!("read /proc/net/route: {e}"))?;
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let map = |name: String, metric: u32, family_v4: bool| -> Option<DefaultRoute> {
        let index = interfaces.iter().find(|i| i.name == name)?.index;
        Some(DefaultRoute {
            interface_index: index,
            metric,
            interface_metric: 0,
            is_wifi: false,
            family_v4,
        })
    };
    let mut routes = Vec::new();
    routes.extend(parse_linux_route_table(&v4).into_iter().filter_map(|(n, m)| map(n, m, true)));
    routes.extend(
        parse_linux_ipv6_route_table(&v6).into_iter().filter_map(|(n, m)| map(n, m, false)),
    );
    Ok(routes)
}

#[cfg(not(target_os = "linux"))]
fn linux_default_routes(_interfaces: &[Interface]) -> Result<Vec<DefaultRoute>, String> {
    Err("Linux default route table is only readable on Linux".into())
}

/// Windows 适配器快照（GetAdaptersAddresses）：DNS 集合 + 网关/在线/类型事实。
#[cfg(target_os = "windows")]
#[derive(Debug, Clone)]
pub(crate) struct WinAdapter {
    pub luid: u64,
    pub index: u32,
    pub up: bool,
    pub has_gateway: bool,
    pub dns: Vec<IpAddr>,
    pub is_wifi: bool,
    /// 适配器 FriendlyName（= xray_common 接口名 / Wintun 创建名）。
    pub friendly_name: String,
    /// 适配器 Description（Wintun CreateAdapter 的 desc，GH #183 观测面）。
    pub description: String,
}

/// 可离线测试的 tunOnlyDNS 输入（截取 WinAdapter 的判定字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdapterDnsState {
    pub luid: u64,
    pub up: bool,
    pub has_gateway: bool,
    pub dns: Vec<IpAddr>,
}

/// Go `tunOnlyDNS`（tun_windows.go:468-489）：只保留未被其他「Up 且有 gateway」
/// 接口使用的 DNS 服务器（共享 DNS 仍可经物理接口访问，不跳过）。
#[must_use]
pub(crate) fn tun_only_dns(
    tun_luid: u64,
    servers: &[IpAddr],
    adapters: &[AdapterDnsState],
) -> Vec<IpAddr> {
    let mut others: Vec<IpAddr> = Vec::new();
    for adapter in adapters {
        if adapter.luid == tun_luid || !adapter.up || !adapter.has_gateway {
            continue;
        }
        others.extend(adapter.dns.iter().map(|ip| unmap_ip(*ip)));
    }
    servers
        .iter()
        .filter(|server| !others.contains(&unmap_ip(**server)))
        .map(|server| unmap_ip(*server))
        .collect()
}

pub(crate) fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// 接口索引 → LUID（Go `winipcfg.LUIDFromIndex`）。
#[cfg(target_os = "windows")]
pub(crate) fn luid_from_interface_index(index: u32) -> Result<u64, String> {
    use windows_sys::Win32::{Foundation::ERROR_SUCCESS, NetworkManagement::Ndis::NET_LUID_LH};
    // SAFETY: 输出 union 由本函数持有，ConvertInterfaceIndexToLuid 只写它。
    let mut luid = NET_LUID_LH { Value: 0 };
    let code = unsafe {
        windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid(
            index, &mut luid,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(format!("ConvertInterfaceIndexToLuid({index}) failed: {code}"));
    }
    // SAFETY: 调用成功后 union 的 Value 分支已被系统写入。
    Ok(unsafe { luid.Value })
}

/// TUN 运行期 DNS skip 刷新任务（GH #185）：每 5 秒按当前物理接口 DNS 重算
/// `tunOnlyDNS` 并更新本 owner 的 lease（并集重算，不碰其他 owner）；停机停任务。
#[cfg(target_os = "windows")]
pub(crate) struct DnsSkipRefresh {
    scope: xray_frame::scope::ComponentScope,
    stop: tokio::sync::watch::Sender<bool>,
}

#[cfg(target_os = "windows")]
impl DnsSkipRefresh {
    /// 同步停机信号 + 关闸（rollback_start 这类同步路径用）。
    pub(crate) fn stop(&self) {
        let _ = self.stop.send(true);
        self.scope.close_gate();
    }

    /// 异步排空（close 路径用）：确保刷新任务退出后才返回。
    pub(crate) async fn drain(self) {
        let _ = self.stop.send(true);
        let _ = self.scope.drain(std::time::Duration::from_millis(100)).await;
    }
}

/// 重算一次 TUN-only DNS 并更新本 owner 世代（枚举失败沿用旧 lease，不静默清空；
/// stale 世代 no-op）。
#[cfg(target_os = "windows")]
fn refresh_dns_skip_now(owner: &str, generation: u64, tun_luid: u64, servers: &[IpAddr]) {
    match windows_adapters() {
        Ok(adapters) => {
            let states: Vec<AdapterDnsState> = adapters
                .iter()
                .map(|a| AdapterDnsState {
                    luid: a.luid,
                    up: a.up,
                    has_gateway: a.has_gateway,
                    dns: a.dns.clone(),
                })
                .collect();
            super::update_dns_skip_lease(
                owner,
                generation,
                &tun_only_dns(tun_luid, servers, &states),
            );
        },
        Err(e) => {
            crate::TUN_LOG.warn(format!(
                "[tun] unable to refresh TUN-only DNS skip set (keeping previous set): {e}"
            ));
        },
    }
}

/// 启动 Windows DNS skip 刷新任务并立即重算一次；`servers` 为空则无任务。
#[cfg(target_os = "windows")]
pub(crate) fn start_dns_skip_refresh(
    owner: &str,
    generation: u64,
    tag: &str,
    tun_index: u32,
    servers: &[IpAddr],
) -> Result<Option<DnsSkipRefresh>, String> {
    if servers.is_empty() {
        return Ok(None);
    }
    let tun_luid = luid_from_interface_index(tun_index)?;
    refresh_dns_skip_now(owner, generation, tun_luid, servers);
    let owner = owner.to_string();
    let servers = servers.to_vec();
    let scope = xray_frame::scope::ComponentScope::new(format!("tun-dns-skip:{tag}"));
    let weak = scope.downgrade();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    weak.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { break; }
                },
                _ = interval.tick() => {
                    if *stop_rx.borrow() { break; }
                    refresh_dns_skip_now(&owner, generation, tun_luid, &servers);
                },
            }
        }
    })
    .map_err(|e| format!("spawn DNS skip refresh task: {e}"))?;
    Ok(Some(DnsSkipRefresh { scope, stop: stop_tx }))
}

/// NUL 终止 UTF-16 指针 → String（空指针 = 空串）。
#[cfg(target_os = "windows")]
fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: iphlpapi 返回的 PWSTR 以 NUL 结尾且缓冲区在本函数调用期内有效。
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: 上一步确认 [0, len) 为有效 UTF-16 单元。
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
}

#[cfg(target_os = "windows")]
pub(crate) fn windows_adapters() -> Result<Vec<WinAdapter>, String> {
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        ptr,
    };

    use windows_sys::Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR},
        NetworkManagement::{
            IpHelper::{
                GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, IF_TYPE_IEEE80211,
                IP_ADAPTER_ADDRESSES_LH,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
    };

    fn sockaddr_ip(
        addr: windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS,
    ) -> Option<IpAddr> {
        if addr.lpSockaddr.is_null() {
            return None;
        }
        // SAFETY: lpSockaddr 由 GetAdaptersAddresses 填写的有效 sockaddr，按族转型。
        let ip = unsafe {
            let sa = &*addr.lpSockaddr;
            match sa.sa_family {
                AF_INET => {
                    let sin = &*(addr.lpSockaddr.cast::<SOCKADDR_IN>());
                    IpAddr::V4(Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes()))
                },
                AF_INET6 => {
                    let sin6 = &*(addr.lpSockaddr.cast::<SOCKADDR_IN6>());
                    IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte))
                },
                _ => return None,
            }
        };
        Some(ip)
    }

    let mut size: u32 = 0;
    // SAFETY: 第一次空表只为取所需字节数（预期 ERROR_BUFFER_OVERFLOW）。
    let probe = unsafe {
        GetAdaptersAddresses(
            u32::from(AF_UNSPEC),
            GAA_FLAG_INCLUDE_GATEWAYS,
            ptr::null(),
            ptr::null_mut(),
            &mut size,
        )
    };
    if probe != ERROR_BUFFER_OVERFLOW && probe != NO_ERROR {
        return Err(format!("GetAdaptersAddresses size probe failed: {probe}"));
    }
    if size == 0 {
        return Ok(Vec::new());
    }
    // u64 对齐 + 余量：链表结构按 8 字节对齐。
    let mut buf: Vec<u64> = vec![0; size as usize / 8 + 2];
    // SAFETY: buf 容量 >= size，系统只写 size 字节并返回链表头。
    let ret = unsafe {
        GetAdaptersAddresses(
            u32::from(AF_UNSPEC),
            GAA_FLAG_INCLUDE_GATEWAYS,
            ptr::null(),
            buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
            &mut size,
        )
    };
    if ret != NO_ERROR {
        return Err(format!("GetAdaptersAddresses failed: {ret}"));
    }
    let mut out = Vec::new();
    let mut current = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !current.is_null() {
        // SAFETY: current 指向系统写入链表中的有效适配器条目。
        let adapter = unsafe { &*current };
        let mut dns = Vec::new();
        let mut server = adapter.FirstDnsServerAddress;
        while !server.is_null() {
            // SAFETY: iphlpapi 返回的 DNS 链表节点直到缓冲区释放都有效。
            let item = unsafe { &*server };
            if let Some(ip) = sockaddr_ip(item.Address) {
                dns.push(ip);
            }
            server = item.Next;
        }
        out.push(WinAdapter {
            luid: unsafe { adapter.Luid.Value },
            index: unsafe { adapter.Anonymous1.Anonymous.IfIndex },
            up: adapter.OperStatus == IfOperStatusUp,
            has_gateway: !adapter.FirstGatewayAddress.is_null(),
            dns,
            is_wifi: adapter.IfType == IF_TYPE_IEEE80211,
            friendly_name: wide_ptr_to_string(adapter.FriendlyName),
            description: wide_ptr_to_string(adapter.Description),
        });
        current = adapter.Next;
    }
    Ok(out)
}

#[cfg(target_os = "windows")]
fn windows_default_routes() -> Result<Vec<DefaultRoute>, String> {
    use windows_sys::Win32::{
        Foundation::NO_ERROR,
        NetworkManagement::IpHelper::{FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2},
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC},
    };

    let adapters = windows_adapters()?;
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: 输出指针有效；FreeMibTable 在函数尾部释放。
    let code = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if code != NO_ERROR {
        return Err(format!("GetIpForwardTable2 failed: {code}"));
    }
    if table.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: 成功返回的 MIB_IPFORWARD_TABLE2 头后紧跟 NumEntries 条行。
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let mut out = Vec::new();
    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 || row.InterfaceIndex == 0 {
            continue;
        }
        let luid = unsafe { row.InterfaceLuid.Value };
        let Some(adapter) = adapters.iter().find(|a| a.luid == luid) else { continue };
        if !adapter.up {
            continue;
        }
        let interface_metric =
            ip_interface_metric(luid, AF_INET).or_else(|_| ip_interface_metric(luid, AF_INET6));
        let Ok(interface_metric) = interface_metric else { continue };
        out.push(DefaultRoute {
            interface_index: row.InterfaceIndex,
            metric: row.Metric,
            interface_metric,
            is_wifi: adapter.is_wifi,
            // Windows 策略不按族分轮（上游 AF_UNSPEC 单轮取最小）。
            family_v4: false,
        });
    }
    // SAFETY: table 为 GetIpForwardTable2 成功分配的表，只释放一次。
    unsafe { FreeMibTable(table.cast()) };
    Ok(out)
}

#[cfg(target_os = "windows")]
fn ip_interface_metric(luid: u64, family: u16) -> Result<u32, String> {
    use windows_sys::Win32::{
        Foundation::NO_ERROR,
        NetworkManagement::{
            IpHelper::{GetIpInterfaceEntry, MIB_IPINTERFACE_ROW},
            Ndis::NET_LUID_LH,
        },
    };
    // SAFETY: 全零初值 + 族/LUID 入参，GetIpInterfaceEntry 只写其余字段。
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = family;
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    let code = unsafe { GetIpInterfaceEntry(&mut row) };
    if code != NO_ERROR {
        return Err(format!("GetIpInterfaceEntry failed: {code}"));
    }
    Ok(row.Metric)
}

#[cfg(not(target_os = "windows"))]
fn windows_default_routes() -> Result<Vec<DefaultRoute>, String> {
    Err("Windows default route table is only readable on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux `/proc/net/route` 默认路由解析：只认 dest/mask 全零，读 metric/接口名。
    #[test]
    fn parse_linux_v4_default_routes() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth1\t00000000\t0102A8C0\t0003\t0\t0\t50\t00000000\t0\t0\t0\n\
wlan0\t0000A8C0\t0100A8C0\t0001\t0\t0\t10\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(
            parse_linux_route_table(table),
            vec![("eth0".to_string(), 100), ("eth1".to_string(), 50)]
        );
    }

    /// Linux `/proc/net/ipv6_route` 默认路由：前缀长度 00、16 进制 metric、末列接口。
    #[test]
    fn parse_linux_v6_default_routes() {
        let table = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000000 00000001     eth0\n\
20010db8000000000000000000000000 20 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000000 00000000 00000003     eth1\n";
        assert_eq!(parse_linux_ipv6_route_table(table), vec![("eth0".to_string(), 256)]);
    }
}
