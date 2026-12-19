//! weak host send 守卫（Go `proxy/tun/tun_windows_outbound.go` 的 `outboundGuard`）。
//!
//! 语义：`autoOutboundsInterface` 把 Xray 自己的 socket 绑到物理网卡，但网卡上
//! 若开着 weak host send（或 forwarding），Windows 会忽略绑定、把包按路由表
//! 送进 TUN——从该网卡地址发出，回来的包又被 TUN 侧丢掉，于是连接卡死。
//!
//! 处置（与 Go 一致）：
//! - 对被**路由到 TUN 的 IP 族**关掉绑定网卡的 weak host send，停机/换卡恢复；
//! - forwarding（移动热点 / ICS 需要它）**只告警**，不关。
//!
//! 关掉 weak host send 要管理员权限；失败**只告警**，不阻塞 TUN 启动（Go 同）。

use std::mem::zeroed;

use parking_lot::Mutex;
use windows_sys::Win32::{
    Foundation::ERROR_SUCCESS,
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceIndexToLuid, GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
            SetIpInterfaceEntry,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6},
};

/// `SetIpInterfaceEntry` 失败的系统错误文本。
fn io_error(code: u32) -> String {
    std::io::Error::from_raw_os_error(code as i32).to_string()
}

/// IP 族名（Go `familyName`）。
fn family_name(family: ADDRESS_FAMILY) -> &'static str {
    if family == AF_INET { "IPv4" } else { "IPv6" }
}

/// 接口索引 → LUID（Go `winipcfg.LUIDFromIndex`）。
fn luid_from_index(index: u32) -> Result<u64, String> {
    // SAFETY: 输出结构由本函数持有；`ConvertInterfaceIndexToLuid` 只写它。
    let mut luid = NET_LUID_LH { Value: 0 };
    let code = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) };
    if code != ERROR_SUCCESS {
        return Err(io_error(code));
    }
    // SAFETY: 上一步成功后整块 union 已由系统写入，读 `Value` 分支合法。
    Ok(unsafe { luid.Value })
}

/// 读该接口某 IP 族的 `MIB_IPINTERFACE_ROW`（Go `luid.IPInterface(family)`）。
fn ip_interface(luid: u64, family: ADDRESS_FAMILY) -> Result<MIB_IPINTERFACE_ROW, String> {
    // SAFETY: 结构体全零 + 两个入参字段，GetIpInterfaceEntry 只读这两项、写其余。
    let mut row: MIB_IPINTERFACE_ROW = unsafe { zeroed() };
    row.Family = family;
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    let code = unsafe { GetIpInterfaceEntry(&mut row) };
    if code != ERROR_SUCCESS {
        return Err(io_error(code));
    }
    Ok(row)
}

/// 写回 weak host send 开关（Go `setWeakHostSend`）。
///
/// IPv4 必须把 `SitePrefixLength` 清 0，否则 `SetIpInterfaceEntry` 报参数错
/// （Go 同款注释：「as SetIpInterfaceEntry requires for IPv4」）。
fn set_weak_host_send(mut row: MIB_IPINTERFACE_ROW, on: bool) -> Result<(), String> {
    row.WeakHostSend = u8::from(on);
    if row.Family == AF_INET {
        row.SitePrefixLength = 0;
    }
    let code = unsafe { SetIpInterfaceEntry(&mut row) };
    if code != ERROR_SUCCESS {
        return Err(io_error(code));
    }
    Ok(())
}

#[derive(Default)]
struct GuardState {
    /// 被路由到 TUN 的 IP 族。
    families: Vec<ADDRESS_FAMILY>,
    /// 正在守卫的接口 LUID（身份键；接口索引可复用，不能当身份，GH #157）。
    luid: u64,
    name: String,
    /// 已在哪些族上关掉过 weak host send（恢复用）。
    turned_off: Vec<ADDRESS_FAMILY>,
    /// 上次是否观测到 forwarding（`true → true` 不重复告警）。
    forwarding: bool,
    stopped: bool,
}

/// 守卫的系统调用/日志接缝：生产走 Win32 IP Helper，测试可注入记录替身
/// （GH #157：同索引/不同 LUID 的身份迁移可离线验证，不写宿主网络配置）。
trait GuardOps {
    fn luid_of_index(&self, index: u32) -> Result<u64, String>;
    fn iface_row(&self, luid: u64, family: ADDRESS_FAMILY) -> Result<MIB_IPINTERFACE_ROW, String>;
    fn set_weak(&self, row: MIB_IPINTERFACE_ROW, on: bool) -> Result<(), String>;
    fn warn_unable_off(&self, name: &str, family: ADDRESS_FAMILY, e: &str);
    fn info_turned_off(&self, name: &str, family: ADDRESS_FAMILY);
}

struct SystemGuardOps;

impl GuardOps for SystemGuardOps {
    fn luid_of_index(&self, index: u32) -> Result<u64, String> {
        luid_from_index(index)
    }

    fn iface_row(&self, luid: u64, family: ADDRESS_FAMILY) -> Result<MIB_IPINTERFACE_ROW, String> {
        ip_interface(luid, family)
    }

    fn set_weak(&self, row: MIB_IPINTERFACE_ROW, on: bool) -> Result<(), String> {
        set_weak_host_send(row, on)
    }

    fn warn_unable_off(&self, name: &str, family: ADDRESS_FAMILY, e: &str) {
        warn_unable_off(name, family, e);
    }

    fn info_turned_off(&self, name: &str, family: ADDRESS_FAMILY) {
        info_turned_off(name, family);
    }
}

/// weak host send 守卫。`Drop` 即恢复（停机、启动失败回滚、换卡都走这里）。
pub struct OutboundGuard {
    state: Mutex<GuardState>,
}

impl OutboundGuard {
    /// `ipv4` / `ipv6` = 该族有路由指向 TUN（Go `t.guard.families`）。
    #[must_use]
    pub fn new(ipv4: bool, ipv6: bool) -> Self {
        let mut families = Vec::new();
        if ipv4 {
            families.push(AF_INET);
        }
        if ipv6 {
            families.push(AF_INET6);
        }
        Self { state: Mutex::new(GuardState { families, ..GuardState::default() }) }
    }

    /// 检查绑定网卡：关掉 weak host send，forwarding 只告警（Go `check`）。
    ///
    /// `bound` = 当前绑定的物理网卡（`sysroute::outbound_iface()`）；`None` = 未绑定，
    /// 此时只清旧卡状态。
    pub fn check(&self, bound: Option<(u32, &str)>) {
        self.check_with(bound, &SystemGuardOps);
    }

    fn check_with(&self, bound: Option<(u32, &str)>, ops: &impl GuardOps) {
        let mut st = self.state.lock();
        if st.stopped {
            return;
        }
        let (index, name) = match bound {
            Some((index, name)) => (Some(index), name.to_string()),
            None => (None, String::new()),
        };
        // GH #157：身份键是 LUID（Windows 接口索引可复用；Go `check` 同样先
        // LUIDFromIndex 再比 luid）。解析失败按 Go 语义视作无接口（luid=0）。
        let luid = match index {
            Some(index) => match ops.luid_of_index(index) {
                Ok(luid) => luid,
                Err(e) => {
                    crate::TUN_LOG.warn(format!(
                        "[tun] unable to look up the interface {name} to check weak host send: {e}"
                    ));
                    0
                },
            },
            None => 0,
        };
        if luid != st.luid {
            // 换网卡（含同索引不同 LUID 的替换）：旧卡先恢复，记账清零（新卡也要告警）。
            restore_locked_with(&mut st, ops);
            st.luid = luid;
            st.name = name.clone();
            st.forwarding = false;
        }
        if luid == 0 {
            return;
        }
        let mut forwarding = Vec::new();
        for family in st.families.clone() {
            let row = match ops.iface_row(luid, family) {
                Ok(row) => row,
                // 该网卡没有这个 IP 族（Go 同：跳过）。
                Err(_) => continue,
            };
            if row.ForwardingEnabled != 0 {
                forwarding.push(family_name(family));
            }
            if row.WeakHostSend == 0 {
                continue;
            }
            if let Err(e) = ops.set_weak(row, false) {
                ops.warn_unable_off(&name, family, &e);
                continue;
            }
            if !st.turned_off.contains(&family) {
                st.turned_off.push(family);
                ops.info_turned_off(&name, family);
            }
        }
        let was_on = st.forwarding;
        st.forwarding = !forwarding.is_empty();
        if st.forwarding && !was_on {
            crate::TUN_LOG.warn(format!(
                "[tun] forwarding is on for {} on {name} (Mobile Hotspot and Internet Connection \
                 Sharing turn it on), so Windows ignores autoOutboundsInterface there, and Xray's \
                 own connections go into the TUN and stall: turn the hotspot off, or have it share \
                 the TUN instead of {name}",
                forwarding.join(" and ")
            ));
        }
    }

    /// 真机自检（`examples/tun_win_live.rs`）：对给定网卡/族**强制**走一次「关 weak host
    /// send」，用的是与 [`Self::check`] 同一的写入函数与同一告警文本。
    ///
    /// 为什么需要：生产 `check` 只在网卡上 `WeakHostSend == 1` 时才写，而本机能拿到的
    /// 网卡都已经是 0（写得进去也不该写），于是「无管理员 ⇒ 被拒 ⇒ 只告警」这一降级
    /// 路径在真实启动里根本走不到。写入成功（管理员）时按读到的原值写回，不留副作用。
    pub fn probe_weak_host_send(&self, index: u32, name: &str, ipv6: bool) {
        let family = if ipv6 { AF_INET6 } else { AF_INET };
        let label = family_name(family);
        let luid = match luid_from_index(index) {
            Ok(luid) => luid,
            Err(e) => return crate::TUN_LOG.warn(format!("[tun] probe: no LUID for {name}: {e}")),
        };
        let row = match ip_interface(luid, family) {
            Ok(row) => row,
            Err(e) => {
                return crate::TUN_LOG.warn(format!("[tun] probe: no {label} row for {name}: {e}"));
            },
        };
        let was_on = row.WeakHostSend != 0;
        match set_weak_host_send(row, false) {
            Err(e) => warn_unable_off(name, family, &e),
            Ok(()) => {
                crate::TUN_LOG.info(format!(
                    "[tun] probe: weak host send writable for {label} on {name} (was on: {was_on})"
                ));
                if was_on {
                    let _ = ip_interface(luid, family)
                        .and_then(|row| set_weak_host_send(row, true).map(|()| row));
                }
            },
        }
    }

    /// 恢复（Go `restore`）：把关掉过的族逐个开回来，之后不再检查。
    ///
    /// 生产路径不需要显式调——`Drop` 已保证；公开供运行期换卡等场景复用。
    pub fn restore(&self) {
        self.restore_with(&SystemGuardOps);
    }

    fn restore_with(&self, ops: &impl GuardOps) {
        let mut st = self.state.lock();
        restore_locked_with(&mut st, ops);
        st.stopped = true;
    }

    /// 是否已 `restore`（停机窗）。运行期通知任务据此停手：守卫已恢复后再写出口
    /// 绑定，只会给停机后的进程留一个错绑。
    pub fn is_stopped(&self) -> bool {
        self.state.lock().stopped
    }
}

/// 关不掉一族的告警（Go `check` 的 `LogWarningInner`）。
fn warn_unable_off(name: &str, family: ADDRESS_FAMILY, e: &str) {
    crate::TUN_LOG.warn(format!(
        "[tun] unable to turn weak host send off for {} on {name}: {e}",
        family_name(family)
    ));
}

/// 关掉一族的记账日志（Go `check` 的 `LogInfo`）。
fn info_turned_off(name: &str, family: ADDRESS_FAMILY) {
    crate::TUN_LOG.info(format!(
        "[tun] weak host send turned off for {} on {name} while the TUN runs, as Windows would \
         ignore autoOutboundsInterface",
        family_name(family)
    ));
}

impl Drop for OutboundGuard {
    fn drop(&mut self) {
        restore_locked_with(&mut self.state.lock(), &SystemGuardOps);
    }
}

/// 恢复已关掉的族（Go `restoreLocked`）。失败只告警——卡已经不用了。
fn restore_locked_with(st: &mut GuardState, ops: &impl GuardOps) {
    let luid = st.luid;
    let name = st.name.clone();
    for family in st.turned_off.drain(..) {
        let result =
            ops.iface_row(luid, family).and_then(|row| ops.set_weak(row, true).map(|()| row));
        if let Err(e) = result {
            ops.warn_unable_off(&name, family, &e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_name_matches_ip_version() {
        assert_eq!(family_name(AF_INET), "IPv4");
        assert_eq!(family_name(AF_INET6), "IPv6");
    }

    /// 本机（非管理员）真跑：`SetIpInterfaceEntry` 被拒 → `check` 只告警不 panic，
    /// 守卫仍可正常 Drop 恢复。需真接口索引，取系统枚举的第一个非回环接口。
    #[test]
    fn check_without_admin_degrades_to_warning() {
        let interfaces = xray_common::net::interface::interfaces().expect("interfaces");
        let Some(iface) = interfaces.iter().find(|i| {
            i.index != 0 && !i.flags.contains(xray_common::net::interface::InterfaceFlags::LOOPBACK)
        }) else {
            return; // 无网卡（离线 CI 容器）：无从检查，跳过。
        };
        let guard = OutboundGuard::new(true, true);
        guard.check(Some((iface.index, iface.name.as_str())));
        // 走到这里即证明失败路径未阻塞、未 panic。
        guard.restore();
    }

    /// 不存在的网卡：LUID 换算或 IP 接口查询失败 → 告警后返回（Go 同：跳过）。
    #[test]
    fn check_unknown_interface_does_not_panic() {
        let guard = OutboundGuard::new(true, false);
        guard.check(Some((u32::MAX, "nope")));
        guard.restore();
    }

    /// GH #157 注入替身：记录每个接口族的写入，不触碰宿主 NDIS。
    #[derive(Default)]
    struct FakeOps {
        luids: parking_lot::Mutex<std::collections::HashMap<u32, u64>>,
        rows: parking_lot::Mutex<
            std::collections::HashMap<(u64, ADDRESS_FAMILY), MIB_IPINTERFACE_ROW>,
        >,
        calls: parking_lot::Mutex<Vec<(u64, ADDRESS_FAMILY, bool)>>,
    }

    impl FakeOps {
        fn set_luid(&self, index: u32, luid: u64) {
            self.luids.lock().insert(index, luid);
        }

        fn add_row(&self, luid: u64, family: ADDRESS_FAMILY, weak: bool) {
            // SAFETY: 全零是 MIB_IPINTERFACE_ROW 的合法初值，随后只写本测试用字段。
            let mut row: MIB_IPINTERFACE_ROW = unsafe { zeroed() };
            row.Family = family;
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
            row.WeakHostSend = u8::from(weak);
            self.rows.lock().insert((luid, family), row);
        }

        fn weak(&self, luid: u64, family: ADDRESS_FAMILY) -> u8 {
            self.rows.lock().get(&(luid, family)).map_or(0, |r| r.WeakHostSend)
        }

        fn take_calls(&self) -> Vec<(u64, ADDRESS_FAMILY, bool)> {
            std::mem::take(&mut *self.calls.lock())
        }
    }

    impl GuardOps for FakeOps {
        fn luid_of_index(&self, index: u32) -> Result<u64, String> {
            self.luids.lock().get(&index).copied().ok_or_else(|| "no luid".into())
        }

        fn iface_row(
            &self,
            luid: u64,
            family: ADDRESS_FAMILY,
        ) -> Result<MIB_IPINTERFACE_ROW, String> {
            self.rows.lock().get(&(luid, family)).copied().ok_or_else(|| "no row".into())
        }

        fn set_weak(&self, mut row: MIB_IPINTERFACE_ROW, on: bool) -> Result<(), String> {
            row.WeakHostSend = u8::from(on);
            // SAFETY: rows 只由 add_row 写入且 InterfaceLuid 已初始化。
            let luid = unsafe { row.InterfaceLuid.Value };
            self.calls.lock().push((luid, row.Family, on));
            self.rows.lock().insert((luid, row.Family), row);
            Ok(())
        }

        fn warn_unable_off(&self, _name: &str, _family: ADDRESS_FAMILY, _e: &str) {}

        fn info_turned_off(&self, _name: &str, _family: ADDRESS_FAMILY) {}
    }

    /// GH #157：同索引复用但 LUID 改变 = 换了适配器——先把旧 LUID 的
    /// weak host send 恢复，再对替换适配器执行关闭，绝不把旧状态带到新卡。
    #[test]
    fn same_index_different_luid_restores_old_before_new() {
        let ops = FakeOps::default();
        ops.set_luid(7, 100);
        ops.add_row(100, AF_INET, true);
        ops.add_row(200, AF_INET, true);
        let guard = OutboundGuard::new(true, false);

        guard.check_with(Some((7, "old")), &ops);
        assert_eq!(ops.take_calls(), vec![(100, AF_INET, false)], "old adapter turned off");
        assert_eq!(ops.weak(100, AF_INET), 0);

        // 同索引 7 被新适配器复用，LUID 变 200。
        ops.set_luid(7, 200);
        guard.check_with(Some((7, "replacement")), &ops);
        assert_eq!(
            ops.take_calls(),
            vec![(100, AF_INET, true), (200, AF_INET, false)],
            "old LUID must be restored before the new LUID is checked"
        );
        assert_eq!(ops.weak(100, AF_INET), 1, "removed adapter's weak host send restored");
        assert_eq!(ops.weak(200, AF_INET), 0, "replacement adapter turned off");
    }

    /// GH #157：`turned_off` 记账不得跨适配器身份迁移——替换卡本来 weak=0，
    /// 停机时不能把它'恢复'成 1。
    #[test]
    fn turned_off_state_is_not_carried_to_replacement() {
        let ops = FakeOps::default();
        ops.set_luid(7, 100);
        ops.add_row(100, AF_INET, true);
        ops.add_row(200, AF_INET, false);
        let guard = OutboundGuard::new(true, false);

        guard.check_with(Some((7, "old")), &ops);
        assert_eq!(ops.take_calls(), vec![(100, AF_INET, false)]);

        ops.set_luid(7, 200);
        guard.check_with(Some((7, "replacement")), &ops);
        assert_eq!(ops.take_calls(), vec![(100, AF_INET, true)], "only old card restored");

        guard.restore_with(&ops);
        assert!(
            ops.take_calls().is_empty(),
            "replacement card was never turned off; restore is a no-op"
        );
        assert_eq!(ops.weak(200, AF_INET), 0, "replacement's original weak=0 preserved");
        assert_eq!(ops.weak(100, AF_INET), 1);
    }

    /// GH #155：旧接口失联后通知路径调 `check(None)` —— 旧 LUID 的 weak host send
    /// 必须被恢复（guard 身份随之清空）。
    #[test]
    fn check_none_restores_previous_luid() {
        let ops = FakeOps::default();
        ops.set_luid(7, 100);
        ops.add_row(100, AF_INET, true);
        let guard = OutboundGuard::new(true, false);
        guard.check_with(Some((7, "eth0")), &ops);
        assert_eq!(ops.take_calls(), vec![(100, AF_INET, false)]);

        guard.check_with(None, &ops);
        assert_eq!(ops.take_calls(), vec![(100, AF_INET, true)], "lost interface must be restored");
        assert_eq!(ops.weak(100, AF_INET), 1);
        guard.restore_with(&ops);
        assert!(ops.take_calls().is_empty(), "subsequent restore is a no-op");
    }

    /// 同 LUID 反复 check：不重复恢复、不重复写；restore 只恢复一次。
    #[test]
    fn same_luid_repeated_check_does_not_restore_or_reapply() {
        let ops = FakeOps::default();
        ops.set_luid(7, 100);
        ops.add_row(100, AF_INET, true);
        let guard = OutboundGuard::new(true, false);

        guard.check_with(Some((7, "eth0")), &ops);
        guard.check_with(Some((7, "eth0")), &ops);
        assert_eq!(
            ops.take_calls(),
            vec![(100, AF_INET, false)],
            "same LUID: no restore and no duplicate apply"
        );
        assert_eq!(ops.weak(100, AF_INET), 0);

        guard.restore_with(&ops);
        assert_eq!(ops.take_calls(), vec![(100, AF_INET, true)], "restore runs exactly once");
    }
}
