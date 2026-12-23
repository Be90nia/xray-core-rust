//! 运行期路由/接口变化 → 重选出口网卡 + 重跑 weak host send 守卫。
//!
//! 对应 Go `proxy/tun/tun_windows.go:344-359` 的两个 iphlpapi 订阅
//! （`winipcfg.RegisterRouteChangeCallback` / `RegisterInterfaceChangeCallback`），
//! 回调体只有两步：`updater.Update()`（重选物理网卡）→ `t.guard.check()`（重跑
//! weak host send 守卫，换卡时先恢复旧卡）。
//!
//! 为什么必须有：启动时选一次是不够的——运行期插拔网卡、Wi-Fi↔有线切换、默认路由
//! 改变、用户开热点（forwarding）都会让绑定失效。失效后出站 socket 仍绑旧卡 ⇒ 包被
//! 路由进 TUN 卡死；新开的 weak host send 也无人关。
//!
//! ## 线程纪律（MSDN：同一次注册的回调被**串行**调用，跑在系统线程池的任意线程上）
//!
//! 回调里**只投递事件**（[`post`]：一次无边队列 `send`，不枚举、不写卡、不取锁）。
//! 枚举接口（几十毫秒）与 `SetIpInterfaceEntry`（等 NDIS）全部在托管任务里做：放
//! 回调线程会卡住整条系统通知队列，且在 NDIS 通知里做网络配置 IO 有反入风险。
//!
//! ## 反注册与上下文寿命
//!
//! `CancelMibChangeNotify2` 与在途回调同步（MSDN 备注：反注册线程持回调线程要等的
//! 资源即死锁 ⇒ 它会等回调返回），故 [`ChangeWatcher::drop`] 返回后不会再有回调读到
//! 投递上下文；本模块的回调不取任何共享资源，无死锁面。

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::watch;
use windows_sys::Win32::{
    Foundation::{HANDLE, NO_ERROR, WIN32_ERROR},
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        NotifyIpInterfaceChange, NotifyRouteChange2,
    },
    Networking::WinSock::AF_UNSPEC,
};

use super::guard::OutboundGuard;

/// 变化来源。只影响日志措辞——Go 两个回调体逐字相同（都是 Update + check），
/// 处置不分种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ChangeKind {
    /// 路由表变化（`NotifyRouteChange2`）：默认路由改变、网关换卡。
    Route,
    /// IP 接口变化（`NotifyIpInterfaceChange`）：网卡插拔、上下线、地址变化。
    Interface,
}

impl ChangeKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Route => "route",
            Self::Interface => "interface",
        }
    }
}

/// 一条通知的处置计划（[`plan`] 的产物）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Plan {
    /// 换卡：绑定写新卡 + 重跑守卫（`OutboundGuard::check` 见索引变化先恢复旧卡）。
    Rebinding { name: String, index: u32 },
    /// 未换卡：只重跑守卫（Go 回调无条件 `guard.check()`）。
    Recheck { name: String, index: u32 },
    /// 重选失败：旧绑定与旧守卫状态都不动。
    ///
    /// Go 此时把 `updater.iface` 置 nil（config.go:33-40）再 `guard.check()`（恢复旧卡）；
    /// Rust 侧清空绑定 = controller 变 no-op ⇒ 拨号回落到系统路由表 = 重新落进 TUN，
    /// 正是本票要治的病。故保留旧绑定，只告警（失败可见，但不变差）。
    Keep { error: String },
}

/// 通知 → 处置计划（纯函数：输入全是纯数据，不枚举、不写卡 ⇒ 可离线单测）。
pub(crate) fn plan(
    current: &Option<(u32, String)>,
    resolved: &Result<(String, u32), String>,
) -> Plan {
    match resolved {
        Ok((name, index)) if current.as_ref().is_some_and(|(cur, _)| *cur == *index) => {
            Plan::Recheck { name: name.clone(), index: *index }
        },
        Ok((name, index)) => Plan::Rebinding { name: name.clone(), index: *index },
        Err(error) => Plan::Keep { error: error.clone() },
    }
}

/// 一条通知的最终处置（GH #155：失败时区分保留旧绑定与清理失联绑定）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotifyAction {
    Rebind { name: String, index: u32 },
    Recheck { name: String, index: u32 },
    Keep { error: String },
    Release { error: String },
}

/// 通知结果 → 处置（纯函数）。枚举暂时失败或旧接口仍在 = 保留旧绑定；
/// 已枚举成功但选不出且旧接口不可用 = 显式清空绑定并恢复守卫（GH #155）。
pub(crate) fn action_for(
    current: &Option<(u32, String)>,
    outcome: crate::sysroute::ReselectOutcome,
) -> NotifyAction {
    use crate::sysroute::ReselectOutcome as Outcome;
    match outcome {
        Outcome::Selected { name, index } => match plan(current, &Ok((name.clone(), index))) {
            Plan::Rebinding { name, index } => NotifyAction::Rebind { name, index },
            Plan::Recheck { name, index } => NotifyAction::Recheck { name, index },
            Plan::Keep { error } => NotifyAction::Keep { error },
        },
        Outcome::EnumerationFailed(error) => NotifyAction::Keep { error },
        Outcome::SelectionFailed { error, bound_still_eligible: true } => {
            NotifyAction::Keep { error }
        },
        Outcome::SelectionFailed { error, bound_still_eligible: false } => {
            NotifyAction::Release { error }
        },
    }
}

/// 执行一条通知：重选出口网卡 → 按 [`action_for`] 决定改绑/保留/清理 → 重跑守卫。
///
/// 阻塞（枚举 + 写卡）——只能在托管任务里跑，禁止在回调线程调用。
/// GH #713：绑定读写都经本 TUN 的 [`OutboundInterfaceLease`]，stale 租约的
/// 改绑/撤销是 no-op（不会碰其他 Instance 或新一代绑定）。
pub(crate) fn apply(
    kind: ChangeKind,
    tun_index: u32,
    mode: &str,
    guard: &OutboundGuard,
    lease: &xray_transport::system_dialer::OutboundInterfaceLease,
) {
    // 停机窗（`close` 已 restore 守卫）里在途/排队的通知一律丢弃：此时写绑定只会给
    // 停机后的进程留一个指向已失效网卡的错绑（`close` 在 drain 之后才清绑定）。
    if guard.is_stopped() {
        return;
    }
    let current = lease.current().map(|b| (b.index, b.name));
    let outcome =
        crate::sysroute::reselect_outbound_interface_detailed(tun_index, mode, current.as_ref());
    let was = current.as_ref().map_or("-", |(_, name)| name.as_str());
    match action_for(&current, outcome) {
        NotifyAction::Rebind { name, index } => {
            if !lease.rebind(index, name.clone()) {
                return;
            }
            crate::TUN_LOG.info(format!(
                "[tun] {} change: outbound interface {was} -> {name} ({index})",
                kind.label()
            ));
            guard.check(Some((index, name.as_str())));
        },
        NotifyAction::Recheck { name, index } => {
            if !lease.rebind(index, name.clone()) {
                return;
            }
            // 卡没换，但它的地址族/转发状态可能刚变——Go 同样无条件重跑。
            guard.check(Some((index, name.as_str())));
        },
        NotifyAction::Keep { error } => {
            crate::TUN_LOG.warn(format!(
                "[tun] {} change: unable to update interface: {error} (keeping {was})",
                kind.label()
            ));
        },
        NotifyAction::Release { error } => {
            crate::TUN_LOG.warn(format!(
                "[tun] {} change: outbound interface {was} is no longer eligible ({error}); \
                 clearing stale binding and restoring weak host send",
                kind.label()
            ));
            lease.revoke();
            guard.check(None);
        },
    }
}

/// 运行期出站维护会话：守卫 + 两个通知订阅 + 重选参数。
///
/// 生命周期挂在 `TunInboundHandler`（`start` 建、`close`/`rollback_start` 停）。
/// 守卫与订阅同寿命——否则会出现「回调还在投递而守卫已恢复」的窗口。
pub(crate) struct OutboundWatch {
    /// 通知订阅（`Drop` = 反注册）。
    watcher: ChangeWatcher,
    /// weak host send 守卫：托管任务持 `Arc` 克隆做重跑，本会话持原件负责停机恢复。
    guard: Arc<OutboundGuard>,
    /// TUN 自身索引（重选时排除，Go `InterfaceUpdater.tunIndex`）。
    tun_index: u32,
    /// `autoOutboundsInterface` 原值（`"auto"` 或固定网卡名，Go `fixedName`）。
    mode: String,
    /// 通知接收端——交给托管任务后置 None（只能取一次）。
    events: Option<ChangeReceiver>,
    /// 本 TUN 的出站绑定租约（GH #713）。
    lease: xray_transport::system_dialer::OutboundInterfaceLease,
}

impl OutboundWatch {
    /// 建会话：守卫首轮 check（Go 在注册回调**之前**就跑一次 check，
    /// tun_windows.go:335-359）→ 注册两个回调。
    ///
    /// 任一步失败即 Err，调用方按启动失败回滚（对齐 Go：Start 返回错误）。
    pub(crate) fn start(
        tun_index: u32,
        mode: String,
        guard: OutboundGuard,
        lease: xray_transport::system_dialer::OutboundInterfaceLease,
    ) -> Result<Self, String> {
        let guard = Arc::new(guard);
        let bound = lease.current();
        guard.check(bound.as_ref().map(|b| (b.index, b.name.as_str())));
        let (watcher, events) = ChangeWatcher::register(false)?;
        Ok(Self { watcher, guard, tun_index, mode, events: Some(events), lease })
    }

    /// 拆出托管任务侧参数（接收端只能取一次；再取 = None）。
    pub(crate) fn task_parts(
        &mut self,
    ) -> Option<(
        ChangeReceiver,
        Arc<OutboundGuard>,
        u32,
        String,
        xray_transport::system_dialer::OutboundInterfaceLease,
    )> {
        let events = self.events.take()?;
        Some((
            events,
            Arc::clone(&self.guard),
            self.tun_index,
            self.mode.clone(),
            self.lease.clone(),
        ))
    }

    /// 停机：先反注册（不再投递）再恢复守卫（Go `Close`：`Unregister` → `guard.restore`）。
    ///
    /// 反注册同时释放投递端 ⇒ 托管任务的 `recv()` 返回 None 自行结束。
    pub(crate) fn stop(self) {
        drop(self.watcher);
        self.guard.restore();
    }
}

/// 通知合并单槽（GH #156）：回调只置脏位并唤醒，不排队；消费者取一次信号后
/// 只能再看到「之后」的新变化（单槽 watch 容量恒 1，突发不会堆积）。
struct ChangeSignal {
    tx: watch::Sender<Option<ChangeKind>>,
    closed: Arc<AtomicBool>,
}

/// 消费端：单槽信号 + 关闭标记（杀回调后即使还有未取信号也立即结束）。
pub(crate) struct ChangeReceiver {
    rx: watch::Receiver<Option<ChangeKind>>,
    closed: Arc<AtomicBool>,
}

fn coalesced_signal() -> (Arc<ChangeSignal>, ChangeReceiver) {
    let (tx, rx) = watch::channel(None);
    let closed = Arc::new(AtomicBool::new(false));
    (Arc::new(ChangeSignal { tx, closed: Arc::clone(&closed) }), ChangeReceiver { rx, closed })
}

impl ChangeSignal {
    fn post(&self, kind: ChangeKind) {
        if !self.closed.load(Ordering::Acquire) {
            // 覆盖单槽值并 bump watch version：一次通知即脏位，重复通知合并。
            let _ = self.tx.send_replace(Some(kind));
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        // 唤醒在等 changed() 的消费者；接收端看到 closed 立即返回 None。
        let _ = self.tx.send_replace(None);
    }
}

impl ChangeReceiver {
    /// 下一轮重检信号。停机（closed）时返回 None 且不消费/不保留待处理通知。
    pub(crate) async fn recv(&mut self) -> Option<ChangeKind> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            if self.rx.changed().await.is_err() {
                return None;
            }
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            if let Some(kind) = *self.rx.borrow_and_update() {
                return Some(kind);
            }
        }
    }
}

/// 两个通知注册的句柄集合。`Drop` = 反注册 + 关闭信号。
struct ChangeWatcher {
    /// 回调上下文的所有权（`Arc::as_ptr` 借给 iphlpapi 作 `CallerContext`）。
    /// 下划线前缀 = 只持有不读取；反注册完成后才随结构释放（见 `Drop`）。
    _context: Arc<ChangeSignal>,
    /// `NotifyRouteChange2` 的注册句柄。
    ///
    /// 按 `usize` 存而非 `HANDLE`（= `*mut c_void`）：句柄是 iphlpapi 的不透明内核
    /// 值、不指向 Rust 内存，存成指针类型会让整个会话 `!Send`，进不了 `TunInboundHandler`
    /// （它必须是 `Send`，回调任务跑在 tokio 线程上）。
    route: usize,
    /// `NotifyIpInterfaceChange` 的注册句柄（同上）。
    iface: usize,
}

impl ChangeWatcher {
    /// 注册两个回调（`AF_UNSPEC` = IPv4+IPv6 两族，MSDN 明示；与 Go
    /// `RegisterRouteChangeCallback` / `RegisterInterfaceChangeCallback` 同口径）。
    ///
    /// `initial_notification`：生产恒 `false`（Go 也不传——初始通知只表明注册成功、
    /// 不代表发生变化，没必要为它白跑一轮枚举）；测试传 `true`，借 Windows 的
    /// 「注册完成即回调一次」证明「回调 → 通道 → 消费端」链路真的通，且不改任何
    /// 系统状态。
    fn register(initial_notification: bool) -> Result<(Self, ChangeReceiver), String> {
        let (signal, events) = coalesced_signal();
        let context = Arc::as_ptr(&signal).cast::<core::ffi::c_void>();
        let initial = u8::from(initial_notification);

        let mut route: HANDLE = std::ptr::null_mut();
        // SAFETY: 句柄经 `&mut route` 交出；`context` 指向上一行的 `Arc`，本结构与
        // 注册同寿命（见 `Drop`）；回调与 `AF_UNSPEC`/`BOOLEAN` 实参均为合法值。
        let status =
            unsafe { NotifyRouteChange2(AF_UNSPEC, Some(on_route), context, initial, &mut route) };
        if status != NO_ERROR {
            return Err(format!("NotifyRouteChange2 failed: {}", os_error(status)));
        }

        let mut iface: HANDLE = std::ptr::null_mut();
        // SAFETY: 同上一处。
        let status = unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(on_iface), context, initial, &mut iface)
        };
        if status != NO_ERROR {
            // 已注册的路由回调必须拆掉：句柄不交出 = 无人反注册 = 订阅泄漏。
            // SAFETY: `route` 是上面成功的注册句柄，只取消一次。
            unsafe { CancelMibChangeNotify2(route) };
            return Err(format!("NotifyIpInterfaceChange failed: {}", os_error(status)));
        }

        Ok((Self { _context: signal, route: route as usize, iface: iface as usize }, events))
    }
}

impl Drop for ChangeWatcher {
    fn drop(&mut self) {
        // 反注册。与在途回调同步（见模块文档）：返回后不会再有回调读 `_context`，
        // 故 `_context`（字段 drop 在本函数返回后）可安全释放。
        // SAFETY: 两个句柄各来自一次成功的注册（注册失败已在 `register` 里拆掉并
        // 返回 Err），且各只取消一次；`usize` 存的是注册函数原样返回的句柄值。
        unsafe {
            CancelMibChangeNotify2(self.route as HANDLE);
            CancelMibChangeNotify2(self.iface as HANDLE);
        }
        self._context.close();
    }
}

/// 路由表变化回调（`NotifyRouteChange2`）。
///
/// # Safety
///
/// 由 iphlpapi 调用：`context` 必须是注册时交出的 `Arc<UnboundedSender<_>>` 指针。
unsafe extern "system" fn on_route(
    context: *const core::ffi::c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _notification: MIB_NOTIFICATION_TYPE,
) {
    post(context, ChangeKind::Route);
}

/// IP 接口变化回调（`NotifyIpInterfaceChange`）。
///
/// # Safety
///
/// 同 [`on_route`]。
unsafe extern "system" fn on_iface(
    context: *const core::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notification: MIB_NOTIFICATION_TYPE,
) {
    post(context, ChangeKind::Interface);
}

/// 回调线程唯一动作：投递一条通知。
///
/// 无界队列的 `send` 只写队列 + 唤醒消费者任务（可从任意线程调用），不阻塞、不取
/// 本模块任何锁——这是「回调不得做耗时操作」的落地方式。
fn post(context: *const core::ffi::c_void, kind: ChangeKind) {
    // SAFETY: `context` = `Arc::as_ptr(&ChangeWatcher::_context)`；所有权在会话结构里，
    // 反注册返回后（之后不会再有回调）才释放，故此处引用有效。
    let signal = unsafe { &*context.cast::<ChangeSignal>() };
    // 停机后 closed=true：写脏位无意义（单槽覆盖，零内存增长）。
    signal.post(kind);
}

/// `WIN32_ERROR` → 系统错误文本（`FormatMessage` 等价物）。
fn os_error(status: WIN32_ERROR) -> String {
    std::io::Error::from_raw_os_error(status as i32).to_string()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{ChangeKind, NotifyAction, Plan, action_for, coalesced_signal, plan};
    use crate::sysroute::ReselectOutcome;

    fn bound(index: u32, name: &str) -> Option<(u32, String)> {
        Some((index, name.to_string()))
    }

    #[test]
    fn plan_rechecks_when_interface_unchanged() {
        assert_eq!(
            plan(&bound(7, "eth0"), &Ok(("eth0".into(), 7))),
            Plan::Recheck { name: "eth0".into(), index: 7 }
        );
    }

    #[test]
    fn plan_rebinds_when_interface_switched() {
        assert_eq!(
            plan(&bound(7, "eth0"), &Ok(("wlan0".into(), 9))),
            Plan::Rebinding { name: "wlan0".into(), index: 9 }
        );
    }

    #[test]
    fn plan_rebinds_when_nothing_bound_yet() {
        assert_eq!(
            plan(&None, &Ok(("eth0".into(), 7))),
            Plan::Rebinding { name: "eth0".into(), index: 7 }
        );
    }

    #[test]
    fn plan_keeps_binding_when_reselection_fails() {
        assert_eq!(
            plan(&bound(7, "eth0"), &Err("no cable".into())),
            Plan::Keep { error: "no cable".into() }
        );
    }

    #[test]
    fn kind_labels_are_distinct() {
        assert_ne!(ChangeKind::Route.label(), ChangeKind::Interface.label());
    }

    /// GH #155：失败分类必须显式——枚举失败/旧接口仍可用保留绑定；旧接口已
    /// 失联（bound_still_eligible=false）则清理绑定并触发守卫恢复。
    #[test]
    fn failure_outcome_distinguishes_keep_from_release() {
        let current = bound(7, "eth0");
        assert_eq!(
            action_for(&current, ReselectOutcome::EnumerationFailed("enum failed".into())),
            NotifyAction::Keep { error: "enum failed".into() }
        );
        assert_eq!(
            action_for(
                &current,
                ReselectOutcome::SelectionFailed {
                    error: "no route".into(),
                    bound_still_eligible: true,
                }
            ),
            NotifyAction::Keep { error: "no route".into() }
        );
        assert_eq!(
            action_for(
                &current,
                ReselectOutcome::SelectionFailed {
                    error: "interface gone".into(),
                    bound_still_eligible: false,
                }
            ),
            NotifyAction::Release { error: "interface gone".into() }
        );
    }

    /// GH #156：突发通知合并成单个待处理重检，不堆积；对账进行中到达的新通知
    /// 保留为下一轮重检（不丢最终状态）。
    #[tokio::test]
    async fn burst_coalesces_and_keeps_final_recheck() {
        let (signal, mut rx) = coalesced_signal();
        for _ in 0..10_000 {
            signal.post(ChangeKind::Route);
            signal.post(ChangeKind::Interface);
        }
        let first = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .expect("burst must produce a pending signal")
            .expect("a coalesced kind");
        assert!(matches!(first, ChangeKind::Route | ChangeKind::Interface));
        assert!(
            tokio::time::timeout(Duration::from_millis(25), rx.recv()).await.is_err(),
            "burst must collapse into one pending recheck, not replay every notification"
        );

        // 模拟对账进行中又来通知：消费端回到 recv 时必须立刻拿到最终重检。
        signal.post(ChangeKind::Route);
        signal.post(ChangeKind::Interface);
        let final_kind = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .expect("in-flight notification must be preserved")
            .expect("final kind");
        assert_eq!(
            final_kind,
            ChangeKind::Interface,
            "single slot keeps latest kind for diagnostics"
        );
        assert!(tokio::time::timeout(Duration::from_millis(25), rx.recv()).await.is_err());
        drop(signal);
    }

    /// GH #156：停机关闭信号后消费端立即结束，即使还有未取的 pending 通知。
    #[tokio::test]
    async fn shutdown_terminates_without_retaining_pending_work() {
        let (signal, mut rx) = super::coalesced_signal();
        signal.post(ChangeKind::Route);
        signal.close();
        assert!(rx.recv().await.is_none(), "closed signal must terminate consumer immediately");
    }

    /// 真机：运行期重选路径（枚举 → 解析 → 写全局绑定）真实跑一遍——选出的网卡名
    /// 非空且写进了绑定状态。无可用物理网卡的环境（沙箱）跳过，与 guard 测试同口径。
    #[test]
    fn reselect_updates_binding_on_this_machine() {
        let policy = xray_transport::system_dialer::OutboundInterfacePolicy::new();
        let lease = policy.bind(1, "initial");
        let Ok((name, index)) = crate::sysroute::reselect_outbound_interface(0, "auto") else {
            return;
        };
        assert!(!name.is_empty(), "resolved interface name must not be empty");
        assert!(lease.rebind(index, name.clone()));
        assert_eq!(policy.current().map(|b| (b.index, b.name)), Some((index, name)));
    }

    /// 真机证据（无需管理员、不改任何网络状态），两段：
    ///
    /// 1. 两个回调注册成功，且 `InitialNotification = TRUE` 让 Windows 立刻回调一次 ⇒ 「回调 → 通道
    ///    → 消费端」链路真的通（含 `CallerContext` 所有权正确）；
    /// 2. 会话 drop 之后信号关闭 ⇒ 反注册生效、消费端立即结束（无悬垂上下文）。
    #[tokio::test]
    async fn callbacks_fire_and_cancel() {
        let (watch, mut events) = super::ChangeWatcher::register(true).expect("register callbacks");

        // 两条初始通知（路由 + 接口）可能合并成一条单槽信号；至少收到一条即证
        // 回调 → 通道 → 消费端链路通。
        let arrived = tokio::time::timeout(Duration::from_secs(5), events.recv()).await;
        assert!(
            matches!(arrived, Ok(Some(ChangeKind::Route | ChangeKind::Interface))),
            "initial notification missing: {arrived:?}"
        );

        drop(watch);
        assert!(events.recv().await.is_none(), "signal must close after deregistration");
    }
}
