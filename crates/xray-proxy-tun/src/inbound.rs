//! TUN 入站 Handler——接收 TUN 设备 IP 包并注入 smoltcp netstack。
//!
//! 对应 Go `proxy/tun/server.go` 的 `Server.Process`。
//!
//! ## 流程
//!
//! 1. 创建 TUN 设备
//! 2. 从 TUN 设备 recv IP 包 → smoltcp netstack
//! 3. smoltcp 把入站 TCP/UDP 流通过 dispatcher 注入本地
//!
//! ## TCP 连接流（bd ipb5：SYN 惰性注册）
//!
//! smoltcp 无通配端口监听（`listen(0)==Err(Unaddressable)`，对应 Go
//! `tcp.NewForwarder(gstack, 0, 65535)` 的 port0=通配）。改为仿 UDP 路径在 IP 层
//! 识别：收到 TCP SYN 时用 [`parse_tcp_syn_dst`] 解出 dst (addr, port)，
//! `TunNetStack::ensure_tcp_listen` 按 dst 惰性建 listen socket 并缓存（同 dst
//! 复用，accept 后摘除）→ smoltcp 完成 SYN-ACK/握手 → poll 后检查 Established
//! → 通知上层 dispatcher。
//!
//! ## UDP 数据报流
//!
//! 不走 smoltcp UDP socket（见下），由 driver loop 直接解 IP+UDP 头后 dispatch。
//! 对应 Go `proxy/tun/stack_gvisor.go:103` 的 UDP handler。
//!
//! ## TCP dispatch
//!
//! TCP accept 后构造 Link（duplex ↔ smoltcp socket 中继），调
//! `DispatchHandler::dispatch(dest, link)`。中继模式与
//! `xray-proxy-wireguard/src/dispatcher.rs::TcpRelay` 一致。
//!
//! ## UDP dispatch（bd 9wc，当前切片）
//!
//! smoltcp 的 `udp::Socket::bind` 禁止 port 0 且 `accepts` 严格匹配
//! `endpoint.port == dst_port`（`smoltcp/socket/udp.rs:222`、`iface/interface/udp.rs:481`），
//! 无法"接收任意端口的 UDP"。TUN 必须截获所有 UDP 流量，绕过 smoltcp UDP socket：
//!
//! 1. 从 TUN recv IP 包后先过入站地址过滤（[`crate::netstack::packet_ingress_reject_reason`]， GH
//!    #148：4-in-6 / 回环 / 未指定目的 / 组播源整包丢弃，不进 smoltcp），再用 [`parse_udp_packet`]
//!    解 IP+UDP 头，提取 (src, dst)。 是 UDP 包 → 走本路径；否则继续交给 smoltcp（TCP/ICMP）。
//! 2. 按 `event.src`（IP+UDP 头的源端）作 full-cone NAT key，懒建 [`UdpDispatchSession`]，首包确定
//!    routing。
//! 3. session.send_packet(&dest, payload) 把数据转发到 dispatcher （`dest = event.dst`，即 IP+UDP
//!    头中的真实目标地址）。
//! 4. session reader task 持续 recv 响应，用 [`build_udp_response`] 装回 IP+UDP 包（src/dst
//!    交换），写回 TUN。
//!
//! # ponytail: 一个 remote src 一个 session
//!
//! 对应 Go `proxy/tun/udp_fullcone.go` 的 `udpConns map[net.Destination]*udpConn`：
//! 按 source 分桶天然 cone NAT。session 生命周期由 inbound handler 持有
//! （`Arc<Mutex<HashMap>>`），空闲淘汰阈值取配置 `idleTimeout`
//! （[`StackOptions::idle_timeout`]，GH #177）。
// 仅非 Linux（顺序写回路径）或测试（注入 send）使用 Future。
#[cfg(any(not(target_os = "linux"), test))]
use std::future::Future;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    task::{Wake, Waker},
    time::{Duration, UNIX_EPOCH},
};

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex as ParkMutex;
use smoltcp::{iface::SocketHandle, wire::IpEndpoint};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, mpsc},
    time::interval,
};
use xray_app_dispatcher::{DispatchHandler, UdpDispatchSession};
use xray_buf::io::{new_reader, new_writer};
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_features::inbound::{InboundError, InboundListener};
use xray_frame::HotSlot;
use xray_transport::link::Link;

use crate::{
    config::{StackOptions, Tun},
    device::TunDevice,
    error::Result,
    netstack::{
        TcpAcceptEvent, TunNetStack, UdpPacketMeta, build_udp_response,
        packet_ingress_reject_reason, parse_tcp_syn_dst, parse_udp_packet,
    },
    sysroute::{self, AppliedSystemChanges},
};

/// TUN 设备接收缓冲。
// 非 Linux 接收路径消费（RxPackets::new 的单包缓冲）；Linux GRO 批读路径按
// slice 接收不消费整缓冲 → Linux 构建下 dead_code，需抑制。Go tun 读缓冲对位锚点。
#[allow(dead_code)]
const TUN_RECV_BUF_SIZE: usize = 65535;

/// smoltcp poll 定时器间隔。
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// 连续 TUN 读错误上限（票 yq6gv e）：20 × [`RECV_ERROR_BACKOFF`] ≈ 1s 仍读不到包
/// 即判定设备不可用并退出驱动循环。旧实现按 50ms **无限**重试，坏设备永远不退出、
/// 只留 20Hz 错误日志。
const RECV_ERROR_LIMIT: u32 = 20;

/// 单次读错误后的退避。
const RECV_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// duplex 缓冲大小。
pub(crate) const DUPLEX_BUF: usize = 64 * 1024;

/// 中继轮询间隔（ms）。
const RELAY_POLL_MS: u64 = 5;

/// 中继接收缓冲：与 smoltcp TCP 接收窗等大（fc9sa：单次排空整窗）。
const RELAY_RECV_BUF: usize = 64 * 1024;

// ===== Windows WFP 泄漏阻断（Go proxy/tun/tun_windows.go:254-272）=====
//
// 值文法与 `newLeakFilters` 等价物在 `wfp::leak`；纯函数（路由族判定 / 错误文本）
// 放这里便于任意平台单测，实际安装调用在 `start()` 的
// `#[cfg(target_os = "windows")]` 段内。
// 非 Windows 平台 config 层已对非空 `autoSystemWfpBlockLeak` 拒启
// （config.rs），此处不做任何事。

/// 路由计划里各 IP 版本是否有路由指向 TUN（Go `tun_windows.go:127-133`：按
/// 路由表条目的地址族置位 route4 / route6——**不是**只认默认路由）。
///
/// 返回 `(route4, route6)`。
#[cfg(any(target_os = "windows", test))]
fn route_families(plan: Option<&crate::sysroute::RoutePlan>) -> (bool, bool) {
    let Some(plan) = plan else { return (false, false) };
    let route4 = plan.add.iter().any(|e| e.destination.is_ipv4());
    let route6 = plan.add.iter().any(|e| e.destination.is_ipv6());
    (route4, route6)
}

/// WFP 阻断失败时的错误文本（Go `tun_windows.go`：被挡在 TUN 之外的值按
/// `leakFilters.String()` 的写法逗号拼接）。
#[cfg(any(target_os = "windows", test))]
fn wfp_block_error_message(blocked: &str) -> String {
    format!(
        "unable to block {blocked} outside the TUN (remove autoSystemWfpBlockLeak to run without)"
    )
}

/// Go `tun_windows.go:323-326`：WFP 阻断集合把系统 DNS 留在 TUN 内
/// （`block.systemDNS()`）且出站接口绑定在场（`updater != nil`）→ resolveOnOwn。
#[cfg(any(target_os = "windows", test))]
fn resolve_on_own_wanted(block: &[crate::wfp::Leak], outbound_binding_active: bool) -> bool {
    block.iter().any(crate::wfp::Leak::blocks_dns) && outbound_binding_active
}

/// TUN 入站 Handler。
///
/// 持有 TUN 设备 + smoltcp 网栈 + 驱动任务句柄。
/// GH #713：出站接口绑定收束到所属 Instance 的策略槽（每 handler 持
/// [`OutboundInterfacePolicy`] + 自己的 [`OutboundInterfaceLease`]）；OS 路由/DNS
/// 冲突由 `sysroute` 的 owner 化 claim 在变更前拒启，不再用进程级单 TUN 闸
/// （两 Instance 可并存，冲突 claim 失败方回滚不碰前一 owner）。
static NEXT_TUN_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// TUN flow 准入回调（对齐 Go `proxy/tun/handler.go` 0176bef6
/// `type FlowAdmission func(source, destination net.Destination) bool`）。
///
/// 返回 `false` 时新 flow 在路由/派发前被关闭（TCP）或丢弃（UDP）；
/// `source` = 内层对端端点（TCP remote / UDP 源），`destination` = 本 TUN 侧目的端点，
/// 均携带各自 TCP/UDP network 类型。回调同步执行，不得阻塞。
pub type FlowAdmission = Arc<dyn Fn(&Destination, &Destination) -> bool + Send + Sync>;

pub struct TunInboundHandler {
    tag: String,
    started: AtomicBool,
    /// 本 handler 的实例身份（系统资源 claim/绑定租约归属锚）。
    instance_id: u64,
    /// 所属 Instance 的出站网卡策略（GH #713）；独立构造时为本 handler 私有。
    outbound_iface_policy: xray_transport::system_dialer::OutboundInterfacePolicy,
    /// 本 handler 当前的出站绑定租约（start 发布 / rollback+close 按租约撤销）。
    outbound_iface_lease: ParkMutex<Option<xray_transport::system_dialer::OutboundInterfaceLease>>,
    /// TUN 设备句柄——start() 后填充。
    device: ParkMutex<Option<Arc<TunDevice>>>,
    /// 托管口（§3.5.6 ①类）：driver loop 与其派生的全部任务（TCP 中继/dispatch、
    /// UDP 会话/写回/sweeper）共用一本账。stop 面 = 排空档（ADR-0004 §2.2 Q1，
    /// arm/dispatcher/tun 族口径）：`close()` 走 `drain`（关闸 → abort 在途 →
    /// 等净），在途任务一并 abort。
    ///
    /// 本字段是账本的**唯一强引用**（owner，ADR-0004 §2.2 Q5）：driver 及其派生
    /// 任务一律持 [`ComponentScope::downgrade`] 的弱引用句柄 ⇒ 无自引用环（B2
    /// 破环）。账本寿命只由本字段决定；Drop 时 `FxScope` 为最后一份强引用 ⇒
    /// JoinSet drop ⇒ abort 全组（udf 语义，实现事实）。
    scope: ParkMutex<Option<xray_frame::scope::ComponentScope>>,
    /// driver 代内任务子账本（GH #136）：TCP 中继/dispatch、UDP 会话/写回、sweeper
    /// 住这本账；driver 自身在 driver 退出时 `drain` 它，`close()` 也级联排空
    /// （ADR-0004 形态②子账本，父级显式级联）。owner = driver 任务 + 本字段各一份
    /// 克隆，任务体一律只持 `downgrade()` 弱引用（无环）。
    flow_scope: ParkMutex<Option<xray_frame::scope::ComponentScope>>,
    /// smoltcp 网栈句柄（与 driver task 共享）。
    netstack: Arc<AsyncMutex<TunNetStack>>,
    /// 配置参数（用于构造 TUN 设备和网栈）。
    options: StackOptions,
    /// dispatcher handler（TCP accept 后桥接到 outbound）。
    dispatch: Arc<dyn DispatchHandler>,
    /// per-handler flow 准入 hook（Go 0176bef6）：跨 handler 实例隔离，不落全局
    /// static；读侧无锁（`HotSlot::with`），写侧原子整体替换；`None` = 全放行。
    flow_admission: Arc<HotSlot<Option<FlowAdmission>>>,
    /// 已应用的系统路由/DNS 接管计划（A3/A4，close 时整体回滚；默认 None）。
    applied_sysroute: ParkMutex<Option<AppliedSystemChanges>>,
    /// WFP 泄漏过滤器守卫（Windows 专有；Drop 即关引擎删过滤器）。
    ///
    /// 对应 Go `WindowsTun.wfp`（tun_windows.go:259，Close 时 `closeWFPEngine`）。
    #[cfg(target_os = "windows")]
    leak_filter: ParkMutex<Option<crate::wfp::sys::LeakFilterGuard>>,
    /// Windows 运行期出站维护（票 67q6o）：weak host send 守卫 + 路由/接口变化订阅。
    ///
    /// 对应 Go `WindowsTun.{guard,cbr,cbi}`（tun_windows.go:258-260）。守卫与订阅
    /// 同寿命（一个字段一处生命周期），避免「回调还在投递而守卫已恢复」的窗口：
    /// `start` 建（首轮 check + 注册回调），`close`/`rollback_start` 停（反注册 → 恢复）。
    #[cfg(target_os = "windows")]
    outbound_watch: ParkMutex<Option<sysroute::notify::OutboundWatch>>,
    /// Windows TUN-only DNS skip 刷新任务（GH #185）：随 TUN 启停，托管 scope。
    #[cfg(target_os = "windows")]
    dns_skip_refresh: ParkMutex<Option<sysroute::DnsSkipRefresh>>,
    /// Windows resolveOnOwn 租约（GH #190）：WFP 阻断系统 DNS 且绑定物理出口时
    /// 激活，关停按 owner+generation 撤销。
    #[cfg(target_os = "windows")]
    resolve_on_own: ParkMutex<Option<xray_transport::system_dialer::ResolveOnOwnLease>>,
}

impl TunInboundHandler {
    /// GH #713：绑定所属 Instance 的出站网卡策略（装配根传入实例槽；不调用 =
    /// 本 handler 私有槽，测试/独立构造等价）。
    #[must_use]
    pub fn with_outbound_iface_policy(
        mut self,
        policy: xray_transport::system_dialer::OutboundInterfacePolicy,
    ) -> Self {
        self.outbound_iface_policy = policy;
        self
    }

    /// 设置（`Some`）或清除（`None`）本 handler 的新 flow 准入回调
    /// （Go 0176bef6 `Handler.SetFlowAdmission`）。
    ///
    /// 只影响此后新建的 flow：已有 TCP 连接 / UDP 会话不受影响；多 handler 实例
    /// 各自独立（无全局 static）。
    pub fn set_flow_admission(&self, admission: Option<FlowAdmission>) {
        self.flow_admission.replace(Arc::new(admission));
    }

    /// 系统资源 claim 归属键（tag + 进程内唯一 id；同名 tag 不同 Instance 不混淆）。
    fn system_owner(&self) -> String {
        format!("{}#{}", self.tag, self.instance_id)
    }

    /// 从 StackOptions 构造入站 Handler。
    ///
    /// 不在此创建设备——构造仅做参数校验。`start()` 时启动。
    ///
    /// # 参数
    ///
    /// - `tag`：handler 唯一标识
    /// - `options`：StackOptions（含 tun 设备配置）
    pub async fn new(
        tag: impl Into<String>,
        options: StackOptions,
        dispatch: Arc<dyn DispatchHandler>,
    ) -> Result<Self> {
        let tag = tag.into();
        let mut options = options;
        // GH #163：空接口名解析为可用 utunN（Go `GetAvailableTunName` 等价）。
        if options.name.is_empty() {
            options.name = crate::config::get_available_tun_name()?;
        }

        // 校验：必须有 tun 设备配置
        let _ = options.tun.as_ref().ok_or_else(|| {
            crate::error::TunError::InvalidConfig("tun inbound requires a tun device".into())
        })?;

        // smoltcp 网栈（先不创建——start 时根据实际设备地址初始化）
        // 这里用占位地址，start 时重新创建
        let local = smoltcp::wire::IpCidr::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(0, 0, 0, 0)),
            0,
        );
        let netstack = Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));

        Ok(Self {
            tag,
            started: AtomicBool::new(false),
            instance_id: NEXT_TUN_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            outbound_iface_policy: xray_transport::system_dialer::OutboundInterfacePolicy::new(),
            outbound_iface_lease: ParkMutex::new(None),
            device: ParkMutex::new(None),
            scope: ParkMutex::new(None),
            flow_scope: ParkMutex::new(None),
            netstack,
            options,
            dispatch,
            flow_admission: Arc::new(HotSlot::new(Arc::new(None))),
            applied_sysroute: ParkMutex::new(None),
            #[cfg(target_os = "windows")]
            leak_filter: ParkMutex::new(None),
            #[cfg(target_os = "windows")]
            outbound_watch: ParkMutex::new(None),
            #[cfg(target_os = "windows")]
            dns_skip_refresh: ParkMutex::new(None),
            #[cfg(target_os = "windows")]
            resolve_on_own: ParkMutex::new(None),
        })
    }

    /// 共享 smoltcp 网栈句柄（dispatcher 桥接用）。
    #[must_use]
    pub fn netstack(&self) -> &Arc<AsyncMutex<TunNetStack>> {
        &self.netstack
    }

    /// 启动失败回滚：撤销已应用的系统路由/DNS 变更、拆掉 WFP 泄漏过滤器、关闭设备。
    ///
    /// 对齐 Go handler.go:194-203「宁可无 TUN」：启动失败即把 TUN 拆干净，
    /// 不留半装状态（系统路由残留 = 黑洞）。
    fn rollback_start(&self, device: &Arc<TunDevice>) {
        // GH #185：先停 DNS skip 刷新任务，避免 revert 清集合后又被重算写回。
        #[cfg(target_os = "windows")]
        if let Some(refresh) = self.dns_skip_refresh.lock().take() {
            refresh.stop();
        }
        if let Some(applied) = self.applied_sysroute.lock().take() {
            sysroute::revert(&applied, &self.system_owner());
        }
        // GH #187：部分应用后 DNS 清理失败时，启动回滚再试一次。
        if let Err(e) = sysroute::retry_dirty_dns() {
            crate::TUN_LOG.error(format!("[tun] dirty DNS cleanup retry failed: {e}"));
        }
        // 适配器地址归设备：设备关闭前清（Go Close 的 FlushIPAddresses 两族）。
        #[cfg(target_os = "windows")]
        sysroute::flush_adapter_addresses(&self.options);
        if let Some(lease) = self.outbound_iface_lease.lock().take() {
            lease.revoke();
        }
        // weak host send 也回滚：启动失败即关 TUN，不能把网卡设置留在关着的状态。
        // 反注册在前（会话 drop 顺序：订阅 → 守卫），否则回调还会重选/重写绑定。
        #[cfg(target_os = "windows")]
        if let Some(watch) = self.outbound_watch.lock().take() {
            watch.stop();
        }
        // WFP 泄漏过滤器与 `close` 同一条路：drop 即关 engine → 动态会话的过滤器随之
        // 删除（Go `closeWFPEngine`）。漏这一步 = 设备已关而 block 规则（`all` /
        // `misconfigtun` 无接口条件）仍在切断全部非许可出站，直到进程退出
        // （bd 4af7e F-01）。顺序同 `close`：设备下线之前。
        #[cfg(target_os = "windows")]
        if self.leak_filter.lock().take().is_some() {
            crate::TUN_LOG
                .info(format!("[tun] WFP leak filters removed on start rollback tag={}", self.tag));
        }
        #[cfg(target_os = "windows")]
        if let Some(lease) = self.resolve_on_own.lock().take() {
            lease.revoke();
        }
        *self.device.lock() = None;
        let _ = device.close();
    }

    /// 启动失败收口（GH #15）：回滚已装状态 **并**回置 `started` 闸。
    ///
    /// 只 `rollback_start` 不回置 ⇒ 同一 handler 重试恒 `AlreadyStarted`
    /// （启动闸永久卡死）；只回置不回滚 ⇒ 半装的路由/WFP/设备残留（与
    /// Go handler.go:194-203「宁可无 TUN」相悖）。`device` 为 `None` = 设备
    /// 尚未建出，没有可回滚的已装状态，只需解闸。
    fn fail_start(&self, device: Option<&Arc<TunDevice>>) {
        if let Some(device) = device {
            self.rollback_start(device);
        }
        self.started.store(false, Ordering::SeqCst);
    }
}

/// 有效出口绑定模式：`None` 或显式空串 = 不绑定（Go handler.go:130 只对非空
/// 值装 updater；GH #179）；`"auto"` = 自动选卡；其它非空值 = 固定网卡名。
fn outbound_iface_mode(cfg: &StackOptions) -> Option<&str> {
    cfg.auto_outbounds_interface.as_deref().filter(|mode| !mode.is_empty())
}

/// 解析 `autoOutboundsInterface` 并发布本 handler 的绑定租约到所属 Instance 策略槽
/// （Go handler.go:130-146：`updater.Update()` + `RegisterDialerController`）。
/// 配置缺省或显式空串 = 撤销本 handler 自己的租约（stale 租约 no-op，不碰他人）。
fn configure_outbound_iface(
    policy: &xray_transport::system_dialer::OutboundInterfacePolicy,
    lease_slot: &ParkMutex<Option<xray_transport::system_dialer::OutboundInterfaceLease>>,
    device: &Arc<TunDevice>,
    cfg: &StackOptions,
) -> std::result::Result<(), String> {
    let Some(mode) = outbound_iface_mode(cfg) else {
        if let Some(lease) = lease_slot.lock().take() {
            lease.revoke();
        }
        return Ok(());
    };
    let tun_index = device.index().map_err(|e| format!("tun device index lookup failed: {e}"))?;
    let tun_index =
        u32::try_from(tun_index).map_err(|_| "tun interface index out of range".to_string())?;
    // 与运行期通知同一口（重选 + 写绑定）：启动/换卡只差调用时机，不差实现。
    let (name, index) = sysroute::reselect_outbound_interface(tun_index, mode)
        .map_err(|e| format!("outbound interface resolution failed: {e}"))?;
    let mut slot = lease_slot.lock();
    match slot.as_ref() {
        Some(lease) if lease.rebind(index, name.clone()) => {},
        _ => *slot = Some(policy.bind(index, name.clone())),
    }
    sysroute::ensure_outbound_controller_registered();
    crate::TUN_LOG.info(format!("[tun] outbound interface: {name} (index {index})"));
    Ok(())
}

/// 建 Windows 运行期出站维护会话（Go `tun_windows.go:335-359`）：守卫首轮 check +
/// 注册路由/接口变化回调，供 `start` 的托管任务消费。
///
/// 调用方已保证 `autoOutboundsInterface` 非空；索引取自设备（运行期不变，重选时
/// 用它排除 TUN 自身）。
#[cfg(target_os = "windows")]
fn start_outbound_watch(
    device: &TunDevice,
    cfg: &StackOptions,
    ipv4: bool,
    ipv6: bool,
    lease: xray_transport::system_dialer::OutboundInterfaceLease,
) -> std::result::Result<sysroute::notify::OutboundWatch, String> {
    let mode = outbound_iface_mode(cfg)
        .ok_or_else(|| "autoOutboundsInterface missing".to_string())?
        .to_string();
    let index = device.index().map_err(|e| format!("tun device index lookup failed: {e}"))?;
    let tun_index =
        u32::try_from(index).map_err(|_| "tun interface index out of range".to_string())?;
    sysroute::notify::OutboundWatch::start(
        tun_index,
        mode,
        sysroute::guard::OutboundGuard::new(ipv4, ipv6),
        lease,
    )
}

#[async_trait]
impl InboundListener for TunInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    /// 启动 TUN 设备 + 驱动 task。
    async fn start(&self) -> std::result::Result<(), InboundError> {
        if self.started.swap(true, Ordering::SeqCst) {
            return Err(InboundError::AlreadyStarted(self.tag.clone()));
        }

        // 取出 tun 配置（校验存在；设备参数从 options 读——对应 Go NewTun(options)）
        let cfg = &self.options;
        if cfg.tun.is_none() {
            self.fail_start(None);
            return Err(InboundError::ListenError("tun device config missing".into()));
        }

        // 创建 TUN 设备（JSON name/mtu/gateway；缺省由 parse_json 归一化）
        //
        // 票 1qmer B-8：IPv6 双栈。能力门先于建设备——配了 IPv6 而系统禁用 ⇒ Err
        // （否则 tun-rs 的 v6 地址下发只会抛含糊的 OS 错误，用户看不出根因）。
        #[cfg(target_os = "windows")]
        if let Err(e) = sysroute::ensure_ipv6_supported(cfg) {
            self.fail_start(None);
            return Err(InboundError::ListenError(format!("tun ipv6: {e}")));
        }
        let v4_addrs = cfg.device_ipv4_addrs();
        let ipv6_addrs = cfg.ipv6_gateways();
        // 设备 MTU 边界收窄（GH #169）：超界返配置错误而非静默 wrap，netstack 复用同一值
        let mtu = match u16::try_from(cfg.mtu) {
            Ok(mtu) => mtu,
            Err(_) => {
                self.fail_start(None);
                return Err(InboundError::ListenError(format!(
                    "tun mtu: {} exceeds 65535",
                    cfg.mtu
                )));
            },
        };
        let device =
            match TunDevice::create(&cfg.name, &v4_addrs, mtu, &ipv6_addrs, &cfg.desc, &cfg.guid) {
                Ok(device) => Arc::new(device),
                Err(e) => {
                    self.fail_start(None);
                    return Err(InboundError::ListenError(format!("tun device create: {e}")));
                },
            };

        // 启动设备（失败即整台设备拆掉——半启动的设备同样是「半装状态」）
        if let Err(e) = device.start() {
            self.fail_start(Some(&device));
            return Err(InboundError::ListenError(format!("tun device start: {e}")));
        }

        // 用配置地址重建 netstack（gateway 全部 CIDR；空则设备默认 v4）
        {
            let locals = cfg.local_cidrs();
            let mut stack = self.netstack.lock().await;
            *stack = TunNetStack::new(&locals, usize::from(mtu));
        }

        *self.device.lock() = Some(Arc::clone(&device));

        // cv3w：适配器属性残余项（RouterDiscovery=Disabled + v6 的 DadTransmits=0，
        // Go tun_windows.go:174-199；IP/MTU/Metric=0 已由 TunDevice::create 的 builder
        // 覆盖）。失败不致命：适配器刚建时 IP 接口条目可能暂不可枚举——1s 后重试一次
        // （Go startOver 15×1s 的缩范围版，完整重试留下一片），仍失败告警继续启动。
        #[cfg(target_os = "windows")]
        {
            // GH #183：记录实际生效的描述（新建适配器应等于配置 desc；复用已有
            // 适配器保留原描述，信息日志可见两者差异）。
            if let Some(actual_desc) = sysroute::adapter_description(&cfg.name) {
                if actual_desc != cfg.desc {
                    crate::TUN_LOG.info(format!(
                        "[tun] adapter {} keeps existing description {actual_desc:?} (configured {:?})",
                        cfg.name, cfg.desc
                    ));
                }
            }
        }
        #[cfg(target_os = "windows")]
        sysroute::apply_adapter_props(cfg);

        #[cfg(target_os = "windows")]
        let tun_if_index: u32 = match device
            .index()
            .map_err(|e| format!("tun interface index lookup failed: {e}"))
            .and_then(|idx| {
                u32::try_from(idx).map_err(|_| "tun interface index out of range".to_string())
            }) {
            Ok(idx) => idx,
            Err(e) => {
                self.fail_start(Some(&device));
                return Err(InboundError::ListenError(e));
            },
        };

        // GH #189：仅对配置了系统路由的地址族设 interface metric（未接管族保持自动）。
        #[cfg(target_os = "windows")]
        {
            let (route4, route6) = sysroute::configured_route_families(cfg);
            if let Err(e) = sysroute::apply_route_metric(tun_if_index, route4, route6) {
                self.fail_start(Some(&device));
                return Err(InboundError::ListenError(format!("tun interface metric: {e}")));
            }
        }

        // autoOutboundsInterface（Go handler.go:130-164）：出站 socket 绑物理
        // 网卡，freedom 拨号不再命中 TUN 路由自绕。选不出出口 = 数据面必自绕，
        // 宁可无 TUN（对齐本函数既有的接管失败语义）。
        // 顺序对齐 Go：先准备出口绑定 controller，再切系统路由/DNS（缩小启动窗口）。
        if let Err(e) = configure_outbound_iface(
            &self.outbound_iface_policy,
            &self.outbound_iface_lease,
            &device,
            cfg,
        ) {
            self.fail_start(Some(&device));
            return Err(InboundError::ListenError(e));
        }

        // A3/A4：系统路由表 + 系统 DNS 接管——默认关闭（配置显式开启才动作）。
        // 接管前跑防环路验证（dns_verify），接管失败宁可无 TUN（对齐 Go
        // handler.go:196-205：失败即关设备拒启动）。
        match sysroute::prepare(cfg, &self.tag, &self.system_owner()) {
            Ok(applied) => *self.applied_sysroute.lock() = applied,
            Err(e) => {
                self.fail_start(Some(&device));
                return Err(InboundError::ListenError(format!(
                    "tun system route/dns takeover failed: {e}"
                )));
            },
        }

        // Windows post-takeover adapter hygiene: disable dynamic DNS registration
        // (GH #186) and keep TUN-only DNS skip refreshed (GH #185).
        #[cfg(target_os = "windows")]
        {
            let has_gateway = !cfg.ipv4_gateways().is_empty() || !cfg.ipv6_gateways().is_empty();
            if has_gateway {
                sysroute::disable_dns_registration(tun_if_index, cfg);
            }
            let applied = self.applied_sysroute.lock();
            let dns_servers: Vec<std::net::IpAddr> = applied
                .as_ref()
                .and_then(|a| a.dns.as_ref())
                .and_then(|plan| match &plan.target {
                    sysroute::DnsTarget::WindowsAdapterServers { servers } => Some(servers.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            let dns_skip_generation = applied.as_ref().and_then(|a| a.dns_skip_generation);
            drop(applied);
            if let Some(generation) = dns_skip_generation {
                match sysroute::start_dns_skip_refresh(
                    &self.system_owner(),
                    generation,
                    &self.tag,
                    tun_if_index,
                    &dns_servers,
                ) {
                    Ok(refresh) => *self.dns_skip_refresh.lock() = refresh,
                    Err(e) => crate::TUN_LOG.warn(format!(
                        "[tun] unable to start TUN-only DNS skip refresh (initial set remains): {e}"
                    )),
                }
            }
        }

        // Windows：WFP 泄漏阻断过滤器（Go tun_windows.go:254-272）——系统路由就绪
        // 后才装：路由指向 TUN 的版本交给其它值，`misconfigtun` 只作用于没有路由的
        // 版本。装不上宁可无 TUN 也不泄漏（Go 同：启动失败）。
        #[cfg(target_os = "windows")]
        {
            let (route4, route6) = {
                let applied = self.applied_sysroute.lock();
                route_families(applied.as_ref().and_then(|a| a.routes.as_ref()))
            };
            let mut block =
                crate::wfp::leak::new_leak_filters(&cfg.auto_system_wfp_block_leak, route4, route6);
            if route4 || route6 {
                // Windows 11 / Server 2022 之前 DNS Client 服务只查 53 端口，
                // 那版本不需要它这一族过滤器。
                if block.iter().any(|leak| leak.name == "windnsclient")
                    && !crate::wfp::sys::dns_client_uses_any_port()
                {
                    block.retain(|leak| leak.name != "windnsclient");
                    crate::TUN_LOG.info(
                        "[tun] windnsclient skipped: before Windows 11 and Server 2022, the DNS \
                         Client service only queries port 53",
                    );
                }
            }
            let blocked = crate::wfp::leak::describe(&block);
            if (route4 || route6) && !blocked.is_empty() {
                // 过滤器绑定 TUN 接口索引（Go 用 wintun adapter 的 LUID；
                // Rust 侧 `wfp::sys::install` 由索引换算 LUID）。
                let if_index = match device.index() {
                    Ok(idx) => u32::try_from(idx).map_err(|_| {
                        InboundError::ListenError("tun interface index out of range".into())
                    }),
                    Err(e) => Err(InboundError::ListenError(format!(
                        "tun interface index lookup failed: {e}"
                    ))),
                };
                let if_index = match if_index {
                    Ok(idx) => idx,
                    Err(e) => {
                        self.fail_start(Some(&device));
                        return Err(e);
                    },
                };
                match crate::wfp::sys::install(if_index, &block) {
                    Ok(guard) => {
                        *self.leak_filter.lock() = Some(guard);
                        crate::TUN_LOG.info(format!(
                            "[tun] blocked outside the TUN: {blocked} tag={} blocked={blocked}",
                            self.tag
                        ));
                        // 覆盖集合（gateway + autoSystemRoutingTable）外、且落在这台过滤器
                        // 阻断范围内的 DNS 服务器——逐条告警（Go tun_windows.go:326-330）。
                        let applied = self.applied_sysroute.lock();
                        sysroute::warn_dns_outside_tun(cfg, applied.as_ref(), &block);
                        drop(applied);
                        // Go tun_windows.go:323-326：WFP 把系统 DNS 留在 TUN 内且
                        // updater 在场 → resolveOnOwn（Xray 自身解析绑物理出口）。
                        if resolve_on_own_wanted(&block, self.outbound_iface_lease.lock().is_some())
                        {
                            let lease = xray_transport::system_dialer::enable_resolve_on_own(
                                self.system_owner(),
                                self.outbound_iface_policy.clone(),
                            );
                            crate::TUN_LOG.info(format!(
                                "[tun] own system resolver active (resolveOnOwn generation={}) tag={}",
                                lease.generation(),
                                self.tag
                            ));
                            *self.resolve_on_own.lock() = Some(lease);
                        }
                    },
                    Err(e) => {
                        self.fail_start(Some(&device));
                        return Err(InboundError::ListenError(format!(
                            "{}: {e}",
                            wfp_block_error_message(&blocked)
                        )));
                    },
                }
            }

            // 缓存里可能还留着按旧 DNS 设置得到的答案（Go tun_windows.go:331-333）。
            // 清不掉只是「可能多走一轮旧解析」，不阻塞启动。
            if !cfg.dns.is_empty() || route4 || route6 {
                if let Err(e) = sysroute::flush_dns_cache() {
                    crate::TUN_LOG.info(format!("[tun] unable to flush DNS cache: {e}"));
                }
            }

            // weak host send 守卫 + 运行期重选（Go tun_windows.go:335-359）：只有绑定了
            // 出口网卡才有意义（`autoOutboundsInterface` 缺省 = 不绑卡）。守卫关不掉
            // 只告警；回调注册失败则拒启动（Go Start 同样返回错误）。
            if outbound_iface_mode(cfg).is_some() {
                let Some(lease) = self.outbound_iface_lease.lock().clone() else {
                    self.fail_start(Some(&device));
                    return Err(InboundError::ListenError(
                        "tun outbound interface binding missing".into(),
                    ));
                };
                match start_outbound_watch(&device, cfg, route4, route6, lease) {
                    Ok(watch) => *self.outbound_watch.lock() = Some(watch),
                    Err(e) => {
                        self.fail_start(Some(&device));
                        return Err(InboundError::ListenError(e));
                    },
                }
            }
        }

        // spawn driver task
        let netstack = Arc::clone(&self.netstack);
        let dev = Arc::clone(&device);
        let dispatch = Arc::clone(&self.dispatch);
        // §3.5.6 ①类托管：tun 组件自持托管口（driver loop 及全部派生任务共用一本账；
        // 排空档，stop 面 = close() 的 drain）。driver 与派生任务只持弱引用句柄
        // （B2 破环：任务体不得持账本 owner 强引用），owner 留本 handler 的字段。
        let scope = xray_frame::scope::ComponentScope::new(format!("tun:{}", self.tag));
        // 子账本（GH #136）：driver 代内派生任务（relay/dispatch/UDP/sweeper）归它；
        // driver 退出时自己 drain，handler close 也级联 drain（owner 两份克隆，无环）。
        let flow_scope = xray_frame::scope::ComponentScope::new(format!("tun-flows:{}", self.tag));
        let driver_flow_scope = flow_scope.clone();
        // 会话 policy 层级（Go `handler.go:171 ForLevel(config.UserLevel)`）：
        // TUN 会话按配置的 userLevel 取 per-level policy（buffer/connIdle）。
        let user_level = cfg.user_level;
        let idle_timeout = cfg.idle_timeout;
        let flow_admission = Arc::clone(&self.flow_admission);
        if scope
            .spawn(async move {
                tun_driver_loop(
                    dev,
                    netstack,
                    dispatch,
                    driver_flow_scope,
                    user_level,
                    idle_timeout,
                    flow_admission,
                )
                .await;
            })
            .is_err()
        {
            // 拒发只发生在停机窗口（新建 scope 不可达）；仍按启动失败处理，禁静默。
            let _ = flow_scope.drain(LIFECYCLE_DRAIN_TIMEOUT).await;
            let _ = scope.drain(LIFECYCLE_DRAIN_TIMEOUT).await;
            self.fail_start(Some(&device));
            return Err(InboundError::ListenError("tun: managed scope closed".into()));
        }

        // Windows：路由/接口变化通知的消费任务（票 67q6o，Go tun_windows.go:344-359）。
        // 回调线程只投递事件（sysroute::notify），重选出口网卡与重跑守卫在本任务里做
        // ——枚举接口与写卡是阻塞 IO，放回调线程会卡住系统通知队列。空闲期不花任何
        // 成本（只等通道），任务随 `close` 反注册（投递端释放 ⇒ recv None）自然结束。
        #[cfg(target_os = "windows")]
        let watch_parts = self
            .outbound_watch
            .lock()
            .as_mut()
            .and_then(sysroute::notify::OutboundWatch::task_parts);
        #[cfg(target_os = "windows")]
        if let Some((mut events, guard, tun_index, mode, lease)) = watch_parts {
            if scope
                .spawn(async move {
                    while let Some(kind) = events.recv().await {
                        sysroute::notify::apply(kind, tun_index, &mode, &guard, &lease);
                    }
                })
                .is_err()
            {
                let _ = flow_scope.drain(LIFECYCLE_DRAIN_TIMEOUT).await;
                let _ = scope.drain(LIFECYCLE_DRAIN_TIMEOUT).await;
                self.fail_start(Some(&device));
                return Err(InboundError::ListenError("tun: managed scope closed".into()));
            }
        }

        *self.flow_scope.lock() = Some(flow_scope);
        *self.scope.lock() = Some(scope);
        crate::TUN_LOG.info(format!("tun inbound started tag={}", self.tag));
        Ok(())
    }

    /// 关闭 TUN 设备 + 停止驱动 task。
    async fn close(&self) -> std::result::Result<(), InboundError> {
        self.started.store(false, Ordering::SeqCst);
        // Windows 运行期维护先停（Go Close 的 `cbr/cbi.Unregister()` → `guard.restore()`，
        // tun_windows.go:376-381）：反注册 ⇒ 不再有新通知，守卫恢复 ⇒ 关掉的 weak host
        // send 开回来（否则用户的热点/共享永久失效）；投递端随之释放，消费任务自行退出
        // （下方 drain 等它净）。**必须在 `set_outbound_iface(None)` 之前**：否则在途通知
        // 会把绑定又写回去，停机后残留错绑。
        #[cfg(target_os = "windows")]
        if let Some(watch) = self.outbound_watch.lock().take() {
            watch.stop();
        }
        // 托管口收口（drain 三段：关闸 → abort 在途 → 等净）：
        // 1) 先排空 driver 代内子账本（TCP 中继/dispatch、UDP 会话/写回、sweeper）——
        //    先关其闸停参与，再 abort+等净；
        // 2) 再排空外层账本（driver + Windows watch 消费任务）；
        // 3) 最后清 netstack 残留 TCP socket（被 abort 的 relay 没走到 finish()）。
        let mut close_incomplete = 0usize;
        let flow_scope = self.flow_scope.lock().take();
        if let Some(flow_scope) = flow_scope {
            let report = flow_scope.drain(LIFECYCLE_DRAIN_TIMEOUT).await;
            close_incomplete += report.timed_out + report.still_running;
        }
        let scope = self.scope.lock().take();
        if let Some(scope) = scope {
            let report = scope.drain(LIFECYCLE_DRAIN_TIMEOUT).await;
            close_incomplete += report.timed_out + report.still_running;
        }
        // 在途未确认归零时不拆 socket（任务可能仍在用 handle）；退回 incomplete 上报。
        if close_incomplete == 0 {
            self.netstack.lock().await.abort_all_tcp();
        }
        // GH #185：先排空 DNS skip 刷新任务，再回滚 DNS / 清 skip 集合（锁外 await）。
        #[cfg(target_os = "windows")]
        let dns_skip_refresh = self.dns_skip_refresh.lock().take();
        #[cfg(target_os = "windows")]
        if let Some(refresh) = dns_skip_refresh {
            refresh.drain().await;
        }
        // 回滚 A3/A4 系统变更（对齐 Go Close：unsetSystemDNS → unsetSystemRoutes → 设备下线）。
        if let Some(applied) = self.applied_sysroute.lock().take() {
            sysroute::revert(&applied, &self.system_owner());
        }
        // GH #187：关闭路径再试一次失败过的 DNS 清理。
        if let Err(e) = sysroute::retry_dirty_dns() {
            crate::TUN_LOG.error(format!("[tun] dirty DNS cleanup retry failed: {e}"));
        }
        // 适配器地址（Go Close 的 `FlushIPAddresses`，两族）：适配器在进程退出后仍在，
        // 地址不清就会跨配置叠加。必须在设备关闭之前（适配器还活着才能删）。
        #[cfg(target_os = "windows")]
        sysroute::flush_adapter_addresses(&self.options);
        // 撤销本 handler 自己的出站绑定租约（GH #713）：只清本租约世代的绑定，
        // 不碰同实例新一代或另一 Instance 的绑定。
        if let Some(lease) = self.outbound_iface_lease.lock().take() {
            lease.revoke();
        }
        // WFP 泄漏过滤器：drop 即关 engine → 动态会话的过滤器随之删除
        // （Go `closeWFPEngine(t.wfp)`，tun_windows.go:350-352）。顺序对齐 Go：
        // flush 路由 → 关 WFP engine → 设备下线。
        #[cfg(target_os = "windows")]
        drop(self.leak_filter.lock().take());
        #[cfg(target_os = "windows")]
        if let Some(lease) = self.resolve_on_own.lock().take() {
            lease.revoke();
        }
        if let Some(dev) = self.device.lock().take() {
            let _ = dev.close();
        }
        // Go Close 尾部（tun_windows.go:402-404）：配了 dns 或系统路由才清缓存，返回值
        // 直接丢弃——停机路径上「清不掉」只影响旧解析残留，不值得一条 error。
        #[cfg(target_os = "windows")]
        if !self.options.dns.is_empty() || !self.options.auto_system_routing_table.is_empty() {
            if let Err(e) = sysroute::flush_dns_cache() {
                crate::TUN_LOG.debug(format!("[tun] unable to flush DNS cache: {e}"));
            }
        }
        if close_incomplete > 0 {
            crate::TUN_LOG.error(format!(
                "[tun] close incomplete: {close_incomplete} task(s) unfinished at deadline tag={}",
                self.tag
            ));
            return Err(InboundError::Closed(format!(
                "tun close incomplete: {close_incomplete} task(s) unfinished at deadline"
            )));
        }
        crate::TUN_LOG.info(format!("tun inbound closed tag={}", self.tag));
        Ok(())
    }

    fn port(&self) -> u16 {
        0
    }
}

/// UDP session 空闲淘汰的扫描间隔上下界。阈值本身取配置 `idleTimeout`
/// （[`StackOptions::idle_timeout`]）；扫描间隔取其一半并夹在 [100ms, 30s]，
/// 使小阈值不被固定 30s 扫描拖到成倍超时、大阈值也不空转（GH #177）。
const UDP_SESSION_SWEEP_MIN: Duration = Duration::from_millis(100);
const UDP_SESSION_SWEEP_MAX: Duration = Duration::from_secs(30);

/// 由空闲阈值推导扫描间隔（阈值为 0 时按最小间隔扫，条目下一轮即到期）。
fn sweep_interval(idle: Duration) -> Duration {
    (idle / 2).clamp(UDP_SESSION_SWEEP_MIN, UDP_SESSION_SWEEP_MAX)
}

/// 会话 cmd/reply channel 硬顶（票 euv9：原 unbounded 在会话死亡到 sweep 之间
/// 入队无上界，恶意/异常流量下内存无上界）。
///
/// cap 推导：阈值可配，按 60s 量级滞留给 2× 余量——单会话正常包率量级为
/// DNS/QUIC ≤ 10pps，取 2× 余量 ~17pps → 60s×17 ≈ 1020 → cap 1024。
/// 正常流量到不了顶；触顶即丢包（UDP 语义允许）。内存上界 ≈ 1024×(1500B
/// MTU + dest/帧头 ~100B) ≈ 1.6MB/channel，双 channel ~3.3MB/会话——对比
/// unbounded 的"无上界"为质变，且 owner task 正常消费速率远高于此。
const UDP_SESSION_QUEUE_CAP: usize = 1024;

/// cmd 队列满丢包计数（进程级累计，票 euv9：运维观测 + 单测断言）。
static UDP_CMD_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// reply 队列满丢包计数（进程级累计，票 euv9）。
static UDP_REPLY_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// 目的组播/广播包被丢弃计数（进程级累计，票 ijn7①：观测组播流量规模）。
static UDP_MULTICAST_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// 处于 relay 失败冷却中的目的地址被丢弃计数（进程级累计，票 ijn7②）。
static UDP_COOLDOWN_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// 入站地址过滤丢弃计数（进程级累计，GH #148：组播/回环源、回环/未指定目的、
/// 4-in-6）。
static INGRESS_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// full-cone 会话触顶被拒计数（进程级累计，GH #175：可观测容量闸）。
static UDP_SESSION_LIMIT_REJECTED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// TUN 写回失败丢弃计数（进程级累计，GH #154：写回失败不再静默）。
static TX_WRITEBACK_FAILED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// TUN 写回连续整轮失败阈值（GH #154）：连续达此轮数判定设备不可写，driver 退出按失败收尾。
const TX_WRITEBACK_FAILURE_LIMIT: u32 = 20;

/// 单轮 TUN TX 写回结果（GH #154）：sent/failed 均为包数；失败批次不重放已发条目。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TxWritebackOutcome {
    sent: usize,
    failed: usize,
}

/// 累计写回连续整轮失败，达阈值返回 true（设备不可写 → 调用方退出 driver）。
/// 部分成功（sent>0 && failed>0）说明设备仍可写，清零连续失败计数。
fn record_tx_writeback(consecutive_failed_rounds: &mut u32, outcome: TxWritebackOutcome) -> bool {
    if outcome.failed == 0 {
        if outcome.sent > 0 {
            *consecutive_failed_rounds = 0;
        }
        return false;
    }
    if outcome.sent == 0 {
        *consecutive_failed_rounds = consecutive_failed_rounds.saturating_add(1);
    } else {
        *consecutive_failed_rounds = 0;
    }
    *consecutive_failed_rounds >= TX_WRITEBACK_FAILURE_LIMIT
}

/// full-cone UDP 会话表硬顶（GH #175）。
///
/// 改前无任何条目数上限：持续低速率发包的源端点永不过期（每次命中刷新活跃
/// 时间戳），map 与每会话 2 个托管任务可无界增长。512 与 [`MAX_TCP_LISTENS`]
/// 同档；触顶丢新流 + 计数（不改逐活跃会话——不作静默逐出）。
/// 判定与插入同持一把 `sessions` 锁（[`admit_udp_packet`]），首包并发竞态下
/// 也不会超限。
const MAX_UDP_SESSIONS: usize = 512;

/// dispatcher EOF 后等待 smoltcp 发送队列排空的上限 2000ms（GH #138）。
///
/// 零/小接收窗对端有界等待，不永久占 socket；到点剩余字节丢弃并 WARN。
const TCP_DRAIN_MS: u64 = 2_000;

/// driver 退出 / close 时排空代内子账本（全 abortable 任务）的上限（GH #136）。
const LIFECYCLE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// relay 失败后的**目的地址级**冷却表：键 = 目的 IP，值 = 冷却截止 wall-clock 纳秒。
///
/// 票 ijn7②：relay 失败（出站写失败 / 收包失败）后，同一目的地址在冷却窗内
/// 不再新建会话与 dispatch——否则失败目的会被立刻重建（实测 Windows 上
/// WSAENOBUFS 场景 ~50ms 一轮、1 分钟刷 1.2MB access log）。
///
/// Go 侧对照：`proxy/tun/udp_fullcone.go` 的 conn 按 src 分桶、失败即
/// `connectionFinished` 删除（:74-81，注释「Close runs twice per flow; a newer
/// conn may already own this src」）；Go 不会陷入重建循环，因为组播/广播
/// 根本没被 OS 路由进 TUN（Rust 侧会收到，见 ijn7①），且 Go 的出站侧给组播
/// 目标设了 `IP_MULTICAST_IF`（`transport/internet/sockopt_windows.go:51-56`）
/// 使其发送成功而不报错。
type FailedDsts = Arc<ParkMutex<HashMap<std::net::IpAddr, i64>>>;

/// relay 失败冷却时长。
///
/// 取 5s：足够把「同一失败目的被立刻重建」的忙循环打断（实测重建周期
/// ~50ms），又不至于让正常业务在失败后长时间不可用。
const UDP_RELAY_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);

/// 目的地址是否处于 relay 失败冷却中（命中则不新建会话）。
///
/// 冷却到期（`now >= until`）的条目顺手清掉——表按失败目的增长，
/// 不清理会无界。
fn in_failure_cooldown(failed: &FailedDsts, dst_ip: std::net::IpAddr, now: i64) -> bool {
    let mut map = failed.lock();
    match map.get(&dst_ip) {
        Some(&until) if now < until => true,
        Some(_) => {
            map.remove(&dst_ip);
            false
        },
        None => false,
    }
}

/// 记录一次 relay 失败 → 该目的地址进入冷却窗。
fn note_relay_failure(failed: &FailedDsts, dst_ip: std::net::IpAddr) {
    let until = now_nanos() + i64::try_from(UDP_RELAY_FAILURE_COOLDOWN.as_nanos()).unwrap_or(0);
    failed.lock().insert(dst_ip, until);
}

/// UDP 包被拦在 relay 之外的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpDropReason {
    /// 目的组播/广播（票 ijn7①）。
    MulticastOrBroadcast,
    /// 目的地址处于 relay 失败冷却窗（票 ijn7②）。
    FailureCooldown,
}

/// UDP 包是否放行进 relay；不放行时给出原因并计数。
///
/// 票 ijn7 的两处拦截点（唯一入口，`handle_udp_packet` 调用）：
/// - ① 目的组播/广播：SSDP `239.255.255.250:1900`、mDNS `[ff02::1:3]:5355` 等不是可代理流量，进
///   relay 只会让 freedom 在 Windows 上以 WSAENOBUFS(10055) 失败。
/// - ② 失败目的冷却：relay 刚失败过的目的地址在冷却窗内不再新建会话， 避免「失败 →
///   立刻重建」的忙循环（实测 ~50ms 一轮、1 分钟 1.2MB 日志）。
fn udp_relay_gate(meta: &UdpPacketMeta, failed: &FailedDsts) -> Option<UdpDropReason> {
    if crate::netstack::is_multicast_or_broadcast_dst(&meta.dst.addr) {
        UDP_MULTICAST_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
        return Some(UdpDropReason::MulticastOrBroadcast);
    }
    let dst_ip = match meta.dst.addr {
        smoltcp::wire::IpAddress::Ipv4(v4) => {
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(v4.octets()))
        },
        smoltcp::wire::IpAddress::Ipv6(v6) => {
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6.octets()))
        },
    };
    if in_failure_cooldown(failed, dst_ip, now_nanos()) {
        UDP_COOLDOWN_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
        return Some(UdpDropReason::FailureCooldown);
    }
    None
}

/// xray 目的地址 → `IpAddr`（域名无 IP：返回 `None`——冷却表按 IP 记账）。
fn destination_ip(dest: &Destination) -> Option<std::net::IpAddr> {
    match dest.address() {
        Address::IPv4(v4) => Some(std::net::IpAddr::V4(*v4)),
        Address::IPv6(v6) => Some(std::net::IpAddr::V6(*v6)),
        Address::Domain(_) => None,
    }
}

/// 会话自摘：只摘**本会话自己的** map 条目。
///
/// 语义 = Go `udp_fullcone.go:connectionFinished`（:74-81）：连接结束时把它从
/// `udpConns` 摘掉（注释「a newer conn may already own this src」——故只摘自己的，
/// 不误删同 src 的新会话）。会话终结的**所有**出口都走这里（relay 失败 / 上游
/// EOF / 写回端退出）——漏摘 = 条目留在表里而 owner task 已退出，同源的包一直
/// 投进死 channel，直到 sweeper 按 idle 到期才恢复（GH #132）。
///
/// 用 `Weak`：owner task 不得因持有强引用而让 map 条目的 cmd_tx 提前存活
/// （否则 sweep 摘除条目后 owner task 收不到 channel 关闭 → 会话泄漏）。
fn detach_session(sessions: &UdpSessions, entry: &std::sync::Weak<UdpSessionEntry>) {
    let Some(entry) = entry.upgrade() else { return };
    let mut map = sessions.lock();
    if let Some(current) = map.get(&entry.src) {
        if Arc::ptr_eq(current, &entry) {
            map.remove(&entry.src);
        }
    }
}

/// relay 失败后的收尾：**失败的那个目的**进入冷却窗 + 会话自摘。
///
/// 冷却记的是**本次失败的目的**（GH #153）：会话创建时的首个目的与失败无关，
/// 拿它记账会把同源其它目的一起冷却（A 成功、B 失败 ⇒ A 被误冷却 5s）。
/// `dst` 为 `None`（会话还没发过包 / 目的为域名）= 只摘会话、不记冷却。
///
/// 摘除后同一 src 的下一个包会重建会话——但失败目的已在冷却窗内，
/// `handle_udp_packet` 会直接丢弃，不再进入 relay（票 ijn7② 的防忙重建）。
fn on_relay_failure(
    failed: &FailedDsts,
    sessions: &UdpSessions,
    entry: &std::sync::Weak<UdpSessionEntry>,
    dst: Option<std::net::IpAddr>,
) {
    if let Some(dst_ip) = dst {
        note_relay_failure(failed, dst_ip);
    }
    detach_session(sessions, entry);
}

/// per-source UDP session 存储（full-cone NAT，key = IP+UDP 源端点）。
///
/// 对应 Go `proxy/tun/udp_fullcone.go:31` 的 `udpConns map[net.Destination]*udpConn`：
/// 按 source 分桶实现 cone NAT，每个 remote src 一个 dispatch link。
type UdpSessions = Arc<ParkMutex<HashMap<IpEndpoint, Arc<UdpSessionEntry>>>>;
/// 单个 remote src 的 UDP 会话句柄（票 8gr6）。
///
/// 对应 Go `proxy/tun/udp_fullcone.go` 的 `*udpConn`：每条会话一个 owner task
/// 独占 [`UdpDispatchSession`]（收发无互斥——reader 不再持锁跨 recv），map 里
/// 只留非阻塞入队句柄。sweep 淘汰 = 从 map 移除 entry → cmd_tx 随 Arc 释放
/// 而 drop → owner task 收到 channel 关闭自动退出 → session drop → dispatch
/// duplex EOF，outbound 侧随之回收（Go `CancelAfterInactivity` 语义）。
///
/// p14e：`last_used_nanos` 由 handle_udp_packet 每次成功入队后更新；sweep
/// 任务按配置 `idleTimeout` 的半周期扫描（GH #177）。
struct UdpSessionEntry {
    /// 客户端包入队口（非阻塞；owner task 顺序消费转发 outbound）。
    /// 票 euv9：bounded——满时由 [`try_enqueue_cmd`] 丢包计数，内存有硬顶。
    cmd_tx: mpsc::Sender<SessionCmd>,
    /// 本会话的源端点（= map 的键）——失败收尾时据此定位并摘除自己的条目。
    src: IpEndpoint,
    /// 最近一次命中的 wall-clock 纳秒（std::time::SystemTime 测得）。
    /// 读写都在 `sessions` 锁内（GH #129：与清扫/摘除串行化，见
    /// [`admit_udp_packet`]）；sweep 对比 `now - last_used > idleTimeout` 决定淘汰。
    last_used_nanos: AtomicI64,
}

/// owner task 的输入命令。
enum SessionCmd {
    /// 转发一个客户端数据报到 outbound。
    Send { dest: Destination, payload: Bytes },
}

/// 票 euv9：非阻塞入队客户端包的三种结果。
enum CmdEnqueue {
    /// 会话接受本包（空闲计时仅在接受后刷新，GH #177）。
    Enqueued,
    /// 队列满已丢包（[`UDP_CMD_DROPPED_TOTAL`] 已递增）——会话还活着，包丢掉即止。
    Dropped,
    /// channel 关闭 = owner task 已退出，本条会话句柄作废（GH #132）——
    /// 与「满」必须区分：满不该重建，关必须重建。
    Closed,
}

/// 票 euv9：非阻塞入队客户端包。队列满 → 丢包 + [`UDP_CMD_DROPPED_TOTAL`]
/// 递增 + debug 日志（防日志洪水）。
fn try_enqueue_cmd(tx: &mpsc::Sender<SessionCmd>, cmd: SessionCmd) -> CmdEnqueue {
    match tx.try_send(cmd) {
        Ok(()) => CmdEnqueue::Enqueued,
        Err(mpsc::error::TrySendError::Full(_)) => {
            UDP_CMD_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
            crate::TUN_LOG.debug("tun udp: cmd queue full, packet dropped");
            CmdEnqueue::Dropped
        },
        Err(mpsc::error::TrySendError::Closed(_)) => CmdEnqueue::Closed,
    }
}

/// [`try_enqueue_cmd`] 对应的 reply 侧入队结果。
enum ReplyEnqueue {
    Enqueued,
    /// 队列满已丢包（[`UDP_REPLY_DROPPED_TOTAL`] 已递增）。
    Dropped,
    /// 写回端已退出（device 失败）。
    Closed,
}

/// 票 euv9：非阻塞入队回包。队列满 → 丢包 + 计数 + debug 日志；关闭由
/// 调用方（[`run_udp_session`]）终结会话，与原 `is_err() → return` 行为一致。
fn try_enqueue_reply(tx: &mpsc::Sender<Vec<u8>>, reply: Vec<u8>) -> ReplyEnqueue {
    match tx.try_send(reply) {
        Ok(()) => ReplyEnqueue::Enqueued,
        Err(mpsc::error::TrySendError::Full(_)) => {
            UDP_REPLY_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
            crate::TUN_LOG.debug("tun udp: reply queue full, packet dropped");
            ReplyEnqueue::Dropped
        },
        Err(mpsc::error::TrySendError::Closed(_)) => ReplyEnqueue::Closed,
    }
}

async fn tun_driver_loop(
    device: Arc<TunDevice>,
    netstack: Arc<AsyncMutex<TunNetStack>>,
    dispatch: Arc<dyn DispatchHandler>,
    // GH #136：代内任务子账本 owner（driver 退出时 drain 它；子任务只持 downgrade 弱引用）。
    flow_scope: xray_frame::scope::ComponentScope,
    // 会话 policy 层级（Go `handler.go:171 ForLevel(config.UserLevel)`）。
    user_level: u32,
    // 配置空闲阈值（GH #177）：UDP full-cone 会话淘汰 + TCP 中继空闲关闭。
    idle_timeout: Duration,
    // per-handler flow 准入 hook（Go 0176bef6 `Handler.flowAdmission`）。
    flow_admission: Arc<HotSlot<Option<FlowAdmission>>>,
) {
    let scope = flow_scope.downgrade();
    let mut timer = interval(POLL_INTERVAL);
    // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // 读侧批量缓冲（票 ukh8）：Linux 一次 syscall 出一批，其他平台单包。
    let mut rx = RxPackets::new(&device);
    // GH #130：每 Instance/driver 代一份有界分片重组器（UDP dispatch 之前）。
    let mut fragments = crate::fragments::FragmentReassembler::new();
    // fc9sa：TX 入队事件唤醒（smoltcp 发包即 drain_tx + 写回 TUN），不再只搭
    // 100ms POLL_INTERVAL 的车；定时器分支保留协议定时/清扫兜底。
    let tx_wake = netstack.lock().await.tx_wake();

    // UDP 走 IP+UDP 头解析路径；TCP 走 SYN 惰性注册路径（票 ipb5，见主循环），
    // 均不预先创建 smoltcp socket。
    let udp_sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
    // 票 ijn7②：relay 失败的目的地址冷却表（防失败目的被立刻重建）。
    // 先建后交出引用：清扫任务每轮顺带清冷却表（GH #176）。
    let failed_dsts: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
    spawn_udp_session_sweeper(
        Arc::clone(&udp_sessions),
        Arc::clone(&failed_dsts),
        &scope,
        idle_timeout,
    );

    crate::TUN_LOG.debug("tun driver main loop started");

    // 连续读错误计数（票 yq6gv e）：成功后清零；触顶即退出循环（见 RECV_ERROR_LIMIT）。
    let mut consecutive_read_errors = 0u32;
    // GH #154：连续整轮 TX 写回失败计数；触顶（设备不可写）退出 driver。
    let mut tx_failure_rounds = 0u32;

    loop {
        tokio::select! {
            // 从 TUN 设备读取 IP 包（Linux：一次 syscall 读一批 GRO 拆分段）
            result = rx.recv(&device) => {
                match result {
                    Ok(count) => {
                        consecutive_read_errors = 0;
                        // 票 fnlv：UDP 无锁预分流（bypass 语义不变），TCP 包收切片
                        // 进单次临界区——批量读的 syscall 摊销不再被逐包锁拆碎。
                        // 票 6dfy：owned 物化（alloc+memcpy）在临界区外完成，
                        // 锁内 ingest 只做 move——smoltcp ingest_rx 要求 owned
                        // Vec，借用视图无法进 rx queue。
                        let mut tcp_pkts: Vec<Vec<u8>> = Vec::new();
                        let mut icmp_replies: Vec<Vec<u8>> = Vec::new();
                        for i in 0..count {
                            let pkt = rx.packet(i);
                            // GH #148：入站地址过滤先于协议分发（Go `stack.input`
                            // 同位）——被拒包一律不进 smoltcp，否则会为回环 /
                            // 4-in-6 / 组播源回 ICMP unreachable 或 SYN-ACK。
                            if packet_ingress_reject_reason(pkt).is_some() {
                                INGRESS_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            // GH #130：IP 分片先经有界重组器；完整数据报走同一分发，
                            // 未完成/畸形/超预算丢弃（分片不直接进 UDP/TCP 解析）。
                            let reassembled;
                            let pkt: &[u8] =
                                match fragments.push(pkt, xray_frame::compat::clock().now_instant())
                                {
                                    crate::fragments::FragmentIngress::NotFragmented => pkt,
                                    crate::fragments::FragmentIngress::Pending
                                    | crate::fragments::FragmentIngress::Dropped => continue,
                                    crate::fragments::FragmentIngress::Complete(buf) => {
                                        reassembled = buf;
                                        &reassembled
                                    },
                                };
                            // 先尝试按 UDP 解析：能解出 4 元组就 bypass smoltcp，
                            // 避免 smoltcp 对未 bind 端口发 ICMP port unreachable。
                            // ponytail: 直接判字节，省一次 smoltcp poll 锁。
                            if let Some((meta, payload)) = parse_udp_packet(pkt) {
                                handle_udp_packet(
                                    &udp_sessions,
                                    &failed_dsts,
                                    meta,
                                    payload,
                                    Arc::clone(&dispatch),
                                    Arc::clone(&device),
                                    &scope,
                                    user_level,
                                    Some(flow_admission.as_ref()),
                                );
                            } else if let Some(reply) = crate::netstack::build_icmp_echo_reply(pkt)
                            {
                                // GH #149：echo request IP 层直回（任意 identifier /
                                // 双栈），不进 smoltcp ICMP socket（Ident(0) 绑定
                                // 只收 ident=0，普通 ping 全被丢）。
                                icmp_replies.push(reply);
                            } else {
                                tcp_pkts.push(pkt.to_vec());
                            }
                        }
                        // echo reply 写回与 TCP 批处理解耦：先回 ping（诊断面低延迟），
                        // 失败由 write_tx_back 计数告警（GH #154）。
                        if !icmp_replies.is_empty() {
                            let outcome = write_tx_back(&device, icmp_replies).await;
                            if record_tx_writeback(&mut tx_failure_rounds, outcome) {
                                crate::TUN_LOG.error(format!(
                                    "tun tx: writeback failed {TX_WRITEBACK_FAILURE_LIMIT} \
                                     consecutive rounds; device unusable, driver exits"
                                ));
                                break;
                            }
                        }

                        // 唯一临界区：整批 TCP ingest + 批尾一次 poll/accept/drain。
                        // drive_stack_batch 是同步 fn——锁内无 await 由编译器保证。
                        let (accepted, tx_pkts) = {
                            let mut stack = netstack.lock().await;
                            drive_stack_batch(&mut stack, tcp_pkts)
                        };

                        // 锁外：accept 建桥（tokio::spawn 不再发生在临界区内）+
                        // 批聚合单次写回 TUN。
                        dispatch_accepted(
                            &netstack,
                            accepted,
                            &dispatch,
                            &scope,
                            user_level,
                            idle_timeout,
                            Some(flow_admission.as_ref()),
                        )
                        .await;
                        let outcome = write_tx_back(&device, tx_pkts).await;
                        if record_tx_writeback(&mut tx_failure_rounds, outcome) {
                            crate::TUN_LOG.error(format!(
                                "tun tx: writeback failed {TX_WRITEBACK_FAILURE_LIMIT} \
                                 consecutive rounds; device unusable, driver exits"
                            ));
                            break;
                        }
                    }
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::UnexpectedEof {
                            // 设备已关闭：再读只会空转，退出驱动循环（票 yq6gv e）。
                            crate::TUN_LOG
                                .warn(format!("tun device closed, driver loop stops error={e}"));
                            break;
                        }
                        consecutive_read_errors += 1;
                        crate::TUN_LOG.error(format!(
                            "tun recv error consecutive={consecutive_read_errors} error={e}"
                        ));
                        if consecutive_read_errors >= RECV_ERROR_LIMIT {
                            crate::TUN_LOG.error(format!(
                                "tun recv failed {RECV_ERROR_LIMIT} times in a row; device \
                                 unusable, driver loop stops"
                            ));
                            break;
                        }
                        tokio::time::sleep(RECV_ERROR_BACKOFF).await;
                    }
                }
            }
            // 每 100ms 触发：poll + drain_tx（票 fnlv：spawn 移出临界区）
            _ = timer.tick() => {
                // GH #130：过期分片集按注入时钟清扫（每 100ms，至多 64 集）。
                fragments.expire(xray_frame::compat::clock().now_instant());
                let (accepted, tx_pkts) = {
                    let mut stack = netstack.lock().await;
                    poll_stack_and_drain(&mut stack)
                };
                dispatch_accepted(
                    &netstack,
                    accepted,
                    &dispatch,
                    &scope,
                    user_level,
                    idle_timeout,
                    Some(flow_admission.as_ref()),
                )
                .await;
                let outcome = write_tx_back(&device, tx_pkts).await;
                if record_tx_writeback(&mut tx_failure_rounds, outcome) {
                    crate::TUN_LOG.error(format!(
                        "tun tx: writeback failed {TX_WRITEBACK_FAILURE_LIMIT} consecutive \
                         rounds; device unusable, driver exits"
                    ));
                    break;
                }
            }
            // fc9sa：smoltcp 一入队就有包待发 → 立刻取走写回 TUN；中继在读侧
            // poll 产生的 ACK/窗口更新不再等下一个 100ms tick。
            _ = tx_wake.notified() => {
                let tx_pkts = {
                    let mut stack = netstack.lock().await;
                    stack.drain_tx()
                };
                if !tx_pkts.is_empty() {
                    let outcome = write_tx_back(&device, tx_pkts).await;
                    if record_tx_writeback(&mut tx_failure_rounds, outcome) {
                        crate::TUN_LOG.error(format!(
                            "tun tx: writeback failed {TX_WRITEBACK_FAILURE_LIMIT} consecutive \
                             rounds; device unusable, driver exits"
                        ));
                        break;
                    }
                }
            }
        }
    }

    // GH #136：driver 退出 = 组件代终止（不只是主循环 break）。先关子账本闸停派生，
    // 再 abort+等净全部 TCP 中继/dispatch、UDP 会话/写回与 sweeper，最后清网栈残留
    // TCP socket——relay 被 abort 走不到 finish()，不清会留 128KiB/连接的收发缓冲。
    let fstats = fragments.stats();
    if fstats.completed
        + fstats.dropped_malformed
        + fstats.dropped_overlap
        + fstats.dropped_budget
        + fstats.dropped_expired
        > 0
    {
        crate::TUN_LOG.debug(format!(
            "tun driver exit: fragments completed={} malformed={} overlap={} budget={} expired={}",
            fstats.completed,
            fstats.dropped_malformed,
            fstats.dropped_overlap,
            fstats.dropped_budget,
            fstats.dropped_expired
        ));
    }
    let report = flow_scope.drain(LIFECYCLE_DRAIN_TIMEOUT).await;
    if report.drain_interrupted || report.timed_out > 0 || report.still_running > 0 {
        // 任务未确认停止时不得拆其 socket（可能仍在用 handle），只诚实上报。
        crate::TUN_LOG.error(format!(
            "tun driver exit: child cleanup incomplete interrupted={} timed_out={} \
             still_running={}; skipping socket reap",
            report.drain_interrupted, report.timed_out, report.still_running
        ));
    } else {
        netstack.lock().await.abort_all_tcp();
        crate::TUN_LOG
            .debug("tun driver main loop exited; child flows cancelled and sockets reaped");
    }
}

/// TUN 读侧缓冲与批量读取（票 ukh8 平台收敛点）。
///
/// Linux：设备以 offload/vnet_hdr 创建——一次 syscall 读出内核 GRO 聚合
/// 大包并拆成 ≤MTU 的段（64KiB 聚合 ≈ 44 个 1500MTU 包，缓冲按
/// IDEAL_BATCH_SIZE 预留）；vnet_hdr 协商失败时 tun-rs 内部退化为单包读。
/// 其他平台：单包 recv，行为与改动前一致。
struct RxPackets {
    #[cfg(target_os = "linux")]
    original: Box<[u8]>,
    #[cfg(target_os = "linux")]
    bufs: Vec<Vec<u8>>,
    #[cfg(target_os = "linux")]
    sizes: Vec<usize>,
    #[cfg(not(target_os = "linux"))]
    buf: Vec<u8>,
    #[cfg(not(target_os = "linux"))]
    len: usize,
}

impl RxPackets {
    fn new(device: &TunDevice) -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                original: vec![0u8; tun_rs::VIRTIO_NET_HDR_LEN + 65535].into_boxed_slice(),
                bufs: vec![vec![0u8; device.mtu() as usize]; tun_rs::IDEAL_BATCH_SIZE],
                sizes: vec![0; tun_rs::IDEAL_BATCH_SIZE],
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = device;
            Self { buf: vec![0u8; TUN_RECV_BUF_SIZE], len: 0 }
        }
    }

    /// 读一批包，返回包数（非 Linux 恒 1）。
    ///
    /// 非 Linux 设备读回 0 字节 = 设备已关闭（[`TunDevice::recv`] 语义），转成
    /// `UnexpectedEof` 上报——旧实现把它当「这批 0 个包」继续下一轮，关闭的设备
    /// 立刻再返回 0 ⇒ 空转热旋（票 yq6gv e）。
    async fn recv(&mut self, device: &TunDevice) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            device.recv_batch(&mut self.original, &mut self.bufs, &mut self.sizes).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let n = device.recv(&mut self.buf).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "tun device closed (recv returned 0)",
                ));
            }
            self.len = n;
            Ok(1)
        }
    }

    /// 第 i 个包（i < 上次 recv 返回值）。
    fn packet(&self, i: usize) -> &[u8] {
        #[cfg(target_os = "linux")]
        {
            &self.bufs[i][..self.sizes[i]]
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = i;
            &self.buf[..self.len]
        }
    }
}

/// tx 队列写回 TUN（票 ukh8 平台收敛点）：Linux 走 GRO 批量写（同流
/// TCP/UDP 小包合并后减少 write syscall 次数），其他平台逐包写。
///
/// GH #154：写回失败不再静默——TCP 可由内核重传兜底，UDP 无重传，操作员
/// 必须有可观测信号。每轮聚合一条 WARN + [`TX_WRITEBACK_FAILED_TOTAL`]
/// 计数（防持续设备故障把日志刷成洪水；计数仍在逐包累加）。结果交回 driver
/// 按 [`record_tx_writeback`] 累计，连续整轮失败即判定设备不可写并退出。
async fn write_tx_back(device: &TunDevice, tx_pkts: Vec<Vec<u8>>) -> TxWritebackOutcome {
    if tx_pkts.is_empty() {
        return TxWritebackOutcome::default();
    }
    let total = tx_pkts.len();
    #[cfg(target_os = "linux")]
    {
        match device.send_batch(tx_pkts).await {
            Ok(_) => TxWritebackOutcome { sent: total, failed: 0 },
            Err(e) => {
                TX_WRITEBACK_FAILED_TOTAL.fetch_add(total as u64, Ordering::Relaxed);
                crate::TUN_LOG.warn(format!(
                    "tun tx: batch writeback failed {total} packets dropped error={e}"
                ));
                // 部分成功不可识别：不重放整批（避免重复已写包），剩余按失败记账。
                TxWritebackOutcome { sent: 0, failed: total }
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let outcome = write_tx_back_sequential(&tx_pkts, |pkt| device.send(pkt)).await;
        if outcome.failed > 0 {
            TX_WRITEBACK_FAILED_TOTAL.fetch_add(outcome.failed as u64, Ordering::Relaxed);
            crate::TUN_LOG.warn(format!(
                "tun tx: writeback failed {}/{} packets dropped this round",
                outcome.failed, total
            ));
        }
        outcome
    }
}

/// 非 Linux 逐包写回核（GH #154；测试注入 send 以覆盖部分失败不重放）。
#[cfg(any(not(target_os = "linux"), test))]
async fn write_tx_back_sequential<'a, F, Fut>(
    pkts: &'a [Vec<u8>],
    mut send: F,
) -> TxWritebackOutcome
where
    F: FnMut(&'a [u8]) -> Fut,
    Fut: Future<Output = std::io::Result<usize>>,
{
    let mut outcome = TxWritebackOutcome::default();
    for pkt in pkts {
        if send(pkt).await.is_ok() {
            outcome.sent += 1;
        } else {
            outcome.failed += 1;
        }
    }
    outcome
}

/// 单 UDP 数据报 → dispatch（full-cone NAT）。
///
/// 对应 Go `udp_fullcone.go:HandlePacket`：按 src 懒建 `udpConn`，首次
/// 确定 routing，后续包复用同一 session。响应回写由 owner task 持续
/// recv 完成（票 8gr6：channel 化，收发无互斥）。
///
/// 会话定位、入队与活跃时间戳刷新在 [`admit_udp_packet`] 的同一把 map 锁内完成，
/// 与空闲清扫/摘除串行化（GH #129）。
#[allow(clippy::too_many_arguments)] // UDP 会话装配参数集（8gr6/ijn7 + 会话 policy 层级），打包聚合体属内部 API 变更
fn handle_udp_packet(
    sessions: &UdpSessions,
    failed: &FailedDsts,
    meta: UdpPacketMeta,
    payload: &[u8],
    dispatch: Arc<dyn DispatchHandler>,
    device: Arc<TunDevice>,
    scope: &xray_frame::scope::ScopeRef,
    // 会话 policy 层级（Go `handler.go:171 ForLevel(config.UserLevel)`）。
    user_level: u32,
    // per-handler flow 准入 hook：仅在新建 UDP 会话时判定（Go 0176bef6）。
    flow_admission: Option<&HotSlot<Option<FlowAdmission>>>,
) {
    // 票 ijn7：目的组播/广播不进 relay；relay 刚失败过的目的地址在冷却窗内
    // 也不再新建会话（防「失败 → 立刻重建」的忙循环）。判定与计数在
    // [`udp_relay_gate`]（唯一入口，可单测）。
    //
    // 实测（Windows wintun，2026-10-22）：SSDP `239.255.255.250:1900` 与
    // mDNS `[ff02::1:3]:5355` 被 TUN 收下 → 进 relay → freedom UDP 外发在
    // Windows 上以 WSAENOBUFS(10055) 失败 → 会话失败 → 每个新源端口重建 →
    // ~50ms 一轮、1 分钟 1.2MB access log。
    if let Some(reason) = udp_relay_gate(&meta, failed) {
        crate::TUN_LOG.debug(format!(
            "tun udp: packet dropped before relay src={} dst={} reason={:?}",
            meta.src, meta.dst, reason
        ));
        return;
    }

    let UdpPacketMeta { src, dst } = meta;
    let Some(dest) = ip_endpoint_to_udp_destination(&dst) else {
        crate::TUN_LOG.warn(format!("udp: invalid destination, dropping src={src} dst={dst}"));
        return;
    };
    admit_udp_packet(
        sessions,
        src,
        SessionCmd::Send { dest, payload: Bytes::copy_from_slice(payload) },
        flow_admission,
        // 返回值 = 托管口是否真把会话 task 发出去（false 时不发配 map 条目）。
        |entry, cmd_rx| {
            spawn_udp_session_task(
                dispatch,
                cmd_rx,
                device,
                src,
                dst,
                Arc::clone(sessions),
                Arc::clone(failed),
                Arc::downgrade(entry),
                scope.clone(),
                user_level,
            )
        },
    );
}

/// UDP 包准入（GH #129）：**同一把 `sessions` 锁内**完成「定位会话 → 非阻塞
/// 入队 → 刷新活跃时间戳」，与空闲清扫 / relay 失败摘除串行化。
///
/// 改前入队与时间戳刷新在锁外：sweep 能在「克隆出会话」与「入队」之间按旧时间戳
/// 摘除条目，包被已 detach 的旧会话接纳，同源下一个包又建新会话 ⇒ 同一源流被拆到
/// 两条 link，旧会话排空队列即退出，在途响应丢失。Go 用 `RLock` 覆盖「查表 +
/// queue.push」（`proxy/tun/udp_fullcone.go:HandlePacket`），此处等价——`try_send`
/// 非阻塞，锁内无 await。
///
/// 只有会话真正接受本包才刷新时间戳（GH #177：队列满丢包不算活动）。
///
/// `spawn_owner` 返回 `false` = 托管口拒发（scope 已关）：此时**不发配条目**
/// ——表里留一条无人消费的 channel 只会让同源的包全投进黑洞（GH #132）。
fn admit_udp_packet(
    sessions: &UdpSessions,
    src: IpEndpoint,
    cmd: SessionCmd,
    flow_admission: Option<&HotSlot<Option<FlowAdmission>>>,
    spawn_owner: impl FnOnce(&Arc<UdpSessionEntry>, mpsc::Receiver<SessionCmd>) -> bool,
) {
    let mut map = sessions.lock();
    // 懒建 / 重建 session：按 src 找；条目死了（owner task 已退出 ⇒ cmd_tx 关闭）
    // 就摘掉重建（GH #132）。只查存在性不查活死 ⇒ 同源的包一直投进死 channel，
    // 直到 sweeper 按 idle 到期才恢复。
    // p14e：last_used_nanos 初始化为当前 wall-clock，避免刚建的 session
    // 被下一次 sweep 误判为已空闲 60s。
    let entry = match map.get(&src) {
        // 锁内取到的就是 map 里的那一条，无需再比对身份。
        Some(existing) if !existing.cmd_tx.is_closed() => Arc::clone(existing),
        _ => {
            // Go 0176bef6：新 flow 建会话前过 per-handler admission hook（已有活跃
            // 会话走上一分支复用，不受 hook 后续变更影响）。回调在 sessions 锁内
            // 同步判定（纯谓词，无重入/阻塞）；拒绝时不建条目、不发 task、不计派发。
            if let Some(slot) = flow_admission {
                let SessionCmd::Send { dest, .. } = &cmd;
                let source = ip_endpoint_to_net_destination(&src, Network::UDP);
                if !flow_admitted(Some(slot), &source, dest) {
                    crate::TUN_LOG.debug(format!(
                        "tun udp: flow rejected by admission hook src={src} dst={dest}"
                    ));
                    return;
                }
            }
            // GH #175：会话硬顶（fail-visible）。只有真新建（该 src 无活条目）
            // 才受闸；死条目重建不增总量。判定在 map 锁内 ⇒ 并发首包不超限。
            if !map.contains_key(&src) && map.len() >= MAX_UDP_SESSIONS {
                UDP_SESSION_LIMIT_REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed);
                crate::TUN_LOG.debug(format!(
                    "tun udp: session cap reached ({MAX_UDP_SESSIONS}), packet dropped src={src}"
                ));
                return;
            }
            let (cmd_tx, cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
            let entry = Arc::new(UdpSessionEntry {
                cmd_tx,
                src,
                last_used_nanos: AtomicI64::new(now_nanos()),
            });
            // 先 spawn 成功再入表：拒发时不发配死 channel 条目。
            if !spawn_owner(&entry, cmd_rx) {
                map.remove(&src);
                return;
            }
            map.insert(src, Arc::clone(&entry));
            entry
        },
    };
    #[cfg(test)]
    run_udp_admission_hook();
    // 非阻塞入队（票 8gr6）：对端不应答使 recv 挂死时，后续包照常入队送达，
    // 不再与 reader 争锁排队。首包由 owner task 懒建 dispatch link。
    // 只有接纳才算活动（GH #177）。满 = UDP 语义允许丢包即止；关 = owner task
    // 刚退出，本包丢弃，同源的包由上面的 is_closed 探测重建（GH #132）。
    if let CmdEnqueue::Enqueued = try_enqueue_cmd(&entry.cmd_tx, cmd) {
        entry.last_used_nanos.store(now_nanos(), Ordering::Relaxed);
    }
}

/// GH #129 测试注入点（仅 test 构建）：在准入的「会话已定位、尚未入队」时刻
/// 执行，用于证明该点仍在 `sessions` 锁内（改前它位于锁外）。
#[cfg(test)]
static UDP_ADMISSION_HOOK: ParkMutex<Option<Arc<dyn Fn() + Send + Sync>>> = ParkMutex::new(None);

#[cfg(test)]
fn run_udp_admission_hook() {
    let hook = UDP_ADMISSION_HOOK.lock().clone();
    if let Some(hook) = hook {
        hook();
    }
}

/// 当前 wall-clock 纳秒（UNIX_EPOCH 偏移，i64 截断饱和）。用作
/// session 最后活跃时间戳（p14e）与 UDP 冷却窗计时；netstack 的 TCP 惰性监听
/// 老化（票 2e47r）复用同一时钟源。
pub(crate) fn now_nanos() -> i64 {
    xray_frame::compat::clock()
        .now_system()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// p14e：周期性扫描超配置空闲阈值的 UDP session 并从 map 淘汰（票 8gr6 重构：
/// 无 try_lock 探测——owner task 独占 session，map 移除即可回收）；同一轮顺带
/// 清扫 relay 失败冷却表（GH #176）。经 tun 组件托管口 spawn（§3.5.6 ①类），
/// 无关主 driver loop。
fn spawn_udp_session_sweeper(
    sessions: UdpSessions,
    failed: FailedDsts,
    scope: &xray_frame::scope::ScopeRef,
    idle_timeout: Duration,
) {
    // 拒发分流与计数归持有件（闸关 DEBUG / 容量限频 WARN）；站点只消费 Err。
    let _ = scope.spawn(async move {
        let mut tick = interval(sweep_interval(idle_timeout));
        // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // 跳过首 tick（首次运行时所有 entry 都很新）
        tick.tick().await;
        loop {
            tick.tick().await;
            sweep_udp_sessions(&sessions, idle_timeout);
            sweep_failed_dsts(&failed, now_nanos());
        }
    });
}

/// relay 失败冷却表容量上界 = 4096 条（GH #176）：冷却窗内不清理也不设上界 ⇒
/// 表随失败目的无界增长（恶意/异常流量可以刷出无穷多目的地址）。
const UDP_FAILED_DSTS_CAP: usize = 4096;

/// 单轮清扫冷却表：先丢到期条目，超容量时再按到期时间从旧到新丢。
///
/// 表原先只在**同目的再命中**时顺手删一条（[`in_failure_cooldown`]），没有
/// 任何周期清扫点 ⇒ 冷却窗过后条目仍常驻（GH #176）。
fn sweep_failed_dsts(failed: &FailedDsts, now: i64) {
    let mut map = failed.lock();
    map.retain(|_, until| *until > now);
    let excess = map.len().saturating_sub(UDP_FAILED_DSTS_CAP);
    if excess == 0 {
        return;
    }
    // 到期时间越早 = 越老，先丢。
    let mut ordered: Vec<(i64, std::net::IpAddr)> =
        map.iter().map(|(ip, until)| (*until, *ip)).collect();
    ordered.sort_unstable();
    for (_, ip) in ordered.into_iter().take(excess) {
        map.remove(&ip);
    }
}

/// 单轮 idle 淘汰（票 8gr6）：owner task 独占 session，sweep 只需从 map 移除
/// entry；cmd_tx 随 Arc 释放而 drop，owner task 收到 channel 关闭退出，
/// session drop 触发 dispatch duplex EOF。
///
/// 与 [`admit_udp_packet`] 共用同一把 map 锁（GH #129）：一次准入的「定位 +
/// 入队 + 刷新时间戳」整体只在清扫之前或之后可见，不存在「按旧时间戳摘除、
/// 包却进已 detach 会话」的中间态。
///
/// 阈值取配置 `idleTimeout`（GH #177）；超大阈值按 `i64` 纳秒饱和（等价永不到期）。
fn sweep_udp_sessions(sessions: &UdpSessions, idle_timeout: Duration) {
    let now = now_nanos();
    let idle_nanos = i64::try_from(idle_timeout.as_nanos()).unwrap_or(i64::MAX);
    let mut removed = 0usize;
    {
        let mut map = sessions.lock();
        let expired: Vec<IpEndpoint> = map
            .iter()
            .filter(|(_, v)| {
                now.saturating_sub(v.last_used_nanos.load(Ordering::Relaxed)) > idle_nanos
            })
            .map(|(k, _)| *k)
            .collect();
        for k in &expired {
            if map.remove(k).is_some() {
                removed += 1;
            }
        }
    }
    if removed > 0 {
        crate::TUN_LOG.debug(format!("tun udp sessions swept count={removed}"));
    }
}

/// smoltcp IpEndpoint → xray Destination（按给定传输网络；IPv4/IPv6，无域名）。
fn ip_endpoint_to_net_destination(ep: &IpEndpoint, network: Network) -> Destination {
    let address = match ep.addr {
        smoltcp::wire::IpAddress::Ipv4(v4) => Address::IPv4(std::net::Ipv4Addr::from(v4.octets())),
        smoltcp::wire::IpAddress::Ipv6(v6) => Address::IPv6(std::net::Ipv6Addr::from(v6.octets())),
    };
    Destination::new(address, Port::new(ep.port), network)
}

/// 把 IP 协议族的 smoltcp IpEndpoint 转 xray Destination（UDP）。
fn ip_endpoint_to_udp_destination(ep: &IpEndpoint) -> Option<Destination> {
    Some(ip_endpoint_to_net_destination(ep, Network::UDP))
}

/// 新 flow 准入判定（Go 0176bef6
/// `if admit := t.flowAdmission.Load(); admit != nil && !(*admit)(source, destination)`）。
///
/// `slot` 或回调缺失 = 放行；同步热路径用 `HotSlot::with`（纯原子 load）。
fn flow_admitted(
    slot: Option<&HotSlot<Option<FlowAdmission>>>,
    source: &Destination,
    destination: &Destination,
) -> bool {
    slot.is_none_or(|slot| {
        slot.with(|hook| hook.as_ref().is_none_or(|admit| admit(source, destination)))
    })
}

/// xray Address → smoltcp IpAddress（域名返回 None；build_udp_response 需要 IP）。
#[allow(clippy::incompatible_msrv)] // smoltcp 唯一公开构造 from_octets（1.91 stable，晚于 workspace MSRV 声明）
fn address_to_smoltcp(addr: &Address) -> Option<smoltcp::wire::IpAddress> {
    match addr {
        Address::IPv4(v4) => Some(smoltcp::wire::IpAddress::Ipv4(
            smoltcp::wire::Ipv4Address::from_octets(v4.octets()),
        )),
        Address::IPv6(v6) => Some(smoltcp::wire::IpAddress::Ipv6(
            smoltcp::wire::Ipv6Address::from_octets(v6.octets()),
        )),
        Address::Domain(_) => None,
    }
}

/// 每 remote src 一个 owner task（票 8gr6，对齐 Go `udp_fullcone.go` 每 conn
/// 独立 goroutine）。
///
/// task 独占 [`UdpDispatchSession`]，回包装帧后经 channel 交由写回 task 发往
/// TUN；写回端退出（device 失败）时 abort 会话 task，session drop 关闭 duplex。
///
/// 返回 `false` = 托管口拒发（scope 已关）：调用方据此**不发配 map 条目**
/// （GH #132——无回程的 channel 入表等于同源包全丢到 sweep 才恢复）。
#[allow(clippy::too_many_arguments)] // UDP 会话装配参数集（8gr6/ijn7），打包聚合体属内部 API 变更
fn spawn_udp_session_task(
    dispatch: Arc<dyn DispatchHandler>,
    cmd_rx: mpsc::Receiver<SessionCmd>,
    device: Arc<TunDevice>,
    original_src: IpEndpoint,
    original_dst: IpEndpoint,
    sessions: UdpSessions,
    failed: FailedDsts,
    entry: std::sync::Weak<UdpSessionEntry>,
    scope: xray_frame::scope::ScopeRef,
    user_level: u32,
) -> bool {
    // 票 euv9：reply 侧同样 bounded（下行响应由 owner task 产出、写回 task
    // 消费，device.send 慢时积压），满时丢包计数——见 [`try_enqueue_reply`]。
    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(UDP_SESSION_QUEUE_CAP);
    // 票 182：回包装帧按 TUN MTU 分片。
    let mtu = usize::from(device.mtu());
    // §3.5.6 ①类：会话 task 归 tun 组件托管口（close 三段排空即 abort）。
    let Ok(session) = scope.spawn(run_udp_session(
        dispatch,
        cmd_rx,
        reply_tx,
        original_src,
        original_dst,
        failed,
        sessions,
        entry,
        user_level,
        mtu,
    )) else {
        // 拒发分流与计数归持有件（闸关 DEBUG / 容量限频 WARN）；站点只消费 Err。
        return false;
    };
    // 写回 task 同归托管口；写回端退出（device 失败）时显式终止会话 task——
    // 该句柄是定向 abort 面，不是第二本账。拒发分流与计数归持有件。
    if scope
        .spawn(async move {
            while let Some(reply) = reply_rx.recv().await {
                if let Err(e) = device.send(&reply).await {
                    TX_WRITEBACK_FAILED_TOTAL.fetch_add(1, Ordering::Relaxed);
                    crate::TUN_LOG.warn(format!("udp: write reply to tun failed error={e}"));
                    break;
                }
            }
            // 写回端退出（device 失败或会话结束）——终止会话 task
            session.abort();
        })
        .is_err()
    {
        // 无回程的会话不得对外宣称可用：拒发即 drop 该 future（reply_rx 关闭 ⇒
        // 首个回包时会话自行收尾），且调用方不发配条目 ⇒ cmd_tx 随局部 Arc 释放
        // ⇒ 会话在 `cmd_rx` 关闭时立即退出，不留孤儿。
        return false;
    }
    true
}

/// UDP 会话主循环（票 8gr6）：channel 驱动 send、`select!` 驱动 recv，
/// 收发无互斥——对端不应答使 recv 挂起时 send 分支照常就绪。
///
/// `cmd_rx` 关闭（sweep 淘汰 / map 侧 drop）→ 返回；`recv_packet()` 返回
/// `Ok(None)`（outbound 关闭）或 Err → 返回。session drop → duplex 关闭。
#[allow(clippy::too_many_arguments)] // UDP 会话装配参数集（8gr6/ijn7），打包聚合体属内部 API 变更
async fn run_udp_session(
    dispatch: Arc<dyn DispatchHandler>,
    mut cmd_rx: mpsc::Receiver<SessionCmd>,
    reply_tx: mpsc::Sender<Vec<u8>>,
    original_src: IpEndpoint,
    original_dst: IpEndpoint,
    failed: FailedDsts,
    sessions: UdpSessions,
    entry: std::sync::Weak<UdpSessionEntry>,
    // 会话 policy 层级（Go `handler.go:171 ForLevel(config.UserLevel)`）。
    user_level: u32,
    // 回包装帧的 MTU（票 182：超界按 IP 分片）。
    mtu: usize,
) {
    // bd kol4a：源（TUN 内层源 endpoint）+ 协议名随 relay 下传（GlobalID 白名单族
    // "tun"；Go xudp.go:69-70 白名单含 tun，Source = 内层源地址）。
    let tun_src = std::net::SocketAddr::new(
        match original_src.addr {
            smoltcp::wire::IpAddress::Ipv4(v4) => {
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(v4.octets()))
            },
            smoltcp::wire::IpAddress::Ipv6(v6) => {
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6.octets()))
            },
        },
        original_src.port,
    );
    let mut session =
        UdpDispatchSession::new(dispatch).with_access(xray_app_dispatcher::AccessContext {
            from: tun_src.to_string(),
            inbound_name: "tun".to_string(),
            level: user_level,
            ..xray_app_dispatcher::AccessContext::default()
        });
    // 冷却记账用「本次失败的目的」（GH #153）：会话创建时的首个目的（`original_dst`）
    // 与后续失败无关，拿它记账会把同源其它目的一起冷却。收包失败没有单个目的，
    // 退而用最后发过的那个。
    let mut last_dst: Option<std::net::IpAddr> = None;
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                Some(SessionCmd::Send { dest, payload }) => {
                    last_dst = destination_ip(&dest);
                    if let Err(e) = session.send_packet(&dest, &payload).await {
                        crate::TUN_LOG.warn(format!(
                            "udp: session.send_packet failed error={e} src={original_src} dst={dest}"
                        ));
                        on_relay_failure(&failed, &sessions, &entry, last_dst);
                        return;
                    }
                }
                None => {
                    crate::TUN_LOG
                        .debug(format!("udp: session swept src={original_src} dst={original_dst}"));
                    return;
                }
            },
            resp = session.recv_packet() => match resp {
                Ok(Some((resp_src, payload))) => {
                    // resp_src 是 outbound 视角的来源（= 原 dst），构造 IP+UDP 回包
                    let resp_ip = address_to_smoltcp(resp_src.address());
                    let Some(resp_ip) = resp_ip else {
                        crate::TUN_LOG
                            .warn("udp: response destination is domain, cannot build IP packet");
                        continue;
                    };
                    // 票 182：超 MTU 时返回多片 IP 分片，逐片入队。
                    let replies = match build_udp_response(
                        resp_ip,
                        resp_src.port().value(),
                        original_src.addr,
                        original_src.port,
                        &payload,
                        mtu,
                    ) {
                        Ok(replies) => replies,
                        Err(e) => {
                            // 家族不匹配（票 x1fz：Go sendUDP 对
                            // `srcIP.Is4() != dstIP.Is4()` 返回 error 丢包不 crash，
                            // stack.go:347-351）/ payload 超长 / MTU 过小——均降级
                            // 丢包并点名原因，旧实现只覆盖家族不匹配。
                            crate::TUN_LOG.warn(format!(
                                "udp: reply dropped reason={e} upstream={} client={} bytes={}",
                                resp_src.address(),
                                original_src,
                                payload.len()
                            ));
                            continue;
                        },
                    };
                    let mut closed = false;
                    for reply in replies {
                        if matches!(try_enqueue_reply(&reply_tx, reply), ReplyEnqueue::Closed) {
                            closed = true;
                            break;
                        }
                    }
                    if closed {
                        // 写回端已退出（device 失败）：会话终结，条目必须自摘
                        // （GH #132——否则死条目留到 sweep，同源包全丢）。
                        detach_session(&sessions, &entry);
                        return;
                    }
                }
                Ok(None) => {
                    // 上游正常 EOF（XUDP End / 响应流结束）：会话终结，自摘条目。
                    // 不记冷却——对端主动收尾不是 relay 失败（旧实现只 debug 返回，
                    // 条目留在表里且不刷新 last_used ⇒ sweeper 要等 idle 才回收）。
                    crate::TUN_LOG
                        .debug(format!("udp: session closed src={original_src} dst={original_dst}"));
                    detach_session(&sessions, &entry);
                    return;
                }
                Err(e) => {
                    crate::TUN_LOG.warn(format!(
                        "udp: session.recv_packet failed error={e} src={original_src} dst={original_dst}"
                    ));
                    on_relay_failure(&failed, &sessions, &entry, last_dst);
                    return;
                }
            },
        }
    }
}

/// 票 fnlv：整批 TCP 包的单次栈驱动临界区（同步 fn——锁内无 await 由
/// 编译器保证）。顺序：逐包 ensure_listen（票 ipb5，必须先于 ingest）+ ingest，
/// 批尾统一 poll + ICMP + accept 收集 + drain——批量读 syscall 的摊销不再被
/// 逐包 poll/drain 拆碎，netstack 锁获取次数从每包 1 次降为每批 1 次。
/// smoltcp `poll` 内部循环消化 rx_queue 全部 pending 段（POLL_RX_BUDGET），
/// 一次批尾 poll 与逐包 poll 的状态机结果等价。
/// 返回 (accept 事件, TX 批)——建桥 spawn 与写回 TUN 都在锁外进行。
/// 消费 owned 批（票 6dfy）：alloc+copy 已由调用方在临界区外完成，
/// 锁内 ingest 逐包 move 进 smoltcp rx queue。
fn drive_stack_batch(
    stack: &mut TunNetStack,
    pkts: Vec<Vec<u8>>,
) -> (Vec<TcpAcceptEvent>, Vec<Vec<u8>>) {
    for pkt in pkts {
        // GH #150：ICMP 错误（PMTU / unreachable）在进 smoltcp 前消费：
        // 命中活跃流则更新 MSS 上限 / abort socket，未命中/畸形计数忽略。
        if stack.apply_icmp_error(&pkt) {
            continue;
        }
        // TCP SYN → 惰性注册 listen socket（票 ipb5）。必须发生在
        // ingest 之前，poll 才能为该 SYN 生成 SYN-ACK。
        // 注册失败（port=0 等，几乎不可能）→ 丢弃该 SYN，连接建不起来，
        // 不静默吞掉：error 日志可见。
        if let Some(dst) = parse_tcp_syn_dst(&pkt) {
            if let Err(e) = stack.ensure_tcp_listen(dst) {
                crate::TUN_LOG
                    .error(format!("tcp lazy listen failed, dropping SYN error={e} dst={dst:?}"));
            }
        }
        stack.ingest_rx(pkt);
    }
    stack.poll(smoltcp::time::Instant::now());
    // 处理 ICMP echo request 并自动回复
    stack.process_icmp_echo();
    // 只收集 accept 事件（状态机转移在锁内完成）；建桥 spawn 锁外
    (stack.check_tcp_accepts(), stack.drain_tx())
}

/// 定时兜底分支的栈驱动：poll + ICMP 自动回复 + 惰性 listen 老化 + accept 收集 +
/// TX 排空（锁内同步段；dispatch spawn 与写回由调用方锁外执行）。
fn poll_stack_and_drain(stack: &mut TunNetStack) -> (Vec<TcpAcceptEvent>, Vec<Vec<u8>>) {
    stack.poll(smoltcp::time::Instant::now());
    // 处理 ICMP echo request 并自动回复
    stack.process_icmp_echo();
    // bd 2e47r：老化未完成握手的惰性 listen 条目（Established 不动，
    // 故必须先于 check_tcp_accepts 也不丢连接——两处都跳过 Established）。
    stack.sweep_tcp_listens(now_nanos());
    // 只收集 accept 事件，建桥 spawn 在锁外进行
    (stack.check_tcp_accepts(), stack.drain_tx())
}

/// 票 fnlv：锁外消费 accept 事件——每个新连接建桥 dispatch。
/// `tokio::spawn` 不再发生在 netstack 临界区内。
async fn dispatch_accepted(
    netstack: &Arc<AsyncMutex<TunNetStack>>,
    events: Vec<TcpAcceptEvent>,
    dispatch: &Arc<dyn DispatchHandler>,
    scope: &xray_frame::scope::ScopeRef,
    user_level: u32,
    idle_timeout: Duration,
    flow_admission: Option<&HotSlot<Option<FlowAdmission>>>,
) {
    for event in events {
        accept_tcp_connection(
            netstack,
            event,
            dispatch,
            scope,
            user_level,
            idle_timeout,
            flow_admission,
        )
        .await;
    }
}

/// 单个已 accept 的 TCP 连接 → 建桥 dispatch（票 ipb5，原 handle_socket_events 主体）。
/// 锁外调用：dest 解析失败的罕见分支重取锁摘除 socket，不持有调用方临界区。
async fn accept_tcp_connection(
    netstack: &Arc<AsyncMutex<TunNetStack>>,
    event: TcpAcceptEvent,
    dispatch: &Arc<dyn DispatchHandler>,
    scope: &xray_frame::scope::ScopeRef,
    // 会话 policy 层级（Go `handler.go:171 ForLevel(config.UserLevel)`）。
    user_level: u32,
    // 配置空闲阈值（GH #177）：中继双向无数据超过此值即关连接。
    idle_timeout: Duration,
    // per-handler flow 准入 hook（Go 0176bef6 `flowAdmission`）。
    flow_admission: Option<&HotSlot<Option<FlowAdmission>>>,
) {
    // 从 local endpoint 构建 destination
    let dest = match ip_endpoint_to_destination(&event.local) {
        Some(d) => d,
        None => {
            crate::TUN_LOG.warn(format!(
                "tcp accept: no local endpoint, dropping connection remote={}",
                event.remote
            ));
            netstack.lock().await.remove_socket(event.handle);
            return;
        },
    };

    // Go 0176bef6：新连接在路由/派发前过 admission hook；拒绝时摘除已 Established
    // 的 socket（等价 Go `defer conn.Close()`），不建 duplex/relay/派发任务。
    let source = ip_endpoint_to_net_destination(&event.remote, Network::TCP);
    if !flow_admitted(flow_admission, &source, &dest) {
        crate::TUN_LOG.debug(format!(
            "tcp accept: flow rejected by admission hook remote={} dest={dest:?}",
            event.remote
        ));
        netstack.lock().await.remove_socket(event.handle);
        return;
    }

    // 创建两路 duplex 桥接 smoltcp socket ↔ Link
    // ponytail: 双 duplex（up/down 独立），与 wireguard TcpRelay 一致
    let (client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
    let (relay_to_client, client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
    let link = Link::new(new_reader(client_from_relay), new_writer(client_to_relay));

    crate::TUN_LOG.debug(format!(
        "tcp connection accepted → dispatch handle={:?} remote={} dest={:?}",
        event.handle, event.remote, dest
    ));

    // spawn 中继 task（smoltcp socket ↔ duplex）
    let relay = TunTcpRelay {
        from_client: relay_from_client,
        to_client: relay_to_client,
        netstack: Arc::clone(netstack),
        handle: event.handle,
        idle: idle_timeout,
        last_activity: xray_frame::compat::clock().now_instant(),
        // 票 #178：配额随 relay 存活；spawn 失败/任务取消时随 future Drop 归还。
        _permit: event.permit,
        recv_buf: vec![0u8; RELAY_RECV_BUF],
        // GH #137：对端 FIN 的 EOF 语义已向 dispatcher 发出（只发一次）。
        upstream_eof: false,
    };
    // §3.5.6 ①类：中继与 dispatch 任务归 tun 组件托管口（close 三段排空即 abort）。
    if scope.spawn(relay.run()).is_err() {
        // 拒发（闸关停机 / 容量触顶；分流与计数归持有件）：socket 归零，不再派发。
        netstack.lock().await.remove_socket(event.handle);
        return;
    }

    // spawn dispatch（link → outbound）
    let dispatch = Arc::clone(dispatch);
    let access = xray_app_dispatcher::AccessContext {
        from: event.remote.to_string(),
        inbound_name: "tun".to_string(),
        level: user_level,
        ..xray_app_dispatcher::AccessContext::default()
    };
    let _ = scope.spawn(async move {
        dispatch.dispatch_with_access(&dest, link, access).await;
    });
}

/// smoltcp IpEndpoint → Destination（TCP）。
fn ip_endpoint_to_destination(local: &Option<IpEndpoint>) -> Option<Destination> {
    local.as_ref().map(|ep| ip_endpoint_to_net_destination(ep, Network::TCP))
}

/// 包 `Notify` 的 waker：smoltcp 在栈锁内同步调用，只做非阻塞通知。
struct NotifyWaker(Arc<Notify>);

impl Wake for NotifyWaker {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

fn notify_waker() -> (Arc<Notify>, Waker) {
    let notify = Arc::new(Notify::new());
    let waker = Waker::from(Arc::new(NotifyWaker(Arc::clone(&notify))));
    (notify, waker)
}

/// smoltcp per-socket 事件 → tokio 唤醒桥（fc9sa，对齐 WG jgan9 阶段二）。
struct TunSocketWakes {
    /// 下行数据到达 / socket 关闭。
    rx: Arc<Notify>,
    /// tx 缓冲腾出空间 / socket 关闭。
    tx: Arc<Notify>,
    rx_waker: Waker,
    tx_waker: Waker,
}

impl TunSocketWakes {
    fn new() -> Self {
        let (rx, rx_waker) = notify_waker();
        let (tx, tx_waker) = notify_waker();
        Self { rx, tx, rx_waker, tx_waker }
    }
}

/// smoltcp TCP socket ↔ tokio duplex 中继 task（inbound 方向）。
///
/// 持有 duplex 的"远端" + netstack + socket handle，桥接 TUN 侧的 smoltcp
/// TCP socket 与 dispatcher Link 的读写端。
///
/// # ponytail: 与 xray-proxy-wireguard/src/dispatcher.rs::TcpRelay 结构相同，
/// 仅 netstack 类型不同（TunNetStack vs WgNetStack）。第三个消费者出现时提取 trait。
///
/// [`TunTcpRelay::recv_from_smoltcp`] 的三态结果——改前返回单个 bool，对端 FIN
/// 的 EOF 语义与 socket 全关无法区分（GH #137/#141 需要三态）。
enum SmoltcpRecv {
    /// socket 正常（可能搬了数据）。
    Alive,
    /// 对端 FIN 已收（CloseWait）：EOF 已向 dispatcher 发出，socket 保留——
    /// 本端发送半仍活着（半关闭保留反方向，GH #137/#138）。
    PeerFin,
    /// socket 已死（RST/全关）或 dispatcher 侧写失败——立即收尾。
    Dead,
}

struct TunTcpRelay {
    /// GH #137：对端 FIN（CloseWait）已收到且 EOF 已向 dispatcher 发出的标记。
    /// 发一次 shutdown 即可，后续轮询不再重复（shutdown 已关的半是错误）。
    upstream_eof: bool,
    /// 从 Link 写入端读取用户数据（up 方向）。
    from_client: tokio::io::DuplexStream,
    /// 向 Link 读取端写入 smoltcp 数据（down 方向）。
    to_client: tokio::io::DuplexStream,
    /// smoltcp 网栈。
    netstack: Arc<AsyncMutex<TunNetStack>>,
    /// 已 accept 的 smoltcp TCP socket handle。
    handle: SocketHandle,
    /// 配置空闲阈值（GH #177）：双向均无数据流动超过此值即关连接。
    idle: Duration,
    /// 最近一次双向数据流动时刻（空闲截止从最后一次成功搬运算起）。
    last_activity: std::time::Instant,
    /// smoltcp → duplex 的接收缓冲（fc9sa：循环 recv_slice 排空整窗，避免每拍 8KiB）。
    recv_buf: Vec<u8>,
    /// 已建立连接准入许可（票 #178，`ConnectionGate::try_admit` 所得）：随本 relay
    /// 存活，Drop 归还（FIN/RST/出错/spawn 失败/任务取消/空闲超时都覆盖）。
    /// 只持有不读——`_` 前缀关闭 dead_code。
    _permit: OwnedSemaphorePermit,
}

/// 中继空闲判定（纯函数，便于边界单测）：`Duration::ZERO` 立即到期；
/// 超大阈值（大于已流逝时长，含 `Duration::MAX`）恒 false。
fn relay_idle_expired(last_activity: std::time::Instant, idle: Duration) -> bool {
    xray_frame::compat::clock().now_instant().saturating_duration_since(last_activity) >= idle
}

impl TunTcpRelay {
    /// 运行中继循环直到 socket 关闭或出错。
    async fn run(mut self) {
        let mut timer = tokio::time::interval(Duration::from_millis(RELAY_POLL_MS));
        // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer.tick().await; // 消掉首次立即触发
        let wake = TunSocketWakes::new();
        // 下行缓冲循环外复用：每轮 `vec![0u8; 8192]` 在空转期是逐连接 200 次/s 分配。
        let mut user_buf = vec![0u8; 8192];

        loop {
            tokio::select! {
                // down: dispatcher 写 link.writer 的响应数据 → smoltcp socket send → TUN client
                result = self.from_client.read(&mut user_buf) => {
                    match result {
                        Ok(0) | Err(_) => {
                            // GH #138：dispatcher EOF 后响应可能仍排在 smoltcp
                            // 发送缓冲里（对端零/小接收窗）——优雅收尾：close()
                            // 让 FIN 排在剩余数据之后，等发送队列排空（有界）再摘
                            // socket，不再立即丢弃已接受的字节。
                            self.finish_graceful().await;
                            return;
                        }
                        Ok(n) => {
                            // 下行 payload 已被读取 → 空闲截止刷新（GH #177）。
                            self.last_activity = xray_frame::compat::clock().now_instant();
                            if self.send_to_smoltcp(&user_buf[..n], &wake).await {
                                let _ = self.to_client.shutdown().await;
                                self.finish().await;
                                return;
                            }
                        }
                    }
                }
                // fc9sa：TUN 侧数据进入 smoltcp 接收缓冲 / socket 关闭 → 立即唤醒排空
                _ = wake.rx.notified() => {}
                _ = timer.tick() => {
                    // 双向均无数据流动超过配置阈值 → 关连接（GH #177）。阈值为
                    // 0 时首 tick 即到期；超大值等价永不到期。
                    if relay_idle_expired(self.last_activity, self.idle) {
                        crate::TUN_LOG.debug(format!(
                            "tcp relay idle timeout, closing handle={:?} idle={:?}",
                            self.handle, self.idle
                        ));
                        let _ = self.to_client.shutdown().await;
                        self.finish().await;
                        return;
                    }
                }
            }
            // up: smoltcp socket recv（TUN client 请求）→ link.reader 供 dispatcher 读取
            match self.recv_from_smoltcp(&wake).await {
                SmoltcpRecv::Alive | SmoltcpRecv::PeerFin => {},
                SmoltcpRecv::Dead => {
                    self.finish().await;
                    return;
                },
            }
        }
    }

    /// GH #138：优雅收尾——摘 socket 前先排空发送队列。
    ///
    /// `close()` 让 FIN 排在剩余数据之后；poll 驱动发送与对端 ACK，
    /// socket 到终态（FIN 被确认 / Closed）或超时才摘——`send_queue()==0`
    /// 只是「字节都进了线下」，不代表 FIN 已送达（GH #142 要求不在一拍后摘）。
    /// 零/小接收窗对端至多等 [`TCP_DRAIN_MS`]，到点剩余字节丢弃并 WARN（有界）。
    async fn finish_graceful(&mut self) {
        let deadline =
            xray_frame::compat::clock().now_instant() + Duration::from_millis(TCP_DRAIN_MS);
        loop {
            let mut stack = self.netstack.lock().await;
            stack.poll(smoltcp::time::Instant::now());
            let (queued, active) = stack.with_tcp_socket(self.handle, |s| {
                // CloseWait 下 close() = 发 FIN（LastAck）；重复调用在其余状态是 no-op
                s.close();
                (s.send_queue(), s.is_active())
            });
            stack.poll(smoltcp::time::Instant::now());
            if !active {
                break;
            }
            if xray_frame::compat::clock().now_instant() >= deadline {
                crate::TUN_LOG.warn(format!(
                    "tcp relay drain timeout, {} queued bytes dropped handle={:?}",
                    queued, self.handle
                ));
                break;
            }
            drop(stack);
            tokio::time::sleep(Duration::from_millis(RELAY_POLL_MS)).await;
        }
        self.finish().await;
    }

    /// 发送用户数据到 smoltcp TCP socket。
    ///
    /// `send_slice` 只接受 tx 缓冲（`SOCKET_BUF_SIZE`=64KB）的当前空闲空间，必须
    /// 循环写完为止：缓冲满期间释放栈锁等待——driver 把数据发上线路、对端 ACK
    /// 后才有空间；不放锁会饿死唯一能推进发送的 inbound loop。单次调用丢弃残余
    /// 会让上行恰好在 64KB 处静默截断（票 2pbcw）。
    ///
    /// 返回 `true` = 连接已关（对端复位/关闭，或等待期间发现下行已关），调用方
    /// 按关闭路径收尾——与 [`Self::recv_from_smoltcp`] 及 wireguard `TcpRelay` 同口径。
    #[must_use = "关闭信号必须交给调用方收尾，忽略即连接留在半死状态"]
    async fn send_to_smoltcp(&mut self, data: &[u8], wake: &TunSocketWakes) -> bool {
        let total = data.len();
        let mut offset = 0;
        let mut stack = self.netstack.lock().await;
        loop {
            stack.poll(smoltcp::time::Instant::now());
            // GH #150：ICMP PMTU 收缩后，smoltcp 0.13 无 per-socket MSS setter；
            // 把进入发送缓冲的在途字节限制在单段 MSS 内 ⇒ 后续段 ≤ 收缩后 MSS。
            // 未收缩流（None）= 既有全量写路径，热路径零变化。
            let mss_cap = stack.tcp_flow_mss(self.handle);
            let (written, active) = stack.with_tcp_socket(self.handle, |s| {
                // 先注册再试写（fc9sa）：缓冲仍满时，对端 ACK 腾出空间即唤醒等待。
                s.register_send_waker(&wake.tx_waker);
                let written = if s.may_send() {
                    match mss_cap {
                        Some(mss) => {
                            let room = mss.saturating_sub(s.send_queue());
                            if room == 0 {
                                0
                            } else {
                                let end = (offset + room).min(total);
                                s.send_slice(&data[offset..end]).unwrap_or(0)
                            }
                        },
                        None => s.send_slice(&data[offset..]).unwrap_or(0),
                    }
                } else {
                    0
                };
                (written, s.is_active())
            });
            offset += written;
            if offset >= total {
                stack.poll(smoltcp::time::Instant::now());
                return false;
            }
            if !active {
                // 对端已复位/关闭：残余无处可去
                break;
            }
            drop(stack);
            // 等发送空间期间也必须收包：停收会让本端接收环堆满 ⇒ 向对端通告零
            // 窗口 ⇒ 对端中继同样停在发送等待，双向卡死（与 wireguard TcpRelay
            // 同源，bd navyq）。排空发现下行已关即交调用方收尾。
            if matches!(self.recv_from_smoltcp(wake).await, SmoltcpRecv::Dead) {
                break;
            }
            // ACK 腾出空间走事件分支；5ms 定时器兜底（fc9sa）。
            tokio::select! {
                _ = wake.tx.notified() => {},
                _ = tokio::time::sleep(Duration::from_millis(RELAY_POLL_MS)) => {},
            }
            stack = self.netstack.lock().await;
        }
        // 只有关闭路径到这里：残余禁静默丢（票 2pbcw）
        crate::TUN_LOG.warn(format!(
            "tcp relay tx residual dropped on close handle={:?} sent={offset} total={total}",
            self.handle
        ));
        true
    }

    /// 从 smoltcp TCP socket 接收数据写入 to_client。
    ///
    /// 返回三态（见 [`SmoltcpRecv`]）：
    /// - dispatcher 侧写失败 ⇒ [`SmoltcpRecv::Dead`]——GH #141：改前 `let _ =`
    ///   静默吞掉写失败，数据已从 smoltcp 缓冲取出并在 TCP 层 ACK，却永远没人
    ///   接收（客户端看到被接受、代理悄悄丢）。失败即停消费并收尾。
    /// - 对端 FIN（CloseWait）⇒ [`SmoltcpRecv::PeerFin`]——GH #137：改前把 RecvError::Finished 类的
    ///   EOF 语义吞掉，dispatcher 收不到 EOF，依赖请求 EOF 的协议（上传完成、request/response
    ///   收口）挂到无关超时。EOF 只发 一次（`upstream_eof`），**不摘
    ///   socket**——本端仍可发响应（半关闭）。
    /// - socket 死透（RST/全关）⇒ [`SmoltcpRecv::Dead`]。
    ///
    /// 同时保留 fc9sa 整窗排空与 waker 注册（一次把整窗交给链路）。
    async fn recv_from_smoltcp(&mut self, wake: &TunSocketWakes) -> SmoltcpRecv {
        let handle = self.handle;
        let buf = &mut self.recv_buf;
        let mut peer_fin = false;
        loop {
            let (recv_len, closed, is_peer_fin) = {
                let mut stack = self.netstack.lock().await;
                stack.poll(smoltcp::time::Instant::now());
                let r = stack.with_tcp_socket(handle, |s| {
                    // 先注册再取数（fc9sa）：锁释放后到达的数据经 rx_waker → Notify permit 唤醒。
                    s.register_recv_waker(&wake.rx_waker);
                    let n = s.recv_slice(buf).unwrap_or(0);
                    (n, !s.is_active(), s.state() == smoltcp::socket::tcp::State::CloseWait)
                });
                stack.poll(smoltcp::time::Instant::now());
                r
            };
            if recv_len > 0 {
                // 上行 payload 已从 smoltcp socket 取出 → 空闲截止刷新（GH #177）。
                self.last_activity = xray_frame::compat::clock().now_instant();
                if self.to_client.write_all(&buf[..recv_len]).await.is_err() {
                    return SmoltcpRecv::Dead;
                }
            }
            if is_peer_fin {
                peer_fin = true;
            }
            if closed {
                return SmoltcpRecv::Dead;
            }
            if recv_len == 0 {
                break;
            }
        }
        if peer_fin && !self.upstream_eof {
            self.upstream_eof = true;
            // EOF 语义 = 关 relay→link 写半；socket 保留（半关闭，GH #138 的
            // 排队响应继续经 send_to_smoltcp 下行）。
            let _ = self.to_client.shutdown().await;
            crate::TUN_LOG
                .debug(format!("tcp relay: peer FIN → EOF to dispatcher handle={:?}", self.handle));
            return SmoltcpRecv::PeerFin;
        }
        SmoltcpRecv::Alive
    }

    /// 关闭 smoltcp socket 并从 SocketSet 移除（FIN 由 driver loop drain_tx 发出）。
    async fn finish(&self) {
        let mut stack = self.netstack.lock().await;
        stack.with_tcp_socket(self.handle, |s| s.close());
        stack.poll(smoltcp::time::Instant::now());
        stack.remove_socket(self.handle);
    }
}

#[cfg(test)]
mod tests {
    use std::{future::Future, pin::Pin, sync::atomic::AtomicU32};

    use super::*;

    struct DummyTun;
    impl crate::config::Tun for DummyTun {
        fn start(&self) -> std::result::Result<(), crate::error::TunError> {
            Ok(())
        }

        fn close(&self) -> std::result::Result<(), crate::error::TunError> {
            Ok(())
        }

        fn name(&self) -> std::result::Result<String, crate::error::TunError> {
            Ok("dummy0".into())
        }

        fn index(&self) -> std::result::Result<i32, crate::error::TunError> {
            Ok(0)
        }
    }

    fn make_options() -> StackOptions {
        StackOptions { tun: Some(Box::new(DummyTun)), ..Default::default() }
    }

    /// 测试用 DispatchHandler——记录 dispatch 调用次数。
    #[derive(Debug)]
    struct CountingDispatch {
        tag: String,
        calls: Arc<AtomicU32>,
    }

    impl CountingDispatch {
        fn new(tag: &str) -> (Self, Arc<AtomicU32>) {
            let calls = Arc::new(AtomicU32::new(0));
            (Self { tag: tag.into(), calls: Arc::clone(&calls) }, calls)
        }
    }

    impl DispatchHandler for CountingDispatch {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: Link,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
            })
        }
    }

    fn make_dispatch() -> (Arc<CountingDispatch>, Arc<AtomicU32>) {
        let (d, calls) = CountingDispatch::new("test-out");
        (Arc::new(d), calls)
    }

    /// §3.5.6 ①类接线：`dispatch_accepted` 的托管口（测试自持；Drop 时本账本若为
    /// 最后一份强引用，JoinSet drop ⇒ abort 全组——udf `FxScope` 语义）。
    ///
    /// **必须绑定到局部变量**再传 `&`：写成临时值 `&test_scope()` 会在该语句结束时
    /// 立即 Drop——账本最后一份强引用消失，spawn 出的 dispatch/relay task 全组
    /// 被 abort，永远不跑。
    fn test_scope() -> xray_frame::scope::ComponentScope {
        xray_frame::scope::ComponentScope::new("tun-test")
    }

    /// ADR-0004 §2.6 A4：driver 形态（任务只持弱引用句柄，并在任务体内再经同一
    /// 弱引用 spawn 派生任务）下账本无自引用环——owner 释放后弱引用升不起来。
    /// 环存在时该账本被任务吊住（`live_refs() > 1`）且本断言不成立。
    #[tokio::test]
    async fn tun_scope_has_no_self_reference() {
        let owner = test_scope();
        let driver = owner.downgrade();
        let spawned_child = driver.clone();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        owner
            .spawn(async move {
                // driver 体内派生任务：一律经弱引用句柄（B2 破环后的实态）
                if spawned_child.spawn(std::future::pending()).is_err() {
                    return;
                }
                let _ = stop_rx.await;
            })
            .expect("driver 任务入集");
        tokio::task::yield_now().await;
        assert_eq!(owner.live_refs(), 1, "driver 只持弱引用 ⇒ 账本强引用 1 份");
        stop_tx.send(()).expect("通知 driver 退出");
        // 释放 owner 的全部权（账本归零）后，弱引用升级失败必须 fail-visible 拒发
        drop(owner);
        assert!(driver.spawn(std::future::pending()).is_err(), "账本归零后 spawn 必须拒发");
    }

    /// ADR-0004 §2.6 A1：排空档 —— driver 形态任务全 abortable，`drain` 后在途归零
    /// 且报告无超时/panic。
    #[tokio::test]
    async fn tun_scope_drain_idle() {
        let owner = test_scope();
        let driver = owner.downgrade();
        owner
            .spawn(async move {
                let _keep = driver;
                std::future::pending::<()>().await;
            })
            .expect("driver 任务入集");
        assert_eq!(owner.in_flight(), 1);
        let report = owner.drain(std::time::Duration::from_millis(100)).await;
        assert_eq!(report.timed_out, 0, "abortable 任务排空不得超时");
        assert!(report.panicked.is_empty(), "正常排空不得有 panic 载荷");
        assert_eq!(owner.in_flight(), 0, "排空后在途归零");
    }

    /// GH #136（driver 退出代终止）：代内子账本 drain 关闸 + abort+等净全部派生任务；
    /// 被 abort 的 relay 不走 finish()，故随后必须由 `abort_all_tcp` 清掉残留 socket，
    /// 且准入许可随 relay future drop 归还。
    #[tokio::test]
    async fn generation_drain_cancels_flows_and_reaps_sockets() {
        let netstack = admission_netstack();
        let (accepted, _server_isn) = handshake_via_driver(&netstack, 40001).await;
        assert_eq!(accepted.len(), 1);
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;
        assert_eq!(active_established(&netstack).await, 1, "relay 存活期持许可");

        let flow_scope = test_scope();
        let sref = flow_scope.downgrade();
        let (_writer, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, _reader) = tokio::io::duplex(DUPLEX_BUF);
        let relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: Duration::from_secs(1800),
            last_activity: xray_frame::compat::clock().now_instant(),
            upstream_eof: false,
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
        };
        sref.spawn(relay.run()).expect("relay 入子账本");
        sref.spawn(std::future::pending::<()>()).expect("dispatch 形态任务入子账本");
        assert_eq!(flow_scope.in_flight(), 2, "relay + dispatch 在账");

        // 驱动退出路径：drain 关闸 → abort 在途 → 等净。
        let report = flow_scope.drain(LIFECYCLE_DRAIN_TIMEOUT).await;
        assert_eq!(report.timed_out, 0, "abortable 任务排空不得超时");
        assert_eq!(report.still_running, 0, "排空后无残留任务");
        assert_eq!(flow_scope.in_flight(), 0, "在途归零");
        assert!(sref.spawn(std::future::pending::<()>()).is_err(), "关闸后拒新 spawn");

        // relay 被 abort 没走 finish()：abort_all_tcp 必须收掉 accepted socket。
        assert_eq!(netstack.lock().await.socket_count(), 2, "ICMP + accepted socket");
        netstack.lock().await.abort_all_tcp();
        assert_eq!(netstack.lock().await.socket_count(), 1, "只剩 ICMP socket");
        wait_permit_released(&netstack).await;
    }

    /// GH #136：`abort_all_tcp` 同时清 accepted 与未完成 listen 两类 TCP socket。
    #[tokio::test]
    async fn abort_all_tcp_clears_accepted_and_listen_sockets() {
        let netstack = admission_netstack();
        let (accepted, _) = handshake_via_driver(&netstack, 40002).await;
        assert_eq!(accepted.len(), 1);
        let _permit = accepted.into_iter().next().expect("one accept").permit;
        {
            let mut stack = netstack.lock().await;
            // 另留一张未完成握手的惰性 listen socket。
            let syn =
                make_test_ipv4_tcp_packet([10, 0, 0, 2], 40003, [1, 1, 1, 1], 8443, 2000, 0, 0x02);
            drive_stack_batch(&mut stack, vec![syn]);
            assert_eq!(stack.socket_count(), 3, "ICMP + accepted + listen");
            stack.abort_all_tcp();
            assert_eq!(stack.socket_count(), 1, "只剩 ICMP socket");
        }
    }

    #[tokio::test]
    async fn construct_inbound_handler() {
        let opts = make_options();
        let (dispatch, _) = make_dispatch();
        let h = TunInboundHandler::new("test", opts, dispatch).await;
        assert!(h.is_ok(), "construct failed: {:?}", h.err());
    }

    #[tokio::test]
    async fn construct_rejects_no_tun() {
        let opts = StackOptions::default();
        let (dispatch, _) = make_dispatch();
        let result = TunInboundHandler::new("test", opts, dispatch).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn tag_and_port() {
        let opts = make_options();
        let (dispatch, _) = make_dispatch();
        let h = TunInboundHandler::new("test", opts, dispatch).await.expect("construct");
        assert_eq!(h.tag(), "test");
        assert_eq!(h.port(), 0);
    }

    #[test]
    fn ip_endpoint_to_destination_ipv4() {
        let ep = smoltcp::wire::IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 1)),
            port: 443,
        };
        let dest = ip_endpoint_to_destination(&Some(ep)).expect("some dest");
        assert_eq!(dest.address(), &Address::IPv4("10.0.0.1".parse().unwrap()));
        assert_eq!(dest.port().value(), 443);
        assert_eq!(dest.network(), Network::TCP);
    }

    #[test]
    fn ip_endpoint_to_destination_ipv6() {
        let ep = smoltcp::wire::IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv6(smoltcp::wire::Ipv6Address::new(
                0, 0, 0, 0, 0, 0, 0, 1,
            )),
            port: 8080,
        };
        let dest = ip_endpoint_to_destination(&Some(ep)).expect("some dest");
        assert_eq!(dest.network(), Network::TCP);
        assert_eq!(dest.port().value(), 8080);
    }

    #[test]
    fn ip_endpoint_to_destination_none() {
        assert!(ip_endpoint_to_destination(&None).is_none());
    }

    /// 0176bef6：flow admission hook 按 handler 实例隔离，清除后恢复放行。
    #[tokio::test]
    async fn flow_admission_is_per_handler_and_clearable() {
        let (dispatch, _) = make_dispatch();
        let dispatch: Arc<dyn DispatchHandler> = dispatch;
        let h1 = TunInboundHandler::new("h1", make_options(), Arc::clone(&dispatch))
            .await
            .expect("construct h1");
        let h2 =
            TunInboundHandler::new("h2", make_options(), dispatch).await.expect("construct h2");
        let source = Destination::tcp(Address::IPv4("10.0.0.2".parse().unwrap()), Port::new(12345));
        let dest = Destination::tcp(Address::IPv4("1.1.1.1".parse().unwrap()), Port::new(443));

        let calls = Arc::new(AtomicU32::new(0));
        let calls_hook = Arc::clone(&calls);
        h1.set_flow_admission(Some(Arc::new(move |_, _| {
            calls_hook.fetch_add(1, Ordering::SeqCst);
            false
        })));

        assert!(!flow_admitted(Some(h1.flow_admission.as_ref()), &source, &dest));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(flow_admitted(Some(h2.flow_admission.as_ref()), &source, &dest));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "h2 must not invoke h1's hook");

        h1.set_flow_admission(None);
        assert!(flow_admitted(Some(h1.flow_admission.as_ref()), &source, &dest));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "cleared hook must not be invoked");
    }

    /// 0176bef6：TCP 新连接 admission hook——拒绝在派发前摘除 socket 且不派发，
    /// 放行时正常派发，清除后新连接仍放行。
    #[tokio::test]
    async fn tcp_flow_admission_hook_rejects_before_dispatch_and_clear_allows() {
        let netstack = admission_netstack();
        let scope = test_scope();
        let sref = scope.downgrade();
        let (dispatch, calls) = make_dispatch();
        let dispatch: Arc<dyn DispatchHandler> = dispatch;
        let slot: HotSlot<Option<FlowAdmission>> = HotSlot::new(Arc::new(None));
        let seen = Arc::new(ParkMutex::new(None::<(Destination, Destination)>));
        let allow = Arc::new(AtomicBool::new(false));
        let seen_hook = Arc::clone(&seen);
        let allow_hook = Arc::clone(&allow);
        slot.replace(Arc::new(Some(Arc::new(move |src: &Destination, dst: &Destination| {
            *seen_hook.lock() = Some((src.clone(), dst.clone()));
            allow_hook.load(Ordering::SeqCst)
        }))));

        // 拒绝：hook 收到 (source=内层对端, destination=TUN 侧目的)，不派发、socket 摘除。
        let (accepted, _) = handshake_via_driver(&netstack, 40010).await;
        assert_eq!(accepted.len(), 1);
        dispatch_accepted(
            &netstack,
            accepted,
            &dispatch,
            &sref,
            0,
            Duration::from_secs(1800),
            Some(&slot),
        )
        .await;
        {
            let (src, dst) = seen.lock().clone().expect("hook must be invoked");
            assert_eq!(
                src,
                Destination::tcp(Address::IPv4("10.0.0.2".parse().unwrap()), Port::new(40010))
            );
            assert_eq!(
                dst,
                Destination::tcp(Address::IPv4("1.1.1.1".parse().unwrap()), Port::new(443))
            );
        }
        assert_eq!(active_established(&netstack).await, 0, "拒绝后许可归还");
        assert_eq!(
            netstack.lock().await.socket_count(),
            1,
            "拒绝后 accepted socket 摘除，仅剩 ICMP"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "拒绝不得派发");

        // 放行：新连接正常派发（dispatch 任务异步执行）。
        allow.store(true, Ordering::SeqCst);
        let (accepted, _) = handshake_via_driver(&netstack, 40011).await;
        assert_eq!(accepted.len(), 1);
        dispatch_accepted(
            &netstack,
            accepted,
            &dispatch,
            &sref,
            0,
            Duration::from_secs(1800),
            Some(&slot),
        )
        .await;
        wait_permit_released(&netstack).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "放行后连接必须派发");

        // 清除 hook：hook 不再被调用，新连接放行。
        allow.store(false, Ordering::SeqCst);
        slot.replace(Arc::new(None));
        let (accepted, _) = handshake_via_driver(&netstack, 40012).await;
        assert_eq!(accepted.len(), 1);
        dispatch_accepted(
            &netstack,
            accepted,
            &dispatch,
            &sref,
            0,
            Duration::from_secs(1800),
            Some(&slot),
        )
        .await;
        wait_permit_released(&netstack).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "清除 hook 后必须放行");
    }

    /// 0176bef6：UDP 新 flow admission hook——拒绝不建会话不派发，已有会话不受
    /// 后续拒绝影响（也不重复判定），清除 hook 后新 flow 放行。
    #[test]
    fn udp_flow_admission_hook_gates_only_new_flows() {
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let slot: HotSlot<Option<FlowAdmission>> = HotSlot::new(Arc::new(None));
        let src1 = udp_test_endpoint(40, 7000);
        let src2 = udp_test_endpoint(41, 7000);
        let dst = udp_test_endpoint(8, 53);
        let make_cmd = || SessionCmd::Send {
            dest: ip_endpoint_to_udp_destination(&dst).expect("udp dest"),
            payload: Bytes::from_static(b"q"),
        };

        let calls = Arc::new(AtomicU32::new(0));
        let seen = Arc::new(ParkMutex::new(None::<(Destination, Destination)>));
        let allow = Arc::new(AtomicBool::new(false));
        let calls_hook = Arc::clone(&calls);
        let seen_hook = Arc::clone(&seen);
        let allow_hook = Arc::clone(&allow);
        slot.replace(Arc::new(Some(Arc::new(move |source: &Destination, dest: &Destination| {
            calls_hook.fetch_add(1, Ordering::SeqCst);
            *seen_hook.lock() = Some((source.clone(), dest.clone()));
            allow_hook.load(Ordering::SeqCst)
        }))));

        // 拒绝新 flow：不建 session、不派发。
        let mut spawned = 0u32;
        admit_udp_packet(&sessions, src1, make_cmd(), Some(&slot), |_, _| {
            spawned += 1;
            true
        });
        assert_eq!(spawned, 0);
        assert!(sessions.lock().is_empty(), "rejected UDP flow must not create session");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        {
            let (source, dest) = seen.lock().clone().expect("hook must run for new flow");
            assert_eq!(
                source,
                Destination::udp(Address::IPv4("10.0.0.40".parse().unwrap()), Port::new(7000))
            );
            assert_eq!(
                dest,
                Destination::udp(Address::IPv4("10.0.0.8".parse().unwrap()), Port::new(53))
            );
        }

        // 放行新 flow：建会话并交付 cmd 接收端。
        allow.store(true, Ordering::SeqCst);
        let mut rx = None;
        admit_udp_packet(&sessions, src1, make_cmd(), Some(&slot), |_, cmd_rx| {
            rx = Some(cmd_rx);
            true
        });
        assert!(sessions.lock().contains_key(&src1), "admitted UDP flow creates session");
        let mut rx = rx.expect("admitted flow spawns owner task");
        assert!(matches!(rx.try_recv(), Ok(SessionCmd::Send { .. })));

        // 已有会话不受 hook 后续拒绝影响（也不重复调用 hook）。
        allow.store(false, Ordering::SeqCst);
        admit_udp_packet(&sessions, src1, make_cmd(), Some(&slot), |_, _| {
            panic!("existing session must reuse without spawning");
        });
        assert!(matches!(rx.try_recv(), Ok(SessionCmd::Send { .. })));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "existing UDP flow must not re-run admission hook"
        );
        assert_eq!(sessions.lock().len(), 1);

        // 新 src 仍被拒；清除 hook 后放行。
        admit_udp_packet(&sessions, src2, make_cmd(), Some(&slot), |_, _| {
            panic!("rejected new flow must not spawn");
        });
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(sessions.lock().len(), 1);
        slot.replace(Arc::new(None));
        let mut rx2 = None;
        admit_udp_packet(&sessions, src2, make_cmd(), Some(&slot), |_, cmd_rx| {
            rx2 = Some(cmd_rx);
            true
        });
        assert!(rx2.is_some(), "cleared hook admits new flow");
        assert_eq!(calls.load(Ordering::SeqCst), 3, "cleared hook must not be invoked");
        assert_eq!(sessions.lock().len(), 2);
    }

    #[test]
    fn ip_endpoint_to_udp_destination_ipv4() {
        // UDP destination 从 IP+UDP 头的 dst 端提取（不是 socket local endpoint）
        let ep = smoltcp::wire::IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(8, 8, 8, 8)),
            port: 53,
        };
        let dest = ip_endpoint_to_udp_destination(&ep).expect("some dest");
        assert_eq!(
            dest.address(),
            &Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            "udp dest addr must come from IP+UDP header dst, not bound socket"
        );
        assert_eq!(dest.port().value(), 53);
        assert_eq!(dest.network(), Network::UDP);
    }

    #[test]
    fn ip_endpoint_to_udp_destination_ipv6() {
        let ep = smoltcp::wire::IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv6(smoltcp::wire::Ipv6Address::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
            )),
            port: 443,
        };
        let dest = ip_endpoint_to_udp_destination(&ep).expect("some dest");
        assert_eq!(dest.network(), Network::UDP);
        assert_eq!(dest.port().value(), 443);
    }

    /// UDP 端到端 dispatch 路径（bd 9wc acceptance）：
    /// 构造 fake IPv4+UDP 包（src=10.0.0.2:12345, dst=8.8.8.8:53）→ 解析 → dispatch → 验证
    /// dispatcher 收到的 destination 与 IP 头的 dst 一致。
    #[tokio::test]
    async fn udp_dispatch_uses_real_destination_from_ip_header() {
        use parking_lot::Mutex;

        // Capture handler：记录 dispatch 收到的 destination
        #[derive(Debug)]
        struct CaptureHandler(Arc<Mutex<Option<Destination>>>);
        impl DispatchHandler for CaptureHandler {
            fn tag(&self) -> &str {
                "capture"
            }

            fn dispatch(
                &self,
                dest: &Destination,
                _link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
                *self.0.lock() = Some(dest.clone());
                Box::pin(async {})
            }
        }

        let captured = Arc::new(Mutex::new(None::<Destination>));
        let handler: Arc<dyn DispatchHandler> = Arc::new(CaptureHandler(Arc::clone(&captured)));

        // 构造 fake UDP 包：src=10.0.0.2:12345, dst=8.8.8.8:53, payload="dns-query"
        let req = make_test_ipv4_udp_packet([10, 0, 0, 2], 12345, [8, 8, 8, 8], 53, b"dns-query");
        let (meta, payload) = parse_udp_packet(&req).expect("parse fake udp packet");
        assert_eq!(
            meta.dst.addr,
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(8, 8, 8, 8))
        );
        assert_eq!(meta.dst.port, 53);
        assert_eq!(payload, b"dns-query");

        // 把真实 destination (meta.dst) 转 xray Destination，喂给 UdpDispatchSession
        let dest = ip_endpoint_to_udp_destination(&meta.dst).expect("udp dest");
        let mut session = UdpDispatchSession::new(handler);
        session.send_packet(&dest, payload).await.expect("send_packet should succeed");

        // 等 dispatch 跑完（spawn 后给点时间）
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let captured_dest = captured.lock().clone().expect("captured destination");
        assert_eq!(
            captured_dest.address(),
            &Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            "dispatcher must see real destination 8.8.8.8 (from IP header), not local endpoint"
        );
        assert_eq!(captured_dest.port().value(), 53);
        assert_eq!(captured_dest.network(), Network::UDP);
    }

    /// 不同 source src 各自分桶（full-cone NAT 语义）：两个 src 各发一包 → 两路 dispatch。
    #[tokio::test]
    async fn udp_dispatch_full_cone_per_source() {
        use std::collections::HashSet;

        use parking_lot::Mutex;

        #[derive(Debug)]
        struct CaptureHandler(Arc<Mutex<Vec<Destination>>>);
        impl DispatchHandler for CaptureHandler {
            fn tag(&self) -> &str {
                "capture"
            }

            fn dispatch(
                &self,
                dest: &Destination,
                _link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
                self.0.lock().push(dest.clone());
                Box::pin(async {})
            }
        }

        let captured = Arc::new(Mutex::new(Vec::<Destination>::new()));
        let handler: Arc<dyn DispatchHandler> = Arc::new(CaptureHandler(Arc::clone(&captured)));

        let mut session1 = UdpDispatchSession::new(Arc::clone(&handler));
        let mut session2 = UdpDispatchSession::new(Arc::clone(&handler));

        let d1 = Destination::new(
            Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            Port::new(53),
            Network::UDP,
        );
        let d2 = Destination::new(
            Address::IPv4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            Port::new(53),
            Network::UDP,
        );
        session1.send_packet(&d1, b"from-session1").await.expect("s1");
        session2.send_packet(&d2, b"from-session2").await.expect("s2");

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let seen: HashSet<_> = captured
            .lock()
            .iter()
            .map(|d| (format!("{}", d.address()), d.port().value()))
            .collect();
        // 两路 dest 都应被 dispatch 看到（full-cone per-session）
        assert!(seen.contains(&("8.8.8.8".to_string(), 53)));
        assert!(seen.contains(&("1.1.1.1".to_string(), 53)));
    }

    /// 构造测试用 IPv4+UDP 包（与 netstack.rs 中 make_ipv4_udp_packet 等价，避免跨 crate 共享）。
    fn make_test_ipv4_udp_packet(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    /// 构造测试用 IPv6+UDP 包（无扩展头）。
    fn make_test_ipv6_udp_packet(
        src: [u8; 16],
        src_port: u16,
        dst: [u8; 16],
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 40 + 8 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x60; // version 6
        pkt[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[6] = 17; // next header = UDP
        pkt[7] = 64; // hop limit
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
        pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        pkt[44..46].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[48..].copy_from_slice(payload);
        pkt
    }

    /// 构造测试用 IPv4+TCP 包（无校验和——VirtualDevice caps 全 ignored）。
    fn make_test_ipv4_tcp_packet(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
    ) -> Vec<u8> {
        let total = 20 + 20;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&0xFFFFu16.to_be_bytes());
        pkt
    }

    /// 端到端 TCP dispatch 路径（bd ipb5 acceptance）：
    /// 真驱动 smoltcp 三次握手——SYN（dst=公网 IP:443）→ 惰性 listen 注册 →
    /// SYN-ACK（从 TX 读 ISN）→ ACK → Established → handle_socket_events →
    /// dispatch 收到的 destination 与 SYN 的 dst 一致。
    #[tokio::test]
    async fn tcp_syn_handshake_triggers_dispatch_with_real_destination() {
        use parking_lot::Mutex;
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

        #[derive(Debug)]
        struct CaptureHandler(Arc<Mutex<Option<Destination>>>);
        impl DispatchHandler for CaptureHandler {
            fn tag(&self) -> &str {
                "capture"
            }

            fn dispatch(
                &self,
                dest: &Destination,
                _link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
                *self.0.lock() = Some(dest.clone());
                Box::pin(async {})
            }
        }

        let captured = Arc::new(Mutex::new(None::<Destination>));
        let handler: Arc<dyn DispatchHandler> = Arc::new(CaptureHandler(Arc::clone(&captured)));

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<TunNetStack>> =
            Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));

        // TUN 真实形态：SYN 的 dst 是公网 IP（非本机接口地址），依赖 AnyIP 放行
        let syn = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [93, 184, 216, 34],
            443,
            1000,
            0,
            0x02, // SYN
        );

        // 托管口持有到测试末尾：临时值 `&test_scope()` 会在语句结束即 Drop——账本
        // 最后一份强引用消失，spawn 出的 dispatch task 全组 abort（udf 语义），
        // 永远跑不到下面的 sleep。
        let scope = test_scope();

        {
            let mut stack = netstack.lock().await;
            // ① SYN → 惰性注册（与 driver loop 顺序一致：ensure 先于 ingest）
            let dst = parse_tcp_syn_dst(&syn).expect("parse SYN dst");
            stack.ensure_tcp_listen(dst).expect("lazy listen");
            stack.ingest_rx(syn);
            stack.poll(smoltcp::time::Instant::now());

            // ② 从 TX 读 SYN-ACK 的 seq（smoltcp ISN，测试无法预知）
            let tx = stack.drain_tx();
            let synack_seq = tx
                .iter()
                .find(|p| p.len() >= 34 && p[9] == 6 && (p[20 + 13] & 0x12) == 0x12)
                .map(|p| u32::from_be_bytes([p[20 + 4], p[20 + 5], p[20 + 6], p[20 + 7]]))
                .expect("SYN-ACK must be emitted for lazy-listened SYN");

            // ③ ACK 完成握手 → socket Established
            let ack = make_test_ipv4_tcp_packet(
                [10, 0, 0, 2],
                40000,
                [93, 184, 216, 34],
                443,
                1001,
                synack_seq.wrapping_add(1),
                0x10, // ACK
            );
            stack.ingest_rx(ack);
            stack.poll(smoltcp::time::Instant::now());
            let _ = stack.drain_tx();

            // ④ accept → dispatch（票 fnlv：锁内收集事件，锁外建桥）
            let accepted = stack.check_tcp_accepts();
            drop(stack);
            let sref = scope.downgrade();
            dispatch_accepted(
                &netstack,
                accepted,
                &(handler as Arc<dyn DispatchHandler>),
                &sref,
                0,
                Duration::from_secs(1800),
                None,
            )
            .await;
        }

        // dispatch 在 spawn 的 task 里执行，current-thread runtime 需让出让其跑完
        tokio::time::sleep(Duration::from_millis(50)).await;

        // dispatch 同步捕获（CaptureHandler.dispatch 立即写 captured）
        let dest = captured.lock().clone().expect("dispatch must be triggered by handshake");
        assert_eq!(
            dest.address(),
            &Address::IPv4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            "dest must come from SYN dst, not interface address"
        );
        assert_eq!(dest.port().value(), 443);
        assert_eq!(dest.network(), Network::TCP);
    }

    /// 无 listen 注册（无 SYN）时 handle_socket_events 不误触发 dispatch。
    #[tokio::test]
    async fn handle_socket_events_no_listen_no_dispatch() {
        let local = smoltcp::wire::IpCidr::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 1)),
            24,
        );
        let netstack: Arc<AsyncMutex<TunNetStack>> =
            Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));
        let (dispatch, calls) = make_dispatch();

        // 托管口持有到测试末尾（同 `tcp_syn_handshake_triggers_dispatch_*`：临时值会 abort）。
        let scope = test_scope();
        let sref = scope.downgrade();

        {
            let mut stack = netstack.lock().await;
            let accepted = stack.check_tcp_accepts();
            drop(stack);
            dispatch_accepted(
                &netstack,
                accepted,
                &(dispatch as Arc<dyn DispatchHandler>),
                &sref,
                0,
                Duration::from_secs(1800),
                None,
            )
            .await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "no spurious dispatch");
    }

    // ===== 票 #178 验收：准入许可在 relay 四条终止路径上恰好归还一次 =====

    /// 上限 1 的栈（闸容量构造期定死）：「恰好一次」靠它判别——漏归还则下一条连接
    /// 被拒，多归还则第二条被放行。
    fn admission_netstack() -> Arc<AsyncMutex<TunNetStack>> {
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        Arc::new(AsyncMutex::new(TunNetStack::with_established_limit(&[local], 1500, 1)))
    }

    /// TX 批里 SYN-ACK 的 seq（服务端 ISN）。
    fn syn_ack_seq_of(tx: &[Vec<u8>]) -> Option<u32> {
        tx.iter()
            .find(|p| p.len() >= 40 && p[9] == 6 && (p[33] & 0x12) == 0x12)
            .map(|p| u32::from_be_bytes([p[24], p[25], p[26], p[27]]))
    }

    /// 经生产批驱动（[`drive_stack_batch`]）完成一次握手：SYN → SYN-ACK → ACK。
    /// 返回 (accept 事件 0..1 条, 服务端 ISN)。目标固定 1.1.1.1:443（公网 dst，AnyIP 放行）。
    async fn handshake_via_driver(
        netstack: &AsyncMutex<TunNetStack>,
        src_port: u16,
    ) -> (Vec<TcpAcceptEvent>, u32) {
        let syn = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            src_port,
            [1, 1, 1, 1],
            443,
            1000,
            0,
            0x02, // SYN
        );
        let server_isn = {
            let mut stack = netstack.lock().await;
            let (accepted, tx) = drive_stack_batch(&mut stack, vec![syn]);
            assert!(accepted.is_empty(), "SYN 不产生 accept");
            syn_ack_seq_of(&tx).expect("SYN-ACK")
        };
        let ack = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            src_port,
            [1, 1, 1, 1],
            443,
            1001,
            server_isn.wrapping_add(1),
            0x10, // ACK
        );
        let mut stack = netstack.lock().await;
        let (accepted, _) = drive_stack_batch(&mut stack, vec![ack]);
        (accepted, server_isn)
    }

    async fn active_established(netstack: &AsyncMutex<TunNetStack>) -> usize {
        netstack.lock().await.established_tcp_gate().active()
    }

    /// 等到准入闸在账数归零（relay 已归还许可）；超时即失败。
    async fn wait_permit_released(netstack: &AsyncMutex<TunNetStack>) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while active_established(netstack).await != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("relay 结束后许可必须归还");
    }

    /// 「恰好一次」判据：归还后容量恰为上限 1——下一条连接可准入、再一条被拒。
    async fn assert_capacity_restored_exactly_once(netstack: &AsyncMutex<TunNetStack>) {
        let (first, _) = handshake_via_driver(netstack, 60_000).await;
        assert_eq!(first.len(), 1, "漏归还：容量未恢复，新连接被拒");
        let (second, _) = handshake_via_driver(netstack, 60_001).await;
        assert!(second.is_empty(), "多归还：上限 1 的闸放行了第二条");
        assert_eq!(active_established(netstack).await, 1);
    }

    /// 把 Link 攥在手里的 dispatch：relay 的下行写端不 EOF，中继保持存活
    /// （「对端复位」与「任务取消」两条路径用）。
    #[derive(Debug, Default)]
    struct HoldLinkDispatch(std::sync::Mutex<Vec<Link>>);

    impl DispatchHandler for HoldLinkDispatch {
        fn tag(&self) -> &str {
            "hold-link"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: Link,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            self.0.lock().expect("test lock").push(link);
            Box::pin(async {})
        }
    }

    /// 路径 1·正常关闭：dispatch 侧用完 Link 即 drop → relay 读到 EOF → `finish()` →
    /// 许可归还、socket 摘除。
    #[tokio::test]
    async fn established_permit_released_when_dispatch_side_closes() {
        let netstack = admission_netstack();
        let owner = test_scope();
        let sref = owner.downgrade();
        // dispatch 立即返回 ⇒ Link 随之 drop。
        let (dispatch, calls) = make_dispatch();

        let (accepted, _) = handshake_via_driver(&netstack, 40001).await;
        dispatch_accepted(
            &netstack,
            accepted,
            &(dispatch as Arc<dyn DispatchHandler>),
            &sref,
            0,
            Duration::from_secs(1800),
            None,
        )
        .await;
        assert_eq!(active_established(&netstack).await, 1, "relay 存活期间许可被持有");

        wait_permit_released(&netstack).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "连接确实派发过");
        assert_eq!(netstack.lock().await.socket_count(), 1, "正常关闭后只剩 ICMP socket");
        assert_capacity_restored_exactly_once(&netstack).await;
    }

    /// 路径 2·错误结束（TUN 侧对端复位）：RST 让 smoltcp socket 转 Closed → relay
    /// `recv_from_smoltcp` 判关闭 → `finish()` → 许可归还、socket 摘除。
    #[tokio::test]
    async fn established_permit_released_when_peer_resets() {
        let netstack = admission_netstack();
        let owner = test_scope();
        let sref = owner.downgrade();
        let dispatch: Arc<dyn DispatchHandler> = Arc::new(HoldLinkDispatch::default());

        let (accepted, server_isn) = handshake_via_driver(&netstack, 40002).await;
        dispatch_accepted(
            &netstack,
            accepted,
            &dispatch,
            &sref,
            0,
            Duration::from_secs(1800),
            None,
        )
        .await;
        assert_eq!(active_established(&netstack).await, 1, "relay 存活期间许可被持有");

        let rst = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40002,
            [1, 1, 1, 1],
            443,
            1002,
            server_isn.wrapping_add(1),
            0x04, // RST
        );
        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(rst);
            stack.poll(smoltcp::time::Instant::now());
        }
        wait_permit_released(&netstack).await;
        assert_eq!(netstack.lock().await.socket_count(), 1, "复位后 socket 已摘除");
        assert_capacity_restored_exactly_once(&netstack).await;
    }

    /// 路径 3·spawn 失败：托管口已归零（弱引用升不起来）→ relay 任务拒发 → 携许可的
    /// relay future 当场 Drop，socket 摘除，不派发。
    #[tokio::test]
    async fn established_permit_released_when_relay_spawn_is_refused() {
        let netstack = admission_netstack();
        let owner = test_scope();
        let sref = owner.downgrade();
        let (dispatch, calls) = make_dispatch();
        // 账本归零 ⇒ 弱引用 spawn 拒发（同 `tun_scope_has_no_self_reference` 的判据）。
        drop(owner);

        let (accepted, _) = handshake_via_driver(&netstack, 40003).await;
        dispatch_accepted(
            &netstack,
            accepted,
            &(dispatch as Arc<dyn DispatchHandler>),
            &sref,
            0,
            Duration::from_secs(1800),
            None,
        )
        .await;
        assert_eq!(active_established(&netstack).await, 0, "拒发路径必须同步归还许可");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "relay 没起来，不得派发");
        assert_eq!(netstack.lock().await.socket_count(), 1, "拒发路径摘除 socket");
        assert_capacity_restored_exactly_once(&netstack).await;
    }

    /// 路径 4·任务取消（TUN 关闭：托管账本归零后 udf FxScope 取消在途 relay task）：
    /// relay future 被丢弃，RAII 守卫随之归还许可——取消不经过 `finish()`。
    #[tokio::test]
    async fn established_permit_released_when_relay_task_is_cancelled() {
        let netstack = admission_netstack();
        let owner = test_scope();
        let sref = owner.downgrade();
        let dispatch: Arc<dyn DispatchHandler> = Arc::new(HoldLinkDispatch::default());

        let (accepted, _) = handshake_via_driver(&netstack, 40004).await;
        dispatch_accepted(
            &netstack,
            accepted,
            &dispatch,
            &sref,
            0,
            Duration::from_secs(1800),
            None,
        )
        .await;
        // 让 relay 起跑并进入等待（它每个 tick 轮询一次栈）。
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(active_established(&netstack).await, 1, "relay 存活期间许可被持有");

        drop(owner);
        wait_permit_released(&netstack).await;
        assert_capacity_restored_exactly_once(&netstack).await;
    }

    /// 路径 5·空闲超时（GH #177）：双向无数据超过阈值 → relay 主动 `finish()` → 许可归还。
    /// 与准入闸互补：空闲连接不会长期占着准入位。
    #[tokio::test]
    async fn established_permit_released_on_idle_timeout() {
        let netstack = admission_netstack();
        let owner = test_scope();
        let sref = owner.downgrade();
        let dispatch: Arc<dyn DispatchHandler> = Arc::new(HoldLinkDispatch::default());

        let (accepted, _) = handshake_via_driver(&netstack, 40005).await;
        dispatch_accepted(
            &netstack,
            accepted,
            &dispatch,
            &sref,
            0,
            Duration::from_millis(200),
            None,
        )
        .await;
        assert_eq!(active_established(&netstack).await, 1, "relay 存活期间许可被持有");

        wait_permit_released(&netstack).await;
        assert_eq!(netstack.lock().await.socket_count(), 1, "空闲关闭后 socket 已摘除");
        assert_capacity_restored_exactly_once(&netstack).await;
    }

    /// p14e/8gr6：超过配置空闲阈值的 session 被 sweep 淘汰，最近活跃的不动；
    /// 淘汰后 entry 的 cmd_tx 随 Arc 释放而 drop，owner task 收到 channel 关闭
    /// 自动退出（会话回收闭环）。直接插旧戳驱动，不等真实阈值。
    #[tokio::test]
    async fn sweep_drops_idle_keeps_recent_and_owner_task_exits() {
        #[derive(Debug)]
        struct StubDispatch;
        #[async_trait::async_trait]
        impl DispatchHandler for StubDispatch {
            fn tag(&self) -> &str {
                "stub"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
                Box::pin(async {})
            }
        }
        let dispatch: Arc<dyn DispatchHandler> = Arc::new(StubDispatch);
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));

        let old_ep = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 1)),
            1234,
        );
        let new_ep = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 2)),
            1235,
        );

        // idle entry 绑定一个真实 owner task，验证回收闭环
        let (cmd_tx, cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let (reply_tx, _reply_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let old_entry = Arc::new(UdpSessionEntry {
            cmd_tx,
            src: old_ep,
            last_used_nanos: AtomicI64::new(0), // 远古
        });
        let owner = xray_common::testing::spawn(
            "dispatch",
            run_udp_session(
                Arc::clone(&dispatch),
                cmd_rx,
                reply_tx,
                old_ep,
                smoltcp::wire::IpEndpoint::new(
                    smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(8, 8, 8, 8)),
                    53,
                ),
                Arc::clone(&failed),
                Arc::clone(&sessions),
                Arc::downgrade(&old_entry),
                0,
                1500,
            ),
        );
        let (cmd_tx_new, _cmd_rx_new) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        {
            let mut m = sessions.lock();
            m.insert(old_ep, Arc::clone(&old_entry));
            m.insert(
                new_ep,
                Arc::new(UdpSessionEntry {
                    cmd_tx: cmd_tx_new,
                    src: new_ep,
                    last_used_nanos: AtomicI64::new(now_nanos()),
                }),
            );
        }
        // 生产路径里 map 是 cmd_tx 的唯一持有者（entry 的局部强引用随
        // handle_udp_packet 返回而释放）；测试同理——否则 cmd_tx 不会随
        // sweep 摘除条目而释放，owner task 收不到 channel 关闭。
        drop(old_entry);

        sweep_udp_sessions(&sessions, Duration::from_secs(60));

        {
            let m = sessions.lock();
            assert!(m.contains_key(&new_ep), "recent entry preserved");
            assert!(!m.contains_key(&old_ep), "idle entry swept");
        }
        // cmd_tx 已随 entry 释放 → owner task 必须退出（会话回收闭环）
        tokio::time::timeout(Duration::from_millis(500), owner)
            .await
            .expect("owner task must exit after sweep (cmd_tx dropped)")
            .expect("owner task join");
    }

    /// GH #177：sweep 阈值取配置 `idleTimeout`——同一批会话在 10s 阈值下全保留，
    /// 3s 阈值下只淘汰 5s 未活动的；0 立即淘汰，超大阈值永不过期。
    #[test]
    fn sweep_threshold_follows_configured_idle_timeout() {
        fn endpoint(last_octet: u8, port: u16) -> IpEndpoint {
            IpEndpoint::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(
                    10, 0, 0, last_octet,
                )),
                port,
            )
        }
        fn insert(sessions: &UdpSessions, ep: IpEndpoint, last_used_nanos: i64) {
            let (cmd_tx, _cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
            sessions.lock().insert(
                ep,
                Arc::new(UdpSessionEntry {
                    cmd_tx,
                    src: ep,
                    last_used_nanos: AtomicI64::new(last_used_nanos),
                }),
            );
        }

        let now = now_nanos();
        let stale = endpoint(1, 1234);
        let fresh = endpoint(2, 1234);
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        insert(&sessions, stale, now - 5_000_000_000);
        insert(&sessions, fresh, now - 1_000_000_000);

        // 10s 阈值：5s/1s 未活动都还在
        sweep_udp_sessions(&sessions, Duration::from_secs(10));
        {
            let map = sessions.lock();
            assert!(map.contains_key(&stale) && map.contains_key(&fresh), "10s keeps both");
        }
        // 3s 阈值：只淘汰 5s 未活动的
        sweep_udp_sessions(&sessions, Duration::from_secs(3));
        {
            let map = sessions.lock();
            assert!(!map.contains_key(&stale), "3s evicts the 5s-idle session");
            assert!(map.contains_key(&fresh), "3s keeps the 1s-idle session");
        }

        // 0 = 立即到期（Go `signal.SetTimeout(0)` 语义）
        let zero_sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        insert(&zero_sessions, stale, now_nanos() - 1_000_000);
        sweep_udp_sessions(&zero_sessions, Duration::ZERO);
        assert!(!zero_sessions.lock().contains_key(&stale), "zero evicts immediately");

        // 超大阈值 = 永不过期（i64 纳秒饱和）
        let huge_sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        insert(&huge_sessions, stale, 0);
        sweep_udp_sessions(&huge_sessions, Duration::from_secs(u64::MAX));
        assert!(huge_sessions.lock().contains_key(&stale), "huge threshold never expires");
    }

    /// GH #129 测试注入点的 RAII 安装器：用例结束即摘除，不污染并行用例。
    struct AdmissionHookGuard;

    impl Drop for AdmissionHookGuard {
        fn drop(&mut self) {
            *UDP_ADMISSION_HOOK.lock() = None;
        }
    }

    fn install_admission_hook(hook: impl Fn() + Send + Sync + 'static) -> AdmissionHookGuard {
        *UDP_ADMISSION_HOOK.lock() = Some(Arc::new(hook));
        AdmissionHookGuard
    }

    fn udp_test_endpoint(last_octet: u8, port: u16) -> IpEndpoint {
        IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, last_octet)),
            port,
        )
    }

    /// GH #129：空闲清扫与入队串行化在同一把 sessions 锁内。
    ///
    /// 在准入的「会话已定位、尚未入队」时刻并发触发一轮清扫：清扫线程必须等整次
    /// 准入（入队 + 时间戳刷新）释放锁才拿得到锁，因而看到刷新后的时间戳、保留
    /// 会话；包由仍在 map 里的会话接纳。改前该时刻在锁外 ⇒ 清扫按旧时间戳摘除
    /// 会话，包被已 detach 的旧会话接纳。
    #[test]
    fn udp_admission_and_sweep_are_serialized_on_session_map() {
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let src = udp_test_endpoint(9, 7777);
        let dst = udp_test_endpoint(8, 53);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let stale = Arc::new(UdpSessionEntry {
            cmd_tx,
            src,
            last_used_nanos: AtomicI64::new(0), // 早已空闲
        });
        sessions.lock().insert(src, Arc::clone(&stale));
        // 生产路径里 map 是 cmd_tx 的唯一持有者（测试同理，见 sweep 用例）。
        drop(stale);

        let swept = Arc::new(ParkMutex::new(None::<std::thread::JoinHandle<()>>));
        let swept_flag = Arc::new(AtomicBool::new(false));
        let hook_slot = Arc::clone(&swept);
        let hook_flag = Arc::clone(&swept_flag);
        let sweep_sessions = Arc::clone(&sessions);
        // 注入点是进程级：只认安装线程的准入（并行的其他用例走 admit 时不触发）。
        let owner_thread = std::thread::current().id();
        let _hook = install_admission_hook(move || {
            if std::thread::current().id() != owner_thread {
                return;
            }
            let sessions = Arc::clone(&sweep_sessions);
            let done = Arc::clone(&hook_flag);
            *hook_slot.lock() = Some(std::thread::spawn(move || {
                sweep_udp_sessions(&sessions, Duration::from_secs(60));
                done.store(true, Ordering::Release);
            }));
            // 改前：该点在 sessions 锁外，清扫线程能抢在入队前把会话摘除（RED）；
            // 改后：清扫阻塞在同一把锁上等到超时，随后看到的已是刷新后的时间戳。
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            while !swept_flag.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::yield_now();
            }
        });

        let dest = ip_endpoint_to_udp_destination(&dst).expect("udp dest");
        admit_udp_packet(
            &sessions,
            src,
            SessionCmd::Send { dest, payload: Bytes::copy_from_slice(&[7u8; 8]) },
            None,
            |_, _| panic!("must reuse the mapped session, not create a new one"),
        );

        assert!(
            matches!(cmd_rx.try_recv(), Ok(SessionCmd::Send { .. })),
            "packet accepted by the mapped session"
        );
        swept.lock().take().expect("admission hook must fire").join().expect("sweeper thread");
        assert!(
            sessions.lock().contains_key(&src),
            "sweep must observe the refreshed timestamp and keep the session"
        );
    }

    /// GH #129 对照：会话确实空闲到阈值之外时清扫照常回收；其后的包必须建新
    /// 会话，已 detach 的旧会话一包也不接（不为修正确性把清扫打死）。
    #[test]
    fn swept_idle_session_is_replaced_not_reused() {
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let src = udp_test_endpoint(11, 7778);
        let dst = udp_test_endpoint(8, 53);
        let (cmd_tx, mut old_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let old = Arc::new(UdpSessionEntry {
            cmd_tx,
            src,
            last_used_nanos: AtomicI64::new(0), // 早已空闲
        });
        sessions.lock().insert(src, Arc::clone(&old));
        drop(old);

        sweep_udp_sessions(&sessions, Duration::from_secs(60));
        assert!(!sessions.lock().contains_key(&src), "idle session recycled");

        let mut replacement: Option<(Arc<UdpSessionEntry>, mpsc::Receiver<SessionCmd>)> = None;
        let dest = ip_endpoint_to_udp_destination(&dst).expect("udp dest");
        admit_udp_packet(
            &sessions,
            src,
            SessionCmd::Send { dest, payload: Bytes::copy_from_slice(&[9u8; 4]) },
            None,
            |entry, rx| {
                replacement = Some((Arc::clone(entry), rx));
                true
            },
        );

        let (entry, mut new_rx) = replacement.expect("replacement session created");
        assert!(
            matches!(new_rx.try_recv(), Ok(SessionCmd::Send { .. })),
            "packet admitted by the replacement session"
        );
        assert!(
            matches!(old_rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)),
            "detached session must receive nothing"
        );
        let map = sessions.lock();
        let current = map.get(&src).expect("replacement session published");
        assert!(Arc::ptr_eq(current, &entry), "map points at the replacement session");
    }

    /// GH #177：扫描间隔由阈值推导（半周期，夹在 [100ms, 30s]）。
    #[test]
    fn sweep_interval_derived_from_idle_timeout() {
        assert_eq!(sweep_interval(Duration::ZERO), UDP_SESSION_SWEEP_MIN);
        assert_eq!(sweep_interval(Duration::from_secs(1)), Duration::from_millis(500));
        assert_eq!(sweep_interval(Duration::from_secs(600)), UDP_SESSION_SWEEP_MAX);
    }

    /// GH #177：TCP 中继空闲判定边界——0 立即到期，超大阈值恒不过期。
    #[test]
    fn relay_idle_boundary_zero_and_huge() {
        let now = xray_frame::compat::clock().now_instant();
        assert!(relay_idle_expired(now, Duration::ZERO));
        assert!(!relay_idle_expired(now, Duration::from_secs(u64::MAX)));
    }

    /// GH #179：显式空串与缺省都按「不绑卡」处理；`auto`/固定名仍生效。
    #[test]
    fn empty_auto_outbounds_interface_disables_binding() {
        for json in [r#"{"autoOutboundsInterface":""}"#, "{}"] {
            let cfg = StackOptions::parse_json(json.as_bytes()).unwrap();
            assert_eq!(outbound_iface_mode(&cfg), None, "{json}");
        }
        let auto = StackOptions::parse_json(br#"{"autoOutboundsInterface":"auto"}"#).unwrap();
        assert_eq!(outbound_iface_mode(&auto), Some("auto"));
        let fixed = StackOptions::parse_json(br#"{"autoOutboundsInterface":"eth0"}"#).unwrap();
        assert_eq!(outbound_iface_mode(&fixed), Some("eth0"));
        let implied =
            StackOptions::parse_json(br#"{"autoSystemRoutingTable":["0.0.0.0/0"]}"#).unwrap();
        assert_eq!(outbound_iface_mode(&implied), Some("auto"));
    }

    /// 票 8gr6 断言 1：对端不应答（recv 挂死）时，同 src 第二包必须在 1s 内
    /// 送达 outbound——channel 化后 send 与 recv 无互斥，不再排队等锁。
    #[tokio::test]
    async fn udp_second_packet_reaches_outbound_while_recv_blackholed() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Debug)]
        struct BlackholeHandler {
            req_bytes: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl DispatchHandler for BlackholeHandler {
            fn tag(&self) -> &str {
                "blackhole"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
                let req_bytes = Arc::clone(&self.req_bytes);
                Box::pin(async move {
                    let mut reader = link.reader;
                    // 黑洞不写响应，但必须显式持有写端：edition 2021 disjoint
                    // capture 只捕获用到的 link.reader，link.writer 若不 move
                    // 进 future 会在 dispatch() 返回时随临时值 drop → resp 半边
                    // EOF → recv_packet Ok(None)，黑洞前提被破坏。
                    let _writer = link.writer;
                    loop {
                        match reader.read_multi_buffer().await {
                            Ok(mb) => {
                                req_bytes.fetch_add(mb.len(), Ordering::Relaxed);
                                if mb.is_empty() {
                                    // EOF 兜底：避免空转烧 CPU
                                    tokio::time::sleep(Duration::from_millis(1)).await;
                                }
                            },
                            Err(_) => return,
                        }
                    }
                })
            }
        }

        let req_bytes = Arc::new(AtomicUsize::new(0));
        let dispatch: Arc<dyn DispatchHandler> =
            Arc::new(BlackholeHandler { req_bytes: Arc::clone(&req_bytes) });

        let src = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 2)),
            12345,
        );
        let dst = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(8, 8, 8, 8)),
            53,
        );
        let dest = ip_endpoint_to_udp_destination(&dst).expect("udp dest");

        let (cmd_tx, cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let (reply_tx, _reply_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let entry = Arc::new(UdpSessionEntry {
            cmd_tx: cmd_tx.clone(),
            src,
            last_used_nanos: AtomicI64::new(now_nanos()),
        });
        let _owner = xray_common::testing::spawn(
            "dispatch",
            run_udp_session(
                dispatch,
                cmd_rx,
                reply_tx,
                src,
                dst,
                failed,
                sessions,
                Arc::downgrade(&entry),
                0,
                1500,
            ),
        );

        let payload = bytes::Bytes::from(vec![0xABu8; 100]);
        cmd_tx
            .send(SessionCmd::Send { dest: dest.clone(), payload: payload.clone() })
            .await
            .expect("send pkt1");
        // 等首包 establish link 后再发第二包
        tokio::time::sleep(Duration::from_millis(50)).await;
        cmd_tx.send(SessionCmd::Send { dest, payload }).await.expect("send pkt2");

        // 两帧合计保守下限：2 × (2B len + 100B payload) = 204；XUDP 帧头
        // （meta 序列化）远小于 payload，单帧不可能达到 204。
        const TWO_FRAMES_MIN: usize = 204;
        let delivered = tokio::time::timeout(Duration::from_secs(1), async {
            while req_bytes.load(Ordering::Relaxed) < TWO_FRAMES_MIN {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            delivered.is_ok(),
            "second packet must reach outbound within 1s while recv is blackholed, got {} bytes",
            req_bytes.load(Ordering::Relaxed)
        );
    }

    /// 票 x1fz：真实构造家族不匹配——v4 TUN 客户端会话（src=v4）把请求发往
    /// v6 上游（destinationOverride 双栈域名解析到 v6 的响应侧拓扑），outbound
    /// 回帧 source=v6。handler 原样回显请求帧（帧 target=v6 上游）即天然构造
    /// 出该形态，零手工造帧。旧实现在 build_udp_response panic → owner task
    /// 死、cmd_tx 僵尸到 sweep；新语义必须：不匹配包丢弃 + 会话存活 +
    /// 后续请求照常处理。Go 同位：proxy/tun/stack.go:347-351 sendUDP
    /// `srcIP.Is4() != dstIP.Is4()` → 返回 error 丢包。
    #[tokio::test]
    async fn udp_session_survives_cross_family_upstream_reply() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Debug)]
        struct EchoReplier {
            req_bytes: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl DispatchHandler for EchoReplier {
            fn tag(&self) -> &str {
                "echo-replier"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
                let req_bytes = Arc::clone(&self.req_bytes);
                Box::pin(async move {
                    // reader/writer 都 move 进 future：writer 随临时值 drop 会让
                    // resp 半边 EOF，回声前提被破坏（同 BlackholeHandler 注释）
                    let mut reader = link.reader;
                    let mut writer = link.writer;
                    use xray_buf::io::Writer;
                    loop {
                        match reader.read_multi_buffer().await {
                            Ok(mb) => {
                                if mb.is_empty() {
                                    tokio::time::sleep(Duration::from_millis(1)).await;
                                    continue;
                                }
                                req_bytes.fetch_add(mb.len(), Ordering::Relaxed);
                                // XUDP 首帧需连续字节（P1 收口点，同 dispatcher EchoHandler）
                                #[allow(
                                    clippy::disallowed_methods,
                                    reason = "XUDP 首帧需连续字节（协议缝）：扁平化后随单次写入交池化 MultiBuffer，非热路径逐块拷贝"
                                )]
                                let bytes = mb.to_vec();
                                let mut out = xray_buf::multi::MultiBuffer::new();
                                out.merge_bytes(&bytes);
                                if writer.write_multi_buffer(out).await.is_err() {
                                    return;
                                }
                            },
                            Err(_) => return,
                        }
                    }
                })
            }
        }

        let req_bytes = Arc::new(AtomicUsize::new(0));
        let dispatch: Arc<dyn DispatchHandler> =
            Arc::new(EchoReplier { req_bytes: Arc::clone(&req_bytes) });

        let src = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 2)),
            12345,
        );
        // 双栈域名解析到 v6 上游的 destinationOverride 形态：请求 dst 为 v6
        let dst = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv6(smoltcp::wire::Ipv6Address::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
            )),
            443,
        );
        let dest = ip_endpoint_to_udp_destination(&dst).expect("udp dest");

        let (cmd_tx, cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let (reply_tx, mut reply_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let entry = Arc::new(UdpSessionEntry {
            cmd_tx: cmd_tx.clone(),
            src,
            last_used_nanos: AtomicI64::new(now_nanos()),
        });
        let owner = xray_common::testing::spawn(
            "dispatch",
            run_udp_session(
                dispatch,
                cmd_rx,
                reply_tx,
                src,
                dst,
                failed,
                sessions,
                Arc::downgrade(&entry),
                0,
                1500,
            ),
        );

        let payload = bytes::Bytes::from(vec![0xABu8; 100]);
        cmd_tx
            .send(SessionCmd::Send { dest: dest.clone(), payload: payload.clone() })
            .await
            .expect("send pkt1");
        // 等回声帧（source=v6）进入 session 家族门：旧代码此处 panic 杀死 owner
        let frame_min = 2 + payload.len();
        tokio::time::timeout(Duration::from_secs(1), async {
            while req_bytes.load(Ordering::Relaxed) < frame_min {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("first request must reach handler within 1s");
        tokio::time::sleep(Duration::from_millis(100)).await; // 留出回声处理窗

        assert!(
            !owner.is_finished(),
            "owner task must survive a cross-family upstream reply (old code panicked here)"
        );
        assert!(
            reply_rx.try_recv().is_err(),
            "cross-family reply must be dropped, not written back to tun"
        );
        // 会话存活的正向证明：第二包照常出站、owner 仍活着、回声仍被丢弃
        cmd_tx.send(SessionCmd::Send { dest, payload }).await.expect("send pkt2");
        let two_frames_min = 2 * frame_min;
        tokio::time::timeout(Duration::from_secs(1), async {
            while req_bytes.load(Ordering::Relaxed) < two_frames_min {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("second request must reach handler within 1s");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!owner.is_finished(), "session must keep serving after the drop");
        assert!(
            reply_rx.try_recv().is_err(),
            "no cross-family datagram may reach the tun write-back"
        );
    }

    /// 票 fnlv 契约 1：整批单临界区语义等价——[SYN, ACK] 同批（或分批）drive
    /// 完成三次握手，accept 事件由批尾统一收集；批驱动（锁内）期间 dispatch
    /// 零触发，建桥 spawn 只发生在锁外 dispatch_accepted。
    #[tokio::test]
    async fn batch_drive_completes_handshake_and_defers_spawn_out_of_lock() {
        use parking_lot::Mutex;
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

        #[derive(Debug)]
        struct CaptureHandler(Arc<Mutex<Option<Destination>>>);
        impl DispatchHandler for CaptureHandler {
            fn tag(&self) -> &str {
                "capture"
            }

            fn dispatch(
                &self,
                dest: &Destination,
                _link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
                *self.0.lock() = Some(dest.clone());
                Box::pin(async {})
            }
        }

        let captured = Arc::new(Mutex::new(None::<Destination>));
        let handler: Arc<dyn DispatchHandler> = Arc::new(CaptureHandler(Arc::clone(&captured)));

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<TunNetStack>> =
            Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));

        // 批 1：SYN 单包批 → 批尾一次 poll 出 SYN-ACK（GRO 批读聚合形态）
        let syn = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [93, 184, 216, 34],
            443,
            1000,
            0,
            0x02, // SYN
        );
        let (accepted1, tx) = {
            let mut stack = netstack.lock().await;
            drive_stack_batch(&mut stack, vec![syn.to_vec()])
        };
        assert!(accepted1.is_empty(), "SYN alone must not accept");
        let synack_seq = tx
            .iter()
            .find(|p| p.len() >= 34 && p[9] == 6 && (p[20 + 13] & 0x12) == 0x12)
            .map(|p| u32::from_be_bytes([p[20 + 4], p[20 + 5], p[20 + 6], p[20 + 7]]))
            .expect("SYN-ACK must be emitted at batch end");
        assert!(!captured.lock().is_some(), "no dispatch inside critical section");

        // 批 2：ACK 完成握手 → accept 事件批尾收集
        let ack = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [93, 184, 216, 34],
            443,
            1001,
            synack_seq.wrapping_add(1),
            0x10, // ACK
        );
        let (accepted2, _) = {
            let mut stack = netstack.lock().await;
            drive_stack_batch(&mut stack, vec![ack.to_vec()])
        };
        assert_eq!(accepted2.len(), 1, "accept collected once per batch");

        // 托管口持有到测试末尾：临时值 `&test_scope()` 会在语句结束即 Drop——账本
        // 最后一份强引用消失，锁外 spawn 的 dispatch task 全组 abort（udf 语义），
        // 跑不到下面的 sleep。
        let scope = test_scope();
        let sref = scope.downgrade();
        // 锁外建桥 → dispatch 收到 SYN 的 dst（与真实 driver loop 两段式一致）
        dispatch_accepted(
            &netstack,
            accepted2,
            &handler,
            &sref,
            0,
            Duration::from_secs(1800),
            None,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let dest = captured.lock().clone().expect("dispatch must fire from lock-external bridge");
        assert_eq!(dest.address(), &Address::IPv4(std::net::Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(dest.port().value(), 443);
        assert_eq!(dest.network(), Network::TCP);
    }

    /// 票 fnlv 契约 2：拆分后各锁职责单一 + 并发无死锁（带 deadline）——
    /// driver 批驱动（poll+drain）与 TunTcpRelay 轮询（send/recv）并发抢同一
    /// netstack 锁，用户数据经 relay 进 socket、被 driver 排进 TX 的完整一轮
    /// 必须在 deadline 内完成；持锁跨 await 或锁序颠倒都会撞死 deadline。
    #[tokio::test]
    async fn concurrent_batch_drive_and_relay_no_deadlock() {
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<TunNetStack>> =
            Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));

        // 真实握手造一条 Established 连接：SYN 批 → ACK 批 → accept
        let syn =
            make_test_ipv4_tcp_packet([10, 0, 0, 2], 40000, [93, 184, 216, 34], 443, 1000, 0, 0x02);
        let synack_seq = {
            let mut stack = netstack.lock().await;
            let (_, tx) = drive_stack_batch(&mut stack, vec![syn.to_vec()]);
            tx.iter()
                .find(|p| p.len() >= 34 && p[9] == 6 && (p[20 + 13] & 0x12) == 0x12)
                .map(|p| u32::from_be_bytes([p[20 + 4], p[20 + 5], p[20 + 6], p[20 + 7]]))
                .expect("SYN-ACK")
        };
        let ack = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [93, 184, 216, 34],
            443,
            1001,
            synack_seq.wrapping_add(1),
            0x10,
        );
        let (accepted, _) = {
            let mut stack = netstack.lock().await;
            drive_stack_batch(&mut stack, vec![ack.to_vec()])
        };
        assert_eq!(accepted.len(), 1);
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;

        // 与真实 driver loop 同形态建 relay（duplex 两端 + 同一把锁）
        let (client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: Duration::from_secs(1800),
            last_activity: xray_frame::compat::clock().now_instant(),
            upstream_eof: false,
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
        };
        xray_common::testing::spawn("concurrent-batch-drive-and-relay-no-deadlock", relay.run());
        // 消费端保活：relay_to_client 的对端不被 drop → relay 收方向不 EOF
        let _relay_sink = xray_common::testing::spawn(
            "concurrent-batch-drive-and-relay-no-deadlock",
            async move {
                let mut sink = vec![0u8; 64];
                while let Ok(n) = client_from_relay.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            },
        );

        // driver 侧：循环批驱动（锁内 poll+drain），检到 payload 包置位。
        // 空批 drive = 纯 timer tick 形态，与 relay 轮询交错抢锁。
        let tx_has_payload = Arc::new(AtomicBool::new(false));
        let driver = {
            let netstack = Arc::clone(&netstack);
            let tx_has_payload = Arc::clone(&tx_has_payload);
            xray_common::testing::spawn(
                "concurrent-batch-drive-and-relay-no-deadlock",
                async move {
                    let empty: Vec<Vec<u8>> = Vec::new();
                    for _ in 0..500 {
                        let (accepted, tx) = {
                            let mut stack = netstack.lock().await;
                            drive_stack_batch(&mut stack, empty.clone())
                        };
                        debug_assert!(accepted.is_empty());
                        if tx.iter().any(|p| p.len() > 40) {
                            tx_has_payload.store(true, Ordering::SeqCst);
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                },
            )
        };

        // 用户数据经 relay 写入 smoltcp socket（relay.send_to_smoltcp 抢锁）
        let mut user = client_to_relay;
        user.write_all(b"ping").await.expect("write to relay");
        user.flush().await.expect("flush to relay");

        // deadline 内用户数据必须被 driver 从 socket 排进 TX（无死锁证明）
        let completed = tokio::time::timeout(Duration::from_secs(5), async {
            while !tx_has_payload.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            completed.is_ok(),
            "deadlock suspected: relay→socket data never reached TX within 5s"
        );
        driver.await.expect("driver task join");
    }

    /// 票 euv9：cmd 队列满载时入队必须同步返回（try_send 不 await 不挂起）
    /// 且丢包计数递增——内存硬顶的行为契约。
    #[test]
    fn full_cmd_queue_drops_without_blocking_and_counts() {
        let before = UDP_CMD_DROPPED_TOTAL.load(Ordering::Relaxed);
        let dst = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(8, 8, 8, 8)),
            53,
        );
        let dest = ip_endpoint_to_udp_destination(&dst).expect("udp dest");
        let (tx, rx) = mpsc::channel::<SessionCmd>(1);
        assert!(matches!(
            try_enqueue_cmd(
                &tx,
                SessionCmd::Send { dest: dest.clone(), payload: Bytes::from_static(b"x") },
            ),
            CmdEnqueue::Enqueued
        ));
        // 队列已满：同步函数直接返回即"不阻塞"证明；第二包被丢弃且计数 +1。
        assert!(matches!(
            try_enqueue_cmd(&tx, SessionCmd::Send { dest, payload: Bytes::from_static(b"y") }),
            CmdEnqueue::Dropped
        ));
        assert_eq!(UDP_CMD_DROPPED_TOTAL.load(Ordering::Relaxed), before + 1);
        // owner task 退出（channel 关闭）必须与「满」区分开：满 = 丢包即止，
        // 关 = 条目作废要重建（GH #132）。
        drop(rx);
        assert!(matches!(
            try_enqueue_cmd(
                &tx,
                SessionCmd::Send {
                    dest: ip_endpoint_to_udp_destination(&dst).expect("udp dest"),
                    payload: Bytes::from_static(b"z"),
                },
            ),
            CmdEnqueue::Closed
        ));
        assert_eq!(
            UDP_CMD_DROPPED_TOTAL.load(Ordering::Relaxed),
            before + 1,
            "channel 关闭不算丢包（会话已死，包由重建路径重新投递）"
        );
    }

    /// 票 euv9：reply 队列满载 → 丢包计数 +1；写回端 drop 后报 Closed
    /// （owner task 据此终结会话，保持原回收语义）。
    #[test]
    fn full_reply_queue_drops_and_closed_is_reported() {
        let before = UDP_REPLY_DROPPED_TOTAL.load(Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
        assert!(matches!(try_enqueue_reply(&tx, vec![1]), ReplyEnqueue::Enqueued));
        assert!(matches!(try_enqueue_reply(&tx, vec![2]), ReplyEnqueue::Dropped));
        assert_eq!(UDP_REPLY_DROPPED_TOTAL.load(Ordering::Relaxed), before + 1);
        drop(rx);
        assert!(matches!(try_enqueue_reply(&tx, vec![3]), ReplyEnqueue::Closed));
    }

    /// AI10：带 payload 的 IPv4+TCP 数据包（PSH+ACK），独立于
    /// [`make_test_ipv4_tcp_packet`]（后者无 payload 位，5 个既有调用点不动）。
    #[allow(clippy::too_many_arguments)] // 包构造器八参直映 IP/TCP 头字段，测试 helper 非生产签名
    fn make_test_ipv4_tcp_packet_with_payload(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&0xFFFFu16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    /// AI10 回归（accept 后上行转发）：握手 accept 后 TUN 客户端发来的
    /// PSH+ACK payload 必须被 [`TunTcpRelay`] 从 smoltcp socket 读出、写进
    /// Link.reader 侧 duplex（dispatch 消费端读到原字节）。真机故障形态回归
    /// 床：数据滞留 rx 缓冲无人读（curl 经 TUN 超时 0 字节）即本测红。
    #[tokio::test]
    async fn relay_forwards_uplink_payload_to_dispatch_reader_after_accept() {
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<TunNetStack>> =
            Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));

        // 真实握手：SYN → SYN-ACK（读 ISN）→ ACK → accept
        let syn = make_test_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 1, 1, 1], 443, 1000, 0, 0x02);
        let synack_seq = {
            let mut stack = netstack.lock().await;
            let (_, tx) = drive_stack_batch(&mut stack, vec![syn.to_vec()]);
            tx.iter()
                .find(|p| p.len() >= 34 && p[9] == 6 && (p[20 + 13] & 0x12) == 0x12)
                .map(|p| u32::from_be_bytes([p[20 + 4], p[20 + 5], p[20 + 6], p[20 + 7]]))
                .expect("SYN-ACK")
        };
        let ack = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [1, 1, 1, 1],
            443,
            1001,
            synack_seq.wrapping_add(1),
            0x10,
        );
        let (accepted, _) = {
            let mut stack = netstack.lock().await;
            drive_stack_batch(&mut stack, vec![ack.to_vec()])
        };
        assert_eq!(accepted.len(), 1);
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;

        // 与生产 accept_tcp_connection 同形态建 relay（duplex 对 + 同一把锁）
        let (client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        // 保活下行写端：drop 会让 relay.from_client read 到 EOF → relay 提前退出
        let _writer_keepalive = client_to_relay;
        let relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: Duration::from_secs(1800),
            last_activity: xray_frame::compat::clock().now_instant(),
            upstream_eof: false,
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
        };
        xray_common::testing::spawn(
            "relay-forwards-uplink-payload-to-dispatch-reader-aft",
            relay.run(),
        );

        // 上行 payload（ClientHello 形态 517B）：PSH+ACK ingest 进 socket rx
        let payload: Vec<u8> = (0..517u32).map(|i| (i % 251) as u8).collect();
        let data_pkt = make_test_ipv4_tcp_packet_with_payload(
            [10, 0, 0, 2],
            40000,
            [1, 1, 1, 1],
            443,
            1001,
            synack_seq.wrapping_add(1),
            0x18, // PSH|ACK
            &payload,
        );
        {
            let mut stack = netstack.lock().await;
            drive_stack_batch(&mut stack, vec![data_pkt]);
        }

        // relay 轮询（RELAY_POLL_MS）后必须把 payload 送抵消费端，deadline 内逐字节一致
        let mut received = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), client_from_relay.read_exact(&mut received))
            .await
            .expect("relay must forward uplink payload within 5s")
            .expect("read_exact must not fail while relay is forwarding");
        assert_eq!(received, payload, "uplink payload must arrive byte-exact");
    }

    /// GH #150 接线：`drive_stack_batch` 必须在 smoltcp ingest 之前消费 ICMP 错误，
    /// 把 PMTU 收缩落到匹配的活跃流上。
    #[tokio::test]
    async fn drive_stack_batch_applies_icmp_pmtu_before_smoltcp() {
        let netstack = admission_netstack();
        let (accepted, server_isn) = handshake_via_driver(&netstack, 40000).await;
        let handle = accepted[0].handle;
        let _permit = accepted.into_iter().next().expect("one accept").permit;
        let quoted = make_test_ipv4_tcp_packet(
            [1, 1, 1, 1],
            443,
            [10, 0, 0, 2],
            40000,
            server_isn.wrapping_add(1),
            1,
            0x18,
        );
        let mut icmp = vec![3u8, 4, 0, 0, 0, 0, 0, 0];
        icmp[6..8].copy_from_slice(&1200u16.to_be_bytes());
        icmp.extend_from_slice(&quoted[..28]);
        let mut pkt = vec![0u8; 20 + icmp.len()];
        pkt[0] = 0x45;
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..].copy_from_slice(&icmp);

        let mut stack = netstack.lock().await;
        let (accepted_after, _tx) = drive_stack_batch(&mut stack, vec![pkt]);
        assert!(accepted_after.is_empty());
        assert_eq!(stack.tcp_flow_mss(handle), Some(1200 - 40), "PMTU shrink applied");
    }

    /// GH #150 数据面：ICMP PMTU 收缩后，relay 写入 smoltcp 的响应段必须不超过
    /// 收缩后的 MSS（smoltcp 0.13 无 per-socket MSS setter，故在发送侧限在途字节）。
    #[tokio::test]
    async fn relay_respects_icmp_pmtu_mss_cap() {
        let netstack = admission_netstack();
        // 自定义握手：SYN 带 MSS=1460 选项（否则 smoltcp 缺省 remote_mss=536，
        // 收缩到 960 的 PMTU 上限没有可观测差异）。
        let mut syn =
            make_test_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 1, 1, 1], 443, 1000, 0, 0x02);
        syn[2..4].copy_from_slice(&44u16.to_be_bytes());
        syn[32] = 6 << 4; // data offset = 24（20 固定 + 4 选项）
        syn.extend_from_slice(&[2, 4, 0x05, 0xb4]); // MSS = 1460
        let (accepted, server_isn) = {
            let mut stack = netstack.lock().await;
            let (_, tx) = drive_stack_batch(&mut stack, vec![syn]);
            let isn = tx
                .iter()
                .find(|p| p.len() >= 40 && p[9] == 6 && (p[33] & 0x12) == 0x12)
                .map(|p| u32::from_be_bytes([p[24], p[25], p[26], p[27]]))
                .expect("SYN-ACK");
            let ack = make_test_ipv4_tcp_packet(
                [10, 0, 0, 2],
                40000,
                [1, 1, 1, 1],
                443,
                1001,
                isn.wrapping_add(1),
                0x10,
            );
            let (accepted, _) = drive_stack_batch(&mut stack, vec![ack]);
            (accepted, isn)
        };
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;

        // 先经 ICMP Fragmentation Needed（MTU 1000）把该流 MSS 收到 960。
        let quoted = make_test_ipv4_tcp_packet(
            [1, 1, 1, 1],
            443,
            [10, 0, 0, 2],
            40000,
            server_isn.wrapping_add(1),
            1,
            0x18,
        );
        let mut icmp = vec![3u8, 4, 0, 0, 0, 0, 0, 0];
        icmp[6..8].copy_from_slice(&1000u16.to_be_bytes());
        icmp.extend_from_slice(&quoted[..28]);
        let mut err = vec![0u8; 20 + icmp.len()];
        err[0] = 0x45;
        let total = err.len() as u16;
        err[2..4].copy_from_slice(&total.to_be_bytes());
        err[8] = 64;
        err[9] = 1;
        err[12..16].copy_from_slice(&[10, 0, 0, 1]);
        err[16..20].copy_from_slice(&[10, 0, 0, 2]);
        err[20..].copy_from_slice(&icmp);
        {
            let mut stack = netstack.lock().await;
            let (_, _tx) = drive_stack_batch(&mut stack, vec![err]);
            assert_eq!(stack.tcp_flow_mss(handle), Some(960));
        }

        let (mut dispatcher_writer, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, _dispatcher_reader) = tokio::io::duplex(DUPLEX_BUF);
        let relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: Duration::from_secs(1800),
            last_activity: xray_frame::compat::clock().now_instant(),
            upstream_eof: false,
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
        };
        let relay_task = xray_common::testing::spawn("relay-pmtu-cap", relay.run());

        let payload: Vec<u8> = (0..2000).map(|i| (i % 251) as u8).collect();
        dispatcher_writer.write_all(&payload).await.expect("write response");
        let mut got = Vec::new();
        let mut max_seg = 0usize;
        let mut next_seq = server_isn.wrapping_add(1);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while got.len() < payload.len() {
            if tokio::time::Instant::now() >= deadline {
                let (state, queued) = {
                    let mut stack = netstack.lock().await;
                    stack.with_tcp_socket(handle, |s| (s.state(), s.send_queue()))
                };
                panic!(
                    "payload must arrive under PMTU cap got={} max_seg={max_seg} \
                     next_seq={next_seq} state={state:?} queued={queued} relay_finished={}",
                    got.len(),
                    relay_task.is_finished()
                );
            }
            // 每轮发累计 ACK 并驱动 poll——返回的 TX 必须同轮收割（否则丢段）。
            let ack = make_test_ipv4_tcp_packet(
                [10, 0, 0, 2],
                40000,
                [1, 1, 1, 1],
                443,
                1001,
                next_seq,
                0x10,
            );
            let tx = {
                let mut stack = netstack.lock().await;
                let (_, tx) = drive_stack_batch(&mut stack, vec![ack]);
                tx
            };
            for pkt in tx {
                if pkt.len() <= 40 || pkt[9] != 6 || pkt[16..20] != [10, 0, 0, 2] {
                    continue;
                }
                let off = usize::from(pkt[32] >> 4) * 4;
                let body = &pkt[20 + off..];
                if body.is_empty() {
                    continue;
                }
                let seq = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
                if seq != next_seq {
                    continue;
                }
                max_seg = max_seg.max(body.len());
                got.extend_from_slice(body);
                next_seq = next_seq.wrapping_add(body.len() as u32);
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(max_seg <= 960, "每段载荷必须 ≤ PMTU 推导 MSS，实测 max={max_seg}");
        assert!(max_seg > 0, "至少发过一段数据");
        assert_eq!(got, payload, "载荷逐字节一致");
        relay_task.abort();
    }

    /// GH #142 验收：对端 FIN 只关上行（EOF 交给 dispatcher），反方向仍可发送响应；
    /// GH #142 验收：对端 FIN 只关上行（EOF 交给 dispatcher），反方向仍可发送响应；
    /// dispatcher EOF 后 close 排空到 socket 终态再摘除，不在一拍后丢数据。
    #[tokio::test]
    async fn relay_half_close_preserves_reverse_direction() {
        let netstack = admission_netstack();
        let (accepted, server_isn) = handshake_via_driver(&netstack, 40000).await;
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;

        let (mut dispatcher_writer, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut dispatcher_reader) = tokio::io::duplex(DUPLEX_BUF);
        let relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: Duration::from_secs(1800),
            last_activity: xray_frame::compat::clock().now_instant(),
            upstream_eof: false,
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
        };
        let relay_task = xray_common::testing::spawn("relay-half-close", relay.run());
        tokio::task::yield_now().await;

        // 对端 FIN（CloseWait）：EOF 必须传给 dispatcher……
        {
            // 对端 = 隧道客户端（10.0.0.2:40000），FIN 从对端发往本端（1.1.1.1:443）。
            let fin = make_test_ipv4_tcp_packet(
                [10, 0, 0, 2],
                40000,
                [1, 1, 1, 1],
                443,
                1001,
                server_isn.wrapping_add(1),
                0x11, // FIN|ACK
            );
            let mut stack = netstack.lock().await;
            let (_, _tx) = drive_stack_batch(&mut stack, vec![fin]);
            assert_eq!(
                stack.with_tcp_socket(handle, |s| s.state()),
                smoltcp::socket::tcp::State::CloseWait,
                "peer FIN took effect"
            );
        }
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), dispatcher_reader.read(&mut byte))
            .await
            .expect("peer FIN must propagate EOF to dispatcher")
            .expect("read EOF");
        assert_eq!(n, 0, "对端 FIN 后 dispatcher 读端必须见 EOF");

        // ……同时反方向（dispatcher → 客户端）仍活着：响应数据必须成包发往对端。
        let response = b"half-close-response";
        dispatcher_writer.write_all(response).await.expect("write response after peer FIN");
        let mut sent = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while sent.len() < response.len() {
            assert!(tokio::time::Instant::now() < deadline, "reverse-direction data must be sent");
            let tx = {
                let mut stack = netstack.lock().await;
                let (_, tx) = drive_stack_batch(&mut stack, vec![]);
                tx
            };
            for pkt in tx {
                // 只取发往隧道客户端（10.0.0.2）的 TCP 数据段 payload。
                if pkt.len() > 40 && pkt[9] == 6 && pkt[16..20] == [10, 0, 0, 2] {
                    let data_offset = usize::from(pkt[32] >> 4) * 4;
                    sent.extend_from_slice(&pkt[20 + data_offset..]);
                }
            }
            if sent.len() < response.len() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        assert_eq!(&sent[..response.len()], response, "反方向响应必须逐字节送达对端");

        // dispatcher 关写端（EOF）→ 优雅 close：FIN 排队 + 等对端 ACK 后摘 socket。
        drop(dispatcher_writer);
        let fin_seq = server_isn.wrapping_add(1).wrapping_add(response.len() as u32);
        let mut acked = false;
        let mut removed = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            let (tx, sockets) = {
                let mut stack = netstack.lock().await;
                let (_, tx) = drive_stack_batch(&mut stack, vec![]);
                (tx, stack.socket_count())
            };
            if sockets == 1 {
                removed = true;
                break;
            }
            let fin_sent = tx.iter().any(|p| {
                p.len() == 40 && p[9] == 6 && p[16..20] == [10, 0, 0, 2] && (p[33] & 0x01) != 0
            });
            if fin_sent && !acked {
                // 假对端 ACK 本端 FIN（FIN 占 1 序号），推进 LastAck → Closed。
                let ack = make_test_ipv4_tcp_packet(
                    [10, 0, 0, 2],
                    40000,
                    [1, 1, 1, 1],
                    443,
                    1002,
                    fin_seq.wrapping_add(1),
                    0x10, // ACK
                );
                let mut stack = netstack.lock().await;
                let (_, _tx) = drive_stack_batch(&mut stack, vec![ack]);
                acked = true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(removed, "dispatcher EOF 后 socket 必须被摘除（剩 ICMP socket）");
        assert_eq!(netstack.lock().await.socket_count(), 1, "只剩 ICMP socket");
        relay_task.abort();
    }

    /// fc9sa：单次 `recv_from_smoltcp` 必须排空整个 smoltcp 接收窗（>8KiB），
    /// 不得每拍只搬 8KiB（旧实现单次 `recv_slice(&mut 8KiB)`）。
    #[tokio::test]
    async fn relay_recv_drains_full_window_in_one_call() {
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

        const PAYLOAD_LEN: usize = 40 * 1024;
        const CHUNK: usize = 1024;

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<TunNetStack>> =
            Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));

        // 真实握手：SYN → SYN-ACK（读 ISN）→ ACK → accept
        let syn = make_test_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 1, 1, 1], 443, 1000, 0, 0x02);
        let synack_seq = {
            let mut stack = netstack.lock().await;
            let (_, tx) = drive_stack_batch(&mut stack, vec![syn]);
            tx.iter()
                .find(|p| p.len() >= 34 && p[9] == 6 && (p[20 + 13] & 0x12) == 0x12)
                .map(|p| u32::from_be_bytes([p[20 + 4], p[20 + 5], p[20 + 6], p[20 + 7]]))
                .expect("SYN-ACK")
        };
        let ack = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [1, 1, 1, 1],
            443,
            1001,
            synack_seq.wrapping_add(1),
            0x10,
        );
        let (accepted, _) = {
            let mut stack = netstack.lock().await;
            drive_stack_batch(&mut stack, vec![ack])
        };
        assert_eq!(accepted.len(), 1);
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;

        let (_client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let mut relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: Duration::from_secs(1800),
            last_activity: xray_frame::compat::clock().now_instant(),
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
            upstream_eof: false,
        };
        let wake = TunSocketWakes::new();

        // 先排空一次（无数据）⇒ 注册 per-socket rx waker 并返回。
        let state = tokio::time::timeout(Duration::from_secs(5), relay.recv_from_smoltcp(&wake))
            .await
            .expect("empty recv_from_smoltcp must not hang");
        assert!(matches!(state, SmoltcpRecv::Alive), "active connection must stay alive");

        // 40KiB 上行数据：切成 ≤MTU 的段按序注入（旧单读 8KiB 的 5 倍）
        let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();
        let mut pkts = Vec::new();
        let mut off = 0usize;
        let mut seq = 1001u32;
        while off < payload.len() {
            let end = (off + CHUNK).min(payload.len());
            pkts.push(make_test_ipv4_tcp_packet_with_payload(
                [10, 0, 0, 2],
                40000,
                [1, 1, 1, 1],
                443,
                seq,
                synack_seq.wrapping_add(1),
                0x18, // PSH|ACK
                &payload[off..end],
            ));
            let n = (end - off) as u32;
            seq = seq.wrapping_add(n);
            off = end;
        }
        {
            let mut stack = netstack.lock().await;
            drive_stack_batch(&mut stack, pkts);
        }
        // 数据入 smoltcp 接收缓冲 → per-socket rx waker 必须已唤醒中继。
        tokio::time::timeout(Duration::from_secs(1), wake.rx.notified())
            .await
            .expect("incoming data must wake the relay via rx_waker");

        let state = tokio::time::timeout(Duration::from_secs(5), relay.recv_from_smoltcp(&wake))
            .await
            .expect("recv_from_smoltcp must not hang");
        assert!(matches!(state, SmoltcpRecv::Alive), "active connection must stay alive");

        let mut received = vec![0u8; PAYLOAD_LEN];
        tokio::time::timeout(Duration::from_secs(5), client_from_relay.read_exact(&mut received))
            .await
            .expect("one recv_from_smoltcp call must deliver the whole window")
            .expect("read_exact");
        assert_eq!(received, payload, "full window must arrive byte-exact in one drain");
    }

    /// GH #177：配置的空闲阈值改变 TCP 中继实际关闭时机——持续下行活动期间
    /// 不关连接，停流后阈值内关闭（`to_client` 关闭 → 消费端读到 EOF）。
    #[tokio::test]
    async fn relay_closes_after_configured_idle_timeout_but_not_while_active() {
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

        const IDLE: Duration = Duration::from_millis(800);
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<TunNetStack>> =
            Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));

        // 真实握手：SYN → SYN-ACK（读 ISN）→ ACK → accept
        let syn = make_test_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 1, 1, 1], 443, 1000, 0, 0x02);
        let synack_seq = {
            let mut stack = netstack.lock().await;
            let (_, tx) = drive_stack_batch(&mut stack, vec![syn.to_vec()]);
            tx.iter()
                .find(|p| p.len() >= 34 && p[9] == 6 && (p[20 + 13] & 0x12) == 0x12)
                .map(|p| u32::from_be_bytes([p[20 + 4], p[20 + 5], p[20 + 6], p[20 + 7]]))
                .expect("SYN-ACK")
        };
        let ack = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [1, 1, 1, 1],
            443,
            1001,
            synack_seq.wrapping_add(1),
            0x10,
        );
        let (accepted, _) = {
            let mut stack = netstack.lock().await;
            drive_stack_batch(&mut stack, vec![ack])
        };
        assert_eq!(accepted.len(), 1);
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;

        let (mut down_writer, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: IDLE,
            last_activity: xray_frame::compat::clock().now_instant(),
            upstream_eof: false,
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
        };
        xray_common::testing::spawn("relay-closes-after-configured-idle-timeout", relay.run());

        // 每 100ms 一个下行字节（< 阈值）：连接必须保持打开。
        for _ in 0..6 {
            down_writer.write_all(b"x").await.expect("write while active");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut buf = [0u8; 8];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), client_from_relay.read(&mut buf))
                .await
                .is_err(),
            "active traffic must keep the relay open"
        );

        // 停流：阈值 + 扫描余量内必须 EOF（shutdown 由空闲关闭路径发出）。
        let n = tokio::time::timeout(Duration::from_secs(3), client_from_relay.read(&mut buf))
            .await
            .expect("idle relay must close within 3s")
            .expect("read after idle close");
        assert_eq!(n, 0, "idle close is observed as EOF");
    }

    /// 票 2pbcw 回归：对端通告窗口（8KB）远小于上行 payload（192KB = 3 × tx 缓冲），
    /// `TunTcpRelay::send_to_smoltcp` 必须循环写满不丢字节。改回单次 `send_slice`
    /// 即红——首轮只能搬走 tx 缓冲（64KB）内的字节，其余静默消失。
    ///
    /// 假对端逐轮按序累计 ACK，且每轮只重开 `PEER_WINDOW`：tx 缓冲在窗口排空前
    /// 必满，relay 必经 `written == 0` 的停泵等待，循环写满才算通过。
    #[tokio::test]
    async fn relay_send_loops_until_peer_window_drains() {
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

        const PEER_WINDOW: u16 = 8 * 1024;
        const PAYLOAD_LEN: usize = 192 * 1024;

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<TunNetStack>> =
            Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));

        // 真实握手：SYN → SYN-ACK（读 ISN）→ ACK → accept
        let syn = make_test_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 1, 1, 1], 443, 1000, 0, 0x02);
        let synack_seq = {
            let mut stack = netstack.lock().await;
            let (_, tx) = drive_stack_batch(&mut stack, vec![syn.to_vec()]);
            tx.iter()
                .find(|p| p.len() >= 34 && p[9] == 6 && (p[20 + 13] & 0x12) == 0x12)
                .map(|p| u32::from_be_bytes([p[20 + 4], p[20 + 5], p[20 + 6], p[20 + 7]]))
                .expect("SYN-ACK")
        };
        let ack = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [1, 1, 1, 1],
            443,
            1001,
            synack_seq.wrapping_add(1),
            0x10,
        );
        let (accepted, _) = {
            let mut stack = netstack.lock().await;
            drive_stack_batch(&mut stack, vec![ack])
        };
        assert_eq!(accepted.len(), 1);
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;

        // 与生产 accept_tcp_connection 同形态建 relay
        let (client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, _client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: Duration::from_secs(1800),
            last_activity: xray_frame::compat::clock().now_instant(),
            upstream_eof: false,
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
        };
        xray_common::testing::spawn("relay-send-loops-until-peer-window-drains", relay.run());

        // 上行注入：写端活得比 relay 久（EOF 会让 relay finish() 提前摘 socket）
        let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();
        let writer = {
            let payload = payload.clone();
            xray_common::testing::spawn("relay-send-loops-writer", async move {
                let mut user = client_to_relay;
                user.write_all(&payload).await.expect("write payload into relay");
                std::future::pending::<()>().await;
            })
        };

        // 假对端：累计 ACK + 恒 8KB 窗口（< payload ⇒ tx 缓冲必满）
        let mut got: Vec<u8> = Vec::with_capacity(PAYLOAD_LEN);
        let mut next_seq = synack_seq.wrapping_add(1);
        let collect = async {
            while got.len() < PAYLOAD_LEN {
                let before = got.len();
                let mut ack = make_test_ipv4_tcp_packet(
                    [10, 0, 0, 2],
                    40000,
                    [1, 1, 1, 1],
                    443,
                    1001,
                    next_seq,
                    0x10,
                );
                // TCP 头 window 字段 = IP(20) + TCP 偏移 14
                ack[34..36].copy_from_slice(&PEER_WINDOW.to_be_bytes());
                let tx = {
                    let mut stack = netstack.lock().await;
                    drive_stack_batch(&mut stack, vec![ack]).1
                };
                for pkt in tx {
                    if pkt.len() <= 40 || pkt[9] != 6 {
                        continue;
                    }
                    let seq = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
                    let data_offset = usize::from(pkt[32] >> 4) * 4;
                    let body = &pkt[20 + data_offset..];
                    // 累计 ACK 只认按序新段；乱序/重传段跳过
                    if body.is_empty() || seq != next_seq {
                        continue;
                    }
                    got.extend_from_slice(body);
                    next_seq = next_seq.wrapping_add(body.len() as u32);
                }
                if got.len() == before {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), collect)
            .await
            .expect("192KB 上行必须在对端窗口排空过程中全部送达（单次 send_slice 会截断）");
        assert_eq!(got, payload, "上行 payload 必须逐字节送达");
        writer.abort();
    }

    /// WFP 阻断失败时的错误文本：Go 把 `leakFilters.String()` 原样拼进文案。
    #[test]
    fn wfp_block_error_message_lists_blocked_values() {
        assert_eq!(
            wfp_block_error_message("53, misconfigtun"),
            "unable to block 53, misconfigtun outside the TUN (remove autoSystemWfpBlockLeak to run without)"
        );
        assert_eq!(
            wfp_block_error_message("[::/0]:misconfigtun"),
            "unable to block [::/0]:misconfigtun outside the TUN (remove autoSystemWfpBlockLeak to run without)"
        );
    }

    /// resolveOnOwn 触发条件与 Go 一致：WFP 阻断系统 DNS 且有物理出口绑定。
    #[test]
    fn resolve_on_own_trigger_requires_system_dns_block_and_binding() {
        let expanded = crate::wfp::expand(&["dns".into()]).expect("valid leak spec");
        let block = crate::wfp::new_leak_filters(&expanded, true, true);
        assert!(resolve_on_own_wanted(&block, true), "dns block + binding enables resolveOnOwn");
        assert!(!resolve_on_own_wanted(&block, false), "no outbound updater -> no resolveOnOwn");
        let no_dns = crate::wfp::new_leak_filters(&["icmp".into()], true, true);
        assert!(!resolve_on_own_wanted(&no_dns, true), "non-DNS block must not enable it");
    }

    /// route4/route6 判定：路由计划里存在该 IP 版本的任一路由 → 该版本有路由。
    #[test]
    fn route_families_from_plan() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        use crate::sysroute::{Platform, RouteEntry, RoutePlan};

        let v4 =
            RouteEntry { destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED), prefix: 0, metric: 0 };
        let v6 =
            RouteEntry { destination: IpAddr::V6(Ipv6Addr::UNSPECIFIED), prefix: 0, metric: 0 };
        let plan = |add: Vec<RouteEntry>| RoutePlan {
            platform: Platform::Windows,
            interface: "xray0".into(),
            interface_index: 7,
            add,
            outbound_interface: None,
        };

        assert_eq!(route_families(None), (false, false));
        assert_eq!(route_families(Some(&plan(vec![v4.clone()]))), (true, false));
        assert_eq!(route_families(Some(&plan(vec![v6.clone()]))), (false, true));
        assert_eq!(route_families(Some(&plan(vec![v4, v6]))), (true, true));
    }

    /// 票 ijn7① 契约：目的组播/广播的 UDP 包**不进 relay**。
    ///
    /// 真构造实测中出现的两个包（SSDP `239.255.255.250:1900` 与 mDNS
    /// `[ff02::1:3]:5355`），过 `parse_udp_packet` → `udp_relay_gate`，
    /// 断言被拦（`MulticastOrBroadcast`）且计数递增；同一构造器的单播包
    /// 必须放行（不得误伤正常流量）。
    #[test]
    fn multicast_broadcast_udp_destination_never_enters_relay() {
        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let before = UDP_MULTICAST_DROPPED_TOTAL.load(Ordering::Relaxed);

        // SSDP：IPv4 目的 239.255.255.250:1900
        let ssdp = make_test_ipv4_udp_packet(
            [192, 168, 1, 10],
            55555,
            [239, 255, 255, 250],
            1900,
            b"ssdp",
        );
        let (meta, _payload) = parse_udp_packet(&ssdp).expect("ssdp packet must parse");
        assert_eq!(
            udp_relay_gate(&meta, &failed),
            Some(UdpDropReason::MulticastOrBroadcast),
            "SSDP multicast destination must not enter relay"
        );

        // mDNS：IPv6 目的 ff02::1:3:5355
        let mdns = make_test_ipv6_udp_packet(
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            5355,
            [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3],
            5355,
            b"mdns",
        );
        let (meta, _payload) = parse_udp_packet(&mdns).expect("mdns packet must parse");
        assert_eq!(
            udp_relay_gate(&meta, &failed),
            Some(UdpDropReason::MulticastOrBroadcast),
            "mDNS multicast destination must not enter relay"
        );

        // 受限广播
        let bcast =
            make_test_ipv4_udp_packet([192, 168, 1, 10], 55556, [255, 255, 255, 255], 68, b"x");
        let (meta, _payload) = parse_udp_packet(&bcast).expect("broadcast packet must parse");
        assert_eq!(udp_relay_gate(&meta, &failed), Some(UdpDropReason::MulticastOrBroadcast));

        // 单播必须放行（不得误伤）
        let unicast = make_test_ipv4_udp_packet([192, 168, 1, 10], 55557, [8, 8, 8, 8], 53, b"dns");
        let (meta, _payload) = parse_udp_packet(&unicast).expect("unicast packet must parse");
        assert_eq!(udp_relay_gate(&meta, &failed), None, "unicast must enter relay");

        assert_eq!(
            UDP_MULTICAST_DROPPED_TOTAL.load(Ordering::Relaxed),
            before + 3,
            "each dropped multicast/broadcast packet must be counted"
        );
    }

    /// 票 ijn7② 契约：relay 失败的目的地址进入冷却窗 → 冷却窗内的后续包
    /// **不再新建会话**（防「失败 → 立刻重建」的忙循环）；冷却到期后恢复。
    ///
    /// Go 侧对照：`proxy/tun/udp_fullcone.go:connectionFinished`（:74-81）在
    /// 连接结束时把它从 `udpConns` 摘掉；Rust 侧额外加目的地址级冷却窗，
    /// 因为 Windows 上失败目的是**每个新源端口**都会重建（源端口变→新会话），
    /// 纯摘除会话不足以打断循环。
    #[test]
    fn failed_destination_enters_cooldown_and_blocks_rebuild() {
        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let dst_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));
        let meta = UdpPacketMeta {
            src: smoltcp::wire::IpEndpoint::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(192, 168, 1, 10)),
                5000,
            ),
            dst: smoltcp::wire::IpEndpoint::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(203, 0, 113, 9)),
                443,
            ),
        };

        // 失败前：放行
        assert_eq!(udp_relay_gate(&meta, &failed), None, "must relay before any failure");

        // 一次 relay 失败 → 该目的进入冷却
        note_relay_failure(&failed, dst_ip);
        assert_eq!(
            udp_relay_gate(&meta, &failed),
            Some(UdpDropReason::FailureCooldown),
            "failed destination must not be rebuilt during cooldown"
        );

        // 其他目的不受影响
        let other = UdpPacketMeta {
            dst: smoltcp::wire::IpEndpoint::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(8, 8, 8, 8)),
                53,
            ),
            ..meta
        };
        assert_eq!(udp_relay_gate(&other, &failed), None, "other destinations must be unaffected");

        // 冷却到期 → 恢复放行（表项同时被清掉）
        let expired =
            now_nanos() + i64::try_from(UDP_RELAY_FAILURE_COOLDOWN.as_nanos()).unwrap_or(0) + 1;
        let mut map = failed.lock();
        let until = *map.get(&dst_ip).expect("cooldown entry must exist");
        map.insert(
            dst_ip,
            until - i64::try_from(UDP_RELAY_FAILURE_COOLDOWN.as_nanos()).unwrap_or(0),
        );
        drop(map);
        assert!(!in_failure_cooldown(&failed, dst_ip, expired), "cooldown must expire");
        assert_eq!(udp_relay_gate(&meta, &failed), None, "must relay again after cooldown expires");
    }

    /// 票 ijn7② 契约：relay 失败时，本会话从 map 中被摘除（Go
    /// `udp_fullcone.go:connectionFinished` 语义），且**只摘自己的**条目——
    /// 同 src 的新会话不被误删（Go 注释「a newer conn may already own this src」）。
    #[test]
    fn relay_failure_removes_only_own_session_entry() {
        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let src = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(192, 168, 1, 10)),
            6000,
        );
        let (cmd_tx, _cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let own =
            Arc::new(UdpSessionEntry { cmd_tx, src, last_used_nanos: AtomicI64::new(now_nanos()) });
        let (cmd_tx_new, _cmd_rx_new) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let newer = Arc::new(UdpSessionEntry {
            cmd_tx: cmd_tx_new,
            src,
            last_used_nanos: AtomicI64::new(now_nanos()),
        });
        sessions.lock().insert(src, Arc::clone(&own));

        // 冷却按「本次失败的目的」记账（GH #153），由调用方给定，不再是会话创建目的。
        let failed_dst = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));
        // 本会话失败 → 摘除自己的条目
        on_relay_failure(&failed, &sessions, &Arc::downgrade(&own), Some(failed_dst));
        assert!(!sessions.lock().contains_key(&src), "failed session must be removed from the map");
        assert!(
            in_failure_cooldown(&failed, failed_dst, now_nanos()),
            "failed destination must enter cooldown"
        );

        // 同 src 的**新**会话在场时，旧会话失败不得误删它
        sessions.lock().insert(src, Arc::clone(&newer));
        on_relay_failure(&failed, &sessions, &Arc::downgrade(&own), Some(failed_dst));
        assert!(
            sessions.lock().contains_key(&src),
            "a newer session for the same src must not be removed by the old one's failure"
        );
    }

    /// bd g3dat：TUN 会话的 access 必须带配置的 `userLevel`（Go
    /// `handler.go:171 ForLevel(config.UserLevel)`）——否则按 level 配的
    /// buffer/connIdle 档位对整个 TUN 数据面静默失效。
    /// 变异 = AccessContext 不回填 level（或 run_udp_session 传 0）→ 断言失败。
    #[tokio::test]
    async fn udp_session_access_carries_configured_user_level() {
        #[derive(Debug)]
        struct AccessCapture {
            seen: Arc<ParkMutex<Vec<xray_app_dispatcher::AccessContext>>>,
        }
        impl DispatchHandler for AccessCapture {
            fn tag(&self) -> &str {
                "tun-access-capture"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
                Box::pin(async move {})
            }

            fn dispatch_with_access(
                &self,
                _dest: &Destination,
                _link: Link,
                access: xray_app_dispatcher::AccessContext,
            ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
                self.seen.lock().push(access);
                Box::pin(async move {})
            }
        }

        let seen = Arc::new(ParkMutex::new(Vec::new()));
        let dispatch: Arc<dyn DispatchHandler> =
            Arc::new(AccessCapture { seen: Arc::clone(&seen) });

        let src = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 2)),
            12345,
        );
        let dst = smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(8, 8, 8, 8)),
            53,
        );
        let dest = ip_endpoint_to_udp_destination(&dst).expect("udp dest");

        let (cmd_tx, cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let (reply_tx, _reply_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let entry = Arc::new(UdpSessionEntry {
            cmd_tx: cmd_tx.clone(),
            src,
            last_used_nanos: AtomicI64::new(now_nanos()),
        });
        let _owner = xray_common::testing::spawn(
            "dispatch",
            run_udp_session(
                dispatch,
                cmd_rx,
                reply_tx,
                src,
                dst,
                failed,
                sessions,
                Arc::downgrade(&entry),
                4,
                1500,
            ),
        );

        cmd_tx
            .send(SessionCmd::Send { dest, payload: bytes::Bytes::from(vec![0xABu8; 32]) })
            .await
            .expect("send pkt");

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            {
                // 内层块：MutexGuard 不得跨 await（clippy await_holding_lock）
                let snapshot = seen.lock();
                if !snapshot.is_empty() || std::time::Instant::now() > deadline {
                    assert_eq!(snapshot.len(), 1, "establish 必须恰好投递一次 access");
                    assert_eq!(snapshot[0].level, 4, "userLevel 必须进会话 policy 层级");
                    assert_eq!(snapshot[0].inbound_name, "tun");
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// F-01（bd 4af7e）：`rollback_start` 必须清 `leak_filter`，且在设备下线之前。
    /// 真机装过滤器要管理员 + 真实适配器（CI 两条都没有），故按源码顺序钉住契约：
    /// 漏掉这一步 = WFP 动态会话活到进程退出，`all`/`misconfigtun` 这类无接口条件的
    /// block 规则在设备已关的情况下继续切断非许可出站。
    #[test]
    fn rollback_start_clears_leak_filter_before_device_close() {
        let src = include_str!("inbound.rs");
        let start = src.find("fn rollback_start").expect("rollback_start 存在");
        let body = &src[start..];
        // 行尾必须与平台无关：Windows runner 的 checkout 是 CRLF（`}\r\n`），
        // 用 `"\n    }\n"` 会永不匹配而让本测试在 CI 恒红（本地 LF 却是绿的）。
        let end = body.find("\n    }").expect("rollback_start 函数体有终点");
        let body = &body[..end];
        let clear =
            body.find("self.leak_filter.lock().take()").expect("回滚必须清 leak_filter（F-01）");
        let close = body.find("device.close()").expect("回滚必须关设备");
        assert!(clear < close, "leak_filter 必须在 device.close() 之前清掉");
    }

    /// 测试面串行锁（mtu 网关用例互斥）。
    static TUN_INSTANCE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// GH #713：两 Instance 各持出站网卡策略时，同一拨号任务作用域看到各自网卡；
    /// A 撤销/回滚/换代只影响 A 的租约，B 的绑定完好；loopback 目标跳过绑定。
    #[tokio::test]
    async fn instance_outbound_iface_policies_are_independent_and_owner_scoped() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let policy_a = xray_transport::system_dialer::OutboundInterfacePolicy::new();
        let policy_b = xray_transport::system_dialer::OutboundInterfacePolicy::new();
        let lease_a = policy_a.bind(2, "eth0");
        let lease_b = policy_b.bind(7, "wlan0");
        let _ = &lease_b;
        let dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80);
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
        let (ia, ib) = tokio::join!(
            xray_transport::system_dialer::TUN_OUTBOUND_IFACE
                .scope(Some(policy_a.clone()), async move {
                    crate::sysroute::task_outbound_iface_index(&dest)
                },),
            xray_transport::system_dialer::TUN_OUTBOUND_IFACE
                .scope(Some(policy_b.clone()), async move {
                    crate::sysroute::task_outbound_iface_index(&dest)
                },),
        );
        assert_eq!(ia, Some(2), "Instance A 拨号选自己的网卡索引");
        assert_eq!(ib, Some(7), "Instance B 拨号选自己的网卡索引");
        assert_eq!(
            xray_transport::system_dialer::TUN_OUTBOUND_IFACE
                .scope(Some(policy_a.clone()), async move {
                    crate::sysroute::task_outbound_iface_index(&loopback)
                },)
                .await,
            None,
            "loopback 目标跳过网卡绑定（Go handler.go:145-147）"
        );

        // 关闭/回滚 A 只撤销 A 的租约；B 仍绑 7。
        assert!(lease_a.revoke());
        assert_eq!(policy_a.current(), None);
        assert_eq!(policy_b.current().map(|b| b.index), Some(7));
        assert!(!lease_a.revoke(), "stale A revoke no-op");
        assert_eq!(policy_b.current().map(|b| b.index), Some(7));

        // 同策略换代后，旧租约（stale close）不能改绑/撤销新绑定。
        let lease_a_new = policy_a.bind(3, "eth3");
        assert!(!lease_a.rebind(9, "eth9"));
        assert!(!lease_a.revoke());
        assert_eq!(policy_a.current().map(|b| b.index), Some(3));
        let (ia, ib) = tokio::join!(
            xray_transport::system_dialer::TUN_OUTBOUND_IFACE
                .scope(Some(policy_a.clone()), async move {
                    crate::sysroute::task_outbound_iface_index(&dest)
                },),
            xray_transport::system_dialer::TUN_OUTBOUND_IFACE
                .scope(Some(policy_b.clone()), async move {
                    crate::sysroute::task_outbound_iface_index(&dest)
                },),
        );
        assert_eq!((ia, ib), (Some(3), Some(7)));
        assert!(lease_a_new.revoke());
        assert_eq!(policy_a.current(), None);
        assert_eq!(policy_b.current().map(|b| b.index), Some(7), "A 换代/撤销不碰 B");
    }

    /// GH #15（bd hisl2）：`start` 任一失败出口都必须回置 `started` 闸。
    ///
    /// 旧实现置 `started=true` 后各失败点只 `rollback_start` 回滚已装状态，不回置
    /// 闸 ⇒ 同一 handler 重试恒 `AlreadyStarted`（启动闸永久卡死）。失败边界取
    /// mtu 超界：在建设备**之前**即拒，不需要管理员权限/真实适配器，任何平台可复现。
    #[tokio::test]
    async fn start_failure_resets_started_and_retry_passes_the_gate() {
        let _serial = TUN_INSTANCE_TEST_LOCK.lock().await;
        let opts = StackOptions { tun: Some(Box::new(DummyTun)), mtu: 70000, ..Default::default() };
        let (dispatch, _) = make_dispatch();
        let h = TunInboundHandler::new("test", opts, dispatch).await.expect("construct");

        let first = h.start().await;
        assert!(
            matches!(first.as_ref().err(), Some(InboundError::ListenError(m)) if m.contains("mtu")),
            "mtu 超界必须拒启动: {first:?}"
        );
        assert!(!h.started.load(Ordering::SeqCst), "启动失败后 started 必须回置");

        let second = h.start().await;
        assert!(
            !matches!(second, Err(InboundError::AlreadyStarted(_))),
            "回置后重试必须过闸（旧实现此处恒 AlreadyStarted）: {second:?}"
        );
        assert!(!h.started.load(Ordering::SeqCst), "再次失败同样回置");
    }

    /// GH #132（bd fjd8q）①：上游正常 EOF 时会话必须自摘 map 条目。
    ///
    /// 旧实现只 debug 返回、不摘条目 ⇒ owner task 已退出而条目常驻，同源的包
    /// 一直投进死 channel，直到 sweeper 按 idleTimeout 到期才恢复。
    #[tokio::test]
    async fn udp_session_eof_detaches_own_entry_and_next_packet_rebuilds() {
        #[derive(Debug)]
        struct ReadOneDispatch;
        #[async_trait::async_trait]
        impl DispatchHandler for ReadOneDispatch {
            fn tag(&self) -> &str {
                "read-one"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
                Box::pin(async move {
                    // 读掉首帧即返回：两条 link 端随 future 结束一起 drop ⇒ 会话的
                    // 响应方向读到 EOF（recv_packet → Ok(None)）。
                    let mut reader = link.reader;
                    let _ = reader.read_multi_buffer().await;
                })
            }
        }

        let dispatch: Arc<dyn DispatchHandler> = Arc::new(ReadOneDispatch);
        let src = udp_test_endpoint(31, 7100);
        let dst = udp_test_endpoint(8, 53);
        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let (cmd_tx, cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let (reply_tx, _reply_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let entry = Arc::new(UdpSessionEntry {
            cmd_tx: cmd_tx.clone(),
            src,
            last_used_nanos: AtomicI64::new(now_nanos()),
        });
        sessions.lock().insert(src, Arc::clone(&entry));
        let owner = xray_common::testing::spawn(
            "dispatch",
            run_udp_session(
                dispatch,
                cmd_rx,
                reply_tx,
                src,
                dst,
                Arc::clone(&failed),
                Arc::clone(&sessions),
                Arc::downgrade(&entry),
                0,
                1500,
            ),
        );

        cmd_tx
            .send(SessionCmd::Send {
                dest: ip_endpoint_to_udp_destination(&dst).expect("udp dest"),
                payload: Bytes::from_static(b"q"),
            })
            .await
            .expect("send pkt");
        tokio::time::timeout(Duration::from_secs(2), owner)
            .await
            .expect("session must exit on upstream EOF")
            .expect("owner task join");

        assert!(!sessions.lock().contains_key(&src), "EOF 后会话必须自摘条目（GH #132）");
        assert!(failed.lock().is_empty(), "正常 EOF 不是 relay 失败，不得进冷却");
        assert!(cmd_tx.is_closed(), "owner task 已退出 ⇒ 旧会话的 cmd_tx 关闭");

        // 闭环：同源下一个包必须重建会话，而不是投进死 channel。
        let mut rebuilt: Option<Arc<UdpSessionEntry>> = None;
        let mut rebuilt_rx = None;
        admit_udp_packet(
            &sessions,
            src,
            SessionCmd::Send {
                dest: ip_endpoint_to_udp_destination(&dst).expect("udp dest"),
                payload: Bytes::from_static(b"r"),
            },
            None,
            |new_entry, rx| {
                rebuilt = Some(Arc::clone(new_entry));
                rebuilt_rx = Some(rx);
                true
            },
        );
        let rebuilt = rebuilt.expect("同源下一个包必须重建会话");
        assert!(rebuilt_rx.is_some(), "托管口把 cmd 接收端交给会话 task");
        let current = sessions.lock().get(&src).cloned().expect("重建的条目已入表");
        assert!(Arc::ptr_eq(&current, &rebuilt), "map 指向重建的会话");
        assert!(!current.cmd_tx.is_closed(), "重建的会话通道活着");
    }

    /// GH #132（bd fjd8q）②：复用条目必须先探活——`cmd_tx` 已关闭（owner task
    /// 已退出）的条目复用只会让包投进死 channel，必须摘掉重建。
    #[test]
    fn udp_session_closed_sender_entry_is_rebuilt_not_reused() {
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let src = udp_test_endpoint(32, 7200);
        let dst = udp_test_endpoint(8, 53);
        // 僵尸条目：owner task 已退出（cmd_rx 已 drop ⇒ cmd_tx 关闭）
        let (dead_tx, dead_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        drop(dead_rx);
        let dead = Arc::new(UdpSessionEntry {
            cmd_tx: dead_tx,
            src,
            last_used_nanos: AtomicI64::new(now_nanos()),
        });
        sessions.lock().insert(src, Arc::clone(&dead));
        drop(dead);

        let mut rebuilt: Option<Arc<UdpSessionEntry>> = None;
        let mut rebuilt_rx = None;
        admit_udp_packet(
            &sessions,
            src,
            SessionCmd::Send {
                dest: ip_endpoint_to_udp_destination(&dst).expect("udp dest"),
                payload: Bytes::from_static(b"z"),
            },
            None,
            |entry, rx| {
                rebuilt = Some(Arc::clone(entry));
                rebuilt_rx = Some(rx);
                true
            },
        );

        let rebuilt = rebuilt.expect("关闭的 sender 必须触发重建（GH #132）");
        let mut rebuilt_rx = rebuilt_rx.expect("重建的会话拿到 cmd 接收端");
        assert!(
            matches!(rebuilt_rx.try_recv(), Ok(SessionCmd::Send { .. })),
            "本包必须投进重建后的会话"
        );
        let current = sessions.lock().get(&src).cloned().expect("重建条目已入表");
        assert!(Arc::ptr_eq(&current, &rebuilt), "map 指向重建的会话（旧条目已摘）");
    }

    /// GH #132（bd fjd8q）③：托管口拒发（scope 已关）时不发配 map 条目——
    /// 表里留一条无人消费的死 channel 等于同源包全丢到 sweep 才恢复。
    #[test]
    fn udp_session_admission_refusal_publishes_no_entry() {
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let src = udp_test_endpoint(33, 7300);
        let dst = udp_test_endpoint(8, 53);
        admit_udp_packet(
            &sessions,
            src,
            SessionCmd::Send {
                dest: ip_endpoint_to_udp_destination(&dst).expect("udp dest"),
                payload: Bytes::from_static(b"z"),
            },
            None,
            |_, _| false,
        );
        assert!(sessions.lock().is_empty(), "拒发不得发配死 channel 条目");
    }

    /// GH #153（bd u0mgr）：relay 失败只冷却**本次失败的目的**，不是会话创建时的
    /// 首个目的——否则 A 成功、B 失败会把 A 一起冷却 5s。
    ///
    /// 造失败的手法：dispatch 端读掉首帧（A 已成功写入）后 drop 请求方向的读端。
    /// 会话对 B 的 `send_packet` 因此确定性返回 BrokenPipe，而响应方向的写端仍被
    /// 持有 ⇒ `recv_packet` 不会先走 EOF 分支收尾（无竞态）。
    #[tokio::test]
    async fn relay_failure_cools_only_the_failing_command_destination() {
        use std::net::{IpAddr, Ipv4Addr};

        #[derive(Debug)]
        struct RequestSideCloser {
            seen: Arc<ParkMutex<Option<tokio::sync::oneshot::Sender<()>>>>,
        }
        #[async_trait::async_trait]
        impl DispatchHandler for RequestSideCloser {
            fn tag(&self) -> &str {
                "request-side-closer"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: Link,
            ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
                let seen = self.seen.lock().take();
                Box::pin(async move {
                    let mut reader = link.reader;
                    let _ = reader.read_multi_buffer().await;
                    // 关掉请求方向的读端：会话后续写入 BrokenPipe。
                    drop(reader);
                    if let Some(tx) = seen {
                        let _ = tx.send(());
                    }
                    // 保留响应方向的写端：会话 recv_packet 仍挂起，不走 EOF 收尾。
                    let _writer = link.writer;
                    std::future::pending::<()>().await;
                })
            }
        }

        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let dispatch: Arc<dyn DispatchHandler> =
            Arc::new(RequestSideCloser { seen: Arc::new(ParkMutex::new(Some(seen_tx))) });

        let src = udp_test_endpoint(21, 7000);
        // 会话创建时的首个目的 = A（旧实现拿它记冷却 ⇒ A 被误冷却）
        let ep_a = udp_test_endpoint(8, 53);
        let ep_b = udp_test_endpoint(1, 53);

        let (cmd_tx, cmd_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let (reply_tx, _reply_rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let entry = Arc::new(UdpSessionEntry {
            cmd_tx: cmd_tx.clone(),
            src,
            last_used_nanos: AtomicI64::new(now_nanos()),
        });
        sessions.lock().insert(src, Arc::clone(&entry));
        let owner = xray_common::testing::spawn(
            "dispatch",
            run_udp_session(
                dispatch,
                cmd_rx,
                reply_tx,
                src,
                ep_a,
                Arc::clone(&failed),
                Arc::clone(&sessions),
                Arc::downgrade(&entry),
                0,
                1500,
            ),
        );

        cmd_tx
            .send(SessionCmd::Send {
                dest: ip_endpoint_to_udp_destination(&ep_a).expect("udp dest a"),
                payload: Bytes::from_static(b"A"),
            })
            .await
            .expect("send A");
        seen_rx.await.expect("handler must read the first frame");

        cmd_tx
            .send(SessionCmd::Send {
                dest: ip_endpoint_to_udp_destination(&ep_b).expect("udp dest b"),
                payload: Bytes::from_static(b"B"),
            })
            .await
            .expect("send B");
        tokio::time::timeout(Duration::from_secs(2), owner)
            .await
            .expect("session must terminate on the failing command")
            .expect("owner task join");

        let cooled = failed.lock();
        assert!(
            cooled.contains_key(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            "失败目的 B 必须进冷却"
        );
        assert!(
            !cooled.contains_key(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8))),
            "会话创建目的 A 并未失败，不得被冷却（GH #153）"
        );
    }

    /// GH #176（bd 37atl）：冷却表必须有周期清扫点，且不随失败目的无界增长。
    /// 旧实现只在同目的再命中时顺手删一条，冷却窗过后条目仍常驻。
    #[test]
    fn failure_cooldown_entries_expire_on_sweep_and_table_stays_bounded() {
        use std::net::{IpAddr, Ipv4Addr};

        let failed: FailedDsts = Arc::new(ParkMutex::new(HashMap::new()));
        let now = now_nanos();
        let expired = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let live = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        {
            let mut map = failed.lock();
            map.insert(expired, now - 1);
            map.insert(live, now + 1_000_000_000);
        }
        sweep_failed_dsts(&failed, now);
        {
            let map = failed.lock();
            assert!(!map.contains_key(&expired), "冷却过期的条目必须被一轮 sweep 清掉");
            assert!(map.contains_key(&live), "未过期条目保留");
        }

        let over = u32::try_from(UDP_FAILED_DSTS_CAP + 100).unwrap();
        {
            let mut map = failed.lock();
            map.clear();
            for i in 0..over {
                map.insert(IpAddr::V4(Ipv4Addr::from(i)), now + 1_000_000_000 + i64::from(i));
            }
        }
        sweep_failed_dsts(&failed, now);
        let map = failed.lock();
        assert_eq!(map.len(), UDP_FAILED_DSTS_CAP, "超界后表回落到上界");
        let newest = u32::try_from(UDP_FAILED_DSTS_CAP + 99).unwrap();
        assert!(
            map.contains_key(&IpAddr::V4(Ipv4Addr::from(newest))),
            "超界丢最旧：到期时间最晚的条目保留"
        );
    }

    /// GH #175：会话硬顶测试串行（触顶会递增进程级计数，并行断言会被打穿）。
    static UDP_CAP_TEST_SERIAL: ParkMutex<()> = ParkMutex::new(());

    /// GH #175：full-cone 会话表硬顶——超限后新源端点被拒（计数 + 不入表），
    /// 已有会话不受影响；同源既有会话仍可入队。
    #[test]
    fn udp_session_cap_rejects_new_sources() {
        let _serial = UDP_CAP_TEST_SERIAL.lock();
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let spawn_ok = |_: &Arc<UdpSessionEntry>, _: mpsc::Receiver<SessionCmd>| true;
        let ep = |p: u16| {
            IpEndpoint::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 9)),
                p,
            )
        };
        let cmd = |_p: u16| SessionCmd::Send {
            dest: Destination::new(
                Address::IPv4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
                Port::new(53),
                Network::UDP,
            ),
            payload: Bytes::from_static(b"q"),
        };
        for i in 0..MAX_UDP_SESSIONS {
            admit_udp_packet(&sessions, ep(i as u16), cmd(0), None, spawn_ok);
        }
        assert_eq!(sessions.lock().len(), MAX_UDP_SESSIONS, "灌满到上界");
        // 触顶：新源被拒（fail-visible：计数 + 不入表）
        let rejected_before = UDP_SESSION_LIMIT_REJECTED_TOTAL.load(Ordering::Relaxed);
        admit_udp_packet(&sessions, ep(u16::MAX), cmd(0), None, spawn_ok);
        assert_eq!(sessions.lock().len(), MAX_UDP_SESSIONS, "超限源不得入表");
        assert_eq!(
            UDP_SESSION_LIMIT_REJECTED_TOTAL.load(Ordering::Relaxed),
            rejected_before + 1,
            "触顶必须记账"
        );
        // 已有会话仍可入队（不做静默逐出）
        admit_udp_packet(&sessions, ep(0), cmd(1), None, spawn_ok);
        assert_eq!(sessions.lock().len(), MAX_UDP_SESSIONS, "已有会话不受影响");
    }

    /// GH #175：并发首包准入必须原子——多线程同时灌入 > 上限的唯一源，
    /// map 条目数仍不超过 MAX_UDP_SESSIONS（判定与插入同持 sessions 锁）。
    #[test]
    fn udp_session_cap_concurrent_admission_stays_bounded() {
        let _serial = UDP_CAP_TEST_SERIAL.lock();
        const THREADS: usize = 8;
        const PER_THREAD: usize = 200;
        let total = THREADS * PER_THREAD;
        assert!(total > MAX_UDP_SESSIONS);
        let sessions: UdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
        let dest = Destination::new(
            Address::IPv4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            Port::new(53),
            Network::UDP,
        );
        let barrier = Arc::new(std::sync::Barrier::new(THREADS));
        let rejected_before = UDP_SESSION_LIMIT_REJECTED_TOTAL.load(Ordering::Relaxed);

        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let sessions = Arc::clone(&sessions);
                let barrier = Arc::clone(&barrier);
                let dest = dest.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    for i in 0..PER_THREAD {
                        let index = t * PER_THREAD + i;
                        let ep = IpEndpoint::new(
                            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(
                                10,
                                2,
                                (index / 256) as u8,
                                (index % 256) as u8,
                            )),
                            1234,
                        );
                        admit_udp_packet(
                            &sessions,
                            ep,
                            SessionCmd::Send {
                                dest: dest.clone(),
                                payload: Bytes::from_static(b"q"),
                            },
                            None,
                            |_, _| true,
                        );
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("admission thread");
        }

        let len = sessions.lock().len();
        assert!(len <= MAX_UDP_SESSIONS, "并发准入不得越过硬顶: len={len}");
        assert_eq!(len, MAX_UDP_SESSIONS, "灌入 {total} 个唯一源后应恰好填满硬顶");
        let rejected = UDP_SESSION_LIMIT_REJECTED_TOTAL.load(Ordering::Relaxed) - rejected_before;
        assert!(
            rejected >= (total - MAX_UDP_SESSIONS) as u64,
            "超限源必须计数: rejected={rejected}"
        );
    }

    // ===== fc9sa 验收：TUN TCP 中继吞吐 A/B（纯用户态 smoltcp + 内存设备，不经 OS TUN）=====

    /// 测试侧 smoltcp 客户端的 TX 队列（PeerTxToken 入队，peer loop 统一搬给 driver）。
    type PeerTxQueue = Arc<ParkMutex<std::collections::VecDeque<Vec<u8>>>>;

    struct PeerDevice {
        mtu: usize,
        rx: std::collections::VecDeque<Vec<u8>>,
        tx: PeerTxQueue,
    }

    struct PeerRxToken(Vec<u8>);

    struct PeerTxToken(PeerTxQueue);

    impl smoltcp::phy::RxToken for PeerRxToken {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }

    impl smoltcp::phy::TxToken for PeerTxToken {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buf = vec![0u8; len];
            let result = f(&mut buf);
            self.0.lock().push_back(buf);
            result
        }
    }

    impl smoltcp::phy::Device for PeerDevice {
        type RxToken<'a> = PeerRxToken;
        type TxToken<'a> = PeerTxToken;

        fn receive(
            &mut self,
            _timestamp: smoltcp::time::Instant,
        ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            self.rx.pop_front().map(|pkt| (PeerRxToken(pkt), PeerTxToken(Arc::clone(&self.tx))))
        }

        fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
            Some(PeerTxToken(Arc::clone(&self.tx)))
        }

        fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
            let mut caps = smoltcp::phy::DeviceCapabilities::default();
            caps.medium = smoltcp::phy::Medium::Ip;
            caps.max_transmission_unit = self.mtu;
            // 测试对端是内存设备：RX/TX 都不做校验和（TunNetStack 侧 RX 同样不校验）。
            caps.checksum = smoltcp::phy::ChecksumCapabilities::ignored();
            caps
        }
    }

    /// 驱动形态开关：
    /// - `EventAndTimer` = 生产现态（RX 支 poll+drain、`tx_wake` 事件排空、100ms 定时兜底）；
    /// - `TimerOnly` = 「TX 排空只搭 100ms tick 车」的病理形态：RX 支仍 ingest+accept，但 TX
    ///   队列只在 100ms 定时支排空（报告定位的 poll+drain_tx
    ///   绑定时器结构，64KiB/拍天花板的直接复现）。
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum DriverWake {
        EventAndTimer,
        TimerOnly,
    }

    /// 只 ingest/poll/accept、不排空 TX 的批驱动（`TimerOnly` 控制组用）。
    fn drive_batch_poll_only(stack: &mut TunNetStack, pkts: Vec<Vec<u8>>) -> Vec<TcpAcceptEvent> {
        for pkt in pkts {
            if stack.apply_icmp_error(&pkt) {
                continue;
            }
            if let Some(dst) = parse_tcp_syn_dst(&pkt) {
                let _ = stack.ensure_tcp_listen(dst);
            }
            stack.ingest_rx(pkt);
        }
        stack.poll(smoltcp::time::Instant::now());
        stack.process_icmp_echo();
        stack.check_tcp_accepts()
    }

    /// 对端退出时兜底发 stop，保证 driver 一定收尾（Join 不悬空）。
    struct StopOnDrop(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    /// 存储转发式 TCP 回显：收到对端 FIN 的 EOF 后整段回显 `total` 字节。
    ///
    /// 选存储转发（上行完成再下行）是判别力需要：把测量段收敛在「应用数据只在
    /// 下行方向出线」的形态（真实下载流同形），避免边走边回时上下行互喂把
    /// 定时兜底与事件唤醒混在一起；同时顺带覆盖 TUN 中继的半关闭路径。
    #[derive(Debug)]
    struct CadenceEchoDispatch {
        total: usize,
    }

    impl DispatchHandler for CadenceEchoDispatch {
        fn tag(&self) -> &str {
            "tun-cadence-echo"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: Link,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            let total = self.total;
            Box::pin(async move {
                use xray_buf::io::Writer;
                let mut reader = link.reader;
                let mut writer = link.writer;
                let mut request = Vec::with_capacity(total);
                // 读到对端 FIN 传播的 EOF 才开始回显：等客户端上行全部收完且
                // 最后一个入站包也处理完，回显下载阶段只剩客户端 ACK 唤醒。
                loop {
                    match reader.read_multi_buffer().await {
                        Ok(mb) if mb.is_empty() => break,
                        Ok(mb) => request.extend_from_slice(&mb.to_vec()),
                        Err(_) => return,
                    }
                }
                for chunk in request[..total].chunks(64 * 1024) {
                    let mut out = xray_buf::multi::MultiBuffer::new();
                    out.merge_bytes(chunk);
                    if writer.write_multi_buffer(out).await.is_err() {
                        return;
                    }
                }
                // 保持写端存活到测试收尾（不触发 relay 的 dispatcher EOF 收尾路径）。
                std::future::pending::<()>().await;
            })
        }
    }

    /// 内存 TCP 回显客户端：以真实 smoltcp Interface/TCP socket 走完整三次握手，
    /// 发 `total` 字节并逐字节校验回显。完全不经 OS TUN（与生产 VirtualDevice 对等）。
    async fn peer_echo_client(
        mut from_driver: mpsc::Receiver<Vec<Vec<u8>>>,
        to_driver: mpsc::Sender<Vec<Vec<u8>>>,
        total: usize,
        stop: tokio::sync::oneshot::Sender<()>,
    ) -> std::result::Result<usize, String> {
        use smoltcp::{
            iface::{Config as IfaceConfig, Interface, SocketSet},
            socket::tcp,
            time::Instant,
            wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address},
        };

        let _stop = StopOnDrop(Some(stop));
        let tx_queue: PeerTxQueue = Arc::new(ParkMutex::new(std::collections::VecDeque::new()));
        let mut device = PeerDevice {
            mtu: 1500,
            rx: std::collections::VecDeque::new(),
            tx: Arc::clone(&tx_queue),
        };
        let mut iface =
            Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 24))
                .expect("peer addr");
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1))
            .expect("peer default route");

        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        ));
        {
            let sock = sockets.get_mut::<tcp::Socket<'static>>(handle);
            sock.set_nagle_enabled(false);
            sock.set_ack_delay(None);
            sock.connect(
                iface.context(),
                (IpAddress::Ipv4(Ipv4Address::new(1, 1, 1, 1)), 443),
                40000,
            )
            .map_err(|e| format!("peer connect failed: {e:?}"))?;
        }

        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let mut sent = 0usize;
        let mut fin_sent = false;
        let mut received: Vec<u8> = Vec::with_capacity(total);
        let mut rx_buf = vec![0u8; 64 * 1024];

        loop {
            let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
            {
                let sock = sockets.get_mut::<tcp::Socket<'static>>(handle);
                loop {
                    let n = sock.recv_slice(&mut rx_buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let start = received.len();
                    received.extend_from_slice(&rx_buf[..n]);
                    if received[start..] != payload[start..received.len()] {
                        return Err(format!("echo mismatch at byte {start}"));
                    }
                }
                while sent < total && sock.can_send() {
                    let n = match sock.send_slice(&payload[sent..]) {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    if n == 0 {
                        break;
                    }
                    sent += n;
                }
                if sent == total && !fin_sent {
                    // 上行请求发完后半关闭：FIN 排在全部数据之后到服务端，
                    // 派发端读到 EOF 才回显（下行只剩响应 + 客户端 ACK）。
                    sock.close();
                    fin_sent = true;
                }
                if !sock.is_active() && received.len() < total {
                    return Err(format!(
                        "peer socket closed early: sent={sent} recv={}/{}",
                        received.len(),
                        total
                    ));
                }
            }
            // 应用写入的数据/ACK 在这一拍出线。
            let _ = iface.poll(Instant::now(), &mut device, &mut sockets);

            let mut tx_batch = Vec::new();
            {
                let mut q = tx_queue.lock();
                while let Some(pkt) = q.pop_front() {
                    tx_batch.push(pkt);
                }
            }
            if !tx_batch.is_empty() {
                to_driver
                    .send(tx_batch)
                    .await
                    .map_err(|_| "echo driver gone (tx send failed)".to_string())?;
            }
            if received.len() >= total {
                return Ok(received.len());
            }

            let incoming = from_driver
                .recv()
                .await
                .ok_or_else(|| format!("echo driver gone (sent={sent} recv={})", received.len()))?;
            for pkt in incoming {
                device.rx.push_back(pkt);
            }
        }
    }

    /// 与生产 `tun_driver_loop` 同形的内存驱动循环：
    /// - RX 支（来自 peer 的 IP 包）→ `drive_stack_batch` → `dispatch_accepted` → 写回；
    /// - 100ms 定时支 → `poll_stack_and_drain`（与生产共用同一 helper）→ 写回；
    /// - `EventAndTimer` 额外启用 `tx_wake.notified()` 支（生产 fc9sa 现态）； `TimerOnly` 不启用
    ///   `tx_wake` 且 RX 支不排空 TX ⇒ TX 只在 100ms tick 出线。
    async fn test_driver_loop(
        netstack: Arc<AsyncMutex<TunNetStack>>,
        dispatch: Arc<dyn DispatchHandler>,
        scope: xray_frame::scope::ScopeRef,
        mut from_peer: mpsc::Receiver<Vec<Vec<u8>>>,
        to_peer: mpsc::Sender<Vec<Vec<u8>>>,
        wake_mode: DriverWake,
        mut stop: tokio::sync::oneshot::Receiver<()>,
    ) {
        let mut timer = interval(POLL_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // TimerOnly 也取 handle（无副作用），但 select 支被 guard 关掉。
        let tx_wake = netstack.lock().await.tx_wake();
        let idle_timeout = Duration::from_secs(1800);

        loop {
            tokio::select! {
                batch = from_peer.recv() => {
                    let Some(pkts) = batch else { break };
                    let (accepted, tx_pkts) = {
                        let mut stack = netstack.lock().await;
                        match wake_mode {
                            DriverWake::EventAndTimer => drive_stack_batch(&mut stack, pkts),
                            DriverWake::TimerOnly => {
                                // 控制组：RX 支不排空 TX，TX 只等 100ms tick。
                                (drive_batch_poll_only(&mut stack, pkts), Vec::new())
                            },
                        }
                    };
                    dispatch_accepted(&netstack, accepted, &dispatch, &scope, 0, idle_timeout, None)
                        .await;
                    if !tx_pkts.is_empty() && to_peer.send(tx_pkts).await.is_err() {
                        break;
                    }
                }
                _ = timer.tick() => {
                    let (accepted, tx_pkts) = {
                        let mut stack = netstack.lock().await;
                        poll_stack_and_drain(&mut stack)
                    };
                    dispatch_accepted(
                        &netstack,
                        accepted,
                        &dispatch,
                        &scope,
                        0,
                        idle_timeout,
                        None,
                    )
                    .await;
                    if !tx_pkts.is_empty() && to_peer.send(tx_pkts).await.is_err() {
                        break;
                    }
                }
                _ = tx_wake.notified(), if wake_mode == DriverWake::EventAndTimer => {
                    let tx_pkts = {
                        let mut stack = netstack.lock().await;
                        stack.drain_tx()
                    };
                    if !tx_pkts.is_empty() && to_peer.send(tx_pkts).await.is_err() {
                        break;
                    }
                }
                _ = &mut stop => break,
            }
        }
    }

    /// 跑一轮 TCP 回显并返回 (MiB/s, 墙钟耗时)。
    async fn measure_tun_echo_throughput(
        wake_mode: DriverWake,
        total: usize,
    ) -> std::result::Result<(f64, Duration), String> {
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack = Arc::new(AsyncMutex::new(TunNetStack::new(&[local], 1500)));
        let dispatch: Arc<dyn DispatchHandler> = Arc::new(CadenceEchoDispatch { total });
        let scope = test_scope();
        let scope_ref = scope.downgrade();
        let (to_driver_tx, to_driver_rx) = mpsc::channel(64);
        let (to_peer_tx, to_peer_rx) = mpsc::channel(64);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();

        let started = std::time::Instant::now();
        let driver = test_driver_loop(
            netstack,
            dispatch,
            scope_ref,
            to_driver_rx,
            to_peer_tx,
            wake_mode,
            stop_rx,
        );
        let peer = peer_echo_client(to_peer_rx, to_driver_tx, total, stop_tx);
        let budget = match wake_mode {
            DriverWake::EventAndTimer => Duration::from_secs(15),
            DriverWake::TimerOnly => Duration::from_secs(30),
        };
        let result = tokio::time::timeout(budget, async {
            let (peer_res, ()) = tokio::join!(peer, driver);
            peer_res
        })
        .await
        .map_err(|_| format!("{wake_mode:?} echo scenario timed out after {budget:?}"))?;
        let elapsed = started.elapsed();
        // 先落 scope 结束（abort relay/dispatch 任务）再返回，避免任务残留到下一轮。
        drop(scope);
        let received = result?;
        if received != total {
            return Err(format!("received {received}/{total} bytes"));
        }
        let mib = total as f64 / (1024.0 * 1024.0);
        Ok((mib / elapsed.as_secs_f64(), elapsed))
    }

    /// fc9sa 验收：TUN TCP 回显吞吐 A/B——现态（tx_wake 事件唤醒 + 100ms 兜底）
    /// 对 TX 只搭 100ms tick 的病理形态（`TimerOnly`）。
    ///
    /// 判据：
    /// - 现态必须远离 100ms 节奏天花板：实测要求 ≥ 5 MiB/s（旧 64KiB/100–200ms ≈ 0.32–0.64 MiB/s
    ///   量级，数倍余量）；
    /// - 病理对照必须在 100ms 节拍天花板附近（≤ 1.5 MiB/s）且现态 / 对照 ≥ 5×—— 同测对照证明
    ///   harness 真能抓到节拍病，而不是恒绿安慰剂。
    #[tokio::test]
    #[allow(clippy::print_stderr)] // 吞吐实测数字是验收证据（报告引用）
    async fn tcp_echo_throughput_unblocked_by_tx_wake_and_100ms_cadence_is_slow() {
        const CURRENT_BYTES: usize = 4 * 1024 * 1024;
        const LEGACY_BYTES: usize = 1024 * 1024;

        let (current_mbps, current_elapsed) =
            measure_tun_echo_throughput(DriverWake::EventAndTimer, CURRENT_BYTES)
                .await
                .expect("event+timer echo scenario must complete");
        let (legacy_mbps, legacy_elapsed) =
            measure_tun_echo_throughput(DriverWake::TimerOnly, LEGACY_BYTES)
                .await
                .expect("timer-only control echo scenario must complete");
        eprintln!(
            "tun tcp echo cadence A/B: current {CURRENT_BYTES}B in {current_elapsed:?} = \
             {current_mbps:.2} MiB/s; timer-only {LEGACY_BYTES}B in {legacy_elapsed:?} = \
             {legacy_mbps:.2} MiB/s; ratio {:.1}x",
            current_mbps / legacy_mbps
        );

        assert!(
            current_mbps >= 5.0,
            "fc9sa 现态吞吐必须远离 100ms 节奏天花板（目标 ≥5 MiB/s），实测 {current_mbps:.2} MiB/s"
        );
        assert!(
            legacy_mbps <= 1.5,
            "对照 harness 必须复现旧 100ms 节拍病（预期 ≤1.5 MiB/s），实测 {legacy_mbps:.2} MiB/s"
        );
        assert!(
            current_mbps >= legacy_mbps * 5.0,
            "现态/旧态吞吐比必须 ≥5×（实测 {current_mbps:.2} / {legacy_mbps:.2}）"
        );
    }

    // ===== GH #154：TX 写回失败不再静默 =====

    /// 部分失败：成功包照常计数、失败包计数，逐包只尝试一次（不重放已送达条目）。
    #[tokio::test]
    async fn write_tx_back_sequential_counts_partial_failure_without_replay() {
        let pkts = vec![vec![1u8], vec![2u8], vec![3u8]];
        let mut attempted = Vec::new();
        let outcome = write_tx_back_sequential(&pkts, |pkt| {
            let first = pkt[0];
            attempted.push(first);
            async move {
                if first == 2 { Err(std::io::Error::other("device write failed")) } else { Ok(1) }
            }
        })
        .await;
        assert_eq!(outcome, TxWritebackOutcome { sent: 2, failed: 1 });
        assert_eq!(attempted, vec![1, 2, 3], "每个包只尝试一次，已送达包不得重放");
    }

    /// 连续整轮失败达到阈值 → 判定设备不可写（driver 退出）；部分成功/成功会清零。
    #[test]
    fn persistent_tx_writeback_failure_declares_device_unusable() {
        let mut consecutive = 0u32;
        for round in 1..=TX_WRITEBACK_FAILURE_LIMIT {
            let fatal =
                record_tx_writeback(&mut consecutive, TxWritebackOutcome { sent: 0, failed: 2 });
            assert_eq!(
                fatal,
                round >= TX_WRITEBACK_FAILURE_LIMIT,
                "达阈值才判不可写 round={round}"
            );
        }
        // 一轮成功即清零：再失败需重新累计满阈值。
        assert!(!record_tx_writeback(&mut consecutive, TxWritebackOutcome { sent: 1, failed: 0 }));
        assert!(!record_tx_writeback(&mut consecutive, TxWritebackOutcome { sent: 0, failed: 1 }));
        assert!(!record_tx_writeback(&mut consecutive, TxWritebackOutcome { sent: 1, failed: 1 }));
        assert_eq!(consecutive, 0, "部分成功说明设备仍可写，清零连续失败");
        // 空轮不刷新计数。
        let mut c = 5;
        assert!(!record_tx_writeback(&mut c, TxWritebackOutcome::default()));
        assert_eq!(c, 5);
    }

    // ===== GH #141：dispatcher 写端消失后中继必须收尾而非继续吞客户端数据 =====

    #[tokio::test]
    async fn relay_dispatcher_write_failure_tears_down_socket() {
        let netstack = admission_netstack();
        let (accepted, server_isn) = handshake_via_driver(&netstack, 40000).await;
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;

        let (dispatcher_writer, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, dispatcher_reader) = tokio::io::duplex(DUPLEX_BUF);
        // 消费端消失（dispatcher 已退出）：relay 写回必失败。
        drop(dispatcher_reader);
        let relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: Duration::from_secs(1800),
            last_activity: xray_frame::compat::clock().now_instant(),
            upstream_eof: false,
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
        };
        let relay_task = xray_common::testing::spawn("relay-dispatcher-gone", relay.run());
        tokio::task::yield_now().await;

        // 客户端继续发数据：中继必须检测写失败并收尾（不得继续消费即使客户端以为已送达）。
        let payload = b"client-data-after-dispatcher-gone";
        let data_pkt = make_test_ipv4_tcp_packet_with_payload(
            [10, 0, 0, 2],
            40000,
            [1, 1, 1, 1],
            443,
            1001,
            server_isn.wrapping_add(1),
            0x18,
            payload,
        );
        {
            let mut stack = netstack.lock().await;
            let _ = drive_stack_batch(&mut stack, vec![data_pkt]);
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            while !relay_task.is_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("relay must terminate when dispatcher-facing write fails");
        assert_eq!(
            netstack.lock().await.socket_count(),
            1,
            "terminal write failure must teardown the TUN socket (only ICMP socket remains)"
        );
        drop(dispatcher_writer);
    }

    // ===== GH #138：dispatcher EOF 后等待 TX 排空的有界兜底 =====

    /// 对端通告零窗口且不再重开：dispatcher EOF 后不能立即摘 socket，但必须在
    /// 有界时间（TCP_DRAIN_MS=2s）内收尾摘除，不得永久保留。
    #[tokio::test]
    async fn relay_dispatcher_eof_with_zero_window_removes_socket_after_bound() {
        let netstack = admission_netstack();
        let (accepted, server_isn) = handshake_via_driver(&netstack, 40000).await;
        let handle = accepted[0].handle;
        let permit = accepted.into_iter().next().expect("one accept").permit;

        let (mut dispatcher_writer, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, _dispatcher_reader) = tokio::io::duplex(DUPLEX_BUF);
        let relay = TunTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            idle: Duration::from_secs(1800),
            last_activity: xray_frame::compat::clock().now_instant(),
            upstream_eof: false,
            _permit: permit,
            recv_buf: vec![0u8; RELAY_RECV_BUF],
        };
        let _relay_task = xray_common::testing::spawn("relay-zero-window-eof", relay.run());

        // 对端 ACK 通告零窗口（TCP window 字段 = IP 20 + TCP 14）。
        let mut zero_window_ack = make_test_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [1, 1, 1, 1],
            443,
            1001,
            server_isn.wrapping_add(1),
            0x10,
        );
        zero_window_ack[34..36].copy_from_slice(&0u16.to_be_bytes());
        {
            let mut stack = netstack.lock().await;
            let _ = drive_stack_batch(&mut stack, vec![zero_window_ack]);
        }

        // 响应写入 socket TX 缓冲，但零窗口下无法发到对端。
        dispatcher_writer.write_all(b"queued-response").await.expect("write response");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(netstack.lock().await.socket_count(), 2, "response queued, socket alive");

        // dispatcher EOF（写端关闭）→ 有界等待后排空失败必须收尾摘除。
        let eof_at = std::time::Instant::now();
        drop(dispatcher_writer);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if netstack.lock().await.socket_count() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("zero-window socket must be removed after bounded drain timeout");
        assert!(
            eof_at.elapsed() >= Duration::from_millis(1500),
            "must wait drain bound instead of removing immediately, elapsed={:?}",
            eof_at.elapsed()
        );
    }
}
