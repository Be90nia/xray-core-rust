//! WireGuard 入站 Handler——接收 WireGuard 流量并注入本地。
//!
//! 对应 Go `proxy/wireguard/server.go` 的 `Server.Process`。
//!
//! ## 流程
//!
//! 1. 监听 UDP 端口
//! 2. 接收 WG 数据报 → Tunnel.decapsulate → smoltcp netstack
//! 3. smoltcp 把入站 TCP 流通过 dispatcher 注入本地
//!
//! ## TCP 连接流
//!
//! driver task 驱动 WG 协议 + netstack poll；accept loop（与 driver 同 task，
//! `select!` 并发）poll 后 drain 已 Established 的惰性监听连接 → 通知 dispatcher。
//! 对应 Go `tcp.NewForwarder(r.CreateEndpoint() → handler.HandleConnection)`。
//! 中继模式与 `xray-proxy-tun/src/inbound.rs::TunTcpRelay` 一致。

use std::{
    collections::HashMap,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use parking_lot::Mutex as ParkMutex;
use skeleton_infra::fx::Spawned;
use smoltcp::{iface::SocketHandle, wire::IpEndpoint};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex as AsyncMutex, Notify, mpsc},
    time::interval,
};
use xray_app_dispatcher::{AccessContext, DispatchHandler, UdpDispatchSession};
use xray_buf::io::{new_reader, new_writer};
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_features::inbound::{InboundError, InboundListener};
use xray_frame::scope::{ComponentScope, ScopeRef};
use xray_transport::link::Link;

use crate::{
    config::DeviceConfig,
    dispatcher::{SocketWakes, next_poll_delay, notify_waker, wait_poll_delay},
    driver::{WgDriver, bind_udp_socket},
    error::Result,
    netstack::{WgNetStack, nanos_now},
    peer::{SharedPeer, shared_peer},
    users::{DriverSlot, WgUserRegistry},
};

/// duplex 缓冲大小。
const DUPLEX_BUF: usize = 64 * 1024;

/// accept loop 轮询间隔（ms）。
const ACCEPT_POLL_MS: u64 = 100;

/// 内层 UDP 会话空闲淘汰（秒）——对齐 tun inbound 同款阈值（票 8gr6/p14e）；
/// Go `CancelAfterInactivity(4min)` 的保守近似（udp_session.rs ponytail 注：
/// 中央 session 不内置空闲超时，由调用方生命周期管理）。
const WG_UDP_SESSION_IDLE_SECS: u64 = 60;

/// UDP 会话/监听清扫周期（秒）。
const WG_UDP_SWEEP_SECS: u64 = 30;

/// TCP relay 关闭前等待 FIN/残留数据被确认的上限（票 97ng）。
const FINISH_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// 单会话待发数据报队列上限（Go `udpQueueLimit = 1024` 同值，满即丢）。
const WG_UDP_QUEUE_CAP: usize = 1024;

/// 主任务/close 排空一代子账本（全 abortable 任务）的上限（GH #136）。
const WG_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// 主任务结局：`None` = 停机信号先到；`Some(reason)` = 主任务自行结束（真实原因）。
type MainExit = Option<&'static str>;

/// 关闭 future（'static，供 proxyman `PinFuture` 适配；GH #136）。
pub(crate) type CloseFuture =
    std::pin::Pin<Box<dyn Future<Output = std::result::Result<(), InboundError>> + Send>>;

/// WireGuard 入站 Handler。
///
/// 持有 driver + 监听状态 + 监听端口 + dispatcher handler。
pub struct WireguardInboundHandler {
    tag: String,
    port: u16,
    started: AtomicBool,
    /// driver 句柄槽——start() 后消费；与 registry 共享（动态热插）。
    driver: DriverSlot,
    /// driver 代际模板（GH #136 可重启）：每次 start 重建全新 WgDriver
    /// （`queue_rx` 一次消费、worker/read 任务不跨代复用），并重放 registry 动态用户。
    initial_peers: Vec<SharedPeer>,
    initial_cidrs: Vec<Vec<smoltcp::wire::IpCidr>>,
    sock: Arc<tokio::net::UdpSocket>,
    num_workers: i32,
    /// join handle——诊断用（`main_task_finished`）；任务归 `scope` 托管。
    join: ParkMutex<Option<Spawned<()>>>,
    /// 外层代账本（GH #136）：只住主任务（driver + accept loop select）。
    scope: ParkMutex<Option<ComponentScope>>,
    /// 代内子账本（TCP 中继/dispatch、UDP 会话、sweeper）：主任务退出时自己
    /// drain，`close()` 也显式级联 drain（ADR-0004 形态②，owner 两份克隆无环）。
    flow_scope: ParkMutex<Option<ComponentScope>>,
    /// 内部终止口（`inject_main_task_exit`，生产零调用）：让主任务按「自行结束」
    /// 结局退出，供 serve 壳死亡台账契约测试用。
    injected_exit: Arc<Notify>,
    /// smoltcp 网栈句柄（与 driver 共享）。
    netstack: Arc<AsyncMutex<WgNetStack>>,
    /// dispatcher handler（TCP accept 后桥接到 outbound）。
    dispatch: Arc<dyn DispatchHandler>,
    /// 动态用户注册表（AddUser/RemoveUser，Go `users sync.Map` 等价物）。
    /// Arc 共享给 accept loop（dispatch 挂 per-user 上下文，bd ttni）。
    registry: Arc<WgUserRegistry>,
}

impl WireguardInboundHandler {
    /// 从 DeviceConfig 构造入站 Handler。
    ///
    /// 不在此 spawn driver——构造仅做参数校验。`start()` 时启动。
    ///
    /// # 参数
    ///
    /// - `tag`：handler 唯一标识
    /// - `config`：DeviceConfig（is_client 应为 false）
    /// - `listen_port`：UDP 监听端口
    /// - `dispatch`：dispatcher handler（TCP accept 后桥接到 outbound）
    pub async fn new(
        tag: impl Into<String>,
        config: &DeviceConfig,
        listen_port: u16,
        dispatch: Arc<dyn DispatchHandler>,
    ) -> Result<Self> {
        let tag = tag.into();
        // bd 7v0k③：peers 空允许启动（Go 官方空配置 + API 建户；
        // xray api inbound_user_add 载荷支持另票）
        // 创建所有配置的 peer session（multi-peer server 模式）
        let mut peers = Vec::with_capacity(config.peers.len());
        let mut allowed_cidrs = Vec::with_capacity(config.peers.len());
        for (i, peer_cfg) in config.peers.iter().enumerate() {
            peers.push(shared_peer(config, peer_cfg, i as u32)?);
            let cidrs: Vec<smoltcp::wire::IpCidr> =
                peer_cfg.allowed_ips.iter().filter_map(|s| s.parse().ok()).collect();
            allowed_cidrs.push(cidrs);
        }

        // 动态用户注册表（同 driver 槽 Arc 共享，AddUser/RemoveUser 热插）
        let driver_slot: DriverSlot = Arc::new(ParkMutex::new(None));
        let registry = Arc::new(WgUserRegistry::new(config.clone(), Arc::clone(&driver_slot))?);

        // 绑定监听 UDP
        let bind_addr = format!("0.0.0.0:{listen_port}");
        let sock = bind_udp_socket(&bind_addr).await?;

        // smoltcp 网栈
        let local_cidrs = parse_local_cidrs(config)?;
        let mtu = config.effective_mtu() as usize;
        let netstack = Arc::new(AsyncMutex::new(WgNetStack::new(&local_cidrs, mtu)));
        // num_workers（Go server.go:52 也传 conf.NumWorkers → netBind.workers）
        let initial_peers = peers.clone();
        let initial_cidrs = allowed_cidrs.clone();
        let driver = Arc::new(
            WgDriver::new_multi(peers, allowed_cidrs, Arc::clone(&sock), Arc::clone(&netstack))
                .with_num_workers(config.num_workers),
        );
        // driver 注入槽——此后 AddUser 可用（Go "too early" 边界与此对应）
        *driver_slot.lock() = Some(driver);

        Ok(Self {
            tag,
            port: listen_port,
            started: AtomicBool::new(false),
            driver: driver_slot,
            initial_peers,
            initial_cidrs,
            sock,
            num_workers: config.num_workers,
            registry,
            join: ParkMutex::new(None),
            scope: ParkMutex::new(None),
            flow_scope: ParkMutex::new(None),
            injected_exit: Arc::new(Notify::new()),
            netstack,
            dispatch,
        })
    }

    /// 共享 smoltcp 网栈句柄（dispatcher 桥接用）。
    #[must_use]
    pub fn netstack(&self) -> &Arc<AsyncMutex<WgNetStack>> {
        &self.netstack
    }

    /// 动态用户注册表句柄（原生 AddUser/RemoveUser 入口）。
    #[must_use]
    pub fn user_registry(&self) -> &WgUserRegistry {
        &self.registry
    }

    /// 同步启动核心——proxyman 适配器复用（PinFuture 要求 'static，逻辑不借 self 跨 await）。
    ///
    /// # Errors
    /// - [`InboundError::AlreadyStarted`]：重复启动。
    /// - [`InboundError::Closed`]：driver 槽为空。
    pub(crate) fn do_start(&self) -> std::result::Result<(), InboundError> {
        // 本路径不观察主任务结局（停机靠 `close()` abort）：结局接收端在此丢弃。
        self.spawn_main_task(std::future::pending::<()>()).map(|_| ())
    }

    /// 装配路径：启动主任务并等它结束，主任务**自己**听 `shutdown`。
    ///
    /// `start()` 只把主任务投进组件自持 scope 便返回，**不是** serve loop ⇒ 装配
    /// 时交出的 serve future 必须是「等主任务结局」，否则监视壳每次启动都看到
    /// serve 正常结束并记一条假死亡（bd i1kgv）。停机令牌同时交给主任务自听：
    /// 监视壳先判令牌把本 future drop 掉时，主任务仍会自己退出（不押在 drop 上）。
    ///
    /// # Errors
    ///
    /// 启动失败（重复启动 / driver 槽空），或主任务**非停机**结局——Err 文案即
    /// 真实原因（driver/accept 循环终止、panic、被中止），由 serve 壳落死亡台账。
    pub async fn serve_until_exit<F>(&self, shutdown: F) -> std::io::Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let exit = self
            .spawn_main_task(shutdown)
            .map_err(|e| std::io::Error::other(format!("wireguard inbound: {e}")))?;
        match exit.await {
            Ok(None) => Ok(()),
            Ok(Some(reason)) => Err(std::io::Error::other(reason)),
            // 结局发送端随 abort/panic 消亡：结局不可得，按非停机死亡上报。
            Err(_) => Err(std::io::Error::other(
                "wireguard main task ended without reason (panicked or aborted)",
            )),
        }
    }

    /// 主任务是否已启动（诊断/测试用；未启动 false）。
    #[must_use]
    pub fn main_task_started(&self) -> bool {
        self.join.lock().is_some()
    }

    /// 主任务是否已终局（诊断/测试用；未启动恒 false）。
    #[must_use]
    pub fn main_task_finished(&self) -> bool {
        self.join.lock().as_ref().is_some_and(Spawned::is_finished)
    }

    /// 测试注入口（生产零调用）：让主任务走「自行结束」结局退出，供 serve 壳的
    /// 死亡台账契约测试制造**非停机**结束。
    ///
    /// 走 [`Notify`]（permit 会留存）⇒ 主任务启动前后调用都可，不依赖时序。
    #[doc(hidden)]
    pub fn inject_main_task_exit(&self) {
        self.injected_exit.notify_one();
    }

    /// 构造新一代 WgDriver（GH #136 可重启）：`queue_rx` 一次消费 + worker/read
    /// 任务不跨代复用 ⇒ 每代全新 driver；重放 registry 动态用户（AddUser）。
    fn build_driver_generation(&self) -> Arc<WgDriver> {
        let driver = Arc::new(
            WgDriver::new_multi(
                self.initial_peers.clone(),
                self.initial_cidrs.clone(),
                Arc::clone(&self.sock),
                Arc::clone(&self.netstack),
            )
            .with_num_workers(self.num_workers),
        );
        for user in self.registry.list_users() {
            let cidrs: Vec<smoltcp::wire::IpCidr> =
                user.peer.allowed_ips.iter().filter_map(|s| s.parse().ok()).collect();
            driver.add_peer(Arc::clone(&user.session), cidrs);
        }
        driver
    }

    /// 启动主任务（driver + accept loop 同 task select），返回结局接收端。
    ///
    /// 结局：`None` = 停机先到；`Some(reason)` = 主任务自行结束（真实原因）。
    fn spawn_main_task<F>(
        &self,
        shutdown: F,
    ) -> std::result::Result<tokio::sync::oneshot::Receiver<MainExit>, InboundError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.started.swap(true, Ordering::SeqCst) {
            return Err(InboundError::AlreadyStarted(self.tag.clone()));
        }
        // GH #136：每代新建 driver（上次 close 后旧 driver 的 queue_rx 已消费殆尽）。
        let driver = self.build_driver_generation();
        *self.driver.lock() = Some(Arc::clone(&driver));

        let netstack = Arc::clone(&self.netstack);
        let registry = Arc::clone(&self.registry);
        let dispatch = Arc::clone(&self.dispatch);
        let injected_exit = Arc::clone(&self.injected_exit);
        let main_netstack = Arc::clone(&self.netstack);

        // GH #136：外层代账本住主任务；子账本住 accept loop 派生的中继/dispatch/
        // UDP 会话/sweeper——主任务退出与 close 都取消+等净它们（ADR-0004 子账本）。
        let scope = ComponentScope::new(format!("wg:{}", self.tag));
        let flow_scope = ComponentScope::new(format!("wg-flows:{}", self.tag));
        let flow_ref = flow_scope.downgrade();
        let flow_owner = flow_scope.clone();
        let (exit_tx, exit_rx) = tokio::sync::oneshot::channel();
        let main_task = async move {
            // biased + 停机优先：停机瞬间 driver 恰好退出不得被误记成死亡。
            let exit = tokio::select! {
                biased;
                _ = shutdown => None,
                _ = injected_exit.notified() => {
                    Some("wireguard main task stopped by injected exit")
                }
                _ = driver.main_loop() => Some("wireguard driver loop exited"),
                _ = wg_accept_loop(netstack, registry, dispatch, flow_ref) => {
                    Some("wireguard accept loop exited")
                }
            };
            // 任一分支持续终止（driver 失败 / accept loop 退出 / shutdown）⇒ 代终止：
            // 关闸 → abort 在途 → 等净全部子任务，再清网栈残留 flow socket。
            let report = flow_owner.drain(WG_DRAIN_TIMEOUT).await;
            let cleanup_incomplete =
                report.drain_interrupted || report.timed_out > 0 || report.still_running > 0;
            if cleanup_incomplete {
                crate::WG_LOG.error(format!(
                    "wireguard main exit: child cleanup incomplete interrupted={} timed_out={} \
                     still_running={}",
                    report.drain_interrupted, report.timed_out, report.still_running
                ));
            } else {
                main_netstack.lock().await.reset_active_flows();
            }
            // 结局供装配路径区分停机/死亡；`do_start` 等不观察结局的路径 send
            // 失败属预期（接收端已随调用方丢弃）。
            let _ = exit_tx.send(exit);
        };
        let handle = match scope.spawn(main_task) {
            Ok(handle) => handle,
            Err(e) => {
                self.started.store(false, Ordering::SeqCst);
                return Err(InboundError::Closed(format!("wg: managed scope closed: {e}")));
            },
        };
        *self.flow_scope.lock() = Some(flow_scope);
        *self.scope.lock() = Some(scope);
        *self.join.lock() = Some(handle);
        crate::WG_LOG
            .info(format!("wireguard inbound started tag={} port={}", self.tag, self.port));
        Ok(exit_rx)
    }

    /// 关闭核心（'static future：proxyman `PinFuture` 不能借 `&self`）。同步段先
    /// 取走代账本/句柄（关 started 闸、丢弃本代 driver 引用），异步段依次排空
    /// 子账本 → 外层 → 清 netstack 残留 flow socket。
    pub(crate) fn do_close_future(&self) -> CloseFuture {
        self.started.store(false, Ordering::SeqCst);
        let flow = self.flow_scope.lock().take();
        let scope = self.scope.lock().take();
        self.join.lock().take();
        // 本代 driver 丢弃（新一代在下次 start 重建）；其 read/worker 任务随
        // ShutGuard 退出，fx 随 Arc 归零 abort 兜底。
        *self.driver.lock() = None;
        let netstack = Arc::clone(&self.netstack);
        let tag = self.tag.clone();
        Box::pin(async move {
            let mut incomplete = 0usize;
            if let Some(flow) = flow {
                let report = flow.drain(WG_DRAIN_TIMEOUT).await;
                incomplete +=
                    report.timed_out + report.still_running + usize::from(report.drain_interrupted);
            }
            if let Some(scope) = scope {
                let report = scope.drain(WG_DRAIN_TIMEOUT).await;
                incomplete +=
                    report.timed_out + report.still_running + usize::from(report.drain_interrupted);
            }
            if incomplete > 0 {
                crate::WG_LOG.error(format!(
                    "wireguard inbound close incomplete: {incomplete} task(s) unfinished tag={tag}"
                ));
                return Err(InboundError::Closed(format!(
                    "wg close incomplete: {incomplete} task(s) unfinished at deadline"
                )));
            }
            // 在途未确认归零后才拆 socket（否则存活任务仍可能引用 handle）。
            netstack.lock().await.reset_active_flows();
            crate::WG_LOG.info(format!("wireguard inbound closed tag={tag}"));
            Ok(())
        })
    }

    /// 关闭核心（async 包装；trait/测试面复用 `do_close_future`）。
    pub(crate) async fn do_close(&self) -> std::result::Result<(), InboundError> {
        self.do_close_future().await
    }
}

#[async_trait]
impl InboundListener for WireguardInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    /// 启动 driver task + accept loop。
    ///
    /// driver（WG 协议 + netstack poll）与 accept loop（TCP accept 检测 + dispatch）
    /// 在同一 tokio task 内通过 `select!` 并发运行，共享 netstack AsyncMutex。
    async fn start(&self) -> std::result::Result<(), InboundError> {
        Self::do_start(self)
    }

    /// 关闭 driver task + accept loop。
    async fn close(&self) -> std::result::Result<(), InboundError> {
        Self::do_close(self).await
    }

    fn port(&self) -> u16 {
        self.port
    }
}

/// 从 DeviceConfig.endpoint 解析为 smoltcp IpCidr（与 outbound 共用逻辑）。
#[allow(clippy::incompatible_msrv)] // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
fn parse_local_cidrs(config: &DeviceConfig) -> Result<Vec<smoltcp::wire::IpCidr>> {
    let parsed = crate::wireguard::parse_endpoints(config)?;
    parsed
        .addrs
        .into_iter()
        .map(|addr| {
            let cidr_prefix = if addr.is_ipv4() { 32 } else { 128 };
            let smoltcp_addr = match addr {
                std::net::IpAddr::V4(v4) => smoltcp::wire::IpAddress::Ipv4(
                    smoltcp::wire::Ipv4Address::from_octets(v4.octets()),
                ),
                std::net::IpAddr::V6(v6) => smoltcp::wire::IpAddress::Ipv6(
                    smoltcp::wire::Ipv6Address::from_octets(v6.octets()),
                ),
            };
            Ok(smoltcp::wire::IpCidr::new(smoltcp_addr, cidr_prefix))
        })
        .collect()
}

/// accept loop——握手完成事件或 100ms 节拍驱动：poll 网栈并 drain 已建立的惰性监听连接，
/// dispatch 到 outbound。
///
/// 监听 socket 不在启动时预建：netstack 在嗅探到隧道内 TCP SYN 时按目标 tuple
/// 惰性建立（smoltcp 无通配监听语义，对应 Go `tcp.NewForwarder` 的 per-request
/// accept）。本 loop 只负责 poll → [`WgNetStack::drain_accepted`] →
/// 每条新连接 spawn duplex 中继 + dispatch。
async fn wg_accept_loop(
    netstack: Arc<AsyncMutex<WgNetStack>>,
    registry: Arc<WgUserRegistry>,
    dispatch: Arc<dyn DispatchHandler>,
    scope: ScopeRef,
) {
    let mut timer = interval(Duration::from_millis(ACCEPT_POLL_MS));
    // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    crate::WG_LOG.debug("wg accept loop started");
    // 握手完成即唤醒（bd zw1t8 B）：waker 注册在每个惰性监听 socket 上，状态一变
    // （SynReceived → Established）smoltcp 就 wake——accept 不再等 100ms 节拍；节拍窗口内
    // 已握手的连接曾把同目标第 17 条连接挤出 per-tuple 上限。定时器保留兜底（常量不改）。
    let (accept_wake, accept_waker) = notify_waker();
    netstack.lock().await.set_accept_waker(accept_waker);

    // 内层 UDP 转发（票 z7ya）：per-源会话表 + 空闲清扫（Go udp forwarder 语义，
    // 结构对齐 xray-proxy-tun/src/inbound.rs 的 full-cone 会话模型）
    let udp_sessions: WgUdpSessions = Arc::new(ParkMutex::new(HashMap::new()));
    let sweep_netstack = Arc::clone(&netstack);
    let sweep_sessions = Arc::clone(&udp_sessions);
    // GH #136：sweeper 归 driver 代子账本（主任务退出/close drain 即 abort+等净，
    // 不再随 JoinHandle drop 永久泄漏）。
    let sweep_ref = scope.clone();
    if sweep_ref
        .spawn(async move {
            let mut tick = interval(Duration::from_secs(WG_UDP_SWEEP_SECS));
            // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await; // 跳过首个立即 tick（启动时全为新）
            loop {
                tick.tick().await;
                let now = nanos_now();
                let idle = (WG_UDP_SESSION_IDLE_SECS as i64) * 1_000_000_000;
                {
                    let mut stack = sweep_netstack.lock().await;
                    stack.sweep_udp(now, idle);
                    // bd uuw3l：TCP 监听槽位同款老化——否则 512 只不完成握手的 SYN
                    // 永久占位，该 inbound 的 TCP 再也不通（只能重启）。
                    stack.sweep_listens(now, idle);
                }
                let mut map = sweep_sessions.lock();
                let expired: Vec<IpEndpoint> = map
                    .iter()
                    .filter(|(_, s)| now.saturating_sub(s.last_used_nanos) > idle)
                    .map(|(k, _)| *k)
                    .collect();
                for k in expired {
                    map.remove(&k);
                }
            }
        })
        .is_err()
    {
        crate::WG_LOG.warn("wg udp sweeper refused by closed flow scope");
    }

    loop {
        tokio::select! {
            _ = timer.tick() => {}
            _ = accept_wake.notified() => {}
        }
        let mut stack = netstack.lock().await;
        stack.poll(smoltcp::time::Instant::now());

        for event in stack.drain_accepted() {
            // Go gVisor netstack 缺省无 Nagle、无延迟 ACK；交中继前配置，避免非 MSS
            // 对齐的尾部残段被扣到 10ms 延迟 ACK 之后。
            stack.with_tcp_socket(event.handle, |s| {
                s.set_nagle_enabled(false);
                s.set_ack_delay(None);
            });
            // 从 local endpoint 构建 destination（隧道内目标）
            let dest = match ip_endpoint_to_destination(&event.local) {
                Some(d) => d,
                None => {
                    crate::WG_LOG.warn(format!(
                        "wg tcp accept: no local endpoint, dropping connection remote={}",
                        event.remote
                    ));
                    stack.remove_socket(event.handle);
                    continue;
                },
            };

            // 创建两路 duplex 桥接 smoltcp socket ↔ Link
            // ponytail: 双 duplex（up/down 独立），与 tun TunTcpRelay 一致
            let (client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
            let (relay_to_client, client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
            let link = Link::new(new_reader(client_from_relay), new_writer(client_to_relay));

            crate::WG_LOG.debug(format!(
                "wg tcp connection accepted → dispatch handle={:?} remote={} dest={:?}",
                event.handle, event.remote, dest
            ));

            // spawn 中继 task（smoltcp socket ↔ duplex）
            let relay = WgTcpRelay {
                from_client: relay_from_client,
                to_client: relay_to_client,
                netstack: Arc::clone(&netstack),
                handle: event.handle,
                upstream_eof: false,
            };
            // 票 #247：准入配额随 relay 任务存活（正常结束 / spawn 失败 / 取消都 Drop 归还）。
            let permit = event.permit;
            // GH #136：relay 归 driver 代子账本（drain 即 abort+等净）。拒发（关闸
            // 停机窗口）⇒ future 随 Err drop（permit 归还）并摘 socket，不静默。
            let handle = event.handle;
            if scope
                .spawn(async move {
                    let _permit = permit;
                    relay.run().await
                })
                .is_err()
            {
                crate::WG_LOG.debug(format!(
                    "wg tcp relay spawn refused (flow scope closed) handle={handle:?}"
                ));
                stack.remove_socket(handle);
                continue;
            }

            // spawn dispatch（link → outbound），挂 per-user 上下文
            // （Go server.go:352-364：GetUserByAddr(隧道内源) →
            // session.Inbound{Source, User}；bd ttni）
            let user = match &event.remote.addr {
                smoltcp::wire::IpAddress::Ipv4(v4) => registry
                    .get_user_by_addr(std::net::IpAddr::V4(std::net::Ipv4Addr::from(v4.octets()))),
                smoltcp::wire::IpAddress::Ipv6(v6) => registry
                    .get_user_by_addr(std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6.octets()))),
            };
            let access = AccessContext {
                from: event.remote.to_string(),
                email: user.as_ref().map(|u| u.email.clone()).unwrap_or_default(),
                level: user.as_ref().map_or(0, |u| u.level),
                inbound_tag: String::new(),
                allowed_network: None,
                ..Default::default()
            };
            let dispatch = Arc::clone(&dispatch);
            // GH #136：per-conn dispatch 同归 driver 代子账本（drain abort）。
            let dispatch_ref = scope.clone();
            if dispatch_ref
                .spawn(async move {
                    dispatch.dispatch_with_access(&dest, link, access).await;
                })
                .is_err()
            {
                crate::WG_LOG.debug("wg tcp dispatch spawn refused (flow scope closed)");
            }
        }

        // 内层 UDP：drain 全部转发监听的待收数据报并路由到 per-源会话。
        // 锁内只做同步 drain（无 await）；会话 spawn/入队均非阻塞。
        let now = nanos_now();
        for (dst, src, payload) in stack.drain_udp(now) {
            forward_wg_udp_datagram(
                &scope,
                &udp_sessions,
                &netstack,
                &dispatch,
                dst,
                src,
                payload,
                now,
            );
        }
    }
}

/// smoltcp IpEndpoint → Destination（TCP）。
fn ip_endpoint_to_destination(local: &Option<IpEndpoint>) -> Option<Destination> {
    let ep = local.as_ref()?;
    let address = match ep.addr {
        smoltcp::wire::IpAddress::Ipv4(v4) => Address::IPv4(std::net::Ipv4Addr::from(v4.octets())),
        smoltcp::wire::IpAddress::Ipv6(v6) => Address::IPv6(std::net::Ipv6Addr::from(v6.octets())),
    };
    Some(Destination::new(address, Port::new(ep.port), Network::TCP))
}

/// smoltcp IpAddress → xray Address（隧道内 endpoint 转换，仅 IP）。
fn ip_address_to_address(addr: &smoltcp::wire::IpAddress) -> Address {
    match addr {
        smoltcp::wire::IpAddress::Ipv4(v4) => Address::IPv4(std::net::Ipv4Addr::from(v4.octets())),
        smoltcp::wire::IpAddress::Ipv6(v6) => Address::IPv6(std::net::Ipv6Addr::from(v6.octets())),
    }
}

/// xray Address（仅 IP）→ smoltcp IpEndpoint；Domain 返回 None（回包无 IP 源）。
fn address_to_ip_endpoint(address: &Address, port: u16) -> Option<IpEndpoint> {
    let addr = match address {
        Address::IPv4(v4) => smoltcp::wire::IpAddress::Ipv4(crate::netstack::to_smoltcp_v4(*v4)),
        Address::IPv6(v6) => smoltcp::wire::IpAddress::Ipv6(crate::netstack::to_smoltcp_v6(*v6)),
        Address::Domain(_) => return None,
    };
    Some(IpEndpoint { addr, port })
}

// ===== 内层 UDP 转发（票 z7ya，对应 Go udp forwarder） =====

/// 内层 UDP 会话命令。
enum WgUdpCmd {
    Send { dest: Destination, payload: Vec<u8> },
}

/// per-隧道内源 UDP 会话句柄（full-cone NAT 键 = 源 endpoint）。
///
/// 对应 Go `proxy/tun/udp_fullcone.go` 的 `udpConns[src]` 与
/// `xray-proxy-tun/src/inbound.rs::UdpSessionEntry`：map 只留非阻塞入队口 +
/// 最近使用时间，owner task 独占 [`UdpDispatchSession`]。sweep/摘除 → cmd_tx
/// 随 entry drop → task 退出 → session drop → dispatch duplex EOF，outbound 回收。
struct WgUdpSession {
    cmd_tx: mpsc::Sender<WgUdpCmd>,
    last_used_nanos: i64,
}

/// 会话表（accept loop 与 sweeper 共享）。
type WgUdpSessions = Arc<ParkMutex<HashMap<IpEndpoint, WgUdpSession>>>;

/// 单个内层 UDP 数据报路由：per-源会话命中即入队转发，未命中建会话。
///
/// 对应 Go `udpConnectionHandler.HandlePacket`：按源 endpoint full-cone 分桶，
/// 队列满丢包（Go `> queue full` 同语义）；首包目标决定 dispatch 链路，后续包
/// 各带目标由 XUDP 帧头 per-packet 路由。owner task 已退出时摘除死会话、本包
/// 丢弃，后续包按新会话重建（Go `connectionFinished` 同语义）。
///
/// 8/7 参豁免台账（B6 t975 新增 `fx` 后越线）：①数据面 4 元（dst/src/payload/
/// now）收包 → `now` 是 accept loop 级共享时钟戳，非 per-报文属性，塞进结构
/// 是语义谎；②infra 面 4 引用（fx/sessions/netstack/dispatch）收包 →
/// per-报文构造 = 4 次 Arc clone（UDP 快路新增分配），或借用结构体（构造点
/// 仍 8 项，纯搬运）。唯一调用方 wg_accept_loop 两组成员各自独立另用，收包
/// 牵动整个 accept loop 局部布局 → 无语义收益，allow + 台账（仓规：豁免一律
/// 显式 allow + 理由）。
#[allow(clippy::too_many_arguments, reason = "8/7 参：收包两种形态均负收益，见上函数 doc 台账")]
fn forward_wg_udp_datagram(
    scope: &ScopeRef,
    sessions: &WgUdpSessions,
    netstack: &Arc<AsyncMutex<WgNetStack>>,
    dispatch: &Arc<dyn DispatchHandler>,
    dst: IpEndpoint,
    src: IpEndpoint,
    payload: Vec<u8>,
    now: i64,
) {
    let dest = Destination::udp(ip_address_to_address(&dst.addr), Port::new(dst.port));
    let mut map = sessions.lock();
    if let Some(entry) = map.get_mut(&src) {
        entry.last_used_nanos = now;
        match entry.cmd_tx.try_send(WgUdpCmd::Send { dest, payload }) {
            Ok(()) => return,
            Err(mpsc::error::TrySendError::Full(_)) => {
                // 逐报文丢弃分支（仅 overload 时触发，非稳态逐包路径）。event! 逃生口
                // 已随 redline_sites 门关闭（PM 2026-10-27 裁决），一律迁 LogFacade。
                crate::WG_LOG.debug(format!(
                    "wg udp: session queue full, packet dropped src={src} dst={dst:?}"
                ));
                return;
            },
            Err(mpsc::error::TrySendError::Closed(_)) => {
                crate::WG_LOG
                    .debug(format!("wg udp: session closed by outbound, packet dropped src={src}"));
            },
        }
        map.remove(&src);
        return;
    }
    let (cmd_tx, cmd_rx) = mpsc::channel(WG_UDP_QUEUE_CAP);
    // GH #136：UDP 快路 per-源会话任务归 driver 代子账本（drain 即 abort+等净）；
    // 拒发不发布会话条目（无回程的 channel 入表 = 同源包全丢到 sweep）。
    if scope
        .spawn(run_wg_udp_session(
            Arc::clone(dispatch),
            cmd_rx,
            Arc::clone(netstack),
            src,
            dest,
            payload,
        ))
        .is_err()
    {
        crate::WG_LOG.debug(format!("wg udp session spawn refused (flow scope closed) src={src}"));
        return;
    }
    map.insert(src, WgUdpSession { cmd_tx, last_used_nanos: now });
}

/// 内层 UDP 会话 owner task（per-隧道内源，Go `udpConn` 等价物）。
///
/// 独占一个 [`UdpDispatchSession`]：
/// - 上行：cmd 队列（accept loop 非阻塞入队）→ `send_packet`（XUDP 帧 → dispatcher）
/// - 下行：`recv_packet` → 从**原目标** endpoint 发回 smoltcp（Go `writeUDP(payload, dst, src)`
///   语义），driver 定时器 drain_tx 加密发回 WG client。
///
/// 回包源取请求的原目标而非 XUDP 帧来源：帧来源是真实应答方，被 freedom override /
/// 代理链改写后对隧道内客户端不可达（Go `udp_fullcone.go` `Write` 用会话的 `c.dst`）。
///
/// 退出条件：cmd 口关闭（sweep/摘除）、outbound 关闭（`Ok(None)`）、收发 IO 错。
async fn run_wg_udp_session(
    dispatch: Arc<dyn DispatchHandler>,
    mut cmd_rx: mpsc::Receiver<WgUdpCmd>,
    netstack: Arc<AsyncMutex<WgNetStack>>,
    inner_src: IpEndpoint,
    first_dest: Destination,
    first_payload: Vec<u8>,
) {
    let mut session = UdpDispatchSession::new(dispatch);
    // 回包源 = 最近一次请求的原目标（会话换目标时跟随；Go 固定用建会话时的 dst）。
    let mut reply_src = address_to_ip_endpoint(first_dest.address(), first_dest.port().value());
    if let Err(e) = session.send_packet(&first_dest, &first_payload).await {
        crate::WG_LOG.warn(format!(
            "wg udp: first send_packet failed error={e} src={inner_src} dst={first_dest:?}"
        ));
        return;
    }
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                Some(WgUdpCmd::Send { dest, payload }) => {
                    reply_src =
                        address_to_ip_endpoint(dest.address(), dest.port().value()).or(reply_src);
                    if let Err(e) = session.send_packet(&dest, &payload).await {
                        crate::WG_LOG.warn(format!(
                            "wg udp: send_packet failed error={e} src={inner_src} dst={dest:?}"
                        ));
                        return;
                    }
                },
                None => {
                    crate::WG_LOG.debug(format!("wg udp: session swept src={inner_src}"));
                    return;
                },
            },
            resp = session.recv_packet() => match resp {
                Ok(Some((source, payload))) => {
                    // 原目标仅 IP 包来源（内层数据报目标恒为 IP）；域名才退化为帧来源。
                    let Some(reply_src) = reply_src
                        .or_else(|| address_to_ip_endpoint(source.address(), source.port().value()))
                    else {
                        crate::WG_LOG.warn(format!(
                            "wg udp: reply source unusable, dropped src={inner_src} resp={source}"
                        ));
                        continue;
                    };
                    let mut stack = netstack.lock().await;
                    let sent = stack.udp_send_reply(reply_src, &payload, inner_src, nanos_now());
                    stack.poll(smoltcp::time::Instant::now());
                    if !sent {
                        crate::WG_LOG.warn(format!(
                            "wg udp: reply dropped (socket unavailable) src={inner_src} reply_src={reply_src:?}"
                        ));
                    }
                },
                Ok(None) => {
                    crate::WG_LOG.debug(format!("wg udp: outbound closed session src={inner_src}"));
                    return;
                },
                Err(e) => {
                    crate::WG_LOG
                        .warn(format!("wg udp: recv_packet failed error={e} src={inner_src}"));
                    return;
                },
            },
        }
    }
}

/// [`WgTcpRelay::recv_from_smoltcp`] 的三态结果（GH #142 半关闭语义）。
enum WgSmoltcpRecv {
    /// socket 正常（可能搬了数据）。
    Alive,
    /// 对端 FIN 已收（CloseWait）：EOF 已向 dispatcher 发出，socket 保留——
    /// 本端发送半仍活着（半关闭保留反方向）。
    PeerFin,
    /// socket 已死（RST/全关）或 dispatcher 侧写失败——立即收尾。
    Dead,
}

/// smoltcp TCP socket ↔ tokio duplex 中继 task（inbound 方向）。
///
/// 持有 duplex 的"远端" + netstack + socket handle，桥接 WG 侧的 smoltcp
/// TCP socket 与 dispatcher Link 的读写端。
///
/// # ponytail: 与 xray-proxy-tun/src/inbound.rs::TunTcpRelay 和
/// xray-proxy-wireguard/src/dispatcher.rs::TcpRelay 结构相同，仅 netstack 类型不同。
/// 第三个消费者已出现——后续提取共享 trait。
struct WgTcpRelay {
    /// 从 Link 写入端读取用户数据（up 方向）。
    from_client: tokio::io::DuplexStream,
    /// 向 Link 读取端写入 smoltcp 数据（down 方向）。
    to_client: tokio::io::DuplexStream,
    /// smoltcp 网栈。
    netstack: Arc<AsyncMutex<WgNetStack>>,
    /// 已 accept 的 smoltcp TCP socket handle。
    handle: SocketHandle,
    /// 对端 FIN（CloseWait）的 EOF 已向 dispatcher 发出（只发一次）。
    upstream_eof: bool,
}

impl WgTcpRelay {
    /// 运行中继循环直到 socket 关闭或出错。
    ///
    /// GH #142 半关闭：对端 FIN（隧道客户端关写）只关闭 smoltcp→dispatcher 方向
    /// （`to_client.shutdown()` 一次），socket 留在 CloseWait 继续把 dispatcher
    /// 响应经 `send_to_smoltcp` 发回客户端；dispatcher EOF（`from_client` 读 0）
    /// 才发 FIN 并排空到终态；dispatcher I/O 错与 socket 死透走 abort 立即收尾。
    async fn run(mut self) {
        let wake = SocketWakes::new();

        // 上/下行 scratch 缓冲在循环外复用（bd m6pkl-N6：曾每轮 `vec![0u8;8192]`，
        // tick 5ms ⇒ 空转期每连接 200 次/s 分配；内容每次被覆盖，无需清零）。
        // down_buf 提到 64KiB 与 smoltcp 接收窗等大：单拍排空整个接收缓冲（bd jgan9）。
        let mut user_buf = vec![0u8; 8192];
        let mut down_buf = vec![0u8; 64 * 1024];

        loop {
            // 先排空接收侧再等待（bd jgan9 阶段二，同 dispatcher.rs::TcpRelay）：排空的
            // 同时在栈锁内注册下行 waker，注册恒在等待之前。
            // up: smoltcp socket recv（WG client 请求）→ link.reader 供 dispatcher 读取
            match self.recv_from_smoltcp(&mut down_buf, &wake).await {
                WgSmoltcpRecv::Dead => {
                    self.finish_abort().await;
                    return;
                },
                WgSmoltcpRecv::Alive | WgSmoltcpRecv::PeerFin => {},
            }
            let delay = next_poll_delay(&self.netstack).await;
            tokio::select! {
                // down: dispatcher 写 link.writer 的响应数据 → smoltcp socket send → WG client
                result = self.from_client.read(&mut user_buf) => {
                    match result {
                        // dispatcher 关闭响应方向（EOF）：排空已接受数据后向客户端发 FIN，
                        // 等 FIN 确认或超时再摘 socket。
                        Ok(0) => {
                            self.finish().await;
                            return;
                        },
                        // dispatcher I/O 失败不是优雅 EOF：立即 abort/摘除。
                        Err(e) => {
                            crate::WG_LOG.warn(format!(
                                "wg tcp relay: dispatcher read failed, aborting error={e} handle={:?}",
                                self.handle
                            ));
                            self.finish_abort().await;
                            return;
                        },
                        Ok(n) => {
                            // 发送等待中的排空发现连接已关（下行写失败 / socket 死透，
                            // bd be294）：与循环顶部同一关闭路径收尾，不留在半死状态。
                            if self.send_to_smoltcp(&user_buf[..n], &mut down_buf, &wake).await {
                                self.finish_abort().await;
                                return;
                            }
                        }
                    }
                }
                // 下行事件（bd jgan9 阶段二）：数据入缓冲 / socket 关闭即唤醒
                _ = wake.rx.notified() => {}
                // 对端 ACK 腾出 tx 空间 / 关闭态：唤醒重 poll（排空 / 收尾）
                _ = wake.tx.notified() => {}
                // 协议定时器（RTO / TIME-WAIT 等）按 smoltcp 给出的截止时间驱动
                _ = wait_poll_delay(delay) => {}
            }
        }
    }

    /// 发送用户数据到 smoltcp TCP socket。
    ///
    /// `send_slice` 只接受 tx 缓冲当前空闲空间（SOCKET_BUF_SIZE=64KB），必须循环
    /// 写完为止：缓冲满期间释放 netstack 锁等待——driver drain_tx 把数据
    /// 发上线路、WG client ACK 后空间才腾出；不释放会饿死唯一能推进发送的 task。
    /// 单次调用丢弃残余会让下行响应恰好在 64KB 处静默截断（票 gmhe 遗留，同
    /// dispatcher.rs::TcpRelay 修法；Go server.go:381-386 DispatchLink 全量拷贝无丢弃）。
    ///
    /// `scratch`：等待发送空间期间排空接收侧用的缓冲（调用方循环外复用，bd navyq）。
    ///
    /// 返回 `true` = 排空期间发现连接已死或 dispatcher 侧写失败（bd be294），
    /// 调用方按 abort 路径收尾。
    #[must_use = "关闭信号必须交给调用方收尾，忽略即连接留在半死状态（bd be294）"]
    async fn send_to_smoltcp(
        &mut self,
        mut data: &[u8],
        scratch: &mut [u8],
        wake: &SocketWakes,
    ) -> bool {
        let mut stack = self.netstack.lock().await;
        while !data.is_empty() {
            stack.poll(smoltcp::time::Instant::now());
            let (written, active) = stack.with_tcp_socket(self.handle, |s| {
                // 先注册再试写（bd jgan9 阶段二）：缓冲仍满时，对端 ACK 腾出空间
                // （poll 内 wake）即唤醒下方等待，不必干等一拍。
                s.register_send_waker(&wake.tx_waker);
                let written = if s.may_send() { s.send_slice(data).unwrap_or(0) } else { 0 };
                (written, s.is_active())
            });
            data = &data[written..];
            if !data.is_empty() && !active {
                // 对端已复位/关闭：残余无处可去，交由 run 循环的关闭路径收尾
                return false;
            }
            if !data.is_empty() {
                drop(stack);
                // 等发送空间期间也必须收包：停收会让本端接收环堆满 ⇒ 向对端通告零窗口
                // ⇒ 对端中继同样停在发送等待，双向卡死（bd navyq）。排空发现连接已关
                // （RST / 写失败）即返回，由调用方立即收尾（bd be294）；对端 FIN
                // （CloseWait）只关上行，反方向仍可发送，继续等待空间。
                if matches!(self.recv_from_smoltcp(scratch, wake).await, WgSmoltcpRecv::Dead) {
                    return true;
                }
                // ACK 腾出空间走事件分支；RTO 等协议定时器按 poll_delay 兜底
                let delay = next_poll_delay(&self.netstack).await;
                tokio::select! {
                    _ = wake.tx.notified() => {},
                    _ = wait_poll_delay(delay) => {},
                }
                stack = self.netstack.lock().await;
            }
        }
        stack.poll(smoltcp::time::Instant::now());
        false
    }

    /// 从 smoltcp TCP socket 接收数据写入 to_client（up 方向）。
    ///
    /// 循环 `recv_slice` 直到排空（bd jgan9）：一次把整窗（≤64KiB）交给链路，
    /// 不再一拍 8KiB。每轮取数前 `poll`：出队腾出的接收窗立即以窗口更新入 tx，
    /// driver 事件唤醒出线。
    ///
    /// 三态（GH #142）：`Closed/TimeWait/RST` ⇒ Dead；对端 FIN（CloseWait，缓冲
    /// 读尽）⇒ PeerFin，EOF 经 `to_client.shutdown()` 发一次给 dispatcher，socket
    /// 保留以继续发送反方向数据；写失败 ⇒ Dead（立即 abort）。
    ///
    /// `scratch` 由调用方循环外复用（bd m6pkl-N6）；本函数只写 `scratch[..n]`。
    async fn recv_from_smoltcp(&mut self, scratch: &mut [u8], wake: &SocketWakes) -> WgSmoltcpRecv {
        let mut peer_fin = false;
        loop {
            let (recv_len, dead, is_peer_fin, remote) = {
                let mut stack = self.netstack.lock().await;
                stack.poll(smoltcp::time::Instant::now());
                let r = stack.with_tcp_socket(self.handle, |s| {
                    // 先注册再取数（bd jgan9 阶段二）：同一把栈锁内没有 poll，二者之间
                    // 不可能有数据入缓冲；锁释放后到达的数据经 rx_waker → Notify permit
                    // 唤醒下一次等待。tx waker 同批重注册，供主循环等 ACK 释放空间。
                    s.register_recv_waker(&wake.rx_waker);
                    s.register_send_waker(&wake.tx_waker);
                    let n = s.recv_slice(scratch).unwrap_or(0);
                    (
                        n,
                        !s.is_active(),
                        s.state() == smoltcp::socket::tcp::State::CloseWait,
                        s.remote_endpoint(),
                    )
                });
                stack.poll(smoltcp::time::Instant::now());
                r
            };
            if recv_len > 0 {
                if let Err(e) = self.to_client.write_all(&scratch[..recv_len]).await {
                    // 写失败 = Link 消费端已关，连接无法再推进（bd be294：旧形态
                    // `let _ =` 吞错且无日志，连接留在半死状态）。
                    crate::WG_LOG.warn(format!(
                        "wg tcp relay: downlink write failed, closing connection error={e} remote={remote:?}"
                    ));
                    return WgSmoltcpRecv::Dead;
                }
            }
            if is_peer_fin {
                peer_fin = true;
            }
            if dead {
                return WgSmoltcpRecv::Dead;
            }
            if recv_len == 0 {
                break;
            }
        }
        if peer_fin && !self.upstream_eof {
            self.upstream_eof = true;
            // 只关「smoltcp → dispatcher」方向的写半：dispatcher 见 EOF，socket 留 CloseWait。
            let _ = self.to_client.shutdown().await;
            crate::WG_LOG.debug(format!(
                "wg tcp relay: peer FIN → EOF to dispatcher handle={:?}",
                self.handle
            ));
            return WgSmoltcpRecv::PeerFin;
        }
        WgSmoltcpRecv::Alive
    }

    /// 优雅关闭 smoltcp socket 并从 SocketSet 移除（dispatcher EOF 路径）。
    ///
    /// 先向上游（Link 读端）shutdown 传播 EOF（bd be294）。
    ///
    /// 票 97ng：`close()` 只把残留数据 + FIN 排进 tx 队列，慢客户端可能还有最多
    /// 一个 tx 缓冲（64KB）未 ACK。立即 `remove_socket` 会丢弃这部分数据、且迟到
    /// ACK 撞上无主 socket 被 smoltcp 回 RST——大响应在关闭瞬间被截断。关闭后继续
    /// poll（driver drain_tx 发上线路）直到 socket 终态（FIN 被确认 / Closed）或
    /// 超时再移除；超时如实 WARN（GH #142）。
    async fn finish(&mut self) {
        let _ = self.to_client.shutdown().await;
        let wake = SocketWakes::new();
        let mut stack = self.netstack.lock().await;
        stack.with_tcp_socket(self.handle, |s| s.close());
        let deadline = xray_frame::compat::clock().now_instant() + FINISH_DRAIN_TIMEOUT;
        loop {
            let now = smoltcp::time::Instant::now();
            stack.poll(now);
            let (active, queued) = stack.with_tcp_socket(self.handle, |s| {
                // 先注册再查状态：FIN 确认 / tx 数据 ACK 经 waker 唤醒等待。
                s.register_recv_waker(&wake.rx_waker);
                s.register_send_waker(&wake.tx_waker);
                (s.is_active(), s.send_queue())
            });
            if !active {
                break;
            }
            let remaining =
                deadline.saturating_duration_since(xray_frame::compat::clock().now_instant());
            if remaining.is_zero() {
                crate::WG_LOG.warn(format!(
                    "wg tcp relay: drain timeout, {queued} queued bytes dropped handle={:?}",
                    self.handle
                ));
                break;
            }
            let delay = stack.poll_delay(now);
            let wait = delay.map_or(remaining, |delay| delay.min(remaining));
            // 释放锁让位给 driver drain_tx（事件唤醒 + 协议定时器按 poll_delay 驱动）
            drop(stack);
            tokio::select! {
                _ = wake.rx.notified() => {},
                _ = wake.tx.notified() => {},
                _ = wait_poll_delay(Some(wait)) => {},
            }
            stack = self.netstack.lock().await;
        }
        stack.remove_socket(self.handle);
    }

    /// 异常关闭（dispatcher I/O 错 / socket 已死）：立即 reset + 摘除，不排空等待。
    async fn finish_abort(&mut self) {
        let _ = self.to_client.shutdown().await;
        let mut stack = self.netstack.lock().await;
        stack.with_tcp_socket(self.handle, |s| s.abort());
        stack.poll(smoltcp::time::Instant::now());
        stack.remove_socket(self.handle);
    }
}

#[cfg(test)]
mod tests {
    use std::{future::Future, pin::Pin, sync::atomic::AtomicU32};

    use xray_buf::multi::MultiBuffer;

    use super::*;
    use crate::{config::PeerConfig, driver::WgDriver};

    fn make_keypair(seed: u8) -> (String, String) {
        use boringtun::x25519::{PublicKey, StaticSecret};
        let secret_bytes: [u8; 32] = [seed; 32];
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        (hex::encode(secret_bytes), hex::encode(public.as_bytes()))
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

    /// 捕获 WARN 及以上事件（thread-local default subscriber + RAII guard）。只断言
    /// 「留痕且带错误本体」，不断言输出格式；模式同 xray-core 测试（源自 xray-tls）。
    #[derive(Clone, Default)]
    struct WarnCapture(Arc<ParkMutex<Vec<String>>>);

    impl tracing::Subscriber for WarnCapture {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            meta.level() <= &tracing::Level::WARN
        }

        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Fmt(String);
            impl tracing::field::Visit for Fmt {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0.push_str(&format!("{}={value} ", field.name()));
                }

                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.push_str(&format!("{}={value:?} ", field.name()));
                }
            }
            let mut v = Fmt(String::new());
            event.record(&mut v);
            self.0.lock().push(v.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// 空 driver 槽的合法注册表（accept loop 直测用，无需真 driver）。
    fn test_registry() -> Arc<WgUserRegistry> {
        Arc::new(
            WgUserRegistry::new(
                DeviceConfig { secret_key: "aa".repeat(32), ..Default::default() },
                Arc::new(ParkMutex::new(None)),
            )
            .expect("registry"),
        )
    }

    fn make_config(seed: u8) -> DeviceConfig {
        let (sec, pub_) = make_keypair(seed);
        DeviceConfig {
            secret_key: sec,
            endpoint: vec!["10.0.0.1/32".into()],
            peers: vec![PeerConfig { public_key: pub_, ..Default::default() }],
            ..Default::default()
        }
    }

    /// TOCTOU 加固：bind(:0)→drop→`WireguardInboundHandler::new`（构造期绑
    /// UDP）之间端口可能被并行测试/其他进程抢占（Windows 10048 / Unix
    /// EADDRINUSE）——占用时换端口重试至多 5 次。返回实际端口与 handler。
    async fn new_handler_retrying(
        tag: &str,
        cfg: &DeviceConfig,
        dispatch: Arc<dyn DispatchHandler>,
    ) -> (u16, WireguardInboundHandler) {
        for _ in 0..5 {
            let port = xray_common::testing::pick_free_ports(1).await[0];
            match WireguardInboundHandler::new(tag, cfg, port, Arc::clone(&dispatch)).await {
                Ok(h) => return (port, h),
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("{tag}: wg inbound construct: {e:?}"),
            }
        }
        panic!("{tag}: wg inbound bind: EADDRINUSE persisted across 5 port retries");
    }

    #[tokio::test]
    async fn construct_inbound_handler() {
        let (dispatch, _) = make_dispatch();
        let cfg = make_config(0x66);
        let (_port, _h) = new_handler_retrying("test", &cfg, dispatch).await;
    }

    #[tokio::test]
    async fn construct_allows_no_peers() {
        // bd 7v0k③：peers 空允许启动（Go 官方空配置 + API 建户），旧实现拒绝
        let (dispatch, _) = make_dispatch();
        let (sec, _) = make_keypair(0x77);
        let cfg = DeviceConfig { secret_key: sec, ..Default::default() };
        let result = WireguardInboundHandler::new("test", &cfg, 0, dispatch).await;
        let handler = result.expect("empty peers must construct (Go empty config + API 建户)");
        assert_eq!(handler.user_registry().users_count(), 0);
    }

    /// 假对端完成一次三次握手（持 netstack 锁避免 accept loop 抢 drain SYN-ACK）。
    async fn wg_complete_handshake(
        netstack: &AsyncMutex<WgNetStack>,
        src_port: u16,
        client_isn: u32,
    ) -> u32 {
        use smoltcp::time::Instant;

        use crate::netstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet, tcp_seq_number};

        let mut stack = netstack.lock().await;
        let peer = ([10, 0, 0, 2], src_port);
        let local = ([10, 0, 0, 1], 80);
        stack.ingest_rx(make_tcp_packet(peer, local, TCP_SYN, client_isn, 0));
        stack.poll(Instant::now());
        let isn = stack.drain_tx().iter().find_map(|p| tcp_seq_number(p)).expect("SYN-ACK seq");
        stack.ingest_rx(make_tcp_packet(peer, local, TCP_ACK, client_isn + 1, isn + 1));
        stack.poll(Instant::now());
        isn
    }

    /// GH #136 重启：close 后同一 handler 再次 start 必须换新 driver 代 + 恢复
    /// accept loop（旧实现复用被消费掉 queue_rx 的 driver ⇒ 假启动）。
    #[tokio::test]
    async fn start_close_restart_rebuilds_driver_and_accept_loop() {
        let (dispatch, calls) = make_dispatch();
        let cfg = make_config(0x9b);
        let (_port, h) = new_handler_retrying("restart", &cfg, dispatch).await;

        h.start().await.expect("first start");
        assert!(h.main_task_started());
        h.close().await.expect("first close");
        assert!(!h.main_task_started(), "close 清 join 句柄");
        assert!(h.driver.lock().is_none(), "close 丢弃本代 driver");

        h.start().await.expect("restart must rebuild driver generation");
        assert!(h.main_task_started(), "新一代主任务在账");
        assert!(h.driver.lock().is_some(), "新一代 driver 已发布");

        let netstack = Arc::clone(h.netstack());
        wg_complete_handshake(&netstack, 6100, 3000).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while calls.load(Ordering::SeqCst) == 0 {
            assert!(tokio::time::Instant::now() < deadline, "重启后 accept loop 必须工作");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        h.close().await.expect("second close");
        assert_eq!(
            h.netstack.lock().await.socket_count(),
            0,
            "close 清掉 accepted socket 与补位 listen"
        );
    }

    /// GH #136：主任务分支退出（driver/accept 失败或注入退出）⇒ 子账本关闸 +
    /// abort 子任务 + 等净，不能把 relay/dispatch/udp/sweeper 留成孤儿。
    #[tokio::test]
    async fn main_task_exit_drains_child_flows() {
        let (dispatch, _calls) = make_dispatch();
        let cfg = make_config(0x9c);
        let (_port, h) = new_handler_retrying("main-exit", &cfg, dispatch).await;
        h.start().await.expect("start");
        let flow_ref = h.flow_scope.lock().as_ref().expect("flow scope published").downgrade();
        flow_ref.spawn(std::future::pending::<()>()).expect("child task admitted");
        assert_eq!(h.flow_scope.lock().as_ref().map(ComponentScope::in_flight), Some(1));

        h.inject_main_task_exit();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !h.main_task_finished() {
            assert!(tokio::time::Instant::now() < deadline, "注入退出后主任务必须结束");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            h.flow_scope.lock().as_ref().map(ComponentScope::in_flight),
            Some(0),
            "主任务退出必须取消+等净子任务"
        );
        h.close().await.expect("close after main exit");
    }

    /// GH #136：重复 start/close 无泄漏（每代 driver 重建、子账本归零、flow socket 清空）。
    #[tokio::test]
    async fn repeated_start_close_is_leak_free() {
        let (dispatch, _calls) = make_dispatch();
        let cfg = make_config(0x9d);
        let (_port, h) = new_handler_retrying("cycles", &cfg, dispatch).await;
        for round in 0..3 {
            h.start().await.expect("start cycle");
            let flow_ref = h.flow_scope.lock().as_ref().expect("flow scope").downgrade();
            flow_ref.spawn(std::future::pending::<()>()).expect("child admitted");
            assert_eq!(
                h.flow_scope.lock().as_ref().map(ComponentScope::in_flight),
                Some(1),
                "round {round}: child in flight"
            );
            h.close().await.expect("close cycle");
            assert!(h.flow_scope.lock().is_none(), "round {round}: flow scope released");
            assert!(h.scope.lock().is_none(), "round {round}: outer scope released");
            assert!(h.driver.lock().is_none(), "round {round}: driver generation dropped");
            assert_eq!(
                h.netstack.lock().await.socket_count(),
                0,
                "round {round}: flow sockets reaped"
            );
            assert!(!h.started.load(Ordering::SeqCst), "round {round}: started reset");
        }
    }

    #[tokio::test]
    async fn start_close_lifecycle() {
        let (dispatch, _) = make_dispatch();
        let cfg = make_config(0x88);
        let (port, h) = new_handler_retrying("test", &cfg, dispatch).await;
        assert_eq!(h.port(), port);
        assert_eq!(h.tag(), "test");

        // start
        h.start().await.expect("start");
        // double start 应失败
        let result = h.start().await;
        assert!(result.is_err(), "double start should fail");

        // close
        h.close().await.expect("close");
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
    fn ip_endpoint_to_destination_none() {
        assert!(ip_endpoint_to_destination(&None).is_none());
    }
    /// 测试用 DispatchHandler——记录 (dest, 请求 payload) 并回写固定响应；
    /// dispatch_with_access 额外捕获 access 上下文（bd ttni user 归属验证）。
    #[derive(Debug)]
    struct EchoDispatch {
        tag: String,
        response: Vec<u8>,
        seen: SeenLog,
        access_seen: Arc<ParkMutex<Vec<AccessContext>>>,
    }

    /// (dest, 请求 payload) 记录表共享句柄。
    type SeenLog = Arc<ParkMutex<Vec<(Destination, Vec<u8>)>>>;

    impl EchoDispatch {
        #[allow(clippy::type_complexity)] // 签名类型即业务语义，抽 type alias 反而更晦涩
        fn new(
            tag: &str,
            response: &[u8],
        ) -> (Arc<Self>, SeenLog, Arc<ParkMutex<Vec<AccessContext>>>) {
            let seen = Arc::new(ParkMutex::new(Vec::new()));
            let access_seen = Arc::new(ParkMutex::new(Vec::new()));
            (
                Arc::new(Self {
                    tag: tag.into(),
                    response: response.to_vec(),
                    seen: Arc::clone(&seen),
                    access_seen: Arc::clone(&access_seen),
                }),
                seen,
                access_seen,
            )
        }
    }

    impl DispatchHandler for EchoDispatch {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn dispatch_with_access(
            &self,
            dest: &Destination,
            link: Link,
            access: AccessContext,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            self.access_seen.lock().push(access);
            self.dispatch(dest, link)
        }

        fn dispatch(
            &self,
            dest: &Destination,
            link: Link,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            let response = self.response.clone();
            let seen = Arc::clone(&self.seen);
            let dest = dest.clone();
            Box::pin(async move {
                let mut r = link.reader;
                let mut w = link.writer;
                let mb = match r.read_multi_buffer().await {
                    Ok(mb) if !mb.is_empty() => mb,
                    _ => return,
                };
                seen.lock().push((dest.clone(), mb.to_vec()));
                let mut resp = MultiBuffer::new();
                resp.merge_bytes(&response);
                let _ = w.write_multi_buffer(resp).await;
            })
        }
    }

    /// 大响应回归专用 dispatch：写完响应后挂起等放行，保持 link（进而 relay 侧
    /// smoltcp socket）存活到客户端确认收满。写完即 drop link 会让 relay 收 EOF
    /// → finish() 在数据仍在途时 close+remove socket，负载下制造关闭竞态。
    #[derive(Debug)]
    struct HoldEchoDispatch {
        tag: String,
        response: Vec<u8>,
        release: Arc<tokio::sync::Notify>,
    }

    impl HoldEchoDispatch {
        fn new(tag: &str, response: &[u8]) -> (Arc<Self>, Arc<tokio::sync::Notify>) {
            let release = Arc::new(tokio::sync::Notify::new());
            (
                Arc::new(Self {
                    tag: tag.into(),
                    response: response.to_vec(),
                    release: Arc::clone(&release),
                }),
                release,
            )
        }
    }

    impl DispatchHandler for HoldEchoDispatch {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: Link,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            let response = self.response.clone();
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                let mut r = link.reader;
                let mut w = link.writer;
                let req = match r.read_multi_buffer().await {
                    Ok(mb) if !mb.is_empty() => mb,
                    _ => return,
                };
                drop(req); // 请求内容本测试不关心，读完即触发回灌
                let mut resp = MultiBuffer::new();
                resp.merge_bytes(&response);
                let _ = w.write_multi_buffer(resp).await;
                // 客户端收满 192KB 才 notify；notify_one 的 permit 语义兜底
                release.notified().await;
            })
        }
    }

    /// accept loop 接线：SYN 驱动惰性建听 → 三次握手 → drain → dispatch 被调用。
    #[tokio::test]
    async fn accept_loop_lazy_listen_dispatches_syn() {
        use smoltcp::{
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        use crate::netstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet, tcp_seq_number};

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let (dispatch, calls) = make_dispatch();
        let registry = test_registry();
        let flow_owner = ComponentScope::new("wg-accept-test");
        let flow_ref = flow_owner.downgrade();
        xray_common::testing::spawn(
            "accept-loop-lazy-listen-dispatches-syn",
            wg_accept_loop(Arc::clone(&netstack), registry, dispatch, flow_ref),
        );

        // 隧道内 client 10.0.0.2:5555 → server 10.0.0.1:80 的 SYN
        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(make_tcp_packet(
                ([10, 0, 0, 2], 5555),
                ([10, 0, 0, 1], 80),
                TCP_SYN,
                1000,
                0,
            ));
            stack.poll(Instant::now());
        }

        // 无 driver 时 tx_queue 由测试侧 drain——取 SYN-ACK 的 ISN
        let deadline = xray_frame::compat::clock().now_instant() + Duration::from_secs(5);
        let server_seq = loop {
            let seq = {
                let mut stack = netstack.lock().await;
                stack.drain_tx().iter().find_map(|p| tcp_seq_number(p))
            };
            if let Some(seq) = seq {
                break seq;
            }
            assert!(xray_frame::compat::clock().now_instant() < deadline, "no SYN-ACK within 5s");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };

        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(make_tcp_packet(
                ([10, 0, 0, 2], 5555),
                ([10, 0, 0, 1], 80),
                TCP_ACK,
                1001,
                server_seq + 1,
            ));
            stack.poll(Instant::now());
        }

        let deadline = xray_frame::compat::clock().now_instant() + Duration::from_secs(5);
        while calls.load(Ordering::SeqCst) == 0 {
            assert!(xray_frame::compat::clock().now_instant() < deadline, "no dispatch within 5s");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// bd zw1t8 B②：握手完成即事件驱动 accept——不等 100ms 节拍。
    ///
    /// 虚拟时钟。第 1 条连接由 accept loop 启动时的立即节拍取走（新旧形态相同），它被
    /// dispatch 即证明 loop 已进入「等节拍」；此后完成第 2 条握手，其 dispatch 必须在
    /// 50ms 虚拟超时内发生（旧形态只能等 100ms 节拍 ⇒ 超时）。
    #[tokio::test(start_paused = true)]
    async fn accept_loop_dispatches_on_handshake_completion_without_waiting_for_tick() {
        use smoltcp::{
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        use crate::netstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet};

        /// 测试侧直接入栈完成一条握手（假对端 `src_port` → FAKE_LOCAL）。
        async fn complete_handshake(
            netstack: &AsyncMutex<WgNetStack>,
            src_port: u16,
            client_isn: u32,
        ) {
            let mut stack = netstack.lock().await;
            let peer = ([10, 0, 0, 2], src_port);
            stack.ingest_rx(make_tcp_packet(peer, FAKE_LOCAL, TCP_SYN, client_isn, 0));
            stack.poll(Instant::now());
            // 栈上还有别的连接的段：只认发往本对端端口的 SYN-ACK。
            let syn_ack_for = |pkt: &[u8]| -> Option<u32> {
                let tcp = smoltcp::wire::TcpPacket::new_checked(
                    smoltcp::wire::Ipv4Packet::new_checked(pkt).ok()?.payload(),
                )
                .ok()?;
                (tcp.syn() && tcp.ack() && tcp.dst_port() == src_port)
                    .then(|| tcp.seq_number().0 as u32)
            };
            let server_seq = stack.drain_tx().iter().find_map(|p| syn_ack_for(p)).expect("SYN-ACK");
            stack.ingest_rx(make_tcp_packet(
                peer,
                FAKE_LOCAL,
                TCP_ACK,
                client_isn + 1,
                server_seq + 1,
            ));
            stack.poll(Instant::now());
        }

        async fn wait_dispatches(calls: &AtomicU32, want: u32) {
            while calls.load(Ordering::SeqCst) < want {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let (dispatch, calls) = make_dispatch();
        let registry = test_registry();
        let flow_owner = ComponentScope::new("wg-accept-event-test");
        let flow_ref = flow_owner.downgrade();
        xray_common::testing::spawn(
            "accept-loop-event-driven",
            wg_accept_loop(Arc::clone(&netstack), registry, dispatch, flow_ref),
        );

        complete_handshake(&netstack, 5555, 1000).await;
        tokio::time::timeout(Duration::from_secs(60), wait_dispatches(&calls, 1))
            .await
            .expect("第 1 条连接由启动时的立即节拍 dispatch");

        complete_handshake(&netstack, 5556, 2000).await;
        let handshake_done = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_millis(50), wait_dispatches(&calls, 2))
            .await
            .expect("accept 必须由握手完成事件驱动，而不是等 100ms 节拍");
        assert!(
            handshake_done.elapsed() < Duration::from_millis(ACCEPT_POLL_MS),
            "dispatch 早于 100ms 节拍：{:?}",
            handshake_done.elapsed()
        );
    }

    /// 测试用假对端（隧道内 client）与本端（server）tuple。
    const FAKE_PEER: ([u8; 4], u16) = ([10, 0, 0, 2], 5555);
    const FAKE_LOCAL: ([u8; 4], u16) = ([10, 0, 0, 1], 80);

    /// TCP RST 标志位（`test_packets` 只导出 SYN / ACK）。
    const TCP_RST: u8 = 0x04;

    /// TCP FIN 标志位（`test_packets` 只导出 SYN / ACK）。
    const TCP_FIN: u8 = 0x01;

    /// 中继回归用例共用的防挂死兜底（与同文件既有用例同款量级）：到达即判红，
    /// 不是对时序的断言。
    const HANG_GUARD: Duration = Duration::from_secs(5);

    /// IPv4 + TCP 定长头 + payload 的数据段（ACK 标志；RX 侧不校验校验和）。
    fn make_tcp_data_packet(
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        use crate::netstack::test_packets::TCP_ACK;

        make_tcp_data_packet_with_flags(src, dst, TCP_ACK, seq, ack, payload)
    }

    /// 同 [`make_tcp_data_packet`]，但标志位可自选（FIN 段自带 payload 的用例用）。
    fn make_tcp_data_packet_with_flags(
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        use crate::netstack::test_packets::make_tcp_packet;

        let mut pkt = make_tcp_packet(src, dst, flags, seq, ack);
        let total_len = ((pkt.len() + payload.len()) as u16).to_be_bytes();
        pkt[2..4].copy_from_slice(&total_len);
        pkt.extend_from_slice(payload);
        pkt
    }

    /// 假对端 ↔ 本端三次握手（包构造同 accept_loop_lazy_listen_dispatches_syn），返回
    /// Established 的 socket handle 与本端 ISN。此后对端段的 seq 从 1001 起、ack 用
    /// `isn + 1`（假对端永不确认本端数据）。
    async fn accept_from_fake_peer(netstack: &AsyncMutex<WgNetStack>) -> (SocketHandle, u32) {
        use smoltcp::time::Instant;

        use crate::netstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet, tcp_seq_number};

        let mut stack = netstack.lock().await;
        stack.ingest_rx(make_tcp_packet(FAKE_PEER, FAKE_LOCAL, TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        let isn = stack.drain_tx().iter().find_map(|p| tcp_seq_number(p)).expect("SYN-ACK");
        stack.ingest_rx(make_tcp_packet(FAKE_PEER, FAKE_LOCAL, TCP_ACK, 1001, isn + 1));
        stack.poll(Instant::now());
        let handle = stack.drain_accepted().pop().expect("server socket established").handle;
        (handle, isn)
    }

    /// 把 socket 的 tx 缓冲灌满 64 KiB：假对端永不 ACK ⇒ 空间永不腾出，中继必进发送等待。
    fn fill_tx_buffer(stack: &mut WgNetStack, handle: SocketHandle) {
        use smoltcp::socket::tcp::State;

        stack.with_tcp_socket(handle, |s| {
            assert_eq!(s.state(), State::Established);
            let chunk = [0u8; 8192];
            while s.send_slice(&chunk).expect("may_send") > 0 {}
            assert!(!s.can_send(), "tx buffer full");
        });
        let _ = stack.drain_tx();
    }

    /// 起中继并预灌 16 KiB 上行（在 duplex 容量内，不阻塞）⇒ 中继首轮 `select!` 即走读
    /// 分支进 `send_to_smoltcp`。返回中继句柄与下行读端（Link 侧）。
    async fn spawn_relay_with_uplink(
        netstack: Arc<AsyncMutex<WgNetStack>>,
        handle: SocketHandle,
    ) -> (tokio::task::JoinHandle<()>, tokio::io::DuplexStream) {
        let (mut client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "relay-under-test",
            WgTcpRelay {
                from_client: relay_from_client,
                to_client: relay_to_client,
                netstack,
                handle,
                upstream_eof: false,
            }
            .run(),
        );
        client_to_relay.write_all(&[0u8; 16 * 1024]).await.expect("write uplink");
        (relay, client_from_relay)
    }

    /// bd navyq 回归：发送环满、`send_to_smoltcp` 原地等空间期间，中继必须继续排空接收侧。
    ///
    /// 假对端 = 手工注入的 IP/TCP 包，永不 ACK：握手 → 送一段下行数据 → 本端 tx 缓冲被
    /// 64KB 未确认数据占满（空间永不腾出）。此刻启动中继并灌上行数据，中继必进入发送
    /// 等待。修前等待分支只按固定周期睡眠，唯一收包点 `recv_from_smoltcp` 走不到 ⇒
    /// 已到达的下行数据永不交付、接收环不再排空 ⇒ 向对端通告零窗口 ⇒ 对端中继同样卡
    /// 在发送等待（WG 数据面集成测试偶红的根因）。
    #[tokio::test]
    async fn relay_drains_rx_while_waiting_for_tx_space() {
        use smoltcp::{
            socket::tcp::State,
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let downlink: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();

        let (handle, server_seq) = accept_from_fake_peer(&netstack).await;
        {
            let mut stack = netstack.lock().await;
            // seq = 对端 ISN+1（首个数据字节），ack = 本端 ISN+1
            stack.ingest_rx(make_tcp_data_packet(
                FAKE_PEER,
                FAKE_LOCAL,
                1001,
                server_seq + 1,
                &downlink,
            ));
            stack.poll(Instant::now());
            stack.with_tcp_socket(handle, |s| {
                assert_eq!(s.state(), State::Established);
                assert_eq!(s.recv_queue(), downlink.len(), "downlink bytes sit in rx buffer");
            });
            fill_tx_buffer(&mut stack, handle);
        }

        let (relay, mut client_from_relay) =
            spawn_relay_with_uplink(Arc::clone(&netstack), handle).await;

        let mut got = vec![0u8; downlink.len()];
        let delivered =
            tokio::time::timeout(HANG_GUARD, client_from_relay.read_exact(&mut got)).await;
        relay.abort();
        delivered
            .expect("relay stuck in send-wait: received downlink bytes never delivered")
            .expect("read downlink");
        assert_eq!(got, downlink, "downlink bytes delivered verbatim");
    }

    /// bd navyq 评审补充：发送等待期间对端 RST ⇒ 中继沿既有关闭路径收尾，不卡死。
    ///
    /// 中继进入发送等待后假对端发 RST：等待分支的排空会看到 socket 已非 active，但不在
    /// 那里特判——交给循环里既有的 `!active` 出口（至多晚一拍）。用例只钉行为：中继任务
    /// 正常结束（不 panic）、下行 duplex 被 shutdown（读到 EOF）。
    ///
    /// 时序确定性：current-thread runtime 下 `yield_now` 让出一次，中继即跑完首轮
    /// （读上行 → tx 满 → 等待分支排空一次）并停在 `select! { tx 事件 / 5ms 兜底 sleep }` 上，
    /// 锁已释放。
    #[tokio::test]
    async fn relay_closes_cleanly_when_peer_resets_during_send_wait() {
        use smoltcp::{
            socket::tcp::State,
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        use crate::netstack::test_packets::make_tcp_packet;

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let (handle, server_seq) = accept_from_fake_peer(&netstack).await;
        fill_tx_buffer(&mut *netstack.lock().await, handle);

        let (relay, mut client_from_relay) =
            spawn_relay_with_uplink(Arc::clone(&netstack), handle).await;
        tokio::task::yield_now().await;

        // 对端 RST：seq = 对端下一序号（落在接收窗内才会被接受），ack = 本端 ISN+1
        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(make_tcp_packet(FAKE_PEER, FAKE_LOCAL, TCP_RST, 1001, server_seq + 1));
            stack.poll(Instant::now());
            assert_eq!(
                stack.with_tcp_socket(handle, |s| s.state()),
                State::Closed,
                "peer RST took effect"
            );
        }

        tokio::time::timeout(HANG_GUARD, relay)
            .await
            .expect("relay must finish after peer RST")
            .expect("relay task must not panic");
        let mut byte = [0u8; 1];
        let n = client_from_relay.read(&mut byte).await.expect("downlink duplex readable");
        assert_eq!(n, 0, "downlink duplex shut down by the close path");
    }

    /// bd be294 ①：下行写失败必须留痕（warn 带错误本体）并视同对端关闭收尾。
    ///
    /// 确定性失败端 = 直接 drop 下行 duplex 读端（tokio duplex：读端消失后写返回
    /// BrokenPipe）。修前 `let _ = write_all` 吞错无日志、socket 停在 Established
    /// 空转 ⇒ 本用例的 warn 与关闭路径两条断言都红。
    #[tokio::test]
    async fn relay_closes_on_downlink_write_failure() {
        use smoltcp::{
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let payload: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        let (handle, server_seq) = accept_from_fake_peer(&netstack).await;

        let capture = WarnCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());

        let (_client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "relay-downlink-write-failure",
            WgTcpRelay {
                from_client: relay_from_client,
                to_client: relay_to_client,
                netstack: Arc::clone(&netstack),
                handle,
                upstream_eof: false,
            }
            .run(),
        );
        // 读端先消失：此后每次 write_all 必 BrokenPipe
        drop(client_from_relay);

        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(make_tcp_data_packet(
                FAKE_PEER,
                FAKE_LOCAL,
                1001,
                server_seq + 1,
                &payload,
            ));
            stack.poll(Instant::now());
        }

        tokio::time::timeout(HANG_GUARD, async {
            while capture.0.lock().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("下行写失败必须留痕（旧形态 `let _ =` 吞错无日志）");
        let warns = capture.0.lock().clone();
        assert!(
            warns.iter().any(|w| w.contains("downlink write failed") && w.contains("broken pipe")),
            "warn 必须带错误本体，got: {warns:?}"
        );

        // 写失败走 abort 路径：socket 被 abort + 从 SocketSet 摘除，中继任务随即结束
        // （GH #142「dispatcher errors abort promptly」）。
        let closed = tokio::time::timeout(HANG_GUARD, async {
            while !relay.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        relay.abort();
        closed.expect("写失败必须走关闭/abort 路径并结束中继");
    }

    /// bd be294 ②：对端优雅 FIN（CloseWait）必须被识别为关闭，中继立即收尾。
    ///
    /// 旧判据 `!is_active()` 在 CloseWait（对端已 FIN、本端未关）恒真 ⇒ 中继永不
    /// 结束、EOF 不传播；新判据 `!may_recv()` 在缓冲读尽 + CloseWait 才翻假 ⇒
    /// 关闭路径当场生效（不等任何超时）。
    #[tokio::test]
    async fn relay_closes_on_peer_fin() {
        use smoltcp::{
            socket::tcp::State,
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        use crate::netstack::test_packets::{TCP_ACK, make_tcp_packet};

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let (handle, server_seq) = accept_from_fake_peer(&netstack).await;

        let (_client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "relay-peer-fin",
            WgTcpRelay {
                from_client: relay_from_client,
                to_client: relay_to_client,
                netstack: Arc::clone(&netstack),
                handle,
                upstream_eof: false,
            }
            .run(),
        );
        // 首轮排空后停在等待上（下行 waker 已注册）
        tokio::task::yield_now().await;

        // 对端 FIN：seq = 对端下一序号，ack = 本端 ISN+1
        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(make_tcp_packet(
                FAKE_PEER,
                FAKE_LOCAL,
                TCP_ACK | TCP_FIN,
                1001,
                server_seq + 1,
            ));
            stack.poll(Instant::now());
            assert_eq!(
                stack.with_tcp_socket(handle, |s| s.state()),
                State::CloseWait,
                "对端 FIN took effect"
            );
        }

        let started = tokio::time::Instant::now();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(HANG_GUARD, client_from_relay.read(&mut byte)).await;
        relay.abort();
        let n = read
            .expect("对端 FIN 后中继必须立即收尾（旧判据永不结束）")
            .expect("downlink duplex readable");
        assert_eq!(n, 0, "关闭路径向上游传播 EOF");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "不得等 5s FIN 排空超时，实际 {:?}",
            started.elapsed()
        );
    }

    /// bd be294 ②变体：FIN 段自带 payload 时，该段数据必须**先**搬进 `to_client`
    /// 再收尾——关闭态不得丢末段（TCP 语义：FIN 之前的字节属于本次连接）。
    ///
    /// 变异 C（写只在 `!closed` 时发生）在本用例下必红：末段被丢弃，读端等不到
    /// payload ⇒ `read_exact` 挂到 HANG_GUARD。
    #[tokio::test]
    async fn relay_delivers_final_segment_before_close_on_peer_fin() {
        use smoltcp::{
            socket::tcp::State,
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        use crate::netstack::test_packets::TCP_ACK;

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let payload: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        let (handle, server_seq) = accept_from_fake_peer(&netstack).await;

        let (_client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "relay-peer-fin-with-payload",
            WgTcpRelay {
                from_client: relay_from_client,
                to_client: relay_to_client,
                netstack: Arc::clone(&netstack),
                handle,
                upstream_eof: false,
            }
            .run(),
        );
        // 首轮排空后停在等待上（下行 waker 已注册）
        tokio::task::yield_now().await;

        {
            let mut stack = netstack.lock().await;
            // FIN 段携带 payload：seq = 对端下一序号，payload 占 seq..seq+len
            stack.ingest_rx(make_tcp_data_packet_with_flags(
                FAKE_PEER,
                FAKE_LOCAL,
                TCP_ACK | TCP_FIN,
                1001,
                server_seq + 1,
                &payload,
            ));
            stack.poll(Instant::now());
            assert_eq!(
                stack.with_tcp_socket(handle, |s| s.state()),
                State::CloseWait,
                "对端 FIN took effect"
            );
        }

        // 末段数据先交付
        let mut got = vec![0u8; payload.len()];
        let delivered = tokio::time::timeout(HANG_GUARD, client_from_relay.read_exact(&mut got))
            .await
            .expect("FIN 段自带的数据必须交付给上游（关闭态不得丢末段）")
            .expect("read downlink");
        assert_eq!(delivered, payload.len(), "末段长度一致");
        assert_eq!(got, payload, "末段数据逐字节一致");

        // 交付后连接收尾（EOF）
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(HANG_GUARD, client_from_relay.read(&mut byte))
            .await
            .expect("末段交付后必须关闭")
            .expect("downlink duplex readable");
        relay.abort();
        assert_eq!(n, 0, "关闭路径向上游传播 EOF");
    }

    /// GH #142 验收：对端 FIN 只关上行（EOF 交给 dispatcher），socket 留 CloseWait
    /// 继续把 dispatcher 响应发回客户端；dispatcher EOF 才发 FIN 并摘除。
    #[tokio::test]
    async fn relay_half_close_preserves_reverse_direction() {
        use smoltcp::{
            socket::tcp::State,
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        use crate::netstack::test_packets::{TCP_ACK, make_tcp_packet};

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let (handle, server_seq) = accept_from_fake_peer(&netstack).await;

        let (mut dispatcher_writer, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut dispatcher_reader) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "relay-half-close-reverse",
            WgTcpRelay {
                from_client: relay_from_client,
                to_client: relay_to_client,
                netstack: Arc::clone(&netstack),
                handle,
                upstream_eof: false,
            }
            .run(),
        );
        tokio::task::yield_now().await;

        // 对端 FIN：EOF 必须传给 dispatcher……
        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(make_tcp_packet(
                FAKE_PEER,
                FAKE_LOCAL,
                TCP_ACK | TCP_FIN,
                1001,
                server_seq + 1,
            ));
            stack.poll(Instant::now());
            assert_eq!(stack.with_tcp_socket(handle, |s| s.state()), State::CloseWait);
        }
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(HANG_GUARD, dispatcher_reader.read(&mut byte))
            .await
            .expect("peer FIN must propagate EOF to dispatcher")
            .expect("read EOF");
        assert_eq!(n, 0, "对端 FIN 后 dispatcher 读端必须见 EOF");

        // ……反方向仍活：dispatcher 写响应 → 成包发往对端。
        let response = b"wg-half-close-reply";
        dispatcher_writer.write_all(response).await.expect("write response after peer FIN");
        let mut sent = Vec::new();
        let deadline = tokio::time::Instant::now() + HANG_GUARD;
        while sent.len() < response.len() {
            assert!(tokio::time::Instant::now() < deadline, "reverse-direction data must be sent");
            let tx = {
                let mut stack = netstack.lock().await;
                stack.poll(Instant::now());
                stack.drain_tx()
            };
            for pkt in tx {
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

        // dispatcher EOF → 本端发 FIN，等对端 ACK 后 socket 摘除、中继结束。
        drop(dispatcher_writer);
        let fin_seq = server_seq + 1 + response.len() as u32;
        let mut acked = false;
        let mut finished = false;
        let deadline = tokio::time::Instant::now() + HANG_GUARD;
        while tokio::time::Instant::now() < deadline {
            let tx = {
                let mut stack = netstack.lock().await;
                stack.poll(Instant::now());
                stack.drain_tx()
            };
            if relay.is_finished() {
                finished = true;
                break;
            }
            let fin_sent = tx.iter().any(|p| {
                p.len() == 40 && p[9] == 6 && p[16..20] == [10, 0, 0, 2] && (p[33] & 0x01) != 0
            });
            if fin_sent && !acked {
                let ack = make_tcp_packet(FAKE_PEER, FAKE_LOCAL, TCP_ACK, 1002, fin_seq + 1);
                let mut stack = netstack.lock().await;
                stack.ingest_rx(ack);
                stack.poll(Instant::now());
                acked = true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        relay.abort();
        assert!(finished, "dispatcher EOF + 对端 ACK 后中继必须结束");
        assert_eq!(netstack.lock().await.socket_count(), 1, "只剩同端口补位 listen socket");
    }

    /// I-2（PR #787 补审）：inbound 中继的下行事件唤醒——数据入 smoltcp 缓冲后必须立即
    /// 交给 Link，不等 5ms/100ms 兜底拍。删掉 `WgTcpRelay::run` 的 rx 事件分支或
    /// `recv_from_smoltcp` 的 `register_recv_waker` 即红。
    #[tokio::test(start_paused = true)]
    async fn relay_delivers_downlink_without_waiting_for_poll_timer() {
        use smoltcp::{
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let (handle, server_seq) = accept_from_fake_peer(&netstack).await;

        let (_client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "inbound-downlink-event-wake",
            WgTcpRelay {
                from_client: relay_from_client,
                to_client: relay_to_client,
                netstack: Arc::clone(&netstack),
                handle,
                upstream_eof: false,
            }
            .run(),
        );
        // 首轮排空（同轮注册下行 waker）后停在等待上
        tokio::task::yield_now().await;

        let payload: Vec<u8> = (0..1400u32).map(|i| (i % 251) as u8).collect();
        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(make_tcp_data_packet(
                FAKE_PEER,
                FAKE_LOCAL,
                1001,
                server_seq + 1,
                &payload,
            ));
            stack.poll(Instant::now());
        }
        let mut got = vec![0u8; payload.len()];
        let t0 = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_millis(1), client_from_relay.read_exact(&mut got))
            .await
            .expect("下行数据入栈后必须在兜底定时器到期前交付（旧形态等 5ms 拍）")
            .expect("read downlink");
        relay.abort();
        assert_eq!(tokio::time::Instant::now(), t0, "交付未消耗任何虚拟时间");
        assert_eq!(got, payload, "下行载荷逐字节一致");
    }

    /// I-2（PR #787 补审）：inbound 中继的发送等待由「对端 ACK 腾出 tx 空间」唤醒，不干等
    /// 5ms 兜底拍。删掉 `send_to_smoltcp` 的 tx 事件分支或 `register_send_waker` 即红。
    #[tokio::test(start_paused = true)]
    async fn relay_send_wait_resumes_on_ack_before_poll_timer() {
        use smoltcp::{
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        use crate::netstack::test_packets::{TCP_ACK, make_tcp_packet};

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)));
        let (handle, server_seq) = accept_from_fake_peer(&netstack).await;
        fill_tx_buffer(&mut *netstack.lock().await, handle);

        let (_client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, _client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let mut relay = WgTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            netstack: Arc::clone(&netstack),
            handle,
            upstream_eof: false,
        };
        let mut scratch = vec![0u8; 64 * 1024];
        let sender = xray_common::testing::spawn("inbound-send-wait-resumes-on-ack", async move {
            // 用例只关心发送等待被唤醒，关闭信号非本用例断言面
            let _ = relay.send_to_smoltcp(&[0x5Au8; 8192], &mut scratch, &SocketWakes::new()).await;
        });
        // 让中继进入发送等待
        tokio::task::yield_now().await;

        let t0 = tokio::time::Instant::now();
        {
            let mut stack = netstack.lock().await;
            // 对端 ACK 掉前 8 KiB ⇒ tx 缓冲腾出空间（poll 内 wake tx waker）
            stack.ingest_rx(make_tcp_packet(
                FAKE_PEER,
                FAKE_LOCAL,
                TCP_ACK,
                1001,
                server_seq + 1 + 8192,
            ));
            stack.poll(Instant::now());
        }
        tokio::time::timeout(Duration::from_millis(1), sender)
            .await
            .expect("ACK 腾出空间后发送等待必须在兜底定时器到期前恢复（旧形态干等 5ms 拍）")
            .expect("sender task");
        assert_eq!(tokio::time::Instant::now(), t0, "恢复未消耗任何虚拟时间");
        // 8 KiB 新数据已入队：缓冲仍满
        netstack.lock().await.with_tcp_socket(handle, |s| assert!(!s.can_send()));
    }

    /// 端到端：真 WG client（WgDriver）经 UDP loopback 隧道内 TCP 连 Rust wg
    /// server inbound，请求数据 echo 往返。无 Go 标准客户端环境，以
    /// boringtun Rust↔Rust 全隧道（真 noise 握手 + 真加密 IP 包）替代。
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // 测试断言期 guard 有意存活
    async fn tunnel_tcp_end_to_end_echoes() {
        use std::net::SocketAddr;

        use smoltcp::{
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        const TUNNEL_TCP_PORT: u16 = 8080;
        let (sec_c, pub_c) = make_keypair(0x11);
        let (sec_s, pub_s) = make_keypair(0x22);

        let server_cfg = DeviceConfig {
            secret_key: sec_s,
            endpoint: vec!["10.0.0.1/32".into()],
            peers: vec![PeerConfig {
                public_key: pub_c.clone(),
                allowed_ips: vec!["10.0.0.2/32".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let (dispatch, seen, access_seen) = EchoDispatch::new("wg-e2e-out", b"echo:pong");
        let (udp_port, server) = new_handler_retrying("wg-e2e", &server_cfg, dispatch).await;
        server.start().await.expect("server start");

        // bd ttni：AddUser（同公钥原位替换静态 peer）后，dispatch 携带
        // per-user 上下文（Go server.go:352-364 GetUserByAddr → session.Inbound）
        server
            .user_registry()
            .add_user(
                "u@wg",
                3,
                PeerConfig {
                    public_key: pub_c,
                    allowed_ips: vec!["10.0.0.2/32".into()],
                    ..Default::default()
                },
            )
            .expect("add user");
        // client：单 peer WgDriver（driver_pair_handshake_with_multiple_workers 同骨架）
        let client_cfg = DeviceConfig {
            secret_key: sec_c,
            endpoint: vec!["10.0.0.2/32".into()],
            peers: vec![PeerConfig {
                public_key: pub_s,
                endpoint: format!("127.0.0.1:{udp_port}"),
                ..Default::default()
            }],
            ..Default::default()
        };
        let client_peer = shared_peer(&client_cfg, &client_cfg.peers[0], 0).expect("client peer");
        let client_sock = bind_udp_socket("127.0.0.1:0").await.expect("client bind");
        let client_ns = Arc::new(AsyncMutex::new(WgNetStack::new(
            &[IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32)],
            1420,
        )));
        let client = Arc::new(WgDriver::new(client_peer, client_sock, Arc::clone(&client_ns)));
        client.set_remote(SocketAddr::from(([127, 0, 0, 1], udp_port)));
        xray_common::testing::spawn(
            "tunnel-tcp-end-to-end-echoes",
            Arc::clone(&client).main_loop(),
        );

        // 隧道内 TCP connect 10.0.0.1:8080
        let handle = {
            let mut s = client_ns.lock().await;
            let h = s.add_tcp_socket();
            s.tcp_connect(h, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), TUNNEL_TCP_PORT)
                .expect("tcp connect");
            h
        };

        // 驱动 client 侧 TCP：发 ping，收 echo
        let mut sent = false;
        let mut got: Vec<u8> = Vec::new();
        let deadline = xray_frame::compat::clock().now_instant() + Duration::from_secs(15);
        while !got.starts_with(b"echo:pong") {
            assert!(
                xray_frame::compat::clock().now_instant() < deadline,
                "tcp echo not received in 15s; got={got:?}"
            );
            {
                let mut s = client_ns.lock().await;
                s.poll(Instant::now());
                s.with_tcp_socket(handle, |sock| {
                    if sock.may_send() && !sent {
                        let _ = sock.send_slice(b"ping");
                        sent = true;
                    }
                    let mut buf = [0u8; 64];
                    let n = sock.recv_slice(&mut buf).unwrap_or(0);
                    got.extend_from_slice(&buf[..n]);
                });
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // server 侧记录：destination = 隧道内目标，payload = 请求
        let deadline = xray_frame::compat::clock().now_instant() + Duration::from_secs(5);
        while seen.lock().is_empty() {
            assert!(
                xray_frame::compat::clock().now_instant() < deadline,
                "dispatch not recorded in 5s"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        #[allow(clippy::await_holding_lock)] // 测试全局槽位锁刻意跨 await 串行化（无争用场景）
        let s = seen.lock();
        let (dest, payload) = &s[0];
        assert_eq!(dest.network(), Network::TCP);
        assert_eq!(dest.address(), &Address::IPv4("10.0.0.1".parse().unwrap()));
        assert_eq!(dest.port().value(), TUNNEL_TCP_PORT);
        assert_eq!(payload, b"ping");

        // bd ttni：dispatch 携带的 user 上下文来自 GetUserByAddr(10.0.0.2)
        #[allow(clippy::await_holding_lock)] // 测试全局槽位锁刻意跨 await 串行化（无争用场景）
        let acc = access_seen.lock();
        let ctx = acc.last().expect("dispatch_with_access captured");
        assert_eq!(ctx.email, "u@wg", "user email 挂接");
        assert_eq!(ctx.level, 3, "user level 挂接");
        assert!(ctx.from.starts_with("10.0.0.2"), "from = 隧道内源地址，got {}", ctx.from);
        assert_eq!(ctx.inbound_tag, "", "inbound_tag 由生产入口填充");

        server.close().await.expect("server close");
    }

    /// 票 gmhe 遗留回归：响应 > smoltcp tx 缓冲（SOCKET_BUF_SIZE=64KB）时
    /// WgTcpRelay::send_to_smoltcp 必须循环写满不丢字节。回灌 192KB（3 × 缓冲），
    /// client 慢读制造缓冲满，逐字节比对。
    ///
    /// 确定性机制（票 odaw，原 `#[ignore]` 已去）：
    /// ① 流保持打开：HoldEchoDispatch 写完不 drop link，等测试确认收满后放行。
    ///    原写法 dispatch 写完即 EOF → relay finish() 在数据仍在途时
    ///    close()+remove_socket()，客户端后续 ACK 撞上无主 socket 被 smoltcp
    ///    回 RST（iface/interface/tcp.rs 对未命中包即回 RST），尾部 WG 包又已无
    ///    重传保障 → client 提前 !is_active() 假报截断（空载全靠时序赢）。
    ///    EOF 推迟到收满之后，关闭竞态整体消失。
    /// ② 读端确定性节流：固定 4KB/轮；仅零进展轮（等隧道往返）睡 5ms，
    ///    有进展轮只 yield_now——推进不依赖调度快慢。
    /// ③ 满缓冲硬断言：client rx 打满 recv_capacity()（= 广告零窗 → 服务端
    ///    tx 必满 → relay 必经 written==0 停泵重试）且零进展轮 ≥1，缺一即红，
    ///    防退化成安慰剂绿。
    #[tokio::test]
    #[allow(clippy::print_stderr)] // 吞吐/停轮诊断输出（assert 语义的一部分）
    async fn tunnel_tcp_inbound_large_response_no_truncation() {
        use std::net::SocketAddr;

        use smoltcp::{
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        const TUNNEL_TCP_PORT: u16 = 8080;
        const PAYLOAD_LEN: usize = 192 * 1024;
        let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();

        let (sec_c, pub_c) = make_keypair(0x11);
        let (sec_s, pub_s) = make_keypair(0x22);

        let server_cfg = DeviceConfig {
            secret_key: sec_s,
            endpoint: vec!["10.0.0.1/32".into()],
            peers: vec![PeerConfig {
                public_key: pub_c.clone(),
                allowed_ips: vec!["10.0.0.2/32".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let (dispatch, release) = HoldEchoDispatch::new("wg-e2e-large", &payload);
        let (udp_port, server) = new_handler_retrying("wg-e2e-large", &server_cfg, dispatch).await;
        server.start().await.expect("server start");
        server
            .user_registry()
            .add_user(
                "u@wg",
                3,
                PeerConfig {
                    public_key: pub_c,
                    allowed_ips: vec!["10.0.0.2/32".into()],
                    ..Default::default()
                },
            )
            .expect("add user");

        let client_cfg = DeviceConfig {
            secret_key: sec_c,
            endpoint: vec!["10.0.0.2/32".into()],
            peers: vec![PeerConfig {
                public_key: pub_s,
                endpoint: format!("127.0.0.1:{udp_port}"),
                ..Default::default()
            }],
            ..Default::default()
        };
        let client_peer = shared_peer(&client_cfg, &client_cfg.peers[0], 0).expect("client peer");
        let client_sock = bind_udp_socket("127.0.0.1:0").await.expect("client bind");
        let client_ns = Arc::new(AsyncMutex::new(WgNetStack::new(
            &[IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32)],
            1420,
        )));
        let client = Arc::new(WgDriver::new(client_peer, client_sock, Arc::clone(&client_ns)));
        client.set_remote(SocketAddr::from(([127, 0, 0, 1], udp_port)));
        xray_common::testing::spawn(
            "tunnel-tcp-inbound-large-response-no-truncation",
            Arc::clone(&client).main_loop(),
        );

        let handle = {
            let mut s = client_ns.lock().await;
            let h = s.add_tcp_socket();
            s.tcp_connect(h, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), TUNNEL_TCP_PORT)
                .expect("tcp connect");
            h
        };

        // 阶段 A（确定性造满）：只 poll 不读，直到 rx 队列填满。
        // 不能依赖「读得比数据到得慢」——Linux 上轮询循环可能比数据到达快，
        // 队列永远不满，测试前置条件失效（CI ubuntu/macos 实测）。
        let mut sent = false;
        let mut hit_rx_full = false;
        let fill_deadline =
            xray_frame::compat::clock().now_instant() + std::time::Duration::from_secs(15);
        while !hit_rx_full && xray_frame::compat::clock().now_instant() < fill_deadline {
            let mut s = client_ns.lock().await;
            s.poll(Instant::now());
            s.with_tcp_socket(handle, |sock| {
                if sock.recv_queue() == sock.recv_capacity() {
                    hit_rx_full = true;
                }
                if sock.may_send() && !sent {
                    let _ = sock.send_slice(b"ping");
                    sent = true;
                }
            });
            drop(s);
            if !hit_rx_full {
                tokio::task::yield_now().await;
            }
        }

        // 阶段 B：正常慢读排空（4KB/轮）。
        let mut got: Vec<u8> = Vec::new();
        let started = xray_frame::compat::clock().now_instant();
        let mut stall_rounds: u32 = 0;
        while got.len() < PAYLOAD_LEN {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "large response incomplete: got {}/{} (stall_rounds={stall_rounds})",
                got.len(),
                PAYLOAD_LEN
            );
            let before = got.len();
            let mut closed = false;
            {
                let mut s = client_ns.lock().await;
                s.poll(Instant::now());
                s.with_tcp_socket(handle, |sock| {
                    // 满缓冲观测点必须在排空之前：poll 后 rx 处于本轮峰值
                    if sock.recv_queue() == sock.recv_capacity() {
                        hit_rx_full = true;
                    }
                    if sock.may_send() && !sent {
                        let _ = sock.send_slice(b"ping");
                        sent = true;
                    }
                    let mut buf = [0u8; 4096];
                    let n = sock.recv_slice(&mut buf).unwrap_or(0);
                    got.extend_from_slice(&buf[..n]);
                    closed = !sock.is_active();
                });
            }
            if closed && got.len() < PAYLOAD_LEN {
                panic!("response truncated: got {}/{}", got.len(), PAYLOAD_LEN);
            }
            if got.len() == before {
                stall_rounds += 1;
                // 零进展 = 在等隧道往返（服务端 tx 满/零窗）：让位而非盲睡
                tokio::time::sleep(Duration::from_millis(5)).await;
            } else {
                tokio::task::yield_now().await;
            }
        }
        let elapsed = started.elapsed();

        // 满缓冲必要条件，缺一即红（防止没经过满缓冲的安慰剂绿）
        assert!(hit_rx_full, "client rx never full: buffer-full path not exercised");
        assert_eq!(got.len(), PAYLOAD_LEN, "byte count");
        assert!(got == payload, "content mismatch");
        eprintln!(
            "large-response: {PAYLOAD_LEN}B in {elapsed:?}, stall_rounds={stall_rounds}, hit_rx_full={hit_rx_full}"
        );

        // 收满后放行 dispatch 任务，relay 走正常关闭路径
        release.notify_one();
        server.close().await.expect("server close");
    }

    /// 票 97ng 回归：dispatch 写完响应**立即** drop link 时，relay 收 EOF 走
    /// finish()——必须等残留 tx 数据被 ACK 后再摘 socket。
    ///
    /// 确定性现场：连接后**先发请求**触发回灌，客户端随后停读 1.5s（smoltcp rx
    /// 打满 → 广告零窗 → 服务端 tx 缓冲必满），此时 dispatch 已 drop link、
    /// relay 已进 finish()。修前：立即 remove_socket 丢弃缓冲内未 ACK 数据，
    /// 客户端恢复读后尾部缺失（`!is_active()` 提前关闭）。修后：等 FIN ACK 再摘。
    #[tokio::test]
    async fn tunnel_tcp_inbound_dispatch_eof_flushes_tail() {
        use std::net::SocketAddr;

        use smoltcp::{
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address},
        };

        const TUNNEL_TCP_PORT: u16 = 8081;
        const PAYLOAD_LEN: usize = 128 * 1024;
        let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();

        let (sec_c, pub_c) = make_keypair(0x33);
        let (sec_s, pub_s) = make_keypair(0x44);

        let server_cfg = DeviceConfig {
            secret_key: sec_s,
            endpoint: vec!["10.0.0.1/32".into()],
            peers: vec![PeerConfig {
                public_key: pub_c.clone(),
                allowed_ips: vec!["10.0.0.2/32".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let (dispatch, release) = HoldEchoDispatch::new("wg-e2e-97ng", &payload);
        let (udp_port, server) = new_handler_retrying("wg-e2e-97ng", &server_cfg, dispatch).await;
        server.start().await.expect("server start");
        server
            .user_registry()
            .add_user(
                "u@wg",
                3,
                PeerConfig {
                    public_key: pub_c,
                    allowed_ips: vec!["10.0.0.2/32".into()],
                    ..Default::default()
                },
            )
            .expect("add user");

        let client_cfg = DeviceConfig {
            secret_key: sec_c,
            endpoint: vec!["10.0.0.2/32".into()],
            peers: vec![PeerConfig {
                public_key: pub_s,
                endpoint: format!("127.0.0.1:{udp_port}"),
                ..Default::default()
            }],
            ..Default::default()
        };
        let client_peer = shared_peer(&client_cfg, &client_cfg.peers[0], 0).expect("client peer");
        let client_sock = bind_udp_socket("127.0.0.1:0").await.expect("client bind");
        let client_ns = Arc::new(AsyncMutex::new(WgNetStack::new(
            &[IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32)],
            1420,
        )));
        let client = Arc::new(WgDriver::new(client_peer, client_sock, Arc::clone(&client_ns)));
        client.set_remote(SocketAddr::from(([127, 0, 0, 1], udp_port)));
        xray_common::testing::spawn(
            "tunnel-tcp-inbound-dispatch-eof-flushes-tail",
            Arc::clone(&client).main_loop(),
        );

        let handle = {
            let mut s = client_ns.lock().await;
            let h = s.add_tcp_socket();
            s.tcp_connect(h, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), TUNNEL_TCP_PORT)
                .expect("tcp connect");
            h
        };

        // dispatch 写完响应即放行（drop link）——97ng 竞态条件
        release.notify_one();

        // ① 先把请求发出去触发回灌（握手可能还需重试，轮询到发出为止）
        let mut sent = false;
        let send_deadline = xray_frame::compat::clock().now_instant() + Duration::from_secs(10);
        while !sent && xray_frame::compat::clock().now_instant() < send_deadline {
            let mut s = client_ns.lock().await;
            s.poll(Instant::now());
            s.with_tcp_socket(handle, |sock| {
                if sock.may_send() {
                    sent = sock.send_slice(b"ping").is_ok();
                }
            });
            drop(s);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(sent, "request never sent: handshake did not complete");

        // ② 停读 1.5s：回灌把客户端 rx 打满 → 服务端 tx 缓冲满 → relay 在此窗口内 finish()
        tokio::time::sleep(Duration::from_millis(1500)).await;

        // ③ 恢复读：修前尾部已丢（提前 !is_active 或收不满）
        let mut got: Vec<u8> = Vec::new();
        let started = xray_frame::compat::clock().now_instant();
        while got.len() < PAYLOAD_LEN {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "response incomplete: got {}/{}",
                got.len(),
                PAYLOAD_LEN
            );
            let before = got.len();
            let mut closed = false;
            {
                let mut s = client_ns.lock().await;
                s.poll(Instant::now());
                s.with_tcp_socket(handle, |sock| {
                    let mut buf = [0u8; 4096];
                    let n = sock.recv_slice(&mut buf).unwrap_or(0);
                    got.extend_from_slice(&buf[..n]);
                    closed = !sock.is_active();
                });
            }
            if closed && got.len() < PAYLOAD_LEN {
                panic!("response truncated at dispatch EOF: got {}/{}", got.len(), PAYLOAD_LEN);
            }
            if got.len() == before {
                tokio::time::sleep(Duration::from_millis(2)).await;
            } else {
                tokio::task::yield_now().await;
            }
        }
        assert!(got == payload, "content mismatch");

        server.close().await.expect("server close");
    }
}
