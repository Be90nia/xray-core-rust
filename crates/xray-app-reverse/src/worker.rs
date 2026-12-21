//! Portal/Bridge worker 纯决策逻辑。
//!
//! 对应 Go `portal.go` 的 `PortalWorker.heartbeat` 决策部分 +
//! `bridge.go` 的 `BridgeWorker.IsActive` 状态判断。
//! 实际 IO（pipe 读写、timer、mux client）由后续 Phase 接入。

use crate::{config::ControlState, error::ReverseError};

/// Portal worker 进入 drain 状态的总连接数阈值。
/// 对应 Go `portal.go` 的 `w.client.TotalConnections() > 256`。
pub const DRAIN_THRESHOLD: u32 = 256;

/// Heartbeat counter 模数。
/// 对应 Go `portal.go` 的 `w.counter = (w.counter + 1) % 5`。
pub const HEARTBEAT_COUNTER_MOD: u8 = 5;

/// Portal worker heartbeat 决策结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatDecision {
    /// 本次 heartbeat 是否应进入 drain（total_connections 超阈值）。
    pub should_drain: bool,
    /// 是否应发送 Control 消息（draining 或 counter == 1）。
    pub should_send: bool,
    /// 更新后的 counter 值。
    pub new_counter: u8,
    /// Control 消息的 state 字段。
    pub control_state: ControlState,
}

/// Portal worker 状态快照（heartbeat 决策输入）。
///
/// 对应 Go `PortalWorker` 在 heartbeat 时刻读取的字段集合。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortalWorkerState {
    /// worker 是否已关闭。
    pub closed: bool,
    /// 是否已进入 drain 状态。
    pub already_draining: bool,
    /// writer 是否存在（Go 中 `w.writer != nil`）。
    pub writer_present: bool,
    /// 当前总连接数。
    pub total_connections: u32,
    /// 当前 heartbeat counter。
    pub counter: u8,
}

/// Portal worker heartbeat 决策（对应 Go `PortalWorker.heartbeat` 的纯逻辑部分）。
///
/// 预检查（与 Go 一致）：
/// - `closed` → `Err(WorkerStopped)`
/// - `already_draining || !writer_present` → `Err(AlreadyDisposed)`
///
/// 决策：
/// - `total_connections > DRAIN_THRESHOLD` → 本次进入 drain
/// - `counter = (counter + 1) % HEARTBEAT_COUNTER_MOD`
/// - `should_drain || counter == 1` → 发送 Control
pub fn portal_heartbeat_decision(
    state: &PortalWorkerState,
) -> Result<HeartbeatDecision, ReverseError> {
    if state.closed {
        return Err(ReverseError::WorkerStopped);
    }
    if state.already_draining || !state.writer_present {
        return Err(ReverseError::AlreadyDisposed);
    }

    let should_drain = state.total_connections > DRAIN_THRESHOLD;
    let new_counter = (state.counter + 1) % HEARTBEAT_COUNTER_MOD;
    let should_send = should_drain || new_counter == 1;
    let control_state = if should_drain { ControlState::Drain } else { ControlState::Active };

    Ok(HeartbeatDecision { should_drain, should_send, new_counter, control_state })
}

/// Bridge worker 是否活跃（对应 Go `BridgeWorker.IsActive`）。
///
/// `state == Active && !worker_closed`
#[must_use]
pub fn bridge_worker_is_active(state: ControlState, worker_closed: bool) -> bool {
    matches!(state, ControlState::Active) && !worker_closed
}

// ===========================================================================
// IO 实体（PortalWorker / BridgeWorker）
//
// 对应 Go `app/reverse/portal.go:224-308`（PortalWorker）与
// `app/reverse/bridge.go:101-235`（BridgeWorker）。
// 上方纯决策函数保留为实体的决策核。
// ===========================================================================

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

use parking_lot::{Mutex, RwLock};
use prost::Message as _;
use xray_buf::{
    io::{Reader as IoReader, Writer as IoWriter},
    multi::MultiBuffer,
    pipe::{self, PipeOption},
    reader::BufferedReader,
};
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_frame::scope::ComponentScope;
use xray_mux::{
    client::{ClientWorker, Link as MuxLink},
    worker::ServerWorker,
};
use xray_proto::xray::app::reverse::Control as ProtoControl;
use xray_transport::link::Link as TransportLink;

use crate::{
    bridge::LinkDispatch,
    config::{Control, INTERNAL_DOMAIN},
    timer::InactivityTimer,
};

/// Portal worker 心跳间隔（Go `portal.go:262` Interval: 2s）。
pub const PORTAL_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);

/// Portal worker 不活动终止窗口（Go `portal.go:258` 24h，防泄漏）。
pub const PORTAL_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 3600);

/// Bridge worker 不活动终止窗口（Go `bridge.go:137` 60s）。
pub const BRIDGE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Bridge worker 控制流 EOF 后的存活窗口（Go `bridge.go:174` SetTimeout(24h)）。
pub const BRIDGE_DRAIN_WINDOW: Duration = Duration::from_secs(24 * 3600);

/// 控制/数据 pipe 缓冲上限（Go `WithSizeLimit(16 * 1024)`）。
const PIPE_LIMIT: i64 = 16 * 1024;

fn control_pipe_option() -> PipeOption {
    PipeOption { limit: PIPE_LIMIT, ..PipeOption::default() }
}

/// 内部控制连接目标（Go `portal.go:241`：`UDPDestination(DomainAddress("reverse"), 0)`）。
///
/// bd 6z8 回归 UDP：mux client 对无全局 ID 的 UDP dest 走普通 packet 路径
/// （`MuxWriter` global_id=None），server `handle_normal_new` 转发 New 帧
/// 内联 data 且 Packet 会话直写（无 BufferedWriter 滞留）。旧 TCP 规避
/// 已随 mux server 修复（worker.rs `handle_xudp_new` data 转发 + 首帧
/// 即时送达）移除。
pub fn internal_control_destination() -> Destination {
    Destination::new(Address::new_domain(INTERNAL_DOMAIN.to_string()), Port::new(0), Network::UDP)
}

/// 对应 Go `PortalWorker`（portal.go:224-308）：
/// - 构造：两对 16KiB pipe + 控制连接 dispatch（内部 UDP dest）+ 24h 不活动 timer
/// - 心跳：`Periodic{Interval: 2s}`，`proto.Marshal` + `MergeBytes` 写 Control
/// - drain（total connections > [`DRAIN_THRESHOLD`]）：发 `Control_DRAIN` 后 close writer /
///   interrupt reader / 置空 writer
pub struct PortalWorker {
    client: Arc<ClientWorker>,
    /// 控制流上行写端（portal → bridge）。drain 后置 None（Go `w.writer = nil`）。
    writer: Mutex<Option<pipe::Writer>>,
    /// 控制流下行读端（drain 时 interrupt，Go `w.reader`）。
    reader: pipe::Reader,
    draining: AtomicBool,
    counter: AtomicU8,
    timer: Arc<InactivityTimer>,
    /// B6（bd t975）：心跳循环唯一托管口（坑约束 5）。心跳任务自持 `Arc<Self>`
    /// （scope 随之存活），循环靠 heartbeat 错误自终止（Go task.Periodic Execute
    /// 出错即停同语义）。
    // fx 仅经 drop glue 生效（JoinSet 兜底 abort），无显式读点。
    #[allow(dead_code)]
    fx: ComponentScope,
}

impl PortalWorker {
    /// 创建 PortalWorker 并启动心跳任务。
    ///
    /// 对应 Go `NewPortalWorker`（portal.go:234-266）。控制连接 dispatch 内联
    /// await：pipe reader 装入会话即返（GH #122，Go 同语义）。dispatch 返回 false
    /// 即关闭 client 并报 [`ReverseError::DispatchControlFailed`]——没有控制
    /// 通道的 worker 不得入册；关 client 等价 Go `Outbound.Dispatch` 出错时的
    /// `Interrupt(link)`（link 已并入 ClientWorker）。
    pub async fn new(client: Arc<ClientWorker>) -> Result<Arc<Self>, ReverseError> {
        let (up_r, up_w) = pipe::new_with_option(control_pipe_option());
        let (dn_r, dn_w) = pipe::new_with_option(control_pipe_option());

        if !matches!(
            client
                .dispatch(
                    &internal_control_destination(),
                    MuxLink { reader: Box::new(up_r), writer: Box::new(dn_w) },
                )
                .await,
            xray_mux::client::DispatchOutcome::Accepted { .. }
        ) {
            client.close();
            return Err(ReverseError::DispatchControlFailed);
        }

        let fx = ComponentScope::new("xray_app_reverse::portal-worker");
        let timer_client = Arc::clone(&client);
        let timer = InactivityTimer::new(PORTAL_IDLE_TIMEOUT, move || {
            timer_client.close(); // Go terminate: client.Close()
        });

        let worker = Arc::new(Self {
            client,
            writer: Mutex::new(Some(up_w)),
            reader: dn_r,
            draining: AtomicBool::new(false),
            counter: AtomicU8::new(0),
            timer,
            fx: fx.clone(),
        });

        // 心跳任务只持 Weak<PortalWorker>（ADR-0004 §2.2 Q4 破自引用环）：
        // 任务住在 worker 自己的账本里，强持 owner 会让 worker 永不 drop。
        let hb_worker = Arc::downgrade(&worker);
        let mut done_rx = worker.client.done_rx();
        let Ok(_heartbeat) = fx.spawn(async move {
            loop {
                let Some(w) = hb_worker.upgrade() else { break };
                let result = w.heartbeat().await;
                drop(w);
                match result {
                    Ok(()) => {},
                    // DRAIN 后 writer/reader 已按 Go 语义收口：停止心跳但保留
                    // carrier 与既有会话（draining worker 仍由 picker 强持有，
                    // 但不再可被选中）。
                    Err(ReverseError::AlreadyDisposed) => break,
                    // 心跳写失败/控制会话意外终止 = 终态：关闭 carrier 让 worker
                    // 失活并由 picker cleanup 回收（不得只停循环留可选中 worker）。
                    Err(_) => {
                        if let Some(w) = hb_worker.upgrade() {
                            w.close();
                        }
                        break;
                    },
                }
                // Go task.Periodic.Start 同步首执行：先跑再排下一个间隔
                tokio::select! {
                    _ = tokio::time::sleep(PORTAL_HEARTBEAT_INTERVAL) => {}
                    _ = wait_client_closed(&mut done_rx) => break,
                }
            }
        }) else {
            // 回滚：控制会话已装入 ClientWorker，任务未起必须关闭整个 client
            // （Go NewPortalWorker 失败不泄漏控制会话）且不入 picker。
            worker.close();
            return Err(ReverseError::CreateBridgeWorker("heartbeat spawn rejected".into()));
        };

        Ok(worker)
    }

    pub fn client(&self) -> &Arc<ClientWorker> {
        &self.client
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub fn is_closed(&self) -> bool {
        self.client.is_closed()
    }

    /// 新工作准入谓词（GH #143）：仅 Active（未 draining/closing/closed）为真。
    #[must_use]
    pub fn accepts_new_work(&self) -> bool {
        !self.is_draining() && !self.client.is_closed()
    }

    /// 生命周期终态收据（GH #143）：carrier 关闭、session 管理器收口且心跳任务
    /// 已退出（账本在途归零）才算 Closed。
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.client.is_closed()
            && self.client.session_manager().is_closed()
            && self.fx.in_flight() == 0
    }

    /// 关闭 PortalWorker：关准入（draining）+ 关 client；幂等。
    ///
    /// 同步 stop 请求（ADR-0004 §2.2 Q1）；终态收据见 [`Self::is_terminal`] /
    /// [`Self::shutdown`]。
    pub fn close(&self) {
        self.draining.store(true, Ordering::Release);
        self.client.close();
    }

    /// 有界等待 worker 进入终态；超时为 incomplete close（返回 Err，不伪装成功）。
    pub async fn shutdown(&self, timeout: Duration) -> Result<(), ReverseError> {
        self.close();
        let reached = tokio::time::timeout(timeout, async {
            while !self.is_terminal() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        if reached.is_err() {
            return Err(ReverseError::MonitorFailed(
                "portal worker did not reach terminal state before deadline".into(),
            ));
        }
        Ok(())
    }

    /// 权威准入事务（GH #143 §5/#139）：draining/closing/closed 一律拒绝；
    /// 预留与状态复查原子收口，失败归还（关闭）刚预留的空会话。
    pub async fn admit_session(
        &self,
    ) -> Result<Arc<xray_mux::session::Session>, xray_mux::client::DispatchRejectReason> {
        use xray_mux::client::DispatchRejectReason::{Closed, Draining};
        if self.is_draining() {
            return Err(if self.client.is_closed() { Closed } else { Draining });
        }
        let session = self.client.admit_session().await?;
        if self.is_draining() {
            // DRAIN/close 在预留窗口内胜出：回收刚预留的空会话，按预提交拒绝上报。
            session.close().await;
            return Err(if self.client.is_closed() { Closed } else { Draining });
        }
        Ok(session)
    }

    /// 测试用：只置 draining（不关 client），复现「stale 候选在 DRAIN 后仍被
    /// 拿在手里」的权威准入拒绝路径。
    #[cfg(test)]
    pub(crate) fn mark_draining_for_test(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// 心跳一次（对应 Go `PortalWorker.heartbeat`，portal.go:268-300）。
    async fn heartbeat(&self) -> Result<(), ReverseError> {
        let state = PortalWorkerState {
            closed: self.client.is_closed(),
            already_draining: self.draining.load(Ordering::Acquire),
            writer_present: self.writer.lock().is_some(),
            total_connections: u32::from(self.client.session_count()),
            counter: self.counter.load(Ordering::Acquire),
        };
        let decision = portal_heartbeat_decision(&state)?;

        let mut msg = Control::default();
        msg.fill_in_random();
        if decision.should_drain {
            self.draining.store(true, Ordering::Release);
            msg.state = decision.control_state;
        }
        self.counter.store(decision.new_counter, Ordering::Release);

        if decision.should_send {
            let Some(mut writer) = self.writer.lock().take() else {
                return Err(ReverseError::AlreadyDisposed);
            };
            let bytes = msg.to_proto().encode_to_vec();
            // ponytail: from_vec（capacity==len）而非 merge_bytes（池 Buffer 8KB 容量）——
            // mux MuxWriter 内部 BufferedWriter 对 capacity>>len 的 buffer 滞留不
            // flush，小 Control 帧会卡在缓冲；from_vec buffer 走直写路径
            // （Go buf.MergeBytes 语义等价：单 buffer 承载整条消息）。
            let mb = MultiBuffer::from_buffer(xray_buf::buffer::Buffer::from_vec(bytes));
            self.timer.update();
            let result = writer.write_multi_buffer(mb).await;
            if decision.should_drain {
                // Go defer（portal.go:284-288）：Close(writer) → Interrupt(reader) → writer=nil
                let _ = writer.close();
                self.reader.interrupt();
            } else {
                *self.writer.lock() = Some(writer);
            }
            result.map_err(|e| ReverseError::PortalDispatchFailed(e.to_string()))?;
        }
        Ok(())
    }
}

impl crate::picker::PickerWorker for PortalWorker {
    fn is_full(&self) -> bool {
        self.client.is_full()
    }

    fn is_closed(&self) -> bool {
        PortalWorker::is_closed(self)
    }

    fn is_draining(&self) -> bool {
        PortalWorker::is_draining(self)
    }

    fn accepts_new_work(&self) -> bool {
        PortalWorker::accepts_new_work(self)
    }

    fn is_terminal(&self) -> bool {
        PortalWorker::is_terminal(self)
    }

    /// 活跃连接数（Go `ClientManager.ActiveConnections()` = `SessionManager.Size()`）。
    ///
    /// bd j1mv0：旧实现拿 `session_count()`（**累计**分配数）冒充活跃数——累计值
    /// 只增不减，选路恒偏向"累计最小"的 carrier（通常是最新加入者），老的长期
    /// 闲置、新的被压死。`active_count()` 同步无锁原子读，无需 async。
    fn active_connections(&self) -> u32 {
        u32::try_from(self.client.session_manager().active_count()).unwrap_or(u32::MAX)
    }
}

// ---------------------------------------------------------------------------
// BridgeWorker
// ---------------------------------------------------------------------------

/// Bridge 侧 worker：一条反向 carrier 上的 mux 服务端 + 控制流状态机。
///
/// 对应 Go `BridgeWorker`（bridge.go:101-235）：
/// - 构造：真实 dispatcher dispatch `domain:0/TCP`（注入 inbound tag）得 carrier →
///   `mux.NewServerWorker(self, carrier)` → 60s 不活动 timer（terminate = worker.Close）
/// - `handleInternalConn`：读 Control proto → state 转换
/// - `dispatch`（mux Dispatcher）：内部域走控制 pipe，其余转真实 dispatcher（注入 tag）
pub struct BridgeWorker {
    tag: String,
    worker: RwLock<Option<Arc<ServerWorker>>>,
    dispatcher: Arc<dyn LinkDispatch>,
    /// `ControlState` as u8（Go `w.State`）。
    state: AtomicU8,
    timer: RwLock<Option<Arc<InactivityTimer>>>,
    self_ref: RwLock<Option<std::sync::Weak<Self>>>,
    /// 帧循环任务是否已跑完（含 monitor 收尾）。`is_closed()` 只是 close()
    /// 广播，循环可能还在 `join(monitor_h)`——此刻 drop 会 abort 收尾（GH #63）。
    /// bridge 保留集据此决定何时可回收。
    frame_loop_done: Arc<AtomicBool>,
    /// Closing 闸（GH #143）：显式 close 后拒新工作；与 ControlState::Drain
    /// （对端协商）区分，但都使 `accepts_new_work()` 为假。
    closing: AtomicBool,
    /// B6（bd t975）：帧循环/internal conn/inbound dispatch 唯一托管口（坑约束
    /// 5）。scope 随 Self drop 兜底 abort；帧循环靠 process_frame EOF 自终止。
    fx: ComponentScope,
}

/// mux [`ServerWorker`] 的 dispatcher 适配（Weak 拆环）。
///
/// 强引用环：`BridgeWorker.worker → Arc<ServerWorker> → dispatcher →
/// Arc<BridgeWorker>`，双方永不 drop（worker 池移除后整对泄漏）。
/// ServerWorker 生命周期本就由 BridgeWorker.worker/timer 持有，dispatcher
/// 边改 Weak 后无环；upgrade 失败 = BridgeWorker 已拆除，返回 NoRoute
/// （Go 等价：worker 已 Close，不再有可用 dispatcher）。
struct WeakBridgeDispatcher(std::sync::Weak<BridgeWorker>);

#[async_trait::async_trait]
impl xray_mux::worker::Dispatcher for WeakBridgeDispatcher {
    async fn dispatch(
        &self,
        dest: Destination,
    ) -> Result<MuxLink, xray_mux::worker::DispatchError> {
        let me = self.0.upgrade().ok_or_else(|| {
            xray_mux::worker::DispatchError::NoRoute("bridge worker dropped".to_string())
        })?;
        me.as_ref().dispatch(dest).await
    }

    async fn dispatch_inbound(
        &self,
        dest: Destination,
        source: Option<Destination>,
        local: Option<Destination>,
    ) -> Result<MuxLink, xray_mux::worker::DispatchError> {
        let me = self.0.upgrade().ok_or_else(|| {
            xray_mux::worker::DispatchError::NoRoute("bridge worker dropped".to_string())
        })?;
        me.as_ref().dispatch_inbound(dest, source, local).await
    }
}

impl BridgeWorker {
    /// 创建 BridgeWorker：dispatch carrier + 起 mux ServerWorker + 60s timer。
    ///
    /// 对应 Go `NewBridgeWorker`（bridge.go:109-139）。
    pub async fn new(
        domain: &str,
        tag: &str,
        dispatcher: Arc<dyn LinkDispatch>,
    ) -> Result<Arc<Self>, ReverseError> {
        Self::new_with_xudp_manager(domain, tag, dispatcher, None).await
    }

    /// GH #710：注入所属 Instance 的 XUDP 管理器（同 Instance 多 carrier 复用，
    /// 跨 Instance 隔离）；`None` = 本 worker 私有表（测试/独立装配）。
    pub async fn new_with_xudp_manager(
        domain: &str,
        tag: &str,
        dispatcher: Arc<dyn LinkDispatch>,
        xudp_manager: Option<Arc<xray_mux::session::XUDPManager>>,
    ) -> Result<Arc<Self>, ReverseError> {
        let dest =
            Destination::new(Address::new_domain(domain.to_string()), Port::new(0), Network::TCP);
        let carrier = dispatcher.dispatch(&dest, Some(tag)).await?;
        let fx = ComponentScope::new("xray_app_reverse::bridge-worker");

        let me = Arc::new(Self {
            tag: tag.to_string(),
            worker: RwLock::new(None),
            dispatcher,
            state: AtomicU8::new(ControlState::Active as u8),
            timer: RwLock::new(None),
            self_ref: RwLock::new(None),
            frame_loop_done: Arc::new(AtomicBool::new(false)),
            closing: AtomicBool::new(false),
            fx,
        });
        *me.self_ref.write() = Some(Arc::downgrade(&me));

        let mut server =
            ServerWorker::new(std::sync::Arc::new(WeakBridgeDispatcher(Arc::downgrade(&me))))
                .with_read_source_and_local();
        if let Some(manager) = xudp_manager {
            server = server.with_xudp_manager(manager);
        }
        let server = std::sync::Arc::new(server);
        *me.worker.write() = Some(Arc::clone(&server));

        let timer_server = Arc::clone(&server);
        *me.timer.write() = Some(InactivityTimer::new(BRIDGE_IDLE_TIMEOUT, move || {
            timer_server.close(); // Go terminate: worker.Close()
        }));

        // carrier 帧循环（对应 Go NewServerWorker 内部读循环；模板 = xray-core
        // inbound.rs handle_mux_inbound_link）
        let mut reader = BufferedReader::new(carrier.reader);
        let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn IoWriter>>>> =
            Arc::new(tokio::sync::Mutex::new(Some(carrier.writer)));
        let monitor_h = server.spawn_monitor(Arc::clone(&link_writer));
        let frame_server = Arc::clone(&server);
        let frame_tag = me.tag.clone();
        let frame_loop_done = Arc::clone(&me.frame_loop_done);
        let Ok(_frame_loop) = me.fx.spawn(async move {
            // 旧实现 `while let Ok(true)` 把帧错误静默吞掉：载体死亡零日志，
            // 现场只剩「连接莫名断」（bd 08wkx-c）。错误分支记死因后再收摊。
            loop {
                match frame_server.process_frame(&mut reader, &link_writer).await {
                    Ok(true) => {},
                    Ok(false) => break, // 干净 EOF
                    Err(e) => {
                        tracing::warn!(
                            target: "xray_app_reverse",
                            tag = %frame_tag,
                            error = %e,
                            "bridge carrier frame loop terminated by error"
                        );
                        break;
                    },
                }
            }
            frame_server.close();
            // GH #63：停机清理（SessionManager close + 释放 carrier 写端）只活在
            // monitor 的 done 分支里——立即 abort 会把它砍在半途，会话与 carrier
            // 写端随剩余持有者泄漏。close 已广播 done，等它跑完再收摊（Go
            // monitor 独立收尾语义）。
            if let Err(e) = monitor_h.join().await {
                tracing::warn!(
                    target: "xray_app_reverse",
                    tag = %frame_tag,
                    error = ?e,
                    "bridge worker monitor did not finish cleanly"
                );
            }
            frame_loop_done.store(true, Ordering::Release);
        }) else {
            return Err(ReverseError::CreateBridgeWorker("frame loop spawn rejected".into()));
        };

        Ok(me)
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn state(&self) -> ControlState {
        match self.state.load(Ordering::Acquire) {
            1 => ControlState::Drain,
            2 => ControlState::Unknown,
            _ => ControlState::Active,
        }
    }

    pub fn server_worker(&self) -> Option<Arc<ServerWorker>> {
        self.worker.read().clone()
    }

    /// 帧循环任务（含 monitor 收尾）是否已结束。
    pub(crate) fn frame_loop_finished(&self) -> bool {
        self.frame_loop_done.load(Ordering::Acquire)
    }

    /// mux ServerWorker 是否已关闭（Go `BridgeWorker.Closed`）。
    pub fn is_closed(&self) -> bool {
        self.worker.read().as_ref().is_none_or(|w| w.is_closed())
    }

    /// 是否活跃（Go `BridgeWorker.IsActive`：state == Active && !Closed）。
    pub fn is_active(&self) -> bool {
        bridge_worker_is_active(self.state(), self.is_closed())
    }

    /// 新工作准入谓词（GH #143）：仅 Active 且未 Closing/Closed 为真。
    #[must_use]
    pub fn accepts_new_work(&self) -> bool {
        !self.closing.load(Ordering::Acquire) && self.is_active()
    }

    /// 生命周期终态收据（GH #143）：carrier 关闭 + 帧循环（含 monitor join）
    /// 结束 + 本 worker 账本在途任务归零。
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.is_closed() && self.frame_loop_finished() && self.fx.in_flight() == 0
    }

    /// 请求关闭（幂等 stop 请求；ADR-0004 §2.2 Q1）：置 Closing 并广播
    /// ServerWorker done，唤醒阻塞的 carrier 帧读 + 触发 monitor 清理。
    pub fn close(&self) {
        if self.closing.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(server) = self.server_worker() {
            server.close();
        }
    }

    /// 有界等待终态（close → 等帧循环/monitor/控制任务收口）；超时为
    /// incomplete close（返回 Err），不伪装成功。
    pub async fn shutdown(&self, timeout: Duration) -> Result<(), ReverseError> {
        self.close();
        let reached = tokio::time::timeout(timeout, async {
            while !self.is_terminal() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        if reached.is_err() {
            // 截止已过：强制 abort 本账本剩余任务（ADR-0004 drain 语义），
            // 再如实上报 incomplete（timeout 不是成功终止）。
            let report = self.fx.drain(Duration::from_millis(200)).await;
            return Err(ReverseError::MonitorFailed(format!(
                "bridge worker drain incomplete at deadline (in_flight={}, aborted_timeout={})",
                self.fx.in_flight(),
                report.timed_out
            )));
        }
        // 终态已观测：关闭账本闸并收割（任务已终局，不应再有在途）。
        let report = self.fx.drain(Duration::from_millis(200)).await;
        if report.timed_out > 0 {
            return Err(ReverseError::MonitorFailed(
                "bridge worker scope contained in-flight tasks after terminal receipt".into(),
            ));
        }
        Ok(())
    }

    /// 活跃连接数（Go `BridgeWorker.Connections`）。
    pub async fn connections(&self) -> u32 {
        // let 绑定先释放 guard（match scrutinee 的临时 guard 会活到 match 结束，
        // 含 await 臂，导致 non-Send）
        let server = self.worker.read().clone();
        match server {
            Some(w) => w.active_connections().await,
            None => 0,
        }
    }

    fn arc(&self) -> Option<Arc<Self>> {
        self.self_ref.read().as_ref().and_then(|w| w.upgrade())
    }

    /// 控制流读取循环：Control proto → state 转换。
    ///
    /// 对应 Go `BridgeWorker.handleInternalConn`（bridge.go:165-196）：
    /// - 读错（EOF/interrupt）：Closed → `SetTimeout(0)`（立即终止）； 否则
    ///   `SetTimeout(24h)`（drain 存活窗口）
    /// - proto 解析失败：log + `SetTimeout(0)` + return
    /// - 每次成功读：`Timer.Update()`；state 变化即覆写
    pub(crate) async fn handle_internal_conn(me: Arc<Self>, mut reader: Box<dyn IoReader>) {
        loop {
            let mb = match reader.read_multi_buffer().await {
                Err(_) => {
                    if let Some(t) = me.timer.read().clone() {
                        if me.is_closed() {
                            t.set_timeout(Duration::ZERO);
                        } else {
                            t.set_timeout(BRIDGE_DRAIN_WINDOW);
                        }
                    }
                    return;
                },
                Ok(mb) => mb,
            };
            if let Some(t) = me.timer.read().clone() {
                t.update();
            }
            // 每个 Buffer 一条 Control 消息（Go `for _, b := range mb`）
            for b in mb.iter() {
                let parse_result = ProtoControl::decode(b.bytes())
                    .map_err(ReverseError::from)
                    .and_then(|c| Control::from_proto(&c));
                match parse_result {
                    Ok(c) => me.state.store(c.state as u8, Ordering::Release),
                    Err(e) => {
                        // Go bridge.go:184-190：解析失败 → log + SetTimeout(0)
                        tracing::info!(
                            target: "xray_app_reverse",
                            error = %e,
                            "failed to parse proto message"
                        );
                        if let Some(t) = me.timer.read().clone() {
                            t.set_timeout(Duration::ZERO);
                        }
                        return;
                    },
                }
            }
        }
    }

    /// 消费式 dispatch（Go `BridgeWorker.DispatchLink`，bridge.go:223-235）。
    ///
    /// 内部域：同步消费控制流；其余：注入 inbound tag 后转真实 dispatcher。
    pub async fn dispatch_link(
        &self,
        dest: &Destination,
        link: TransportLink,
    ) -> Result<(), ReverseError> {
        if !crate::bridge::is_internal_domain(dest.address().as_domain()) {
            let tag = self.tag.clone();
            return self.dispatcher.dispatch_link(dest, link, Some(tag.as_str())).await;
        }
        let Some(me) = self.arc() else {
            return Err(ReverseError::CreateBridgeWorker("bridge worker not initialized".into()));
        };
        Self::handle_internal_conn(me, link.reader).await;
        Ok(())
    }
}

#[async_trait::async_trait]
impl xray_mux::worker::Dispatcher for BridgeWorker {
    /// 返回式 dispatch（Go `BridgeWorker.Dispatch`，bridge.go:198-221）。
    ///
    /// 内部域：两对 16KiB pipe，spawn `handle_internal_conn` 读下行；
    /// 返回上行 link 给 mux session。其余：注入 inbound tag 转真实 dispatcher。
    async fn dispatch(
        &self,
        dest: Destination,
    ) -> Result<MuxLink, xray_mux::worker::DispatchError> {
        if !crate::bridge::is_internal_domain(dest.address().as_domain()) {
            let tag = self.tag.clone();
            return self
                .dispatcher
                .dispatch(&dest, Some(tag.as_str()))
                .await
                .map(|l| MuxLink { reader: l.reader, writer: l.writer })
                .map_err(|e| xray_mux::worker::DispatchError::ConnectionFailed(e.to_string()));
        }

        let Some(me) = self.arc() else {
            return Err(xray_mux::worker::DispatchError::ConnectionFailed(
                "bridge worker not initialized".into(),
            ));
        };

        let (up_r, up_w) = pipe::new_with_option(control_pipe_option());
        let (dn_r, dn_w) = pipe::new_with_option(control_pipe_option());
        // up_w 随控制流任务存活（Go Link{Writer: uplinkWriter} 被 goroutine 持有），
        // 任务结束 drop → up_r EOF → mux session 收尾。
        // 每控制流 spawn 前先收割（bd 86i4h 阶段2）：条目不随会话数增长。
        if self
            .fx
            .spawn(async move {
                Self::handle_internal_conn(me, Box::new(dn_r)).await;
                drop(up_w);
            })
            .is_err()
        {
            return Err(xray_mux::worker::DispatchError::ConnectionFailed(
                "bridge internal conn spawn rejected".into(),
            ));
        }
        Ok(MuxLink { reader: Box::new(up_r), writer: Box::new(dn_w) })
    }

    /// Reverse-mux 带帧内 source/local 的 dispatch（txno④；Go server.go:166-174
    /// 覆写 ctx inbound 后 `Dispatcher.Dispatch` 等价）：数据面 link 由
    /// dispatcher 按连接 policy buffer 直接建（与普通路径同源；GH #74——不再
    /// 额外套 16 KiB 控制 pipe）。帧内元数据以 "ip:port" 形态进 `AccessContext`。
    async fn dispatch_inbound(
        &self,
        dest: Destination,
        source: Option<Destination>,
        local: Option<Destination>,
    ) -> Result<MuxLink, xray_mux::worker::DispatchError> {
        if crate::bridge::is_internal_domain(dest.address().as_domain()) {
            // 控制流无 inbound 元数据语义
            return self.dispatch(dest).await;
        }
        let tag = self.tag.clone();
        let link = self
            .dispatcher
            .dispatch_inbound(&dest, Some(tag.as_str()), source.as_ref(), local.as_ref())
            .await
            .map_err(|e| {
                tracing::info!(
                    target: "xray_app_reverse",
                    error = %e,
                    "reverse bridge inbound dispatch failed"
                );
                xray_mux::worker::DispatchError::ConnectionFailed(e.to_string())
            })?;
        Ok(MuxLink { reader: link.reader, writer: link.writer })
    }
}

/// 等待 `ClientWorker` 关闭广播（用于心跳任务的协作退出，不持 worker owner）。
async fn wait_client_closed(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(
        closed: bool,
        draining: bool,
        writer: bool,
        conn: u32,
        counter: u8,
    ) -> PortalWorkerState {
        PortalWorkerState {
            closed,
            already_draining: draining,
            writer_present: writer,
            total_connections: conn,
            counter,
        }
    }

    // --- portal_heartbeat_decision ---

    #[test]
    fn heartbeat_closed_returns_worker_stopped() {
        let err = portal_heartbeat_decision(&state(true, false, true, 0, 0)).unwrap_err();
        assert!(matches!(err, ReverseError::WorkerStopped));
    }

    #[test]
    fn heartbeat_already_draining_returns_disposed() {
        let err = portal_heartbeat_decision(&state(false, true, true, 0, 0)).unwrap_err();
        assert!(matches!(err, ReverseError::AlreadyDisposed));
    }

    #[test]
    fn heartbeat_no_writer_returns_disposed() {
        let err = portal_heartbeat_decision(&state(false, false, false, 0, 0)).unwrap_err();
        assert!(matches!(err, ReverseError::AlreadyDisposed));
    }

    #[test]
    fn heartbeat_below_threshold_no_drain() {
        let d = portal_heartbeat_decision(&state(false, false, true, 100, 0)).unwrap();
        assert!(!d.should_drain);
        assert_eq!(d.control_state, ControlState::Active);
    }

    #[test]
    fn heartbeat_at_threshold_no_drain() {
        // 256 is NOT > 256, so no drain
        let d = portal_heartbeat_decision(&state(false, false, true, DRAIN_THRESHOLD, 0)).unwrap();
        assert!(!d.should_drain);
        assert_eq!(d.control_state, ControlState::Active);
    }

    #[test]
    fn heartbeat_above_threshold_drains() {
        let d =
            portal_heartbeat_decision(&state(false, false, true, DRAIN_THRESHOLD + 1, 0)).unwrap();
        assert!(d.should_drain);
        assert_eq!(d.control_state, ControlState::Drain);
    }

    #[test]
    fn heartbeat_counter_wraps_mod5() {
        // counter 4 → (4+1)%5 = 0
        let d = portal_heartbeat_decision(&state(false, false, true, 0, 4)).unwrap();
        assert_eq!(d.new_counter, 0);
        // counter 0 → (0+1)%5 = 1
        let d = portal_heartbeat_decision(&state(false, false, true, 0, 0)).unwrap();
        assert_eq!(d.new_counter, 1);
        // counter 3 → (3+1)%5 = 4
        let d = portal_heartbeat_decision(&state(false, false, true, 0, 3)).unwrap();
        assert_eq!(d.new_counter, 4);
    }

    #[test]
    fn heartbeat_sends_when_counter_is_1() {
        // counter 0 → new_counter 1 → should_send = true (even without drain)
        let d = portal_heartbeat_decision(&state(false, false, true, 0, 0)).unwrap();
        assert!(d.should_send);
    }

    #[test]
    fn heartbeat_does_not_send_when_counter_not_1_and_no_drain() {
        // counter 1 → new_counter 2, no drain → should_send = false
        let d = portal_heartbeat_decision(&state(false, false, true, 0, 1)).unwrap();
        assert!(!d.should_send);
    }

    #[test]
    fn heartbeat_drain_always_sends() {
        // Even if counter is not 1, drain forces send
        let d =
            portal_heartbeat_decision(&state(false, false, true, DRAIN_THRESHOLD + 1, 1)).unwrap();
        assert!(d.should_drain);
        assert!(d.should_send);
    }

    #[test]
    fn heartbeat_full_cycle() {
        // Simulate 5 heartbeats: only counter==1 and drain should send
        let mut counter = 0u8;
        let mut send_count = 0;
        for _ in 0..5 {
            let st = state(false, false, true, 10, counter);
            let d = portal_heartbeat_decision(&st).unwrap();
            if d.should_send {
                send_count += 1;
            }
            counter = d.new_counter;
        }
        // In 5 iterations, counter cycles 1,2,3,4,0 — only counter==1 sends once
        assert_eq!(send_count, 1);
    }

    // --- bridge_worker_is_active ---

    #[test]
    fn bridge_active_when_active_state_and_not_closed() {
        assert!(bridge_worker_is_active(ControlState::Active, false));
    }

    #[test]
    fn bridge_inactive_when_drain_state() {
        assert!(!bridge_worker_is_active(ControlState::Drain, false));
    }

    #[test]
    fn bridge_inactive_when_closed() {
        assert!(!bridge_worker_is_active(ControlState::Active, true));
    }

    #[test]
    fn bridge_inactive_when_drain_and_closed() {
        assert!(!bridge_worker_is_active(ControlState::Drain, true));
    }

    #[test]
    fn drain_threshold_constant() {
        assert_eq!(DRAIN_THRESHOLD, 256);
    }

    #[test]
    fn heartbeat_counter_mod_constant() {
        assert_eq!(HEARTBEAT_COUNTER_MOD, 5);
    }
}

// ===========================================================================
// IO 实体测试
// ===========================================================================

#[cfg(test)]
mod entity_tests {
    use parking_lot::Mutex;
    use xray_buf::pipe;
    use xray_common::net::{address::Address, port::Port};
    use xray_mux::{client::ClientWorker, session::ClientStrategy};

    use super::*;
    use crate::{bridge::LinkDispatch, config::ControlState};

    /// 记录 (dest, inbound_tag) 的 mock 真实 dispatcher。
    #[derive(Default)]
    struct MockLinkDispatch {
        calls: Mutex<Vec<(Destination, Option<String>)>>,
    }

    #[async_trait::async_trait]
    impl LinkDispatch for MockLinkDispatch {
        async fn dispatch(
            &self,
            dest: &Destination,
            inbound_tag: Option<&str>,
        ) -> Result<xray_transport::link::Link, ReverseError> {
            self.calls.lock().push((dest.clone(), inbound_tag.map(str::to_string)));
            let (r, w) = pipe::new();
            Ok(xray_transport::link::Link::new(Box::new(r), Box::new(w)))
        }

        async fn dispatch_link(
            &self,
            dest: &Destination,
            _link: xray_transport::link::Link,
            inbound_tag: Option<&str>,
        ) -> Result<(), ReverseError> {
            self.calls.lock().push((dest.clone(), inbound_tag.map(str::to_string)));
            Ok(())
        }
    }

    /// 服务端捕获 dispatcher：记录 dispatch dest，送出控制流读端。
    /// 返回流量 writer 保活（drop 会立即使 session reader EOF）。
    #[derive(Clone)]
    struct CaptureDispatcher {
        tx: tokio::sync::mpsc::UnboundedSender<(Destination, pipe::Reader)>,
        keepers: std::sync::Arc<Mutex<Vec<pipe::Writer>>>,
    }

    #[async_trait::async_trait]
    impl xray_mux::worker::Dispatcher for CaptureDispatcher {
        async fn dispatch(
            &self,
            dest: Destination,
        ) -> Result<MuxLink, xray_mux::worker::DispatchError> {
            let (ret_r, ret_w) = pipe::new();
            let (pay_r, pay_w) = pipe::new();
            self.keepers.lock().push(ret_w);
            let _ = self.tx.send((dest.clone(), pay_r));
            Ok(MuxLink { reader: Box::new(ret_r), writer: Box::new(pay_w) })
        }
    }

    /// 读一条 Control 消息（8s 超时）。
    async fn read_control(pay: &mut pipe::Reader) -> ProtoControl {
        let mb = tokio::time::timeout(std::time::Duration::from_secs(8), pay.read_multi_buffer())
            .await
            .expect("control payload within timeout")
            .expect("read ok");
        let mut buf = Vec::new();
        for b in mb.iter() {
            buf.extend_from_slice(b.bytes());
        }
        ProtoControl::decode(buf.as_slice()).expect("control proto decodable")
    }

    /// 搭 portal 侧 e2e 拓扑：ClientWorker ↔ ServerWorker（经两对 pipe）。
    async fn spawn_portal_topology(
        tx: tokio::sync::mpsc::UnboundedSender<(Destination, pipe::Reader)>,
    ) -> Arc<PortalWorker> {
        let (c_read, s_write) = pipe::new(); // server → client
        let (s_read, c_write) = pipe::new(); // client → server
        let client = ClientWorker::new(
            MuxLink { reader: Box::new(c_read), writer: Box::new(c_write) },
            ClientStrategy::default(),
        );
        let worker = PortalWorker::new(client).await.expect("portal worker");

        let server = std::sync::Arc::new(
            ServerWorker::new(std::sync::Arc::new(CaptureDispatcher {
                tx,
                keepers: std::sync::Arc::new(Mutex::new(Vec::new())),
            }))
            .with_read_source_and_local(),
        );
        let mut reader = xray_buf::reader::BufferedReader::new(Box::new(s_read));
        let link_writer: std::sync::Arc<tokio::sync::Mutex<Option<Box<dyn IoWriter>>>> =
            std::sync::Arc::new(tokio::sync::Mutex::new(Some(Box::new(s_write))));
        let monitor_h = server.spawn_monitor(link_writer.clone());
        #[allow(
            clippy::disallowed_methods,
            reason = "server 帧处理循环（process_frame 至 EOF）；测试夹具显式脱管：寿命随本测试的链路对象（bd hj3jf 裁定）"
        )]
        tokio::spawn(async move {
            while let Ok(true) = server.process_frame(&mut reader, &link_writer).await {}
            server.close();
            monitor_h.abort();
        });
        worker
    }
    /// bd j1mv0：picker 的活跃数必须取 `active_count()`（Go `SessionManager.Size()`），
    /// 不是累计 `session_count()`——累计只增不减，选路会恒偏向最新加入的 carrier，
    /// 老的长期闲置、新的被压死。
    #[tokio::test]
    async fn portal_worker_active_connections_uses_live_sessions() {
        use crate::picker::PickerWorker as _;

        let (c_read, _s_write) = pipe::new(); // server → client（本测试只用计数面）
        let (_s_read, c_write) = pipe::new();
        let client = ClientWorker::new(
            MuxLink { reader: Box::new(c_read), writer: Box::new(c_write) },
            ClientStrategy::default(),
        );
        let worker = PortalWorker::new(client.clone()).await.expect("portal worker");
        // 控制会话在 new 内联 dispatch 后即落账，活跃/累计数都从它起算
        let base_active = worker.active_connections();
        let base_count = client.session_count();

        let strategy = ClientStrategy::default();
        let s1 = client.session_manager().allocate(&strategy).await.expect("allocate s1");
        let _s2 = client.session_manager().allocate(&strategy).await.expect("allocate s2");
        assert_eq!(worker.active_connections(), base_active + 2, "两条会话活跃");

        client.session_manager().remove(s1.id()).await;
        assert_eq!(client.session_count(), base_count + 2, "累计数不减（= 旧实现取的值）");
        assert_eq!(worker.active_connections(), base_active + 1, "活跃数必须随会话移除递减");
    }

    #[tokio::test]
    async fn portal_worker_admission_rejected_when_draining_or_closed() {
        use xray_mux::client::DispatchRejectReason;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = spawn_portal_topology(tx).await;
        let before = worker.client().session_count();
        assert!(worker.accepts_new_work());

        worker.mark_draining_for_test();
        assert!(!worker.accepts_new_work(), "draining worker is not selectable");
        let err = match worker.admit_session().await {
            Ok(_) => panic!("draining must reject"),
            Err(e) => e,
        };
        assert_eq!(err, DispatchRejectReason::Draining);
        assert_eq!(worker.client().session_count(), before, "reject allocates no session");

        worker.close();
        let err = match worker.admit_session().await {
            Ok(_) => panic!("closed must reject"),
            Err(e) => e,
        };
        assert_eq!(err, DispatchRejectReason::Closed);
        assert_eq!(worker.client().session_count(), before);
    }

    #[tokio::test]
    async fn portal_worker_heartbeat_sends_control_on_internal_dest() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = spawn_portal_topology(tx).await;

        // 首心跳（new 后立即触发 + 帧传播）：dispatch 内部域 dest + Control(ACTIVE)。
        // bd 6z8：回归 Go portal.go:241 的 UDP dest（mux server 已转发 New 帧内联
        // data，Packet 会话直写无滞留）。
        let (dest, mut pay_r) = tokio::time::timeout(std::time::Duration::from_secs(8), rx.recv())
            .await
            .expect("control conn dispatched")
            .expect("channel open");
        assert_eq!(dest.address().as_domain(), Some("reverse"));
        assert_eq!(dest.port().value(), 0);
        assert_eq!(dest.network(), Network::UDP);

        let mb = tokio::time::timeout(std::time::Duration::from_secs(3), pay_r.read_multi_buffer())
            .await
            .expect("control payload within timeout")
            .expect("read ok");
        let mut buf = Vec::new();
        for b in mb.iter() {
            buf.extend_from_slice(b.bytes());
        }
        let ctl = ProtoControl::decode(buf.as_slice()).expect("control proto decodable");
        assert_eq!(ctl.state, ControlState::Active.as_i32());
        assert!((1..=64).contains(&ctl.random.len()));
        assert!(!worker.is_draining());
    }

    #[tokio::test]
    async fn portal_worker_drains_over_threshold_and_disposes() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = spawn_portal_topology(tx).await;

        // 第一个心跳：New 帧（内联 ACTIVE Control）+ 持有 control session 下行读端
        let (_dest, mut pay) = tokio::time::timeout(std::time::Duration::from_secs(8), rx.recv())
            .await
            .expect("first control")
            .expect("channel open");
        let first = read_control(&mut pay).await;
        assert_eq!(first.state, ControlState::Active.as_i32());

        // 灌 257 个 user session → total connections > 256
        let user_dest = Destination::new(
            Address::new_domain("internal.target".to_string()),
            Port::new(80),
            Network::TCP,
        );
        for _ in 0..(DRAIN_THRESHOLD + 1) {
            let c = Arc::clone(worker.client());
            let d = user_dest.clone();
            let (r, w) = pipe::new();
            xray_common::testing::spawn(
                "portal-worker-drains-over-threshold-and-disposes",
                async move {
                    c.dispatch(&d, MuxLink { reader: Box::new(r), writer: Box::new(w) }).await;
                },
            );
        }

        // 下一心跳（≤4s）：DRAIN Control 经既有 control session 的 Keep 帧送达
        let ctl = read_control(&mut pay).await;
        assert_eq!(ctl.state, ControlState::Drain.as_i32());
        assert!(worker.is_draining(), "worker marked draining");
    }

    /// bd 7cwt3 / GH #76：控制会话派不出去必须同步失败。会话管理器已关而 worker
    /// 关闭标志未翻时 `is_full` 仍为 false——前置检查查不出，只有 dispatch 的返回
    /// 值算数；旧实现把 dispatch 派到后台并丢弃返回值，没有控制通道的 worker 照样
    /// 入册。
    #[tokio::test]
    async fn portal_worker_fails_when_control_dispatch_is_refused() {
        let (c_read, _s_write) = pipe::new();
        let (_s_read, c_write) = pipe::new();
        let client = ClientWorker::new(
            MuxLink { reader: Box::new(c_read), writer: Box::new(c_write) },
            ClientStrategy::default(),
        );
        client.session_manager().close().await;
        assert!(!client.is_full(), "前置检查查不出：只有 dispatch 结果能暴露");

        let err = PortalWorker::new(Arc::clone(&client))
            .await
            .err()
            .expect("control dispatch refused => new must fail");
        assert!(matches!(err, ReverseError::DispatchControlFailed), "got {err:?}");
        assert!(client.is_closed(), "失败的 client 必须拆除（carrier 不再可用）");
    }

    /// bd 7cwt3 / GH #76：首心跳立即发出（Go `task.Periodic.Start` 同步首执行），
    /// 不得先等满一个 [`PORTAL_HEARTBEAT_INTERVAL`]。
    ///
    /// 虚拟时钟下超时只在 runtime 空闲时靠自动拨针到期：旧实现（循环首句
    /// sleep 2s）的 1s 超时等不到心跳，新实现在 0 时刻送达。
    #[tokio::test(start_paused = true)]
    async fn portal_worker_first_heartbeat_does_not_wait_for_interval() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let _worker = spawn_portal_topology(tx).await;

        let (_dest, mut pay_r) = tokio::time::timeout(std::time::Duration::from_secs(8), rx.recv())
            .await
            .expect("control conn dispatched")
            .expect("channel open");
        let ctl = tokio::time::timeout(PORTAL_HEARTBEAT_INTERVAL / 2, read_control(&mut pay_r))
            .await
            .expect("first heartbeat must not wait for the heartbeat interval");
        assert_eq!(ctl.state, ControlState::Active.as_i32());
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // guard 有意存活至断言尾（测试互斥惯用）
    async fn bridge_worker_dispatches_carrier_with_inbound_tag() {
        let mock = std::sync::Arc::new(MockLinkDispatch::default());
        let w = BridgeWorker::new("t.example.com", "bridge-tag", mock.clone())
            .await
            .expect("bridge worker");

        // carrier：domain:0/TCP + inbound tag 注入（Go bridge.go:111-118）
        let calls = mock.calls.lock();
        assert_eq!(calls.len(), 1);
        let (dest, tag) = &calls[0];
        assert_eq!(dest.address().as_domain(), Some("t.example.com"));
        assert_eq!(dest.port().value(), 0);
        assert_eq!(dest.network(), Network::TCP);
        assert_eq!(tag.as_deref(), Some("bridge-tag"));
        drop(calls);

        assert!(w.is_active(), "fresh worker active");
        assert_eq!(w.state(), ControlState::Active);
        assert_eq!(w.connections().await, 0);
    }

    #[tokio::test]
    async fn bridge_worker_internal_conn_state_transitions_and_parse_fail_terminates() {
        let mock = std::sync::Arc::new(MockLinkDispatch::default());
        let w = BridgeWorker::new("t.example.com", "bridge-tag", mock.clone())
            .await
            .expect("bridge worker");

        // 内部域 dispatch → 控制流 pipe（Go bridge.go:208-220）
        let internal = internal_control_destination();
        let mut link = xray_mux::worker::Dispatcher::dispatch(w.as_ref(), internal)
            .await
            .expect("internal dispatch");

        // 写 DRAIN Control 到控制流（portal → bridge 方向 = 返回 link 的 writer）
        let ctl = ProtoControl { state: ControlState::Drain.as_i32(), random: vec![7u8; 8] };
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&ctl.encode_to_vec());
        link.writer.write_multi_buffer(mb).await.expect("write control");

        // 状态转换（Go bridge.go:191-193）
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(w.state(), ControlState::Drain);
        assert!(!w.is_active(), "drain state inactive");

        // 写垃圾字节 → proto 解析失败 → SetTimeout(0) → 立即 terminate（worker.Close）
        let mut bad = MultiBuffer::new();
        bad.merge_bytes(&[0xFF, 0xFF, 0xFF, 0xFF]);
        link.writer.write_multi_buffer(bad).await.expect("write garbage");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(w.is_closed(), "parse failure terminates worker");
    }

    #[tokio::test]
    async fn bridge_worker_non_internal_dispatch_injects_tag() {
        let mock = std::sync::Arc::new(MockLinkDispatch::default());
        let w = BridgeWorker::new("t.example.com", "bridge-tag", mock.clone())
            .await
            .expect("bridge worker");
        mock.calls.lock().clear(); // 清 carrier 记录

        // 非内部域：转真实 dispatcher + tag 注入（Go bridge.go:199-206）
        let ext = Destination::new(
            Address::new_domain("service.local".to_string()),
            Port::new(8080),
            Network::TCP,
        );
        let _ = xray_mux::worker::Dispatcher::dispatch(w.as_ref(), ext)
            .await
            .expect("external dispatch");

        let calls = mock.calls.lock();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0.address().as_domain(), Some("service.local"));
        assert_eq!(calls[0].1.as_deref(), Some("bridge-tag"));
    }

    /// 拆环回归（fix ⑤）：外部引用释放后 BridgeWorker 必须可回收。
    /// 旧实现 worker→ServerWorker→dispatcher→worker 强环，worker 池移除后
    /// 双方永不 drop。
    #[tokio::test]
    async fn bridge_worker_freed_after_external_refs_dropped() {
        let mock = std::sync::Arc::new(MockLinkDispatch::default());
        let weak = {
            let w = BridgeWorker::new("t.example.com", "bridge-tag", mock.clone())
                .await
                .expect("bridge worker");
            std::sync::Arc::downgrade(&w)
        };
        assert!(
            weak.upgrade().is_none(),
            "BridgeWorker must not be kept alive by its own ServerWorker (reference cycle)"
        );
    }
}

#[cfg(test)]
mod bridge_shutdown_cleanup_tests {
    use xray_mux::frame::FrameMetadata;

    use super::*;

    /// carrier + mux 子会话两用 dispatcher：port 0 = bridge carrier（写端交给
    /// 测试喂帧），其余 = mux 子会话 link（input 写端留在 keepers 防自行 EOF）。
    struct ShutdownDispatch {
        carrier_writer: Mutex<Option<pipe::Writer>>,
        keepers: Mutex<Vec<pipe::Writer>>,
    }

    #[async_trait::async_trait]
    impl LinkDispatch for ShutdownDispatch {
        async fn dispatch(
            &self,
            dest: &Destination,
            _inbound_tag: Option<&str>,
        ) -> Result<TransportLink, ReverseError> {
            let (r, w) = pipe::new();
            if dest.port() == Port::new(0) {
                *self.carrier_writer.lock() = Some(w);
            } else {
                self.keepers.lock().push(w);
            }
            let (_out_r, out_w) = pipe::new();
            Ok(TransportLink::new(Box::new(r), Box::new(out_w)))
        }

        async fn dispatch_link(
            &self,
            _dest: &Destination,
            _link: TransportLink,
            _inbound_tag: Option<&str>,
        ) -> Result<(), ReverseError> {
            Ok(())
        }
    }

    /// GH #63 回归：carrier 帧循环退出后必须等 monitor 的停机清理跑完。旧实现
    /// 立即 `monitor_h.abort()`，在帧循环任务的同一 poll 里砍掉 monitor ⇒
    /// SessionManager 永不关闭，活跃会话与 carrier 写端泄漏。
    #[tokio::test]
    async fn frame_loop_exit_completes_monitor_cleanup() {
        let dispatcher = Arc::new(ShutdownDispatch {
            carrier_writer: Mutex::new(None),
            keepers: Mutex::new(Vec::new()),
        });
        let worker = BridgeWorker::new("t.example.com", "bridge-tag", dispatcher.clone())
            .await
            .expect("bridge worker");
        let server = worker.server_worker().expect("server worker");

        // 喂一条 New 帧（非内部域 → 经 dispatcher 建立子会话）。
        let target = Destination::new(
            Address::new_domain("service.local".to_string()),
            Port::new(8080),
            Network::TCP,
        );
        let mut frame = FrameMetadata::new_session(1, target).to_bytes().expect("meta bytes");
        frame.extend_from_slice(&0u16.to_be_bytes()); // OPTION_DATA：空载荷
        let mut carrier_writer =
            dispatcher.carrier_writer.lock().take().expect("carrier writer surfaced");
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        carrier_writer.write_multi_buffer(mb).await.expect("feed new frame");

        tokio::time::timeout(Duration::from_secs(5), async {
            while server.active_connections().await != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("New frame must register one active session");

        // 对端 EOF：帧循环退出后 monitor 必须完成会话/写端清理。
        // pipe 的写端没有 Drop 即关闭语义，必须显式 close（xray_buf::pipe）。
        carrier_writer.close().expect("close carrier");
        drop(carrier_writer);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !(server.session_manager().is_closed() && server.active_connections().await == 0)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("monitor cleanup must complete after frame-loop exit (GH #63)");
    }

    #[tokio::test]
    async fn bridge_worker_close_wakes_blocked_partial_frame_read() {
        let dispatcher = Arc::new(ShutdownDispatch {
            carrier_writer: Mutex::new(None),
            keepers: Mutex::new(Vec::new()),
        });
        let worker = BridgeWorker::new("t.example.com", "bridge-tag", dispatcher.clone())
            .await
            .expect("bridge worker");
        let mut carrier = dispatcher.carrier_writer.lock().take().expect("carrier writer");

        // 只写 2B 帧长度前缀的第 1 字节：帧循环卡在部分前缀读上。
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&[0x00]);
        carrier.write_multi_buffer(mb).await.expect("write partial prefix");
        tokio::time::sleep(Duration::from_millis(20)).await;

        worker.close();
        assert!(!worker.accepts_new_work(), "close rejects new work immediately");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !worker.is_terminal() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("close must wake partial-frame read and reach terminal receipt");
        assert!(worker.is_closed());
        drop(carrier);
    }
}
