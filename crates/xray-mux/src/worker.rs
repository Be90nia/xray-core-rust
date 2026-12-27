//! Mux 服务端
//!
//! 对应 Go 版本 `common/mux/server.go`，实现 Mux 服务端帧处理与空闲 monitor。

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use skeleton_infra::fx::Spawned;
use tokio::{sync::watch, time::Duration};
use tracing::{debug, info, warn};
use xray_buf::{
    buffer::Buffer,
    io::{Reader, Writer},
    multi::MultiBuffer,
    reader::BufferedReader,
    writer::BufferedWriter,
};
use xray_common::net::{destination::Destination, network::Network};
use xray_frame::scope::ComponentScope;

use crate::{
    client::{Link, MUX_COOL_ADDRESS},
    frame::{FrameMetadata, MAX_METADATA_LEN, SessionStatus},
    lanes::LaneGate,
    scheduler::cadence,
    session::{
        Session, SessionFailure, SessionManager, TransferType, XUDPManager, XudpClaim, XudpStatus,
    },
    writer::MuxWriter,
};

/// 服务端 monitor 间隔（60 秒，Go server.go:101 `time.NewTicker(60s)`）。
pub const SERVER_MONITOR_INTERVAL: Duration = Duration::from_secs(60);

#[async_trait::async_trait]
pub trait Dispatcher: Send + Sync {
    async fn dispatch(&self, dest: Destination) -> Result<Link, DispatchError>;

    /// A1 子流直派（bd 5nzi5）：满足准入条件的 TCP 子流返回直连 Link（绕过
    /// adapter pipe + dispatch 泵 + 桥 4 腿），由会话泵/帧循环内联读写。`Ok(None)`
    /// 或 `Err` = 不支持/不满足 → 调用方回退 [`Self::dispatch`] 管道路径
    /// （fail-open，红线 5：静默落回，不产生新错误面）。默认不支持。
    async fn dispatch_direct(&self, _dest: Destination) -> Result<Option<Link>, DispatchError> {
        Ok(None)
    }

    /// Reverse-mux 带帧内 source/local 的 dispatch（txno④；Go server.go:166-174
    /// 覆写 ctx inbound 后 DispatchLink——Rust 无 ctx 对象，经本方法显式传参）。
    /// 默认丢弃元数据（普通 mux 服务端）；reverse bridge 侧适配器覆写透传。
    async fn dispatch_inbound(
        &self,
        dest: Destination,
        _source: Option<Destination>,
        _local: Option<Destination>,
    ) -> Result<Link, DispatchError> {
        self.dispatch(dest).await
    }
}

#[derive(thiserror::Error, Debug)]
pub enum DispatchError {
    #[error("no route to destination: {0}")]
    NoRoute(String),
    #[error("connection failed: {0}")]
    ConnectionFailed(String),
    #[error("dispatch timeout: {0}")]
    Timeout(String),
}

/// 将 `DispatchHandler`（消费 link）适配为 `Dispatcher`（返回 link）。
///
/// 实现：创建 pipe pair → 一端包装为 transport::Link 传给 DispatchHandler →
/// 另一端包装为 mux::Link 返回。
/// 对应 Go `mux.Server.Dispatch` 内部调用 `proxy.Dispatch` 的桥接逻辑。
pub struct DispatchHandlerAdapter {
    handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
    /// §3.5.6 ①类托管口（bd fsdbw）：每连接 dispatch 泵归本账本。
    ///
    /// 寿命 = 返回给调用方的 Link（link 关闭 ⇒ handler 侧 pipe EOF ⇒ 泵自终）；条目
    /// 由每次 spawn 前的收割出集，不随累计连接数增长。**无 close 面**（ADR-0004
    /// §2.2 Q1）：停止只靠最后一份强引用归零 ⇒ `FxScope` drop 连带 abort 在途
    /// （udf 语义），不作「Drop 保证中止」断言。
    scope: ComponentScope,
}

impl DispatchHandlerAdapter {
    pub fn new(handler: Arc<dyn xray_app_dispatcher::DispatchHandler>) -> Self {
        Self { handler, scope: ComponentScope::new("xray_frame::mux:dispatch") }
    }
}

#[async_trait::async_trait]
impl Dispatcher for DispatchHandlerAdapter {
    async fn dispatch_direct(&self, dest: Destination) -> Result<Option<Link>, DispatchError> {
        let Some(fut) = self.handler.dispatch_direct_raw(&dest, self.handler.tag()) else {
            return Ok(None);
        };
        // 内层 None = Block 预检/dial 失败等异步不满足 → Ok(None) 回退管道。
        Ok(fut.await.map(|l| {
            cadence::bump(&cadence::DIRECT_DISPATCH_HITS);
            Link { reader: l.reader, writer: l.writer }
        }))
    }

    async fn dispatch(&self, dest: Destination) -> Result<Link, DispatchError> {
        // 两个 pipe：pipe_a + pipe_b
        // DispatchHandler 写到 write_a → 我们从 read_a 读
        // 我们写到 write_b → DispatchHandler 从 read_b 读
        let (read_a, write_a) = xray_buf::pipe::new();
        let (read_b, write_b) = xray_buf::pipe::new();

        // DispatchHandler 接收 transport::Link
        let dispatch_link = xray_transport::link::Link::new(Box::new(read_b), Box::new(write_a));
        // 返回 mux::Link
        let return_link = Link { reader: Box::new(read_a), writer: Box::new(write_b) };

        let handler = Arc::clone(&self.handler);
        let dest_clone = dest.clone();
        // §3.5.6 ①类托管（bd fsdbw）：闸关（本账本无 close 调用 ⇒ 不可达）时
        // fail-visible 留痕，返回的 Link 随即 EOF。
        if self
            .scope
            .spawn(async move {
                handler.dispatch(&dest_clone, dispatch_link).await;
            })
            .is_err()
        {
            warn!("mux dispatch pump rejected: dispatch scope closed");
        }

        Ok(return_link)
    }
}

pub struct Server {
    dispatcher: Arc<dyn Dispatcher>,
}

impl Server {
    pub fn new(dispatcher: Arc<dyn Dispatcher>) -> Self {
        Self { dispatcher }
    }

    pub async fn dispatch(&self, dest: &Destination) -> Result<Link, DispatchError> {
        if !Self::is_mux_destination(dest) {
            return self.dispatcher.dispatch(dest.clone()).await;
        }
        Err(DispatchError::NoRoute("mux server not fully initialized".to_string()))
    }

    pub fn is_mux_destination(dest: &Destination) -> bool {
        match dest.address() {
            xray_common::net::address::Address::Domain(domain) => domain == MUX_COOL_ADDRESS,
            _ => false,
        }
    }
}

/// 新建本 worker 私有的 XUDP 表（含 60s 过期清理任务）。
///
/// XUDP 表按 owner 隔离（GH #139/#710）：GlobalID 只由入站 UDP 源推导，进程级
/// 单表会让两个 owner 的同名 GlobalID 互相认领/重绑对方的上游。需要同一 owner
/// 下多条 carrier 共享 cone-NAT 映射时，由 owner 建一份 [`XUDPManager`] 并经
/// [`ServerWorker::with_xudp_manager`] 注入。
fn new_worker_xudp_manager() -> Arc<XUDPManager> {
    let mut manager = XUDPManager::new();
    manager.start_cleanup();
    Arc::new(manager)
}

/// bd 06cln 同会话连续 DATA Keep 帧聚批上限。对齐客户端 `write_keep_batch`
/// （≤4 帧/批）的对称粒度：批满即落盘，积压不无界增长。
const KEEP_BATCH_MAX_FRAMES: usize = 4;

/// 递延 dispatch 的 Keep 帧批（bd 06cln）：同会话连续 DATA Keep 帧的载荷先
/// 并批，批终结时一次写 session.output——把「每帧一次 pipe 写」收敛为「每批
/// 一次」，消灭 bridge up 泵在帧对之间抢先拉走单块的跨线程 pipe 拆帧竞争
/// （回程 carrier 写回合 f1 的上游成因）。
struct PendingKeepBatch {
    /// 首帧 meta（Clone）。批内各帧的 session_id/target 已验证与首帧一致，
    /// flush 直接复用 [`ServerWorker::handle_status_keep`] 的既有语义（流量
    /// 统计、逐 buffer set_udp、未知会话回 End、写失败关会话）。
    meta: FrameMetadata,
    data: MultiBuffer,
    frames: usize,
}

pub struct ServerWorker {
    dispatcher: Arc<dyn Dispatcher>,
    session_manager: Arc<SessionManager>,
    xudp_manager: Arc<XUDPManager>,
    closed: Arc<AtomicBool>,
    done_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
    /// Reverse-mux：解析 New 帧的 source/local（Go `handleStatusNew` 的
    /// `IsReverseMuxFromContext` 分支）。
    read_source_and_local: bool,
    /// 允许的网络类型（Go `session.AllowedNetworkFromContext` 消费，
    /// common/mux/server.go:189-192）：Some(net) 时 New 帧目标网络不匹配 →
    /// 错误 → run 退出拆整条 carrier。
    allowed_network: Option<xray_common::net::network::Network>,
    /// §3.5.6 ①类托管口（bd fsdbw）：本 carrier 的监控 tick 任务账本（寿命 =
    /// 会话）。**无 close 面**（ADR-0004 §2.2 Q1）：`close()` 经 done 广播让 tick
    /// 自退出；最后一份强引用归零时 `FxScope` drop 连带 abort 在途（udf 语义）。
    scope: ComponentScope,
    /// carrier 写端的控制/数据车道闸门（GH #140）：控制帧越过数据洪峰优先落盘。
    lanes: Arc<LaneGate>,
    /// bd 06cln 聚批槽。仅帧循环任务访问；锁只为 `&self` 借用，临界区纯内存
    /// （merge/replace/take），落盘在锁外走 [`Self::handle_status_keep`] 的
    /// 既有锁纪律。
    pending_keep: parking_lot::Mutex<Option<PendingKeepBatch>>,
}

impl ServerWorker {
    pub fn new(dispatcher: Arc<dyn Dispatcher>) -> Self {
        let (done_tx, done_rx) = watch::channel(false);
        // 缺省 = 本 worker 私有 XUDP 表：两条独立 carrier 的同名 GlobalID 互不
        // 串表（GH #139/#710）。同 owner 共享 cone-NAT 映射走
        // [`Self::with_xudp_manager`] 显式注入。
        Self {
            dispatcher,
            session_manager: Arc::new(SessionManager::new()),
            xudp_manager: new_worker_xudp_manager(),
            closed: Arc::new(AtomicBool::new(false)),
            done_tx,
            done_rx,
            read_source_and_local: false,
            allowed_network: None,
            scope: ComponentScope::new("xray_frame::mux:carrier"),
            lanes: Arc::new(LaneGate::default()),
            pending_keep: parking_lot::Mutex::new(None),
        }
    }

    /// 注入 XUDP 管理器（缺省为本 worker 私有表）。
    ///
    /// 同一 owner 下的多条 carrier 共享同一份管理器即可复用 60s Expiring 窗口中
    /// 的上游（cone NAT）；不同 owner 用不同管理器 = GlobalID 命名空间隔离。
    #[must_use]
    pub fn with_xudp_manager(mut self, manager: Arc<XUDPManager>) -> Self {
        self.xudp_manager = manager;
        self
    }

    /// 本 worker 使用的 XUDP 管理器（生产装配按 Instance 注入的同一份）。
    #[must_use]
    pub fn xudp_manager(&self) -> &Arc<XUDPManager> {
        &self.xudp_manager
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        // GH #140：带外中止 carrier writer（不抢 writer 槽锁），在途写被取消、
        // 排队回执失败；monitor done 分支随后 join 任务并释放槽内 writer。
        self.lanes.abort_now();
        let _ = self.done_tx.send(true);
    }

    /// 启用 Reverse-mux New 帧的 source/local 解析（reverse BridgeWorker 用）。
    #[must_use]
    pub fn with_read_source_and_local(mut self) -> Self {
        self.read_source_and_local = true;
        self
    }

    /// 设置允许的网络类型（Go `ContextWithAllowedNetwork` + server 消费）。
    #[must_use]
    pub fn with_allowed_network(mut self, network: xray_common::net::network::Network) -> Self {
        self.allowed_network = Some(network);
        self
    }

    #[must_use]
    pub fn session_manager(&self) -> &Arc<SessionManager> {
        &self.session_manager
    }

    pub async fn active_connections(&self) -> u32 {
        self.session_manager.size().await as u32
    }

    pub fn done_rx(&self) -> watch::Receiver<bool> {
        self.done_rx.clone()
    }

    /// 启动 Go `ServerWorker.monitor`（server.go:122-140）等价任务。
    ///
    /// Go 双端从不发送 KeepAlive 帧；monitor 每 60s 快照 size/count，tick 时
    /// 「当前无会话 && 快照 size==0 && count 未变」→ 关闭整条 carrier
    /// （done → 清理会话 + 丢弃 carrier 写端，Go :129-133）。任务住本 worker 的
    /// [`ComponentScope`]（§3.5.6 ①类，bd fsdbw），返回托管句柄供调用方 abort。
    pub fn spawn_monitor(
        &self,
        link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
    ) -> Spawned<()> {
        let session_manager = Arc::clone(&self.session_manager);
        let lanes = Arc::clone(&self.lanes);
        let done_rx = self.done_rx.clone();
        let done_tx = self.done_tx.clone();
        let closed = Arc::clone(&self.closed);
        self.scope
            .spawn(async move {
            // Go time.Ticker 首 tick 在 60s 后；interval_at 对齐
            // W4 面 3 残余登记：`interval_at` 首参是 **tokio Instant 类型位**（非
            // "取时点"语义）——`BudgetDeadline` 不暴露 tokio Instant（`BudgetInstant`
            // 私有），且 select 臂 ticker 改写成 deadline+pending 链会改变 missed-tick
            //（Burst 补发）与 done 响应语义 = 非机械替换，方案面 3 风险节明令禁止 →
            // 保留原形态。D8 起 L3 闸已禁 `tokio::time::Instant::now` → 由本项 allow
            // 登记（本任务已迁托管口，本条只登记 tokio Instant 取时）。
            #[allow(
                clippy::disallowed_methods,
                reason = "mux carrier monitor 首 tick 需 tokio Instant 类型位（BudgetDeadline 不外露 tokio Instant，改 deadline+pending 链会改 missed-tick 与 done 响应语义）；D8 L3 闸登记项，与 spawn 无关"
            )]
            let mut ticker = tokio::time::interval_at(
                tokio::time::Instant::now() + SERVER_MONITOR_INTERVAL,
                SERVER_MONITOR_INTERVAL,
            );
            // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                // tick 前快照（Go :126-127，容忍 tick 间隙分配-释放竞态）
                let check_size = session_manager.size().await;
                let check_count = session_manager.count();
                tokio::select! {
                    _ = crate::client::wait_done(done_rx.clone()) => {
                        session_manager.close().await;
                        // GH #140 残余 4：停机链先关准入再排空（ADR-0004 close_gate
                        // → drain 三档）；排空限时 join 唯一 writer 任务（join 结果
                        // 随报告落日志），超时升级取消档，不与其槽锁竞争；随后丢弃
                        // 残余 writer。
                        lanes.close_and_drain(crate::lanes::CARRIER_DRAIN_TIMEOUT).await;
                        let _ = link_writer.lock().await.take();
                        return;
                    }
                    _ = ticker.tick() => {
                        if session_manager
                            .close_if_no_session_and_idle(check_size, check_count)
                            .await
                        {
                            // Go done.Close()：置 closed + 广播 done（等价
                            // ServerWorker::close；is_closed 观察原子标志）
                            closed.store(true, Ordering::Relaxed);
                            let _ = done_tx.send(true);
                        }
                    }
                }
            }
            })
            .expect("mux carrier scope is never closed")
    }

    /// Handle normal New frame (non-XUDP).
    pub async fn handle_normal_new(
        &self,
        meta: &FrameMetadata,
        data: MultiBuffer,
        link_writer: &Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
    ) -> Result<(), ServerError> {
        let target = meta
            .target()
            .cloned()
            .ok_or_else(|| ServerError::InvalidFrame("new session without target".to_string()))?;
        // txno④：Reverse-mux New 帧的 source/local 经 dispatch_inbound 抵达
        // dispatcher ctx（Go server.go:166-174 覆写 ctx inbound 等价）；普通
        // mux（未启用 read_source_and_local 或帧无元数据）走原路径。
        let link = if self.read_source_and_local && meta.source().is_some() {
            // txno④：reverse-mux 子流不直派（BridgeWorker 侧适配器未实现直派口，
            // 默认 Ok(None) 即回退管道，保持 reverse 语义零变化）。
            self.dispatcher
                .dispatch_inbound(target.clone(), meta.source().cloned(), meta.local().cloned())
                .await
        } else {
            // A1 直派先行（bd 5nzi5）：命中 = 直连 Link 绕过 pipe+桥；未命中/
            // 失败一律回退既有管道路径，语义零变化（红线 5 fail-open）。
            match self.dispatcher.dispatch_direct(target.clone()).await {
                Ok(Some(link)) => Ok(link),
                _ => self.dispatcher.dispatch(target.clone()).await,
            }
        }
        .map_err(|e| ServerError::DispatchFailed(format!("dispatch to {}: {}", target, e)))?;
        // bd t0ls1：mux data 段对所有 UDP 会话都是裸载荷（client 侧
        // `dispatch_with_source` 对 UDP 无条件裹/剥帧），内部 dispatch link 契约
        // 却是 XUDP 帧（freedom/dns/hysteria/tuic/ss/wg 按帧解析）。无 GlobalID
        // 的 UDP 会话（cone 关 / 无入站源）也必须在边界转换，否则裸报文被下游
        // 当帧解析失败静默丢包 → 上行通了没有回程。内部目标（reverse 控制流）
        // 保持裸载荷，见 [`crate::client::xudp_boundary_link`]。
        let link = crate::client::xudp_boundary_link(link, &target);
        let tt = if target.network() == Network::UDP {
            TransferType::Packet
        } else {
            TransferType::Stream
        };
        let session = Session::new(meta.session_id(), tt);
        session
            .set_input(BufferedReader::new(link.reader))
            .await
            .ok()
            .expect("fresh session is never closed");
        // 会话 output 直写（Go server.go:271-277 直接使用 link.Writer，无缓
        // 冲包装）：New 内联数据即时送达 + reverse-mux Keep 即时透传。池化帧
        // payload Buffer（cap 8KB、len 常小）走 BufferedWriter 缓冲分支会滞
        // 留到 close 才落盘。
        let mut output = BufferedWriter::new(link.writer);
        output
            .set_buffered(false)
            .await
            .map_err(|e| ServerError::DispatchFailed(format!("disable output buffering: {e}")))?;
        // 写入 New frame 的 data 到 session.output（在 spawn 反向 task 前同步完成，
        // 对齐 Go handleStatusNew 中 `buf.Copy(rr, s.output)` 的语义）
        if !data.is_empty() {
            if let Err(e) = output.write_multi_buffer_impl(data).await {
                // Go server.go handleStatusNew：上游写失败走 `buf.IsWriteError` ⇒
                // 只关该会话；目标拒收首包不是 carrier/protocol 错误，不得拆整
                // 条 carrier（GH #66）。会话尚未入册，关掉新建 link 即回收。
                session.record_failure(SessionFailure::DestinationWrite(e.to_string()));
                output.shutdown();
                session.close().await;
                if !xray_buf::io::is_write_error(&e) {
                    return Err(ServerError::DispatchFailed(format!("initial data: {e}")));
                }
                warn!(
                    session = meta.session_id(),
                    error = %e,
                    "initial data write failed, closing session"
                );
                return Ok(());
            }
            // flush_pending 而非 flush：New data 可能是子流唯一上行（如 socks
            // CONNECT 单发场景），直派/聚合写端（AggStream）的积压只有
            // flush_pending 链才推净——flush() 只排 BufferedWriter 自身缓冲
            // （set_buffered(false) 下恒空），内层聚合积压滞留 = 首包黑洞
            // （bd 5nzi5：与 handle_status_keep 的 lqvkk flush 链同款纪律）。
            let flush_r = output.flush_pending().await;
            flush_r.ok();
        }
        session.set_output(output).await.ok().expect("fresh session is never closed");
        let session = match self.session_manager.add(session).await {
            Ok(session) => session,
            Err(session) => {
                // Go `s.Close(false)`：注册失败回收该会话的 I/O 再报 carrier 级错误。
                session.close().await;
                return Err(ServerError::SessionAddFailed(meta.session_id()));
            },
        };
        let pump_done = Self::register_output_pump(&session).await;
        Self::spawn_session_output(
            &session,
            link_writer.clone(),
            Arc::clone(&self.lanes),
            pump_done,
        )
        .await;
        Ok(())
    }

    /// Handle XUDP New frame.
    ///
    /// `data` 为 New 帧内联数据——Go `handleStatusNew`（server.go:196-240）先经
    /// `NewPacketReader` 读出，dispatch 后 `link.Writer.WriteMultiBuffer(mb)` 转发，
    /// **不得丢弃**（bd 6z8 回归）。
    ///
    /// 会话装配对齐 Go server.go:247-260：`x.Mux` 即加入 sessionManager 的那个
    /// 会话——input=link.Reader（真实上游 I/O）、output=link.Writer（Keep 帧
    /// 下行转发目标），`handle()` 泵任务读真 I/O 回写 carrier。旧实现的孤儿
    /// ms 使泵任务读空 input 立即退出，上游数据永远回不来。
    pub async fn handle_xudp_new(
        &self,
        meta: &FrameMetadata,
        mut data: MultiBuffer,
        link_writer: &Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
        global_id: [u8; 8],
    ) -> Result<(), ServerError> {
        let target = meta
            .target()
            .cloned()
            .ok_or_else(|| ServerError::InvalidFrame("XUDP session without target".to_string()))?;
        let xmgr = &self.xudp_manager;
        // GH #710：owner 关闭后封口新认领（Instance close 序列第一步）。
        if xmgr.is_closed() {
            return Err(ServerError::SessionAddFailed(meta.session_id()));
        }
        // GH #56：查表 + `Initializing` 迁移在注册表单写锁内原子完成（对齐 Go
        // `common/mux/server.go:203-218` 持 `XUDPManager` 全局锁）。认领不到 =
        // 其他 carrier 正在初始化同一 GlobalID——与 Go 冲突分支逐字同源：**有意
        // 丢弃本帧内联数据并回 Ok**（返回 Err 会整条 mux 连接断，客户端永远
        // 收不到 End 帧）。本帧 `data` 随作用域 drop 回缓冲池，无泄漏。
        let Some(mut claim) = xmgr.claim(&global_id).await else {
            warn!("XUDP conflict {:?}", global_id);
            return Ok(());
        };
        if claim.previous_status() == Some(XudpStatus::Active) {
            // zv9l：hit Active → 对齐 Go server.go:216-260——旧会话 detach 后以
            // 新 sessionID 重绑旧上游 I/O 注册并重泵。认领已把条目标成
            // Initializing，故并发的同 GlobalID New 走冲突分支而不是也来抢。
            // upgrade 失败 = 旧 session 已 Close/Expiring → 重建。
            if let Some(old_session) = claim.xudp().mux().and_then(|w| w.upgrade()) {
                // Go retry（xudp.go accept）的放弃路径 data 未消费、可整份重试；
                // owned Writer 下唯一例外 = 首包已 move 进旧上游写而失败——无法
                // 回收，归还语义见 xudp_hit_rebind。
                let (rebound, data_back) =
                    self.xudp_hit_rebind(&old_session, &mut claim, meta, data, link_writer).await;
                data = data_back;
                if rebound {
                    // Go server.go:227 `errors.LogInfoInner(ctx, err, "XUDP hit ",
                    // meta.GlobalID)`——cone 复用可观测点（同源第二条 mux
                    // session 同 GlobalID 命中即打点，供互通探针断言）。
                    info!("XUDP hit {:?}", global_id);
                    return Ok(());
                }
            }
            // 旧 mux 已不可用或重绑失败 → 落回重建路径（认领仍归本 caller）
        }
        // miss / Expiring / hit-but-mux-stale：认领条目已是 Initializing，直接重建。
        // 后续任一失败出口都由 claim 的 Drop 回滚条目（GH #60），不会留下
        // 卡死的 Initializing。
        let link = self
            .dispatcher
            .dispatch(target.clone())
            .await
            .map_err(|e| ServerError::DispatchFailed(format!("XUDP dispatch: {}", e)))?;
        // bd t0ls1：内部 dispatch link 跑 XUDP 帧、mux data 段跑裸载荷。XUDP
        // 会话在边界上转换——否则被派发 outbound（freedom 等按帧解析）拿到裸
        // 报文解帧失败静默丢包（Go 客户端 cone 模式默认走 mux → 上游 0 字节）。
        // 内部目标（reverse 控制流）保持裸载荷，见 [`crate::client::xudp_boundary_link`]。
        let link = crate::client::xudp_boundary_link(link, &target);
        // XUDP 恒为 Packet：直写（禁缓冲），New 帧内联 data 转发到 dispatch 目标
        // ponytail: miss 路径建新上游；hit 路径复用旧上游（zv9l 已对齐 Go
        // server.go:216-260），两条路径在此汇合收尾。
        let mut output = BufferedWriter::new(link.writer);
        output
            .set_buffered(false)
            .await
            .map_err(|e| ServerError::DispatchFailed(format!("disable output buffering: {e}")))?;
        if !data.is_empty() {
            if let Err(e) = output.write_multi_buffer_impl(data).await {
                // GH #67：目标拒收 XUDP 首包是会话级失败——Go XUDP 分支
                // `link.Writer.WriteMultiBuffer` 不向 carrier 帧处理传播错误。
                // 关掉刚建的 dispatch link 并中断读端，claim 的 Drop 回滚
                // Initializing 条目，carrier 继续服务其它会话（与 GH #66 的
                // normal New 分级一致；只有非写错误才升为 carrier 级错误）。
                output.shutdown();
                link.reader.interrupt();
                if !xray_buf::io::is_write_error(&e) {
                    return Err(ServerError::DispatchFailed(format!("XUDP initial data: {e}")));
                }
                warn!(
                    session = meta.session_id(),
                    error = %e,
                    "XUDP initial data write failed, closing session"
                );
                return Ok(());
            }
        }
        let session = Session::new(meta.session_id(), TransferType::Packet);
        session
            .set_input(BufferedReader::new(link.reader))
            .await
            .ok()
            .expect("fresh session is never closed");
        session.set_output(output).await.ok().expect("fresh session is never closed");
        // 事务前半：只预留（Provisional），装配完成前对 Keep/End 不可见（GH #139）。
        let session = match self.session_manager.reserve(session).await {
            Ok(session) => session,
            Err(session) => {
                // Go `x.Mux.Close(false)`：注册失败回收新建会话的 I/O（claim
                // Drop 仍负责回滚 Initializing 条目，GH #60）。
                session.close().await;
                return Err(ServerError::SessionAddFailed(meta.session_id()));
            },
        };
        let mut xudp = claim.xudp().clone();
        xudp.set_mux(&session);
        xudp.status = XudpStatus::Active;
        session.set_xudp(xudp.clone(), Arc::clone(xmgr)).await;
        if session.is_closed() {
            // 预留与发布之间会话已被关（SessionManager::Close 竞态）：不能把
            // 条目标成 Active，claim Drop 回滚，后续 New 可重试（GH #60）。
            return Err(ServerError::SessionAddFailed(meta.session_id()));
        }
        // 静默点先于 Active 发布登记（GH #119）：重绑方一旦能看到本会话，就必须
        // 能等到本泵退出。
        let pump_done = Self::register_output_pump(&session).await;
        // Provisional → Ready：此后 Keep/End 才可路由到本会话（GH #139）。
        if !self.session_manager.publish_ready(&session).await {
            // 管理器已关：关闭会话撤销预留并回收上游 I/O；claim Drop 回滚条目。
            session.close().await;
            Self::interrupt_session_io(&session).await;
            return Err(ServerError::SessionAddFailed(meta.session_id()));
        }
        // 注册表条目与会话内快照都取 Active+mux：close 时 Active→Expiring 发布
        // 回注册表，后续同 GlobalID New 可命中复用。
        claim.commit(xudp);
        Self::spawn_session_output(
            &session,
            link_writer.clone(),
            Arc::clone(&self.lanes),
            pump_done,
        )
        .await;
        Ok(())
    }

    /// GH #59：放弃一条已 detach 的 XUDP 上游时回收其 I/O。
    ///
    /// [`Session::close`] 对 XUDP 会话**刻意保留** input/output（好让成功重绑
    /// 转移复用），所以中途放弃重绑时必须显式中断，否则旧上游 reader/writer
    /// 在会话被摘除后失去清理者——随后的重建失败会 `unregister()` 掉 GlobalID，
    /// 周期 Expiring 清理再也找不到它。
    async fn interrupt_session_io(session: &Session) {
        if let Some(reader) = &mut *session.input().await {
            reader.interrupt();
        }
        if let Some(writer) = { session.output().await.take() } {
            writer.shutdown();
            *session.output().await = Some(writer);
        }
    }

    /// XUDP hit 复用路径（bd zv9l，对齐 Go server.go:216-260）。
    ///
    /// 旧会话 detach → 首包写旧上游 output → 旧 input/output 转移到新
    /// sessionID 装配注册（manager.add + set_xudp + claim.commit）并重泵。
    /// 返回 `(false, data)` = 旧链路不可复用（I/O 已空 / manager 已关），
    /// `data` 原样归还供落回 miss 重建路径复用（Go retry 的"accept 失败不消费
    /// data、整份重试"语义，xudp.go:99）；`(true, _)` = 重绑成功，首包已交付
    /// 旧上游。每条放弃路径都先回收已 detach 的旧 I/O（GH #59），成功路径不做
    /// 任何清理。**唯一例外**：首包已 move 进旧上游写而写失败——owned Writer
    /// trait 下无法回收，归还空 MultiBuffer（首包不随重建重发，与 miss 分支
    /// 写失败的 data 丢弃语义一致；bd x3eub 权衡，Go 侧为未消费可重试）。
    async fn xudp_hit_rebind(
        &self,
        old_session: &Arc<Session>,
        claim: &mut XudpClaim,
        meta: &FrameMetadata,
        data: MultiBuffer,
        link_writer: &Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
    ) -> (bool, MultiBuffer) {
        // Go :216 x.Mux.Close(false)：detach 旧会话——旧 ID 从 manager 摘除、
        // 旧泵任务退出（对客户端发旧 ID End 帧，Go handle 收尾同型）
        old_session.close().await;
        // GH #119：done 只是停信号，泵可能已读到载荷/正在写 carrier。必须等它
        // 真正退出再交接 I/O——否则旧 ID 的 Keep/End 会在新 ID 注册后才落地。
        old_session.wait_output_pump_done().await;
        // Go :217-226 首包写旧上游 output（cone NAT 下同源多目标共享上游通道）。
        // 写失败 / output 已空 ⇒ 放弃旧上游，先 interrupt 再落回重建。
        // bd x3eub C1：直收 MultiBuffer piece 零拷贝写（原 `data.to_vec()` 的
        // 全量 memcpy 已消灭）；逐 buffer set_udp 对齐 #123 逐包目标。
        let mut data = data;
        if !data.is_empty() {
            let (failed, data_left) = {
                let mut guard = old_session.output().await;
                match guard.as_mut() {
                    // output 已空：data 未消费，原样归还
                    None => (true, data),
                    Some(writer) => {
                        // hit 复用不得沿用旧会话目标（#123）：New 帧的首包必须按
                        // 本帧 meta 目标裹帧，否则 cone-NAT 多目标会被改道。
                        if let Some(target) = meta.target() {
                            let t = Some(target.to_udp_target());
                            for b in data.iter_mut() {
                                b.set_udp(t.clone());
                            }
                        }
                        // 写失败时 piece 已随 owned 写消费、无法回收 ⇒ 归还空
                        // （语义权衡见函数 doc）。
                        (writer.write_multi_buffer_impl(data).await.is_err(), MultiBuffer::new())
                    },
                }
            };
            if failed {
                Self::interrupt_session_io(old_session).await;
                return (false, data_left);
            }
        }
        // Go :247-254 重绑：旧 input/output 转移到新 sessionID
        let input = old_session.input().await.take();
        let output = old_session.output().await.take();
        let (input, output) = match (input, output) {
            (Some(input), Some(output)) => (input, output),
            // 半边已被取走：中断剩下的一半，别让已 detach 的 I/O 漏掉（GH #59）。
            (mut input, mut output) => {
                if let Some(reader) = input.as_mut() {
                    reader.interrupt();
                }
                if let Some(writer) = output.as_mut() {
                    writer.shutdown();
                }
                return (false, MultiBuffer::new());
            },
        };
        let session = Session::new(meta.session_id(), TransferType::Packet);
        session.set_input(input).await.ok().expect("fresh session is never closed");
        session.set_output(output).await.ok().expect("fresh session is never closed");
        // 事务前半：只预留（Provisional），装配完成前对 Keep/End 不可见（GH #139）。
        let session = match self.session_manager.reserve(session).await {
            Ok(session) => session,
            Err(session) => {
                // manager 已关：注册失败会把会话原样交还，回收其转移过来的 I/O。
                session.close().await;
                return (false, MultiBuffer::new());
            },
        };
        let mut xudp = claim.xudp().clone();
        xudp.set_mux(&session);
        xudp.status = XudpStatus::Active;
        session.set_xudp(xudp.clone(), Arc::clone(&self.xudp_manager)).await;
        if session.is_closed() {
            Self::interrupt_session_io(&session).await;
            return (false, MultiBuffer::new());
        }
        // 静默点先于 Active 发布登记（GH #119）：后续重绑方看到本会话时必须能等到本泵。
        let pump_done = Self::register_output_pump(&session).await;
        // Provisional → Ready：此后 Keep/End 才可路由到本会话（GH #139）。
        if !self.session_manager.publish_ready(&session).await {
            session.close().await;
            Self::interrupt_session_io(&session).await;
            return (false, MultiBuffer::new());
        }
        claim.commit(xudp);
        Self::spawn_session_output(
            &session,
            link_writer.clone(),
            Arc::clone(&self.lanes),
            pump_done,
        )
        .await;
        (true, MultiBuffer::new())
    }

    /// 创建会话输出泵静默点（GH #119）。必须在会话可被重绑方发现（`claim.commit`
    /// / 注册）**之前**调用，否则重绑可能在本泵启动前就漏等。
    async fn register_output_pump(session: &Arc<Session>) -> tokio::sync::oneshot::Sender<()> {
        let (pump_done_tx, pump_done_rx) = tokio::sync::oneshot::channel();
        session.set_output_pump_done(pump_done_rx).await;
        pump_done_tx
    }

    /// 启动会话输出泵；`pump_done` 由 [`Self::register_output_pump`] 产出，任务
    /// 结束（含 panic）即 Drop，唤醒 [`Session::wait_output_pump_done`]。
    ///
    /// 重绑据此确定旧泵不会再写 carrier（Go `Session.Close` 的 ReturnAnError +
    /// Gosched + Recover 的确定性替代）。
    async fn spawn_session_output(
        session: &Arc<Session>,
        link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
        lanes: Arc<LaneGate>,
        pump_done: tokio::sync::oneshot::Sender<()>,
    ) {
        let os = Arc::clone(session);
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：数据面会话输出泵（每连接）；数据面泵：寿命 = 该 mux 会话（会话终结即自终），坑约束⑫ 数据面零改动红线，不迁托管口"
        )]
        tokio::spawn(async move {
            let _pump_done = pump_done;
            Self::handle_session_output(os, link_writer, lanes).await;
        });
    }

    /// Handle session output (upstream data back to mux).
    ///
    /// 多 session 经 [`SharedWriter`] 共写 carrier 写端（旧实现 `take()`
    /// 独占写端，第二个 session 会拿到 None 直接关闭，无法多路复用）。
    async fn handle_session_output(
        session: Arc<Session>,
        link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
        lanes: Arc<LaneGate>,
    ) {
        let mut rw = MuxWriter::new_response_writer(
            session.id(),
            Box::new(crate::writer::SharedWriter::new(Arc::clone(&link_writer), lanes)),
            session.transfer_type(),
        )
        // GH #140 残余 3：注册身份随帧进调度键（wire id + token）。
        .with_registration(session.registration_token());
        let done = session.done_receiver();
        loop {
            // huk7：guard 作用域收窄到读分支（仿 client.rs fetch_input first 块）
            // ——read 返回后先 drop input 锁再写 carrier。否则 carrier 停滞时
            // write 永久 pending 持锁，Session::close 拿不到 input 锁做 interrupt，
            // monitor→close 关停链挂死、link_writer 不释放、泵泄漏。读分支本身
            // 的 select done 防线保持：持锁阻塞读期间必须可被 done 打断。
            let read = {
                let mut input = session.input().await;
                let Some(reader) = input.as_mut() else { break };
                tokio::select! {
                    r = reader.read_multi_buffer() => Some(r),
                    _ = crate::client::wait_done(done.clone()) => None,
                }
            };
            let mb = match read {
                Some(Ok(mb)) => mb,
                Some(Err(e)) => {
                    // 关闭/打断触发的 Interrupted 是预期收尾，不算终结失败
                    //（GH #140：End 写失败必须能被保留为主因）。
                    if !session.is_closed()
                        && !matches!(e, xray_buf::io::Error::Eof | xray_buf::io::Error::Interrupted)
                    {
                        session.record_failure(SessionFailure::Read(e.to_string()));
                    }
                    rw.set_error();
                    break;
                },
                None => break,
            };
            if mb.is_empty() {
                break;
            }
            let byte_count = mb.len() as u64;
            session.add_downlink_bytes(byte_count);
            cadence::pump_pull(mb.len());
            if let Err(e) = rw.write(mb).await {
                session.record_failure(SessionFailure::CarrierWrite(e.to_string()));
                rw.set_error();
                break;
            }
        }
        if let Err(e) = rw.close().await {
            session.record_failure(SessionFailure::EndWrite(e.to_string()));
        }
        session.close().await;
    }

    /// 处理主连接的下一帧（frame dispatcher 主循环单步）。
    ///
    /// 从 `reader` 读取一个完整的 Mux 帧（metadata + optional data），
    /// 按 session_status 分发到对应 handler。
    /// 返回 `Ok(true)` 表示成功处理可继续，`Ok(false)` 表示干净 EOF。
    ///
    /// 对应 Go 版本 `ServerWorker.handleFrame`，单次调用不 spawn 长任务，
    /// 适合测试与可控制并发的场景。
    ///
    /// bd 06cln：非 `Ok(true)` 的退出路径（EOF/错误/done 中断）不允许聚批
    /// 悬挂——已从 carrier 完整读出的载荷必须尽力落盘，再原样返回内层结果。
    pub async fn process_frame(
        &self,
        reader: &mut BufferedReader,
        link_writer: &Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
    ) -> Result<bool, ServerError> {
        let step = self.process_frame_inner(reader, link_writer).await;
        if !matches!(step, Ok(true)) {
            self.flush_pending_keep(link_writer).await;
        }
        step
    }

    async fn process_frame_inner(
        &self,
        reader: &mut BufferedReader,
        link_writer: &Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
    ) -> Result<bool, ServerError> {
        // 1. 读 2B length（EOF 返 Ok(false) 表示干净关闭）。select done：
        // monitor 空闲关闭 carrier 后读循环立即退出（Go run() 帧间检查
        // done 的等价），不挂在底层 I/O 上
        let mut len_buf = [0u8; 2];
        let first_read = tokio::select! {
            _ = crate::client::wait_done(self.done_rx.clone()) => return Ok(false),
            r = Self::read_exact_slice(reader, &mut len_buf) => r,
        };
        match first_read {
            Ok(()) => {},
            // 干净关闭 = 一个前缀字节都没读到的 EOF（offset 0）。已读到部分
            // 2B length 前缀 = 截断帧，如实上报（GH #120），不得伪装成正常收尾。
            Err(ServerError::Eof { offset: 0, .. }) => return Ok(false),
            Err(e) => return Err(e),
        }
        let meta_len = u16::from_be_bytes(len_buf) as usize;
        if meta_len > MAX_METADATA_LEN {
            return Err(ServerError::InvalidFrame(format!("meta_len too large: {}", meta_len)));
        }
        // 2+3. length 前缀 + meta 单板顺序读入后原地解析（Go frame.go:126 池化
        // board；read_from_bytes 需 length 前缀，board.bytes() 天然满足，免
        // concat Vec 与逐段 alloc）
        let mut board = Buffer::new();
        board.write_from(&len_buf);
        // 2b. metadata body 也可被 done 打断（Go `Interrupt(w.link.Reader)` 等价，
        // GH #57）：对端只送出 length 前缀就停住时，close 后读方不得滞留在此。
        tokio::select! {
            _ = crate::client::wait_done(self.done_rx.clone()) => return Ok(false),
            r = Self::read_exact_into(reader, &mut board, meta_len) => r?,
        }
        let parse = if self.read_source_and_local {
            FrameMetadata::read_from_bytes_with_source(board.bytes())
        } else {
            FrameMetadata::read_from_bytes(board.bytes())
        };
        let (meta, _) =
            parse.map_err(|e| ServerError::InvalidFrame(format!("parse meta: {:?}", e)))?;
        // 4. 如有 data，payload 直读为 MultiBuffer piece（bd x3eub C1：经
        // read_at_most 零拷贝切片/底层 piece 直传，免逐 buffer 回拷进单 Buffer
        // 的每字节 memcpy；下游 write_multi_buffer 直收，免 from_buffer 包装）
        let data = if meta.has_data() {
            let mut size_buf = [0u8; 2];
            // 4a. data-length 前缀同样可被 done 打断（GH #57）。
            tokio::select! {
                _ = crate::client::wait_done(self.done_rx.clone()) => return Ok(false),
                r = Self::read_exact_slice(reader, &mut size_buf) => r?,
            }
            let size = u16::from_be_bytes(size_buf) as usize;
            // 4b. payload body 同样可被 done 打断（GH #57）。
            let data = tokio::select! {
                _ = crate::client::wait_done(self.done_rx.clone()) => return Ok(false),
                r = Self::read_exact_multi(reader, size) => r?,
            };
            data
        } else {
            MultiBuffer::new()
        };
        cadence::frame_read(data.len());
        // 5. bd 06cln 同会话连续 DATA Keep 帧聚批。批的生命周期锚定 reader
        // 缓冲：建立要求缓冲有在途字节（下一帧字节已被对端发出，递延只是
        // 等它在途余量，不新增等待窗）；终结于批满/缓冲触空/异帧/EOF——
        // 批永不跨「无在途数据」点存活，单帧路径与逐帧 dispatch 逐字节等价。
        let status = meta.session_status();
        if status == SessionStatus::Keep {
            // 一次锁取走批所有权再判定：可并路径消费载荷后归槽或落盘，其余
            // 路径（异会话/异目标/控制帧）先落旧批再常规分发——载荷要么进批
            // 要么进 dispatch，不存在静默丢弃面。同会话且目标一致才并入：
            // XUDP 逐包目标（#123）按帧进 set_udp，异目标帧合并会被首帧
            // target 覆盖，必须各走各批。
            let pending = self.pending_keep.lock().take();
            match pending {
                Some(mut batch)
                    if meta.has_data()
                        && meta.session_id() == batch.meta.session_id()
                        && meta.target() == batch.meta.target() =>
                {
                    batch.data.merge(data);
                    batch.frames += 1;
                    if batch.frames >= KEEP_BATCH_MAX_FRAMES || reader.buffered_len() == 0 {
                        self.write_keep_batch(batch, link_writer).await;
                    } else {
                        *self.pending_keep.lock() = Some(batch);
                    }
                    return Ok(true);
                },
                // 异会话/异目标 Keep 落在旧批之后：先落旧批（帧序，GH #140）。
                Some(batch) => self.write_keep_batch(batch, link_writer).await,
                None => {},
            }
        } else {
            // 控制帧（New/End/KeepAlive/无 data Keep）落在积压批之后：先落盘
            // 批再常规分发，保持帧序（GH #140）。无批为空操作。
            self.flush_pending_keep(link_writer).await;
        }
        match status {
            SessionStatus::New => {
                // Reverse-mux：Go handleStatusNew（:166-174）据 source/local
                // 覆写 inbound ctx 供日志；Rust dispatcher 无 ctx 管道，先落日志
                if let (Some(source), Some(local)) = (meta.source(), meta.local()) {
                    debug!(
                        session = meta.session_id(),
                        source = %source,
                        local = %local,
                        "reverse mux inbound"
                    );
                }
                // Go server.go:189-192：AllowedNetwork 非未知时 New 帧目标
                // 网络不匹配 → 错误 → handleFrame/run 错误传播拆整条 carrier。
                if let Some(allowed) = self.allowed_network {
                    if let Some(target) = meta.target() {
                        if target.network() != allowed {
                            return Err(ServerError::InvalidFrame(format!(
                                "unexpected network {} (allowed {allowed:?})",
                                target.network()
                            )));
                        }
                    }
                }
                if meta.is_udp_target() && meta.global_id().is_some() {
                    let gid = *meta.global_id().expect("short-circuit is_some handled on left");
                    self.handle_xudp_new(&meta, data, link_writer, gid).await?;
                } else {
                    self.handle_normal_new(&meta, data, link_writer).await?;
                }
            },
            SessionStatus::Keep => {
                if meta.has_data() && reader.buffered_len() > 0 {
                    // 缓冲有在途字节 ⇒ 下一帧可能背靠背连续 → 递延 dispatch
                    // 供聚批；缓冲空 ⇒ 即时 dispatch（零延迟，无批悬挂）。
                    *self.pending_keep.lock() =
                        Some(PendingKeepBatch { meta: meta.clone(), data, frames: 1 });
                } else {
                    self.handle_status_keep(&meta, data, link_writer).await?;
                }
            },
            SessionStatus::End => self.handle_status_end(&meta).await?,
            SessionStatus::KeepAlive => {}, // data 已读出丢弃
        }
        Ok(true)
    }

    /// 处理 Keep 帧：把 data 写到对应 session.output（转发到上游 dispatcher 目标）。
    ///
    /// 未知 session_id：回 End 帧通知对端关闭再丢弃数据（Go `server.go:304-315`
    /// `NewResponseWriter(...).Close()`）——不回 End 会让对端子流挂到应用层超时
    /// （bd 9hl0s）；发 Keep 的正是不知道会话已死的一方，这句 End 就是给它收尸的。
    /// 写上游失败：记日志并关闭会话（Go :316-320 log + `s.Close(false)`）。
    pub async fn handle_status_keep(
        &self,
        meta: &FrameMetadata,
        mut data: MultiBuffer,
        link_writer: &Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
    ) -> Result<(), ServerError> {
        if !meta.has_data() {
            return Ok(());
        }
        // 逐包目标随载荷进入 XudpFramingWriter（#123）：Keep 帧目标不是会话首包目标
        if let Some(target) = meta.target() {
            let t = Some(target.to_udp_target());
            for b in data.iter_mut() {
                b.set_udp(t.clone());
            }
        }
        let Some(session) = self.session_manager.get(meta.session_id()).await else {
            let mut closing = MuxWriter::new_response_writer(
                meta.session_id(),
                Box::new(crate::writer::SharedWriter::new(
                    Arc::clone(link_writer),
                    Arc::clone(&self.lanes),
                )),
                TransferType::Stream,
            );
            // Go 忽略 Close() 的写错误（:307）：载体已死时数据本来也送不出去。
            if let Err(e) = closing.close().await {
                warn!(
                    session = meta.session_id(),
                    error = %e,
                    "failed to notify peer of closed session"
                );
            }
            return Ok(());
        };
        // 更新流量统计
        session.add_uplink_bytes(data.len() as u64);
        // PM-13：output 锁不跨 carrier 写——take 出所有权落盘再原样归还（同
        // Session::close 的修法）。持锁写会与该会话 close/interrupt 的 take 窗口
        // 互卡在 carrier 写上；写期间 close 的 take 看到 None 跳过 shutdown 时，
        // put-back 锁内复查 closed 由本侧补齐（两侧必有其一负责，落盘态不变）。
        // ⚠️ scrutinee 的花括号是语义件不是样式：块表达式让 output guard 在
        // take 后立即 drop；裸写 `match session.output().await.take()` 会把
        // guard 活到 match 结束 = 锁又跨回 carrier 写（keep_write_output_lock_
        // free_while_carrier_pending 回归红）。blocks_in_conditions 建议勿从。
        #[allow(clippy::blocks_in_conditions)]
        let write_failure = match { session.output().await.take() } {
            Some(mut writer) => {
                // bd 06cln：整批直写（单次底层写）。write_multi_buffer_impl 按
                // Buffer 逐个 write_buffer，聚批的「一次 pipe 写」会被拆回逐块、
                // 泵拉取粒度退化；direct 下块边界与 set_udp 逐 buffer 附着原样
                // 保留（pipe 保 MultiBuffer 结构，XUDP 逐包目标 #123 不受影响；
                // session.output 无并发写者，无 txhn 插隔面）。
                // bd lqvkk：同 client handle_status_keep——session.output 写腿
                // 可能是入站响应写端 AggWriter（socks/mixed 入站上的 mux server），
                // 每批写后推净聚合积压（泵回合边界），否则回程滞留。
                let failed = match writer.write_multi_buffer_direct(data).await {
                    Ok(()) => writer.flush_pending().await.err().map(|e| e.to_string()),
                    Err(e) => Some(e.to_string()),
                };
                let mut slot = session.output().await;
                if session.is_closed() {
                    writer.shutdown();
                }
                *slot = Some(writer);
                failed
            },
            None => None,
        };
        if let Some(err) = write_failure {
            // 目的地下游写失败 = 会话局部终结失败；不影响同 Carrier 其它会话。
            session.record_failure(SessionFailure::DestinationWrite(err));
            warn!(
                session = meta.session_id(),
                "failed to write to downstream writer, closing session"
            );
            session.close().await;
        }
        Ok(())
    }

    /// 落盘一个 Keep 批：走 [`Self::handle_status_keep`] 的既有语义（逐
    /// buffer set_udp、流量统计、未知会话回 End、写失败关会话）。该函数对
    /// 所有会话级失败自闭环（返回值恒 `Ok`），这里的 warn 只兜签名层面
    /// 理论可达的错误形态。
    async fn write_keep_batch(
        &self,
        batch: PendingKeepBatch,
        link_writer: &Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
    ) {
        if let Err(e) = self.handle_status_keep(&batch.meta, batch.data, link_writer).await {
            warn!(session = batch.meta.session_id(), error = %e, "failed to flush keep batch");
        }
    }

    /// 取出并落盘当前积压批（无批则空操作）。退出路径（EOF/错误/done）与
    /// 异帧分发前共用。
    async fn flush_pending_keep(
        &self,
        link_writer: &Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
    ) {
        let batch = self.pending_keep.lock().take();
        if let Some(batch) = batch {
            self.write_keep_batch(batch, link_writer).await;
        }
    }

    /// 处理 End 帧：关闭并移除对应 session。
    pub async fn handle_status_end(&self, meta: &FrameMetadata) -> Result<(), ServerError> {
        if let Some(session) = self.session_manager.get(meta.session_id()).await {
            session.close().await;
        }
        Ok(())
    }

    /// 精确读满 `buf`（调用方栈缓冲直读，无中间分配）。EOF 时返回
    /// [`ServerError::Eof`]（`offset` 0 = 干净边界，>0 = 截断）；底层读错误
    /// 返回非 Eof 消息（fail-visible，不得伪装成干净关闭）。
    async fn read_exact_slice(
        reader: &mut BufferedReader,
        buf: &mut [u8],
    ) -> Result<(), ServerError> {
        let mut read = 0;
        while read < buf.len() {
            let r = match reader.read(&mut buf[read..]).await {
                Ok(r) => r,
                // xray-buf 的 EOF 是 `Error::Eof`，不是 Ok(0)：两者都必须按
                // 已读 offset 区分干净边界与截断（GH #120）。
                Err(xray_buf::io::Error::Eof) => {
                    return Err(ServerError::Eof { expected: buf.len(), offset: read });
                },
                Err(e) => return Err(ServerError::InvalidFrame(e.to_string())),
            };
            if r == 0 {
                return Err(ServerError::Eof { expected: buf.len(), offset: read });
            }
            read += r;
        }
        Ok(())
    }

    /// 精确读取 n 字节追加进池化 Buffer 可写区（直读无中间 Vec，对齐 Go
    /// frame.go:126 `ReadFullFrom` 原地读形态）。EOF 错误形态同 read_exact_slice。
    async fn read_exact_into(
        reader: &mut BufferedReader,
        dst: &mut Buffer,
        n: usize,
    ) -> Result<(), ServerError> {
        let mut remaining = n;
        while remaining > 0 {
            if remaining > dst.free() {
                return Err(ServerError::InvalidFrame("read exceeds buffer capacity".to_string()));
            }
            let r = match reader.read_into(dst, remaining).await {
                Ok(r) => r,
                Err(xray_buf::io::Error::Eof) => {
                    return Err(ServerError::Eof { expected: n, offset: n - remaining });
                },
                Err(e) => return Err(ServerError::InvalidFrame(e.to_string())),
            };
            if r == 0 {
                return Err(ServerError::Eof { expected: n, offset: n - remaining });
            }
            remaining -= r;
        }
        Ok(())
    }

    /// 精确读取 n 字节为 MultiBuffer piece（bd x3eub C1 载荷路径）：复用
    /// [`BufferedReader::read_at_most`]——缓存命中走 `split_bytes` 零拷贝切片，
    /// 缓存空直传底层 `read_multi_buffer` piece，超限部分留在缓存；无逐字节
    /// 回拷。EOF/错误形态与 [`Self::read_exact_into`] 逐字同源（offset 0 =
    /// 干净边界，>0 = 截断）。
    async fn read_exact_multi(
        reader: &mut BufferedReader,
        n: usize,
    ) -> Result<MultiBuffer, ServerError> {
        let mut out = MultiBuffer::new();
        let mut remaining = n;
        while remaining > 0 {
            let piece = match reader.read_at_most(remaining).await {
                Ok(p) => p,
                Err(xray_buf::io::Error::Eof) => {
                    return Err(ServerError::Eof { expected: n, offset: n - remaining });
                },
                Err(e) => return Err(ServerError::InvalidFrame(e.to_string())),
            };
            let got = piece.len();
            if got == 0 {
                return Err(ServerError::Eof { expected: n, offset: n - remaining });
            }
            remaining -= got;
            out.merge(piece);
        }
        Ok(out)
    }
}

#[derive(thiserror::Error, Debug)]
pub enum ServerError {
    #[error("invalid frame: {0}")]
    InvalidFrame(String),
    /// 读到流尾。`offset` = 本次读取已得到的字节数：0 表示帧边界上的干净
    /// EOF，>0 表示帧中途截断（诊断面必须区分两者，不能按错误串前缀判）。
    #[error("EOF reading {expected} bytes at offset {offset}")]
    Eof { expected: usize, offset: usize },
    #[error("dispatch failed: {0}")]
    DispatchFailed(String),
    #[error("failed to add session {0}")]
    SessionAddFailed(u16),
    #[error("XUDP conflict: {0}")]
    XudpConflict(String),
}

#[cfg(test)]
mod tests {
    use xray_common::net::{address::Address, port::Port};

    use super::*;

    /// t0ls1：XUDP 会话的 dispatch link 上行 = XUDP 帧流（内部表示），
    /// 拆回逐包裸载荷用于断言。
    fn xudp_payloads(raw: &[u8]) -> Vec<Vec<u8>> {
        let mut cur = std::io::Cursor::new(raw);
        let mut pr = xray_xudp::packet::PacketReader::new(&mut cur);
        let mut got = Vec::new();
        while let Ok(Some(p)) = pr.read_packet() {
            got.push(p.data().to_vec());
        }
        got
    }

    /// 构造 XUDP New 帧（link 侧表示；客户端上行写的就是这个）。
    fn xudp_frame(payload: &[u8], dest: &Destination) -> Vec<u8> {
        let mut f = Vec::new();
        xray_xudp::packet::FrameMetadata::new_udp(dest.address().clone(), dest.port(), [5u8; 8])
            .write_to(&mut f)
            .unwrap();
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    struct MockDispatcher;
    #[async_trait::async_trait]
    impl Dispatcher for MockDispatcher {
        async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
            Err(DispatchError::NoRoute("mock".to_string()))
        }
    }

    #[test]
    fn test_server_monitor_interval() {
        assert_eq!(SERVER_MONITOR_INTERVAL, Duration::from_secs(60));
    }

    /// 验收：空载 carrier 60s 关闭（Go monitor，server.go:122-140）。
    /// 双端不发 KeepAlive；「无会话且 count 不变」→ 关整条 carrier。
    #[tokio::test(start_paused = true)]
    async fn monitor_closes_idle_empty_carrier_after_60s() {
        let worker = Arc::new(ServerWorker::new(Arc::new(MockDispatcher)));
        let (_r, w) = xray_buf::pipe::new();
        let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(tokio::sync::Mutex::new(Some(Box::new(w))));
        let monitor = worker.spawn_monitor(Arc::clone(&link_writer));
        // 先让 monitor 任务跑一轮注册 60s 定时器（此刻虚拟时间为 0），
        // 否则 advance 之后注册的定时器落在未来，tick 永不触发
        tokio::task::yield_now().await;

        tokio::time::advance(SERVER_MONITOR_INTERVAL + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert!(worker.is_closed(), "空载 60s 后 monitor 关闭整条 carrier");
        assert!(worker.session_manager().is_closed());
        assert!(
            link_writer.lock().await.is_none(),
            "carrier 写端被丢弃（Go Interrupt(link.Writer) 等价）"
        );
        monitor.abort();
    }

    /// 验收：长轮询 300s 不断 + count 变化窗口语义。活跃会话不被空闲杀
    /// （Rust 旧 300s 会话杀已删）；会话结束后第一个周期因快照 count 失效
    /// 不关闭，count 稳定后的周期才关（Go CloseIfNoSessionAndIdle）。
    #[tokio::test(start_paused = true)]
    async fn monitor_keeps_active_session_beyond_300s() {
        let worker = Arc::new(ServerWorker::new(Arc::new(MockDispatcher)));
        let (_r, w) = xray_buf::pipe::new();
        let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(tokio::sync::Mutex::new(Some(Box::new(w))));
        let monitor = worker.spawn_monitor(Arc::clone(&link_writer));
        // 先注册定时器再推进虚拟时间（同上）
        tokio::task::yield_now().await;

        let strategy = crate::session::ClientStrategy::default();
        let session = worker.session_manager().allocate(&strategy).await.expect("allocate");

        tokio::time::advance(Duration::from_secs(301)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed(), "长轮询会话不得被空闲杀");
        assert!(!worker.is_closed(), "有会话时 carrier 不得关闭");

        session.close().await;
        tokio::time::advance(SERVER_MONITOR_INTERVAL + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert!(!worker.is_closed(), "count 变化后的第一个周期不关闭（快照失效）");

        tokio::time::advance(SERVER_MONITOR_INTERVAL + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert!(worker.is_closed(), "空载且 count 稳定后关闭整条 carrier");
        monitor.abort();
    }

    /// §3.5.6 ①类托管（bd fsdbw）：monitor tick 住 ServerWorker 账本、任务体不持
    /// owner 强引用；宿主收口（`close()` 广播 done）后排空。
    #[tokio::test]
    async fn monitor_is_hosted_and_drained_on_close() {
        let worker = Arc::new(ServerWorker::new(Arc::new(MockDispatcher)));
        let (_r, w) = xray_buf::pipe::new();
        let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(tokio::sync::Mutex::new(Some(Box::new(w))));

        assert_eq!(worker.scope.in_flight(), 0, "构造期无任务");
        let monitor = worker.spawn_monitor(Arc::clone(&link_writer));
        tokio::task::yield_now().await;
        assert_eq!(worker.scope.in_flight(), 1, "monitor tick 入托管账本");
        assert_eq!(worker.scope.live_refs(), 1, "任务体不持 owner ⇒ 无自引用环");

        worker.close();
        for _ in 0..64 {
            if worker.scope.in_flight() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(worker.scope.in_flight(), 0, "宿主收口后账本排空");
        assert!(link_writer.lock().await.is_none(), "done 分支释放 carrier 写端");
        monitor.abort();
    }

    #[test]
    fn test_dispatch_error_display() {
        assert_eq!(
            format!("{}", DispatchError::NoRoute("1.2.3.4".to_string())),
            "no route to destination: 1.2.3.4"
        );
    }

    #[test]
    fn test_server_error_display() {
        assert_eq!(
            format!("{}", ServerError::InvalidFrame("bad".to_string())),
            "invalid frame: bad"
        );
    }

    /// Keep 帧测试用的 UDP 目标（gate_tests 内有同名私有 helper，作用域不同）。
    fn udp_dest() -> Destination {
        Destination::new(
            Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            Port::new(53),
            Network::UDP,
        )
    }

    /// bd 9hl0s：服务端收到未知 session 的 Keep（带数据）必须回 End 帧通知对端
    /// 关闭（Go server.go:304-315），而不是静默丢弃让对端子流挂到应用层超时。
    #[tokio::test]
    async fn keep_for_unknown_session_replies_end_frame() {
        let worker = ServerWorker::new(Arc::new(MockDispatcher));
        let (r, w) = xray_buf::pipe::new();
        let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(tokio::sync::Mutex::new(Some(Box::new(w))));

        // Keep + OPTION_DATA（Go 只在带数据时才回 End）
        let meta = FrameMetadata::keep_with_udp_target(42, udp_dest());
        worker
            .handle_status_keep(
                &meta,
                MultiBuffer::from_buffer(Buffer::from_vec(b"orphan".to_vec())),
                &link_writer,
            )
            .await
            .expect("unknown-session keep must not fail the carrier");

        let mut reader = BufferedReader::new(Box::new(r));
        let mut head = [0u8; 2];
        let mut off = 0;
        while off < head.len() {
            let n = reader.read(&mut head[off..]).await.expect("End frame header must be written");
            assert!(n > 0, "End frame header must be written");
            off += n;
        }
        let meta_len = u16::from_be_bytes(head) as usize;
        let mut buf = vec![0u8; 2 + meta_len];
        buf[..2].copy_from_slice(&head);
        let mut off = 0;
        while off < meta_len {
            let n = reader.read(&mut buf[2 + off..]).await.expect("End frame meta must be written");
            assert!(n > 0, "End frame meta must be written");
            off += n;
        }
        let (parsed, _) = FrameMetadata::read_from_bytes(&buf).expect("parse End frame");
        assert_eq!(parsed.session_status(), SessionStatus::End);
        assert_eq!(parsed.session_id(), 42);
        assert!(!parsed.has_data(), "End 帧不带 body");
    }

    /// GH #128：旧会话的迟到 End 不得关掉新会话。wire 帧只有 u16，故靠
    /// 分配器隔离（用过的 ID 不归还）——本用例在回绕压力下证明新会话拿到
    /// 不同 ID、旧 End 只落空；对照：当前会话的 End 仍能正常关。
    #[tokio::test]
    async fn delayed_end_for_retired_id_leaves_new_session_open() {
        let worker = ServerWorker::new(Arc::new(MockDispatcher));
        let strategy = crate::session::ClientStrategy::default();

        worker.session_manager.force_count(u16::MAX).await;
        let old = worker.session_manager.allocate(&strategy).await.expect("old session");
        assert_eq!(old.id(), 0, "回绕分配到 0");
        old.close().await;

        // 同样的回绕压力：老实现在此把 0 号重新发出去。
        worker.session_manager.force_count(u16::MAX).await;
        let new = worker.session_manager.allocate(&strategy).await.expect("new session");
        assert_ne!(new.id(), 0, "退休 ID 不得复用");

        // 旧会话的 End 迟到（对端仍持有 0 号）
        worker
            .handle_status_end(&FrameMetadata::end_session(0))
            .await
            .expect("stale end must not fail the carrier");
        assert!(!new.is_closed(), "迟到 End 不得关掉新会话");
        assert!(worker.session_manager.get(new.id()).await.is_some(), "新会话仍在位");

        // 对照：当前会话自己的 End 仍能正常关闭
        worker
            .handle_status_end(&FrameMetadata::end_session(new.id()))
            .await
            .expect("current end must not fail the carrier");
        assert!(new.is_closed(), "当前会话的 End 必须关闭会话");
        assert!(worker.session_manager.get(new.id()).await.is_none(), "关闭后摘除");
    }

    /// 08wkx-a：Keep 数据写 session.output 失败 ⇒ 记日志并关闭会话（Go
    /// server.go:316-320 `log + s.Close(false)`）。旧实现 `let _ =` 吞错，会话
    /// 以僵尸态留驻 manager 直到输出泵自行退出。
    #[tokio::test]
    async fn keep_write_failure_closes_session() {
        use std::{future::Future, pin::Pin};

        struct FailingWriter;
        impl Writer for FailingWriter {
            fn write_multi_buffer(
                &mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
                Box::pin(async { Err(xray_buf::io::Error::WriteError("boom".to_string())) })
            }
        }

        let worker = ServerWorker::new(Arc::new(MockDispatcher));
        let session = Session::new(5, TransferType::Stream);
        let mut output = BufferedWriter::new(Box::new(FailingWriter));
        output.set_buffered(false).await.expect("disable output buffering");
        session.set_output(output).await.ok().expect("fresh session is never closed");
        let session = worker.session_manager.add(session).await.expect("add session");

        let (_r, w) = xray_buf::pipe::new();
        let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(tokio::sync::Mutex::new(Some(Box::new(w))));
        worker
            .handle_status_keep(
                &FrameMetadata::keep_with_udp_target(5, udp_dest()),
                MultiBuffer::from_buffer(Buffer::from_vec(b"x".to_vec())),
                &link_writer,
            )
            .await
            .expect("keep must not error the carrier");

        assert!(session.is_closed(), "写失败必须关闭会话");
        assert!(worker.session_manager.get(5).await.is_none(), "会话应从管理器摘除");
    }

    /// PM-13（Keep 写路径）：Keep 数据写 session.output 期间 output 锁必须自由
    /// （take/put-back，同 Session::close 修法）。旧实现持锁跨 carrier 写 ⇒
    /// 该会话 close/interrupt 在 carrier 停滞时与写路径互卡。放行后写完成、
    /// 槽位恢复 Some、写成功不关会话。
    #[tokio::test]
    async fn keep_write_output_lock_free_while_carrier_pending() {
        use std::{future::Future, pin::Pin};

        struct GatedWriter {
            gate: Arc<tokio::sync::Notify>,
        }
        impl Writer for GatedWriter {
            fn write_multi_buffer(
                &mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
                let gate = Arc::clone(&self.gate);
                Box::pin(async move {
                    gate.notified().await;
                    Ok(())
                })
            }
        }

        let gate = Arc::new(tokio::sync::Notify::new());
        let worker = ServerWorker::new(Arc::new(MockDispatcher));
        let session = Session::new(7, TransferType::Stream);
        let mut output = BufferedWriter::new(Box::new(GatedWriter { gate: Arc::clone(&gate) }));
        output.set_buffered(false).await.expect("disable output buffering");
        session.set_output(output).await.ok().expect("fresh session is never closed");
        let session = worker.session_manager.add(session).await.expect("add session");

        let (_r, w) = xray_buf::pipe::new();
        let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(tokio::sync::Mutex::new(Some(Box::new(w))));
        let meta = FrameMetadata::keep_with_udp_target(7, udp_dest());
        let keeper = xray_common::testing::spawn("mux-keep-write-output-lock-free", async move {
            worker
                .handle_status_keep(
                    &meta,
                    MultiBuffer::from_buffer(Buffer::from_vec(b"x".to_vec())),
                    &link_writer,
                )
                .await
                .expect("keep must not error the carrier");
        });

        // carrier 写 Pending 窗口内：output 锁必须自由（探针观察到槽位被 take）
        let probe_session = Arc::clone(&session);
        let probe = tokio::time::timeout(std::time::Duration::from_secs(5), async move {
            loop {
                let guard = probe_session.output().await;
                if guard.is_none() {
                    break;
                }
                drop(guard);
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            probe.is_ok(),
            "Keep 写持 output 锁跨 carrier 写（PM-13 回归：take/put-back 被回退）"
        );

        gate.notify_one();
        let done = tokio::time::timeout(std::time::Duration::from_secs(5), keeper).await;
        assert!(done.is_ok(), "放行后 keep 必须完成");
        assert!(session.output().await.is_some(), "put-back 后槽位必须恢复 Some");
        assert!(!session.is_closed(), "写成功不得关闭会话");
    }

    #[tokio::test]
    async fn test_server_worker_new() {
        let worker = ServerWorker::new(Arc::new(MockDispatcher));
        assert!(!worker.is_closed());
        assert_eq!(worker.active_connections().await, 0);
    }

    /// bd lahx：ServerWorker 构造即接线 XUDP 常驻清理任务（Go init goroutine
    /// 语义），Expiring 过期条目被周期回收。缺省表由构造器私有持有（GH #139）。
    #[tokio::test(start_paused = true)]
    // 赋值表达式语句位挂属性在本工具链 E0658（无 stmt_expr_attributes），故挂 fn 位。
    #[allow(clippy::disallowed_methods, reason = "测试：过期条目构造（1 处 Instant::now）")]
    async fn server_worker_wires_xudp_periodic_cleanup() {
        let worker = Arc::new(ServerWorker::new(Arc::new(MockDispatcher)));
        let mut xudp = crate::session::XUDP::new([9u8; 8]);
        xudp.status = crate::session::XudpStatus::Expiring;
        xudp.expire = std::time::Instant::now() - Duration::from_secs(1);
        worker.xudp_manager.register(xudp).await;

        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(
            worker.xudp_manager.len().await,
            0,
            "worker-owned cleanup task must reclaim expired entries"
        );
    }
    #[tokio::test]
    async fn test_server_worker_close() {
        let worker = ServerWorker::new(Arc::new(MockDispatcher));
        worker.close();
        assert!(worker.is_closed());
    }

    #[test]
    fn test_server_is_mux_destination() {
        let d =
            Destination::new(Address::new_domain(MUX_COOL_ADDRESS), Port::new(9527), Network::TCP);
        assert!(Server::is_mux_destination(&d));
    }

    #[tokio::test]
    async fn test_server_dispatch_non_mux() {
        let server = Server::new(Arc::new(MockDispatcher));
        let d = Destination::new(
            Address::new_domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        assert!(server.dispatch(&d).await.is_err());
    }

    #[test]
    fn test_dispatch_error_is_std_error() {
        let err = DispatchError::NoRoute("test".to_string());
        let _: &dyn std::error::Error = &err;
    }

    #[test]
    fn test_server_error_is_std_error() {
        let err = ServerError::InvalidFrame("test".to_string());
        let _: &dyn std::error::Error = &err;
    }

    #[tokio::test]
    async fn test_dispatch_handler_adapter_creates_link() {
        use xray_app_dispatcher::default::DispatchHandler;
        use xray_common::net::{address::Address, port::Port};

        #[derive(Debug)]
        struct NopHandler;
        impl DispatchHandler for NopHandler {
            fn tag(&self) -> &str {
                "nop"
            }

            fn dispatch(
                &self,
                _dest: &xray_common::net::destination::Destination,
                _link: xray_transport::link::Link,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>
            {
                Box::pin(async {})
            }
        }

        let adapter = DispatchHandlerAdapter::new(Arc::new(NopHandler));
        let dest = Destination::new(
            Address::new_domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let result = adapter.dispatch(dest).await;
        assert!(result.is_ok(), "adapter should return a link");
    }

    /// §3.5.6 ①类托管（bd fsdbw）：每连接 dispatch 泵住 adapter 账本，任务体不持
    /// owner 强引用（A4 环锚），关闸后拒发计数可见。
    #[tokio::test]
    async fn dispatch_pump_is_hosted_without_self_reference() {
        use xray_app_dispatcher::default::DispatchHandler;
        use xray_common::net::{address::Address, port::Port};

        #[derive(Debug)]
        struct HangingHandler;
        impl DispatchHandler for HangingHandler {
            fn tag(&self) -> &str {
                "hanging"
            }

            fn dispatch(
                &self,
                _dest: &xray_common::net::destination::Destination,
                _link: xray_transport::link::Link,
            ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
                Box::pin(std::future::pending())
            }
        }

        fn dest() -> Destination {
            Destination::new(
                Address::new_domain("example.com".to_string()),
                Port::new(443),
                Network::TCP,
            )
        }

        let adapter = DispatchHandlerAdapter::new(Arc::new(HangingHandler));
        assert_eq!(adapter.scope.in_flight(), 0, "构造期无任务");
        let link = adapter.dispatch(dest()).await.expect("adapter returns a link");
        assert_eq!(adapter.scope.in_flight(), 1, "dispatch 泵入托管账本");
        assert_eq!(adapter.scope.live_refs(), 1, "任务体不持 owner ⇒ 无自引用环");

        adapter.scope.close_gate();
        let _link2 = adapter.dispatch(dest()).await.expect("link 仍返回（随即 EOF）");
        assert_eq!(adapter.scope.rejected_spawns(), 1, "关闸后拒发计数可见（禁静默）");
        drop(link);
    }

    /// huk7 回归：carrier 写停滞（write 永久 pending）时 `Session::close`
    /// 必须能完成。修复前输出泵持 session input 锁跨 `rw.write().await`，
    /// close 拿不到 input 锁做 interrupt → monitor 关停链挂死。
    #[tokio::test]
    async fn server_output_pump_close_not_blocked_by_stalled_carrier() {
        #[derive(Debug)]
        struct StalledWriter;
        impl xray_buf::io::Writer for StalledWriter {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> std::pin::Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>>
            {
                Box::pin(std::future::pending())
            }
        }

        let session = Arc::new(Session::new(1u16, TransferType::Packet));
        // 预填 1 字节：泵读到非空 mb 走进写分支，卡在 StalledWriter.write
        let (input_r, mut input_w) = xray_buf::pipe::new();
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&b"x"[..]);
        input_w.write_multi_buffer(mb).await.unwrap();
        session
            .set_input(BufferedReader::new(Box::new(input_r)))
            .await
            .ok()
            .expect("fresh session is never closed");

        let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(tokio::sync::Mutex::new(Some(Box::new(StalledWriter))));
        xray_common::testing::spawn(
            "mux-stalled-session-output-pump",
            ServerWorker::handle_session_output(
                Arc::clone(&session),
                link_writer,
                Arc::new(crate::lanes::LaneGate::default()),
            ),
        );
        // 等泵进入写 pending（修复前此处泵仍持 input 锁）
        tokio::time::sleep(Duration::from_millis(100)).await;

        let closed = tokio::time::timeout(Duration::from_secs(2), session.close()).await;
        assert!(
            closed.is_ok(),
            "session.close() must not be blocked by a stalled carrier write (huk7)"
        );
    }

    // ===== bd 6z8：XUDP gate 触发 + New 帧内联 data 转发 + 首帧即时送达 =====

    mod gate_tests {
        use std::sync::Arc;

        use tokio::sync::Mutex as AsyncMutex;
        use xray_buf::{pipe, reader::BufferedReader};
        use xray_common::{
            net::{address::Address, port::Port},
            serial,
        };

        use super::*;

        /// 捕获 dispatcher：记录 dispatch dest，交出 payload 读端
        /// （ret writer 保活，防 session input 立即 EOF）。
        #[derive(Clone)]
        struct CaptureDispatcher {
            tx: tokio::sync::mpsc::UnboundedSender<(Destination, pipe::Reader)>,
            keepers: Arc<parking_lot::Mutex<Vec<pipe::Writer>>>,
        }

        #[async_trait::async_trait]
        impl Dispatcher for CaptureDispatcher {
            async fn dispatch(&self, dest: Destination) -> Result<Link, DispatchError> {
                let (ret_r, ret_w) = pipe::new();
                let (pay_r, pay_w) = pipe::new();
                self.keepers.lock().push(ret_w);
                let _ = self.tx.send((dest.clone(), pay_r));
                Ok(Link { reader: Box::new(ret_r), writer: Box::new(pay_w) })
            }
        }

        fn udp_dest() -> Destination {
            Destination::new(
                Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                Port::new(53),
                Network::UDP,
            )
        }

        fn tcp_dest() -> Destination {
            Destination::new(
                Address::new_domain("example.com".to_string()),
                Port::new(443),
                Network::TCP,
            )
        }

        /// New 帧 + 内联 data 的线格式（meta + 2B size + payload）。
        fn new_frame_with_data(meta: FrameMetadata, payload: &[u8]) -> Vec<u8> {
            let mut buf = meta.to_bytes().unwrap();
            buf.extend_from_slice(&serial::write_uint16(payload.len() as u16));
            buf.extend_from_slice(payload);
            buf
        }

        /// 喂一帧到 ServerWorker，返回 dispatch 结果 (dest, payload reader)。
        async fn process_one_frame(
            frame: Vec<u8>,
        ) -> (Destination, pipe::Reader, Arc<ServerWorker>) {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let dispatcher =
                CaptureDispatcher { tx, keepers: Arc::new(parking_lot::Mutex::new(Vec::new())) };
            let server = Arc::new(ServerWorker::new(Arc::new(dispatcher)));
            let (_lw_r, lw_w) = pipe::new();
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));
            let mut reader =
                BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(frame)));
            let ok =
                server.process_frame(&mut reader, &link_writer).await.expect("frame processed");
            assert!(ok, "frame should be processed");
            let (dest, pay) = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .expect("dispatch captured")
                .expect("channel open");
            (dest, pay, server)
        }

        /// 从 payload 读端读出全部字节（短超时：验证即时送达，非缓冲滞留）。
        async fn read_payload(pay: &mut pipe::Reader) -> Vec<u8> {
            let mb = tokio::time::timeout(
                std::time::Duration::from_millis(1500),
                pay.read_multi_buffer(),
            )
            .await
            .expect("payload must arrive without further writes (no buffer stall)")
            .expect("read ok");
            let mut out = Vec::new();
            for b in mb.iter() {
                out.extend_from_slice(b.bytes());
            }
            out
        }

        /// XUDP gate：New + UDP + global_id → handle_xudp_new 路径，
        /// 内联 data 必须转发到 dispatch 目标（Go server.go:240）。bd 6z8。
        #[tokio::test]
        async fn xudp_new_frame_forwards_inline_data() {
            let gid = [9u8; 8];
            let mut meta = FrameMetadata::new_session(7, udp_dest());
            meta.set_global_id(gid);
            let frame = new_frame_with_data(meta, b"first-udp-packet");

            let (dest, mut pay, _server) = process_one_frame(frame).await;

            assert_eq!(dest.network(), Network::UDP);
            // t0ls1：dispatch link 上行 = XUDP 帧（内部表示），载荷逐字节还原
            let got = read_payload(&mut pay).await;
            assert_eq!(xudp_payloads(&got), vec![b"first-udp-packet".to_vec()]);
        }

        /// GH #139：两条 carrier（各自独立 ServerWorker）收到**同名 GlobalID** 的
        /// XUDP New 帧时，会话表与 XUDP 表都必须独立。旧实现走进程级单表，第二条
        /// carrier 会认领 A 的 Active 条目并把 A 的会话/上游重绑到自己身上。
        #[tokio::test]
        async fn two_carriers_same_global_id_keep_separate_sessions_and_tables() {
            let gid = [0x77u8; 8];
            let mut carriers = Vec::new();
            for _ in 0..2 {
                let mut meta = FrameMetadata::new_session(7, udp_dest());
                meta.set_global_id(gid);
                let frame = new_frame_with_data(meta, b"same-name");
                let (dest, mut pay, server) = process_one_frame(frame).await;
                assert_eq!(dest.network(), Network::UDP);
                assert_eq!(
                    xudp_payloads(&read_payload(&mut pay).await),
                    vec![b"same-name".to_vec()]
                );
                carriers.push(server);
            }

            let (a, b) = (&carriers[0], &carriers[1]);
            assert!(
                !Arc::ptr_eq(&a.xudp_manager, &b.xudp_manager),
                "两条 carrier 不得共享 XUDP 表（GH #139/#710）"
            );
            let entry_a = a.xudp_manager.get(&gid).await.expect("carrier A keeps its entry");
            let entry_b = b.xudp_manager.get(&gid).await.expect("carrier B keeps its entry");
            assert_eq!(entry_a.status, XudpStatus::Active);
            assert_eq!(entry_b.status, XudpStatus::Active);

            // 同一 wire ID 7 在两条 carrier 上各有一条不同的会话：谁都没被对方
            // 摘除或重绑。
            let session_a = a.session_manager().get(7).await.expect("A session 7");
            let session_b = b.session_manager().get(7).await.expect("B session 7");
            assert!(!Arc::ptr_eq(&session_a, &session_b));
            assert!(
                !session_a.is_closed() && !session_b.is_closed(),
                "任一条 carrier 的会话不得被对方摘除"
            );
            let mux_a =
                entry_a.mux().and_then(|w| w.upgrade()).expect("A entry binds its own session");
            let mux_b =
                entry_b.mux().and_then(|w| w.upgrade()).expect("B entry binds its own session");
            assert!(Arc::ptr_eq(&mux_a, &session_a), "A 条目必须绑 A 的会话");
            assert!(Arc::ptr_eq(&mux_b, &session_b), "B 条目必须绑 B 的会话");
            assert_eq!(a.active_connections().await, 1);
            assert_eq!(b.active_connections().await, 1);
        }

        /// GH #710：同一 owner 注入同一 XUDPManager 时，两条 carrier 的同名
        /// GlobalID 仍复用同一上游（cone-NAT rebind），且只 dispatch 一次。
        #[tokio::test]
        async fn same_instance_carriers_share_xudp_entry_and_reuse_upstream() {
            let gid = [0x7au8; 8];
            let manager = Arc::new(XUDPManager::new());
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let dispatcher = Arc::new(CaptureDispatcher {
                tx,
                keepers: Arc::new(parking_lot::Mutex::new(Vec::new())),
            });
            let a = Arc::new(
                ServerWorker::new(dispatcher.clone()).with_xudp_manager(Arc::clone(&manager)),
            );
            let b = Arc::new(ServerWorker::new(dispatcher).with_xudp_manager(Arc::clone(&manager)));
            assert!(Arc::ptr_eq(a.xudp_manager(), b.xudp_manager()), "同 Instance 共用一份表");

            let mut meta_a = FrameMetadata::new_session(7, udp_dest());
            meta_a.set_global_id(gid);
            let mut reader_a = BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(
                new_frame_with_data(meta_a, b"first"),
            )));
            let (_lw_r, lw_w) = pipe::new();
            let lw: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));
            assert!(a.process_frame(&mut reader_a, &lw).await.expect("A new"));
            let (_dest, mut pay) =
                tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                    .await
                    .expect("A dispatch captured")
                    .expect("channel open");
            assert_eq!(xudp_payloads(&read_payload(&mut pay).await), vec![b"first".to_vec()]);

            let mut meta_b = FrameMetadata::new_session(8, udp_dest());
            meta_b.set_global_id(gid);
            let mut reader_b = BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(
                new_frame_with_data(meta_b, b"rebind"),
            )));
            let (_lw2_r, lw2_w) = pipe::new();
            let lw2: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw2_w))));
            assert!(b.process_frame(&mut reader_b, &lw2).await.expect("B rebind"));
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv())
                    .await
                    .is_err(),
                "hit 重绑复用旧上游，不得再次 dispatch"
            );
            assert_eq!(xudp_payloads(&read_payload(&mut pay).await), vec![b"rebind".to_vec()]);
            assert_eq!(manager.len().await, 1, "同 Instance 两条 carrier 共用一条表项");
            let entry = manager.get(&gid).await.expect("shared entry");
            assert_eq!(entry.status, XudpStatus::Active);
            let bound =
                entry.mux().and_then(|w| w.upgrade()).expect("entry binds replacement session");
            assert!(Arc::ptr_eq(&bound, &b.session_manager().get(8).await.expect("B session 8")));
            assert!(a.session_manager().get(7).await.is_none(), "旧会话已 detach");
        }

        /// GH #710：关闭 manager 后拒绝新认领、条目清空、清理任务归零；另一
        /// manager 的同名条目保持 Active。
        #[tokio::test]
        async fn closing_one_manager_does_not_touch_another() {
            let gid = [0x7bu8; 8];
            let a = Arc::new(XUDPManager::new());
            let b = Arc::new(XUDPManager::new());
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            let dispatcher = Arc::new(CaptureDispatcher {
                tx,
                keepers: Arc::new(parking_lot::Mutex::new(Vec::new())),
            });
            let wa = ServerWorker::new(dispatcher.clone()).with_xudp_manager(Arc::clone(&a));
            let wb = ServerWorker::new(dispatcher).with_xudp_manager(Arc::clone(&b));
            let (_lw_r, lw_w) = pipe::new();
            let lw: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));
            let mut meta = FrameMetadata::new_session(1, udp_dest());
            meta.set_global_id(gid);
            wa.handle_xudp_new(
                &meta,
                MultiBuffer::from_buffer(Buffer::from_vec(b"pa".to_vec())),
                &lw,
                gid,
            )
            .await
            .expect("A new");
            let mut meta = FrameMetadata::new_session(2, udp_dest());
            meta.set_global_id(gid);
            wb.handle_xudp_new(
                &meta,
                MultiBuffer::from_buffer(Buffer::from_vec(b"pb".to_vec())),
                &lw,
                gid,
            )
            .await
            .expect("B new");
            assert_eq!(a.len().await, 1);
            assert_eq!(b.len().await, 1);

            a.close().await;
            assert!(a.is_closed());
            assert_eq!(a.len().await, 0, "关闭方条目清空");
            assert_eq!(a.in_flight(), 0, "清理任务 join 后账本归零");
            assert_eq!(wa.active_connections().await, 0, "关闭方会话计数回基线");
            assert!(a.claim(&gid).await.is_none(), "关闭后拒绝新认领");
            assert_eq!(b.len().await, 1, "B 的表项不得被 A 关闭摘除");
            assert_eq!(b.get(&gid).await.expect("B entry").status, XudpStatus::Active);
            assert_eq!(wb.active_connections().await, 1, "B 会话仍活跃");
            assert!(!b.is_closed());
        }

        /// 普通路径：New + UDP（无 global_id）→ handle_normal_new Packet 会话，
        /// 小包首帧即时送达（不得滞留 BufferedWriter 缓冲）。bd 6z8。
        #[tokio::test]
        async fn udp_new_small_first_frame_immediate() {
            let meta = FrameMetadata::new_session(8, udp_dest());
            let frame = new_frame_with_data(meta, b"tiny");

            let (_dest, mut pay, _server) = process_one_frame(frame).await;

            // t0ls1：无 GlobalID 的 UDP 会话同样在 mux 边界做表示转换，
            // dispatch link 上行恒为 XUDP 帧（载荷逐字节还原）。
            let got = read_payload(&mut pay).await;
            assert_eq!(xudp_payloads(&got), vec![b"tiny".to_vec()]);
        }

        /// GH #121：全零 GlobalID 的 New 帧按普通 UDP 会话处理（Go
        /// common/mux/server.go:190）——两条零 ID 帧各自独立，谁都不进 XUDP
        /// 全局表，载荷不串会话。
        #[tokio::test]
        async fn zero_global_id_new_frames_stay_independent_normal_sessions() {
            let manager = Arc::new(XUDPManager::new());
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let dispatcher =
                CaptureDispatcher { tx, keepers: Arc::new(parking_lot::Mutex::new(Vec::new())) };
            let server = Arc::new(
                ServerWorker::new(Arc::new(dispatcher)).with_xudp_manager(Arc::clone(&manager)),
            );
            let zero_gid_frame = |id: u16, payload: &[u8]| {
                let mut meta = FrameMetadata::new_session(id, udp_dest());
                meta.set_global_id([0u8; 8]);
                new_frame_with_data(meta, payload)
            };
            let mut wire = zero_gid_frame(1, b"aaa");
            wire.extend_from_slice(&zero_gid_frame(2, b"bbb"));
            let (_lw_r, lw_w) = pipe::new();
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));
            let mut reader =
                BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(wire)));
            for _ in 0..2 {
                assert!(server.process_frame(&mut reader, &link_writer).await.expect("frame ok"));
            }
            assert_eq!(server.active_connections().await, 2, "两条零 ID 帧各自建会话");
            assert!(manager.is_empty().await, "全零 GlobalID 不得占用 XUDP 全局表");
            let mut payloads = Vec::new();
            for _ in 0..2 {
                let (_, mut pay) =
                    tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                        .await
                        .expect("dispatch captured")
                        .expect("channel open");
                payloads.push(xudp_payloads(&read_payload(&mut pay).await));
            }
            assert_eq!(
                payloads,
                vec![vec![b"aaa".to_vec()], vec![b"bbb".to_vec()]],
                "每条会话只收到自己的载荷"
            );
        }

        /// 内部目标（域名 + 端口 0，如 reverse 控制流的 `reverse:0` UDP）：
        /// 载荷契约由控制面自己定义（裸 protobuf），**不做** XUDP 帧转换——
        /// 帧化会让对端 `ProtoControl::decode` 读到帧头垃圾，且破坏与 Go
        /// reverse 的互通（Go 侧同样是裸 protobuf）。
        #[tokio::test]
        async fn udp_internal_target_new_frame_stays_raw() {
            let internal = Destination::new(
                Address::new_domain("reverse".to_string()),
                Port::new(0),
                Network::UDP,
            );
            // 带 GlobalID 的 New（cone 场景下控制流仍可能被标记为 XUDP）
            let mut meta = FrameMetadata::new_session(12, internal.clone());
            meta.set_global_id([3u8; 8]);
            let frame = new_frame_with_data(meta, b"ctl-proto-raw");

            let (dest, mut pay, _server) = process_one_frame(frame).await;

            assert_eq!(dest, internal);
            assert_eq!(read_payload(&mut pay).await, b"ctl-proto-raw", "内部目标必须保持裸载荷");
        }

        /// 普通路径：New + TCP Stream 会话小首帧也即时送达。bd 6z8。
        #[tokio::test]
        async fn tcp_new_small_first_frame_immediate() {
            let meta = FrameMetadata::new_session(9, tcp_dest());
            let frame = new_frame_with_data(meta, b"GET /");

            let (_dest, mut pay, _server) = process_one_frame(frame).await;

            let got = read_payload(&mut pay).await;
            assert_eq!(got, b"GET /");
        }

        /// AllowedNetwork 校验（Go common/mux/server.go:189-192）：allowed=UDP
        /// 时收到 TCP 目标 New 帧 → process_frame 返回 Err（调用方 run 循环
        /// 等价物 break → 整条 carrier 连接拆除）。vless XRV+mux / splithttp
        /// 入站注入 UDP 允许网络后，子会话恒应为 UDP。
        #[tokio::test]
        async fn allowed_network_rejects_mismatched_new_frame() {
            let meta = FrameMetadata::new_session(10, tcp_dest());
            let frame = new_frame_with_data(meta, b"unexpected-tcp");

            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            let dispatcher =
                CaptureDispatcher { tx, keepers: Arc::new(parking_lot::Mutex::new(Vec::new())) };
            let server = Arc::new(
                ServerWorker::new(Arc::new(dispatcher)).with_allowed_network(Network::UDP),
            );
            let (_lw_r, lw_w) = pipe::new();
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));
            let mut reader =
                BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(frame)));

            let res = server.process_frame(&mut reader, &link_writer).await;
            assert!(res.is_err(), "TCP New frame must be rejected under allowed=UDP");
        }

        /// 对照：allowed=UDP 时 UDP 目标 New 帧正常放行。
        #[tokio::test]
        async fn allowed_network_udp_accepts_udp_new_frame() {
            let meta = FrameMetadata::new_session(11, udp_dest());
            let frame = new_frame_with_data(meta, b"udp-ok");

            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let dispatcher =
                CaptureDispatcher { tx, keepers: Arc::new(parking_lot::Mutex::new(Vec::new())) };
            let server = Arc::new(
                ServerWorker::new(Arc::new(dispatcher)).with_allowed_network(Network::UDP),
            );
            let (_lw_r, lw_w) = pipe::new();
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));
            let mut reader =
                BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(frame)));

            let ok = server
                .process_frame(&mut reader, &link_writer)
                .await
                .expect("UDP frame must pass allowed=UDP gate");
            assert!(ok);
            let (dest, _pay) = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .expect("dispatch captured")
                .expect("channel open");
            assert_eq!(dest.network(), Network::UDP);
        }

        /// GH #66：上游目标拒收 New 内联首包只关该会话，carrier 继续跑下一帧
        /// （Go handleStatusNew 的 `buf.IsWriteError` ⇒ close session only）。
        #[tokio::test]
        async fn initial_payload_write_failure_keeps_carrier_alive() {
            struct FailingWriter;

            impl Writer for FailingWriter {
                fn write_multi_buffer<'a>(
                    &'a mut self,
                    _mb: MultiBuffer,
                ) -> std::pin::Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>>
                {
                    Box::pin(async {
                        Err(xray_buf::io::Error::WriteError("upstream closed".to_string()))
                    })
                }
            }

            struct RejectFirstDispatcher {
                calls: std::sync::atomic::AtomicUsize,
                second: parking_lot::Mutex<Option<pipe::Reader>>,
                keepers: parking_lot::Mutex<Vec<pipe::Writer>>,
            }

            #[async_trait::async_trait]
            impl Dispatcher for RejectFirstDispatcher {
                async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
                    let (ret_r, ret_w) = pipe::new();
                    self.keepers.lock().push(ret_w);
                    if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                        return Ok(Link {
                            reader: Box::new(ret_r),
                            writer: Box::new(FailingWriter),
                        });
                    }
                    let (pay_r, pay_w) = pipe::new();
                    *self.second.lock() = Some(pay_r);
                    Ok(Link { reader: Box::new(ret_r), writer: Box::new(pay_w) })
                }
            }

            let dispatcher = Arc::new(RejectFirstDispatcher {
                calls: std::sync::atomic::AtomicUsize::new(0),
                second: parking_lot::Mutex::new(None),
                keepers: parking_lot::Mutex::new(Vec::new()),
            });
            let server = Arc::new(ServerWorker::new(dispatcher.clone()));

            let mut wire =
                new_frame_with_data(FrameMetadata::new_session(1, tcp_dest()), b"poison");
            wire.extend(new_frame_with_data(FrameMetadata::new_session(2, tcp_dest()), b"healthy"));
            let mut reader =
                BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(wire)));
            let (_lw_r, lw_w) = pipe::new();
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));

            let first = server
                .process_frame(&mut reader, &link_writer)
                .await
                .expect("session-local write failure must not error the carrier");
            assert!(first, "carrier must continue after a rejected session");
            assert!(
                server.session_manager().get(1).await.is_none(),
                "failed session not registered"
            );
            assert_eq!(server.active_connections().await, 0);

            let second = server
                .process_frame(&mut reader, &link_writer)
                .await
                .expect("second session on the same carrier");
            assert!(second);
            assert_eq!(server.active_connections().await, 1);

            let mut pay = dispatcher.second.lock().take().expect("second dispatch captured");
            assert_eq!(
                read_payload(&mut pay).await,
                b"healthy",
                "unrelated session still transfers"
            );
        }
    }

    // ===== bd 06cln：同会话连续 DATA Keep 帧聚批 =====

    use tokio::sync::Mutex as AsyncMutex;
    use xray_buf::{pipe, reader::BufferedReader};
    use xray_common::serial;

    /// 聚批测试的共享写字节账本（type_complexity：多签名复用同一别名）。
    type BatchChunks = Arc<parking_lot::Mutex<Vec<Vec<u8>>>>;

    fn batch_tcp_dest() -> Destination {
        Destination::new(
            Address::new_domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        )
    }

    fn batch_udp_dest() -> Destination {
        Destination::new(
            Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            Port::new(53),
            Network::UDP,
        )
    }

    /// New 帧 + 内联 data 的线格式（mod tests 层级的聚批测试自备，避免跨
    /// gate_tests 引用）。
    fn batch_new_frame_with_data(meta: FrameMetadata, payload: &[u8]) -> Vec<u8> {
        let mut buf = meta.to_bytes().unwrap();
        buf.extend_from_slice(&serial::write_uint16(payload.len() as u16));
        buf.extend_from_slice(payload);
        buf
    }

    /// Keep + data 的线格式（聚批测试：同会话连续 DATA Keep）。
    fn keep_frame_with_data(session_id: u16, payload: &[u8]) -> Vec<u8> {
        let mut option = xray_common::bitmask::Bitmask::default();
        option.set(crate::frame::OPTION_DATA);
        let mut buf =
            FrameMetadata::new(session_id, SessionStatus::Keep, option).to_bytes().unwrap();
        buf.extend_from_slice(&serial::write_uint16(payload.len() as u16));
        buf.extend_from_slice(payload);
        buf
    }

    /// 带 target 的 Keep + data 线格式（XUDP 逐包目标聚批判定用）。
    fn keep_frame_with_target(session_id: u16, target: &Destination, payload: &[u8]) -> Vec<u8> {
        let mut option = xray_common::bitmask::Bitmask::default();
        option.set(crate::frame::OPTION_DATA);
        let mut meta = FrameMetadata::new(session_id, SessionStatus::Keep, option);
        meta.set_target(target.clone());
        let mut buf = meta.to_bytes().unwrap();
        buf.extend_from_slice(&serial::write_uint16(payload.len() as u16));
        buf.extend_from_slice(payload);
        buf
    }

    /// 记录 session.output 写次数与各次字节的 writer（聚批断言面）。
    struct CountingWriter {
        writes: Arc<std::sync::atomic::AtomicUsize>,
        chunks: BatchChunks,
    }

    impl Writer for CountingWriter {
        fn write_multi_buffer<'a>(
            &'a mut self,
            mb: MultiBuffer,
        ) -> std::pin::Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
            let chunks = Arc::clone(&self.chunks);
            Box::pin(async move {
                chunks.lock().push(mb.to_vec());
                self.writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }
    }

    /// dispatch 落 CountingWriter 的 dispatcher；ret reader 写端保活，防回程
    /// 泵立即 EOF 把会话 output 收走。
    struct CountingDispatcher {
        writes: Arc<std::sync::atomic::AtomicUsize>,
        chunks: BatchChunks,
        keepers: Arc<parking_lot::Mutex<Vec<pipe::Writer>>>,
    }

    #[async_trait::async_trait]
    impl Dispatcher for CountingDispatcher {
        async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
            let (ret_r, ret_w) = pipe::new();
            self.keepers.lock().push(ret_w);
            Ok(Link {
                reader: Box::new(ret_r),
                writer: Box::new(CountingWriter {
                    writes: Arc::clone(&self.writes),
                    chunks: Arc::clone(&self.chunks),
                }),
            })
        }
    }

    fn counting_worker() -> (Arc<ServerWorker>, Arc<std::sync::atomic::AtomicUsize>, BatchChunks) {
        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let chunks = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = Arc::new(ServerWorker::new(Arc::new(CountingDispatcher {
            writes: Arc::clone(&writes),
            chunks: Arc::clone(&chunks),
            keepers: Arc::new(parking_lot::Mutex::new(Vec::new())),
        })));
        (server, writes, chunks)
    }

    /// 同会话连续 DATA Keep 帧并成一次 session.output 写（无聚批世界是
    /// 逐帧 3 次写，这里是 New data + Keep 批共 2 次）。
    #[tokio::test]
    async fn keep_frames_same_session_batch_into_single_output_write() {
        let (server, writes, chunks) = counting_worker();
        let (_lw_r, lw_w) = pipe::new();
        let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
            Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));

        let mut wire =
            batch_new_frame_with_data(FrameMetadata::new_session(1, batch_tcp_dest()), b"hi");
        wire.extend(keep_frame_with_data(1, b"wor"));
        wire.extend(keep_frame_with_data(1, b"ld!"));
        let mut reader = BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(wire)));
        for _ in 0..3 {
            assert!(server.process_frame(&mut reader, &link_writer).await.expect("frame ok"));
        }

        assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 2, "两个 Keep 并成一批");
        assert_eq!(*chunks.lock(), vec![b"hi".to_vec(), b"world!".to_vec()]);
    }

    /// 对照：Keep 之后无在途字节（缓冲触空）不建立批——保持即时 dispatch，
    /// 不把载荷悬挂在批槽里。
    #[tokio::test]
    async fn lone_keep_frame_without_inflight_bytes_dispatches_immediately() {
        let (server, writes, chunks) = counting_worker();
        let (_lw_r, lw_w) = pipe::new();
        let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
            Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));

        let mut wire =
            batch_new_frame_with_data(FrameMetadata::new_session(1, batch_tcp_dest()), b"hi");
        wire.extend(keep_frame_with_data(1, b"only"));
        let mut reader = BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(wire)));
        for _ in 0..2 {
            assert!(server.process_frame(&mut reader, &link_writer).await.expect("frame ok"));
        }

        assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 2, "孤帧即时落盘");
        assert_eq!(*chunks.lock(), vec![b"hi".to_vec(), b"only".to_vec()]);
    }

    /// XUDP 逐包目标（#123）：同会话 Keep 帧目标不同时不得并批（合并会让
    /// 全部 buffer 被 set_udp 成首帧目标）；同目标连续帧仍聚批。
    #[tokio::test]
    async fn xudp_keep_frames_merge_only_with_matching_target() {
        let (server, writes, chunks) = counting_worker();
        let (_lw_r, lw_w) = pipe::new();
        let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
            Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));

        let dest_a = batch_udp_dest();
        let dest_b = Destination::new(
            Address::ipv4(std::net::Ipv4Addr::new(8, 8, 4, 4)),
            Port::new(53),
            Network::UDP,
        );
        let gid = [7u8; 8];
        let mut new_meta = FrameMetadata::new_session(9, dest_a.clone());
        new_meta.set_global_id(gid);
        let mut wire = batch_new_frame_with_data(new_meta, b"p");
        // 同目标连续帧：并批（Keep(a) pending，Keep(a) 并入，缓冲触空落盘）。
        wire.extend(keep_frame_with_target(9, &dest_a, b"x"));
        wire.extend(keep_frame_with_target(9, &dest_a, b"y"));
        // 异目标帧：不开新批也不并入——落盘旧批后逐帧 dispatch。
        wire.extend(keep_frame_with_target(9, &dest_b, b"z"));
        wire.extend(keep_frame_with_target(9, &dest_a, b"w"));

        let mut reader = BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(wire)));
        for _ in 0..5 {
            assert!(server.process_frame(&mut reader, &link_writer).await.expect("frame ok"));
        }

        // New("p") + 同目标批("xy") + 异目标逐帧("z"、"w") = 4 次写。
        assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 4, "异目标帧不得并批");
        let payloads: Vec<Vec<u8>> =
            chunks.lock().iter().map(|c| xudp_payloads(c)).map(|mut v| v.remove(0)).collect();
        assert_eq!(
            payloads,
            vec![b"p".to_vec(), b"xy".to_vec(), b"z".to_vec(), b"w".to_vec()],
            "逐包目标帧的载荷与批次边界"
        );
    }

    /// 控制帧（End）落在批之后：pending 批先落盘再关会话，数据不随批悬挂
    /// 丢失（GH #140 帧序不变）。
    #[tokio::test]
    async fn end_frame_flushes_pending_batch_before_closing_session() {
        let (server, writes, chunks) = counting_worker();
        let (_lw_r, lw_w) = pipe::new();
        let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
            Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));

        let mut wire =
            batch_new_frame_with_data(FrameMetadata::new_session(2, batch_tcp_dest()), b"hi");
        wire.extend(keep_frame_with_data(2, b"a"));
        wire.extend(FrameMetadata::end_session(2).to_bytes().unwrap());
        let mut reader = BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(wire)));
        for _ in 0..3 {
            assert!(server.process_frame(&mut reader, &link_writer).await.expect("frame ok"));
        }

        assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 2, "批在 End 前落盘");
        assert_eq!(*chunks.lock(), vec![b"hi".to_vec(), b"a".to_vec()]);
        assert!(server.session_manager().get(2).await.is_none(), "End 已关会话");
    }

    /// GH #57 回归：close 必须打断 metadata/payload 中途的阻塞读（Go
    /// `Interrupt(w.link.Reader)` 等价）；截断帧仍走错误而非干净关闭。
    mod shutdown_interrupt_tests {
        use tokio::sync::Mutex as AsyncMutex;
        use xray_buf::{pipe, reader::BufferedReader};

        use super::*;

        fn tcp_dest() -> Destination {
            Destination::new(
                Address::new_domain("example.com".to_string()),
                Port::new(443),
                Network::TCP,
            )
        }

        /// 把种子字节写进 pipe 后起一个持阻塞 carrier 读端的 process_frame 任务。
        async fn spawn_frame_task(
            server: &Arc<ServerWorker>,
            wire: Vec<u8>,
        ) -> (tokio::task::JoinHandle<Result<bool, ServerError>>, pipe::Writer) {
            let (r, mut w) = pipe::new();
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(&wire);
            w.write_multi_buffer(mb).await.expect("seed partial frame");
            let mut reader = BufferedReader::new(Box::new(r));
            let (_lw_r, lw_w) = pipe::new();
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));
            let worker = Arc::clone(server);
            (tokio::spawn(async move { worker.process_frame(&mut reader, &link_writer).await }), w)
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn close_interrupts_partial_metadata_body_read() {
            let mut wire = FrameMetadata::new_session(21, tcp_dest()).to_bytes().unwrap();
            wire.truncate(2 + 3); // 完整 length 前缀 + 3B 部分 metadata body

            let server = Arc::new(ServerWorker::new(Arc::new(MockDispatcher)));
            let (task, w) = spawn_frame_task(&server, wire).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!task.is_finished(), "partial metadata body keeps process_frame pending");

            server.close();
            let res = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("close must interrupt the blocked metadata read")
                .expect("frame task did not panic");
            assert!(!res.expect("interrupted frame is a clean stop"));
            drop(w); // 写端活到断言之后：返回来自 done，不是 EOF
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn close_interrupts_partial_payload_read() {
            let meta = FrameMetadata::new_session(22, tcp_dest());
            let mut wire = meta.to_bytes().unwrap();
            let meta_len = wire.len();
            wire.extend_from_slice(&10u16.to_be_bytes());
            wire.extend_from_slice(b"0123456789");
            wire.truncate(meta_len + 2 + 2); // 完整 meta + size 前缀 + 2B 部分 payload

            let server = Arc::new(ServerWorker::new(Arc::new(MockDispatcher)));
            let (task, w) = spawn_frame_task(&server, wire).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!task.is_finished(), "partial payload keeps process_frame pending");

            server.close();
            let res = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("close must interrupt the blocked payload read")
                .expect("frame task did not panic");
            assert!(!res.expect("interrupted frame is a clean stop"));
            drop(w);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn truncated_partial_frame_is_error_not_clean_eof() {
            let mut wire = FrameMetadata::new_session(23, tcp_dest()).to_bytes().unwrap();
            wire.truncate(2 + 3);

            let (r, mut w) = pipe::new();
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(&wire);
            w.write_multi_buffer(mb).await.expect("seed partial frame");
            // pipe 写端没有 Drop 即关闭语义，必须显式 close 才能让读端收 EOF。
            w.close().expect("close pipe");
            drop(w); // 对端在 metadata body 中途关闭 → EOF

            let server = ServerWorker::new(Arc::new(MockDispatcher));
            let mut reader = BufferedReader::new(Box::new(r));
            let (_lw_r, lw_w) = pipe::new();
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));

            let res = server.process_frame(&mut reader, &link_writer).await;
            assert!(
                matches!(res, Err(ServerError::Eof { offset: 3, .. })),
                "truncated metadata body must fail loudly, not look like a clean stop"
            );
        }

        /// GH #120：一个前缀字节都没读到 = 帧边界上的干净 EOF，返回 Ok(false)。
        #[tokio::test]
        async fn empty_carrier_before_new_frame_is_clean_eof() {
            let (r, w) = pipe::new();
            w.close().expect("close pipe");
            drop(w);

            let server = ServerWorker::new(Arc::new(MockDispatcher));
            let mut reader = BufferedReader::new(Box::new(r));
            let (_lw_r, lw_w) = pipe::new();
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));

            let res = server.process_frame(&mut reader, &link_writer).await;
            assert!(matches!(res, Ok(false)), "zero-byte carrier EOF is an orderly shutdown");
        }

        /// GH #120：只收到 2B length 前缀的第 1 个字节即 EOF = 截断帧，不得
        /// 被当作干净关闭（否则协议损坏/传输截断在日志里完全不可见）。
        #[tokio::test]
        async fn one_byte_length_prefix_then_eof_is_truncated_frame() {
            let (r, mut w) = pipe::new();
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(&[0x01u8][..]);
            w.write_multi_buffer(mb).await.expect("seed one prefix byte");
            // pipe 写端没有 Drop 即关闭语义，必须显式 close 才能让读端收 EOF。
            w.close().expect("close pipe");
            drop(w);

            let server = ServerWorker::new(Arc::new(MockDispatcher));
            let mut reader = BufferedReader::new(Box::new(r));
            let (_lw_r, lw_w) = pipe::new();
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(lw_w))));

            let res = server.process_frame(&mut reader, &link_writer).await;
            assert!(
                matches!(res, Err(ServerError::Eof { expected: 2, offset: 1 })),
                "partial length prefix must surface as truncation, not clean EOF: {res:?}"
            );
        }
    }

    /// XUDP e2e：client GlobalID 接线 + server 装配 + 双向收发。
    mod xudp_e2e_tests {
        use tokio::sync::Mutex as AsyncMutex;
        use xray_buf::pipe;

        use super::*;
        use crate::{
            client::{ClientWorker, Link as ClientLink},
            session::ClientStrategy,
        };

        /// UDP 捕获 dispatcher：交出"注入上游响应"的写端与"观察客户端
        /// 上行"的读端（Go 等价：真 UDP socket 两方向）。
        struct UdpCaptureDispatcher {
            tx: tokio::sync::mpsc::UnboundedSender<(Destination, pipe::Writer, pipe::Reader)>,
        }

        #[async_trait::async_trait]
        impl Dispatcher for UdpCaptureDispatcher {
            async fn dispatch(&self, dest: Destination) -> Result<Link, DispatchError> {
                let (r_down, w_down) = pipe::new(); // 上游→客户端：测试持 w_down 注入
                let (up_r, up_w) = pipe::new(); // 客户端→上游：测试持 up_r 观察
                let _ = self.tx.send((dest, w_down, up_r));
                Ok(Link { reader: Box::new(r_down), writer: Box::new(up_w) })
            }
        }

        fn udp_target() -> Destination {
            Destination::new(
                Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                Port::new(53),
                Network::UDP,
            )
        }

        /// ClientWorker ↔ ServerWorker 直连管道拓扑 + UDP 捕获 dispatcher。
        async fn spawn_topology() -> (
            Arc<ClientWorker>,
            Arc<ServerWorker>,
            tokio::sync::mpsc::UnboundedReceiver<(Destination, pipe::Writer, pipe::Reader)>,
        ) {
            let (c_read, s_write) = pipe::new(); // server → client
            let (s_read, c_write) = pipe::new(); // client → server
            let client = ClientWorker::new(
                ClientLink { reader: Box::new(c_read), writer: Box::new(c_write) },
                ClientStrategy::default(),
            );
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            // 缺省 XUDP 表是 worker 私有的（GH #139）：本拓扑与并行用例的
            // 同名 GlobalID 互不可见，无需再显式注入隔离实例。
            let server = Arc::new(ServerWorker::new(Arc::new(UdpCaptureDispatcher { tx })));
            let mut reader = BufferedReader::new(Box::new(s_read));
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(s_write))));
            let monitor_h = server.spawn_monitor(Arc::clone(&link_writer));
            let frame_server = Arc::clone(&server);
            xray_common::testing::spawn("mux-xudp-frame-pump", async move {
                while let Ok(true) = frame_server.process_frame(&mut reader, &link_writer).await {}
                frame_server.close();
                monitor_h.abort();
            });
            (client, server, rx)
        }

        async fn read_all(r: &mut pipe::Reader) -> Vec<u8> {
            let mb = tokio::time::timeout(std::time::Duration::from_secs(3), r.read_multi_buffer())
                .await
                .expect("payload within timeout")
                .expect("read ok");
            let mut out = Vec::new();
            for b in mb.iter() {
                out.extend_from_slice(b.bytes());
            }
            out
        }

        /// 解析 XUDP 帧流为 `(载荷, 逐包目标)` 序列（#123 断言用）。
        fn parse_packets(raw: &[u8]) -> Vec<(Vec<u8>, Option<Destination>)> {
            let mut cur = std::io::Cursor::new(raw);
            let mut pr = xray_xudp::packet::PacketReader::new(&mut cur);
            let mut out = Vec::new();
            while let Ok(Some(p)) = pr.read_packet() {
                out.push((p.data().to_vec(), p.udp_target().cloned()));
            }
            out
        }

        /// 读到至少 `want` 个完整帧（帧可能分批到达）。
        async fn collect_packets(
            r: &mut pipe::Reader,
            want: usize,
        ) -> Vec<(Vec<u8>, Option<Destination>)> {
            let mut raw = Vec::new();
            for _ in 0..20 {
                let got = parse_packets(&raw);
                if got.len() >= want {
                    return got;
                }
                match tokio::time::timeout(Duration::from_secs(3), r.read_multi_buffer()).await {
                    Ok(Ok(mb)) => {
                        for b in mb.iter() {
                            raw.extend_from_slice(b.bytes());
                        }
                    },
                    _ => break,
                }
            }
            parse_packets(&raw)
        }

        /// 验收：XUDP New 后能收发。客户端 dispatch_with_source 按 cone 入站源
        /// 计算 GlobalID（Go client.go:271），服务端装配 XUDP 会话（Go
        /// server.go:247-260：manager session 直绑 dispatch I/O，泵任务读真
        /// I/O 回写 carrier——旧实现孤儿 ms 使上游响应永远回不来）。
        #[tokio::test]
        async fn xudp_new_bidirectional_send_receive() {
            use xray_xudp::GlobalIdInput;

            let (client, server, mut rx) = spawn_topology().await;

            // 客户端：UDP dest + cone 入站源 → GlobalID 随 New 帧下发
            let input = GlobalIdInput {
                source: "udp:10.0.0.1:5400".to_string(),
                source_network: Network::UDP,
                cone: true,
                inbound: "socks".to_string(),
            };
            let gid = xray_xudp::global_id(&input);
            assert_ne!(gid, [0u8; 8], "cone UDP source must yield nonzero GlobalID");

            let (req_rd, req_wr) = pipe::new();
            let (resp_rd, resp_wr) = pipe::new();
            // 先写上行（link 侧表示 = XUDP 帧，t0ls1）→ fetch_input 首读即得数据，
            // New 帧携带内联 data + GlobalID 同批下发（Go XUDP 线形态；空 New
            // 按 Go frame.go:216 语义不带 GlobalID，服务端按普通 packet 路径）。
            let mut req = req_wr;
            req.write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(xudp_frame(
                b"dns-query",
                &udp_target(),
            ))))
            .await
            .expect("write uplink");

            let w = Arc::clone(&client);
            let d = udp_target();
            let task = xray_common::testing::spawn("mux-udp-dispatch", async move {
                w.dispatch_with_source(
                    &d,
                    ClientLink { reader: Box::new(req_rd), writer: Box::new(resp_wr) },
                    Some(&input),
                    None,
                )
                .await
            });

            // 服务端 dispatch UDP 目标 + XUDP 装配完成（Active + mux 接线）
            let (dest, w_down, mut up_r) =
                tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
                    .await
                    .expect("dispatch within timeout")
                    .expect("channel open");
            assert_eq!(dest.network(), Network::UDP);
            assert_eq!(server.active_connections().await, 1, "XUDP session registered");
            let entry =
                server.xudp_manager.get(&gid).await.expect("XUDP entry keyed by client GlobalID");
            assert_eq!(entry.status, XudpStatus::Active, "entry must be Active after assembly");

            // 上行：New 内联 data → 到达"上游"读端（XUDP 帧内载荷逐字节还原）
            let got = read_all(&mut up_r).await;
            assert_eq!(
                xudp_payloads(&got),
                vec![b"dns-query".to_vec()],
                "uplink must reach dispatch target"
            );

            // 下行：上游响应（link 侧表示 = XUDP 帧）→ 泵任务读真 I/O → Keep 帧 → 客户端
            let mut resp = resp_rd;
            let mut pong = w_down;
            pong.write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(xudp_frame(
                b"dns-answer",
                &udp_target(),
            ))))
            .await
            .expect("write downlink");
            let _ = pong.close();
            let back =
                tokio::time::timeout(std::time::Duration::from_secs(3), resp.read_multi_buffer())
                    .await
                    .expect("downlink within timeout")
                    .expect("read ok");
            assert_eq!(
                xudp_payloads(&back.to_vec()),
                vec![b"dns-answer".to_vec()],
                "upstream response must flow back via pump (link 侧为 XUDP 帧)"
            );

            // 收尾：客户端半关闭 → End → server session 摘除
            let _ = req.close();
            let _ = task.await;
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(2), resp.read_multi_buffer())
                    .await;
        }

        /// kgjo：同 GlobalID 重复 New 命中复用——不再调 dispatcher、不建新 session，
        /// 新包数据写旧 session output 沿用同一上行流。
        #[tokio::test]
        async fn xudp_new_same_global_id_reuses_existing_session() {
            use xray_xudp::GlobalIdInput;

            let (_client, server, mut rx) = spawn_topology().await;

            let input = GlobalIdInput {
                source: "udp:10.0.0.99:6500".to_string(),
                source_network: Network::UDP,
                cone: true,
                inbound: "socks".to_string(),
            };
            let gid = xray_xudp::global_id(&input);
            assert_ne!(gid, [0u8; 8]);
            // 手动驱动两次 XUDP New（同 gid）：模拟 Go 端同一 UDP 流被 mux 化
            // 后 client 多个内层请求共享 GlobalID 的语义（XUDP 协议层）。
            for (i, payload) in [b"req-1".as_slice(), b"req-2".as_slice()].iter().enumerate() {
                let mut meta = FrameMetadata::new_session(100 + i as u16, udp_target());
                meta.set_global_id(gid);
                server
                    .handle_xudp_new(
                        &meta,
                        MultiBuffer::from_buffer(Buffer::from_vec(payload.to_vec())),
                        &Arc::new(AsyncMutex::new(None)),
                        gid,
                    )
                    .await
                    .expect("handle_xudp_new");
            }

            // dispatcher 只该被调用一次（首次 New），第二次 hit 复用旧 mux
            let (_dest, _w_down, mut up_r) =
                tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
                    .await
                    .expect("dispatch within timeout")
                    .expect("channel open");
            // 第二次不应再触发 dispatcher.recv（unbounded 单元素已消费）
            assert!(rx.try_recv().is_err(), "second New must reuse, not re-dispatch");
            // 旧上行读端：两条 payload 通过同一管道到达，pipe 在 read_multi_buffer
            // 上一次性返回所有可读字节，故一次 read 就能拿到两个 XUDP 帧（t0ls1：
            // dispatch link 上行恒为 XUDP 帧），拆帧后载荷次序不变。
            // 验证关键：复用路径下 dispatcher 不被第二次调用（try_recv 已断言）。
            let combined = read_all(&mut up_r).await;
            assert_eq!(
                xudp_payloads(&combined),
                vec![b"req-1".to_vec(), b"req-2".to_vec()],
                "both packets arrive at the single upstream via reuse"
            );

            // XUDP entry 仍 Active（hit 路径不重置 status）
            let entry = server.xudp_manager.get(&gid).await.expect("XUDP entry persists");
            assert_eq!(entry.status, XudpStatus::Active);

            // zv9l 验收：hit 重绑后新 sessionID 必须注册进 manager，
            // Keep（新 ID）数据必须到达复用的上游通道
            assert!(
                server.session_manager().get(101).await.is_some(),
                "rebound session must be registered under new ID (bd zv9l)"
            );
            let keep_meta = FrameMetadata::new_session(101, udp_target());
            // 会话在位 ⇒ 不需要 carrier 写端；给个空载体写端占位（本路径不写它）。
            let (_keep_r, keep_w) = pipe::new();
            let keep_link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(keep_w))));
            server
                .handle_status_keep(
                    &keep_meta,
                    MultiBuffer::from_buffer(Buffer::from_vec(b"keep-data".to_vec())),
                    &keep_link_writer,
                )
                .await
                .expect("keep frame processed");
            let tail = read_all(&mut up_r).await;
            assert_eq!(
                xudp_payloads(&tail),
                vec![b"keep-data".to_vec()],
                "Keep with new sessionID must reach the reused upstream (bd zv9l)"
            );
        }

        /// #123：GlobalID hit-rebind 的首包必须按新 New 帧目标裹帧，不得沿用旧会话目标。
        #[tokio::test]
        async fn xudp_hit_rebind_preserves_incoming_target() {
            let (_client, server, mut rx) = spawn_topology().await;
            let a = udp_target();
            let b = Destination::new(
                Address::ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
                Port::new(443),
                Network::UDP,
            );
            let gid = [0x33u8; 8];
            for (session, target, payload) in
                [(300u16, &a, b"one".as_slice()), (301, &b, b"two".as_slice())]
            {
                let mut meta = FrameMetadata::new_session(session, target.clone());
                meta.set_global_id(gid);
                server
                    .handle_xudp_new(
                        &meta,
                        MultiBuffer::from_buffer(Buffer::from_vec(payload.to_vec())),
                        &Arc::new(AsyncMutex::new(None)),
                        gid,
                    )
                    .await
                    .expect("handle_xudp_new");
            }

            let (_dest, _w_down, mut up_r) =
                tokio::time::timeout(Duration::from_secs(3), rx.recv())
                    .await
                    .expect("dispatch within timeout")
                    .expect("channel open");
            let got = collect_packets(&mut up_r, 2).await;
            assert_eq!(
                got,
                vec![(b"one".to_vec(), Some(a)), (b"two".to_vec(), Some(b))],
                "hit-rebind 首包必须携带本帧目标（#123）"
            );
        }

        /// #123：同一 mux packet 会话内多目标数据报的逐包目标双向保留
        /// （A New → B/C Keep；下行响应的 Keep 也各自带目标）。
        #[tokio::test]
        async fn per_packet_destination_survives_mux_carrier_both_directions() {
            let (client, _server, mut rx) = spawn_topology().await;
            let a = udp_target();
            let b = Destination::new(
                Address::ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
                Port::new(443),
                Network::UDP,
            );
            let c = Destination::new(
                Address::ipv6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                Port::new(5353),
                Network::UDP,
            );

            let (req_rd, mut req_wr) = pipe::new();
            let (mut resp_rd, resp_wr) = pipe::new();
            let d = a.clone();
            let w = Arc::clone(&client);
            let task = xray_common::testing::spawn("mux-udp-multi-target", async move {
                w.dispatch(&d, ClientLink { reader: Box::new(req_rd), writer: Box::new(resp_wr) })
                    .await
            });

            // app link 表示 = XUDP 帧：首包 New(A)，后续 Keep(B/C)
            let mut frames = xudp_frame(b"req-a", &a);
            frames.extend_from_slice(&xudp_frame(b"req-b", &b));
            frames.extend_from_slice(&xudp_frame(b"req-c", &c));
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(&frames);
            req_wr.write_multi_buffer(mb).await.expect("write uplink");

            let (dest, mut w_down, mut up_r) =
                tokio::time::timeout(Duration::from_secs(3), rx.recv())
                    .await
                    .expect("dispatch within timeout")
                    .expect("channel open");
            assert_eq!(dest, a, "首包目标决定 dispatch");
            let up = collect_packets(&mut up_r, 3).await;
            assert_eq!(
                up,
                vec![
                    (b"req-a".to_vec(), Some(a.clone())),
                    (b"req-b".to_vec(), Some(b.clone())),
                    (b"req-c".to_vec(), Some(c.clone())),
                ],
                "上行 Keep 帧必须保留各自目标（#123）"
            );

            // 下行：上游按请求目标回响应，客户端拿到的帧目标必须逐包保留
            let mut response = xudp_frame(b"resp-a", &a);
            response.extend_from_slice(&xudp_frame(b"resp-b", &b));
            response.extend_from_slice(&xudp_frame(b"resp-c", &c));
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(&response);
            w_down.write_multi_buffer(mb).await.expect("write downlink");

            let down = collect_packets(&mut resp_rd, 3).await;
            assert_eq!(
                down,
                vec![
                    (b"resp-a".to_vec(), Some(a)),
                    (b"resp-b".to_vec(), Some(b)),
                    (b"resp-c".to_vec(), Some(c)),
                ],
                "下行 Keep 帧必须保留各自目标（#123）"
            );

            let _ = req_wr.close();
            let _ = task.await;
        }
    }

    /// txno④：Reverse-mux portal 写侧 source/local 端到端。
    ///
    /// ClientWorker（portal 侧）`dispatch_with_source` 携带入站 (source,
    /// local) → New 帧线格式含真实元数据 → ServerWorker（bridge 侧，
    /// `with_read_source_and_local`）解析后经 `Dispatcher::dispatch_inbound`
    /// 送达 dispatcher（Go server.go:166-174 ctx 覆写的等价物）。
    /// 此前该通道缺失，帧内恒无 source/local。
    mod reverse_mux_tests {
        use tokio::sync::Mutex as AsyncMutex;
        use xray_buf::pipe;

        use super::*;
        use crate::{
            client::{ClientWorker, Link as ClientLink},
            session::ClientStrategy,
        };

        fn tcp_target() -> Destination {
            Destination::new(
                Address::new_domain("echo.internal".to_string()),
                Port::new(5201),
                Network::TCP,
            )
        }

        fn source_dest() -> Destination {
            Destination::new(
                Address::ipv4(std::net::Ipv4Addr::new(203, 0, 113, 7)),
                Port::new(5555),
                Network::TCP,
            )
        }

        fn local_dest() -> Destination {
            Destination::new(
                Address::ipv4(std::net::Ipv4Addr::new(198, 51, 100, 1)),
                Port::new(443),
                Network::TCP,
            )
        }

        /// 捕获 dispatcher：同时记录 dispatch_inbound 收到的 (source, local)。
        struct InboundCaptureDispatcher {
            tx: tokio::sync::mpsc::UnboundedSender<(
                Destination,
                Option<Destination>,
                Option<Destination>,
            )>,
        }

        #[async_trait::async_trait]
        impl Dispatcher for InboundCaptureDispatcher {
            async fn dispatch(&self, dest: Destination) -> Result<Link, DispatchError> {
                self.dispatch_inbound(dest, None, None).await
            }

            async fn dispatch_inbound(
                &self,
                dest: Destination,
                source: Option<Destination>,
                local: Option<Destination>,
            ) -> Result<Link, DispatchError> {
                let _ = self.tx.send((dest, source.clone(), local.clone()));
                let (ret_r, _ret_w) = pipe::new();
                let (_pay_r, pay_w) = pipe::new();
                Ok(Link { reader: Box::new(ret_r), writer: Box::new(pay_w) })
            }
        }

        #[tokio::test]
        async fn portal_new_frame_carries_real_source_and_local() {
            // ClientWorker ↔ ServerWorker 直连 carrier（portal↔bridge 拓扑）
            let (c_read, s_write) = pipe::new();
            let (s_read, c_write) = pipe::new();
            let client = ClientWorker::new(
                ClientLink { reader: Box::new(c_read), writer: Box::new(c_write) },
                ClientStrategy::default(),
            );
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let server = Arc::new(
                ServerWorker::new(Arc::new(InboundCaptureDispatcher { tx }))
                    .with_read_source_and_local(),
            );
            let mut reader = BufferedReader::new(Box::new(s_read));
            let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(s_write))));
            let monitor_h = server.spawn_monitor(Arc::clone(&link_writer));
            let frame_server = Arc::clone(&server);
            xray_common::testing::spawn("mux-reverse-frame-pump", async move {
                while let Ok(true) = frame_server.process_frame(&mut reader, &link_writer).await {}
                frame_server.close();
                monitor_h.abort();
            });

            // portal 侧派发常规用户连接：上行首包随 New 帧同批发出
            let (_req_rd, req_wr) = pipe::new();
            let (_resp_rd, resp_wr) = pipe::new();
            let mut req = req_wr;
            req.write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(
                b"hello-reverse".to_vec(),
            )))
            .await
            .expect("write uplink");

            let w = Arc::clone(&client);
            let d = tcp_target();
            let task = xray_common::testing::spawn("mux-tcp-dispatch", async move {
                w.dispatch_with_source(
                    &d,
                    ClientLink { reader: Box::new(_req_rd), writer: Box::new(resp_wr) },
                    None,
                    Some((source_dest(), local_dest())),
                )
                .await
            });

            // bridge 侧 dispatcher 收到非空 source/local（此前为 None）
            let (dest, source, local) =
                tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
                    .await
                    .expect("dispatch within timeout")
                    .expect("channel open");
            assert_eq!(dest, tcp_target());
            assert_eq!(source, Some(source_dest()), "source 必须随 New 帧端到端送达");
            assert_eq!(local, Some(local_dest()), "local 必须随 New 帧端到端送达");

            let _ = req.close();
            let _ = task.await;
        }

        /// 对照：未启用 read_source_and_local 的普通 mux 服务端不应走
        /// dispatch_inbound 元数据通道（dispatch 收到 None 即通过）。
        #[tokio::test]
        async fn plain_server_new_frame_has_no_inbound_meta() {
            let mut meta = FrameMetadata::new_session(21, tcp_target());
            meta.set_inbound(source_dest(), local_dest());
            // 普通服务端 read_source_and_local=false：写出端（portal）不会带
            // 元数据的帧按普通格式解析——此处直接验证普通服务端 handle_normal_new
            // 不要求 source/local（帧即便带也不致命）。
            let bytes = meta.to_bytes().unwrap();
            let (parsed, _) = FrameMetadata::read_from_bytes(&bytes).expect("plain parse ok");
            assert!(parsed.source().is_none(), "plain parse 必须不读 source/local");
        }
    }

    /// GH #56/#60：XUDP New 的认领原子性与失败回滚。
    mod xudp_claim_tests {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use tokio::sync::Mutex as AsyncMutex;
        use xray_buf::pipe;

        use super::*;

        fn udp_dest() -> Destination {
            Destination::new(
                Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                Port::new(53),
                Network::UDP,
            )
        }

        /// 可切换失败、计数的 dispatcher。
        struct SwitchDispatcher {
            fail: AtomicBool,
            dispatches: AtomicUsize,
        }

        impl SwitchDispatcher {
            fn new(fail: bool) -> Self {
                Self { fail: AtomicBool::new(fail), dispatches: AtomicUsize::new(0) }
            }
        }

        #[async_trait::async_trait]
        impl Dispatcher for SwitchDispatcher {
            async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
                self.dispatches.fetch_add(1, Ordering::SeqCst);
                if self.fail.load(Ordering::SeqCst) {
                    return Err(DispatchError::NoRoute("switch: fail".to_string()));
                }
                let (ret_r, _ret_w) = pipe::new();
                let (_pay_r, pay_w) = pipe::new();
                Ok(Link { reader: Box::new(ret_r), writer: Box::new(pay_w) })
            }
        }

        /// dispatch 成功但上游写端恒失败的 link（首包写失败路径）。
        struct FailingWriter;

        impl xray_buf::io::Writer for FailingWriter {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> std::pin::Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>>
            {
                Box::pin(async { Err(xray_buf::io::Error::WriteError("boom".to_string())) })
            }
        }

        struct WriteFailingDispatcher;

        #[async_trait::async_trait]
        impl Dispatcher for WriteFailingDispatcher {
            async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
                let (ret_r, _ret_w) = pipe::new();
                Ok(Link { reader: Box::new(ret_r), writer: Box::new(FailingWriter) })
            }
        }

        /// 写恒失败、可观测 shutdown 的旧上游输出（GH #59 失败重绑路径）。
        struct RecordingWriter {
            shutdown: Arc<AtomicBool>,
        }

        impl xray_buf::io::Writer for RecordingWriter {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> std::pin::Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>>
            {
                Box::pin(async { Err(xray_buf::io::Error::WriteError("boom".to_string())) })
            }

            fn shutdown(&self) {
                self.shutdown.store(true, Ordering::SeqCst);
            }
        }

        fn xudp_new(gid: [u8; 8], sid: u16) -> (FrameMetadata, MultiBuffer) {
            xudp_new_payload(gid, sid, b"probe")
        }

        fn xudp_new_payload(
            gid: [u8; 8],
            sid: u16,
            payload: &[u8],
        ) -> (FrameMetadata, MultiBuffer) {
            let mut meta = FrameMetadata::new_session(sid, udp_dest());
            meta.set_global_id(gid);
            (meta, MultiBuffer::from_buffer(Buffer::from_vec(payload.to_vec())))
        }

        /// 可观测上游 dispatcher：交回 (上游读端, 上游写端=会话 input 的写端)。
        struct ObservedDispatcher {
            links: tokio::sync::mpsc::UnboundedSender<(pipe::Reader, pipe::Writer)>,
        }

        #[async_trait::async_trait]
        impl Dispatcher for ObservedDispatcher {
            async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
                let (ret_r, ret_w) = pipe::new();
                let (pay_r, pay_w) = pipe::new();
                let _ = self.links.send((pay_r, ret_w));
                Ok(Link { reader: Box::new(ret_r), writer: Box::new(pay_w) })
            }
        }

        /// 可门控 carrier 写端：记录每次写出的原始帧；`release` 置位前每个写挂起
        /// ——把旧输出泵钉在「已读到载荷、尚未写完 carrier」。
        struct GatedCarrierWriter {
            writes: Arc<parking_lot::Mutex<Vec<Vec<u8>>>>,
            write_started: Arc<tokio::sync::Notify>,
            release: tokio::sync::watch::Receiver<bool>,
        }

        impl xray_buf::io::Writer for GatedCarrierWriter {
            fn write_multi_buffer<'a>(
                &'a mut self,
                mb: MultiBuffer,
            ) -> std::pin::Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>>
            {
                let writes = Arc::clone(&self.writes);
                let started = Arc::clone(&self.write_started);
                let mut release = self.release.clone();
                Box::pin(async move {
                    let mut bytes = Vec::new();
                    for b in mb.iter() {
                        bytes.extend_from_slice(b.bytes());
                    }
                    writes.lock().push(bytes);
                    started.notify_one();
                    while !*release.borrow() {
                        if release.changed().await.is_err() {
                            break;
                        }
                    }
                    Ok(())
                })
            }
        }

        async fn read_with_deadline(reader: &mut pipe::Reader, what: &str) -> Vec<u8> {
            let mb = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
                .await
                .unwrap_or_else(|_| panic!("{what}: no data within deadline"))
                .expect("upstream read");
            let mut bytes = Vec::new();
            for b in mb.iter() {
                bytes.extend_from_slice(b.bytes());
            }
            bytes
        }

        /// GH #119：旧泵已读到载荷、卡在 carrier 写时，重绑必须等它退出再转移
        /// I/O——新会话不得先注册（旧 ID 的 Keep/End 不得在新 ID 之后落地）。
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn rebind_waits_for_old_output_pump_before_transferring_io() {
            let manager = Arc::new(XUDPManager::new());
            let (links_tx, mut links_rx) = tokio::sync::mpsc::unbounded_channel();
            let worker = Arc::new(
                ServerWorker::new(Arc::new(ObservedDispatcher { links: links_tx }))
                    .with_xudp_manager(manager.clone()),
            );
            let gid = [0x71; 8];

            let writes = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let write_started = Arc::new(tokio::sync::Notify::new());
            let (release_tx, release_rx) = tokio::sync::watch::channel(false);
            let iface: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
                Arc::new(AsyncMutex::new(Some(Box::new(GatedCarrierWriter {
                    writes: Arc::clone(&writes),
                    write_started: Arc::clone(&write_started),
                    release: release_rx,
                }))));

            // 旧会话（session 1）：New 建会话 + 上游 link
            let (meta, data) = xudp_new_payload(gid, 1, b"old-first");
            worker.handle_xudp_new(&meta, data, &iface, gid).await.expect("initial XUDP New");
            let (mut upstream, mut input_w) = links_rx.recv().await.expect("upstream link");
            // t0ls1：上游 link 上行 = XUDP 帧（边界转换），载荷逐字节还原后断言。
            assert_eq!(
                xudp_payloads(&read_with_deadline(&mut upstream, "first packet").await),
                vec![b"old-first".to_vec()]
            );

            // 旧泵读到载荷，卡在 carrier 写（会话 input 已做 XUDP 边界转换 ⇒ 喂帧）
            let response = MultiBuffer::from_buffer(Buffer::from_vec(xudp_frame(
                b"old-response",
                &udp_dest(),
            )));
            input_w.write_multi_buffer(response).await.expect("feed old upstream response");
            tokio::time::timeout(Duration::from_secs(2), write_started.notified())
                .await
                .expect("old pump must reach the carrier write");

            // 同一 GlobalID 的第二次 New = hit rebind（新 session 2）
            let (rebind_meta, rebind_data) = xudp_new_payload(gid, 2, b"rebind-first");
            let rebind_worker = Arc::clone(&worker);
            let rebind_iface = Arc::clone(&iface);
            let rebind = tokio::spawn(async move {
                rebind_worker.handle_xudp_new(&rebind_meta, rebind_data, &rebind_iface, gid).await
            });

            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !rebind.is_finished(),
                "rebind must wait for the old pump to quiesce before moving I/O (GH #119)"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(100), upstream.read_multi_buffer())
                    .await
                    .is_err(),
                "rebind must not write the first packet upstream before the old pump exits"
            );

            release_tx.send(true).expect("release gate");
            tokio::time::timeout(Duration::from_secs(2), rebind)
                .await
                .expect("rebind completes after old pump exits")
                .expect("rebind task")
                .expect("rebind ok");

            assert!(worker.session_manager().get(1).await.is_none(), "old session detached");
            assert!(
                worker.session_manager().get(2).await.is_some(),
                "replacement session registered"
            );
            assert_eq!(
                xudp_payloads(&read_with_deadline(&mut upstream, "rebind first packet").await),
                vec![b"rebind-first".to_vec()],
                "successful rebind still carries the first packet to the existing upstream"
            );

            // 旧泵只写出「数据帧 + End 帧」，且都在新会话注册前完成（awaited above）。
            let writes = writes.lock();
            let ids: Vec<(u16, SessionStatus)> = writes
                .iter()
                .map(|bytes| {
                    let (meta, _) =
                        FrameMetadata::read_from_bytes(bytes).expect("carrier frame parses");
                    (meta.session_id(), meta.session_status())
                })
                .collect();
            assert_eq!(
                ids,
                vec![(1, SessionStatus::Keep), (1, SessionStatus::End)],
                "old pump frames must all precede the transferred I/O (GH #119)"
            );
        }

        fn link_writer() -> Arc<AsyncMutex<Option<Box<dyn Writer>>>> {
            let (_r, w) = pipe::new();
            Arc::new(AsyncMutex::new(Some(Box::new(w))))
        }

        /// GH #60：dispatch 失败必须回滚认领条目，后续 New 能恢复。
        #[tokio::test]
        async fn xudp_dispatch_failure_rolls_back_claim() {
            let dispatcher = Arc::new(SwitchDispatcher::new(true));
            let manager = Arc::new(XUDPManager::new());
            let worker = ServerWorker::new(dispatcher.clone()).with_xudp_manager(manager.clone());
            let gid = [0x51; 8];

            let (meta, data) = xudp_new(gid, 1);
            let err = worker.handle_xudp_new(&meta, data, &link_writer(), gid).await;
            assert!(err.is_err(), "dispatch failure surfaces");
            assert!(manager.get(&gid).await.is_none(), "dispatch failure must not poison GlobalID");

            dispatcher.fail.store(false, Ordering::SeqCst);
            let (meta, data) = xudp_new(gid, 1);
            worker
                .handle_xudp_new(&meta, data, &link_writer(), gid)
                .await
                .expect("retry after rollback");
            assert_eq!(manager.get(&gid).await.unwrap().status, XudpStatus::Active);
        }

        /// GH #67（bd mr4dh）：XUDP New 首包写失败 = 会话级失败，不拆 carrier；
        /// claim 回滚，后续同 GlobalID New 可重试（GH #60 回滚仍成立）。
        #[tokio::test]
        async fn xudp_initial_write_failure_is_session_local() {
            let manager = Arc::new(XUDPManager::new());
            let worker = ServerWorker::new(Arc::new(WriteFailingDispatcher))
                .with_xudp_manager(manager.clone());
            let gid = [0x52; 8];

            let (meta, data) = xudp_new(gid, 2);
            worker
                .handle_xudp_new(&meta, data, &link_writer(), gid)
                .await
                .expect("initial write failure must not tear down the carrier");
            assert!(manager.get(&gid).await.is_none(), "write failure must roll the claim back");
            assert_eq!(
                worker.active_connections().await,
                0,
                "failed XUDP session must not stay registered"
            );
        }

        /// GH #59：hit 重绑首包写失败必须回收已 detach 的旧上游——即便随后的
        /// 重建 dispatch 也失败、GlobalID 条目被回滚 unregister，旧 I/O 不得泄漏。
        #[tokio::test]
        async fn failed_hit_rebind_interrupts_old_upstream() {
            use xray_buf::{reader::BufferedReader, writer::BufferedWriter};

            let shutdown = Arc::new(AtomicBool::new(false));
            let manager = Arc::new(XUDPManager::new());
            // dispatcher 恒失败：重建失败 + 条目回滚，正是旧 I/O 泄漏场景。
            let worker = ServerWorker::new(Arc::new(SwitchDispatcher::new(true)))
                .with_xudp_manager(manager.clone());
            let gid = [0x55; 8];

            // Active XUDP 会话：input 可观测中断，output 恒写失败。
            let (in_r, _in_w) = pipe::new();
            let old_reader = BufferedReader::new(Box::new(in_r));
            let interrupt = old_reader.interrupt_handle();
            let old_session = Arc::new(Session::new(60, TransferType::Packet));
            old_session.set_input(old_reader).await.ok().expect("fresh session is never closed");
            old_session
                .set_output(BufferedWriter::new(Box::new(RecordingWriter {
                    shutdown: Arc::clone(&shutdown),
                })))
                .await
                .ok()
                .expect("fresh session is never closed");

            let mut claim = manager.claim(&gid).await.expect("claim vacant GlobalID");
            let mut xudp = claim.xudp().clone();
            xudp.status = XudpStatus::Active;
            xudp.set_mux(&old_session);
            old_session.set_xudp(xudp.clone(), Arc::clone(&manager)).await;
            claim.commit(xudp);

            let (meta, data) = xudp_new(gid, 60);
            let _ = worker.handle_xudp_new(&meta, data, &link_writer(), gid).await;

            assert!(interrupt.is_interrupted(), "detached old input must be interrupted");
            assert!(shutdown.load(Ordering::SeqCst), "detached old output must be shut down");
            assert!(
                manager.get(&gid).await.is_none(),
                "claim rolled back after replacement dispatch failure"
            );
        }

        /// GH #60：session 注册失败（manager 已关）回滚认领。
        #[tokio::test]
        async fn xudp_session_add_failure_rolls_back_claim() {
            let manager = Arc::new(XUDPManager::new());
            let worker = ServerWorker::new(Arc::new(SwitchDispatcher::new(false)))
                .with_xudp_manager(manager.clone());
            worker.session_manager().close().await;
            let gid = [0x53; 8];

            let (meta, data) = xudp_new(gid, 3);
            let err = worker.handle_xudp_new(&meta, data, &link_writer(), gid).await;
            assert!(
                matches!(err, Err(ServerError::SessionAddFailed(_))),
                "closed session manager must fail the add"
            );
            assert!(manager.get(&gid).await.is_none(), "add failure must roll the claim back");
        }

        /// GH #56：另一 carrier 认领中时本 carrier 走冲突分支——不 dispatch、
        /// 不建会话、回 Ok（Go server.go:207-213 语义）。
        #[tokio::test]
        async fn xudp_new_conflicts_while_another_carrier_initializes() {
            let dispatcher = Arc::new(SwitchDispatcher::new(false));
            let manager = Arc::new(XUDPManager::new());
            let worker = ServerWorker::new(dispatcher.clone()).with_xudp_manager(manager.clone());
            let gid = [0x54; 8];
            let (meta, data) = xudp_new(gid, 4);

            let held = manager.claim(&gid).await.expect("other carrier holds the claim");
            worker
                .handle_xudp_new(&meta, data, &link_writer(), gid)
                .await
                .expect("conflict is not an error (Go semantics)");
            assert_eq!(
                dispatcher.dispatches.load(Ordering::SeqCst),
                0,
                "conflicting carrier must not dispatch"
            );
            assert_eq!(worker.active_connections().await, 0, "conflict must not create a session");
            drop(held);
        }
    }

    mod carrier_scheduler_tests {
        use std::{
            future::Future,
            pin::Pin,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::Duration,
        };

        use parking_lot::Mutex as SyncMutex;
        use tokio::sync::{Mutex as AsyncMutex, Semaphore};
        use xray_buf::{
            buffer::Buffer, multi::MultiBuffer, pipe, reader::BufferedReader,
            writer::BufferedWriter,
        };

        use super::*;

        type Slot = Arc<AsyncMutex<Option<Box<dyn Writer>>>>;

        async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                if cond() {
                    return;
                }
                assert!(std::time::Instant::now() < deadline, "timed out waiting for {what}");
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }

        struct PendingCarrier {
            started: Arc<AtomicBool>,
            dropped: Arc<AtomicBool>,
        }

        impl Writer for PendingCarrier {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                self.started.store(true, Ordering::SeqCst);
                Box::pin(std::future::pending())
            }
        }

        impl Drop for PendingCarrier {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        /// GH #140：底层写永久 pending 时调用 ServerWorker::close，必须带外中止
        /// writer、让 monitor 在限时内完成并取出/释放 carrier 槽（不抢槽锁）。
        #[tokio::test]
        async fn worker_close_interrupts_pending_carrier_write_and_monitor_completes() {
            let started = Arc::new(AtomicBool::new(false));
            let dropped = Arc::new(AtomicBool::new(false));
            let worker = Arc::new(ServerWorker::new(Arc::new(MockDispatcher)));
            let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(PendingCarrier {
                started: Arc::clone(&started),
                dropped: Arc::clone(&dropped),
            }))));
            let monitor = worker.spawn_monitor(Arc::clone(&slot));

            let keep_worker = Arc::clone(&worker);
            let keep_slot = Arc::clone(&slot);
            let keep_task = tokio::spawn(async move {
                let meta = FrameMetadata::keep_with_udp_target(42, udp_dest());
                keep_worker
                    .handle_status_keep(
                        &meta,
                        MultiBuffer::from_buffer(Buffer::from_vec(b"x".to_vec())),
                        &keep_slot,
                    )
                    .await
            });
            wait_until("carrier write pending", || {
                started.load(Ordering::SeqCst) && worker.lanes.stats().in_flight
            })
            .await;

            worker.close();
            tokio::time::timeout(Duration::from_secs(2), keep_task)
                .await
                .expect("unknown-session Keep must not hang after worker close")
                .expect("keep task join")
                .expect("unknown-session Keep still reports carrier protocol success");
            tokio::time::timeout(Duration::from_secs(2), async {
                wait_until("monitor task completion", || monitor.is_finished()).await;
            })
            .await
            .expect("monitor must complete within bounded deadline after close");

            assert!(dropped.load(Ordering::SeqCst), "pending carrier writer must be dropped");
            assert!(slot.lock().await.is_none(), "carrier writer slot must be emptied");
            assert!(worker.lanes.stats().aborted, "carrier must be marked aborted");
            monitor.abort();
        }

        struct AlwaysFailingOutput;

        impl Writer for AlwaysFailingOutput {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                Box::pin(async {
                    Err(xray_buf::io::Error::WriteError("downstream boom".to_string()))
                })
            }
        }

        struct RecordingOutput(Arc<SyncMutex<Vec<u8>>>);

        impl Writer for RecordingOutput {
            fn write_multi_buffer<'a>(
                &'a mut self,
                mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                let bytes = Arc::clone(&self.0);
                Box::pin(async move {
                    for buf in mb.iter() {
                        bytes.lock().extend_from_slice(buf.bytes());
                    }
                    Ok(())
                })
            }
        }

        fn raw_keep_meta(sid: u16) -> FrameMetadata {
            FrameMetadata::keep_with_udp_target(sid, udp_dest())
        }

        /// GH #140：Keep 写下游失败 = 该会话局部终结失败（有结构化原因，可观测），
        /// 无关会话与同 carrier 的帧写继续可用（不毒化 Carrier）。
        #[tokio::test]
        async fn destination_write_failure_is_session_local_and_recorded() {
            let worker = ServerWorker::new(Arc::new(MockDispatcher));

            let session_a = Session::new(5, TransferType::Stream);
            let mut output_a = BufferedWriter::new(Box::new(AlwaysFailingOutput));
            output_a.set_buffered(false).await.expect("disable buffering");
            session_a.set_output(output_a).await.ok().expect("fresh session");
            let session_a = worker.session_manager().add(session_a).await.expect("add A");

            let sink = Arc::new(SyncMutex::new(Vec::new()));
            let session_b = Session::new(6, TransferType::Stream);
            let mut output_b = BufferedWriter::new(Box::new(RecordingOutput(Arc::clone(&sink))));
            output_b.set_buffered(false).await.expect("disable buffering");
            session_b.set_output(output_b).await.ok().expect("fresh session");
            let session_b = worker.session_manager().add(session_b).await.expect("add B");

            let (carrier_r, carrier_w) = pipe::new();
            let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(carrier_w))));

            // A 写失败：会话局部关闭 + 记录 DestinationWrite，不影响 B
            worker
                .handle_status_keep(
                    &raw_keep_meta(5),
                    MultiBuffer::from_buffer(Buffer::from_vec(b"fail".to_vec())),
                    &slot,
                )
                .await
                .expect("destination failure is not a carrier error");
            assert!(session_a.is_closed(), "failed destination must close only that session");
            match session_a.failure() {
                Some(SessionFailure::DestinationWrite(msg)) => {
                    assert!(
                        msg.contains("downstream boom"),
                        "failure must retain cause, got {msg}"
                    );
                },
                other => panic!("expected DestinationWrite terminal cause, got {other:?}"),
            }
            assert!(worker.session_manager().get(5).await.is_none());

            // B 仍开放且可写
            worker
                .handle_status_keep(
                    &raw_keep_meta(6),
                    MultiBuffer::from_buffer(Buffer::from_vec(b"ok".to_vec())),
                    &slot,
                )
                .await
                .expect("unrelated keep");
            assert!(!session_b.is_closed(), "unrelated session on same carrier must stay open");
            assert!(session_b.failure().is_none());
            assert_eq!(&sink.lock()[..], b"ok");

            // Carrier 写端仍可用：未知会话 Keep 的 End 帧正常落盘
            worker
                .handle_status_keep(
                    &raw_keep_meta(77),
                    MultiBuffer::from_buffer(Buffer::from_vec(b"x".to_vec())),
                    &slot,
                )
                .await
                .expect("carrier remains usable");
            let mut reader = BufferedReader::new(Box::new(carrier_r));
            let mut head = [0u8; 2];
            let mut off = 0;
            while off < head.len() {
                let n = reader.read(&mut head[off..]).await.expect("read End header");
                assert!(n > 0, "End header must be present");
                off += n;
            }
            let meta_len = u16::from_be_bytes(head) as usize;
            let mut buf = vec![0u8; meta_len + 2];
            buf[..2].copy_from_slice(&head);
            let mut off = 0;
            while off < meta_len {
                let n = reader.read(&mut buf[2 + off..]).await.expect("read End meta");
                assert!(n > 0, "End meta must be present");
                off += n;
            }
            let (end_meta, _) = FrameMetadata::read_from_bytes(&buf).expect("parse End");
            assert_eq!(end_meta.session_status(), SessionStatus::End);
            assert_eq!(end_meta.session_id(), 77);
            let stats = worker.lanes.stats();
            assert!(!stats.poisoned, "session-local failure must not poison carrier");
            assert_eq!(stats.written_frames, 1);
        }

        struct PendingReader;

        impl Reader for PendingReader {
            fn read_multi_buffer(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>>
            {
                Box::pin(std::future::pending())
            }
        }

        /// GH #140：服务端输出泵的 End 帧写失败必须保留为会话终结失败，
        /// 不得 `let _ = close()` 静默吞掉。
        #[tokio::test]
        async fn server_end_write_failure_is_retained_as_terminal_error() {
            let worker = ServerWorker::new(Arc::new(MockDispatcher));
            let session = Arc::new(Session::new(9, TransferType::Stream));
            session
                .set_input(BufferedReader::new(Box::new(PendingReader)))
                .await
                .ok()
                .expect("fresh session");
            let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(AlwaysFailingOutput))));
            let session_for_pump = Arc::clone(&session);
            let lanes = Arc::clone(&worker.lanes);
            #[allow(clippy::disallowed_methods, reason = "测试：输出泵任务句柄")]
            let pump = tokio::spawn(async move {
                ServerWorker::handle_session_output(session_for_pump, slot, lanes).await;
            });

            session.close().await;
            tokio::time::timeout(Duration::from_secs(2), pump)
                .await
                .expect("pump must exit after session close")
                .expect("pump join");
            match session.failure() {
                Some(SessionFailure::EndWrite(msg)) => {
                    assert!(msg.contains("boom"), "End write failure must retain cause, got {msg}");
                },
                other => panic!("expected EndWrite terminal cause, got {other:?}"),
            }
        }

        struct GatedCarrierWriter {
            permits: Arc<Semaphore>,
            statuses: Arc<SyncMutex<Vec<u8>>>,
        }

        impl Writer for GatedCarrierWriter {
            fn write_multi_buffer<'a>(
                &'a mut self,
                mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                let status =
                    mb.iter().next().and_then(|buf| buf.bytes().get(4).copied()).unwrap_or(0);
                self.statuses.lock().push(status);
                let permits = Arc::clone(&self.permits);
                Box::pin(async move {
                    let permit = permits.acquire().await.expect("permit semaphore stays open");
                    permit.forget();
                    Ok(())
                })
            }
        }

        /// GH #140：#119 重绑静默点必须等旧输出泵的 End 帧**本地写回执**，
        /// 新泵才允许在转移来的 I/O 上开始（否则旧 ID End 落在新泵之后）。
        #[tokio::test]
        async fn rebind_waits_for_old_end_write_receipt_before_new_pump_source() {
            let worker = ServerWorker::new(Arc::new(MockDispatcher));
            let session = Arc::new(Session::new(7, TransferType::Stream));
            let (in_r, mut in_w) = pipe::new();
            session
                .set_input(BufferedReader::new(Box::new(in_r)))
                .await
                .ok()
                .expect("fresh session");
            in_w.write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(
                b"payload".to_vec(),
            )))
            .await
            .expect("queue session payload");

            let permits = Arc::new(Semaphore::new(0));
            let statuses = Arc::new(SyncMutex::new(Vec::new()));
            let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(GatedCarrierWriter {
                permits: Arc::clone(&permits),
                statuses: Arc::clone(&statuses),
            }))));
            let pump_done = ServerWorker::register_output_pump(&session).await;
            ServerWorker::spawn_session_output(
                &session,
                Arc::clone(&slot),
                Arc::clone(&worker.lanes),
                pump_done,
            )
            .await;
            wait_until("output pump started Keep write", || statuses.lock().len() == 1).await;

            session.close().await;
            let wait_session = Arc::clone(&session);
            #[allow(clippy::disallowed_methods, reason = "测试：等待旧泵退出任务")]
            let waiter = tokio::spawn(async move {
                wait_session.wait_output_pump_done().await;
                true
            });
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            assert!(!waiter.is_finished(), "pump still blocked on Keep write receipt");

            permits.add_permits(1);
            wait_until("End write started", || statuses.lock().len() == 2).await;
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            assert!(
                !waiter.is_finished(),
                "pump_done must wait for the End frame local-write receipt"
            );

            permits.add_permits(1);
            let exited = tokio::time::timeout(Duration::from_secs(2), waiter)
                .await
                .expect("pump exits once End write receipt lands")
                .expect("waiter join");
            assert!(exited);
            assert_eq!(
                statuses.lock().clone(),
                vec![SessionStatus::Keep.to_byte(), SessionStatus::End.to_byte()],
                "old session emits Keep then End in order"
            );
        }
    }

    /// A1 子流直派（bd 5nzi5）：直派分叉 / 管道回退 / End 序 / 毒帧隔离 /
    /// close 收敛的行为级测试。链路 = handle_normal_new（直派分叉点）→ 会话
    /// 泵（回程批帧）→ carrier 写端（帧序记录）。
    mod direct_dispatch_tests {
        use std::{
            future::Future,
            pin::Pin,
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
            time::Duration,
        };

        use parking_lot::Mutex as SyncMutex;
        use tokio::sync::Mutex as AsyncMutex;
        use xray_buf::{buffer::Buffer, multi::MultiBuffer, pipe, reader::BufferedReader};

        use super::*;

        fn tcp_target() -> Destination {
            Destination::new(
                Address::ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                Port::new(8080),
                Network::TCP,
            )
        }

        fn keep_meta_with_data(sid: u16) -> FrameMetadata {
            let mut option = xray_common::bitmask::Bitmask::default();
            option.set(crate::frame::OPTION_DATA);
            FrameMetadata::new(sid, SessionStatus::Keep, option)
        }

        type Slot = Arc<AsyncMutex<Option<Box<dyn Writer>>>>;
        type Chunks = Arc<SyncMutex<Vec<Vec<u8>>>>;

        async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                if cond() {
                    return;
                }
                assert!(std::time::Instant::now() < deadline, "timed out waiting for {what}");
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }

        struct RecordingOutput(Chunks);

        impl Writer for RecordingOutput {
            fn write_multi_buffer<'a>(
                &'a mut self,
                mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                let chunks = Arc::clone(&self.0);
                Box::pin(async move {
                    let mut all = Vec::new();
                    for buf in mb.iter() {
                        all.extend_from_slice(buf.bytes());
                    }
                    chunks.lock().push(all);
                    Ok(())
                })
            }
        }

        struct AlwaysFailingOutput;

        impl Writer for AlwaysFailingOutput {
            fn write_multi_buffer<'a>(
                &'a mut self,
                _mb: MultiBuffer,
            ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
                Box::pin(async { Err(xray_buf::io::Error::WriteError("direct boom".to_string())) })
            }
        }

        /// 直派 dispatcher：`decline=true` 时 dispatch_direct 返回 None（回退分支）；
        /// 否则命中并返回预存的回程读端 + 记录型直派写端（可配置恒败）。
        /// 管道路径（dispatch）恒可用并计数——回退分支的等价功能断言面。
        struct DirectPickDispatcher {
            decline: bool,
            fail_direct_writer: bool,
            direct_hits: Arc<AtomicUsize>,
            fallback_hits: Arc<AtomicUsize>,
            direct_uplink: Chunks,
            direct_reader_slot: SyncMutex<Option<pipe::Reader>>,
            fallback_uplink: Chunks,
            fallback_keepers: SyncMutex<Vec<pipe::Writer>>,
        }

        #[async_trait::async_trait]
        impl Dispatcher for DirectPickDispatcher {
            async fn dispatch_direct(
                &self,
                _dest: Destination,
            ) -> Result<Option<Link>, DispatchError> {
                if self.decline {
                    return Ok(None);
                }
                self.direct_hits.fetch_add(1, Ordering::SeqCst);
                let reader = self
                    .direct_reader_slot
                    .lock()
                    .take()
                    .expect("direct reader consumed once per test");
                let writer: Box<dyn Writer> = if self.fail_direct_writer {
                    Box::new(AlwaysFailingOutput)
                } else {
                    Box::new(RecordingOutput(Arc::clone(&self.direct_uplink)))
                };
                Ok(Some(Link { reader: Box::new(reader), writer }))
            }

            async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
                self.fallback_hits.fetch_add(1, Ordering::SeqCst);
                let (ret_r, ret_w) = pipe::new();
                self.fallback_keepers.lock().push(ret_w);
                Ok(Link {
                    reader: Box::new(ret_r),
                    writer: Box::new(RecordingOutput(Arc::clone(&self.fallback_uplink))),
                })
            }
        }

        /// 读一条 carrier 帧：[2B meta 长度 + meta body]（read_from_bytes 输入
        /// 契约 = 前缀 + body，writer.rs 帧测试同款）[+ 2B payload 长度 + payload]。
        async fn read_frame(reader: &mut BufferedReader) -> (FrameMetadata, Vec<u8>) {
            let mut head = [0u8; 2];
            reader.read_exact_into_test(&mut head).await;
            let meta_len = u16::from_be_bytes(head) as usize;
            let mut meta_buf = vec![0u8; meta_len + 2];
            meta_buf[..2].copy_from_slice(&head);
            reader.read_exact_into_test(&mut meta_buf[2..]).await;
            let (meta, _) =
                FrameMetadata::read_from_bytes(&meta_buf).expect("parse carrier frame meta");
            let payload = if meta.has_data() {
                let mut size = [0u8; 2];
                reader.read_exact_into_test(&mut size).await;
                let n = u16::from_be_bytes(size) as usize;
                let mut payload = vec![0u8; n];
                reader.read_exact_into_test(&mut payload).await;
                payload
            } else {
                Vec::new()
            };
            (meta, payload)
        }

        /// BufferedReader 上的测试专用精确读（read 返回 Ok(0) = 截断失败）。
        trait ExactReadTest {
            async fn read_exact_into_test(&mut self, dst: &mut [u8]);
        }

        impl ExactReadTest for BufferedReader {
            async fn read_exact_into_test(&mut self, dst: &mut [u8]) {
                let mut off = 0;
                while off < dst.len() {
                    let n = self.read(&mut dst[off..]).await.expect("carrier frame read");
                    assert!(n > 0, "carrier frame truncated at offset {off}");
                    off += n;
                }
            }
        }

        /// 验收：直派命中时 New 内联 data 直落直派写端（不经 pipe/桥），回程
        /// 数据由会话泵批帧进 carrier，End 帧在最后一个数据帧之后落盘（帧序）。
        #[tokio::test]
        async fn direct_dispatch_streams_new_payload_then_keep_and_end() {
            let direct_uplink: Chunks = Arc::new(SyncMutex::new(Vec::new()));
            let direct_hits = Arc::new(AtomicUsize::new(0));
            let fallback_hits = Arc::new(AtomicUsize::new(0));
            let (backfill_r, mut backfill_w) = pipe::new();
            let disp = Arc::new(DirectPickDispatcher {
                decline: false,
                fail_direct_writer: false,
                direct_hits: Arc::clone(&direct_hits),
                fallback_hits: Arc::clone(&fallback_hits),
                direct_uplink: Arc::clone(&direct_uplink),
                direct_reader_slot: SyncMutex::new(Some(backfill_r)),
                fallback_uplink: Arc::new(SyncMutex::new(Vec::new())),
                fallback_keepers: SyncMutex::new(Vec::new()),
            });
            let worker = Arc::new(ServerWorker::new(Arc::clone(&disp) as Arc<dyn Dispatcher>));
            // carrier 写端 = pipe：读端阻塞读帧（数据未到挂等，天然免轮询）。
            let (carrier_r, carrier_w) = pipe::new();
            let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(carrier_w))));

            let meta = FrameMetadata::new_session(9, tcp_target());
            worker
                .handle_normal_new(
                    &meta,
                    MultiBuffer::from_buffer(Buffer::from_vec(b"hello".to_vec())),
                    &slot,
                )
                .await
                .expect("normal new via direct dispatch");

            assert_eq!(direct_hits.load(Ordering::SeqCst), 1, "direct path must be taken");
            assert_eq!(fallback_hits.load(Ordering::SeqCst), 0, "pipe path must not run");
            wait_until("New inline data lands on direct writer", || {
                !direct_uplink.lock().is_empty()
            })
            .await;
            assert_eq!(direct_uplink.lock().concat(), b"hello", "New data goes to direct writer");

            // 回程注入 → 泵批帧 → carrier Keep 帧。必须先等回程被消费（Keep 已
            // 落 carrier 读端）再关会话，否则 done select 可能抢在 read 前退出、
            // 回程丢失、首帧变 End（时序竞态）。
            backfill_w
                .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(b"pong".to_vec())))
                .await
                .expect("inject upstream response");
            let mut reader = BufferedReader::new(Box::new(carrier_r));
            let (keep_meta, keep_payload) =
                tokio::time::timeout(Duration::from_secs(2), read_frame(&mut reader))
                    .await
                    .expect("keep frame must land within 2s");
            assert_eq!(keep_meta.session_id(), 9);
            assert_eq!(keep_meta.session_status(), SessionStatus::Keep);
            assert_eq!(keep_payload, b"pong", "upstream response forwarded via pump");

            // 会话 End：泵退出前写 End 帧（最后一个数据帧之后）。
            let end_meta = FrameMetadata::new(9, SessionStatus::End, Default::default());
            worker.handle_status_end(&end_meta).await.expect("status end");

            let (end_frame_meta, end_payload) = read_frame(&mut reader).await;
            assert_eq!(end_frame_meta.session_status(), SessionStatus::End);
            assert_eq!(end_frame_meta.session_id(), 9);
            assert!(end_payload.is_empty(), "End frame carries no payload");

            // 泵已写完 End = 已走完 close 路径，会话从管理器摘除。
            assert!(
                worker.session_manager().get(9).await.is_none(),
                "session must be removed after End-driven close"
            );
            drop(backfill_w);
        }

        /// 验收：直派声明不支持（None）→ 回退既有管道路径，功能等价（New
        /// data 落管道写端），零直派命中。
        #[tokio::test]
        async fn declined_direct_dispatch_falls_back_to_pipe_path() {
            let fallback_uplink: Chunks = Arc::new(SyncMutex::new(Vec::new()));
            let direct_hits = Arc::new(AtomicUsize::new(0));
            let fallback_hits = Arc::new(AtomicUsize::new(0));
            let (unused_r, _unused_w) = pipe::new();
            let disp = Arc::new(DirectPickDispatcher {
                decline: true,
                fail_direct_writer: false,
                direct_hits: Arc::clone(&direct_hits),
                fallback_hits: Arc::clone(&fallback_hits),
                direct_uplink: Arc::new(SyncMutex::new(Vec::new())),
                direct_reader_slot: SyncMutex::new(Some(unused_r)),
                fallback_uplink: Arc::clone(&fallback_uplink),
                fallback_keepers: SyncMutex::new(Vec::new()),
            });
            let worker = Arc::new(ServerWorker::new(Arc::clone(&disp) as Arc<dyn Dispatcher>));
            let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(pipe::new().1))));

            let meta = FrameMetadata::new_session(8, tcp_target());
            worker
                .handle_normal_new(
                    &meta,
                    MultiBuffer::from_buffer(Buffer::from_vec(b"hello".to_vec())),
                    &slot,
                )
                .await
                .expect("normal new via pipe fallback");

            assert_eq!(direct_hits.load(Ordering::SeqCst), 0, "direct path must not run");
            assert_eq!(fallback_hits.load(Ordering::SeqCst), 1, "pipe path must run");
            wait_until("fallback New data lands", || !fallback_uplink.lock().is_empty()).await;
            assert_eq!(
                fallback_uplink.lock().concat(),
                b"hello",
                "pipe fallback keeps New inline data semantics"
            );
        }

        /// 验收：直派写端失败 = 会话局部终结失败（DestinationWrite + 关会话），
        /// 不毒化 carrier，carrier 写端对无关会话继续可用（毒帧隔离，红线 3）。
        #[tokio::test]
        async fn direct_writer_failure_is_session_local_and_carrier_stays_healthy() {
            let direct_hits = Arc::new(AtomicUsize::new(0));
            let fallback_hits = Arc::new(AtomicUsize::new(0));
            let (unused_r, _unused_w) = pipe::new();
            let disp = Arc::new(DirectPickDispatcher {
                decline: false,
                fail_direct_writer: true,
                direct_hits: Arc::clone(&direct_hits),
                fallback_hits: Arc::clone(&fallback_hits),
                direct_uplink: Arc::new(SyncMutex::new(Vec::new())),
                direct_reader_slot: SyncMutex::new(Some(unused_r)),
                fallback_uplink: Arc::new(SyncMutex::new(Vec::new())),
                fallback_keepers: SyncMutex::new(Vec::new()),
            });
            let worker = Arc::new(ServerWorker::new(Arc::clone(&disp) as Arc<dyn Dispatcher>));
            let (carrier_r, carrier_w) = pipe::new();
            let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(carrier_w))));

            let meta = FrameMetadata::new_session(7, tcp_target());
            worker
                .handle_normal_new(&meta, MultiBuffer::new(), &slot)
                .await
                .expect("normal new via direct dispatch");

            worker
                .handle_status_keep(
                    &keep_meta_with_data(7),
                    MultiBuffer::from_buffer(Buffer::from_vec(b"x".to_vec())),
                    &slot,
                )
                .await
                .expect("destination failure is not a carrier error");

            assert!(
                worker.session_manager().get(7).await.is_none(),
                "failed direct destination must close session"
            );

            // carrier 未毒化：未知会话 Keep 的收尸 End 帧正常落盘。
            worker
                .handle_status_keep(
                    &keep_meta_with_data(77),
                    MultiBuffer::from_buffer(Buffer::from_vec(b"x".to_vec())),
                    &slot,
                )
                .await
                .expect("carrier remains usable");
            let mut reader = BufferedReader::new(Box::new(carrier_r));
            let (end_meta, end_payload) = read_frame(&mut reader).await;
            assert_eq!(end_meta.session_status(), SessionStatus::End);
            assert_eq!(end_meta.session_id(), 77);
            assert!(end_payload.is_empty());
            let stats = worker.lanes.stats();
            assert!(!stats.poisoned, "direct writer failure must not poison carrier");
        }

        /// 验收：直派会话读端永久挂起时 handle_status_end 关会话 → 泵 select
        /// done 有界退出（挂起读被打断），End 帧落 carrier，close 收敛无泄漏
        /// （红线 1）。
        #[tokio::test]
        async fn direct_session_close_interrupts_pending_read_bounded() {
            let direct_hits = Arc::new(AtomicUsize::new(0));
            let fallback_hits = Arc::new(AtomicUsize::new(0));
            let (pending_r, _pending_w_keepalive) = pipe::new();
            let disp = Arc::new(DirectPickDispatcher {
                decline: false,
                fail_direct_writer: false,
                direct_hits: Arc::clone(&direct_hits),
                fallback_hits: Arc::clone(&fallback_hits),
                direct_uplink: Arc::new(SyncMutex::new(Vec::new())),
                direct_reader_slot: SyncMutex::new(Some(pending_r)),
                fallback_uplink: Arc::new(SyncMutex::new(Vec::new())),
                fallback_keepers: SyncMutex::new(Vec::new()),
            });
            let worker = Arc::new(ServerWorker::new(Arc::clone(&disp) as Arc<dyn Dispatcher>));
            let (carrier_r, carrier_w) = pipe::new();
            let slot: Slot = Arc::new(AsyncMutex::new(Some(Box::new(carrier_w))));

            let meta = FrameMetadata::new_session(11, tcp_target());
            worker
                .handle_normal_new(&meta, MultiBuffer::new(), &slot)
                .await
                .expect("normal new via direct dispatch");
            assert_eq!(worker.session_manager().count(), 1, "session registered");

            let end_meta = FrameMetadata::new(11, SessionStatus::End, Default::default());
            let started = std::time::Instant::now();
            worker.handle_status_end(&end_meta).await.expect("status end");

            // 泵退出 = 挂起读被 done select 打断；End 帧落盘有界（阻塞读挂死
            // 则本测试 30s 测试超时红）。
            let mut reader = BufferedReader::new(Box::new(carrier_r));
            let (end_frame_meta, end_payload) = read_frame(&mut reader).await;
            assert_eq!(end_frame_meta.session_status(), SessionStatus::End);
            assert_eq!(end_frame_meta.session_id(), 11);
            assert!(end_payload.is_empty());
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "close convergence must be bounded, took {:?}",
                started.elapsed()
            );
            assert!(
                worker.session_manager().get(11).await.is_none(),
                "session must be removed after close convergence"
            );
        }
    }
}
