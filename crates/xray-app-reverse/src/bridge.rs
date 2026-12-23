//! Bridge + Portal trait stub。
//!
//! 对应 Go `app/reverse/bridge.go` + `portal.go`。
//! 因 mux/pipe/signal.ActivityTimer 在 Rust 端尚未翻译，这里仅暴露 trait + 编排 stub，
//! 实际 worker 创建/连接管理由后续 Phase 完成。

use std::sync::Arc;

use crate::{
    config::{BridgeConfig, PortalConfig},
    error::ReverseError,
    picker::{PickerWorker, StaticMuxPicker},
};

/// Bridge factory trait：构造一个 bridge。
///
/// 对应 Go `NewBridge(config, dispatcher)`。
pub trait BridgeFactory: Send + Sync {
    type Bridge: Bridge;

    fn create(&self, config: &BridgeConfig) -> Result<Self::Bridge, ReverseError>;
}

/// Bridge trait：暴露 Start/Close + worker 数量查询。
pub trait Bridge: Send + Sync {
    fn start(&self) -> Result<(), ReverseError>;
    fn close(&self) -> Result<(), ReverseError>;
    fn worker_count(&self) -> usize;
    fn tag(&self) -> &str;
    fn domain(&self) -> &str;
}

/// Portal factory trait：构造一个 portal。
pub trait PortalFactory: Send + Sync {
    type Portal: Portal;

    fn create(&self, config: &PortalConfig) -> Result<Self::Portal, ReverseError>;
}

/// Portal trait：暴露 Start/Close + picker 查询。
pub trait Portal: Send + Sync {
    fn start(&self) -> Result<(), ReverseError>;
    fn close(&self) -> Result<(), ReverseError>;
    fn tag(&self) -> &str;
    fn domain(&self) -> &str;
}

/// 配置校验 helper：tag/domain 非空。
pub fn validate_bridge_config(c: &BridgeConfig) -> Result<(), ReverseError> {
    if c.tag.is_empty() {
        return Err(ReverseError::BridgeTagEmpty);
    }
    if c.domain.is_empty() {
        return Err(ReverseError::BridgeDomainEmpty);
    }
    Ok(())
}

/// 配置校验 helper：tag/domain 非空。
pub fn validate_portal_config(c: &PortalConfig) -> Result<(), ReverseError> {
    if c.tag.is_empty() {
        return Err(ReverseError::PortalTagEmpty);
    }
    if c.domain.is_empty() {
        return Err(ReverseError::PortalDomainEmpty);
    }
    Ok(())
}

/// 判断 dest domain 是否等于 given domain（对应 Go `isDomain`）。
pub fn is_domain(dest_domain: Option<&str>, expected: &str) -> bool {
    match dest_domain {
        Some(d) => d == expected,
        None => false,
    }
}

/// 判断 dest domain 是否是内部 reverse 域名。
pub fn is_internal_domain(dest_domain: Option<&str>) -> bool {
    is_domain(dest_domain, crate::config::INTERNAL_DOMAIN)
}

/// Bridge 创建 monitor 决策：是否需要新 worker。
///
/// 对应 Go `Bridge.monitor`：worker=0 或 平均 conn > 16 时建新 worker。
pub fn should_create_bridge_worker(worker_count: usize, total_connections: u32) -> bool {
    if worker_count == 0 {
        return true;
    }
    let avg = total_connections / worker_count as u32;
    avg > 16
}

/// Portal picker 选择辅助：从 picker 中选最少连接的 worker。
///
/// 返回 picker snapshot 中的 index。
pub fn pick_portal_worker<W: PickerWorker>(
    picker: &StaticMuxPicker<W>,
) -> Result<usize, ReverseError> {
    picker.pick_available_index()
}

/// 重新导出 `Arc<dyn Bridge>` / `Arc<dyn Portal>` 类型别名。
pub type SharedBridge = Arc<dyn Bridge>;
pub type SharedPortal = Arc<dyn Portal>;

// ===========================================================================
// 生产实体（RuntimeBridge / RuntimePortal / LinkDispatch）
//
// 对应 Go `app/reverse/bridge.go`（Bridge 编排：monitor 2s + worker 清理）
// 与 `app/reverse/portal.go`（Portal 编排：picker + outbound 注册）。
// ===========================================================================

use std::time::Duration;

use tokio::sync::watch;
use xray_common::net::destination::Destination;
use xray_frame::scope::ComponentScope;

use crate::worker::{BridgeWorker, PortalWorker};

/// Bridge monitor 周期（Go `bridge.go:44` Interval: 2s）。
pub const BRIDGE_MONITOR_INTERVAL: Duration = Duration::from_secs(2);

/// Portal picker 清理周期（Go `portal.go:149` Interval: 30s）。
pub const PICKER_CLEANUP_INTERVAL: Duration = Duration::from_secs(30);

/// RuntimeBridge / RuntimePortal 有界停机等待（monitor/worker 收口）；超时
/// 即 incomplete close（返回 Err，不伪装终态）。
pub const RUNTIME_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// 等待停止信号（close 发 true 或 sender 被 drop/摘除）。
async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// 真实 dispatcher 抽象（Go `routing.Dispatcher` + ctx inbound tag）。
///
/// 生产实现：[`DefaultDispatcherAdapter`]（包 `DefaultDispatcher::dispatch`，
/// inbound_tag 参数等价 Go `session.ContextWithInbound`）。
#[async_trait::async_trait]
pub trait LinkDispatch: Send + Sync {
    /// 返回式 dispatch（Go `routing.Dispatcher.Dispatch(ctx, dest) (*Link, error)`）。
    async fn dispatch(
        &self,
        dest: &Destination,
        inbound_tag: Option<&str>,
    ) -> Result<xray_transport::link::Link, ReverseError>;

    /// 消费式 dispatch（Go `routing.Dispatcher.DispatchLink`）。
    async fn dispatch_link(
        &self,
        dest: &Destination,
        link: xray_transport::link::Link,
        inbound_tag: Option<&str>,
    ) -> Result<(), ReverseError>;

    /// 返回式带帧内 source/local 的 dispatch（txno④；Go server.go:166-174 覆写
    /// ctx inbound 的 Source/Local 后 `Dispatcher.Dispatch`）。数据面直接复用
    /// dispatcher 按连接 policy 建的 link，不再额外套定长控制 pipe（GH #74）。
    /// 默认丢弃元数据，等价 [`Self::dispatch`]。
    async fn dispatch_inbound(
        &self,
        dest: &Destination,
        inbound_tag: Option<&str>,
        source: Option<&Destination>,
        local: Option<&Destination>,
    ) -> Result<xray_transport::link::Link, ReverseError> {
        let _ = (source, local);
        self.dispatch(dest, inbound_tag).await
    }
}

/// 生产适配器：`DefaultDispatcher` → [`LinkDispatch`]。
pub struct DefaultDispatcherAdapter(pub std::sync::Arc<xray_app_dispatcher::DefaultDispatcher>);

#[async_trait::async_trait]
impl LinkDispatch for DefaultDispatcherAdapter {
    async fn dispatch(
        &self,
        dest: &Destination,
        inbound_tag: Option<&str>,
    ) -> Result<xray_transport::link::Link, ReverseError> {
        self.0
            .dispatch(
                dest,
                &xray_app_dispatcher::default::SniffingRequest::default(),
                inbound_tag,
                None,
            )
            .map_err(|e| ReverseError::CreateBridgeWorker(e.to_string()))
    }

    async fn dispatch_link(
        &self,
        dest: &Destination,
        link: xray_transport::link::Link,
        inbound_tag: Option<&str>,
    ) -> Result<(), ReverseError> {
        self.0
            .dispatch_link(
                dest,
                link,
                &xray_app_dispatcher::default::SniffingRequest::default(),
                inbound_tag.map(|tag| xray_app_dispatcher::default::AccessContext {
                    inbound_tag: tag.to_string(),
                    ..Default::default()
                }),
                None,
            )
            .map_err(|e| ReverseError::CreateBridgeWorker(e.to_string()))
    }

    async fn dispatch_inbound(
        &self,
        dest: &Destination,
        inbound_tag: Option<&str>,
        source: Option<&Destination>,
        local: Option<&Destination>,
    ) -> Result<xray_transport::link::Link, ReverseError> {
        // AccessContext.from/local 为 "ip:port" 形态（与入站协议层 peer 一致；
        // SourceIpMatcher/Access log 依赖该形态——Destination Display 的
        // "network:addr:port" 形态会让 dispatcher 的 parse_from_ip 失效）。
        // Go server.go:166-174：reverse 帧内 Source/Local 覆写 ctx inbound——
        // bridge 侧本地出站（路由规则/Access 日志）看到真实客户端源。
        let meta = |d: Option<&Destination>| {
            d.map(|x| format!("{}:{}", x.address(), x.port().value())).unwrap_or_default()
        };
        self.0
            .dispatch_with_access(
                dest,
                &xray_app_dispatcher::default::SniffingRequest::default(),
                inbound_tag,
                None,
                Some(xray_app_dispatcher::default::AccessContext {
                    inbound_tag: inbound_tag.unwrap_or_default().to_string(),
                    from: meta(source),
                    local: meta(local),
                    ..Default::default()
                }),
            )
            .map_err(|e| ReverseError::CreateBridgeWorker(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// RuntimeBridge
// ---------------------------------------------------------------------------

/// Bridge worker 池：active 选择集 + draining 保留集（Go `Bridge.workers`）。
///
/// Go `cleanup`（bridge.go:49-66）只把非 active worker 从 `b.workers` 摘除，
/// worker 本体仍由自身的 mux goroutine/timer 持有 ⇒ 摘除 ≠ 销毁。Rust 侧
/// `BridgeWorker` 的 carrier 帧循环住在自持 `FxScope` 里，drop 即 abort 帧循环
/// （carrier/会话随之断）——摘除前必须把强引用移进 `retained` 保活。
#[derive(Default)]
struct BridgeWorkerPool {
    /// 参与选路/连接数统计的活跃 worker（Go `IsActive` 为真）。
    active: Vec<std::sync::Arc<BridgeWorker>>,
    /// 已摘出选择集、仍在 drain 的 worker：仅当 close 广播且帧循环跑完后回收。
    retained: Vec<std::sync::Arc<BridgeWorker>>,
    /// 停机闸（GH #143）：close 置位后 monitor_step 不得再发布新 worker（含
    /// 建 worker await 期间 close 胜出的竞态：新 carrier 立即关闭并入保留集）。
    closing: bool,
}

impl BridgeWorkerPool {
    /// 一轮清理（Go `Bridge.cleanup`）：非 active 移出选择集；终态收据
    /// （closed + 帧循环结束 + 账本在途归零）出现的保留项才可 drop（GH #63/#143）。
    fn sweep(&mut self) {
        let (active, draining): (Vec<_>, Vec<_>) =
            self.active.drain(..).partition(|w| w.is_active());
        self.active = active;
        self.retained.extend(draining);
        self.retained.retain(|w| !w.is_terminal());
    }

    fn len(&self) -> usize {
        self.active.len() + self.retained.len()
    }
}

/// Bridge 编排：周期 monitor 维护 BridgeWorker 池。
///
/// 对应 Go `Bridge`（bridge.go:20-99）：
/// - `monitor`（2s）：清理非活跃 worker；worker=0 或平均连接 > 16 时新建
/// - `Start`/`Close`：启停 monitor 周期任务
pub struct RuntimeBridge {
    dispatcher: std::sync::Arc<dyn LinkDispatch>,
    /// 所属 Instance 的 XUDP 管理器（GH #710；None = worker 各自私有表）。
    xudp_manager: Option<std::sync::Arc<xray_mux::session::XUDPManager>>,
    tag: String,
    domain: String,
    workers: std::sync::Arc<parking_lot::Mutex<BridgeWorkerPool>>,
    /// monitor 停止信号（close 发 true 并摘除 sender；重启建新信道——旧循环
    /// 盯旧信道必然退出，close/start 往返不会叠加 monitor 循环）。
    stop_tx: parking_lot::Mutex<Option<watch::Sender<bool>>>,
    /// B6（bd t975）：monitor 循环唯一托管口（坑约束 5）。scope 随 Self drop
    /// 兜底 abort；协作停机仍走 stop_rx（与 Go monitorTask.Close 语义一致）。
    fx: ComponentScope,
}

impl RuntimeBridge {
    /// 对应 Go `NewBridge`（bridge.go:29-47）。
    pub fn new(
        config: &BridgeConfig,
        dispatcher: std::sync::Arc<dyn LinkDispatch>,
    ) -> Result<Self, ReverseError> {
        validate_bridge_config(config)?;
        Ok(Self {
            dispatcher,
            xudp_manager: None,
            tag: config.tag.clone(),
            domain: config.domain.clone(),
            workers: std::sync::Arc::new(parking_lot::Mutex::new(BridgeWorkerPool::default())),
            stop_tx: parking_lot::Mutex::new(None),
            fx: ComponentScope::new("xray_app_reverse::bridge"),
        })
    }

    /// GH #710：注入所属 Instance 的 XUDP 管理器（本 bridge 建的每个 worker 共用）。
    #[must_use]
    pub fn with_xudp_manager(
        mut self,
        manager: Option<std::sync::Arc<xray_mux::session::XUDPManager>>,
    ) -> Self {
        self.xudp_manager = manager;
        self
    }

    /// monitor 一轮（Go `Bridge.monitor`，bridge.go:68-91）。
    #[cfg(test)]
    async fn monitor_step(
        dispatcher: &std::sync::Arc<dyn LinkDispatch>,
        domain: &str,
        tag: &str,
        workers: &std::sync::Arc<parking_lot::Mutex<BridgeWorkerPool>>,
        xudp_manager: Option<std::sync::Arc<xray_mux::session::XUDPManager>>,
    ) -> Result<(), ReverseError> {
        Self::monitor_step_guarded(dispatcher, domain, tag, workers, xudp_manager, None).await
    }

    /// 带本轮 stop 信道栅栏的 monitor_step：close 后旧 monitor 即使与新
    /// start 并发也不能把 worker 发布进 active（渠道自身已发停止）。
    async fn monitor_step_guarded(
        dispatcher: &std::sync::Arc<dyn LinkDispatch>,
        domain: &str,
        tag: &str,
        workers: &std::sync::Arc<parking_lot::Mutex<BridgeWorkerPool>>,
        xudp_manager: Option<std::sync::Arc<xray_mux::session::XUDPManager>>,
        stop: Option<&watch::Receiver<bool>>,
    ) -> Result<(), ReverseError> {
        let stop_requested =
            |stop: Option<&watch::Receiver<bool>>| stop.is_some_and(|rx| *rx.borrow());
        // cleanup（bridge.go:49-66）：非 active 移入保留集，不在此处销毁。
        // Go 对 Closed worker 调 Timer.SetTimeout(0)——terminate=worker.Close 已
        // 关闭，为幂等 no-op，此处等价省略。
        let closing = {
            let mut pool = workers.lock();
            pool.sweep();
            pool.closing || stop_requested(stop)
        };
        if closing {
            return Ok(());
        }

        // 快照后逐个 await（parking_lot guard 不可跨 await）
        let active: Vec<std::sync::Arc<BridgeWorker>> = workers.lock().active.clone();
        let mut num_connections = 0u32;
        let num_worker = active.len() as u32;
        for w in &active {
            num_connections += w.connections().await;
        }

        if should_create_bridge_worker(num_worker as usize, num_connections) {
            match BridgeWorker::new_with_xudp_manager(
                domain,
                tag,
                std::sync::Arc::clone(dispatcher),
                xudp_manager,
            )
            .await
            {
                Ok(w) => {
                    // 发布前复查停机闸（close 在 BridgeWorker::new await 期间胜出）：
                    // 刚建的 carrier 立即关闭并进保留集，绝不发布进 active。
                    let mut pool = workers.lock();
                    if pool.closing || stop_requested(stop) {
                        w.close();
                        pool.retained.push(w);
                    } else {
                        pool.active.push(w);
                    }
                },
                Err(e) => {
                    // Go bridge.go:83-86：LogWarning + return nil（不中断 monitor）
                    crate::error::at_warning(&e);
                },
            }
        }
        Ok(())
    }

    /// 有界停机：停 monitor、关所有 worker、等终态收据（GH #143 §8）。
    ///
    /// 同步 [`Bridge::close`] 只是 stop 请求；本方法返回 Ok 才表示 monitor 与
    /// 全部 owned worker 任务已收口（超时返回 Err，不伪装成功）。
    pub async fn close_and_wait(&self) -> Result<(), ReverseError> {
        self.close()?;
        // 1) monitor 退出（fx 中仅 monitor 任务）；超时强制 drain 并报 incomplete。
        let monitor_stopped = tokio::time::timeout(RUNTIME_CLOSE_TIMEOUT, async {
            while self.fx.in_flight() != 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        if monitor_stopped.is_err() {
            let report = self.fx.drain(Duration::from_millis(200)).await;
            return Err(ReverseError::MonitorFailed(format!(
                "bridge monitor did not stop before deadline (aborted_timeout={})",
                report.timed_out
            )));
        }
        // monitor 已停 ⇒ 不会再有新 worker；对快照逐关闭并等终态。
        let workers: Vec<_> = {
            let pool = self.workers.lock();
            pool.active.iter().chain(pool.retained.iter()).cloned().collect()
        };
        for w in &workers {
            w.close();
        }
        for w in &workers {
            w.shutdown(RUNTIME_CLOSE_TIMEOUT).await?;
        }
        // 收割终态 worker（sweep 只摘除 is_terminal）。
        self.workers.lock().sweep();
        // 关闭 monitor 账本闸并收割已完成条目。
        let report = self.fx.drain(Duration::from_millis(200)).await;
        if report.timed_out > 0 {
            return Err(ReverseError::MonitorFailed(
                "bridge monitor scope had in-flight tasks after stop receipt".into(),
            ));
        }
        Ok(())
    }
}

impl Bridge for RuntimeBridge {
    fn start(&self) -> Result<(), ReverseError> {
        let mut guard = self.stop_tx.lock();
        if guard.is_some() {
            return Ok(()); // monitor 已在跑
        }
        self.workers.lock().closing = false;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        *guard = Some(stop_tx);
        drop(guard);
        let dispatcher = std::sync::Arc::clone(&self.dispatcher);
        let domain = self.domain.clone();
        let tag = self.tag.clone();
        let workers = std::sync::Arc::clone(&self.workers);
        let xudp_manager = self.xudp_manager.clone();
        let spawned = self.fx.spawn(async move {
            loop {
                // Go task.Periodic.Start 同步首执行：先跑再排下一个间隔
                if Self::monitor_step_guarded(
                    &dispatcher,
                    &domain,
                    &tag,
                    &workers,
                    xudp_manager.clone(),
                    Some(&stop_rx),
                )
                .await
                .is_err()
                {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(BRIDGE_MONITOR_INTERVAL) => {}
                    _ = wait_stop(&mut stop_rx) => break,
                }
            }
        });
        if spawned.is_err() {
            *self.stop_tx.lock() = None;
            return Err(ReverseError::MonitorFailed("bridge monitor spawn rejected".into()));
        }
        Ok(())
    }

    fn close(&self) -> Result<(), ReverseError> {
        // stop 请求（ADR-0004 §2.2 Q1）：先关停机闸（monitor 不再发布新 worker），
        // 再停 monitor，并向所有仍被本 runtime 强持有的 worker 发 close。
        // 终态收据由 `close_and_wait` 等待。
        let workers = {
            let mut pool = self.workers.lock();
            pool.closing = true;
            pool.active.iter().chain(pool.retained.iter()).cloned().collect::<Vec<_>>()
        };
        if let Some(tx) = self.stop_tx.lock().take() {
            let _ = tx.send(true);
        }
        for w in workers {
            w.close();
        }
        Ok(())
    }

    fn worker_count(&self) -> usize {
        // 含 draining 保留项：它们仍活着（Go 侧 worker 对象同样存活到 terminate）。
        self.workers.lock().len()
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn domain(&self) -> &str {
        &self.domain
    }
}

// ---------------------------------------------------------------------------
// RuntimePortal
// ---------------------------------------------------------------------------

/// Portal 编排：picker + outbound 注册。
///
/// 对应 Go `Portal`（portal.go:23-101）：
/// - `Start`：`ohm.AddHandler(tag, &Outbound{...})`；`Close`：RemoveHandler
/// - `HandleConnection`（经 [`crate::outbound::PortalOutbound`]）：目标域命中 → 建
///   ClientWorker+PortalWorker；否则 picker 选 worker dispatch
#[derive(Default)]
struct PortalLifecycle {
    /// 本代 handler 是否已注册进 registrar（close 幂等依据；同 tag 重注册
    /// 由 generation 生命周期串行化，close 只摘本代注册）。
    registered: bool,
    /// picker 清理循环停止信号：`Some` = 循环在跑；GH #77 要求同步 close 不
    /// 发停止信号（cleanup 寿命随 RuntimePortal，直到 close_and_wait/drop）。
    cleanup: Option<watch::Sender<bool>>,
    /// 当前注册代的准入闸（每次 start 新建；旧代 stale handler 持旧闭闸）。
    gate: Option<std::sync::Arc<crate::outbound::PortalAdmissionGate>>,
}

pub struct RuntimePortal {
    registrar: std::sync::Arc<dyn crate::outbound::OutboundRegistrar>,
    tag: String,
    domain: String,
    picker: std::sync::Arc<StaticMuxPicker<std::sync::Arc<PortalWorker>>>,
    /// start/close 串行化的单一 owner 状态（注册身份 + cleanup 信号 + 准入闸）。
    lifecycle: parking_lot::Mutex<PortalLifecycle>,
    /// B6（bd t975）：picker cleanup 循环唯一托管口（坑约束 5）。scope 随 Self
    /// drop 兜底 abort；协作停机仍走 stop_rx。
    fx: ComponentScope,
}

impl RuntimePortal {
    /// 对应 Go `NewPortal`（portal.go:31-54）。
    pub fn new(
        config: &PortalConfig,
        registrar: std::sync::Arc<dyn crate::outbound::OutboundRegistrar>,
    ) -> Result<Self, ReverseError> {
        validate_portal_config(config)?;
        Ok(Self {
            registrar,
            tag: config.tag.clone(),
            domain: config.domain.clone(),
            picker: std::sync::Arc::new(StaticMuxPicker::new()),
            lifecycle: parking_lot::Mutex::new(PortalLifecycle::default()),
            fx: ComponentScope::new("xray_app_reverse::portal"),
        })
    }

    pub fn picker(&self) -> &std::sync::Arc<StaticMuxPicker<std::sync::Arc<PortalWorker>>> {
        &self.picker
    }

    /// 有界停机：关闸 + 注销 + 关全部 owned worker + 等 gate/dispatch task 与
    /// worker 终态收据 + 停并 join cleanup 循环（GH #143 §8）。
    pub async fn close_and_wait(&self) -> Result<(), ReverseError> {
        self.close()?;
        let gate = self.lifecycle.lock().gate.clone();
        if let Some(gate) = gate {
            if !gate.wait_idle(RUNTIME_CLOSE_TIMEOUT).await {
                return Err(ReverseError::MonitorFailed(format!(
                    "portal admission did not drain before deadline (in_flight={})",
                    gate.in_flight()
                )));
            }
        }
        // 已准入的普通 dispatch / 新建 carrier worker 一律关闭并等终态。
        let workers = self.picker.workers_snapshot();
        for w in &workers {
            w.close();
        }
        let drained = tokio::time::timeout(RUNTIME_CLOSE_TIMEOUT, async {
            for w in &workers {
                w.shutdown(RUNTIME_CLOSE_TIMEOUT).await?;
            }
            Ok::<(), ReverseError>(())
        })
        .await;
        match drained {
            Ok(Ok(())) => {},
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(ReverseError::MonitorFailed(
                    "portal workers did not reach terminal state before deadline".into(),
                ));
            },
        }
        // 终态 worker 摘出所有权存储（sweep 只摘 terminal）。
        self.picker.cleanup();
        // 停 cleanup 循环并等它协作退出，再 drain 账本收口。
        let stop = self.lifecycle.lock().cleanup.take();
        if let Some(tx) = stop {
            let _ = tx.send(true);
        }
        let report = self.fx.drain(RUNTIME_CLOSE_TIMEOUT).await;
        if report.timed_out > 0 {
            return Err(ReverseError::MonitorFailed(
                "portal cleanup did not drain before deadline".into(),
            ));
        }
        Ok(())
    }
}

impl Portal for RuntimePortal {
    fn start(&self) -> Result<(), ReverseError> {
        let mut st = self.lifecycle.lock();
        if st.registered {
            return Ok(());
        }
        // 每代独立准入闸：旧代 stale handler 持旧闸（close 后恒闭），不可能
        // 在新代重新打开或把 worker 发布进新代。
        let gate = std::sync::Arc::new(crate::outbound::PortalAdmissionGate::new());
        self.registrar.add_handler(
            &self.tag,
            std::sync::Arc::new(crate::outbound::PortalOutbound::with_gate(
                self.tag.clone(),
                std::sync::Arc::clone(&self.picker),
                self.domain.clone(),
                std::sync::Arc::clone(&gate),
            )),
        )?;
        st.gate = Some(gate);
        st.registered = true;
        // picker 30s cleanup（portal.go:145-152）：Go 侧随 NewStaticMuxPicker 起一次；
        // cleanup 寿命 = RuntimePortal（GH #77：同步 close 不停它）。
        if st.cleanup.is_none() {
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let picker = std::sync::Arc::clone(&self.picker);
            let spawned = self.fx.spawn(async move {
                loop {
                    // Go task.Periodic.Start 同步首执行：先跑再排下一个间隔
                    picker.cleanup();
                    tokio::select! {
                        _ = tokio::time::sleep(PICKER_CLEANUP_INTERVAL) => {}
                        _ = wait_stop(&mut stop_rx) => break,
                    }
                }
            });
            if spawned.is_err() {
                st.registered = false;
                st.gate = None;
                let _ = self.registrar.remove_handler(&self.tag);
                return Err(ReverseError::MonitorFailed("portal cleanup spawn rejected".into()));
            }
            st.cleanup = Some(stop_tx);
        }
        Ok(())
    }

    fn close(&self) -> Result<(), ReverseError> {
        // GH #143 §8：先关准入闸（stale handler clone 立即被拒），再注销本代
        // 注册（幂等：未注册/已注销不报错，失败保留注册态可重试），最后向全部
        // owned worker 发 draining/close 信号；强引用留在 picker 直到终态。
        // picker cleanup 不停（GH #77），终态由 cleanup/close_and_wait 摘除。
        let mut st = self.lifecycle.lock();
        if let Some(gate) = &st.gate {
            gate.close();
        }
        if !st.registered {
            return Ok(());
        }
        st.registered = false;
        if let Err(e) = self.registrar.remove_handler(&self.tag) {
            st.registered = true;
            return Err(e);
        }
        drop(st);
        for w in self.picker.workers_snapshot() {
            w.close();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn domain(&self) -> &str {
        &self.domain
    }
}

/// Portal worker 的 [`PickerWorker`] 转发（Arc 容器）。
impl crate::picker::PickerWorker for std::sync::Arc<PortalWorker> {
    fn is_full(&self) -> bool {
        (**self).is_full()
    }

    fn is_closed(&self) -> bool {
        (**self).is_closed()
    }

    fn is_draining(&self) -> bool {
        (**self).is_draining()
    }

    fn accepts_new_work(&self) -> bool {
        (**self).accepts_new_work()
    }

    fn is_terminal(&self) -> bool {
        (**self).is_terminal()
    }

    fn active_connections(&self) -> u32 {
        (**self).active_connections()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_bridge_rejects_empty_tag() {
        let c = BridgeConfig { tag: "".into(), domain: "d".into() };
        assert!(matches!(validate_bridge_config(&c), Err(ReverseError::BridgeTagEmpty)));
    }

    #[test]
    fn validate_bridge_rejects_empty_domain() {
        let c = BridgeConfig { tag: "t".into(), domain: "".into() };
        assert!(matches!(validate_bridge_config(&c), Err(ReverseError::BridgeDomainEmpty)));
    }

    #[test]
    fn validate_bridge_accepts_valid() {
        let c = BridgeConfig { tag: "t".into(), domain: "d".into() };
        assert!(validate_bridge_config(&c).is_ok());
    }

    #[test]
    fn validate_portal_rejects_empty_tag() {
        let c = PortalConfig { tag: "".into(), domain: "d".into() };
        assert!(matches!(validate_portal_config(&c), Err(ReverseError::PortalTagEmpty)));
    }

    #[test]
    fn validate_portal_rejects_empty_domain() {
        let c = PortalConfig { tag: "t".into(), domain: "".into() };
        assert!(matches!(validate_portal_config(&c), Err(ReverseError::PortalDomainEmpty)));
    }

    #[test]
    fn is_domain_matches() {
        assert!(is_domain(Some("reverse"), "reverse"));
    }

    #[test]
    fn is_domain_mismatch() {
        assert!(!is_domain(Some("other"), "reverse"));
    }

    #[test]
    fn is_domain_none() {
        assert!(!is_domain(None, "reverse"));
    }

    #[test]
    fn is_internal_domain_recognizes() {
        assert!(is_internal_domain(Some("reverse")));
        assert!(!is_internal_domain(Some("other")));
        assert!(!is_internal_domain(None));
    }

    #[test]
    fn should_create_when_zero_workers() {
        assert!(should_create_bridge_worker(0, 0));
    }

    #[test]
    fn should_create_when_avg_above_threshold() {
        // 1 worker, 17 connections → avg 17 > 16
        assert!(should_create_bridge_worker(1, 17));
    }

    #[test]
    fn should_not_create_when_avg_at_or_below_threshold() {
        // 2 workers, 32 connections → avg 16 (== 16, not > 16)
        assert!(!should_create_bridge_worker(2, 32));
        // 2 workers, 30 connections → avg 15
        assert!(!should_create_bridge_worker(2, 30));
    }
}

/// GH #79（bd knpxp）：draining worker 的 carrier 保活语义。
#[cfg(test)]
mod drain_retention_tests {
    use parking_lot::Mutex;
    use prost::Message as _;
    use xray_buf::{multi::MultiBuffer, pipe};
    use xray_common::net::{
        address::Address, destination::Destination, network::Network, port::Port,
    };
    use xray_mux::frame::FrameMetadata;
    use xray_proto::xray::app::reverse::Control as ProtoControl;

    use super::*;
    use crate::{
        config::{BridgeConfig, ControlState},
        worker::internal_control_destination,
    };

    /// carrier + mux 子会话两用 dispatcher。port 0 = bridge carrier（写端交给
    /// 测试喂帧），其余记录 dispatch 并返回保活 link。
    #[derive(Default)]
    struct CarrierDispatch {
        carrier_writers: Mutex<Vec<pipe::Writer>>,
        dispatched: Mutex<Vec<Destination>>,
        keepers: Mutex<Vec<pipe::Writer>>,
    }

    #[async_trait::async_trait]
    impl LinkDispatch for CarrierDispatch {
        async fn dispatch(
            &self,
            dest: &Destination,
            _inbound_tag: Option<&str>,
        ) -> Result<xray_transport::link::Link, ReverseError> {
            let (r, w) = pipe::new();
            if dest.port() == Port::new(0) {
                self.carrier_writers.lock().push(w);
            } else {
                self.keepers.lock().push(w);
                self.dispatched.lock().push(dest.clone());
            }
            let (_out_r, out_w) = pipe::new();
            Ok(xray_transport::link::Link::new(Box::new(r), Box::new(out_w)))
        }

        async fn dispatch_link(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
            _inbound_tag: Option<&str>,
        ) -> Result<(), ReverseError> {
            Ok(())
        }
    }

    async fn wait_until(mut cond: impl FnMut() -> bool, what: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    /// Go `Bridge.cleanup`（bridge.go:49-66）只从选择集摘除、不销毁 draining
    /// worker。旧实现 `retain(|w| w.is_active())` 直接 drop Arc → 帧循环 fx
    /// abort → carrier/会话当场断。
    #[tokio::test]
    async fn draining_worker_carrier_survives_monitor_until_closed() {
        let dispatch_impl = std::sync::Arc::new(CarrierDispatch::default());
        let dispatcher: std::sync::Arc<dyn LinkDispatch> = dispatch_impl.clone();
        let bridge = RuntimeBridge::new(
            &BridgeConfig { tag: "bridge-tag".into(), domain: "t.example.com".into() },
            std::sync::Arc::clone(&dispatcher),
        )
        .expect("bridge");

        let worker =
            BridgeWorker::new("t.example.com", "bridge-tag", std::sync::Arc::clone(&dispatcher))
                .await
                .expect("bridge worker");
        bridge.workers.lock().active.push(std::sync::Arc::clone(&worker));

        // 驱动 Control{DRAIN}：状态 Drain 但 worker 尚未 closed（非 active）。
        let mut ctl_link =
            xray_mux::worker::Dispatcher::dispatch(worker.as_ref(), internal_control_destination())
                .await
                .expect("control link");
        let ctl = ProtoControl { state: ControlState::Drain.as_i32(), random: vec![1u8; 8] };
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&ctl.encode_to_vec());
        ctl_link.writer.write_multi_buffer(mb).await.expect("write drain control");
        {
            let w = std::sync::Arc::downgrade(&worker);
            wait_until(
                || w.upgrade().is_some_and(|w| w.state() == ControlState::Drain),
                "worker enters Drain",
            )
            .await;
        }
        ctl_link.writer.shutdown(); // 控制流 EOF：不再持有 worker 的 Arc
        drop(ctl_link);
        assert!(!worker.is_active(), "drain worker 非 active");
        assert!(!worker.is_closed(), "drain worker 仍存活");

        let weak = std::sync::Arc::downgrade(&worker);
        drop(worker);

        // 一轮 monitor：draining worker 必须进保留集，不被销毁。
        RuntimeBridge::monitor_step(
            &dispatcher,
            "t.example.com",
            "bridge-tag",
            &bridge.workers,
            None,
        )
        .await
        .expect("monitor step");
        {
            let pool = bridge.workers.lock();
            assert_eq!(pool.retained.len(), 1, "draining worker 移入保留集");
            assert_eq!(pool.active.len(), 1, "另有新建活跃 worker");
            assert!(
                std::sync::Arc::ptr_eq(&pool.retained[0], &weak.upgrade().expect("still alive")),
                "保留集持有的正是 draining worker"
            );
        }

        // 保活实证：drain 期间 carrier 仍转发一帧（New 会话 → 出站 dispatch 记录）。
        // 第一个 carrier = 首建（现 draining）worker 的 portal→bridge 写端。
        let mut carrier = dispatch_impl.carrier_writers.lock().remove(0);
        let target = Destination::new(
            Address::new_domain("service.local".to_string()),
            Port::new(8080),
            Network::TCP,
        );
        let mut frame = FrameMetadata::new_session(1, target).to_bytes().expect("meta bytes");
        frame.extend_from_slice(&0u16.to_be_bytes()); // OPTION_DATA：空载荷
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        carrier.write_multi_buffer(mb).await.expect("feed new frame");
        {
            let dispatch_impl = std::sync::Arc::clone(&dispatch_impl);
            wait_until(
                || {
                    dispatch_impl
                        .dispatched
                        .lock()
                        .iter()
                        .any(|d| d.address().as_domain() == Some("service.local"))
                },
                "draining carrier forwards a frame",
            )
            .await;
        }

        // carrier EOF → 帧循环 + monitor 收尾完成 → 下一轮 monitor 才回收。
        carrier.close().expect("close carrier");
        drop(carrier);
        {
            let w = std::sync::Arc::downgrade(&weak.upgrade().expect("still alive"));
            wait_until(
                || w.upgrade().is_some_and(|w| w.is_terminal()),
                "frame loop, monitor cleanup and owned tasks finish",
            )
            .await;
        }
        RuntimeBridge::monitor_step(
            &dispatcher,
            "t.example.com",
            "bridge-tag",
            &bridge.workers,
            None,
        )
        .await
        .expect("monitor step");
        assert!(weak.upgrade().is_none(), "closed+drained worker 最终回收");
    }
}

/// GH #77（bd phs1d）+ bd nrdz9：periodic 首步不等间隔、close 不停 picker cleanup。
#[cfg(test)]
mod periodic_lifecycle_tests {
    use xray_buf::pipe;
    use xray_mux::{
        client::{ClientWorker, Link as MuxLink},
        session::ClientStrategy,
    };

    use super::*;
    use crate::outbound::StubOutboundRegistrar;

    /// 记录每条 carrier 拨号时刻的 dispatcher（carrier = 保活 pipe，不喂帧）。
    struct DialClockDispatch(tokio::sync::mpsc::UnboundedSender<tokio::time::Instant>);

    #[async_trait::async_trait]
    impl LinkDispatch for DialClockDispatch {
        async fn dispatch(
            &self,
            _dest: &Destination,
            _inbound_tag: Option<&str>,
        ) -> Result<xray_transport::link::Link, ReverseError> {
            let _ = self.0.send(tokio::time::Instant::now());
            let (r, w) = pipe::new();
            Ok(xray_transport::link::Link::new(Box::new(r), Box::new(w)))
        }

        async fn dispatch_link(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
            _inbound_tag: Option<&str>,
        ) -> Result<(), ReverseError> {
            Ok(())
        }
    }

    fn portal_config() -> PortalConfig {
        PortalConfig { tag: "portal-tag".into(), domain: "t.example.com".into() }
    }

    /// 首帧即 EOF 的 carrier：worker 读即关闭，下一轮 monitor 重新建 worker，
    /// 每次 tick 都产生一次 dispatch（用于观测周期节奏）。
    struct EofCarrierDialDispatch(tokio::sync::mpsc::UnboundedSender<tokio::time::Instant>);

    #[async_trait::async_trait]
    impl LinkDispatch for EofCarrierDialDispatch {
        async fn dispatch(
            &self,
            _dest: &Destination,
            _inbound_tag: Option<&str>,
        ) -> Result<xray_transport::link::Link, ReverseError> {
            let _ = self.0.send(tokio::time::Instant::now());
            let (r, w) = pipe::new();
            w.close().expect("close carrier pipe");
            Ok(xray_transport::link::Link::new(Box::new(r), Box::new(w)))
        }

        async fn dispatch_link(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
            _inbound_tag: Option<&str>,
        ) -> Result<(), ReverseError> {
            Ok(())
        }
    }

    /// GH #53（bd a1phd）：Start 后无需推进时钟，首次 monitor_step 已执行
    /// （Go `task.Periodic.Start` 同步首执行）；之后仍按 [`BRIDGE_MONITOR_INTERVAL`]
    /// 周期执行，间隔未到不跑。
    #[tokio::test(start_paused = true)]
    async fn bridge_start_runs_first_monitor_without_advance_then_periodic() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let bridge = RuntimeBridge::new(
            &BridgeConfig { tag: "bridge-tag".into(), domain: "t.example.com".into() },
            Arc::new(EofCarrierDialDispatch(tx)),
        )
        .expect("bridge");
        let started = tokio::time::Instant::now();

        bridge.start().expect("start");
        let mut first = None;
        for _ in 0..8 {
            tokio::task::yield_now().await;
            if let Ok(t) = rx.try_recv() {
                first = Some(t);
                break;
            }
        }
        assert_eq!(
            first.expect("first monitor step runs on Start without time advance"),
            started,
            "first carrier dials immediately at start"
        );
        assert_eq!(tokio::time::Instant::now(), started, "clock did not advance");
        assert_eq!(bridge.worker_count(), 1, "first worker created on Start");

        // 半周期未到：不得提前进入下一轮。
        tokio::time::advance(BRIDGE_MONITOR_INTERVAL / 2).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(rx.try_recv().is_err(), "no monitor step before interval elapses");

        // 满一个周期：下一轮 tick 准时执行。
        tokio::time::advance(BRIDGE_MONITOR_INTERVAL / 2).await;
        let mut second = None;
        for _ in 0..8 {
            tokio::task::yield_now().await;
            if let Ok(t) = rx.try_recv() {
                second = Some(t);
                break;
            }
        }
        assert_eq!(
            second.expect("second monitor step runs on the interval"),
            started + BRIDGE_MONITOR_INTERVAL,
            "subsequent tick cadence = BRIDGE_MONITOR_INTERVAL"
        );
    }

    /// 一条只用到关闭标志的 carrier worker（对端写端随函数结束丢弃，永不喂帧）。
    async fn portal_worker() -> (Arc<PortalWorker>, Arc<ClientWorker>) {
        let (c_read, _s_write) = pipe::new();
        let (_s_read, c_write) = pipe::new();
        let client = ClientWorker::new(
            MuxLink { reader: Box::new(c_read), writer: Box::new(c_write) },
            ClientStrategy::default(),
        );
        let worker = PortalWorker::new(Arc::clone(&client)).await.expect("portal worker");
        (worker, client)
    }

    /// bd nrdz9：首步 monitor 不等间隔（Go `task.Periodic.Start` 同步首执行）。
    /// worker 数为 0 ⇒ 首条 carrier 拨号发生在 start 后首个调度点，而非迟
    /// 一个 [`BRIDGE_MONITOR_INTERVAL`]。
    #[tokio::test(start_paused = true)]
    async fn bridge_first_monitor_step_does_not_wait_for_interval() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let bridge = RuntimeBridge::new(
            &BridgeConfig { tag: "bridge-tag".into(), domain: "t.example.com".into() },
            Arc::new(DialClockDispatch(tx)),
        )
        .expect("bridge");
        let started = tokio::time::Instant::now();

        bridge.start().expect("start");
        let dialed = tokio::time::timeout(BRIDGE_MONITOR_INTERVAL * 2, rx.recv())
            .await
            .expect("first carrier dial within two intervals")
            .expect("dispatcher alive");
        assert!(
            dialed.duration_since(started) < BRIDGE_MONITOR_INTERVAL,
            "first monitor_step must not wait for the interval: dialled at {:?}",
            dialed.duration_since(started)
        );
        assert_eq!(bridge.worker_count(), 1);
    }

    /// bd nrdz9：首步 picker cleanup 不等间隔——start 时已在册的 closed worker
    /// 半个 [`PICKER_CLEANUP_INTERVAL`] 内就该被摘除，而非迟 30s。
    #[tokio::test(start_paused = true)]
    async fn portal_first_cleanup_does_not_wait_for_interval() {
        let portal = RuntimePortal::new(&portal_config(), Arc::new(StubOutboundRegistrar::new()))
            .expect("portal");
        let (worker, client) = portal_worker().await;
        client.close();
        portal.picker().add_worker(worker);

        portal.start().expect("start");
        tokio::time::sleep(PICKER_CLEANUP_INTERVAL / 2).await;
        assert_eq!(portal.picker().len(), 0, "first cleanup must not wait for the interval");
    }

    /// GH #77：`close` 只摘 outbound handler（Go `Portal.Close`），picker cleanup
    /// 继续——close 之后才 closed 的 worker 一个周期内被摘出 picker；close→start
    /// 重挂 handler 且不重复起循环；cleanup 寿命 = 对象。
    #[tokio::test(start_paused = true)]
    async fn portal_close_keeps_picker_cleanup_running() {
        let registrar = Arc::new(StubOutboundRegistrar::new());
        let portal = RuntimePortal::new(&portal_config(), registrar.clone()).expect("portal");
        portal.start().expect("start");
        let (worker, client) = portal_worker().await;
        portal.picker().add_worker(worker);
        // 首步 cleanup 在 worker 存活时跑过：此刻仍在册
        tokio::time::sleep(PICKER_CLEANUP_INTERVAL / 2).await;
        assert_eq!(portal.picker().len(), 1);

        portal.close().expect("close");
        assert_eq!(registrar.count(), 0, "outbound handler removed");
        client.close(); // carrier 在 close 之后才断

        tokio::time::sleep(PICKER_CLEANUP_INTERVAL + Duration::from_millis(1)).await;
        for _ in 0..100 {
            if portal.picker().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            portal.picker().len(),
            0,
            "closed worker must be evicted within one period after close"
        );

        portal.start().expect("restart");
        assert_eq!(registrar.count(), 1, "handler re-registered on restart");
        assert_eq!(portal.fx.counts().active, 1, "restart must not start a second cleanup loop");

        let scope = portal.fx.downgrade();
        drop(portal);
        assert!(scope.spawn(async {}).is_err(), "cleanup loop lifetime = portal object");
    }

    #[tokio::test]
    async fn portal_close_before_start_and_repeated_close_are_idempotent() {
        let registrar = Arc::new(StubOutboundRegistrar::new());
        let portal = RuntimePortal::new(&portal_config(), registrar.clone()).expect("portal");
        portal.close().expect("close before start is safe");
        portal.close().expect("repeated close before start is safe");
        assert_eq!(registrar.count(), 0);

        portal.start().expect("start");
        assert_eq!(registrar.count(), 1);
        portal.start().expect("repeated start is idempotent");
        assert_eq!(registrar.count(), 1, "must not double-register");

        portal.close().expect("close");
        assert_eq!(registrar.count(), 0);
        portal.close().expect("repeated close is idempotent");
        assert_eq!(registrar.count(), 0);
    }

    #[tokio::test]
    async fn portal_stale_handler_is_rejected_after_close_and_restart() {
        use xray_common::net::{address::Address, network::Network, port::Port};

        let registrar = Arc::new(StubOutboundRegistrar::new());
        let portal = RuntimePortal::new(&portal_config(), registrar.clone()).expect("portal");
        portal.start().expect("start");
        let stale = registrar.handlers().remove(0);
        portal.close().expect("close");

        // portal 目标域 = reverse-carrier 分支：若闸未拦，会建 ClientWorker+PortalWorker
        // 并发布进 picker；close 后 stale Arc 必须直接被拒、picker 仍空。
        let dest = Destination::new(
            Address::new_domain(portal_config().domain),
            Port::new(0),
            Network::TCP,
        );
        let access = xray_app_dispatcher::AccessContext::default();
        let (r, w) = pipe::new();
        stale
            .dispatch_with_access(
                &dest,
                xray_transport::link::Link::new(Box::new(r), Box::new(w)),
                access.clone(),
            )
            .await;
        assert_eq!(portal.picker().len(), 0, "stale handler must not create worker after close");

        portal.start().expect("restart opens a new generation gate");
        let (r, w) = pipe::new();
        stale
            .dispatch_with_access(
                &dest,
                xray_transport::link::Link::new(Box::new(r), Box::new(w)),
                access,
            )
            .await;
        assert_eq!(portal.picker().len(), 0, "old-generation gate stays closed after restart");
    }

    #[tokio::test]
    async fn portal_close_and_wait_retires_workers_and_cleanup_task() {
        let registrar = Arc::new(StubOutboundRegistrar::new());
        let portal = RuntimePortal::new(&portal_config(), registrar.clone()).expect("portal");
        portal.start().expect("start");
        let (worker, _client) = portal_worker().await;
        portal.picker().add_worker(worker);
        assert_eq!(portal.fx.in_flight(), 1, "cleanup loop owned while running");

        tokio::time::timeout(RUNTIME_CLOSE_TIMEOUT, portal.close_and_wait())
            .await
            .expect("close_and_wait timeout")
            .expect("close_and_wait");
        assert_eq!(registrar.count(), 0, "handler unregistered");
        assert_eq!(portal.picker().len(), 0, "terminal worker evicted");
        assert_eq!(portal.fx.in_flight(), 0, "cleanup task joined");
        portal.close().expect("close after close_and_wait is idempotent");
    }

    /// 一条永不 EOF 的 carrier（携带 pipe 读写端）：用于验证停机收口。
    struct HoldingDispatch;

    #[async_trait::async_trait]
    impl LinkDispatch for HoldingDispatch {
        async fn dispatch(
            &self,
            _dest: &Destination,
            _inbound_tag: Option<&str>,
        ) -> Result<xray_transport::link::Link, ReverseError> {
            let (r, w) = pipe::new();
            Ok(xray_transport::link::Link::new(Box::new(r), Box::new(w)))
        }

        async fn dispatch_link(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
            _inbound_tag: Option<&str>,
        ) -> Result<(), ReverseError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn bridge_close_and_wait_joins_monitor_and_workers() {
        let bridge = RuntimeBridge::new(
            &BridgeConfig { tag: "bridge-tag".into(), domain: "t.example.com".into() },
            Arc::new(HoldingDispatch),
        )
        .expect("bridge");
        bridge.start().expect("start");
        tokio::time::timeout(Duration::from_secs(2), async {
            while bridge.worker_count() != 1 || bridge.fx.in_flight() == 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("monitor creates one worker and stays owned");

        tokio::time::timeout(RUNTIME_CLOSE_TIMEOUT, bridge.close_and_wait())
            .await
            .expect("close_and_wait timeout")
            .expect("close_and_wait");
        assert_eq!(bridge.worker_count(), 0, "all retired workers swept");
        assert_eq!(bridge.fx.in_flight(), 0, "monitor task joined");
        assert!(bridge.workers.lock().closing, "closing fence set");
        assert_eq!(bridge.worker_count(), 0);
    }

    /// monitor_step 在 `BridgeWorker::new` 内 await dispatcher 时 close 胜出：
    /// 新 carrier 必须立即关闭并入保留集，不得发布进 active 选择集。
    struct GatedDispatch {
        started: tokio::sync::mpsc::UnboundedSender<()>,
        release: Arc<tokio::sync::Notify>,
        dialed: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl LinkDispatch for GatedDispatch {
        async fn dispatch(
            &self,
            _dest: &Destination,
            _inbound_tag: Option<&str>,
        ) -> Result<xray_transport::link::Link, ReverseError> {
            self.dialed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = self.started.send(());
            self.release.notified().await;
            let (r, w) = pipe::new();
            Ok(xray_transport::link::Link::new(Box::new(r), Box::new(w)))
        }

        async fn dispatch_link(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
            _inbound_tag: Option<&str>,
        ) -> Result<(), ReverseError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn bridge_close_racing_worker_creation_never_publishes_worker() {
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let dialed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bridge = RuntimeBridge::new(
            &BridgeConfig { tag: "bridge-tag".into(), domain: "t.example.com".into() },
            Arc::new(GatedDispatch {
                started: started_tx,
                release: Arc::clone(&release),
                dialed: Arc::clone(&dialed),
            }),
        )
        .expect("bridge");
        bridge.start().expect("start");
        tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .expect("dispatcher entered")
            .expect("started signal");

        bridge.close().expect("close while monitor_step awaits dispatch");
        assert_eq!(bridge.worker_count(), 0, "no worker published while creation in flight");
        release.notify_one();
        tokio::time::timeout(RUNTIME_CLOSE_TIMEOUT, bridge.close_and_wait())
            .await
            .expect("close_and_wait timeout")
            .expect("close_and_wait");
        assert_eq!(dialed.load(std::sync::atomic::Ordering::SeqCst), 1);
        let pool = bridge.workers.lock();
        assert!(pool.active.is_empty(), "late-created worker must never enter active set");
        assert!(pool.retained.is_empty(), "retired worker terminal and swept");
    }
}
