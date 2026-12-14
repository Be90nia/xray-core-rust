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

use skeleton_infra::fx::FxScope;
use tokio::sync::watch;
use xray_common::net::destination::Destination;

use crate::worker::{BridgeWorker, PortalWorker};

/// Bridge monitor 周期（Go `bridge.go:44` Interval: 2s）。
pub const BRIDGE_MONITOR_INTERVAL: Duration = Duration::from_secs(2);

/// Portal picker 清理周期（Go `portal.go:149` Interval: 30s）。
pub const PICKER_CLEANUP_INTERVAL: Duration = Duration::from_secs(30);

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
}

impl BridgeWorkerPool {
    /// 一轮清理（Go `Bridge.cleanup`）：非 active 移出选择集；已 closed 且帧
    /// 循环结束（monitor 收尾完成）的保留项才可 drop（GH #63 收尾不可砍）。
    fn sweep(&mut self) {
        let (active, draining): (Vec<_>, Vec<_>) =
            self.active.drain(..).partition(|w| w.is_active());
        self.active = active;
        self.retained.extend(draining);
        self.retained.retain(|w| !(w.is_closed() && w.frame_loop_finished()));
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
    tag: String,
    domain: String,
    workers: std::sync::Arc<parking_lot::Mutex<BridgeWorkerPool>>,
    /// monitor 停止信号（close 发 true 并摘除 sender；重启建新信道——旧循环
    /// 盯旧信道必然退出，close/start 往返不会叠加 monitor 循环）。
    stop_tx: parking_lot::Mutex<Option<watch::Sender<bool>>>,
    /// B6（bd t975）：monitor 循环唯一托管口（坑约束 5）。scope 随 Self drop
    /// 兜底 abort；协作停机仍走 stop_rx（与 Go monitorTask.Close 语义一致）。
    fx: Arc<FxScope>,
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
            tag: config.tag.clone(),
            domain: config.domain.clone(),
            workers: std::sync::Arc::new(parking_lot::Mutex::new(BridgeWorkerPool::default())),
            stop_tx: parking_lot::Mutex::new(None),
            fx: Arc::new(FxScope::new()),
        })
    }

    /// monitor 一轮（Go `Bridge.monitor`，bridge.go:68-91）。
    async fn monitor_step(
        dispatcher: &std::sync::Arc<dyn LinkDispatch>,
        domain: &str,
        tag: &str,
        workers: &std::sync::Arc<parking_lot::Mutex<BridgeWorkerPool>>,
    ) -> Result<(), ReverseError> {
        // cleanup（bridge.go:49-66）：非 active 移入保留集，不在此处销毁。
        // Go 对 Closed worker 调 Timer.SetTimeout(0)——terminate=worker.Close 已
        // 关闭，为幂等 no-op，此处等价省略。
        workers.lock().sweep();

        // 快照后逐个 await（parking_lot guard 不可跨 await）
        let active: Vec<std::sync::Arc<BridgeWorker>> = workers.lock().active.clone();
        let mut num_connections = 0u32;
        let num_worker = active.len() as u32;
        for w in &active {
            num_connections += w.connections().await;
        }

        if should_create_bridge_worker(num_worker as usize, num_connections) {
            match BridgeWorker::new(domain, tag, std::sync::Arc::clone(dispatcher)).await {
                Ok(w) => workers.lock().active.push(w),
                Err(e) => {
                    // Go bridge.go:83-86：LogWarning + return nil（不中断 monitor）
                    crate::error::at_warning(&e);
                },
            }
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
        let (stop_tx, mut stop_rx) = watch::channel(false);
        *guard = Some(stop_tx);
        drop(guard);
        let dispatcher = std::sync::Arc::clone(&self.dispatcher);
        let domain = self.domain.clone();
        let tag = self.tag.clone();
        let workers = std::sync::Arc::clone(&self.workers);
        // 闸关不可达：内部 scope 无 close 调用（停机走 stop_rx 协作退出）。
        self.fx
            .spawn_tracked(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(BRIDGE_MONITOR_INTERVAL) => {}
                        _ = wait_stop(&mut stop_rx) => break,
                    }
                    if Self::monitor_step(&dispatcher, &domain, &tag, &workers).await.is_err() {
                        break;
                    }
                }
            })
            .expect("internal FxScope is never closed");
        Ok(())
    }

    fn close(&self) -> Result<(), ReverseError> {
        // Go `Bridge.Close` = monitorTask.Close()（worker 交由各自 timer 收尾）
        if let Some(tx) = self.stop_tx.lock().take() {
            let _ = tx.send(true);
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
pub struct RuntimePortal {
    registrar: std::sync::Arc<dyn crate::outbound::OutboundRegistrar>,
    tag: String,
    domain: String,
    picker: std::sync::Arc<StaticMuxPicker<std::sync::Arc<PortalWorker>>>,
    /// picker 清理循环停止信号（语义同 [`RuntimeBridge::stop_tx`]）。
    stop_tx: parking_lot::Mutex<Option<watch::Sender<bool>>>,
    /// B6（bd t975）：picker cleanup 循环唯一托管口（坑约束 5）。scope 随 Self
    /// drop 兜底 abort；协作停机仍走 stop_rx。
    fx: Arc<FxScope>,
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
            stop_tx: parking_lot::Mutex::new(None),
            fx: Arc::new(FxScope::new()),
        })
    }

    pub fn picker(&self) -> &std::sync::Arc<StaticMuxPicker<std::sync::Arc<PortalWorker>>> {
        &self.picker
    }
}

impl Portal for RuntimePortal {
    fn start(&self) -> Result<(), ReverseError> {
        let mut guard = self.stop_tx.lock();
        if guard.is_some() {
            return Ok(()); // 已在跑
        }
        // Go portal.go:56-61：AddHandler；picker 30s cleanup（portal.go:145-152）
        self.registrar.add_handler(
            &self.tag,
            std::sync::Arc::new(crate::outbound::PortalOutbound::new(
                self.tag.clone(),
                std::sync::Arc::clone(&self.picker),
                self.domain.clone(),
            )),
        )?;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        *guard = Some(stop_tx);
        drop(guard);
        let picker = std::sync::Arc::clone(&self.picker);
        // 闸关不可达：内部 scope 无 close 调用（停机走 stop_rx 协作退出）。
        self.fx
            .spawn_tracked(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(PICKER_CLEANUP_INTERVAL) => {}
                        _ = wait_stop(&mut stop_rx) => break,
                    }
                    picker.cleanup();
                }
            })
            .expect("internal FxScope is never closed");
        Ok(())
    }

    fn close(&self) -> Result<(), ReverseError> {
        if let Some(tx) = self.stop_tx.lock().take() {
            let _ = tx.send(true);
        }
        self.registrar.remove_handler(&self.tag)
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
        RuntimeBridge::monitor_step(&dispatcher, "t.example.com", "bridge-tag", &bridge.workers)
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
                || w.upgrade().is_some_and(|w| w.is_closed() && w.frame_loop_finished()),
                "frame loop and monitor cleanup finish",
            )
            .await;
        }
        RuntimeBridge::monitor_step(&dispatcher, "t.example.com", "bridge-tag", &bridge.workers)
            .await
            .expect("monitor step");
        assert!(weak.upgrade().is_none(), "closed+drained worker 最终回收");
    }
}
