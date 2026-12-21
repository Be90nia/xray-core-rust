//! Portal outbound handler 集成。
//!
//! 对应 Go `portal.go` 的 `Outbound` struct（实现 `outbound.Handler.Dispatch`）+
//! `Portal.Start()` 调用 `ohm.AddHandler` / `Portal.Close()` 调用 `ohm.RemoveHandler`。
//!
//! - [`OutboundRegistrar`]：对应 Go `outbound.Manager.AddHandler/RemoveHandler`， 生产实现
//!   [`SimpleOhmRegistrar`]（包 xray-app-dispatcher 的 `SimpleOhm`）
//! - [`PortalOutbound`]：注册进 outbound manager 的 portal 出站 handler， `dispatch` = Go
//!   `Outbound.Dispatch` → `Portal.HandleConnection`

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use xray_app_dispatcher::{DispatchHandler, default::SimpleOhm};
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_frame::scope::ComponentScope;
use xray_mux::{
    client::{ClientWorker, Link as MuxLink},
    session::ClientStrategy,
};
use xray_transport::link::Link as TransportLink;

use crate::{
    bridge::is_domain, error::ReverseError, picker::StaticMuxPicker, worker::PortalWorker,
};

/// 常规连接 dispatch 的换 worker 重试上限（Go `ClientManager.Dispatch`
/// 的 `for i := 0; i < 16` 环，mux client.go:30-42）。
const MAX_DISPATCH_RETRY: usize = 16;

/// Portal generation 准入闸（GH #143）：close 原子关闭新工作准入，并记账
/// 已准入调用（含已移交到 dispatch task 的 guard）直到其收口。
pub(crate) struct PortalAdmissionGate {
    closed: AtomicBool,
    in_flight: AtomicUsize,
}

impl PortalAdmissionGate {
    pub(crate) fn new() -> Self {
        Self { closed: AtomicBool::new(false), in_flight: AtomicUsize::new(0) }
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// 原子准入：闸已关返 None；成功返回 guard（drop 记账归还）。
    pub(crate) fn try_enter(self: &Arc<Self>) -> Option<PortalAdmissionGuard> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        if self.closed.load(Ordering::Acquire) {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(PortalAdmissionGuard(Arc::clone(self)))
    }

    /// 等待已准入调用全部收口（有界；超时返 false）。
    pub(crate) async fn wait_idle(&self, timeout: std::time::Duration) -> bool {
        tokio::time::timeout(timeout, async {
            while self.in_flight.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        })
        .await
        .is_ok()
    }
}

/// 一次准入的 RAII guard：随 handle_connection / 已移交 dispatch task 存活。
pub(crate) struct PortalAdmissionGuard(Arc<PortalAdmissionGate>);

impl Drop for PortalAdmissionGuard {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Outbound handler 注册 trait。
///
/// 对应 Go `outbound.Manager.AddHandler / RemoveHandler`。
/// Portal 在 `start()` 时注册、`close()` 时注销。
pub trait OutboundRegistrar: Send + Sync {
    /// 注册 handler（tag 对应 Portal.tag）。
    fn add_handler(&self, tag: &str, handler: Arc<dyn DispatchHandler>)
    -> Result<(), ReverseError>;

    /// 按 tag 注销 handler。
    fn remove_handler(&self, tag: &str) -> Result<(), ReverseError>;
}

/// 生产注册器：`SimpleOhm`（xray-app-dispatcher）→ [`OutboundRegistrar`]。
pub struct SimpleOhmRegistrar(pub Arc<SimpleOhm>);

impl OutboundRegistrar for SimpleOhmRegistrar {
    fn add_handler(
        &self,
        tag: &str,
        handler: Arc<dyn DispatchHandler>,
    ) -> Result<(), ReverseError> {
        self.0.add(tag, handler);
        Ok(())
    }

    fn remove_handler(&self, tag: &str) -> Result<(), ReverseError> {
        if self.0.remove(tag) { Ok(()) } else { Err(ReverseError::OutboundMetadataMissing) }
    }
}

/// 测试用注册器：记录 `(tag, handler)` 列表。
pub struct StubOutboundRegistrar {
    handlers: parking_lot::Mutex<Vec<(String, Arc<dyn DispatchHandler>)>>,
}

impl StubOutboundRegistrar {
    #[must_use]
    pub fn new() -> Self {
        Self { handlers: parking_lot::Mutex::new(Vec::new()) }
    }

    pub fn count(&self) -> usize {
        self.handlers.lock().len()
    }

    pub fn tags(&self) -> Vec<String> {
        self.handlers.lock().iter().map(|(t, _)| t.clone()).collect()
    }

    /// 取当前已注册 handler 的克隆（测试 stale handler 在 close 后仍被调用）。
    pub fn handlers(&self) -> Vec<Arc<dyn DispatchHandler>> {
        self.handlers.lock().iter().map(|(_, h)| Arc::clone(h)).collect()
    }
}

impl Default for StubOutboundRegistrar {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundRegistrar for StubOutboundRegistrar {
    fn add_handler(
        &self,
        tag: &str,
        handler: Arc<dyn DispatchHandler>,
    ) -> Result<(), ReverseError> {
        self.handlers.lock().push((tag.to_string(), handler));
        Ok(())
    }

    fn remove_handler(&self, tag: &str) -> Result<(), ReverseError> {
        let mut handlers = self.handlers.lock();
        let before = handlers.len();
        handlers.retain(|(t, _)| t != tag);
        if handlers.len() == before {
            return Err(ReverseError::OutboundMetadataMissing);
        }
        Ok(())
    }
}

/// Portal outbound handler（对应 Go `portal.go` 的 `Outbound`，104-119 行）。
///
/// 持 picker + portal domain；`dispatch` 即 Go `Portal.HandleConnection`
/// （portal.go:67-101）：
/// - 目标域 == portal domain：本连接是 bridge 建来的反向 carrier—— `mux.NewClientWorker(link)` +
///   `NewPortalWorker` + `picker.AddWorker`
/// - 其余：picker 选 worker，dispatch 子会话到 carrier
pub struct PortalOutbound {
    tag: String,
    picker: Arc<StaticMuxPicker<Arc<PortalWorker>>>,
    domain: String,
    /// B6（bd t975）：client dispatch 后台任务唯一托管口（坑约束 5）。scope 随
    /// Self drop 兜底 abort（RuntimePortal::close 摘除注册即回收）。
    fx: ComponentScope,
    /// GH #143：Portal generation 准入闸（RuntimePortal 持有同一份；close 关闸）。
    gate: Arc<PortalAdmissionGate>,
}

impl PortalOutbound {
    #[must_use]
    pub fn new(
        tag: String,
        picker: Arc<StaticMuxPicker<Arc<PortalWorker>>>,
        domain: String,
    ) -> Self {
        Self::with_gate(tag, picker, domain, Arc::new(PortalAdmissionGate::new()))
    }

    pub(crate) fn with_gate(
        tag: String,
        picker: Arc<StaticMuxPicker<Arc<PortalWorker>>>,
        domain: String,
        gate: Arc<PortalAdmissionGate>,
    ) -> Self {
        Self { tag, picker, domain, fx: ComponentScope::new("xray_app_reverse::portal"), gate }
    }

    /// 对应 Go `Portal.HandleConnection`（portal.go:67-101）。
    ///
    /// `access`：入站 ctx（txno④，Go client.go:268-271 `IsReverseMuxFromContext`
    /// 时 `NewWriter(..., inbound)` 携带 inbound 的等价通道）——常规连接经
    /// carrier 下发 New 帧时把 `from`/`local` 作为 source/local 写出（二者均可
    /// 解析才携带，空值/缺省行为与改造前一致）。
    pub async fn handle_connection(
        &self,
        dest: &Destination,
        link: TransportLink,
        access: &xray_app_dispatcher::AccessContext,
    ) -> Result<(), ReverseError> {
        // 每次 invocation（含 stale handler clone）先过 generation 准入闸：
        // RuntimePortal close 关闸后直接拒绝，不创建 worker、不派发会话。
        let Some(admission_guard) = self.gate.try_enter() else {
            return Err(ReverseError::AlreadyDisposed);
        };
        if is_domain(dest.address().as_domain(), &self.domain) {
            // 反向 carrier：在链路上起 mux client + portal worker
            let client = ClientWorker::new(
                MuxLink { reader: link.reader, writer: link.writer },
                ClientStrategy::default(),
            );
            let worker = PortalWorker::new(client).await?;
            self.picker.add_worker(Arc::clone(&worker));
            // 发布与 close 竞态：close 已关闸 ⇒ 不把该 worker 留在可选集。
            if self.gate.is_closed() {
                worker.close();
                return Err(ReverseError::AlreadyDisposed);
            }
            // Go portal.go:87-92：reader 为 pipe 时立即返回（carrier 会话由
            // ClientWorker 内部驱动，本函数无需等待）
            return Ok(());
        }

        // 常规连接：picker 选 worker 后 dispatch。
        // Go portal.go:96-99 的 UDP EndpointOverride（OriginalTarget ctx）无 Rust
        // 对应物（dispatch 签名无 OriginalTarget），不翻译。
        // `ClientWorker::dispatch` 现按 reader 类型分派等待语义（GH #122：pipe
        // reader 立即返回，真实连接等会话结束）；本函数恒经 spawn 立即返回，
        // 与 Go 对 pipe reader 的语义一致。
        let d = dest.clone();
        let inbound = reverse_mux_inbound(access);
        let mux_link = MuxLink { reader: link.reader, writer: link.writer };

        // Go `ClientManager.Dispatch`（mux client.go:30-42）：同一 link 最多 16 次
        // 换 worker 重选。重试落在权威准入（worker 原子预留，不碰 link）；link
        // 一旦提交进会话即不可再换 worker（安装失败时两端已回收，终态失败不重试），
        // 故安装放到 spawn 里做。rank 递增枚举候选：静态 picker 没有 Go
        // `IncrementalWorkerPicker` 的新建/清理，重调只会拿到同一候选。
        // 预提交拒绝原因逐类区分：Capacity/Draining/Closed 都未消耗 link →
        // 换下一候选；候选耗尽才返真实错误（绝不把丢 link 报成功）。
        let mut reserved: Option<(Arc<PortalWorker>, Arc<xray_mux::session::Session>)> = None;
        let mut last_reject = None;
        let mut first_pick_error: Option<ReverseError> = None;
        let mut attempts = 0usize;
        for rank in 0..MAX_DISPATCH_RETRY {
            if self.gate.is_closed() {
                return Err(ReverseError::AlreadyDisposed);
            }
            let worker = match self.picker.pick_available_nth(rank) {
                Ok(w) => w,
                Err(e) => {
                    if attempts == 0 {
                        first_pick_error = Some(e);
                    }
                    break;
                },
            };
            attempts += 1;
            match worker.admit_session().await {
                Ok(session) => {
                    reserved = Some((worker, session));
                    break;
                },
                Err(reason) => {
                    last_reject = Some(reason);
                },
            }
        }
        let Some((worker, session)) = reserved else {
            if let Some(e) = first_pick_error {
                return Err(e);
            }
            return Err(ReverseError::PortalDispatchFailed(format!(
                "no mux worker accepted the session after {attempts} attempt(s); last rejection: {last_reject:?}"
            )));
        };
        // 准入守卫移交到 spawned dispatch task：RuntimePortal close_and_wait 据
        // 此等待已提交 dispatch 收口；close 已关闸则回滚刚预留的空会话。
        if self.gate.is_closed() {
            session.close().await;
            return Err(ReverseError::AlreadyDisposed);
        }

        // 每连接 spawn 前先收割（bd 86i4h 阶段2）：条目不随累计连接数增长。
        let session_for_cleanup = Arc::clone(&session);
        let spawned = self.fx.spawn(async move {
            let _admission_guard = admission_guard;
            if !worker.client().dispatch_on_session(session, &d, mux_link, None, inbound).await {
                // 会话已分配但 link 装不进去（carrier 在占位与安装之间死亡）：
                // 已提交的 link 不可重试/重放，mux 已关闭该会话；此处只留可观测终态。
                tracing::warn!(
                    target: "xray_app_reverse",
                    "reverse portal: mux session install failed after admission, connection dropped"
                );
            }
        });
        if spawned.is_err() {
            session_for_cleanup.close().await;
            return Err(ReverseError::PortalDispatchFailed(
                "portal connection spawn rejected".into(),
            ));
        }
        Ok(())
    }
}

/// 入站 ctx → Reverse-mux (source, local)（txno④）。
///
/// `from`/`local` 均可解析为 `ip:port` 才返回 `Some`；任一缺失（空串、
/// 域名形态、解析失败）返回 `None`——New 帧退回无元数据形态（与改造前
/// 线格式兼容）。网络恒 TCP（portal 写侧承载的是入站 TCP 会话元数据；
/// Go inbound.Source 由 TCP conn RemoteAddr 构造，frame.go:88 同判）。
fn reverse_mux_inbound(
    access: &xray_app_dispatcher::AccessContext,
) -> Option<(Destination, Destination)> {
    let source = parse_ip_destination(access.from.as_str())?;
    let local = parse_ip_destination(access.local.as_str())?;
    Some((source, local))
}

/// `"ip:port"` → TCP [`Destination`]（Go net.TCPDestination(addr, port)）。
///
/// 域名形态/空串/解析失败 → `None`（New 帧退回无元数据形态）。
fn parse_ip_destination(s: &str) -> Option<Destination> {
    let addr: std::net::SocketAddr = s.parse().ok()?;
    let address = match addr.ip() {
        std::net::IpAddr::V4(v4) => Address::IPv4(v4),
        std::net::IpAddr::V6(v6) => Address::IPv6(v6),
    };
    Some(Destination::new(address, Port::new(addr.port()), Network::TCP))
}

impl DispatchHandler for PortalOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    /// 对应 Go `Outbound.Dispatch`（portal.go:113-119）：HandleConnection；
    /// 出错 log + 拆链（Go Interrupt，此处已并入 handle_connection 错误路径）。
    fn dispatch(
        &self,
        dest: &Destination,
        link: TransportLink,
    ) -> xray_app_dispatcher::default::PinFuture<()> {
        self.dispatch_with_access(dest, link, xray_app_dispatcher::AccessContext::default())
    }

    /// 带 access 的 dispatch（bd zk9bv）：入站 ctx 的 `from`/`local` 必须进
    /// `handle_connection`——它是 New 帧 source/local 的唯一来源（Go
    /// `IsReverseMuxFromContext` 时 `NewWriter(..., inbound)` 携带 inbound）。
    /// 旧实现恒传 `AccessContext::default()` ⇒ portal 侧拿不到真实客户端来源，
    /// `sourceIP`/`sourcePort` 路由与 access log 全失效。
    fn dispatch_with_access(
        &self,
        dest: &Destination,
        link: TransportLink,
        access: xray_app_dispatcher::AccessContext,
    ) -> xray_app_dispatcher::default::PinFuture<()> {
        let tag = self.tag.clone();
        let picker = Arc::clone(&self.picker);
        let domain = self.domain.clone();
        let fx = self.fx.clone();
        let gate = Arc::clone(&self.gate);
        let dest = dest.clone();
        Box::pin(async move {
            let outbound = PortalOutbound { tag, picker, domain, fx, gate };
            if let Err(e) = outbound.handle_connection(&dest, link, &access).await {
                tracing::info!(
                    target: "xray_app_reverse",
                    error = %e,
                    "failed to process reverse connection"
                );
            }
        })
    }
}

impl std::fmt::Debug for PortalOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalOutbound")
            .field("tag", &self.tag)
            .field("domain", &self.domain)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_registrar_add_remove() {
        let reg = StubOutboundRegistrar::new();
        let h = Arc::new(PortalOutbound::new(
            "portal_out".into(),
            Arc::new(StaticMuxPicker::new()),
            "t.example.com".into(),
        )) as Arc<dyn DispatchHandler>;
        reg.add_handler("portal_out", h).unwrap();
        assert_eq!(reg.count(), 1);
        assert_eq!(reg.tags(), vec!["portal_out".to_string()]);
        reg.remove_handler("portal_out").unwrap();
        assert_eq!(reg.count(), 0);
    }

    #[test]
    fn stub_registrar_remove_missing_errors() {
        let reg = StubOutboundRegistrar::new();
        let err = reg.remove_handler("nope").unwrap_err();
        assert!(matches!(err, ReverseError::OutboundMetadataMissing));
    }

    #[test]
    fn stub_registrar_add_multiple() {
        let reg = StubOutboundRegistrar::new();
        let mk = |t: &str| {
            Arc::new(PortalOutbound::new(t.into(), Arc::new(StaticMuxPicker::new()), "d".into()))
                as Arc<dyn DispatchHandler>
        };
        reg.add_handler("a", mk("a")).unwrap();
        reg.add_handler("b", mk("b")).unwrap();
        assert_eq!(reg.count(), 2);
        reg.remove_handler("a").unwrap();
        assert_eq!(reg.count(), 1);
    }

    #[test]
    fn stub_registrar_default_is_empty() {
        let reg = StubOutboundRegistrar::default();
        assert_eq!(reg.count(), 0);
    }

    #[test]
    fn portal_outbound_debug_format() {
        let h = PortalOutbound::new(
            "portal_out".into(),
            Arc::new(StaticMuxPicker::new()),
            "d.example.com".into(),
        );
        let s = format!("{h:?}");
        assert!(s.contains("PortalOutbound"));
        assert!(s.contains("portal_out"));
    }
}

#[cfg(test)]
mod dispatch_retry_tests {
    use xray_buf::pipe;

    use super::*;

    /// 可用的 mux client：carrier 两端是 pipe，`fetch_output` 挂起等数据。
    fn mux_client() -> Arc<ClientWorker> {
        let (r, w) = pipe::new();
        ClientWorker::new(
            MuxLink { reader: Box::new(r), writer: Box::new(w) },
            ClientStrategy::default(),
        )
    }

    /// portal worker + 控制会话落账后的累计会话数。
    ///
    /// `dead = true` 复现「carrier 已死、worker 关闭标志尚未收敛」的竞窗：
    /// 会话管理器已关（`allocate_session` 必然失败），但 `is_closed`/`is_full`
    /// 仍为 false ⇒ picker 照样把它选出来。
    async fn portal_worker(dead: bool) -> (Arc<PortalWorker>, u16) {
        let client = mux_client();
        let worker = PortalWorker::new(Arc::clone(&client)).await.expect("portal worker");
        let before = client.session_count();
        if dead {
            client.session_manager().close().await;
            // 管理器关了但 worker 标志未翻：picker 仍认为可用。
            assert!(!client.is_full());
        }
        (worker, before)
    }

    fn sample_link() -> TransportLink {
        let (r, w) = pipe::new();
        TransportLink::new(Box::new(r), Box::new(w))
    }

    fn sample_dest() -> Destination {
        Destination::new(Address::new_domain("target.example.com"), Port::new(80), Network::TCP)
    }

    fn outbound(picker: Arc<StaticMuxPicker<Arc<PortalWorker>>>) -> PortalOutbound {
        PortalOutbound::new("portal".into(), picker, "d.example.com".into())
    }

    #[tokio::test]
    async fn dispatch_retries_onto_next_worker_when_first_refuses() {
        let (doomed, doomed_before) = portal_worker(true).await;
        let (healthy, healthy_before) = portal_worker(false).await;

        let picker = Arc::new(StaticMuxPicker::new());
        picker.add_worker(Arc::clone(&doomed));
        picker.add_worker(Arc::clone(&healthy));

        outbound(picker)
            .handle_connection(
                &sample_dest(),
                sample_link(),
                &xray_app_dispatcher::AccessContext::default(),
            )
            .await
            .expect("retry must land on the healthy worker");

        // rank 0 = doomed（活跃数平手取先入列）：占位被拒 → rank 1 = healthy 装下。
        assert_eq!(doomed.client().session_count(), doomed_before, "失败 worker 不得新增会话");
        assert_eq!(
            healthy.client().session_count(),
            healthy_before + 1,
            "次优 worker 应从第二次 pick 收到这条会话"
        );
    }

    #[tokio::test]
    async fn draining_worker_rejects_admission_and_picker_never_routes_to_it() {
        use xray_mux::client::DispatchRejectReason;
        let (worker, before) = portal_worker(false).await;
        worker.mark_draining_for_test();

        // 权威准入拒绝（即使调用方手里还持有 stale candidate handle）。
        let err = match worker.admit_session().await {
            Ok(_) => panic!("draining worker must reject"),
            Err(e) => e,
        };
        assert_eq!(err, DispatchRejectReason::Draining);
        assert_eq!(worker.client().session_count(), before, "draining reject admits no session");

        // Picker 只选 accepts_new_work：draining-only 不得成功派发。
        let picker = Arc::new(StaticMuxPicker::new());
        picker.add_worker(worker);
        let err = outbound(picker)
            .handle_connection(
                &sample_dest(),
                sample_link(),
                &xray_app_dispatcher::AccessContext::default(),
            )
            .await
            .expect_err("draining-only portal must not accept a connection");
        assert!(matches!(err, ReverseError::NoWorkerAvailable), "got {err:?}");
    }

    #[tokio::test]
    async fn dispatch_errors_after_sixteen_refusals() {
        let picker = Arc::new(StaticMuxPicker::new());
        for _ in 0..MAX_DISPATCH_RETRY {
            let (worker, _) = portal_worker(true).await;
            picker.add_worker(worker);
        }

        let err = outbound(picker)
            .handle_connection(
                &sample_dest(),
                sample_link(),
                &xray_app_dispatcher::AccessContext::default(),
            )
            .await
            .expect_err("16 个 worker 全部拒绝 ⇒ 必须显式失败，不得 Ok");

        // 提前退出会拿到 NoWorkerAvailable（rank 用尽）；PortalDispatchFailed 才证明
        // 16 个 rank 都被试过且都被拒。
        assert!(matches!(err, ReverseError::PortalDispatchFailed(_)), "got {err:?}");
    }
}
