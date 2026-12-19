//! Observer 编排 + ProbeExecutor / OutboundSelector / Scheduler 注入 trait。
//!
//! 对应 Go `app/observatory/observer.go` 的 `Observer` struct + background loop。
//! 实际 HTTP probe + dispatcher dial 全部留 trait 注入，避免绑定 hyper/reqwest。

// GH #319：plain 与 burst 共用「收到合法 HTTP 响应即 alive」判定——Go 两条
// 探测路径都不看状态码（observer.go:175-186 / burst/ping.go MeasureDelay）。
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Condvar},
    task::{Context, Poll},
    time::{Duration, UNIX_EPOCH},
};

use parking_lot::Mutex;
use skeleton::clock::{Clock, SystemClock};
use skeleton_infra::fx::{CancelSource, CancelToken, cancel_pair};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use xray_app_dispatcher::DefaultDispatcher;
use xray_buf::{
    io::{Reader as BufReader, Writer as BufWriter},
    multi::MultiBuffer,
};
use xray_frame::{
    observe::{ObserveSink, Stage},
    scope::ComponentScope,
};
use xray_transport::{connection::Connection, link::Link};

use crate::{
    config::{ObservationResult, ObservatoryConfig, ProbeResult},
    error::{ObservatoryError, at_error},
    status::StatusStore,
};

/// OutboundSelector trait：返回受观察的 outbound tag 列表。
///
/// 对应 Go `outbound.HandlerSelector.Select(subjectSelector)`。
pub trait OutboundSelector: Send + Sync {
    fn select(&self, subject_selector: &[String]) -> Result<Vec<String>, ObservatoryError>;
}

/// 单次探测结果的纳秒精度形态（burst healthping 口径，GH #460）。
///
/// `ProbeResult.delay` 受 proto 契约约束为毫秒（plain observatory 同 Go
/// `GETTime.Milliseconds()`）；burst 的 Go `MeasureDelay` 返回 `time.Duration`
/// 纳秒，须保留亚毫秒精度直到写入 `HealthPingRtts`（内部即纳秒）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeNanosResult {
    pub alive: bool,
    pub duration_nanos: i64,
    pub last_error_reason: String,
}

/// `Duration` → `i64` 纳秒（饱和转换，超界不绕回负值）。
fn duration_nanos_i64(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

/// ProbeExecutor trait：对单个 outbound 执行一次 probe。
///
/// 对应 Go `Observer.probe(outbound)`：通过 tagged.Dialer + http.Client 探测一次。
pub trait ProbeExecutor: Send + Sync {
    fn probe(&self, outbound_tag: &str) -> ProbeResult;

    /// 纳秒精度探测（burst healthping，GH #460）。
    ///
    /// 缺省由 `probe` 的毫秒结果换算，既有实现零改动；真实 HTTP executor 覆写
    /// 以保留亚毫秒耗时（不被 `as_millis()` 截成 0）。
    fn probe_nanos(&self, outbound_tag: &str) -> ProbeNanosResult {
        let result = self.probe(outbound_tag);
        ProbeNanosResult {
            alive: result.alive,
            duration_nanos: if result.alive {
                result.delay.max(0).saturating_mul(1_000_000)
            } else {
                0
            },
            last_error_reason: result.last_error_reason,
        }
    }

    /// 可取消探测（GH #329/#433）：收到取消即返回 `None`（incomplete，不发布）。
    ///
    /// 默认实现只在阻塞 `probe` 前后检查取消态；会阻塞于 dial/TLS/读响应的
    /// executor 必须覆写并在 I/O future 上竞速取消（`HttpProbeExecutor` /
    /// `RealOutboundProbeExecutor` 已覆写）。
    fn probe_with_cancel(&self, outbound_tag: &str, cancel: &CancelToken) -> Option<ProbeResult> {
        if cancel.is_cancelled() {
            return None;
        }
        let result = self.probe(outbound_tag);
        (!cancel.is_cancelled()).then_some(result)
    }

    /// 纳秒精度可取消探测（GH #329/#433）；取消语义同 [`Self::probe_with_cancel`]。
    fn probe_nanos_with_cancel(
        &self,
        outbound_tag: &str,
        cancel: &CancelToken,
    ) -> Option<ProbeNanosResult> {
        if cancel.is_cancelled() {
            return None;
        }
        let result = self.probe_nanos(outbound_tag);
        (!cancel.is_cancelled()).then_some(result)
    }
}

/// Clock 契约取秒（挂钟展示面）——status 时间戳统一入口（bd bf92 时钟扩面）。
fn unix_secs_of(clock: &dyn Clock) -> i64 {
    clock.now_system().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// 当前 Unix 时间（秒），用于 status 时间戳。
pub fn now_unix_secs() -> i64 {
    unix_secs_of(&SystemClock)
}

/// P3-3 统一观测流落点：每条探测结果经 `xray_frame::observe` 四元组
/// （conn_id/stage=Forward/peer/dest）单行发 `xray_frame::observatory` 事件；
/// `observe` 为 None（未接线，既有测试路径）零开销跳过。peer = 探测 URL 的
/// host:port（socket 对端），dest = 完整探测 URL。
fn emit_probe_event(
    observe: Option<&ObserveSink>,
    peer: &str,
    dest: &str,
    tag: &str,
    result: &ProbeResult,
) {
    if let Some(o) = observe {
        let reason = if result.last_error_reason.is_empty() {
            String::new()
        } else {
            format!(" reason={}", result.last_error_reason)
        };
        o.emit(
            Stage::Forward,
            peer.to_string(),
            dest.to_string(),
            &format!(
                "observatory probe tag={tag} alive={} delay={}ms{reason}",
                result.alive, result.delay
            ),
        );
    }
}

/// 探测事件的 peer/dest：dest = 原始 URL；peer = URL 解析出的 host:port
/// （解析失败回退原串——观测面自身禁因探测 URL 形态异常而 panic）。
fn probe_peer_dest(probe_url: &str) -> (String, String) {
    match parse_probe_url(probe_url) {
        Ok(url) => (url.socket_addr(), probe_url.to_string()),
        Err(_) => (probe_url.to_string(), probe_url.to_string()),
    }
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// 单次 probe 的 panic 兜底（GH #495）：Go 无 recover（`observer.go:90-106`
/// 直调 probe，panic 会终止进程）；Rust 的 worker panic 不得被 join `.ok()`
/// 静默吞掉——带 outbound tag 记日志，并返回 dead 结果覆盖旧 alive 状态。
fn probe_with_panic_guard(executor: &dyn ProbeExecutor, tag: &str) -> ProbeResult {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| executor.probe(tag))) {
        Ok(result) => result,
        Err(payload) => {
            let reason = panic_payload_message(payload.as_ref());
            tracing::warn!("observatory probe for outbound {tag} panicked: {reason}");
            ProbeResult {
                alive: false,
                delay: 0,
                last_error_reason: format!("probe panicked: {reason}"),
            }
        },
    }
}

/// 可取消探针的 panic 兜底：取消返回 `None`（incomplete，不发布）。
fn probe_with_panic_guard_cancellable(
    executor: &dyn ProbeExecutor,
    tag: &str,
    cancel: &CancelToken,
) -> Option<ProbeResult> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        executor.probe_with_cancel(tag, cancel)
    })) {
        Ok(result) => result,
        Err(payload) => {
            let reason = panic_payload_message(payload.as_ref());
            tracing::warn!("observatory probe for outbound {tag} panicked: {reason}");
            Some(ProbeResult {
                alive: false,
                delay: 0,
                last_error_reason: format!("probe panicked: {reason}"),
            })
        },
    }
}

/// 后台代际发布围栏：close/restart 递增代号后，旧代际结果（含 panic 兜底）
/// 不再写 status 或发观测事件。持 `state` 锁完成「校验代号 + 发布」，与
/// close 的代号递增严格串行。
#[derive(Clone, Copy)]
struct ProbeFence<'a> {
    state: &'a Arc<Mutex<ObserverState>>,
    generation: u64,
}

#[allow(clippy::too_many_arguments)]
fn commit_probe_result(
    fence: Option<ProbeFence<'_>>,
    status: &StatusStore,
    clock: &dyn Clock,
    observe: Option<&ObserveSink>,
    peer_ref: &str,
    dest_ref: &str,
    tag: &str,
    result: &ProbeResult,
) -> bool {
    if let Some(fence) = fence {
        let g = fence.state.lock();
        if !g.started || g.generation != fence.generation {
            return false;
        }
        let now = unix_secs_of(clock);
        emit_probe_event(observe, peer_ref, dest_ref, tag, result);
        status.update_with_probe_result(tag, result, now);
        return result.alive;
    }
    let now = unix_secs_of(clock);
    emit_probe_event(observe, peer_ref, dest_ref, tag, result);
    status.update_with_probe_result(tag, result, now);
    result.alive
}

/// 在途后台 probe 的同步排空屏障（GH #433）：close 在返回前等待计数归零，
/// 不依赖 tokio 调度（current_thread 运行时下同步 close 不会自锁）。
pub(crate) struct ProbeDrain {
    active: std::sync::Mutex<usize>,
    idle: Condvar,
}

/// close 等待在途 probe 终止的上界；超时返回 [`ObservatoryError::ProbesIncomplete`]。
pub(crate) const PROBE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

impl ProbeDrain {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self { active: std::sync::Mutex::new(0), idle: Condvar::new() })
    }

    pub(crate) fn enter(self: &Arc<Self>) -> ProbeDrainGuard {
        *self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
        ProbeDrainGuard { drain: Arc::clone(self) }
    }

    pub(crate) fn wait_idle(&self, timeout: Duration) -> bool {
        let deadline = SystemClock.now_instant() + timeout;
        let mut active = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while *active > 0 {
            let now = SystemClock.now_instant();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .idle
                .wait_timeout(active, deadline - now)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active = guard;
        }
        true
    }

    pub(crate) fn active(&self) -> usize {
        *self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub(crate) struct ProbeDrainGuard {
    drain: Arc<ProbeDrain>,
}

impl Drop for ProbeDrainGuard {
    fn drop(&mut self) {
        let mut active =
            self.drain.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *active = active.saturating_sub(1);
        if *active == 0 {
            self.drain.idle.notify_all();
        }
    }
}

/// 并发档 in-flight 探测上限（GH #467）：一轮最多同时 32 个探测线程，超出按
/// 波次分批。文档化的资源安全上限——Go goroutine 无此约束，OS 线程有。
const MAX_CONCURRENT_PROBES: usize = 32;

/// 同步驱动一个探测 future（GH #467）：调用方已在 blocking 上下文时复用当前
/// runtime（`Handle::block_on`，不新起线程）；裸线程/测试线程（无 runtime
/// 上下文）就地建临时 current-thread runtime 驱动。取代旧的「嵌套线程 + 每
/// probe 一个 runtime」形态——probe 契约是同步的、调用方已让出 runtime worker，
/// 再嵌线程只会把线程数翻倍。async worker 线程直调会在 `Handle::block_on` 处
/// 显式 panic（fail-visible，好过静默死锁；生产调用方全在 blocking 上下文）。
fn drive_probe_future<T>(fut: impl Future<Output = T>) -> Result<T, String> {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => Ok(handle.block_on(fut)),
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("probe runtime build failed: {e}"))?;
            Ok(rt.block_on(fut))
        },
    }
}

/// 超时预算的展示文案：整毫秒打整毫秒，带小数毫秒去尾零（GH #447 断言锚）。
fn fmt_timeout(d: Duration) -> String {
    let text = format!("{:.3}", d.as_secs_f64() * 1e3);
    let text = text.trim_end_matches('0').trim_end_matches('.');
    format!("{text}ms")
}

/// 对给定 tag 集合探测一轮（阻塞调用线程直到全部完成），返回是否任一存活。
///
/// 对应 Go `Observer.background()` 单轮探测部分（observer.go:81-110）。
/// `enable_concurrency` 为 true 时并行：每个 tag 起独立线程探测（Go
/// goroutine ↔ std::thread::spawn，scoped thread 借用非 'static 的 executor
/// 引用）；否则串行。4j5m：观察循环经 spawn_blocking 在独立线程池调用本函数，
/// runtime worker 不被同步 probe 占用。
///
/// 发布时机对齐 Go：并发 worker 完成即 `updateStatusForResult`（`observer.go:103-106`，
/// GH #496），串行同理（`observer.go:88-95`）；时间戳取完成时 `time.Now().Unix()`
/// （`observer.go:214`，GH #308）。
#[allow(clippy::too_many_arguments, reason = "内部单轮探测助手：既有参数与生命周期/代际围栏并列")]
fn probe_round_blocking(
    tags: &[String],
    executor: &dyn ProbeExecutor,
    status: &StatusStore,
    enable_concurrency: bool,
    clock: &dyn Clock,
    observe: Option<&ObserveSink>,
    probe_url: &str,
    cancel: Option<&CancelToken>,
    fence: Option<ProbeFence<'_>>,
) -> bool {
    let (peer, dest) = probe_peer_dest(probe_url);
    let peer_ref = peer.as_str();
    let dest_ref = dest.as_str();
    let mut any_alive = false;
    if enable_concurrency {
        // GH #467：并发档对 in-flight 探测设资源安全上限（固定 32）——不再为
        // 全部 selected tag 无界起 OS 线程（Go goroutine 轻量，OS 线程不是）。
        // 分批波次：每波 ≤ 上限个线程、join 完进下一波；单 tag 完成即发布的
        // 语义不变。上限是文档化的有意实现约束（resource-safe cap）。
        for chunk in tags.chunks(MAX_CONCURRENT_PROBES) {
            if cancel.is_some_and(|c| c.is_cancelled()) {
                break;
            }
            any_alive |= probe_chunk_blocking(
                chunk, executor, status, clock, observe, peer_ref, dest_ref, cancel, fence,
            );
        }
    } else {
        for tag in tags {
            if cancel.is_some_and(|c| c.is_cancelled()) {
                break;
            }
            let result = match cancel {
                Some(c) => match probe_with_panic_guard_cancellable(executor, tag, c) {
                    Some(result) => result,
                    None => break,
                },
                None => probe_with_panic_guard(executor, tag),
            };
            any_alive |= commit_probe_result(
                fence, status, clock, observe, peer_ref, dest_ref, tag, &result,
            );
        }
    }
    any_alive
}

/// 单波并发探测（≤ [`MAX_CONCURRENT_PROBES`] 个线程）：每 tag 一线程，完成即
/// 发布（`observer.go:103-106`，GH #496）。worker 发布阶段 panic 不静默跳过
/// （GH #495）。probe 自身 panic 由 [`probe_with_panic_guard`] 处理。
#[allow(clippy::too_many_arguments, reason = "内部单波探测助手：既有参数与生命周期/代际围栏并列")]
fn probe_chunk_blocking(
    chunk: &[String],
    executor: &dyn ProbeExecutor,
    status: &StatusStore,
    clock: &dyn Clock,
    observe: Option<&ObserveSink>,
    peer_ref: &str,
    dest_ref: &str,
    cancel: Option<&CancelToken>,
    fence: Option<ProbeFence<'_>>,
) -> bool {
    let mut any_alive = false;
    std::thread::scope(|s| {
        let handles: Vec<_> = chunk
            .iter()
            .map(|tag| {
                let worker_tag = tag.clone();
                let handle = s.spawn(move || {
                    if cancel.is_some_and(|c| c.is_cancelled()) {
                        return false;
                    }
                    let result = match cancel {
                        Some(c) => {
                            match probe_with_panic_guard_cancellable(executor, &worker_tag, c) {
                                Some(result) => result,
                                None => return false,
                            }
                        },
                        None => probe_with_panic_guard(executor, &worker_tag),
                    };
                    commit_probe_result(
                        fence,
                        status,
                        clock,
                        observe,
                        peer_ref,
                        dest_ref,
                        &worker_tag,
                        &result,
                    )
                });
                (tag.clone(), handle)
            })
            .collect();
        for (tag, handle) in handles {
            match handle.join() {
                Ok(alive) => any_alive |= alive,
                Err(payload) => {
                    let reason = panic_payload_message(payload.as_ref());
                    tracing::warn!(
                        "observatory probe worker for outbound {tag} panicked: {reason}"
                    );
                    let result = ProbeResult {
                        alive: false,
                        delay: 0,
                        last_error_reason: format!("probe panicked: {reason}"),
                    };
                    commit_probe_result(
                        fence, status, clock, observe, peer_ref, dest_ref, &tag, &result,
                    );
                },
            }
        }
    });
    any_alive
}

/// 等 `delay` 或取消信号；`true` = 收到取消，调用方应退出循环。
///
/// 对应 Go `background()` 的 `finished.Done()` + `time.Sleep(sleepTime)`
/// （`observer.go:92-95` / `115-117`）。biased 让 cancel 恒优先——否则 cancel
/// 与 sleep 同时 ready 时会多 probe 一轮（close 语义破坏）。
async fn wait_or_cancel(cancel: &CancelToken, delay: Duration) -> bool {
    if cancel.is_cancelled() {
        return true;
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => true,
        _ = tokio::time::sleep(delay) => cancel.is_cancelled(),
    }
}

/// 在 `state` 锁内校验代际并在同一临界区登记在途 probe（与 close 的代际
/// 递增串行，close 不可能在返回后漏掉新登记的在途 probe）。
fn enter_fenced_probe(
    state: &Arc<Mutex<ObserverState>>,
    drain: &Arc<ProbeDrain>,
    generation: u64,
) -> Option<ProbeDrainGuard> {
    let g = state.lock();
    if !g.started || g.generation != generation {
        return None;
    }
    Some(drain.enter())
}

/// Observer：观察者编排类。
///
/// 持有 config + StatusStore + IO 注入 trait，编排：
///   - `probe_all(selector, executor)`：执行一轮探测（并发或串行由调用方决定）
///   - `get_observation()`：返回当前快照
///   - `clear_removed_outbounds(tags)`：清理已移除的 outbound
pub struct Observer {
    config: ObservatoryConfig,
    status: Arc<StatusStore>,
    /// 后台探测代际状态（`start`/`close` 与 probe 发布围栏共用同一把锁）。
    state: Arc<Mutex<ObserverState>>,
    /// 在途后台 probe 排空屏障（GH #433：close 返回前等待归零）。
    drain: Arc<ProbeDrain>,
    /// P3-3 统一观测流出口：Some 时每条探测结果发 `xray_frame::observatory`
    /// 事件（xray_frame::observe::ObserveSink）；None = 零开销静默（缺省）。
    observe: Option<Arc<ObserveSink>>,
    /// 后台观察循环唯一托管口（bd t975 / 34nb2 ③）：component 域
    /// `ComponentScope`（组合包装 udf `FxScope`，域上限走
    /// `domain_limits().component`）；协作停机走 cancel token（与 Go
    /// Task.Close 语义一致）。
    fx: ComponentScope,
    /// 时间源契约（bd bf92）：status 时间戳走 `skeleton::clock`。生产
    /// `SystemClock`；测试注入 `MockClock` 得确定性时间线。
    clock: Arc<dyn Clock>,
}

struct ObserverState {
    started: bool,
    /// 当前代际：每次 start/close 递增；旧代际 probe 结果被围栏丢弃。
    generation: u64,
    cancel: Option<CancelSource>,
}

impl Observer {
    pub fn new(config: ObservatoryConfig) -> Self {
        Self {
            config,
            status: Arc::new(StatusStore::new()),
            state: Arc::new(Mutex::new(ObserverState {
                started: false,
                generation: 0,
                cancel: None,
            })),
            drain: ProbeDrain::new(),
            observe: None,
            fx: ComponentScope::new("xray_app_observatory::observer"),
            clock: Arc::new(SystemClock),
        }
    }

    /// 接线统一观测流出口（P3-3：复用 `xray_frame::observe` 四元组与
    /// `LogFacade` 落点）。builder 形态——既有 `new` 构造面零变化。
    #[must_use]
    pub fn with_observe(mut self, sink: Arc<ObserveSink>) -> Self {
        self.observe = Some(sink);
        self
    }

    /// 接线时间源（bd bf92）：测试注入 `MockClock` 后 status 时间戳确定性
    /// 可断言。builder 形态——既有 `new` 构造面零变化（P1-12 同款）。
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// 713x6：时钟句柄（executor 装配共享同一时钟源）。
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn config(&self) -> &ObservatoryConfig {
        &self.config
    }

    pub fn status_store(&self) -> &Arc<StatusStore> {
        &self.status
    }

    /// 启动后台定期探测循环（同步：spawn 不需要 await）。
    ///
    /// 对应 Go `Observer.Start()`（observer.go:49-55）：SubjectSelector 非空才
    /// `go background()`；并发轮（observer.go:98-117）探完所有 outbound 后 sleep
    /// ProbeInterval（默认 10s），串行模式（observer.go:86-96）每个 outbound
    /// 探测后各自 sleep ProbeInterval（GH #308）。
    ///
    /// 睡眠时长恒 = 配置 interval（GH #309：Rust 自创的失败 backoff 已移除——
    /// 节点恢复后最多一个 interval 内被重新探测，与 Go `background()` 一致）。
    pub fn start(
        &self,
        selector: Arc<dyn OutboundSelector>,
        executor: Arc<dyn ProbeExecutor>,
    ) -> Result<(), ObservatoryError> {
        let mut g = self.state.lock();
        if g.started {
            return Err(ObservatoryError::AlreadyStarted);
        }
        if self.config.subject_selector.is_empty() {
            // 与 Go 一致（observer.go:50）：subject_selector 为空时不启动 background
            return Ok(());
        }
        // GH #463：负 interval 拒收（typed InvalidConfig 点名字段与值），先于
        // 任何状态突变——不再钳 0 / `as u64` cast 成巨型 sleep。0 → 10s 默认
        // 的解析仍走 validated_probe_interval_nanos（GH #512 单位 = ns）。
        let interval_ns = self.config.validated_probe_interval_nanos()?;
        // GH #433：上一代 probe 尚未终端前不得开新代际（避免新旧轮重叠）。
        let active = self.drain.active();
        if active > 0 {
            return Err(ObservatoryError::ProbesIncomplete { active });
        }
        let generation = g.generation.wrapping_add(1);
        let (cancel_src, cancel_token) = cancel_pair();
        g.started = true;
        g.generation = generation;
        g.cancel = Some(cancel_src);
        drop(g);

        let subject_selector = self.config.subject_selector.clone();
        let status = self.status.clone();
        let enable_concurrency = self.config.enable_concurrency;
        let observe = self.observe.clone();
        let probe_url = self.config.effective_probe_url().to_string();
        let fx = self.fx.clone();
        let clock = Arc::clone(&self.clock);
        let interval = Duration::from_nanos(interval_ns);
        let state = Arc::clone(&self.state);
        let drain = Arc::clone(&self.drain);
        let loop_token = cancel_token.clone();
        // 闸关不可达：内部 scope 无 close 调用（停机走 cancel token 协作退出）；
        // 容量拒发 = typed Err（不再 expect，让拒绝可见，34nb2）。
        let spawned = fx.spawn(async move {
            'probe_loop: loop {
                if loop_token.is_cancelled() {
                    break;
                }
                let tags = match selector.select(&subject_selector) {
                    Ok(tags) => {
                        // 与 close/restart 串行：清理也在 state 锁内做代际校验。
                        let g = state.lock();
                        if !g.started || g.generation != generation {
                            break;
                        }
                        status.clear_removed(&tags);
                        drop(g);
                        tags
                    },
                    Err(e) => {
                        at_error(&e);
                        if wait_or_cancel(&loop_token, interval).await {
                            break;
                        }
                        continue;
                    },
                };

                if !enable_concurrency {
                    // Go observer.go:88-95 串行调度：sort 后逐 outbound probe →
                    // 完成即 update → 每个 outbound 后 sleep interval（GH #308）。
                    if tags.is_empty() {
                        if wait_or_cancel(&loop_token, interval).await {
                            break;
                        }
                        continue;
                    }
                    let mut sorted = tags;
                    sorted.sort();
                    let delay = interval;
                    for tag in sorted {
                        if loop_token.is_cancelled() {
                            break 'probe_loop;
                        }
                        // 在 state 锁内校验代际并登记在途 probe：close 递增代际
                        // 后不可能漏掉新登记的 probe，也不会在返回后发起新 probe。
                        let Some(guard) = enter_fenced_probe(&state, &drain, generation) else {
                            break 'probe_loop;
                        };
                        // 4j5m：probe 是同步阻塞契约，走 spawn_blocking 不占用
                        // runtime worker；单 tag 完成即发布（Go observer.go:90-91）。
                        let exec = executor.clone();
                        let st = status.clone();
                        let ob = observe.clone();
                        let url = probe_url.clone();
                        let worker_tag = tag.clone();
                        let clk = Arc::clone(&clock);
                        let token = loop_token.clone();
                        let st_ctx = Arc::clone(&state);
                        let alive = tokio::task::spawn_blocking(move || {
                            let _guard = guard;
                            let fence = ProbeFence { state: &st_ctx, generation };
                            probe_round_blocking(
                                std::slice::from_ref(&worker_tag),
                                exec.as_ref(),
                                &st,
                                false,
                                clk.as_ref(),
                                ob.as_deref(),
                                &url,
                                Some(&token),
                                Some(fence),
                            )
                        })
                        .await
                        .unwrap_or_else(|e| {
                            let reason = format!("probe task panicked: {e}");
                            tracing::warn!(
                                "observatory probe task for outbound {tag} panicked: {reason}"
                            );
                            let result =
                                ProbeResult { alive: false, delay: 0, last_error_reason: reason };
                            let g = state.lock();
                            if !g.started || g.generation != generation {
                                return false;
                            }
                            let now = unix_secs_of(clock.as_ref());
                            let (peer, dest) = probe_peer_dest(&probe_url);
                            emit_probe_event(observe.as_deref(), &peer, &dest, &tag, &result);
                            status.update_with_probe_result(&tag, &result, now);
                            false
                        });
                        let _ = alive;
                        // Go observer.go:87-95：完成检查后按本 outbound 间隔 sleep。
                        if wait_or_cancel(&loop_token, delay).await {
                            break 'probe_loop;
                        }
                    }
                    continue;
                }

                if loop_token.is_cancelled() {
                    break;
                }
                let Some(guard) = enter_fenced_probe(&state, &drain, generation) else {
                    break;
                };
                // 4j5m：probe 是同步阻塞契约（内部自建线程 + 独立 runtime）。
                // 此前逐 tag 串行直调，async task 所在的线程会被 probe 阻塞；
                // 走 spawn_blocking 后 runtime worker 不被占用。
                let exec = executor.clone();
                let st = status.clone();
                let ob = observe.clone();
                let url = probe_url.clone();
                let clk = Arc::clone(&clock);
                let token = loop_token.clone();
                let st_ctx = Arc::clone(&state);
                let any_alive = tokio::task::spawn_blocking(move || {
                    let _guard = guard;
                    let fence = ProbeFence { state: &st_ctx, generation };
                    probe_round_blocking(
                        &tags,
                        exec.as_ref(),
                        &st,
                        true,
                        clk.as_ref(),
                        ob.as_deref(),
                        &url,
                        Some(&token),
                        Some(fence),
                    )
                })
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!("observatory probe round panicked: {e:?}");
                    false
                });
                let _ = any_alive;
                if wait_or_cancel(&loop_token, interval).await {
                    break;
                }
            }
        });
        if let Err(err) = spawned {
            let mut g = self.state.lock();
            g.started = false;
            g.generation = g.generation.wrapping_add(1);
            if let Some(src) = g.cancel.take() {
                src.cancel();
            }
            return Err(ObservatoryError::Other(Box::from(format!(
                "observatory background spawn rejected: {err}"
            ))));
        }

        Ok(())
    }

    /// 停止后台探测循环（对应 Go `Observer.Close()` → finished.Close()）。
    ///
    /// GH #579：循环任务退出后其生命周期集条目滞留在 scope 内——每次 start/close
    /// 循环留一条，无界增长。这里收一次（panic/abort 由 `ComponentScope::reap`
    /// 内部落日志出声）。
    pub fn close(&self) -> Result<(), ObservatoryError> {
        let cancel = {
            let mut g = self.state.lock();
            g.started = false;
            // 递增代际：已入队的旧 probe 迟到结果被发布围栏拒绝。
            g.generation = g.generation.wrapping_add(1);
            g.cancel.take()
        };
        if let Some(src) = cancel {
            src.cancel();
        }
        // GH #433：返回前取消并排空在途 probe（同步等待 OS blocking worker
        // 终止，不依赖 tokio 调度器推进；current_thread 运行时下亦可安全调用）。
        let drained = self.drain.wait_idle(PROBE_DRAIN_TIMEOUT);
        let active = self.drain.active();
        self.fx.reap();
        if drained { Ok(()) } else { Err(ObservatoryError::ProbesIncomplete { active }) }
    }

    pub fn is_started(&self) -> bool {
        self.state.lock().started
    }

    /// 执行一轮探测：对 selector 返回的所有 tag 探测 + 更新 status。
    ///
    /// 这是同步阻塞版本，调用方可在 tokio::task::spawn_blocking 中执行。
    /// 对应 Go `background` 单轮的逻辑（不包含 sleep 循环）。
    ///
    /// `EnableConcurrency` 为 true 时按 Go observer.go:94-110 路径并行探测；
    /// 否则串行（observer.go:81-92）。探测量大场景（几十个 outbound）下
    /// 并行把 N×latency 压到 max(latency)。
    pub fn probe_all(
        &self,
        selector: &dyn OutboundSelector,
        executor: &dyn ProbeExecutor,
    ) -> Result<usize, ObservatoryError> {
        let tags = selector.select(&self.config.subject_selector)?;
        self.probe_tags(&tags, executor);
        Ok(tags.len())
    }

    /// 对给定 tag 集合探测一轮，按 `enable_concurrency` 决定串/并行。
    ///
    /// 对应 Go `Observer.background()` 单轮探测部分（observer.go:81-110）。
    /// 并行路径与 Go 一致：每个 tag 起独立线程探测（Go goroutine ↔
    /// std::thread::spawn），主循环在所有线程 join 后退出。
    pub fn probe_tags(&self, tags: &[String], executor: &dyn ProbeExecutor) {
        // 先清理已移除的 outbound（仅对"存活"集合——空集时等价 noop）
        self.status.clear_removed(tags);
        if tags.is_empty() {
            return;
        }
        probe_round_blocking(
            tags,
            executor,
            &self.status,
            self.config.enable_concurrency,
            self.clock.as_ref(),
            self.observe.as_deref(),
            self.config.effective_probe_url(),
            None,
            None,
        );
    }

    /// 仅探测单个 tag（用于按需触发）。
    pub fn probe_one(&self, tag: &str, executor: &dyn ProbeExecutor) {
        let result = probe_with_panic_guard(executor, tag);
        let (peer, dest) = probe_peer_dest(self.config.effective_probe_url());
        emit_probe_event(self.observe.as_deref(), &peer, &dest, tag, &result);
        self.status.update_with_probe_result(tag, &result, unix_secs_of(self.clock.as_ref()));
    }

    /// 返回当前观测快照。
    pub fn get_observation(&self) -> ObservationResult {
        ObservationResult { status: self.status.snapshot() }
    }

    /// 清理已移除的 outbound。
    pub fn clear_removed_outbounds(&self, keep: &[String]) {
        self.status.clear_removed(keep);
    }
}

/// Noop 实现：测试用 OutboundSelector。
pub struct NoopOutboundSelector {
    tags: Vec<String>,
}

impl NoopOutboundSelector {
    pub fn new(tags: Vec<String>) -> Self {
        Self { tags }
    }
}

impl OutboundSelector for NoopOutboundSelector {
    fn select(&self, _selector: &[String]) -> Result<Vec<String>, ObservatoryError> {
        Ok(self.tags.clone())
    }
}

/// 固定 ProbeResult 的 ProbeExecutor：测试用。
pub struct FixedProbeExecutor {
    results: std::collections::HashMap<String, ProbeResult>,
}

impl FixedProbeExecutor {
    pub fn new() -> Self {
        Self { results: std::collections::HashMap::new() }
    }

    pub fn with_result(mut self, tag: impl Into<String>, result: ProbeResult) -> Self {
        self.results.insert(tag.into(), result);
        self
    }
}

impl Default for FixedProbeExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProbeExecutor for FixedProbeExecutor {
    fn probe(&self, tag: &str) -> ProbeResult {
        self.results.get(tag).cloned().unwrap_or_else(|| ProbeResult {
            alive: false,
            delay: 0,
            last_error_reason: format!("no fixture for {tag}"),
        })
    }
}

/// 计数 ProbeExecutor：测试用，统计 probe 调用次数。
#[cfg(test)]
pub(crate) struct CountingProbeExecutor {
    count: std::sync::atomic::AtomicUsize,
    alive: bool,
}

#[cfg(test)]
impl CountingProbeExecutor {
    pub(crate) fn new(alive: bool) -> Self {
        Self { count: std::sync::atomic::AtomicUsize::new(0), alive }
    }

    pub(crate) fn count(&self) -> usize {
        self.count.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
impl ProbeExecutor for CountingProbeExecutor {
    fn probe(&self, _tag: &str) -> ProbeResult {
        self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        ProbeResult {
            alive: self.alive,
            delay: if self.alive { 10 } else { 0 },
            last_error_reason: if self.alive {
                String::new()
            } else {
                "counting fixture failure".into()
            },
        }
    }
}

/// 测试用可控闸门 probe（GH #329/#433）：阻塞到取消或测试放行，用于确定性
/// 断言「close 返回前取消并排空在途 probe」，不靠 sleep 赌时序。
#[cfg(test)]
pub(crate) struct GateProbe {
    started: std::sync::atomic::AtomicUsize,
    cancelled: std::sync::atomic::AtomicUsize,
    finished: std::sync::atomic::AtomicUsize,
    release_tx: tokio::sync::watch::Sender<bool>,
    release_rx: tokio::sync::watch::Receiver<bool>,
    nanos: i64,
    return_on_cancel: bool,
}

#[cfg(test)]
impl GateProbe {
    pub(crate) fn new() -> Arc<Self> {
        Self::with(5_000_000, false)
    }

    /// 取消时仍返回结果（模拟取消竞态中已完成的 probe），用于代际围栏断言。
    pub(crate) fn returning_on_cancel(nanos: i64) -> Arc<Self> {
        Self::with(nanos, true)
    }

    fn with(nanos: i64, return_on_cancel: bool) -> Arc<Self> {
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        Arc::new(Self {
            started: std::sync::atomic::AtomicUsize::new(0),
            cancelled: std::sync::atomic::AtomicUsize::new(0),
            finished: std::sync::atomic::AtomicUsize::new(0),
            release_tx,
            release_rx,
            nanos,
            return_on_cancel,
        })
    }

    pub(crate) fn release(&self) {
        let _ = self.release_tx.send(true);
    }

    pub(crate) fn started(&self) -> usize {
        self.started.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn cancelled(&self) -> usize {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn finished(&self) -> usize {
        self.finished.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => handle.block_on(fut),
            Err(_) => {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("test probe runtime");
                rt.block_on(fut)
            },
        }
    }

    /// true = 被取消；false = 测试放行。
    fn wait(&self, cancel: Option<&CancelToken>) -> bool {
        self.started.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut release = self.release_rx.clone();
        let cancelled = Self::block_on(async move {
            let released = async {
                let _ = release.wait_for(|v| *v).await;
            };
            match cancel {
                Some(token) => tokio::select! {
                    biased;
                    _ = token.cancelled() => true,
                    _ = released => false,
                },
                None => {
                    released.await;
                    false
                },
            }
        });
        if cancelled {
            self.cancelled.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.finished.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        cancelled
    }

    fn probe_result(&self) -> ProbeResult {
        ProbeResult { alive: true, delay: self.nanos / 1_000_000, last_error_reason: String::new() }
    }

    fn probe_nanos_result(&self) -> ProbeNanosResult {
        ProbeNanosResult {
            alive: true,
            duration_nanos: self.nanos,
            last_error_reason: String::new(),
        }
    }
}

#[cfg(test)]
impl ProbeExecutor for GateProbe {
    fn probe(&self, _tag: &str) -> ProbeResult {
        let _ = self.wait(None);
        self.probe_result()
    }

    fn probe_nanos(&self, _tag: &str) -> ProbeNanosResult {
        let _ = self.wait(None);
        self.probe_nanos_result()
    }

    fn probe_with_cancel(&self, _tag: &str, cancel: &CancelToken) -> Option<ProbeResult> {
        let cancelled = self.wait(Some(cancel));
        if cancelled && !self.return_on_cancel { None } else { Some(self.probe_result()) }
    }

    fn probe_nanos_with_cancel(
        &self,
        _tag: &str,
        cancel: &CancelToken,
    ) -> Option<ProbeNanosResult> {
        let cancelled = self.wait(Some(cancel));
        if cancelled && !self.return_on_cancel { None } else { Some(self.probe_nanos_result()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn yield_until_async(mut cond: impl FnMut() -> bool) {
        for _ in 0..100_000 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
            std::thread::yield_now();
        }
        assert!(cond(), "condition not reached within yield budget");
    }

    fn cfg_with_selector(tags: &[&str]) -> ObservatoryConfig {
        ObservatoryConfig {
            subject_selector: tags.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn new_observer_not_started() {
        let o = Observer::new(cfg_with_selector(&["a"]));
        assert!(!o.is_started());
    }

    #[tokio::test]
    async fn start_with_selector_marks_started() {
        let o = Observer::new(cfg_with_selector(&["a"]));
        let selector = Arc::new(NoopOutboundSelector::new(vec!["a".into()]));
        let executor = Arc::new(FixedProbeExecutor::new());
        o.start(selector, executor).unwrap();
        assert!(o.is_started());
    }

    #[tokio::test]
    async fn start_without_selector_not_started() {
        let o = Observer::new(ObservatoryConfig::default());
        let selector = Arc::new(NoopOutboundSelector::new(vec![]));
        let executor = Arc::new(FixedProbeExecutor::new());
        o.start(selector, executor).unwrap();
        assert!(!o.is_started()); // subject_selector 空
    }

    /// GH #463：负 probe interval 拒收（typed InvalidConfig 点名字段与值），
    /// 不再钳 0 / cast 成巨型 u64 sleep；失败时不得标记 started。
    #[tokio::test]
    async fn start_rejects_negative_probe_interval() {
        let o = Observer::new(ObservatoryConfig {
            subject_selector: vec!["a".into()],
            probe_interval: -1_000_000_000,
            ..Default::default()
        });
        let selector = Arc::new(NoopOutboundSelector::new(vec!["a".into()]));
        let executor = Arc::new(FixedProbeExecutor::new());
        let err = o.start(selector, executor).unwrap_err();
        let msg = format!("{err}");
        assert!(matches!(err, ObservatoryError::InvalidConfig(_)), "got: {msg}");
        assert!(msg.contains("probe_interval"), "must name the field: {msg}");
        assert!(msg.contains("-1000000000"), "must name the value: {msg}");
        assert!(!o.is_started());
    }

    #[tokio::test]
    async fn start_twice_returns_already_started() {
        let o = Observer::new(cfg_with_selector(&["a"]));
        let selector = Arc::new(NoopOutboundSelector::new(vec!["a".into()]));
        let executor = Arc::new(FixedProbeExecutor::new());
        o.start(selector.clone(), executor.clone()).unwrap();
        let err = o.start(selector, executor).unwrap_err();
        assert!(matches!(err, ObservatoryError::AlreadyStarted));
    }

    #[tokio::test]
    async fn close_marks_not_started() {
        let o = Observer::new(cfg_with_selector(&["a"]));
        let selector = Arc::new(NoopOutboundSelector::new(vec!["a".into()]));
        let executor = Arc::new(FixedProbeExecutor::new());
        o.start(selector, executor).unwrap();
        o.close().unwrap();
        assert!(!o.is_started());
    }

    fn fast_cfg() -> ObservatoryConfig {
        ObservatoryConfig {
            subject_selector: vec!["a".into()],
            probe_interval: 50_000_000, // 50ms（单位 ns，GH #512）
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn start_spawns_probe_loop_writes_samples() {
        let o = Observer::new(fast_cfg());
        let executor = Arc::new(CountingProbeExecutor::new(true));
        o.start(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), executor.clone()).unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            executor.count() >= 2,
            "probe loop should run repeatedly, got {}",
            executor.count()
        );
        let obs = o.get_observation();
        assert!(obs.status.iter().any(|s| s.outbound_tag == "a" && s.alive));
    }

    #[tokio::test]
    async fn close_cancels_probe_loop() {
        let o = Observer::new(fast_cfg());
        let executor = Arc::new(CountingProbeExecutor::new(true));
        o.start(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), executor.clone()).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(executor.count() >= 1);
        o.close().unwrap();
        let frozen = executor.count();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(executor.count(), frozen, "probe loop must stop after close");
    }

    /// GH #579：反复 start/close 不得让生命周期集上的完成条目累积。
    ///
    /// 走生产入口 `ObservatoryFeature`（instance 装配用的同一 Feature 面），
    /// 判别器 = 内部 scope 的 `completed_unreaped`：修复前每轮留 1 条（5 轮 = 5），
    /// 修复后至多 1 条（本轮退出的那条等下一次 close 收），幂等再 close 一次归零。
    #[tokio::test]
    async fn repeated_start_close_leaves_no_unreaped_backlog() {
        use xray_features::Feature;

        let feature = crate::feature::ObservatoryFeature::new(fast_cfg());
        feature.set_io(
            Arc::new(NoopOutboundSelector::new(vec!["a".into()])),
            Arc::new(FixedProbeExecutor::new()),
        );
        for _ in 0..5 {
            feature.start().unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            feature.close().unwrap();
        }
        let fx = &feature.observer().fx;
        // close 是协作取消：任务在下一个 select 点退出，等 in_flight 归零再判集合。
        for _ in 0..200 {
            if fx.in_flight() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(fx.in_flight(), 0, "close 后不得残留任务");
        let backlog = fx.counts().completed_unreaped;
        assert!(backlog <= 1, "完成条目至多留 1 条（本轮退出的），实余 {backlog}");
        // 幂等再 close 一次收割本轮退出的那条（同步 close 无法等任务退出 ⇒ 分两步判）。
        feature.close().unwrap();
        assert_eq!(fx.counts().completed_unreaped, 0, "幂等 close 后集合必须收割干净");
    }

    /// GH #309：失败 backoff 已移除——连续全死轮保持固定 interval（恢复后最多
    /// 一个 interval 内被重新探测）。
    #[tokio::test(start_paused = true)]
    async fn failed_rounds_keep_fixed_interval() {
        use crate::observer::CountingProbeExecutor;

        struct ConstantSelector(Vec<String>);
        impl OutboundSelector for ConstantSelector {
            fn select(&self, _subject: &[String]) -> Result<Vec<String>, ObservatoryError> {
                Ok(self.0.clone())
            }
        }
        let interval = Duration::from_millis(100);
        let cfg = ObservatoryConfig {
            subject_selector: vec!["a".into()],
            probe_interval: interval.as_nanos() as i64,
            ..Default::default()
        };
        let o = Observer::new(cfg);
        let executor = Arc::new(CountingProbeExecutor::new(false));
        let exec_dyn: Arc<dyn ProbeExecutor> = executor.clone();
        // 每轮恰好 1 个 tag；全死轮。旧 backoff 在全死轮后翻倍 sleep（第 2 轮
        // 拖到 2×、3× interval）；固定 interval 下两次推进各恰好出一轮。
        o.start(Arc::new(ConstantSelector(vec!["a".into()])), exec_dyn).unwrap();
        // start_paused 下用 sleep（auto-advance 推进虚拟时间触发后续定时器）。
        tokio::time::sleep(interval).await;
        yield_until_probe_count(&executor, 1).await;
        tokio::time::sleep(interval).await;
        yield_until_probe_count(&executor, 2).await;
        o.close().unwrap();
    }

    /// 等 observer 完成 n 次探测。
    async fn yield_until_probe_count(executor: &Arc<CountingProbeExecutor>, n: usize) {
        for _ in 0..100_000 {
            if executor.count() >= n {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("probe round {n} never completed");
    }

    /// GH #433：close 必须取消并排空在途 probe 后才能返回；取消的 probe 不得发布状态。
    #[tokio::test]
    async fn close_cancels_and_drains_inflight_probe_before_return() {
        let o = Observer::new(fast_cfg());
        let probe = GateProbe::new();
        let exec: Arc<dyn ProbeExecutor> = probe.clone();
        o.start(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), exec).unwrap();
        yield_until_async(|| probe.started() >= 1).await;

        let result = o.close();
        let finished = probe.finished();
        let cancelled = probe.cancelled();
        probe.release(); // RED 清理：旧实现不取消时放行阻塞探测
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        assert!(result.is_ok(), "close must drain cancellable probe: {result:?}");
        assert!(cancelled >= 1, "close must cancel the in-flight probe");
        assert!(finished >= 1, "close must await probe termination before returning");
        assert!(o.get_observation().status.is_empty(), "cancelled probe must not publish status");
    }

    /// GH #433：阻塞在响应读取上的真实 HTTP probe 必须被 close 中断并排空。
    #[tokio::test]
    async fn close_interrupts_blocked_http_response_read() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind local server");
        let addr = listener.local_addr().expect("local addr");
        let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        #[allow(
            clippy::disallowed_methods,
            reason = "测试：本地阻塞 HTTP 服务器 OS 线程，无 PluginContext 可穿"
        )]
        let server = std::thread::spawn(move || {
            let Ok((_sock, _)) = listener.accept() else { return };
            let _ = accepted_tx.send(());
            // 保持连接且不写响应：客户端阻塞在响应读，直到 close 取消。
            let _ = done_rx.recv();
        });
        let url = format!("http://{addr}/generate_204");
        let cfg = ObservatoryConfig {
            subject_selector: vec!["a".into()],
            probe_interval: 50_000_000,
            probe_url: url.clone(),
            ..Default::default()
        };
        let o = Observer::new(cfg);
        let exec: Arc<dyn ProbeExecutor> =
            Arc::new(HttpProbeExecutor::new(url, "GET", Duration::from_secs(5)));
        o.start(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), exec).unwrap();
        let deadline = SystemClock.now_instant() + Duration::from_secs(5);
        loop {
            if accepted_rx.try_recv().is_ok() {
                break;
            }
            assert!(SystemClock.now_instant() < deadline, "probe did not connect to local server");
            tokio::task::yield_now().await;
            std::thread::yield_now();
        }

        let result = o.close();
        let _ = done_tx.send(());
        let _ = server.join();
        assert!(result.is_ok(), "close must interrupt blocked response read: {result:?}");
        assert!(
            o.get_observation().status.is_empty(),
            "interrupted HTTP probe must not publish status"
        );
    }

    /// GH #433：旧代际 probe 迟到完成也不得覆盖 close/restart 后的新代际状态。
    #[tokio::test]
    async fn old_generation_probe_result_does_not_overwrite_restarted_status() {
        let o = Observer::new(fast_cfg());
        let old_probe = GateProbe::returning_on_cancel(999_000_000);
        let old_exec: Arc<dyn ProbeExecutor> = old_probe.clone();
        o.start(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), old_exec).unwrap();
        yield_until_async(|| old_probe.started() >= 1).await;

        let close_result = o.close();
        old_probe.release();
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(close_result.is_ok(), "close must drain cancellable probe: {close_result:?}");
        assert!(
            o.get_observation().status.is_empty(),
            "old generation result must not publish after close"
        );

        let new_probe = Arc::new(FixedProbeExecutor::new().with_result(
            "a",
            ProbeResult { alive: true, delay: 7, last_error_reason: String::new() },
        ));
        let new_exec: Arc<dyn ProbeExecutor> = new_probe;
        o.start(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), new_exec).unwrap();
        yield_until_async(|| o.get_observation().status.iter().any(|s| s.outbound_tag == "a"))
            .await;
        let observed = o.get_observation();
        let a = observed
            .status
            .iter()
            .find(|s| s.outbound_tag == "a")
            .expect("new generation status must be published");
        assert!(a.alive);
        assert_eq!(a.delay, 7, "stale 999ms result must not overwrite the new generation");
        o.close().unwrap();
    }

    /// GH #433：重复 close/restart 每次取消并排空在途 probe，不泄漏 probe 任务。
    #[tokio::test]
    async fn repeated_close_restart_drains_inflight_probes() {
        let o = Observer::new(fast_cfg());
        for _ in 0..3 {
            let probe = GateProbe::new();
            let exec: Arc<dyn ProbeExecutor> = probe.clone();
            o.start(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), exec).unwrap();
            yield_until_async(|| probe.started() >= 1).await;

            let result = o.close();
            probe.release();
            assert!(result.is_ok(), "close must drain probe: {result:?}");
            assert_eq!(
                probe.finished(),
                probe.started(),
                "every started probe must terminate before close returns"
            );
            yield_until_async(|| o.fx.in_flight() == 0).await;
            o.fx.reap();
        }
        assert_eq!(o.fx.in_flight(), 0, "repeated close/restart must leave no probe tasks");
    }

    #[test]
    fn close_without_start_is_ok() {
        let o = Observer::new(cfg_with_selector(&["a"]));
        o.close().unwrap();
        assert!(!o.is_started());
    }

    #[test]
    fn probe_all_updates_status() {
        let o = Observer::new(cfg_with_selector(&["a", "b"]));
        let selector = NoopOutboundSelector::new(vec!["a".into(), "b".into()]);
        let executor = FixedProbeExecutor::new()
            .with_result(
                "a",
                ProbeResult { alive: true, delay: 50, last_error_reason: String::new() },
            )
            .with_result(
                "b",
                ProbeResult { alive: false, delay: 0, last_error_reason: "timeout".into() },
            );
        let count = o.probe_all(&selector, &executor).unwrap();
        assert_eq!(count, 2);
        let obs = o.get_observation();
        assert_eq!(obs.status.len(), 2);
        let a_status = obs.status.iter().find(|s| s.outbound_tag == "a").unwrap();
        assert!(a_status.alive);
        assert_eq!(a_status.delay, 50);
        let b_status = obs.status.iter().find(|s| s.outbound_tag == "b").unwrap();
        assert!(!b_status.alive);
        assert_eq!(b_status.last_error_reason, "timeout");
    }

    #[test]
    fn probe_one_updates_single_tag() {
        let o = Observer::new(cfg_with_selector(&["a"]));
        let executor = FixedProbeExecutor::new().with_result(
            "a",
            ProbeResult { alive: true, delay: 10, last_error_reason: String::new() },
        );
        o.probe_one("a", &executor);
        let obs = o.get_observation();
        assert_eq!(obs.status.len(), 1);
        assert_eq!(obs.status[0].outbound_tag, "a");
    }

    /// bd bf92：status 时间戳跟随注入钟。MockClock 挂钟面 = UNIX_EPOCH + 虚拟
    /// 偏移，偏移 0 → `last_try_time` = 0——真实钟恒 ≈1.7e9，注入即被证明；
    /// 缺省 SystemClock 路径行为零变化（其余既有测试守护）。
    #[test]
    fn probe_one_timestamp_follows_injected_clock() {
        use skeleton::clock::MockClock;
        let clock = Arc::new(MockClock::new());
        let o = Observer::new(cfg_with_selector(&["a"])).with_clock(clock);
        let executor = FixedProbeExecutor::new().with_result(
            "a",
            ProbeResult { alive: true, delay: 10, last_error_reason: String::new() },
        );
        o.probe_one("a", &executor);
        let st = o.status_store().snapshot();
        assert_eq!(st[0].outbound_tag, "a");
        assert_eq!(st[0].last_try_time, 0, "ts 必须取注入钟挂钟面（UNIX_EPOCH + 0 偏移）");
    }

    #[test]
    fn clear_removed_drops_unlisted() {
        let o = Observer::new(cfg_with_selector(&["a", "b"]));
        let selector = NoopOutboundSelector::new(vec!["a".into(), "b".into()]);
        let executor = FixedProbeExecutor::new();
        o.probe_all(&selector, &executor).unwrap();
        assert_eq!(o.get_observation().status.len(), 2);

        // 模拟 b 被移除
        let selector2 = NoopOutboundSelector::new(vec!["a".into()]);
        o.probe_all(&selector2, &executor).unwrap();
        let obs = o.get_observation();
        assert_eq!(obs.status.len(), 1);
        assert_eq!(obs.status[0].outbound_tag, "a");
    }

    #[test]
    fn get_observation_empty_initially() {
        let o = Observer::new(cfg_with_selector(&["a"]));
        let obs = o.get_observation();
        assert!(obs.status.is_empty());
    }

    #[test]
    fn noop_selector_returns_constructed_tags() {
        let s = NoopOutboundSelector::new(vec!["x".into()]);
        let r = s.select(&[]).unwrap();
        assert_eq!(r, vec!["x"]);
    }

    #[test]
    fn fixed_executor_returns_unknown_for_missing_tag() {
        let e = FixedProbeExecutor::new();
        let r = e.probe("missing");
        assert!(!r.alive);
        assert!(r.last_error_reason.contains("missing"));
    }

    #[test]
    fn now_unix_secs_nonzero() {
        let t = now_unix_secs();
        assert!(t > 1_700_000_000); // 2023+
    }

    #[test]
    fn probe_all_empty_selector_tags_returns_zero() {
        let o = Observer::new(cfg_with_selector(&[]));
        // subject_selector 空时，selector.select 仍可能返回 tags；测试用 noop 返回 []
        let selector = NoopOutboundSelector::new(vec![]);
        let executor = FixedProbeExecutor::new();
        let count = o.probe_all(&selector, &executor).unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn observer_status_store_shared_arc() {
        let o = Observer::new(cfg_with_selector(&["a"]));
        let store = o.status_store().clone();
        // 通过 store 直接更新（绕过 observer.probe_all）
        store.update_with_probe_result(
            "direct",
            &ProbeResult { alive: true, delay: 1, last_error_reason: String::new() },
            100,
        );
        let obs = o.get_observation();
        assert!(obs.status.iter().any(|s| s.outbound_tag == "direct"));
    }

    /// bd f23r：`RealOutboundSelector::with_selector` 把任意
    /// `xray_features::OutboundTagSelector` 后端桥成 `OutboundSelector`，
    /// 无 proxyman 直接依赖——验证桥按前缀筛 tag 行为。
    #[test]
    fn real_outbound_selector_with_selector_bridges_backend() {
        use std::sync::Arc;

        use xray_features::OutboundTagSelector;

        struct FixedBackend(Vec<String>);
        impl OutboundTagSelector for FixedBackend {
            fn select_by_prefix(&self, _prefixes: &[String]) -> Vec<String> {
                self.0.clone()
            }
        }

        let backend: Arc<dyn OutboundTagSelector> =
            Arc::new(FixedBackend(vec!["proxy1".into(), "proxy2".into()]));
        let sel = RealOutboundSelector::with_selector(backend);
        let tags = sel.select(&["any".into()]).unwrap();
        assert_eq!(tags, vec!["proxy1", "proxy2"]);
    }

    /// 读到请求头结束（`\r\n\r\n`）为止，返回整段请求字节。
    ///
    /// 必须读满：nav 浏览器头把请求撑到 700B 以上，只读半个请求就回响应
    /// + drop 会因未读数据而发 RST，把响应字节一起吞掉。
    async fn read_request_head(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt as _;

        let mut head = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = sock.read(&mut chunk).await.expect("read mock request");
            if n == 0 {
                return head;
            }
            head.extend_from_slice(&chunk[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                return head;
            }
        }
    }

    /// bd f23r：HttpProbeExecutor 经真实 HTTP echo server 探测——验证
    /// 探测读响应 + 写入请求路径都走真实 TCP（不依赖 mock）。
    #[tokio::test]
    async fn http_probe_executor_runs_against_echo_server() {
        use tokio::{io::AsyncWriteExt, net::TcpListener};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = xray_common::testing::spawn(
            "http-probe-executor-runs-against-echo-server-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                // 任何完整 HTTP/1.1 请求 → 返 200 即可。
                let _request = read_request_head(&mut sock).await;
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                )
                .await
                .unwrap();
            },
        );

        let exec = HttpProbeExecutor::new(
            format!("http://{addr}/"),
            "GET".to_string(),
            Duration::from_millis(5_000),
        );
        let result = tokio::task::spawn_blocking(move || exec.probe("test-tag"))
            .await
            .expect("spawn_blocking should not panic");
        assert!(result.alive, "expected alive probe, got: {:?}", result);
        assert!(result.delay >= 0);
        server.await.unwrap();
    }

    /// GH #335 验收：真实 TCP 路径上 plain 探测请求带 Go nav 浏览器头，
    /// 且探测结果判定不因新增头而变（server 按头分流，浏览器形态 → 204）。
    /// 请求行同时锁 origin-form 请求目标（GH #305）。
    #[tokio::test]
    async fn http_probe_request_matches_go_navigation_headers() {
        use tokio::{net::TcpListener, sync::oneshot};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let server = xray_common::testing::spawn(
            "http-probe-request-carries-go-navigation-headers-accept",
            async move {
                use tokio::io::AsyncWriteExt as _;

                let (mut sock, _) = listener.accept().await.unwrap();
                let request = read_request_head(&mut sock).await;
                let shaped =
                    String::from_utf8_lossy(&request).contains("\r\nSec-Fetch-Mode: navigate");
                let status = if shaped { "204 No Content" } else { "403 Forbidden" };
                sock.write_all(
                    format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
                let _ = sock.shutdown().await;
                let _ = tx.send(request);
            },
        );

        let cfg = ObservatoryConfig {
            probe_url: format!("http://{addr}/generate_204"),
            ..Default::default()
        };
        let exec = HttpProbeExecutor::from_config(&cfg);
        let result = tokio::task::spawn_blocking(move || exec.probe("test-tag"))
            .await
            .expect("spawn_blocking should not panic");
        assert!(result.alive, "expected alive probe, got={result:?}");

        let request = String::from_utf8(rx.await.expect("server captured request")).unwrap();
        server.await.unwrap();
        // GH #305/#306：请求行是 origin-form（path + query），authority 只进 Host 头
        // （显式端口保留，Go `Request.write` 同款）。
        assert!(request.starts_with("GET /generate_204 HTTP/1.1\r\n"), "{request}");
        assert!(request.contains(&format!("\r\nHost: {addr}\r\n")), "{request}");
        assert!(request.contains("\r\nUser-Agent: Mozilla/5.0 "), "{request}");
        assert!(request.contains("\r\nAccept: text/html,"), "{request}");
        assert!(request.contains("\r\nSec-Fetch-Mode: navigate\r\n"), "{request}");
    }

    /// GH #305 验收：严格 origin server 拒绝 absolute-form 请求目标（400）。
    /// 修复前请求行是 `HEAD http://127.0.0.1:<port>/generate_204 HTTP/1.1`
    /// （absolute-form 只对 HTTP 代理合法），节点被误判 dead；修复后为
    /// origin-form，探测仍 alive。
    #[tokio::test]
    async fn origin_form_target_survives_strict_origin_server() {
        use tokio::{net::TcpListener, sync::oneshot};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let server = xray_common::testing::spawn(
            "origin-form-target-survives-strict-origin-server-accept",
            async move {
                use tokio::io::AsyncWriteExt as _;

                let (mut sock, _) = listener.accept().await.unwrap();
                let request = read_request_head(&mut sock).await;
                let origin_form = request.starts_with(b"HEAD /generate_204 HTTP/1.1\r\n");
                let status = if origin_form { "204 No Content" } else { "400 Bad Request" };
                sock.write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
                let _ = sock.shutdown().await;
                let _ = tx.send(request);
            },
        );

        // GH #319：状态码检查已移除；此处只验 origin-form 请求目标（严格
        // origin server 对 absolute-form 回 400 仍按「合法响应」算存活）。
        let exec = HttpProbeExecutor::new(
            format!("http://{addr}/generate_204"),
            "HEAD".to_string(),
            Duration::from_millis(5_000),
        );
        let result = tokio::task::spawn_blocking(move || exec.probe("test-tag"))
            .await
            .expect("spawn_blocking should not panic");
        assert!(result.alive, "origin-form probe must stay alive, got={result:?}");

        let request = String::from_utf8(rx.await.expect("server captured request")).unwrap();
        server.await.unwrap();
        assert!(request.starts_with("HEAD /generate_204 HTTP/1.1\r\n"), "{request}");
        assert!(request.contains(&format!("\r\nHost: {addr}\r\n")), "{request}");
    }
    /// GH #319：burst ping 语义——任何合法 HTTP 响应（404/429/500）都是成功
    /// 样本（Go `MeasureDelay` 只看 `client.Do` 是否成功）。
    #[tokio::test]
    async fn burst_ping_accepts_any_status_as_success() {
        use tokio::io::AsyncWriteExt as _;

        for status in ["404 Not Found", "429 Too Many Requests", "500 Internal Server Error"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let line =
                format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nxx");
            let server = xray_common::testing::spawn("burst-ping-any-status", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = read_request_head(&mut sock).await;
                sock.write_all(line.as_bytes()).await.unwrap();
            });
            let exec = HttpProbeExecutor::new(
                format!("http://{addr}/"),
                "GET",
                Duration::from_millis(5_000),
            );
            let result = tokio::task::spawn_blocking(move || exec.probe("t")).await.unwrap();
            assert!(result.alive, "{status} 必须按可达算存活（GH #319），got {result:?}");
            server.await.unwrap();
        }
    }

    /// GH #337：直连连通性客户端跟随重定向（Go `newDirectPingClient` 无
    /// `CheckRedirect` 覆盖 ⇒ Go 默认跟随）；302 → /final 的 200 判 connected。
    #[tokio::test]
    async fn connectivity_client_follows_redirects() {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = xray_common::testing::spawn("connectivity-follow-redirect", async move {
            for hop in 0..2u8 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = read_request_head(&mut sock).await;
                let resp = if hop == 0 {
                    "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                };
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let exec = HttpProbeExecutor::new(
            format!("http://{addr}/start"),
            "GET",
            Duration::from_millis(5_000),
        )
        .with_redirect_following()
        .without_body_drain();
        let result = tokio::task::spawn_blocking(move || exec.probe("")).await.unwrap();
        assert!(result.alive, "302 → /final 200 必须判 connected（GH #337），got {result:?}");
        server.await.unwrap();
    }

    /// GH #337：重定向环有界失败（Go 10 跳上限后报错）。
    #[tokio::test]
    async fn redirect_loop_is_bounded_failure() {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = xray_common::testing::spawn("redirect-loop", async move {
            // 恰好 11 次连接（1 初始 + 10 次跟随）；多等一次 accept 会让
            // `server.await` 永远挂住。
            for _ in 0..11u8 {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let _ = read_request_head(&mut sock).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
            }
        });
        let exec = HttpProbeExecutor::new(
            format!("http://{addr}/loop"),
            "GET",
            Duration::from_millis(5_000),
        )
        .with_redirect_following()
        .without_body_drain();
        let result = tokio::task::spawn_blocking(move || exec.probe("")).await.unwrap();
        assert!(!result.alive, "重定向环必须判失败");
        assert!(
            result.last_error_reason.contains("redirect"),
            "错误必须点名重定向：{}",
            result.last_error_reason
        );
        server.await.unwrap();
    }

    /// GH #447：超时预算按 Duration 原值携带——500µs/1.5ms 不再截/抬成整毫秒；
    /// 超时错误文案携带原值（0.5ms / 1.5ms）作确定性断言锚。
    #[test]
    fn timeout_budget_keeps_sub_millisecond_precision() {
        let exec =
            HttpProbeExecutor::new("http://127.0.0.1:1/", "GET", Duration::from_nanos(500_000));
        assert_eq!(exec.timeout(), Duration::from_nanos(500_000), "500µs 不得被抬到 1ms");
        let exec =
            HttpProbeExecutor::new("http://127.0.0.1:1/", "GET", Duration::from_nanos(1_500_000));
        assert_eq!(exec.timeout(), Duration::from_nanos(1_500_000), "1.5ms 不得被截成 1ms");
        assert_eq!(fmt_timeout(Duration::from_nanos(500_000)), "0.5ms");
        assert_eq!(fmt_timeout(Duration::from_nanos(1_500_000)), "1.5ms");
        assert_eq!(fmt_timeout(Duration::from_secs(5)), "5000ms");
    }

    /// qyo6：probe_tags 按 enable_concurrency 分支。
    /// 并行分支下多 tag 应都能探测完，alive status 都写入。
    /// （实测通过 std::thread::spawn 真并行；本测试主要确认结果正确性。）
    #[test]
    fn probe_tags_concurrent_branch_writes_all_statuses() {
        let cfg = ObservatoryConfig {
            subject_selector: vec!["a".into(), "b".into(), "c".into()],
            enable_concurrency: true,
            ..Default::default()
        };
        let o = Observer::new(cfg);
        let exec = FixedProbeExecutor::new()
            .with_result(
                "a",
                ProbeResult { alive: true, delay: 10, last_error_reason: String::new() },
            )
            .with_result("b", ProbeResult { alive: false, delay: 0, last_error_reason: "x".into() })
            .with_result(
                "c",
                ProbeResult { alive: true, delay: 30, last_error_reason: String::new() },
            );
        let tags = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        o.probe_tags(&tags, &exec);
        let obs = o.get_observation();
        assert_eq!(obs.status.len(), 3);
        let a = obs.status.iter().find(|s| s.outbound_tag == "a").unwrap();
        assert!(a.alive);
        assert_eq!(a.delay, 10);
        let b = obs.status.iter().find(|s| s.outbound_tag == "b").unwrap();
        assert!(!b.alive);
        let c = obs.status.iter().find(|s| s.outbound_tag == "c").unwrap();
        assert!(c.alive);
        assert_eq!(c.delay, 30);
    }

    /// qyo6：enable_concurrency=false 时走串行分支（与原行为一致）。
    #[test]
    fn probe_tags_serial_branch_writes_all_statuses() {
        let cfg = ObservatoryConfig {
            subject_selector: vec!["x".into(), "y".into()],
            enable_concurrency: false,
            ..Default::default()
        };
        let o = Observer::new(cfg);
        let exec = FixedProbeExecutor::new()
            .with_result(
                "x",
                ProbeResult { alive: true, delay: 5, last_error_reason: String::new() },
            )
            .with_result(
                "y",
                ProbeResult { alive: true, delay: 7, last_error_reason: String::new() },
            );
        o.probe_tags(&["x".to_string(), "y".to_string()], &exec);
        let obs = o.get_observation();
        assert_eq!(obs.status.len(), 2);
    }

    /// qyo6：空 tags 时 EnableConcurrency 分支不退化、不 panic。
    #[test]
    fn probe_tags_empty_tags_noop() {
        let cfg = ObservatoryConfig { enable_concurrency: true, ..Default::default() };
        let o = Observer::new(cfg);
        let exec = FixedProbeExecutor::new();
        o.probe_tags(&[], &exec);
        assert!(o.get_observation().status.is_empty());
    }

    struct PanicOnTag {
        tag: &'static str,
    }

    impl ProbeExecutor for PanicOnTag {
        fn probe(&self, tag: &str) -> ProbeResult {
            if tag == self.tag {
                panic!("boom from outbound {tag}");
            }
            ProbeResult { alive: true, delay: 7, last_error_reason: String::new() }
        }
    }

    struct AdvanceClockExecutor {
        clock: Arc<skeleton::clock::MockClock>,
        step: Duration,
    }

    impl ProbeExecutor for AdvanceClockExecutor {
        fn probe(&self, _tag: &str) -> ProbeResult {
            self.clock.advance(self.step);
            ProbeResult { alive: true, delay: 1, last_error_reason: String::new() }
        }
    }

    struct GatedExecutor {
        slow_entered: std::sync::mpsc::SyncSender<()>,
        slow_release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ProbeExecutor for GatedExecutor {
        fn probe(&self, tag: &str) -> ProbeResult {
            if tag == "slow" {
                let _ = self.slow_entered.send(());
                let release = self.slow_release.lock();
                let _ = release.recv();
            }
            ProbeResult { alive: true, delay: 1, last_error_reason: String::new() }
        }
    }

    fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        use skeleton::clock::{Clock as _, SystemClock};

        let start = SystemClock.now_instant();
        loop {
            if cond() {
                return true;
            }
            if start.elapsed() >= timeout {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

    impl CapturedLogs {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for CapturedLogs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// 进程级全局 subscriber（只装一次）。不能用线程局部 `set_default`：
    /// `tracing` 的 callsite 兴趣缓存是进程级共享的，并行测试线程在无
    /// subscriber 时触发同一 `warn!` 调用点会把缓存标成 never，导致捕获为空
    /// （CI 实证：本用例日志断言偶发拿到空串）。全局 subscriber 下所有线程
    /// 的 dispatcher 都指向它，callsite 兴趣恒启用。
    fn capture_logs() -> CapturedLogs {
        static CAPTURE: std::sync::LazyLock<CapturedLogs> = std::sync::LazyLock::new(|| {
            let buf = CapturedLogs::default();
            let writer = buf.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            buf
        });
        CAPTURE.clone()
    }

    /// GH #496：并发轮内快 worker 完成即发布，不等慢 worker join。
    #[test]
    fn concurrent_probe_publishes_each_result_before_slow_peer_finishes() {
        let cfg = ObservatoryConfig {
            subject_selector: vec!["fast".into(), "slow".into()],
            enable_concurrency: true,
            ..Default::default()
        };
        let o = Arc::new(Observer::new(cfg));
        let (slow_entered_tx, slow_entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let exec = Arc::new(GatedExecutor {
            slow_entered: slow_entered_tx,
            slow_release: Mutex::new(release_rx),
        });
        let obs_for_thread = Arc::clone(&o);
        let exec_for_thread = Arc::clone(&exec);
        let tags = vec!["fast".to_string(), "slow".to_string()];
        #[allow(
            clippy::disallowed_methods,
            reason = "测试脚手架：独立线程阻塞在 probe_tags 上以观察中间发布（GH #496）；测试无 PluginContext 可穿"
        )]
        let handle = std::thread::spawn(move || {
            obs_for_thread.probe_tags(&tags, exec_for_thread.as_ref());
        });
        slow_entered_rx.recv_timeout(Duration::from_secs(2)).expect("slow probe must start");
        let published = wait_until(Duration::from_millis(800), || {
            o.get_observation().status.iter().any(|s| s.outbound_tag == "fast")
        });
        let slow_pending = !o.get_observation().status.iter().any(|s| s.outbound_tag == "slow");
        let _ = release_tx.send(());
        handle.join().expect("probe_tags thread must finish");
        assert!(published, "fast status must be published before slow probe completes (GH #496)");
        assert!(slow_pending, "slow status must not exist while its probe is still blocked");
    }

    /// GH #308：status 时间戳取该 outbound 探测完成时刻，而非轮开始时刻。
    #[test]
    fn sequential_probe_timestamps_use_completion_time() {
        use skeleton::clock::MockClock;

        let clock = Arc::new(MockClock::new());
        let cfg = ObservatoryConfig {
            subject_selector: vec!["a".into(), "b".into()],
            enable_concurrency: false,
            ..Default::default()
        };
        let o = Observer::new(cfg).with_clock(clock.clone());
        let exec = AdvanceClockExecutor { clock, step: Duration::from_secs(7) };
        o.probe_tags(&["a".into(), "b".into()], &exec);
        let status = o.status_store().snapshot();
        let a = status.iter().find(|s| s.outbound_tag == "a").unwrap();
        let b = status.iter().find(|s| s.outbound_tag == "b").unwrap();
        assert_eq!(a.last_try_time, 7, "a 完成时时钟 = 7s（旧实现取轮开始 0）");
        assert_eq!(b.last_try_time, 14, "b 完成时时钟 = 14s（旧实现取轮开始 0）");
    }

    /// GH #496/#308：并发 worker 时间戳同样取完成时刻。
    #[test]
    fn concurrent_probe_timestamp_uses_completion_time() {
        use skeleton::clock::MockClock;

        let clock = Arc::new(MockClock::new());
        let cfg = ObservatoryConfig {
            subject_selector: vec!["a".into()],
            enable_concurrency: true,
            ..Default::default()
        };
        let o = Observer::new(cfg).with_clock(clock.clone());
        let exec = AdvanceClockExecutor { clock, step: Duration::from_secs(5) };
        o.probe_tags(&["a".into()], &exec);
        let status = o.status_store().snapshot();
        assert_eq!(status[0].last_try_time, 5, "worker 完成时时钟 = 5s（旧实现取轮开始 0）");
    }

    /// GH #495 串行：panic 带 tag 可见日志，写 dead 覆盖旧 alive，后续 tag 继续探测。
    #[test]
    fn sequential_panicking_probe_marks_dead_logs_tag_and_continues() {
        let cfg = ObservatoryConfig {
            subject_selector: vec!["panicky".into(), "ok".into()],
            enable_concurrency: false,
            ..Default::default()
        };
        let o = Observer::new(cfg);
        let seed = FixedProbeExecutor::new().with_result(
            "panicky",
            ProbeResult { alive: true, delay: 5, last_error_reason: String::new() },
        );
        o.probe_one("panicky", &seed);
        assert!(o.get_observation().status.iter().any(|s| s.outbound_tag == "panicky" && s.alive));
        let logs = capture_logs();
        let exec = PanicOnTag { tag: "panicky" };
        o.probe_tags(&["panicky".into(), "ok".into()], &exec);
        let obs = o.get_observation();
        let panicky = obs
            .status
            .iter()
            .find(|s| s.outbound_tag == "panicky")
            .expect("panicking tag status must be retained");
        assert!(!panicky.alive, "panic must not retain stale alive=true (GH #495)");
        assert!(
            panicky.last_error_reason.contains("panicked"),
            "dead reason must mention panic, got: {}",
            panicky.last_error_reason
        );
        let ok = obs.status.iter().find(|s| s.outbound_tag == "ok").expect("other tag probed");
        assert!(ok.alive, "panic must not abort the rest of the sequential round");
        let text = logs.text();
        assert!(
            text.contains("panicky") && text.contains("panicked"),
            "panic log must carry outbound tag and panic context, got: {text}"
        );
    }

    /// GH #495 并发：panic 不吞（带 tag 日志）且旧 alive=true 被 dead 覆盖。
    #[test]
    fn concurrent_panicking_probe_marks_dead_and_continues() {
        let cfg = ObservatoryConfig {
            subject_selector: vec!["panicky".into(), "ok".into()],
            enable_concurrency: true,
            ..Default::default()
        };
        let o = Observer::new(cfg);
        let seed = FixedProbeExecutor::new().with_result(
            "panicky",
            ProbeResult { alive: true, delay: 5, last_error_reason: String::new() },
        );
        o.probe_one("panicky", &seed);
        let exec = PanicOnTag { tag: "panicky" };
        o.probe_tags(&["panicky".into(), "ok".into()], &exec);
        let obs = o.get_observation();
        let panicky = obs
            .status
            .iter()
            .find(|s| s.outbound_tag == "panicky")
            .expect("panicking tag must not be silently omitted");
        assert!(!panicky.alive, "panic must not retain stale alive=true (GH #495)");
        assert!(panicky.last_error_reason.contains("panicked"));
        let ok = obs.status.iter().find(|s| s.outbound_tag == "ok").expect("other tag probed");
        assert!(ok.alive);
        // 并发 worker 在独立 OS 线程，线程局部 subscriber 捕不到其日志；日志可见性由
        // 串行用例 + 集成 e2e（全局 subscriber）覆盖。
    }

    /// soqc：RealOutboundProbeExecutor — tag 未注册 → dispatch 同步 Err → dead。
    #[test]
    fn real_outbound_probe_missing_handler_returns_dead() {
        let dispatcher = Arc::new(DefaultDispatcher::new());
        let exec =
            RealOutboundProbeExecutor::from_config(&ObservatoryConfig::default(), dispatcher);
        let r = exec.probe("unknown-tag");
        assert!(!r.alive);
        assert!(r.last_error_reason.contains("unknown-tag"), "got: {}", r.last_error_reason);
    }

    /// qyo6：URL 为空 → dead 短路（不进 dispatch）。
    #[test]
    fn real_outbound_probe_empty_url_returns_dead() {
        let dispatcher = Arc::new(DefaultDispatcher::new());
        let exec =
            RealOutboundProbeExecutor::new(dispatcher, "", "GET", Duration::from_millis(5_000));
        let r = exec.probe("any");
        assert!(!r.alive);
        assert!(r.last_error_reason.contains("empty"));
    }

    /// GH #465：非法 method（CR/LF 注入）在建连前拒绝。对照组先证明合法 method
    /// 会真的连上监听器，再断言非法 method 过后积压里没有新连接。
    #[test]
    fn http_probe_invalid_method_fails_before_dialing() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        let valid =
            HttpProbeExecutor::new(format!("http://{addr}/"), "HEAD", Duration::from_millis(500));
        assert!(!valid.probe("tag").alive);
        assert!(listener.accept().is_ok(), "control: valid method must reach the listener");

        let invalid = HttpProbeExecutor::new(
            format!("http://{addr}/"),
            "GET\r\nX: y",
            Duration::from_millis(5_000),
        );
        let r = invalid.probe("tag");
        assert!(!r.alive);
        assert!(
            r.last_error_reason.contains("invalid http method"),
            "got: {}",
            r.last_error_reason
        );
        let pending = listener.accept().expect_err("invalid method must not open a connection");
        assert_eq!(pending.kind(), std::io::ErrorKind::WouldBlock, "no connection may be queued");
    }

    /// GH #465：经 outbound 拨号的探测同样在 dispatch 前拒绝非法 method。
    #[test]
    fn real_outbound_probe_invalid_method_fails_before_dispatch() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use xray_app_dispatcher::{
            Config as DispConfig,
            default::{DialBridge, DialFn, SimpleOhm},
        };

        let dials = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dials);
        let dial: DialFn = Arc::new(move |_dest| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err("dial is only counted, never completes".to_string())
                    as Result<Box<dyn Connection>, String>
            })
        });
        let ohm = Arc::new(SimpleOhm::new());
        ohm.add(
            "out",
            Arc::new(DialBridge::new("out", dial)) as Arc<dyn xray_app_dispatcher::DispatchHandler>,
        );
        let mut dispatcher = DefaultDispatcher::new();
        dispatcher.init(
            &DispConfig::default(),
            ohm,
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        let dispatcher = Arc::new(dispatcher);
        let url = "http://127.0.0.1:9/";

        // 对照组：合法 method 会走到 dial。
        let valid = RealOutboundProbeExecutor::new(
            Arc::clone(&dispatcher),
            url,
            "HEAD",
            Duration::from_millis(500),
        );
        assert!(!valid.probe("out").alive);
        assert_eq!(dials.load(Ordering::SeqCst), 1, "control: valid method must reach dial");

        let invalid = RealOutboundProbeExecutor::new(
            dispatcher,
            url,
            "GET\r\nX: y",
            Duration::from_millis(5_000),
        );
        let r = invalid.probe("out");
        assert!(!r.alive);
        assert!(
            r.last_error_reason.contains("invalid http method"),
            "got: {}",
            r.last_error_reason
        );
        assert_eq!(dials.load(Ordering::SeqCst), 1, "invalid method must not dispatch");
    }

    /// soqc 验收：两 tag 探测结果相异性 — "good"（outbound 可达 mock HTTP
    /// 目标）alive，"dead"（outbound 恒拨号失败）dead。此前装配注入直连
    /// executor，所有 tag 探测结果 = 本机直连状况完全相同。
    #[test]
    fn real_outbound_probe_two_tags_diverge() {
        use xray_app_dispatcher::{
            Config as DispConfig,
            default::{DialBridge, DialFn, SimpleOhm},
        };
        use xray_transport::connection::TcpConnection;

        // mock HTTP 目标：accept 后写死 204 状态行。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let mock_ip = mock_addr.ip().to_string();
        let mock_port = mock_addr.port();
        let (line_tx, line_rx) = std::sync::mpsc::channel();
        #[allow(
            clippy::disallowed_methods,
            reason = "测试脚手架 OS 线程（real_outbound_probe_two_tags_diverge）；无 PluginContext 可穿，按 clippy.toml 指引逐处登记"
        )]
        std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            // 循环 accept：探测可能先开一条预热/重试连接，只 accept 一次会让
            // 真正那次连接打空（macOS CI 实录：probe 读到 EOF 判 dead）。
            for sock in listener.incoming() {
                let Ok(mut sock) = sock else { break };
                // 读到请求头结束再回 204：请求头可能跨多个 TCP 段到达，单次
                // read 会提前响应。
                let mut buf = Vec::with_capacity(512);
                let mut chunk = [0u8; 256];
                loop {
                    match sock.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 4096 {
                                break;
                            }
                        },
                    }
                }
                // 最后半关闭（Write 侧 FIN）——写完立即 drop 会发 RST 吞掉响应
                // 字节，probe 读到 EOF 而非 204。
                let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                let _ = sock.flush();
                let _ = sock.shutdown(std::net::Shutdown::Write);
                let _ = line_tx.send(buf);
            }
        });
        let good: DialFn = Arc::new(move |_dest| {
            let target = format!("127.0.0.1:{mock_port}");
            Box::pin(async move {
                let tcp =
                    tokio::net::TcpStream::connect(&target).await.map_err(|e| e.to_string())?;
                Ok(Box::new(TcpConnection::new(tcp)) as Box<dyn Connection>)
            })
        });
        let dead: DialFn = Arc::new(|_dest| {
            Box::pin(async {
                Err("dead outbound: dial always fails".to_string())
                    as Result<Box<dyn Connection>, String>
            })
        });

        let ohm = Arc::new(SimpleOhm::new());
        ohm.add(
            "good",
            Arc::new(DialBridge::new("good", good))
                as Arc<dyn xray_app_dispatcher::DispatchHandler>,
        );
        ohm.add(
            "dead",
            Arc::new(DialBridge::new("dead", dead))
                as Arc<dyn xray_app_dispatcher::DispatchHandler>,
        );

        let mut dispatcher = DefaultDispatcher::new();
        dispatcher.init(
            &DispConfig::default(),
            ohm,
            None,
            xray_features::policy::Policy::default(),
            None,
        );

        let cfg = ObservatoryConfig {
            probe_url: format!("http://{mock_ip}:{mock_port}/generate_204"),
            ..Default::default()
        };
        // 短预算：dead 路径要等 read timeout，5s 太拖。
        let exec = RealOutboundProbeExecutor::new(
            Arc::new(dispatcher),
            cfg.probe_url.clone(),
            "GET",
            Duration::from_millis(500),
        );

        let good_r = exec.probe("good");
        assert!(good_r.alive, "good outbound must be alive, got: {:?}", good_r);
        // GH #305/#306：经 outbound 拨号的 plain 探测发 origin-form 目标，Host 头
        // 保留显式端口（Go `Request.write` 同款）。
        let request =
            line_rx.recv_timeout(std::time::Duration::from_secs(5)).expect("mock captured request");
        let request = String::from_utf8(request).expect("请求头全为 ASCII");
        assert!(request.starts_with("GET /generate_204 HTTP/1.1\r\n"), "{request}");
        assert!(request.contains(&format!("\r\nHost: {mock_ip}:{mock_port}\r\n")), "{request}");

        let dead_r = exec.probe("dead");
        assert!(!dead_r.alive, "dead outbound must be dead, got: {:?}", dead_r);
        assert!(
            dead_r.last_error_reason.contains("dead"),
            "reason must name the outbound, got: {}",
            dead_r.last_error_reason
        );
    }

    /// soqc 验收：TLS 故障目标不误报 alive — https 目标 accept 后立即关闭
    /// （TCP 可达但 TLS 握手必败）必须判 dead。此前 use_tls 分支仅测 TCP
    /// 建连延迟，此类目标被误报 alive。
    #[test]
    fn tls_probe_rejects_syn_ack_only_target() {
        use xray_app_dispatcher::{
            Config as DispConfig,
            default::{DialBridge, DialFn, SimpleOhm},
        };
        use xray_transport::connection::TcpConnection;

        // accept 后立即 drop：TLS 握手读端 EOF → 必败。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let mock_ip = mock_addr.ip().to_string();
        let mock_port = mock_addr.port();
        #[allow(
            clippy::disallowed_methods,
            reason = "测试脚手架 OS 线程（tls_probe_rejects_syn_ack_only_target）；无 PluginContext 可穿，按 clippy.toml 指引逐处登记"
        )]
        std::thread::spawn(move || {
            let _ = listener.accept();
        });

        let dial: DialFn = Arc::new(move |_dest| {
            let target = format!("127.0.0.1:{mock_port}");
            Box::pin(async move {
                let tcp =
                    tokio::net::TcpStream::connect(&target).await.map_err(|e| e.to_string())?;
                Ok(Box::new(TcpConnection::new(tcp)) as Box<dyn Connection>)
            })
        });

        let ohm = Arc::new(SimpleOhm::new());
        ohm.add(
            "plain-tls",
            Arc::new(DialBridge::new("plain-tls", dial))
                as Arc<dyn xray_app_dispatcher::DispatchHandler>,
        );

        let mut dispatcher = DefaultDispatcher::new();
        dispatcher.init(
            &DispConfig::default(),
            ohm,
            None,
            xray_features::policy::Policy::default(),
            None,
        );

        let cfg = ObservatoryConfig {
            probe_url: format!("https://{mock_ip}:{mock_port}/"),
            ..Default::default()
        };
        let exec = RealOutboundProbeExecutor::from_config(&cfg, Arc::new(dispatcher));
        let r = exec.probe("plain-tls");
        assert!(!r.alive, "tls-failed target must be dead, got: {:?}", r);
    }
}

/// 基于 OutboundManager 的 OutboundSelector 实现。
///
/// 对应 Go `outbound.HandlerSelector`：通过 Manager.Select 按前缀筛选 tag。
///
/// # 两个构造入口
///
/// - [`Self::new`]：直接持有 `Arc<dyn OutboundSelector>`（已实现的 trait object），
///   适用于观测器内部嵌套场景。
/// - [`Self::with_selector`]：接受任意实现了 [`xray_features::OutboundTagSelector`] 的后端（典型为
///   `xray-app-proxyman::OutboundManager`），无 proxyman 直接依赖，
///   避免循环依赖（xray-app-observatory 已被 proxyman 间接引用）。
pub struct RealOutboundSelector {
    manager: Arc<dyn OutboundSelector>,
}

impl RealOutboundSelector {
    pub fn new(manager: Arc<dyn OutboundSelector>) -> Self {
        Self { manager }
    }

    /// 从 `xray_features::OutboundTagSelector` 适配构造。
    ///
    /// 内部包装一个 `OutboundSelector` 适配器（每次 `select` 转发到
    /// `OutboundTagSelector::select_by_prefix`）。开销为一次间接调用 + 一次
    /// Vec````<String>```` 分配；observatory 探测间隔 ≥ 1s，可忽略。
    pub fn with_selector(backend: Arc<dyn xray_features::OutboundTagSelector>) -> Self {
        struct BackendAdapter(Arc<dyn xray_features::OutboundTagSelector>);
        impl OutboundSelector for BackendAdapter {
            fn select(&self, subject_selector: &[String]) -> Result<Vec<String>, ObservatoryError> {
                Ok(self.0.select_by_prefix(subject_selector))
            }
        }
        Self { manager: Arc::new(BackendAdapter(backend)) }
    }
}

impl OutboundSelector for RealOutboundSelector {
    fn select(&self, subject_selector: &[String]) -> Result<Vec<String>, ObservatoryError> {
        self.manager.select(subject_selector)
    }
}
/// 基于 tokio::net::TcpStream 的 HTTP ProbeExecutor。
///
/// 两套语义（4d7t 分离）：
/// - **plain observatory**（`from_config`）：GET + 收到合法 HTTP 状态行即 alive——对齐 Go
///   `observer.go:175-186`（仅请求失败判 dead，**不查状态码**； CDN 对 HEAD/非 2xx 返回 405/403
///   时节点仍应判活）。
/// - **burst healthping**（`new`）：沿用配置的 method + 200-399 判 alive （Go
///   `healthping.go:175-179`）。
pub struct HttpProbeExecutor {
    /// 探测目标 URL（如 <<<<https://www.google.com/generate_204）>>>>
    url: String,
    /// HTTP 方法（如 HEAD）
    method: String,
    /// 探测总预算（connect+TLS+write+read 共享，Go `http.Client.Timeout`
    /// 口径；GH #447 起按 Duration 纳秒精度携带，不再截成整毫秒）。
    timeout: Duration,
    /// true = GET 排干响应体到完成再记录 RTT（burst healthping 口径，
    /// Go `ping.go::MeasureDelay` 的 `io.Copy(io.Discard, resp.Body)`）；
    /// false = 收到完整响应头即完成（plain observatory 口径）。#320
    drain_get_body: bool,
    /// true = 跟随 3xx 重定向（GH #337：Go `newDirectPingClient` 的直连
    /// 连通性客户端走 Go 默认重定向策略，共享同一总预算）；false = 收到首个
    /// 响应即完成（Go burst `newHTTPClient` 显式禁 redirect 的口径）。
    follow_redirects: bool,
    /// 713x6：探测 deadline 时间源；生产 `SystemClock`，测试可注入 `MockClock`。
    clock: Arc<dyn Clock>,
}

impl HttpProbeExecutor {
    /// 构造（burst healthping 口径：GET 排干 body、不跟随重定向——Go
    /// `newHTTPClient` `CheckRedirect: ErrUseLastResponse`）。
    ///
    /// GH #319：`check_status` 已移除——Go `MeasureDelay` 不查状态码，
    /// 401/403/404/429/500 等任何合法 HTTP 响应都按成功测 RTT。
    pub fn new(url: impl Into<String>, method: impl Into<String>, timeout: Duration) -> Self {
        Self {
            url: url.into(),
            method: method.into(),
            timeout,
            drain_get_body: true,
            follow_redirects: false,
            clock: Arc::new(SystemClock),
        }
    }

    /// 713x6：注入时钟（`new`/`from_config` 缺省 `SystemClock`，行为不变）。
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// 跟随 3xx 重定向（GH #337 直连连通性客户端口径：Go
    /// `newDirectPingClient` 无 `CheckRedirect` 覆盖 ⇒ Go 默认跟随）。
    #[must_use]
    pub fn with_redirect_following(mut self) -> Self {
        self.follow_redirects = true;
        self
    }

    /// 不排干 GET 响应体（GH #337 直连连通性判定口径：Go `client.Do` 返回
    /// 响应头即成、body 随 close 丢弃——排干会白耗总预算等对端发完 body）。
    #[must_use]
    pub fn without_body_drain(mut self) -> Self {
        self.drain_get_body = false;
        self
    }

    /// 探测总预算原值（诊断/测试面；GH #447：按 Duration 纳秒保真）。
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// 从 ObservatoryConfig 构造（plain observatory 语义）。
    ///
    /// 对齐 Go `observer.go:163/175`：默认 GET 5s、无状态码检查、不跟随
    /// 重定向（收到完整响应头即 alive）。
    pub fn from_config(config: &ObservatoryConfig) -> Self {
        Self {
            url: config.effective_probe_url().to_string(),
            method: "GET".to_string(),
            timeout: Duration::from_millis(5_000),
            drain_get_body: false,
            follow_redirects: false,
            clock: Arc::new(SystemClock),
        }
    }
}

impl HttpProbeExecutor {
    /// 同步执行一次探测，返回耗时（保留纳秒精度，GH #460）。
    ///
    /// GH #467：不再嵌套线程——probe 是同步契约，生产调用方已处在 blocking
    /// 上下文（spawn_blocking / 探测轮 worker），经 [`drive_probe_future`]
    /// 就地驱动 future，线程数不再翻倍。
    fn run_probe(&self, outbound_tag: &str) -> Result<Duration, String> {
        drive_probe_future(async { self.probe_async(outbound_tag).await }).and_then(|r| r)
    }

    /// 可取消探测：dial / TLS handshake / 请求写 / 响应读整个 future 与取消
    /// 令牌竞速，取消即 drop（关闭 socket，中断阻塞 I/O）返回 `None`。
    fn run_probe_cancellable(
        &self,
        outbound_tag: &str,
        cancel: &CancelToken,
    ) -> Option<Result<Duration, String>> {
        if cancel.is_cancelled() {
            return None;
        }
        let token = cancel.clone();
        match drive_probe_future(async move {
            tokio::select! {
                biased;
                _ = token.cancelled() => None,
                result = self.probe_async(outbound_tag) => Some(result),
            }
        }) {
            Ok(Some(result)) => Some(result),
            Ok(None) => None,
            Err(err) => Some(Err(err)),
        }
    }
}

impl ProbeExecutor for HttpProbeExecutor {
    fn probe(&self, outbound_tag: &str) -> ProbeResult {
        match self.run_probe(outbound_tag) {
            Ok(duration) => ProbeResult {
                alive: true,
                delay: duration.as_millis() as i64,
                last_error_reason: String::new(),
            },
            Err(reason) => ProbeResult { alive: false, delay: 0, last_error_reason: reason },
        }
    }

    fn probe_nanos(&self, outbound_tag: &str) -> ProbeNanosResult {
        match self.run_probe(outbound_tag) {
            Ok(duration) => ProbeNanosResult {
                alive: true,
                duration_nanos: duration_nanos_i64(duration),
                last_error_reason: String::new(),
            },
            Err(reason) => {
                ProbeNanosResult { alive: false, duration_nanos: 0, last_error_reason: reason }
            },
        }
    }

    fn probe_with_cancel(&self, outbound_tag: &str, cancel: &CancelToken) -> Option<ProbeResult> {
        match self.run_probe_cancellable(outbound_tag, cancel)? {
            Ok(duration) => Some(ProbeResult {
                alive: true,
                delay: duration.as_millis() as i64,
                last_error_reason: String::new(),
            }),
            Err(reason) => Some(ProbeResult { alive: false, delay: 0, last_error_reason: reason }),
        }
    }

    fn probe_nanos_with_cancel(
        &self,
        outbound_tag: &str,
        cancel: &CancelToken,
    ) -> Option<ProbeNanosResult> {
        match self.run_probe_cancellable(outbound_tag, cancel)? {
            Ok(duration) => Some(ProbeNanosResult {
                alive: true,
                duration_nanos: duration_nanos_i64(duration),
                last_error_reason: String::new(),
            }),
            Err(reason) => Some(ProbeNanosResult {
                alive: false,
                duration_nanos: 0,
                last_error_reason: reason,
            }),
        }
    }
}

impl HttpProbeExecutor {
    async fn probe_async(&self, _outbound_tag: &str) -> Result<Duration, String> {
        if self.url.is_empty() {
            return Err("probe url is empty".to_string());
        }
        // GH #465：method 在建连前校验（Go `http.NewRequest` 的 token 检查）。
        validate_http_method(&self.method).map_err(|e| e.to_string())?;
        // 713x6：探测起点取自注入时钟（经 from_std 桥入 tokio 预算面，语义不变）。
        let start = self.clock.now_instant();
        // Go http.Client.Timeout 口径：connect+TLS+write+read（含全部 redirect
        // 跳，GH #337）共享一个总预算；GH #447 起预算按原值携带不截毫秒。
        let deadline = tokio::time::Instant::from_std(start) + self.timeout;
        let timeout_text = fmt_timeout(self.timeout);
        let mut url = parse_probe_url(&self.url)?;
        let mut redirects_left = if self.follow_redirects { MAX_REDIRECT_HOPS } else { 0 };
        loop {
            let stream = tokio::time::timeout_at(deadline, TcpStream::connect(url.socket_addr()))
                .await
                .map_err(|_| format!("tcp connect timeout after {timeout_text}"))?
                .map_err(|e| format!("tcp connect failed: {e}"))?;

            if url.use_tls {
                // soqc：rustls 完整握手（根证书 = 平台系统根 ∪ webpki，
                // xray-common::tls_roots，对齐 Go nil RootCAs，GH #346）。
                let tls = tokio::time::timeout_at(
                    deadline,
                    xray_tls::utls::client(
                        xray_transport::connection::TcpConnection::new(stream),
                        &url.host,
                        xray_tls::utls::default_client_config(),
                    ),
                )
                .await
                .map_err(|_| format!("tls handshake timeout after {timeout_text}"))?
                .map_err(|e| format!("tls handshake failed: {e}"))?;
                let mut tls = tls;
                let head =
                    http_probe_io(&mut tls, &self.method, &url.target, &url.authority, deadline)
                        .await?;
                if is_redirect_status(head.status_code) {
                    Self::next_hop_or_finish(head, &mut url, &mut redirects_left)?;
                    continue;
                }
                self.drain_if_get(&mut tls, &head, deadline).await?;
            } else {
                let mut conn = xray_transport::connection::TcpConnection::new(stream);
                let head =
                    http_probe_io(&mut conn, &self.method, &url.target, &url.authority, deadline)
                        .await?;
                if is_redirect_status(head.status_code) {
                    Self::next_hop_or_finish(head, &mut url, &mut redirects_left)?;
                    continue;
                }
                self.drain_if_get(&mut conn, &head, deadline).await?;
            }
            return Ok(start.elapsed());
        }
    }

    /// 重定向跳进下一目标或因跳数耗尽报错（Go `http.Client` 10 跳上限后
    /// `stopped after 10 redirects` 同款）；非重定向状态直接把 head 交还。
    fn next_hop_or_finish(
        head: ProbeHead,
        url: &mut ProbeUrl,
        redirects_left: &mut u8,
    ) -> Result<(), String> {
        let location = head.location.clone().unwrap_or_default();
        if *redirects_left == 0 {
            return Err(format!(
                "stopped after {MAX_REDIRECT_HOPS} redirects (location {location:?})"
            ));
        }
        *redirects_left -= 1;
        *url = resolve_redirect(url, &location)?;
        Ok(())
    }

    /// 末跳 GET 排干响应体再返回（Go `io.Copy(io.Discard, resp.Body)`，#320）；
    /// redirect 跳不排干（Go 收到 3xx 即关 body 转下一跳）。
    async fn drain_if_get<S>(
        &self,
        stream: &mut S,
        head: &ProbeHead,
        deadline: tokio::time::Instant,
    ) -> Result<(), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if self.drain_get_body && self.method.eq_ignore_ascii_case("GET") {
            let content_length = parse_content_length(&head.head_block);
            drain_response_body(stream, &head.body_prefix, content_length, deadline).await?;
        }
        Ok(())
    }
}

/// Go `http.Client` 缺省重定向跳数上限（`CheckRedirect` 未设 ⇒ 10 跳）。
const MAX_REDIRECT_HOPS: u8 = 10;

/// 单次探测允许的响应头块上限（状态行 + 全部头字段）。
///
/// Go 客户端侧无显式上限（`MaxHeaderBytes` 是服务端口径）；这里取 64 KiB
/// 只为挡住无限呕吐，正常 CDN 响应头远小于此。
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// 状态行上限（含在 [`MAX_HEAD_BYTES`] 之内再收紧）。
const MAX_STATUS_LINE_BYTES: usize = 8 * 1024;

/// 配置边界校验 HTTP method：非空且全是 tchar（Go `http.NewRequest` 的 `validMethod`
/// 同款）。method 被原样拼进请求行，CR/LF 等字节等于请求注入——两个 executor 都在
/// 任何连接建立前调它（GH #465）。
fn validate_http_method(method: &str) -> Result<(), ObservatoryError> {
    if !method.is_empty() && method.bytes().all(is_tchar) {
        return Ok(());
    }
    // 原因串会进日志与观测 API：控制字节转义后入账，不让 CR/LF 原样落盘。
    Err(ObservatoryError::InvalidHttpMethod(format!("{method:?}")))
}

/// 探测请求字节：请求行 + `Host` / `Connection: close` + Go 浏览器导航头。
///
/// 请求行是 origin-form（GH #305）：`target` = path + `?query`，authority 只进
/// `Host` 头——`authority` 即 URL 里的 host[:port]（显式端口与 IPv6 方括号保留），
/// 对齐 Go `Request.write` 对直连 origin 的写法；absolute-form 只对 HTTP 代理合法，
/// 直连目标会 400 / 断连。`method` 须已过 [`validate_http_method`]。
///
/// 头集合来自 Go 两条探测路径共用的 `utils.TryDefaultHeadersWith(req.Header, "nav")`
/// （`observer.go:182`、`burst/ping.go:65`）：UA / Sec-CH-UA / Accept / Accept-Language /
/// Sec-Fetch-* 等。缺这组头时 CDN/WAF 按非浏览器请求 403 / challenge，探测误判 dead（GH #335）。
///
/// 头顺序逐字节对齐 Go `Request.write`：`Host` / `User-Agent` 单独先写
/// （`request.go:98/115`），其余头按名排序（`header.go::writeSubset`）。
fn probe_request_bytes(method: &str, target: &str, authority: &str) -> String {
    let mut headers = vec![
        ("Host".to_string(), authority.to_string()),
        ("Connection".to_string(), "close".to_string()),
    ];
    xray_common::browser::try_default_headers_with(&mut headers, "nav");

    let user_agent = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("User-Agent"))
        .map(|(_, value)| value.clone());
    let mut rest = headers
        .into_iter()
        .filter(|(name, _)| {
            !name.eq_ignore_ascii_case("Host") && !name.eq_ignore_ascii_case("User-Agent")
        })
        .collect::<Vec<_>>();
    rest.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = format!("{method} {target} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(user_agent) = user_agent {
        out.push_str("User-Agent: ");
        out.push_str(&user_agent);
        out.push_str("\r\n");
    }
    for (name, value) in rest {
        out.push_str(&name);
        out.push_str(": ");
        out.push_str(&value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

/// 一次 HTTP 探测的响应头解析结果（GH #319/#337：状态码与 Location 上浮给
/// 调用方——重定向跟随与「任何合法响应即成功」都在调用方裁决）。
struct ProbeHead {
    status_code: u16,
    /// 3xx 响应的 `Location` 头原值（未解析）。
    location: Option<String>,
    /// 完整响应头块（状态行 + 头字段，CRLFCRLF 止；Content-Length 解析用）。
    head_block: Vec<u8>,
    /// 随头块一并读入的响应体前缀（末跳 drain 用）。
    body_prefix: Vec<u8>,
}

/// Go `http.Client` redirect 行为表：只有这五个状态码跟随（其余 3xx = 末响应）。
#[must_use]
fn is_redirect_status(code: u16) -> bool {
    matches!(code, 301 | 302 | 303 | 307 | 308)
}
/// 在已建立的连接上完成一次 HTTP 探测请求（write + 读完整响应头）。
///
/// 请求头由 [`probe_request_bytes`] 构造（含 Go nav 浏览器头）。plain 与
/// burst 共用这一构造——Go 两侧都调 `TryDefaultHeadersWith(..., "nav")`。
///
/// 对齐 Go `http.Client.Do` 语义：状态行 + 全部头字段解析到结尾 CRLFCRLF
/// 才算请求成功（Go `net/http` 在 `ReadResponse` 完成前不返回 Response，
/// 半截响应 / 中途 EOF 都是错误——票面 #334）。**不查状态码**——GH #319：
/// Go 两条探测路径（observer.go:175-186 / burst MeasureDelay）都以「收到
/// 合法响应」为成功，401/403/404/429/500 是目标应用策略不是网络可达性。
/// `deadline` 是共享总预算（write/read 共用，Go Client.Timeout 口径）。
/// 响应体排干由调用方在末跳经 [`drain_response_body`] 完成（#320）。
async fn http_probe_io<S>(
    stream: &mut S,
    method: &str,
    target: &str,
    authority: &str,
    deadline: tokio::time::Instant,
) -> Result<ProbeHead, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = probe_request_bytes(method, target, authority);
    tokio::time::timeout_at(deadline, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| "probe write timeout".to_string())?
        .map_err(|e| format!("write failed: {e}"))?;

    // 累积读直到出现 CRLFCRLF（响应头结束）；`scanned` 跨读保留，
    // 避免每轮重扫整个缓冲。
    let mut head = Vec::with_capacity(1024);
    let mut scanned = 0usize;
    let head_end = loop {
        if let Some(end) = locate_head_end(&head, &mut scanned)? {
            // 先定位后判大小：跨读块可能把响应体前缀一并读入，不能因此误拒
            // 一个仍在上限内的完整头块。
            if end > MAX_HEAD_BYTES {
                return Err(format!("response head exceeds {MAX_HEAD_BYTES} bytes"));
            }
            break end;
        }
        if head.len() > MAX_HEAD_BYTES {
            return Err(format!("response head exceeds {MAX_HEAD_BYTES} bytes"));
        }
        let mut chunk = [0u8; 1024];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| "probe read timeout".to_string())?
            .map_err(|e| format!("read failed: {e}"))?;
        if n == 0 {
            return Err(if head.is_empty() {
                "server closed connection before response".to_string()
            } else if head.windows(2).any(|w| w == b"\r\n") {
                "server closed connection in response headers".to_string()
            } else {
                "server closed connection in status line".to_string()
            });
        }
        head.extend_from_slice(&chunk[..n]);
    };

    let status_code = validate_response_head(&head[..head_end])?;
    let location = location_from_head(&head[..head_end]);
    Ok(ProbeHead {
        status_code,
        location,
        head_block: head[..head_end].to_vec(),
        body_prefix: head[head_end..].to_vec(),
    })
}

/// 从响应头块提取 `Location` 值（大小写不敏感字段名，只取首个）。
fn location_from_head(head: &[u8]) -> Option<String> {
    head.split(|&b| b == b'\n')
        .skip(1) // 跳过状态行
        .filter_map(|line| {
            let line = trim_crlf(line);
            let colon = line.iter().position(|&b| b == b':')?;
            let name = std::str::from_utf8(&line[..colon]).ok()?;
            if !name.eq_ignore_ascii_case("location") {
                return None;
            }
            let mut value = &line[colon + 1..];
            while value.first() == Some(&b' ') || value.first() == Some(&b'\t') {
                value = &value[1..];
            }
            String::from_utf8(value.to_vec()).ok()
        })
        .next()
}

/// 头字段行去 CRLF 尾（`\r` 兼容裸 `\n`）。
fn trim_crlf(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && (line[end - 1] == b'\r' || line[end - 1] == b'\n') {
        end -= 1;
    }
    &line[..end]
}

/// 解析重定向目标（Go `base.Parse(location)` 的常用子集）：
/// 绝对 http(s) URL / `//host/path`（承 base scheme）/ `/path`（承 authority）/
/// 相对路径（承 base 目录）。其余形态显式报错（探测面不静默吞）。
fn resolve_redirect(base: &ProbeUrl, location: &str) -> Result<ProbeUrl, String> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err("redirect response has empty Location".to_string());
    }
    if loc.len() >= 7 && loc[..7].eq_ignore_ascii_case("http://")
        || loc.len() >= 8 && loc[..8].eq_ignore_ascii_case("https://")
    {
        return parse_probe_url(loc);
    }
    if let Some(rest) = loc.strip_prefix("//") {
        return parse_probe_url(&format!(
            "{}://{}",
            if base.use_tls { "https" } else { "http" },
            rest
        ));
    }
    if let Some(path) = loc.strip_prefix('/') {
        let mut url = base.clone();
        url.target = path.to_string();
        return Ok(url);
    }
    // RFC 3986 相对引用：并入 base 目标的目录段（`/a/b` 的 `c` → `/a/c`）。
    let dir_end = base.target.rfind('/').map_or(0, |i| i + 1);
    let mut url = base.clone();
    url.target = format!("{}{loc}", &base.target[..dir_end]);
    Ok(url)
}

/// 从响应头块提取 `Content-Length`（body 的分帧长度）。
///
/// 返回 `None` = 无 Content-Length 或 `Transfer-Encoding: chunked`（chunked 优先，
/// 按 RFC 忽略 Content-Length）——两种情况都按「读到 EOF」处理（探测请求带
/// `Connection: close`，合规服务端会在 body 后关闭）。`Some(n)` 时读到 n 字节即停，
/// 不等 EOF，避免「Content-Length 已满足但服务端不关连接」被误判超时（#320）。
fn parse_content_length(head: &[u8]) -> Option<usize> {
    let mut content_length = None;
    // 跳过状态行，逐头字段解析。
    let mut lines = head.split(|&b| b == b'\n');
    lines.next();
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = line[..colon].trim_ascii();
        let value = line[colon + 1..].trim_ascii();
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if value.split(|&b| b == b',').any(|t| t.trim_ascii().eq_ignore_ascii_case(b"chunked"))
            {
                return None; // chunked 优先，忽略 Content-Length
            }
        } else if name.eq_ignore_ascii_case(b"content-length") {
            content_length = std::str::from_utf8(value).ok().and_then(|s| s.parse().ok());
        }
    }
    content_length
}

/// 排干响应体（#320）：`prefix` 是随响应头一起读入的 body 前缀。
///
/// - `content_length = Some(n)`：body 共 n 字节，前缀已含部分则只补足剩余；提前 EOF 判失败（Go
///   `io.Copy` 对短体返回 `ErrUnexpectedEOF`）。
/// - `None`：读到 EOF（`Connection: close` 框架）。
///
/// 全程共享 `deadline`（Go Client.Timeout 总预算），超时/读错误即探测失败。
async fn drain_response_body<S>(
    stream: &mut S,
    prefix: &[u8],
    content_length: Option<usize>,
    deadline: tokio::time::Instant,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match content_length {
        Some(len) => {
            let mut remaining = len.saturating_sub(prefix.len());
            while remaining > 0 {
                let mut chunk = [0u8; 4096];
                let want = remaining.min(chunk.len());
                let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk[..want]))
                    .await
                    .map_err(|_| "probe body read timeout".to_string())?
                    .map_err(|e| format!("body read failed: {e}"))?;
                if n == 0 {
                    return Err("server closed connection before body complete".to_string());
                }
                remaining -= n;
            }
            Ok(())
        },
        None => loop {
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
                .await
                .map_err(|_| "probe body read timeout".to_string())?
                .map_err(|e| format!("body read failed: {e}"))?;
            if n == 0 {
                return Ok(()); // 读到 EOF：connection-close 框架完成
            }
        },
    }
}

/// 在累积缓冲里定位响应头结束位置（`\r\n\r\n` 之后一字节）。
///
/// `scanned` 记录已确认无终止符/无非法换行的前缀长度，跨读递增；返回
/// `None` 时回退 3 字节，保证跨读边界的 CRLFCRLF 不被漏掉。顺带拒绝裸
/// LF / 裸 CR（Go textproto 宽松接受，这里按 #334 判 malformed）。
fn locate_head_end(buf: &[u8], scanned: &mut usize) -> Result<Option<usize>, String> {
    let mut i = *scanned;
    while i < buf.len() {
        match buf[i] {
            b'\n' => {
                if i == 0 || buf[i - 1] != b'\r' {
                    return Err("malformed response head: bare LF".to_string());
                }
                if i >= 3 && &buf[i - 3..=i] == b"\r\n\r\n" {
                    return Ok(Some(i + 1));
                }
            },
            // 缓冲末尾的 '\r' 可能等下一读才看到 '\n'，不当裸 CR。
            b'\r' if i + 1 < buf.len() && buf[i + 1] != b'\n' => {
                return Err("malformed response head: bare CR".to_string());
            },
            _ => {},
        }
        i += 1;
    }
    *scanned = buf.len().saturating_sub(3);
    Ok(None)
}

/// 校验完整响应头块（必须以 `\r\n\r\n` 结尾），返回状态码。
///
/// 票面 #334 口径（比 Go textproto 更严：Go 接受裸 LF 与含空格的头名，
/// 这里判 malformed，防响应拆分）：
/// - 状态行 `HTTP/X.Y SP 3DIGIT [SP reason]`，码为任意 3 位数字（同 Go `ReadResponse`：不查 100-999
///   范围）；
/// - 头字段 `token ":" value`，name 非空且全 tchar，value 禁 CTL(除 HTAB) 与 0x7f （同 Go
///   `ValidHeaderFieldValue`）；
/// - obs-fold 续行（以空白开头）按 malformed 拒（RFC 7230 已废弃）。
fn validate_response_head(head: &[u8]) -> Result<u16, String> {
    if head.len() < 4 || !head.ends_with(b"\r\n\r\n") {
        return Err("malformed response head: missing CRLFCRLF".to_string());
    }
    let body = &head[..head.len() - 4];
    let mut lines = body
        .split(|&b| b == b'\n')
        .map(|line| if line.ends_with(b"\r") { &line[..line.len() - 1] } else { line });
    let status_line = lines.next().ok_or_else(|| "malformed response head: empty".to_string())?;
    let status_code = parse_status_line(status_line)?;
    for line in lines {
        validate_header_line(line)?;
    }
    Ok(status_code)
}

/// 解析状态行（`HTTP/1.1 200 OK`）返回状态码。
fn parse_status_line(line: &[u8]) -> Result<u16, String> {
    if line.len() > MAX_STATUS_LINE_BYTES {
        return Err(format!("status line exceeds {MAX_STATUS_LINE_BYTES} bytes"));
    }
    let sp = line
        .iter()
        .position(|&b| b == b' ')
        .ok_or_else(|| format!("malformed status line: {:?}", String::from_utf8_lossy(line)))?;
    let (proto, rest) = (&line[..sp], &line[sp + 1..]);
    // 同 Go ParseHTTPVersion：HTTP/<digit>.<digit>，缺 minor 非法。
    let valid_proto = proto.len() == 8
        && proto.starts_with(b"HTTP/")
        && proto[6] == b'.'
        && proto[5].is_ascii_digit()
        && proto[7].is_ascii_digit();
    if !valid_proto {
        return Err(format!("invalid HTTP version {:?}", String::from_utf8_lossy(proto)));
    }
    // 码 = 前 3 字节数字，其后必须是空格（reason 段）或行尾；范围不查（同 Go）。
    if rest.len() < 3
        || !rest[..3].iter().all(|b| b.is_ascii_digit())
        || (rest.len() > 3 && rest[3] != b' ')
    {
        return Err(format!("malformed HTTP status code in {:?}", String::from_utf8_lossy(line)));
    }
    Ok(rest[..3].iter().fold(0u16, |acc, b| acc * 10 + u16::from(b - b'0')))
}

/// 校验单个头字段行（`token ":" value`，行尾 CR 已剥）。
fn validate_header_line(line: &[u8]) -> Result<(), String> {
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or_else(|| "malformed header line: missing colon".to_string())?;
    let name = &line[..colon];
    if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
        return Err(format!("malformed header name {:?}", String::from_utf8_lossy(name)));
    }
    if line[colon + 1..].iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(format!("malformed header value for {:?}", String::from_utf8_lossy(name)));
    }
    Ok(())
}

/// RFC 7230 token 字符集（头字段名用）。
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

// ── 真实 outbound probe（soqc）─────────────────────────────────────
//
// Go `Observer.probe`（observer.go:130-159）：tagged.Dialer(ctx, dispatcher,
// dest, outbound) 返回 net.Conn，http.Client 经该 conn 完整 HTTPS GET，请求
// 成功（不查状态码）即 alive。Rust 对应链：DefaultDispatcher::dispatch_tagged
// （bd kz1，Go tagged/taggedimpl.DialTaggedOutbound 等价物）→ [`Link`] →
// [`LinkConn`] → [rustls 握手（https）] → [`http_probe_io`]。
//

/// [`Link`]（`Box<dyn Reader/Writer>` future-trait 域）→ tokio
/// `AsyncRead + AsyncWrite` 域的桥接连接，实现 [`Connection`] 以接 rustls。
///
/// `read_multi_buffer`/`write_multi_buffer` 返回独立 future 且借走
/// `&mut self`，无法在 `poll_*` 内直接构造——take/complete 状态机：poll 时把
/// inner move 进 future（槽位置 `None`），完成时还回 inner 并暂存数据。
struct LinkConn {
    // Connection 要求 Send + Sync；`Box<dyn Reader/Writer>` 仅 Send——用
    // parking_lot::Mutex 使 LinkConn 整体 Sync（probe 连接独占，锁无争用）。
    inner: parking_lot::Mutex<LinkConnIo>,
}

struct LinkConnIo {
    reader: ReaderSlot,
    writer: WriterSlot,
}

struct ReaderSlot {
    inner: Option<Box<dyn BufReader>>,
    #[allow(clippy::type_complexity)] // 泵 future 类型即协议形态
    fut: Option<
        Pin<
            Box<
                dyn Future<Output = (Box<dyn BufReader>, xray_buf::io::Result<MultiBuffer>)> + Send,
            >,
        >,
    >,
    pending: Vec<u8>,
}

impl AsyncRead for ReaderSlot {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.pending.is_empty() {
                let n = this.pending.len().min(out.remaining());
                if n == 0 {
                    // 调用方缓冲已满：保留 pending 下次再搬
                    return Poll::Ready(Ok(()));
                }
                // #332：必须先吐前缀再留下后缀。旧实现 split_off(len - n)
                // 取到的是尾部，会把整个字节流顺序反转。
                out.put_slice(&this.pending[..n]);
                this.pending.drain(..n);
                return Poll::Ready(Ok(()));
            }
            if let Some(fut) = this.fut.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready((inner, res)) => {
                        this.fut = None;
                        this.inner = Some(inner);
                        match res {
                            Ok(mb) => {
                                this.pending = mb.into_vec();
                                if this.pending.is_empty() {
                                    // 空 MultiBuffer = 0 字节读出 = EOF：
                                    // put_slice 空 + Ready 即 tokio EOF 约定。
                                    // 必须直接返回——continue 会原地重建
                                    // future 无限自旋（挂死根因）。
                                    return Poll::Ready(Ok(()));
                                }
                                continue;
                            },
                            // pipe 写端关闭以 Err(Eof) 表达（xray-buf 约定）
                            // → 映射为 tokio 0 字节 EOF。
                            Err(xray_buf::io::Error::Eof) => {
                                return Poll::Ready(Ok(()));
                            },
                            Err(e) => {
                                return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                            },
                        }
                    },
                    Poll::Pending => return Poll::Pending,
                }
            }
            let Some(mut inner) = this.inner.take() else {
                return Poll::Ready(Err(std::io::Error::other("link reader slot empty")));
            };
            this.fut = Some(Box::pin(async move {
                let res = inner.read_multi_buffer().await;
                (inner, res)
            }));
        }
    }
}

struct WriterSlot {
    inner: Option<Box<dyn BufWriter>>,
    #[allow(clippy::type_complexity)] // 泵 future 类型即协议形态
    fut: Option<
        Pin<Box<dyn Future<Output = (Box<dyn BufWriter>, xray_buf::io::Result<()>)> + Send>>,
    >,
}

impl AsyncWrite for WriterSlot {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        loop {
            if let Some(fut) = this.fut.as_mut() {
                return match fut.as_mut().poll(cx) {
                    // MultiBuffer 写语义无部分写：future 完成即全量写入
                    Poll::Ready((inner, res)) => {
                        this.fut = None;
                        this.inner = Some(inner);
                        match res {
                            Ok(()) => Poll::Ready(Ok(buf.len())),
                            Err(e) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
                        }
                    },
                    Poll::Pending => Poll::Pending,
                };
            }
            let Some(mut inner) = this.inner.take() else {
                return Poll::Ready(Err(std::io::Error::other("link writer slot empty")));
            };
            let mut data = MultiBuffer::new();
            data.merge_bytes(buf);
            this.fut = Some(Box::pin(async move {
                let res = inner.write_multi_buffer(data).await;
                (inner, res)
            }));
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let Some(fut) = self.fut.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match fut.as_mut().poll(cx) {
            Poll::Ready((inner, res)) => {
                self.fut = None;
                self.inner = Some(inner);
                res.map_err(|e| std::io::Error::other(e.to_string())).into()
            },
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl LinkConn {
    fn new(link: Link) -> Self {
        Self {
            inner: parking_lot::Mutex::new(LinkConnIo {
                reader: ReaderSlot { inner: Some(link.reader), fut: None, pending: Vec::new() },
                writer: WriterSlot { inner: Some(link.writer), fut: None },
            }),
        }
    }
}

impl AsyncRead for LinkConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut io = self.inner.lock();
        Pin::new(&mut io.reader).poll_read(cx, out)
    }
}

impl AsyncWrite for LinkConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut io = self.inner.lock();
        Pin::new(&mut io.writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut io = self.inner.lock();
        Pin::new(&mut io.writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl Connection for LinkConn {
    fn remote_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
        Ok(None)
    }
}

/// 经指定 outbound（dispatcher forced-tag dispatch，不经路由）拨号到探测
/// URL 并完成完整 HTTP(S) GET 的 [`ProbeExecutor`]。
///
/// - tag 未注册 → dispatch 同步 Err → dead（对齐 Go default.go:443-454 "tag 不存在直接丢弃链路"）。
/// - https 目标 → rustls 完整握手（平台系统根 ∪ webpki，对齐 Go 系统根池）， TLS 层故障判 dead——
///   修复此前"443 SYN-ACK 即 alive"的误报。
/// - alive 判定 = 收到合法 HTTP 状态行（Go observer.go:175-186，不查状态码）。
pub struct RealOutboundProbeExecutor {
    dispatcher: Arc<DefaultDispatcher>,
    /// 探测 URL（如 `https://www.google.com/generate_204`）。
    probe_url: String,
    /// HTTP 方法（plain observatory = GET；burst = settings.http_method）。
    method: String,
    /// 全链路（dispatch+TLS+GET）总超时（Go Client.Timeout 口径；GH #447
    /// 起按 Duration 纳秒精度携带，不再截成整毫秒）。
    timeout: Duration,
    /// true = GET 排干响应体再记 RTT（burst healthping 口径，#320）；
    /// false = 收到完整响应头即完成（plain observatory 口径）。
    drain_get_body: bool,
    /// 713x6：探测 deadline 时间源；生产 `SystemClock`，测试可注入 `MockClock`。
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for RealOutboundProbeExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealOutboundProbeExecutor")
            .field("probe_url", &self.probe_url)
            .field("method", &self.method)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl RealOutboundProbeExecutor {
    /// 构造。
    #[must_use]
    pub fn new(
        dispatcher: Arc<DefaultDispatcher>,
        probe_url: impl Into<String>,
        method: impl Into<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            dispatcher,
            probe_url: probe_url.into(),
            method: method.into(),
            timeout,
            drain_get_body: true,
            clock: Arc::new(SystemClock),
        }
    }

    /// 713x6：注入时钟（`new` 缺省 `SystemClock`，行为不变）。
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// 从 `ObservatoryConfig` + 生产 dispatcher 构造（plain observatory 语义：
    /// GET、默认 5s，对齐 Go observer.go:163 Client.Timeout）。
    #[must_use]
    pub fn from_config(config: &ObservatoryConfig, dispatcher: Arc<DefaultDispatcher>) -> Self {
        let mut exec = Self::new(
            dispatcher,
            config.effective_probe_url(),
            "GET",
            Duration::from_millis(5_000),
        );
        // plain observatory 不排干 GET body（Go Do 返回后立即 Close）。
        exec.drain_get_body = false;
        exec
    }
}

impl RealOutboundProbeExecutor {
    /// 探测并返回纳秒精度结果（GH #460）；`probe`/`probe_nanos` 共用此实现。
    fn probe_nanos_result(&self, outbound_tag: &str) -> ProbeNanosResult {
        self.probe_nanos_result_with_cancel(outbound_tag, None).unwrap_or_else(|| {
            ProbeNanosResult {
                alive: false,
                duration_nanos: 0,
                last_error_reason: format!("outbound '{outbound_tag}' probe cancelled"),
            }
        })
    }

    /// 可取消版本（GH #329/#433）：取消返回 `None`；取消竞速覆盖 dispatch 后的
    /// TLS/TCP 握手、请求写与响应读（drop future 关闭连接，中断阻塞 I/O）。
    fn probe_nanos_result_with_cancel(
        &self,
        outbound_tag: &str,
        cancel: Option<CancelToken>,
    ) -> Option<ProbeNanosResult> {
        if cancel.as_ref().is_some_and(|c| c.is_cancelled()) {
            return None;
        }
        if self.probe_url.is_empty() {
            return Some(ProbeNanosResult {
                alive: false,
                duration_nanos: 0,
                last_error_reason: "probe url is empty".into(),
            });
        }
        // GH #465：method 在 dispatch/拨号前校验（Go `http.NewRequest` 的 token 检查）。
        if let Err(e) = validate_http_method(&self.method) {
            return Some(ProbeNanosResult {
                alive: false,
                duration_nanos: 0,
                last_error_reason: format!("outbound '{outbound_tag}' probe failed: {e}"),
            });
        }
        let url = match parse_probe_url(&self.probe_url) {
            Ok(url) => url,
            Err(e) => {
                return Some(ProbeNanosResult {
                    alive: false,
                    duration_nanos: 0,
                    last_error_reason: format!("parse probe url: {e}"),
                });
            },
        };

        let addr = match url.host.parse::<std::net::IpAddr>() {
            Ok(ip) => xray_common::net::address::Address::from(ip),
            Err(_) => xray_common::net::address::Address::new_domain(url.host.clone()),
        };
        let dest = xray_common::net::destination::Destination::new(
            addr,
            xray_common::net::port::Port::from(url.port),
            xray_common::net::network::Network::TCP,
        );

        let dispatcher = self.dispatcher.clone();
        let tag = outbound_tag.to_string();
        let method = self.method.clone();
        let timeout = self.timeout;
        let drain_get_body = self.drain_get_body;
        let timeout_text = fmt_timeout(timeout);
        // probe 是同步契约，典型调用方是 spawn_blocking 探测轮（4j5m）。
        // GH #467：不再嵌套线程——经 [`drive_probe_future`] 在调用方所在的
        // blocking 上下文就地驱动 future（无 runtime 上下文的裸线程就地建
        // 临时 current-thread runtime）。
        let clock = Arc::clone(&self.clock);
        let tag_err = tag.clone();
        let fut = async move {
            // 713x6：探测起点取自注入时钟（经 from_std 桥入 tokio 预算面，语义不变）。
            let start = clock.now_instant();
            let deadline = tokio::time::Instant::from_std(start) + timeout;
            // dispatch_tagged 是同步入口（内部 spawn handler）：
            // tag 无效/no ohm 同步 Err，不落默认出站。
            let link = match dispatcher.dispatch_tagged(&dest, &tag) {
                Ok(l) => l,
                Err(e) => {
                    return ProbeNanosResult {
                        alive: false,
                        duration_nanos: 0,
                        last_error_reason: format!("outbound '{tag}' dispatch failed: {e}"),
                    };
                },
            };

            let mut conn = LinkConn::new(link);
            let io_res = if url.use_tls {
                let tls_res = tokio::time::timeout_at(
                    deadline,
                    xray_tls::utls::client(
                        conn,
                        &url.host,
                        xray_tls::utls::default_client_config(),
                    ),
                )
                .await
                .map_err(|_| format!("tls handshake timeout after {timeout_text}"))
                .and_then(|r| r.map_err(|e| format!("tls handshake failed: {e}")));
                match tls_res {
                    Ok(mut tls) => {
                        match http_probe_io(
                            &mut tls,
                            &method,
                            &url.target,
                            &url.authority,
                            deadline,
                        )
                        .await
                        {
                            Ok(head) => {
                                drain_after_get(&mut tls, &method, drain_get_body, &head, deadline)
                                    .await
                            },
                            Err(reason) => Err(reason),
                        }
                    },
                    Err(reason) => Err(reason),
                }
            } else {
                match http_probe_io(&mut conn, &method, &url.target, &url.authority, deadline).await
                {
                    Ok(head) => {
                        drain_after_get(&mut conn, &method, drain_get_body, &head, deadline).await
                    },
                    Err(reason) => Err(reason),
                }
            };
            match io_res {
                Ok(()) => ProbeNanosResult {
                    alive: true,
                    duration_nanos: duration_nanos_i64(start.elapsed()),
                    last_error_reason: String::new(),
                },
                Err(reason) => ProbeNanosResult {
                    alive: false,
                    duration_nanos: 0,
                    last_error_reason: format!("outbound '{tag}' probe failed: {reason}"),
                },
            }
        };
        let outcome = match cancel {
            Some(token) => drive_probe_future(async move {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => None,
                    result = fut => Some(result),
                }
            }),
            None => drive_probe_future(async move { Some(fut.await) }),
        };
        match outcome {
            Ok(Some(result)) => Some(result),
            Ok(None) => None,
            Err(e) => Some(ProbeNanosResult {
                alive: false,
                duration_nanos: 0,
                last_error_reason: format!("outbound '{tag_err}': {e}"),
            }),
        }
    }
}

/// 末跳 GET 排干（burst 口径 drain_get_body；#320）。共享小助手——两个
/// executor 的 TLS/TCP 分支同款。
async fn drain_after_get<S>(
    stream: &mut S,
    method: &str,
    drain_get_body: bool,
    head: &ProbeHead,
    deadline: tokio::time::Instant,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if drain_get_body && method.eq_ignore_ascii_case("GET") {
        let content_length = parse_content_length(&head.head_block);
        drain_response_body(stream, &head.body_prefix, content_length, deadline).await?;
    }
    Ok(())
}

impl ProbeExecutor for RealOutboundProbeExecutor {
    fn probe(&self, outbound_tag: &str) -> ProbeResult {
        let result = self.probe_nanos_result(outbound_tag);
        ProbeResult {
            alive: result.alive,
            delay: result.duration_nanos / 1_000_000,
            last_error_reason: result.last_error_reason,
        }
    }

    fn probe_nanos(&self, outbound_tag: &str) -> ProbeNanosResult {
        self.probe_nanos_result(outbound_tag)
    }

    fn probe_with_cancel(&self, outbound_tag: &str, cancel: &CancelToken) -> Option<ProbeResult> {
        let result = self.probe_nanos_result_with_cancel(outbound_tag, Some(cancel.clone()))?;
        Some(ProbeResult {
            alive: result.alive,
            delay: result.duration_nanos / 1_000_000,
            last_error_reason: result.last_error_reason,
        })
    }

    fn probe_nanos_with_cancel(
        &self,
        outbound_tag: &str,
        cancel: &CancelToken,
    ) -> Option<ProbeNanosResult> {
        self.probe_nanos_result_with_cancel(outbound_tag, Some(cancel.clone()))
    }
}

/// 探测 URL 的四段拆解（GH #305/#306）：拨号与 TLS SNI 用 `host` / `port`，
/// wire 面用 `authority`（Host 头）与 `target`（origin-form 请求目标）。
/// `Clone` 供重定向逐跳改写 target 复用（GH #337）。
#[derive(Clone)]
struct ProbeUrl {
    /// 拨号 / TLS SNI 用主机名：IPv6 字面量去方括号（`2001:db8::1`）。
    host: String,
    /// 显式端口；URL 未写端口时取 scheme 默认端口。
    port: u16,
    /// scheme 为 https。
    use_tls: bool,
    /// Host 头 = URL 里的 authority 原样（显式端口、IPv6 方括号保留；Go `req.Host = u.Host`）。
    authority: String,
    /// origin-form 请求目标 = path + `?query`，无 path 时为 `/`（Go `url.URL.RequestURI`）。
    target: String,
}

impl ProbeUrl {
    /// 拨号地址 `host:port`，IPv6 字面量加回方括号（Go `canonicalAddr`）。
    fn socket_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// 解析探测 URL（`http::Uri` 标准解析，对齐 Go `net/url` + `http.Request.write`）。
///
/// 只收 `http` / `https` 绝对 URL（scheme 大小写不敏感）。缺 scheme、其他 scheme、
/// userinfo 一律显式拒绝，不静默当 HTTP 拨 80（Go `http.Client` 同样拒：
/// `unsupported protocol scheme`）；userinfo 在 Go 侧会变成 Basic 认证头，探测面
/// 不支持，按 GH #306 明拒。fragment 不上 wire。
fn parse_probe_url(url: &str) -> Result<ProbeUrl, String> {
    let missing_scheme = || format!("missing scheme in probe url {url:?}: only http/https");
    let uri = match url.parse::<http::Uri>() {
        Ok(uri) => uri,
        // 无 scheme 的 `host/path` 会被 `http::Uri` 当成 path 解析后报 invalid format。
        Err(_) if !url.contains("://") => return Err(missing_scheme()),
        Err(e) => return Err(format!("invalid url {url:?}: {e}")),
    };
    let Some(scheme) = uri.scheme_str() else {
        return Err(missing_scheme());
    };
    let use_tls = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(format!("unsupported scheme {scheme:?} in probe url {url:?}: only http/https"));
    };
    let authority =
        uri.authority().ok_or_else(|| format!("missing authority in probe url {url:?}"))?.as_str();
    if authority.contains('@') {
        return Err(format!("userinfo is not supported in probe url {url:?}"));
    }
    // 显式端口自己解析：`http::Uri::port` 对越界 / 非数字端口静默回 None，
    // 会落回默认端口拨错目标。
    let port_str = match authority.strip_prefix('[') {
        Some(_) => authority.split_once(']').and_then(|(_, tail)| tail.strip_prefix(':')),
        None => authority.rsplit_once(':').map(|(_, port)| port),
    };
    let port = match port_str {
        Some(port) => port
            .parse::<u16>()
            .map_err(|e| format!("invalid port {port:?} in probe url {url:?}: {e}"))?,
        None if use_tls => 443,
        None => 80,
    };
    // `http::Uri::host` 对 IPv6 字面量保留方括号；拨号地址、SNI 与 IP 判定都要裸地址。
    let host = uri.host().unwrap_or_default();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if host.is_empty() {
        return Err(format!("empty host in probe url {url:?}"));
    }
    let mut target = uri.path().to_string();
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }
    Ok(ProbeUrl { host: host.to_string(), port, use_tls, authority: authority.to_string(), target })
}

#[cfg(test)]
mod head_parse_tests {
    //! #334 回归：完整响应头校验（状态行 + 头字段 + 终止 CRLFCRLF）与
    //! 各失败形态的区分。分片读由 [`MockStream`] 按预设分片逐次吐出。

    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::{MAX_HEAD_BYTES, drain_response_body, http_probe_io, parse_content_length};

    enum Part {
        Data(Vec<u8>),
        /// 永不完成的读（stall → deadline 场景）。
        Pending,
    }

    struct MockStream {
        parts: Vec<Part>,
        pos: usize,
        /// 客户端写入的请求字节（`poll_write` 累积，供请求头断言）。
        written: Vec<u8>,
    }

    impl AsyncRead for MockStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = &mut *self;
            loop {
                if this.pos >= this.parts.len() {
                    return Poll::Ready(Ok(())); // EOF
                }
                match &mut this.parts[this.pos] {
                    Part::Pending => {
                        // 保持 Pending 且不前进：否则 timeout 唤醒后的重试会落到 EOF。
                        return Poll::Pending;
                    },
                    Part::Data(buf) => {
                        if buf.is_empty() {
                            this.pos += 1;
                            continue;
                        }
                        let n = buf.len().min(out.remaining());
                        out.put_slice(&buf[..n]);
                        buf.drain(..n);
                        return Poll::Ready(Ok(()));
                    },
                }
            }
        }
    }

    impl AsyncWrite for MockStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn probe(parts: Vec<Part>, _check_status: bool) -> Result<(), String> {
        // `_check_status` 是旧签名遗留：GH #319 状态码检查已移除——401/403/
        // 404/429/500 与 200 同为「收到合法响应」，参数仅保留调用面兼容。
        probe_within(parts, std::time::Duration::from_secs(5)).await
    }

    async fn probe_within(parts: Vec<Part>, budget: std::time::Duration) -> Result<(), String> {
        // 既有头解析用例默认 GET + burst 排干口径（空 body 时无副作用）。
        probe_mode(parts, "GET", false, true, budget).await
    }

    async fn probe_mode(
        parts: Vec<Part>,
        method: &str,
        _check_status: bool,
        drain: bool,
        budget: std::time::Duration,
    ) -> Result<(), String> {
        use skeleton::clock::Clock as _;

        let mut stream = MockStream { parts, pos: 0, written: Vec::new() };
        // 时钟唯一源 = skeleton::clock（clippy 719 约束），同生产站点。
        let deadline =
            tokio::time::Instant::from_std(skeleton::clock::SystemClock.now_instant()) + budget;
        // drain 在末跳做（http_probe_io 只交回头解析结果；#320）。
        let head = http_probe_io(&mut stream, method, "/", "example.com", deadline).await?;
        if drain && method.eq_ignore_ascii_case("GET") {
            let content_length = parse_content_length(&head.head_block);
            drain_response_body(&mut stream, &head.body_prefix, content_length, deadline).await?;
        }
        Ok(())
    }

    fn data(bytes: &[u8]) -> Part {
        Part::Data(bytes.to_vec())
    }

    /// 发一次探测，取回客户端写出的请求字节（响应侧直接 EOF，不看探测结果）。
    async fn request_bytes(method: &str) -> String {
        use skeleton::clock::Clock as _;

        let mut stream = MockStream { parts: Vec::new(), pos: 0, written: Vec::new() };
        let deadline = tokio::time::Instant::from_std(skeleton::clock::SystemClock.now_instant())
            + std::time::Duration::from_secs(5);
        let _ = http_probe_io(&mut stream, method, "/", "example.com", deadline).await;
        String::from_utf8(stream.written).expect("请求头全为 ASCII")
    }

    /// GH #335：探测请求头 = Go `TryDefaultHeadersWith(header, "nav")` 的浏览器
    /// 导航头全套（名与值逐项对齐），且 `Host` / `Connection` 不重复。
    ///
    /// Go plain observatory（`observer.go:182`）与 burst healthping
    /// （`burst/ping.go:65`）对**任意配置 method** 都套同一 nav profile，故逐个 method 断言。
    #[tokio::test]
    async fn request_carries_go_navigation_headers() {
        for method in ["GET", "HEAD", "POST"] {
            let request = request_bytes(method).await;
            let head = request
                .strip_suffix("\r\n\r\n")
                .unwrap_or_else(|| panic!("{method}: 请求必须以空行结束: {request:?}"));
            let mut lines = head.split("\r\n");
            assert_eq!(lines.next().unwrap(), format!("{method} / HTTP/1.1"), "{method}: 请求行");
            let headers: Vec<&str> = lines.collect();
            let names: Vec<&str> = headers.iter().map(|l| l.split(':').next().unwrap()).collect();
            assert_eq!(
                names,
                [
                    "Host",
                    "User-Agent",
                    "Accept",
                    "Accept-Language",
                    "Cache-Control",
                    "Connection",
                    "DNT",
                    "Priority",
                    "Sec-CH-UA",
                    "Sec-CH-UA-Mobile",
                    "Sec-CH-UA-Platform",
                    "Sec-Fetch-Dest",
                    "Sec-Fetch-Mode",
                    "Sec-Fetch-Site",
                    "Sec-Fetch-User",
                    "Upgrade-Insecure-Requests",
                ],
                "{method}: 头名集合/顺序必须与 Go nav profile 一致（且无重复）"
            );
            let value = |name: &str| {
                headers
                    .iter()
                    .find_map(|l| l.strip_prefix(&format!("{name}: ")))
                    .map(str::to_string)
                    .unwrap_or_else(|| panic!("{method}: 缺头 {name}\n{request}"))
            };
            assert_eq!(value("Host"), "example.com");
            assert_eq!(value("Connection"), "close");
            assert_eq!(value("Accept-Language"), "en-US,en;q=0.9");
            assert_eq!(value("Cache-Control"), "max-age=0");
            assert_eq!(value("DNT"), "1");
            assert_eq!(value("Priority"), "u=0, i");
            assert_eq!(value("Sec-CH-UA-Mobile"), "?0");
            assert_eq!(value("Sec-CH-UA-Platform"), "\"Windows\"");
            assert_eq!(value("Sec-Fetch-Dest"), "document");
            assert_eq!(value("Sec-Fetch-Mode"), "navigate");
            assert_eq!(value("Sec-Fetch-Site"), "none");
            assert_eq!(value("Sec-Fetch-User"), "?1");
            assert_eq!(value("Upgrade-Insecure-Requests"), "1");
            assert_eq!(
                value("Accept"),
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
            );
            assert_eq!(value("User-Agent"), xray_common::browser::build_user_agent("chrome"));
            assert_eq!(value("Sec-CH-UA"), xray_common::browser::chrome_sec_ch_ua());
        }
    }

    #[tokio::test]
    async fn eof_before_any_response_is_failure() {
        let err = probe(Vec::new(), false).await.unwrap_err();
        assert!(err.contains("before response"), "got: {err}");
    }

    #[tokio::test]
    async fn eof_in_status_line_is_failure() {
        let err = probe(vec![data(b"HTTP/1.1 200")], false).await.unwrap_err();
        assert!(err.contains("status line"), "got: {err}");
    }

    #[tokio::test]
    async fn status_line_then_eof_is_failure() {
        let err = probe(vec![data(b"HTTP/1.1 200 OK\r\n")], false).await.unwrap_err();
        assert!(err.contains("headers"), "got: {err}");
    }

    #[tokio::test]
    async fn stall_before_terminator_hits_deadline() {
        let parts = vec![data(b"HTTP/1.1 200 OK\r\nX-A: b\r\n"), Part::Pending];
        let err = probe_within(parts, std::time::Duration::from_millis(50)).await.unwrap_err();
        assert!(err.contains("timeout"), "got: {err}");
    }

    #[tokio::test]
    async fn header_block_fragmented_at_every_byte_boundary_succeeds() {
        let response = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n";
        for n in 1..=response.len() {
            let parts = response.chunks(n).map(data).collect();
            probe(parts, false)
                .await
                .unwrap_or_else(|e| panic!("fragment size {n} must succeed: {e}"));
        }
    }

    #[tokio::test]
    async fn invalid_header_name_is_failure() {
        let err =
            probe(vec![data(b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n")], false).await.unwrap_err();
        assert!(err.contains("header name"), "got: {err}");
    }

    #[tokio::test]
    async fn invalid_header_value_is_failure() {
        let err =
            probe(vec![data(b"HTTP/1.1 200 OK\r\nX: a\x01b\r\n\r\n")], false).await.unwrap_err();
        assert!(err.contains("header value"), "got: {err}");
    }

    #[tokio::test]
    async fn bare_lf_is_failure() {
        let err = probe(vec![data(b"HTTP/1.1 200 OK\nX: y\n\n")], false).await.unwrap_err();
        assert!(err.contains("bare LF"), "got: {err}");
    }

    #[tokio::test]
    async fn oversized_header_block_is_bounded_failure() {
        let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
        while head.len() <= MAX_HEAD_BYTES + 2048 {
            head.extend_from_slice(b"X-Pad: 0123456789abcdef\r\n");
        }
        let err = probe(vec![Part::Data(head)], false).await.unwrap_err();
        assert!(err.contains("exceeds"), "got: {err}");
    }

    /// GH #319：状态码检查已移除——Go MeasureDelay / observer.go 都不查状态码，
    /// 404 与 200 同为「收到合法完整响应头」= 存活；状态码上浮供重定向裁决。
    #[tokio::test]
    async fn complete_4xx_is_alive_status_check_removed() {
        use skeleton::clock::Clock as _;

        let response = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
        probe(vec![Part::Data(response.clone())], false)
            .await
            .expect("404 is a valid complete response → alive (GH #319)");
        let mut stream =
            MockStream { parts: vec![Part::Data(response)], pos: 0, written: Vec::new() };
        let deadline = tokio::time::Instant::from_std(skeleton::clock::SystemClock.now_instant())
            + std::time::Duration::from_secs(5);
        let head =
            http_probe_io(&mut stream, "GET", "/", "example.com", deadline).await.expect("404 ok");
        assert_eq!(head.status_code, 404);
    }

    #[tokio::test]
    async fn status_line_matches_go_net_http() {
        // 对照 Go http.ReadResponse（见 PR 证据）：3 位数字码不查 100-999 范围，
        // HTTP 版本接受任意单数字 major.minor。
        probe(vec![data(b"HTTP/1.1 999 X\r\n\r\n")], false).await.expect("Go 接受 3 位码 999");
        probe(vec![data(b"HTTP/1.1 099 X\r\n\r\n")], false).await.expect("Go 接受 3 位码 099");
        probe(vec![data(b"HTTP/9.9 200 OK\r\n\r\n")], false).await.expect("Go 接受 HTTP/X.Y");
        let err = probe(vec![data(b"HTTP/1.1 99 X\r\n\r\n")], false).await.unwrap_err();
        assert!(err.contains("status code"), "got: {err}");
    }

    #[tokio::test]
    async fn status_line_without_reason_phrase_succeeds() {
        probe(vec![data(b"HTTP/1.1 204\r\n\r\n")], false).await.expect("reason phrase 可省");
    }

    #[tokio::test]
    async fn body_bytes_after_head_are_ignored() {
        probe(vec![data(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")], false)
            .await
            .expect("body 不影响头校验");
    }

    // ---- #320：burst healthping GET 排干响应体 ----

    #[tokio::test]
    async fn get_drain_reads_body_across_reads() {
        let parts = vec![
            data(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"),
            data(b"01234"),
            data(b"56789"),
        ];
        probe_mode(parts, "GET", false, true, std::time::Duration::from_secs(5))
            .await
            .expect("完整 body 跨读排干成功");
    }

    #[tokio::test]
    async fn get_drain_stalls_mid_body_times_out() {
        let parts = vec![
            data(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"),
            data(b"01234"),
            Part::Pending,
        ];
        let err = probe_mode(parts, "GET", false, true, std::time::Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(err.contains("timeout"), "got: {err}");
    }

    #[tokio::test]
    async fn get_drain_eof_mid_content_length_is_error() {
        let parts = vec![data(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"), data(b"abc")];
        let err = probe_mode(parts, "GET", false, true, std::time::Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(err.contains("before body complete"), "got: {err}");
    }

    #[tokio::test]
    async fn content_length_bound_does_not_wait_for_eof() {
        // body 已随头一起读入且满足 Content-Length；服务端不关连接也不应挂到 deadline。
        let parts = vec![data(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"), Part::Pending];
        probe_mode(parts, "GET", false, true, std::time::Duration::from_millis(50))
            .await
            .expect("Content-Length 满足即返回，不等 EOF");
    }

    #[tokio::test]
    async fn connection_close_body_drains_to_eof() {
        let parts = vec![data(b"HTTP/1.1 200 OK\r\n\r\n"), data(b"chunk-one"), data(b"chunk-two")];
        probe_mode(parts, "GET", false, true, std::time::Duration::from_secs(5))
            .await
            .expect("无 Content-Length 时读到 EOF 完成");
    }

    #[tokio::test]
    async fn non_get_does_not_wait_for_body() {
        // HEAD 即使 drain=true 也不排干（Go 只对 GET io.Copy）。
        let parts =
            vec![data(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n01234"), Part::Pending];
        probe_mode(parts, "HEAD", false, true, std::time::Duration::from_millis(50))
            .await
            .expect("非 GET 不等待 body");
    }

    #[tokio::test]
    async fn plain_no_drain_returns_with_pending_body() {
        // plain observatory（drain=false）收到完整头即完成，不等 body。
        let parts =
            vec![data(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n01234"), Part::Pending];
        probe_mode(parts, "GET", false, false, std::time::Duration::from_millis(50))
            .await
            .expect("plain 不排干 body");
    }
}

#[cfg(test)]
mod link_conn_tests {
    use xray_buf::pipe;
    use xray_transport::link::Link;

    use super::LinkConn;

    /// LinkConn 状态机核心契约：写经 writer 槽位透传，读经 reader 槽位透传，
    /// EOF（pipe 写端关闭）读出 0 字节。
    #[tokio::test]
    async fn link_conn_roundtrip_and_eof() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // (客户端读写端, 服务端读写端)——客户端侧的 reader/writer 交给 LinkConn。
        let (c_r, s_w) = pipe::new();
        let (s_r, c_w) = pipe::new();
        let link = Link::new(Box::new(c_r), Box::new(c_w));
        let mut conn = LinkConn::new(link);

        // 服务端：读请求 → 回响应 → 显式 shutdown 写端。
        // pipe 写端 drop 不触发 close（buf pipe 无 Drop impl）——不 shutdown
        // 读端永远 Pending。
        xray_common::testing::spawn("link-conn-echo-server", async move {
            use xray_buf::io::Writer as _;
            let mut w = s_w;
            let mut r = s_r;
            let _ = r.read_multi_buffer().await;
            let mut mb = xray_buf::multi::MultiBuffer::new();
            mb.merge_bytes(b"HTTP/1.1 204 No Content\r\n\r\n");
            let _ = w.write_multi_buffer(mb).await;
            w.shutdown(); // BufWriter::shutdown → pipe Writer::close → 读端 EOF
        });

        conn.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        assert!(buf.starts_with(b"HTTP/1.1 204"), "got: {:?}", buf);
    }

    /// #332：pending 字节多于调用方容量时必须先吐前缀再留后缀；各读容量
    /// （1、2、N-1、N）下最终字节序列与原始一致，EOF 只在全部吐完后出现。
    #[tokio::test]
    async fn pending_bytes_preserve_order_for_every_read_capacity() {
        use tokio::io::AsyncReadExt;

        let payload: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        for cap in [1usize, 2, payload.len() - 1, payload.len()] {
            let (c_r, s_w) = pipe::new();
            let (s_r, c_w) = pipe::new();
            let mut conn = LinkConn::new(Link::new(Box::new(c_r), Box::new(c_w)));
            let server_payload = payload.clone();
            let server = xray_common::testing::spawn("link-conn-order-server", async move {
                use xray_buf::io::Writer as _;
                drop(s_r);
                let mut w = s_w;
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.merge_bytes(&server_payload);
                let _ = w.write_multi_buffer(mb).await;
                w.shutdown(); // pipe Writer::close → 读端 EOF
            });

            let mut got = Vec::with_capacity(payload.len());
            let mut buf = vec![0u8; cap];
            loop {
                let n = conn.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(got, payload, "read capacity {cap} reordered pending bytes");
            server.await.unwrap();
        }
    }
}

#[cfg(test)]
mod probe_url_tests {
    //! GH #305/#306/#465：探测 URL 四段拆解 + method 校验。期望值对照 Go
    //! `net/http` 直连客户端实拍（`net.Pipe` 截获明文，Xray-core@676eaf66
    //! `observer.go::probe` 同形态 Transport）。

    use super::*;

    const GSTATIC: &str = "https://connectivitycheck.gstatic.com/generate_204";
    const GSTATIC_HOST: &str = "connectivitycheck.gstatic.com";

    /// 拨号面：host（IPv6 去方括号）/ port（显式或 scheme 默认）/ use_tls。
    #[test]
    fn probe_url_dial_parts_match_go() {
        let cases = [
            (GSTATIC, GSTATIC_HOST, 443, true),
            ("http://www.google.com", "www.google.com", 80, false),
            ("https://[2001:db8::1]:8443/health", "2001:db8::1", 8443, true),
            ("https://[2001:db8::1]/health", "2001:db8::1", 443, true),
            ("https://h?x=1", "h", 443, true),
            ("http://probe.example:8081/health", "probe.example", 8081, false),
            ("https://h:443/", "h", 443, true),
            ("HTTPS://Host.example/Path", "Host.example", 443, true),
        ];
        for (url, host, port, use_tls) in cases {
            let parsed = parse_probe_url(url).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(parsed.host, host, "{url}: host");
            assert_eq!(parsed.port, port, "{url}: port");
            assert_eq!(parsed.use_tls, use_tls, "{url}: use_tls");
        }
        // 拨号地址的 IPv6 字面量带方括号（Go canonicalAddr 实拍 `[2001:db8::1]:8443`）。
        assert_eq!(
            parse_probe_url("https://[2001:db8::1]:8443/health").unwrap().socket_addr(),
            "[2001:db8::1]:8443"
        );
        assert_eq!(
            parse_probe_url("http://probe.example:8081/health").unwrap().socket_addr(),
            "probe.example:8081"
        );
    }

    /// wire 面：Host 头 = authority 原样（显式端口、IPv6 方括号保留）；请求行 =
    /// origin-form 的 path + query（无 path → `/`，fragment 不上 wire，百分号编码不动）。
    #[test]
    fn probe_url_wire_parts_match_go() {
        let cases = [
            (GSTATIC, GSTATIC_HOST, "/generate_204"),
            ("http://www.google.com", "www.google.com", "/"),
            ("https://[2001:db8::1]:8443/health", "[2001:db8::1]:8443", "/health"),
            ("https://[2001:db8::1]/health", "[2001:db8::1]", "/health"),
            ("https://host/path?x=1", "host", "/path?x=1"),
            ("https://h?x=1", "h", "/?x=1"),
            ("http://probe.example:8081/health", "probe.example:8081", "/health"),
            ("https://h:443/", "h:443", "/"),
            ("HTTPS://Host.example/Path", "Host.example", "/Path"),
            ("https://h/p%20q?a=b%2Fc", "h", "/p%20q?a=b%2Fc"),
            ("https://h/p?a=1&b=2#frag", "h", "/p?a=1&b=2"),
            ("https://h/trailing/", "h", "/trailing/"),
        ];
        for (url, authority, target) in cases {
            let parsed = parse_probe_url(url).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(parsed.authority, authority, "{url}: authority (Host 头)");
            assert_eq!(parsed.target, target, "{url}: target (请求行)");
        }
    }

    /// 真实配置值的 wire 请求头前两行（plain / burst 默认探测 URL + IPv6 字面量）。
    /// Go 实拍：`GET /generate_204 HTTP/1.1` + `Host: connectivitycheck.gstatic.com`；
    /// `GET /health HTTP/1.1` + `Host: [2001:db8::1]:8443`。
    #[test]
    fn default_probe_urls_emit_go_origin_form_request_line() {
        let cases = [
            (crate::config::DEFAULT_PROBE_URL, "www.google.com", "/generate_204"),
            (crate::burst::healthping_settings::DEFAULT_DESTINATION, GSTATIC_HOST, "/generate_204"),
            ("https://[2001:db8::1]:8443/health", "[2001:db8::1]:8443", "/health"),
        ];
        for (url, authority, target) in cases {
            let parsed = parse_probe_url(url).unwrap();
            let request = probe_request_bytes("GET", &parsed.target, &parsed.authority);
            let head = format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\n");
            assert!(request.starts_with(&head), "{url}\n{request}");
        }
    }

    /// Go `http.Client` 同样不拨号的形态：缺 scheme、非 http(s) scheme、userinfo、
    /// 控制字节、非法端口、非法 IPv6 方括号、空 host。空白：Go 对前导空白报 parse
    /// error、尾部空白转义成 `%20` 照发；本仓两者都明拒（配置里出现空白即配置错误）。
    #[test]
    fn probe_url_rejects_unsupported_forms() {
        let cases = [
            ("www.google.com/generate_204", "missing scheme"),
            ("//h/p", "missing scheme"),
            ("ftp://h/p", "unsupported scheme"),
            ("https://u:p@h/p", "userinfo"),
            (" https://h/", "invalid url"),
            ("https://h/ ", "invalid url"),
            ("https://h/p\u{1}", "invalid url"),
            ("https://h:99999/", "invalid port"),
            ("https://h:abc/", "invalid port"),
            ("https://h:/", "invalid port"),
            ("https://2001:db8::1/", "invalid url"),
            ("https://[2001:db8::1/p", "invalid url"),
            ("https:///p", "invalid url"),
            ("https://", "invalid url"),
            // 空串同样落在缺 scheme（executor 在解析前已用 `probe url is empty` 短路）。
            ("", "missing scheme"),
        ];
        for (url, needle) in cases {
            let err =
                parse_probe_url(url).err().unwrap_or_else(|| panic!("{url:?} must be rejected"));
            assert!(err.contains(needle), "{url:?}: {err}");
        }
    }

    /// GH #465：method 必须非空且全 tchar（Go `http.NewRequest` 的 `validMethod`）。
    #[test]
    fn http_method_must_be_a_non_empty_token() {
        for method in ["GET", "HEAD", "POST", "M-SEARCH", "custom.method~v2"] {
            assert!(validate_http_method(method).is_ok(), "{method:?} must be accepted");
        }
        for method in ["", "GET POST", "GET\r\nX: y", "GET\n", "G\0ET", "GET:", "GÉT"] {
            assert!(
                matches!(validate_http_method(method), Err(ObservatoryError::InvalidHttpMethod(_))),
                "{method:?} must be rejected"
            );
        }
    }

    /// 原因串会进日志与观测 API：非法 method 转义后入账，不带裸 CR/LF。
    #[test]
    fn invalid_http_method_reason_has_no_raw_control_bytes() {
        let reason = validate_http_method("GET\r\nX: y").unwrap_err().to_string();
        assert_eq!(reason, "invalid http method: \"GET\\r\\nX: y\"");
    }
}
