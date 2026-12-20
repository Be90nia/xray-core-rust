//! xray-app-metrics 主 handler + IO 边界注入 trait。
//!
//! 对应 Go `app/metrics/metrics.go`：`MetricsHandler` 在 `Start` 时
//!   1. 若配置了 `listen`，直接 listen TCP + http.Serve(DefaultServeMux)
//!   2. 创建 `OutboundListener`，再 http.Serve(listener)
//!   3. 通过 `outbound.Manager` 移除/注册 `Outbound` 作为 dialer
//!
//! HTTP server + expvar + outbound.Manager 在 Rust 端由上层注入 trait 实现，
//! 本 crate 只保留纯业务：counter name 解析、stats 快照结构、observation 快照结构、
//! 启动编排顺序。

use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::ToSocketAddrs,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use parking_lot::Mutex;
use skeleton::clock::{Clock, SystemClock};
use skeleton_infra::fx::{
    AdmissionError, CancelSource, CancelToken, FxScope, Spawned, cancel_pair,
};

use crate::{
    config::MetricsConfig,
    debug::ServiceUptime,
    error::{MetricsError, at_error, at_warning},
    outbound::{Outbound, OutboundListener},
};

/// bd 4l6c6：自持裸 `FxScope` 后台 spawn 拒发计数（closed / capacity / no_runtime）。
static SPAWN_REJECTED_CLOSED: AtomicU64 = AtomicU64::new(0);
static SPAWN_REJECTED_CAPACITY: AtomicU64 = AtomicU64::new(0);
static SPAWN_REJECTED_NO_RUNTIME: AtomicU64 = AtomicU64::new(0);

/// 后台 spawn 拒发累计：`(closed, capacity, no_runtime)`（观测面，bd 4l6c6）。
#[must_use]
pub fn spawn_rejection_counts() -> (u64, u64, u64) {
    (
        SPAWN_REJECTED_CLOSED.load(Ordering::Relaxed),
        SPAWN_REJECTED_CAPACITY.load(Ordering::Relaxed),
        SPAWN_REJECTED_NO_RUNTIME.load(Ordering::Relaxed),
    )
}

fn record_spawn_rejected(label: &str, err: AdmissionError) {
    match err {
        AdmissionError::Closed => {
            let n = SPAWN_REJECTED_CLOSED.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::debug!(
                target: "xray_app_metrics",
                label,
                "background spawn rejected (gate closed; expected shutdown) (rejected {n})"
            );
        },
        AdmissionError::PendingFull | AdmissionError::TrackedFull => {
            let n = SPAWN_REJECTED_CAPACITY.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::warn!(
                target: "xray_app_metrics",
                label,
                error = %err,
                "background spawn admission rejected (capacity) (rejected_capacity {n})"
            );
        },
        AdmissionError::NoRuntime => {
            let n = SPAWN_REJECTED_NO_RUNTIME.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::error!(
                target: "xray_app_metrics",
                label,
                error = %err,
                "background spawn rejected (no runtime context) (rejected_no_runtime {n})"
            );
        },
    }
}

fn spawn_background<T>(
    fx: &FxScope,
    label: &str,
    fut: impl Future<Output = T> + Send + 'static,
) -> Result<Spawned<T>, AdmissionError>
where
    T: Send + 'static,
{
    match fx.try_spawn_tracked(fut) {
        Ok(spawned) => Ok(spawned),
        Err(err) => {
            record_spawn_rejected(label, err);
            Err(err)
        },
    }
}

/// 流量上下行计数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrafficCount {
    pub uplink: i64,
    pub downlink: i64,
}

/// Stats 快照：按 inbound/outbound/user 三类聚合的流量计数。
///
/// GH #387：`other` 保的自定义命名空间（Go `MetricsHandler.stats` 对任意
/// typeName 都建 map 发布，type→tag→direction→value；扩展/插件在共享
/// Stats Manager 注册的自有命名空间不再被静默丢弃）。`BTreeMap` 让导出
/// 面输出键序确定。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub inbound: HashMap<String, TrafficCount>,
    pub outbound: HashMap<String, TrafficCount>,
    pub user: HashMap<String, TrafficCount>,
    /// 自定义命名空间：typeName → tag → direction → 计数（GH #387）。
    pub other: BTreeMap<String, HashMap<String, HashMap<String, i64>>>,
}

/// HealthPing 统计快照（对应 proto `HealthPingMeasurementResult`）。
///
/// 计数为样本条数；`deviation`/`average`/`max`/`min` 单位纳秒（Go `time.Duration`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservationHealthPing {
    pub all: i64,
    pub fail: i64,
    pub deviation: i64,
    pub average: i64,
    pub max: i64,
    pub min: i64,
}

/// Observation 单条记录（typed，对应 Go `observatory.OutboundStatus`）。
///
/// 观测面值均为数值/布尔类型：Prometheus 样本值只从这些字段格式化，
/// 错误文本只作为 info 指标 label 出现，不可能进入样本值。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservationEntry {
    pub outbound_tag: String,
    pub alive: bool,
    /// 最近探测延迟（毫秒；失败时为占位值）。
    pub delay: i64,
    pub last_error_reason: String,
    /// 最近成功探测时刻（Unix 秒）。
    pub last_seen_time: i64,
    /// 最近探测尝试时刻（Unix 秒）。
    pub last_try_time: i64,
    pub health_ping: Option<ObservationHealthPing>,
}

/// Observation 快照。
#[derive(Debug, Clone, Default)]
pub struct ObservationSnapshot {
    pub entries: Vec<ObservationEntry>,
}

/// Counter name 解析。
///
/// 对应 Go `strings.Split(name, ">>>")`，提取 `type/tag_or_user/direction`。
/// Go `MetricsHandler.stats` 的口径（GH #387）：**少于 4 段跳过**；type 取
/// `parts[0]`（任意命名空间合法——扩展/插件计数不再被拒）、tag 取 `parts[1]`、
/// direction 取 `parts[3]`。返回值第 1 项是借用的 type 串。
pub fn parse_counter_name(name: &str) -> Option<(&str, &str, &str)> {
    let parts: Vec<&str> = name.split(">>>").collect();
    if parts.len() < 4 {
        return None;
    }
    Some((parts[0], parts[1], parts[3]))
}

/// 把一组 (counter name, value) 聚合为 StatsSnapshot。
///
/// 跳过格式错误的 counter name（与 Go 版差异：Go 版会 panic，此处更稳健）。
pub fn aggregate_counters<'a, I>(entries: I) -> StatsSnapshot
where
    I: IntoIterator<Item = (&'a str, i64)>,
{
    let mut out = StatsSnapshot::default();
    for (name, value) in entries {
        let Some((type_name, tag, direction)) = parse_counter_name(name) else {
            continue;
        };
        // GH #387：标准三类之外的任意命名空间进 `other`（type→tag→direction）。
        if type_name == "inbound" || type_name == "outbound" || type_name == "user" {
            let bucket = match type_name {
                "inbound" => &mut out.inbound,
                "outbound" => &mut out.outbound,
                _ => &mut out.user,
            };
            let entry = bucket.entry(tag.to_string()).or_default();
            match direction {
                "uplink" => entry.uplink += value,
                "downlink" => entry.downlink += value,
                _ => {},
            }
        } else {
            let tag_map = out.other.entry(type_name.to_string()).or_default();
            *tag_map
                .entry(tag.to_string())
                .or_default()
                .entry(direction.to_string())
                .or_default() += value;
        }
    }
    out
}

/// Stats 采集 trait：上层实现，调用方应返回当前快照。
pub trait StatsCollector: Send + Sync {
    fn collect(&self) -> StatsSnapshot;
}

/// Observation 采集 trait：上层实现，无 observatory 时返回 None。
pub trait ObservationCollector: Send + Sync {
    fn collect(&self) -> Option<ObservationSnapshot>;
}

/// Metrics HTTP server 注入 trait。
///
/// 对应 Go 版的 `expvar.Publish("stats", ...)` + `expvar.Publish("observatory", ...)`
/// + `http.Serve(listener, http.DefaultServeMux)`。
///
/// Rust 翻译把 HTTP server 实例与 expvar handler 注册的具体机制留给上层实现
/// （hyper/axum/tonic 等）。
pub trait MetricsHttpServer: Send + Sync {
    /// 直接 listen TCP + http.Serve（对应 Go 版 `p.listen != ""` 分支）。
    fn start_http_listen(
        &self,
        listen: &str,
        stats: Arc<dyn StatsCollector>,
        obs: Option<Arc<dyn ObservationCollector>>,
    ) -> Result<(), MetricsError>;

    /// 回滚 [`Self::start_http_listen`] 已获取的资源（GH #375 启动事务）：
    /// 停 accept loop、释放端口。默认 no-op（测试替身可记录调用）。
    fn stop_http_listen(&self) {}

    /// 通过 Outbound 路由 HTTP（对应 Go 版 `http.Serve(listener, ...)` 分支）。
    /// 实现应从 outbound.listener() 接受连接并处理。
    fn serve_outbound(
        &self,
        outbound: Arc<Outbound>,
        stats: Arc<dyn StatsCollector>,
        obs: Option<Arc<dyn ObservationCollector>>,
    ) -> Result<(), MetricsError>;
}

/// Outbound manager 注入 trait：对应 Go `outbound.Manager.AddHandler/RemoveHandler`。
pub trait OutboundRegistrar: Send + Sync {
    fn remove(&self, tag: &str) -> Result<(), MetricsError>;
    fn add(&self, outbound: Arc<Outbound>) -> Result<(), MetricsError>;
}

/// Noop 实现：测试用，所有方法都返回 Ok。
pub struct NoopHttpServer;
impl MetricsHttpServer for NoopHttpServer {
    fn start_http_listen(
        &self,
        _listen: &str,
        _stats: Arc<dyn StatsCollector>,
        _obs: Option<Arc<dyn ObservationCollector>>,
    ) -> Result<(), MetricsError> {
        Ok(())
    }

    fn serve_outbound(
        &self,
        _outbound: Arc<Outbound>,
        _stats: Arc<dyn StatsCollector>,
        _obs: Option<Arc<dyn ObservationCollector>>,
    ) -> Result<(), MetricsError> {
        Ok(())
    }
}

/// Noop 实现：测试用，记录最后一次 add/remove 的 tag。
pub struct RecordingOutboundRegistrar {
    last_remove: Mutex<Option<String>>,
    last_add: Mutex<Option<String>>,
}

impl RecordingOutboundRegistrar {
    pub fn new() -> Self {
        Self { last_remove: Mutex::new(None), last_add: Mutex::new(None) }
    }

    pub fn last_removed_tag(&self) -> Option<String> {
        self.last_remove.lock().clone()
    }

    pub fn last_added_tag(&self) -> Option<String> {
        self.last_add.lock().clone()
    }
}

impl Default for RecordingOutboundRegistrar {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundRegistrar for RecordingOutboundRegistrar {
    fn remove(&self, tag: &str) -> Result<(), MetricsError> {
        *self.last_remove.lock() = Some(tag.to_string());
        Ok(())
    }

    fn add(&self, outbound: Arc<Outbound>) -> Result<(), MetricsError> {
        *self.last_add.lock() = Some(outbound.tag().to_string());
        Ok(())
    }
}

/// 生产实现：dispatcher `SimpleOhm` 后端（对应 Go `ohm.RemoveHandler` +
/// `ohm.AddHandler`，metrics.go:82-94）。
///
/// `add` 把 [`Outbound`] 包成 [`crate::outbound::MetricsDispatchHandler`] 注册进出站表——路由规则
/// `outboundTag` 命中该 tag 的连接即被灌进 metrics HTTP server（Go
/// outbound.go:66-84 Dispatch 语义）。`remove` 按 tag 注销（不存在 = no-op，
/// 对齐 Go `RemoveHandler` 的容忍语义）。
pub struct SimpleOhmOutboundRegistrar(pub Arc<xray_app_dispatcher::default::SimpleOhm>);

impl OutboundRegistrar for SimpleOhmOutboundRegistrar {
    fn remove(&self, tag: &str) -> Result<(), MetricsError> {
        self.0.remove(tag);
        Ok(())
    }

    fn add(&self, outbound: Arc<Outbound>) -> Result<(), MetricsError> {
        let tag = outbound.tag().to_string();
        self.0.add(&tag, Arc::new(crate::outbound::MetricsDispatchHandler::new(outbound)));
        Ok(())
    }
}

/// MetricsHandler：metrics crate 的主入口。
///
/// 不持有 stats/observability/http 实例的引用，而是把这些依赖作为 trait 参数
/// 在 `start()` 时注入，避免生命周期与循环依赖问题。
pub struct MetricsHandler {
    config: MetricsConfig,
    outbound: Mutex<Option<Arc<Outbound>>>,
}

impl MetricsHandler {
    pub fn new(config: MetricsConfig) -> Self {
        Self { config, outbound: Mutex::new(None) }
    }

    pub fn config(&self) -> &MetricsConfig {
        &self.config
    }

    /// 已注册的 outbound（如果 start 已成功）。
    pub fn registered_outbound(&self) -> Option<Arc<Outbound>> {
        self.outbound.lock().clone()
    }

    /// 启动 metrics：编排 Go 版 Start 的 4 个步骤。
    ///
    /// 1. 若 listen 非空：调 `http_server.start_http_listen`
    /// 2. 创建 OutboundListener + Outbound（Arc 共享）
    /// 3. 调 `http_server.serve_outbound`
    /// 4. 调 `registrar.remove(tag)`（容忍失败）
    /// 5. 调 `registrar.add(outbound)`
    pub fn start(
        &self,
        http_server: &dyn MetricsHttpServer,
        stats: Arc<dyn StatsCollector>,
        obs: Option<Arc<dyn ObservationCollector>>,
        outbound_registrar: &dyn OutboundRegistrar,
    ) -> Result<(), MetricsError> {
        // GH #375 启动事务：逐段获取资源，任一段失败按逆序回滚已获取段——
        // 不留半启动的 listener / outbound task，后续 start 可重试。
        let mut direct_listening = false;
        if !self.config.listen.is_empty() {
            http_server.start_http_listen(&self.config.listen, stats.clone(), obs.clone())?;
            direct_listening = true;
        }

        let listener = OutboundListener::new();
        let outbound = Arc::new(Outbound::new(self.config.tag.clone(), listener));
        outbound.start();

        let serve = http_server.serve_outbound(outbound.clone(), stats, obs);
        if let Err(e) = serve {
            outbound.close();
            if direct_listening {
                http_server.stop_http_listen();
            }
            at_error(&e);
            return Err(e);
        }

        // 容忍 remove 失败（tag 可能本来就不存在，与 Go 版 `errors.LogInfo` 一致）
        if let Err(e) = outbound_registrar.remove(&self.config.tag) {
            at_warning(&MetricsError::ListenInvalid(format!(
                "failed to remove existing handler '{}': {e}",
                self.config.tag
            )));
        }

        if let Err(e) = outbound_registrar.add(outbound.clone()) {
            outbound.close();
            if direct_listening {
                http_server.stop_http_listen();
            }
            at_error(&e);
            return Err(e);
        }

        *self.outbound.lock() = Some(outbound);
        Ok(())
    }

    /// Close：与 Go 版一致，no-op（资源由注入的 http_server/registrar 自行管理）。
    pub fn close(&self) {
        if let Some(ob) = self.outbound.lock().take() {
            ob.close();
        }
    }
}

/// Prometheus 指标暴露格式（exposition format）。
///
/// 把 [`StatsSnapshot`] 与可选的 [`ObservationSnapshot`] 序列化为
/// Prometheus 文本格式（每个指标带 HELP/TYPE 头 + 标签行）。
///
/// 仅暴露 counter 类型指标，对应 Go 版 `expvar.Publish("stats", ...)` 的
/// 流量统计；observation 数据用 gauge 类型（与 Prometheus 习惯一致）。
///
/// 标签设计：`type`（inbound/outbound/user）+ `tag`（具体 handler 标签）。
pub fn format_prometheus(stats: &StatsSnapshot, obs: Option<&ObservationSnapshot>) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("# HELP xray_traffic_bytes Total traffic in bytes by direction\n");
    out.push_str("# TYPE xray_traffic_bytes counter\n");
    emit_traffic(&mut out, "inbound", &stats.inbound);
    emit_traffic(&mut out, "outbound", &stats.outbound);
    emit_traffic(&mut out, "user", &stats.user);
    // GH #387：自定义命名空间不静默丢弃——同名指标 + type 标签发自定义命名空间。
    for (type_name, tags) in &stats.other {
        let mut tags_sorted: Vec<(&String, _)> = tags.iter().collect();
        tags_sorted.sort_by(|a, b| a.0.cmp(b.0));
        for (tag, directions) in tags_sorted {
            let mut dirs: Vec<(&String, &i64)> = directions.iter().collect();
            dirs.sort_by(|a, b| a.0.cmp(b.0));
            for (direction, value) in dirs {
                out.push_str(&format!(
                    "xray_traffic_bytes{{type=\"{}\",tag=\"{}\",direction=\"{}\"}} {value}\n",
                    escape_label(type_name),
                    escape_label(tag),
                    escape_label(direction),
                ));
            }
        }
    }
    if let Some(obs) = obs {
        out.push_str(
            "\n# HELP xray_observation_alive Whether the outbound is alive (1) or dead (0)\n",
        );
        out.push_str("# TYPE xray_observation_alive gauge\n");
        out.push_str("# HELP xray_observation_delay_ms Last probe delay in milliseconds\n");
        out.push_str("# TYPE xray_observation_delay_ms gauge\n");
        out.push_str("# HELP xray_observation_last_seen_time_seconds Last successful probe time in Unix seconds\n");
        out.push_str("# TYPE xray_observation_last_seen_time_seconds gauge\n");
        out.push_str("# HELP xray_observation_last_try_time_seconds Last probe attempt time in Unix seconds\n");
        out.push_str("# TYPE xray_observation_last_try_time_seconds gauge\n");
        out.push_str(
            "# HELP xray_observation_last_error_info Last probe error reason (value is always 1)\n",
        );
        out.push_str("# TYPE xray_observation_last_error_info gauge\n");
        out.push_str("# HELP xray_observation_health_ping_all Total health-ping samples\n");
        out.push_str("# TYPE xray_observation_health_ping_all gauge\n");
        out.push_str("# HELP xray_observation_health_ping_fail Failed health-ping samples\n");
        out.push_str("# TYPE xray_observation_health_ping_fail gauge\n");
        out.push_str("# HELP xray_observation_health_ping_deviation_nanoseconds Health-ping deviation in nanoseconds\n");
        out.push_str("# TYPE xray_observation_health_ping_deviation_nanoseconds gauge\n");
        out.push_str("# HELP xray_observation_health_ping_average_nanoseconds Health-ping average in nanoseconds\n");
        out.push_str("# TYPE xray_observation_health_ping_average_nanoseconds gauge\n");
        out.push_str(
            "# HELP xray_observation_health_ping_max_nanoseconds Health-ping max in nanoseconds\n",
        );
        out.push_str("# TYPE xray_observation_health_ping_max_nanoseconds gauge\n");
        out.push_str(
            "# HELP xray_observation_health_ping_min_nanoseconds Health-ping min in nanoseconds\n",
        );
        out.push_str("# TYPE xray_observation_health_ping_min_nanoseconds gauge\n");
        for entry in &obs.entries {
            let outbound = escape_label(entry.outbound_tag.as_str());
            // 样本值只来自 typed i64/bool 字段：不存在非有限/非数值文本进入样本值。
            out.push_str(&format!(
                "xray_observation_alive{{outbound=\"{outbound}\"}} {}\n",
                u8::from(entry.alive),
            ));
            out.push_str(&format!(
                "xray_observation_delay_ms{{outbound=\"{outbound}\"}} {}\n",
                entry.delay,
            ));
            out.push_str(&format!(
                "xray_observation_last_seen_time_seconds{{outbound=\"{outbound}\"}} {}\n",
                entry.last_seen_time,
            ));
            out.push_str(&format!(
                "xray_observation_last_try_time_seconds{{outbound=\"{outbound}\"}} {}\n",
                entry.last_try_time,
            ));
            if !entry.last_error_reason.is_empty() {
                out.push_str(&format!(
                    "xray_observation_last_error_info{{outbound=\"{outbound}\",reason=\"{}\"}} 1\n",
                    escape_label(entry.last_error_reason.as_str()),
                ));
            }
            if let Some(hp) = &entry.health_ping {
                out.push_str(&format!(
                    "xray_observation_health_ping_all{{outbound=\"{outbound}\"}} {}\n",
                    hp.all,
                ));
                out.push_str(&format!(
                    "xray_observation_health_ping_fail{{outbound=\"{outbound}\"}} {}\n",
                    hp.fail,
                ));
                out.push_str(&format!(
                    "xray_observation_health_ping_deviation_nanoseconds{{outbound=\"{outbound}\"}} {}\n",
                    hp.deviation,
                ));
                out.push_str(&format!(
                    "xray_observation_health_ping_average_nanoseconds{{outbound=\"{outbound}\"}} {}\n",
                    hp.average,
                ));
                out.push_str(&format!(
                    "xray_observation_health_ping_max_nanoseconds{{outbound=\"{outbound}\"}} {}\n",
                    hp.max,
                ));
                out.push_str(&format!(
                    "xray_observation_health_ping_min_nanoseconds{{outbound=\"{outbound}\"}} {}\n",
                    hp.min,
                ));
            }
        }
    }
    out
}

fn emit_traffic<'a, I>(out: &mut String, type_name: &str, iter: I)
where
    I: IntoIterator<Item = (&'a String, &'a TrafficCount)>,
{
    for (tag, count) in iter {
        if count.uplink > 0 {
            out.push_str(&format!(
                "xray_traffic_bytes{{type=\"{}\",tag=\"{}\",direction=\"uplink\"}} {}\n",
                type_name,
                escape_label(tag.as_str()),
                count.uplink
            ));
        }
        if count.downlink > 0 {
            out.push_str(&format!(
                "xray_traffic_bytes{{type=\"{}\",tag=\"{}\",direction=\"downlink\"}} {}\n",
                type_name,
                escape_label(tag.as_str()),
                count.downlink
            ));
        }
    }
}

/// 转义 Prometheus label 值：`\`、`\"`、`\n` 按 Prometheus 规范转义。
fn escape_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

/// 取消后等待任务自退的宽限；超时即 abort 残留（票 #388）。
const DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// 单请求绝对截止：覆盖请求头读、快照采集与响应写（票 #388）。
const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// 停机结果（票 #388）：`timed_out` = 宽限期内未退出、已被 abort 的任务数。
/// 原先 5s 超时被静默丢弃；现在作为显式读数返回。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShutdownReport {
    pub timed_out: usize,
}

/// 基于 tokio 的最小 Prometheus HTTP server 实现 [`MetricsHttpServer`]。
///
/// 设计目标：验收 `curl /metrics` 拿到 Prometheus exposition format 文本响应。
/// 不使用 hyper/axum 以避免额外依赖（ponytail ladder rung 4：tokio 已提供所需原语）。
///
/// ## 行为
/// - `start_http_listen`: 绑定 `listen` 地址，spawn accept loop， 每个 conn task 解析请求行后返回
///   `200 OK` + Prometheus 文本。 仅处理 `GET /metrics`；其他路径返回 `404 Not Found`。
/// - `serve_outbound`: 从 `OutboundListener` accept 连接（tag 形态——dispatcher 经路由规则灌入的 cnc
///   连接，bd 0z7zt）走同一 HTTP 处理逻辑。
///
/// ## 优雅关闭
/// 取消 = udf 粘性取消源（票 #376：替换丢信号的 `Notify::notify_waiters`）。
/// `TokioHttpServer::shutdown()` 取消后按宽限等待 accept-loop 退出；超时 abort 残留并计入
/// [`ShutdownReport`]。未显式 shutdown 时随 tokio runtime drop 自动释放。
/// 同步关闭面见 [`TokioHttpServer::close_now`]（abort 档，端口立即释放）。
#[derive(Clone)]
pub struct TokioHttpServer {
    inner: Arc<TokioHttpServerInner>,
}

struct TokioHttpServerInner {
    /// 粘性取消 `(源, 令牌)`（票 #376）：任务即使晚于取消才首次轮询 `cancelled()` 也
    /// 立即返回；与 `Notify` 的一次性唤醒不同，不存在「取消先于订阅即丢失」窗口。
    /// 粘性取消不可重置，故同一实例 restart 时换新 pair（见 `spawn_token`）。
    shutdown: Mutex<(CancelSource, CancelToken)>,
    /// B6（bd t975）：后台任务唯一托管口（坑约束 5）。本 crate 不在此处 close——
    /// 停机走 `shutdown()`/`close_now()`，scope 随 server drop 兜底 abort。
    fx: Arc<FxScope>,
    join_handles: Mutex<Vec<Spawned<()>>>,
    /// GH #382：服务运行时长（锚点 = 本 server 构造时刻，非首次抓取）。
    /// `MetricsFeature::new` → `TokioHttpServer` 构造链即服务构造时刻；仅重启
    /// HTTP server（同实例 close 后再 listen）不复位锚点，重新构造即复位。
    uptime: ServiceUptime,
}

impl TokioHttpServer {
    /// 创建一个新的 TokioHttpServer，未启动任何 listener。
    ///
    /// uptime 锚点（GH #382）在本构造调用内以真实钟捕获；确定性时钟走
    /// [`Self::with_clock`]。
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// 注入时钟创建（713x6 P1-12 同款 `Arc<dyn Clock>`；测试用 MockClock 零 sleep）。
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Arc::new(TokioHttpServerInner {
                shutdown: Mutex::new(cancel_pair()),
                fx: Arc::new(FxScope::new()),
                join_handles: Mutex::new(Vec::new()),
                uptime: ServiceUptime::new(clock),
            }),
        }
    }

    /// 取本次 run 的取消令牌：上一次 run 已取消（同一实例 restart）则换新 pair，
    /// 否则复用当前 pair（listen 与 outbound 两个 loop 共享同一取消）。
    fn spawn_token(&self) -> CancelToken {
        let mut state = self.inner.shutdown.lock();
        if state.1.is_cancelled() {
            *state = cancel_pair();
        }
        state.1.clone()
    }

    /// 触发当前 pair 的粘性取消（幂等）。
    fn cancel_shutdown(&self) {
        self.inner.shutdown.lock().0.cancel();
    }

    /// 优雅关闭（票 #376/#388）：粘性取消唤醒所有 loop/连接任务，按 `DRAIN_GRACE` 宽限
    /// 等待 accept-loop 退出（其退出即代表连接 JoinSet 已排空或已 abort）；超时则 abort
    /// 残留并计入报告，不再静默丢弃。
    pub async fn shutdown(&self) -> ShutdownReport {
        self.cancel_shutdown();
        let handles: Vec<_> = self.inner.join_handles.lock().drain(..).collect();
        // 整体宽限（一次计时覆盖全部 accept-loop；非逐任务计时累加）。
        let within_grace = tokio::time::timeout(DRAIN_GRACE, async {
            while !handles.iter().all(Spawned::is_finished) {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
        let timed_out = if within_grace.is_err() {
            let n = handles.iter().filter(|h| !h.is_finished()).count();
            for h in &handles {
                h.abort();
            }
            n
        } else {
            0
        };
        ShutdownReport { timed_out }
    }

    /// 同步关闭面（#725 第 5 步）：粘性取消 + abort accept-loop / serve 任务——listener
    /// 由任务体持有，任务体析构即释放端口（不再接受连接），不等优雅排空。abort 直接取消
    /// 任务，同样覆盖「取消先于任务首次轮询」的窗口（票 #376）。
    ///
    /// 幂等（cancel / abort 均可重复；簿记已 drain）。返回时仍可能在飞的任务数：abort
    /// 是取消请求，任务体在下一个让渡点才析构，调用方据此打收据。异步优雅面见
    /// [`Self::shutdown`]。
    pub fn close_now(&self) -> usize {
        self.cancel_shutdown();
        let handles: Vec<_> = self.inner.join_handles.lock().drain(..).collect();
        for h in &handles {
            h.abort();
        }
        self.inner.fx.in_flight()
    }
}

impl Default for TokioHttpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsHttpServer for TokioHttpServer {
    fn start_http_listen(
        &self,
        listen: &str,
        stats: Arc<dyn StatsCollector>,
        obs: Option<Arc<dyn ObservationCollector>>,
    ) -> Result<(), MetricsError> {
        // trait 是 sync，但 tokio::TcpListener::bind 是 async。
        // 用 socket2 bind + listen(1024)（bd hjtt：std bind 缺省 backlog 128）
        // + set_nonblocking + tokio::net::TcpListener::from_std 转换。
        let addr = listen
            .to_socket_addrs()
            .map_err(|e| MetricsError::ListenInvalid(format!("resolve {listen}: {e}")))?
            .next()
            .ok_or_else(|| MetricsError::ListenInvalid(format!("resolve {listen}: no address")))?;
        let domain = if addr.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .map_err(|e| MetricsError::ListenInvalid(format!("socket {listen}: {e}")))?;
        #[cfg(unix)]
        // std::net::TcpListener::bind 在 Unix 置 SO_REUSEADDR，保持同款行为。
        socket
            .set_reuse_address(true)
            .map_err(|e| MetricsError::ListenInvalid(format!("reuseaddr {listen}: {e}")))?;
        socket
            .bind(&addr.into())
            .map_err(|e| MetricsError::ListenInvalid(format!("bind {listen}: {e}")))?;
        socket
            .listen(1024)
            .map_err(|e| MetricsError::ListenInvalid(format!("listen {listen}: {e}")))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| MetricsError::ListenInvalid(format!("set_nonblocking: {e}")))?;
        #[cfg(unix)]
        let std_listener = std::net::TcpListener::from(std::os::fd::OwnedFd::from(socket));
        #[cfg(target_os = "windows")]
        // SAFETY: socket 持有原始 SOCKET 句柄，转 std TcpListener 夺走所有权。
        let std_listener = unsafe {
            use std::os::windows::io::{FromRawSocket, IntoRawSocket};
            std::net::TcpListener::from_raw_socket(socket.into_raw_socket())
        };
        let listener = tokio::net::TcpListener::from_std(std_listener)
            .map_err(|e| MetricsError::ListenInvalid(format!("from_std: {e}")))?;
        let shutdown = self.spawn_token();
        let fx = Arc::clone(&self.inner.fx);
        let uptime = self.inner.uptime.clone();
        let handle = spawn_background(&fx, "metrics http listen", async move {
            // 每连接 task 由本 task 内的 JoinSet 持有：完成即收割（join_next 分支），
            // 不再 push 到共享 Vec——否则句柄簿记随抓取次数线性增长（票 fu4y）。
            let mut conn_tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else { continue; };
                        let stats = stats.clone();
                        let obs = obs.clone();
                        let shutdown = shutdown.clone();
                        let uptime = uptime.clone();
                        conn_tasks.spawn(serve_one(stream, stats, obs, shutdown, uptime));
                    }
                }
            }
            drain_conn_tasks(&mut conn_tasks).await;
        })
        .map_err(|e| MetricsError::Other(Box::new(e)))?;
        // 仅 accept-loop 自身的 handle 入共享簿记（shutdown 时等待其退出）
        self.inner.join_handles.lock().push(handle);
        Ok(())
    }

    /// GH #375 启动事务回滚面：abort accept-loop + 释放端口（同 `close_now`）。
    fn stop_http_listen(&self) {
        self.close_now();
    }

    fn serve_outbound(
        &self,
        outbound: Arc<Outbound>,
        stats: Arc<dyn StatsCollector>,
        obs: Option<Arc<dyn ObservationCollector>>,
    ) -> Result<(), MetricsError> {
        let shutdown = self.spawn_token();
        let listener = outbound.listener_clone();
        let fx = Arc::clone(&self.inner.fx);
        let uptime = self.inner.uptime.clone();
        let handle = spawn_background(&fx, "metrics outbound serve", async move {
            // 每连接 task 由本 task 内的 JoinSet 持有：完成即收割（票 fu4y）
            let mut conn_tasks = tokio::task::JoinSet::new();
            // 单个常驻阻塞 accept 循环，连接经有界 channel 交回 async 侧：阻塞 accept
            // 不逐轮重建——丢弃 JoinHandle 不会取消 blocking work，逐轮重建会遗留
            // 脱离线程（票 #376）。
            let (conn_tx, mut conn_rx) = tokio::sync::mpsc::channel(1024);
            let accept_thread = tokio::task::spawn_blocking({
                let l = listener.clone();
                move || {
                    // listener 已关 ⇒ accept 返回 Err 结束；async 侧已退出 ⇒
                    // blocking_send 返回 Err 结束。
                    while let Ok(conn) = l.accept() {
                        if conn_tx.blocking_send(conn).is_err() {
                            break;
                        }
                    }
                }
            });
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
                    Some(conn) = conn_rx.recv() => {
                        let stats = stats.clone();
                        let obs = obs.clone();
                        let shutdown = shutdown.clone();
                        let uptime = uptime.clone();
                        conn_tasks.spawn(serve_boxed_conn(conn, stats, obs, shutdown, uptime));
                    }
                    // 阻塞 accept 线程已退出（listener 关）且无残留连接：停。
                    else => break,
                }
            }
            // 关闭：close listener 唤醒阻塞 accept，drop 接收端让 blocking_send 返回
            // Err，再 join 该 blocking 线程（丢弃 JoinHandle 不会取消它，票 #376）。
            listener.close();
            drop(conn_rx);
            let _ = accept_thread.await;
            drain_conn_tasks(&mut conn_tasks).await;
        })
        .map_err(|e| MetricsError::Other(Box::new(e)))?;
        self.inner.join_handles.lock().push(handle);
        Ok(())
    }
}

/// 取消后按宽限排空连接 JoinSet：先让 serve_one 经取消自退，超时则 abort 残留
/// （票 #388：drain 不再无上界）。
async fn drain_conn_tasks(conn_tasks: &mut tokio::task::JoinSet<()>) {
    if tokio::time::timeout(DRAIN_GRACE, async { while conn_tasks.join_next().await.is_some() {} })
        .await
        .is_err()
    {
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    }
}

/// 处理单个 HTTP/1.1 连接：解析 method+path 路由到 `/metrics` 与 `/debug/*` 端点，未知返回 404。
///
/// 对流类型泛型：`tokio::net::TcpStream`（listen 形态）与
/// `ContentNetworkConnection`（tag 形态，dispatcher Link 伪装）共用同一处理逻辑。
async fn serve_one<S>(
    stream: S,
    stats: Arc<dyn StatsCollector>,
    obs: Option<Arc<dyn ObservationCollector>>,
    shutdown: CancelToken,
    uptime: ServiceUptime,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // 单请求绝对截止：timeout 从本次调用起算，覆盖请求头读 + 采集 + 响应写（票 #388）。
    let _ = tokio::time::timeout(REQUEST_DEADLINE, async move {
        let mut stream = stream;
        use tokio::io::AsyncWriteExt;
        // 分片容忍（票 #377）：请求头可能跨多次 read 到达，累积到 CRLFCRLF 再解析。
        let head = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return,
            h = read_request_head(&mut stream) => h,
        };
        let head = match head {
            HeadRead::Complete(head) => head,
            // 对端未发任何字节即关闭：Go net/http 静默关连接，不写响应。
            HeadRead::ClientClosed => {
                let _ = stream.shutdown().await;
                return;
            },
            HeadRead::Incomplete => {
                let _ = stream.write_all(BAD_REQUEST_RESPONSE.as_bytes()).await;
                let _ = stream.shutdown().await;
                return;
            },
            HeadRead::TooLarge => {
                let _ = stream.write_all(HEAD_TOO_LARGE_RESPONSE.as_bytes()).await;
                let _ = stream.shutdown().await;
                return;
            },
        };
        let request_line = head.split(|&b| b == b'\n').next().unwrap_or(&[]);
        let line = String::from_utf8_lossy(request_line);
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let version = parts.next().unwrap_or("");
        // path 剥离 query（Go /debug/pprof/goroutine?debug=1 形态）
        let path = target.split('?').next().unwrap_or("");
        // 请求行缺项 / 非 HTTP 版本 → 400（Go net/http 同判），不再误报 404。
        let malformed = method.is_empty() || target.is_empty() || !version.starts_with("HTTP/");
        let response = match (method, path) {
            _ if malformed => BAD_REQUEST_RESPONSE.to_string(),
            ("GET", "/metrics") => {
                let snapshot = stats.collect();
                let obs_snapshot = obs.as_ref().and_then(|o| o.collect());
                let body = format_prometheus(&snapshot, obs_snapshot.as_ref());
                ok_response("text/plain; version=0.0.4; charset=utf-8", &body)
            },
            ("GET", "/debug/vars") => {
                let snapshot = stats.collect();
                let obs_snapshot = obs.as_ref().and_then(|o| o.collect());
                let body = crate::debug::expvars_json(&snapshot, obs_snapshot.as_ref(), &uptime);
                ok_response("application/json; charset=utf-8", &body)
            },
            ("GET", "/debug/pprof/goroutine") => ok_response(
                "text/plain; charset=utf-8",
                &crate::debug::pprof_goroutine_snapshot(&uptime),
            ),
            ("GET", "/debug/pprof") | ("GET", "/debug/pprof/") => {
                ok_response("text/html; charset=utf-8", &crate::debug::pprof_index())
            },
            _ => not_found_response(),
        };
        // 阻塞写计入取消：客户端停止读取大响应时由停机/截止打断（票 #388）。
        let _ = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return,
            r = stream.write_all(response.as_bytes()) => r,
        };
        let _ = stream.shutdown().await;
    })
    .await;
}

/// 请求头累计上限（票 #377）：超过即 431，避免对端不发终止空行导致无界累积。
/// 8 KiB 够任何抓取器的请求行 + 头，且远小于 `REQUEST_DEADLINE` 的 30s 预算。
const MAX_REQUEST_HEAD: usize = 8 * 1024;

/// 请求头读取结果（票 #377）。
enum HeadRead {
    /// 已读到终止 CRLFCRLF（含）。
    Complete(Vec<u8>),
    /// 对端在任何字节前关闭。
    ClientClosed,
    /// 未收全请求头即 EOF / IO 失败。
    Incomplete,
    /// 超出 [`MAX_REQUEST_HEAD`]。
    TooLarge,
}

/// 增量累积请求头直到 CRLFCRLF（TCP 是字节流，请求行/头可能跨多次 read）。
async fn read_request_head<S>(stream: &mut S) -> HeadRead
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut head = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            head.truncate(end + 4);
            return HeadRead::Complete(head);
        }
        if head.len() >= MAX_REQUEST_HEAD {
            return HeadRead::TooLarge;
        }
        match stream.read(&mut chunk).await {
            Ok(0) if head.is_empty() => return HeadRead::ClientClosed,
            Ok(0) => return HeadRead::Incomplete,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
            Err(_) => return HeadRead::Incomplete,
        }
    }
}

const BAD_REQUEST_RESPONSE: &str =
    "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

const HEAD_TOO_LARGE_RESPONSE: &str = "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// 200 响应模板：Content-Length 按 body 字节数。
fn ok_response(content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    )
}

/// 404 响应模板（未知路径/未知方法）。
fn not_found_response() -> String {
    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
}

/// 处理从 OutboundListener 接受的 BoxedConn。
///
/// 支持两种生产形态（bd 0z7zt）：
/// - `tokio::net::TcpStream`：listen 形态直连（测试/直监听路径）；
/// - `xray_transport::cnc::ContentNetworkConnection`：**tag 形态**——dispatcher 把 Link
///   伪装成的连接（Go `cnc.NewConnection`，outbound.go:78-80）。
///
/// 其余类型 warn 后丢弃（连接随即 Drop 关闭对端）。
async fn serve_boxed_conn(
    conn: crate::outbound::BoxedConn,
    stats: Arc<dyn StatsCollector>,
    obs: Option<Arc<dyn ObservationCollector>>,
    shutdown: CancelToken,
    uptime: ServiceUptime,
) {
    // downcast 吃所有权：tag 形态（生产路径）先试，回落 listen 形态，未命中走兜底。
    let fallback = match conn.downcast::<xray_transport::cnc::ContentNetworkConnection>() {
        Ok(c) => return serve_one(c, stats, obs, shutdown, uptime).await,
        Err(other) => other,
    };
    if let Ok(s) = fallback.downcast::<tokio::net::TcpStream>() {
        return serve_one(*s, stats, obs, shutdown, uptime).await;
    }
    tracing::warn!(target: "xray_app_metrics", "serve_boxed_conn: unsupported conn type, conn dropped");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GH #387：自定义命名空间不丢——任意 typeName 进 `other`
    /// （type→tag→direction→value），direction 为任意串；少于 4 段照旧跳过。
    #[test]
    fn custom_counter_namespaces_are_preserved() {
        let snap = aggregate_counters([
            ("custom>>>tag_a>>>traffic>>>uplink", 5),
            ("custom>>>tag_a>>>traffic>>>errors", 2),
            ("plugin>>>tag_b>>>traffic>>>downlink", 7),
        ]);
        assert_eq!(snap.other["custom"]["tag_a"]["uplink"], 5);
        assert_eq!(snap.other["custom"]["tag_a"]["errors"], 2);
        assert_eq!(snap.other["plugin"]["tag_b"]["downlink"], 7);
        assert!(snap.inbound.is_empty() && snap.user.is_empty());

        let skipped = aggregate_counters([("custom>>>tag>>>uplink", 1)]);
        assert!(skipped.other.is_empty(), "少于 4 段照旧跳过");
    }

    struct ConstStats(i64);
    impl StatsCollector for ConstStats {
        fn collect(&self) -> StatsSnapshot {
            aggregate_counters([
                ("inbound>>>tag_a>>>traffic>>>uplink", self.0),
                ("inbound>>>tag_a>>>traffic>>>downlink", self.0 + 1),
            ])
        }
    }

    struct NoneObs;
    impl ObservationCollector for NoneObs {
        fn collect(&self) -> Option<ObservationSnapshot> {
            None
        }
    }

    #[test]
    fn parse_inbound_uplink() {
        let r = parse_counter_name("inbound>>>tag_a>>>traffic>>>uplink").unwrap();
        assert_eq!(r, ("inbound", "tag_a", "uplink"));
    }

    #[test]
    fn parse_outbound_downlink() {
        let r = parse_counter_name("outbound>>>tag_b>>>traffic>>>downlink").unwrap();
        assert_eq!(r, ("outbound", "tag_b", "downlink"));
    }

    #[test]
    fn parse_user_uplink() {
        let r = parse_counter_name("user>>>a@b.com>>>traffic>>>uplink").unwrap();
        assert_eq!(r, ("user", "a@b.com", "uplink"));
    }

    #[test]
    fn parse_invalid_3_segments_returns_none() {
        // user>>>{email}>>>ip 是 3 段，无法解析
        assert!(parse_counter_name("user>>>a@b.com>>>ip").is_none());
    }

    #[test]
    fn parse_custom_type_is_accepted_into_other() {
        // GH #387：未知 type 不再判畸形（Go stats() 对任意 typeName 建 map
        // 发布）——`unknown` 合法，聚合时进 `other`。
        assert_eq!(
            parse_counter_name("unknown>>>x>>>traffic>>>uplink"),
            Some(("unknown", "x", "uplink"))
        );
    }

    #[test]
    fn parse_arbitrary_direction_is_accepted() {
        // GH #387：direction 取 parts[3] 原样（Go 同款，任意串都是合法键）。
        assert_eq!(
            parse_counter_name("inbound>>>x>>>traffic>>>sideways"),
            Some(("inbound", "x", "sideways"))
        );
    }

    #[test]
    fn parse_5_segments_uses_first_four_fields_like_go() {
        // GH #387：Go 只按 `len < 4` 跳过——5 段名取 parts[0]/[1]/[3] 照常发布。
        assert_eq!(parse_counter_name("a>>>b>>>c>>>d>>>e"), Some(("a", "b", "d")));
    }

    #[test]
    fn parse_empty_string_returns_none() {
        assert!(parse_counter_name("").is_none());
    }

    #[test]
    fn aggregate_single_inbound() {
        let snap = aggregate_counters([("inbound>>>tag>>>traffic>>>uplink", 100_i64)]);
        assert_eq!(snap.inbound["tag"].uplink, 100);
        assert_eq!(snap.inbound["tag"].downlink, 0);
    }

    #[test]
    fn aggregate_merges_two_entries() {
        let snap = aggregate_counters([
            ("inbound>>>tag>>>traffic>>>uplink", 100_i64),
            ("inbound>>>tag>>>traffic>>>downlink", 200),
            ("inbound>>>tag>>>traffic>>>uplink", 50), // 同 key 累加
        ]);
        assert_eq!(snap.inbound["tag"].uplink, 150);
        assert_eq!(snap.inbound["tag"].downlink, 200);
    }

    #[test]
    fn aggregate_splits_by_bucket() {
        let snap = aggregate_counters([
            ("inbound>>>i1>>>traffic>>>uplink", 1),
            ("outbound>>>o1>>>traffic>>>downlink", 2),
            ("user>>>u1>>>traffic>>>uplink", 3),
        ]);
        assert_eq!(snap.inbound.len(), 1);
        assert_eq!(snap.outbound.len(), 1);
        assert_eq!(snap.user.len(), 1);
        assert_eq!(snap.user["u1"].uplink, 3);
    }

    #[test]
    fn aggregate_skips_malformed() {
        let snap = aggregate_counters([
            ("malformed", 1),
            ("inbound>>>ok>>>traffic>>>uplink", 5),
            ("user>>>e>>>ip", 9), // 3 段
        ]);
        assert_eq!(snap.inbound.len(), 1);
        assert!(snap.user.is_empty());
    }

    #[test]
    fn aggregate_empty_input() {
        let snap = aggregate_counters(std::iter::empty::<(&str, i64)>());
        assert!(snap.inbound.is_empty());
    }

    #[test]
    fn traffic_count_default_zero() {
        let t = TrafficCount::default();
        assert_eq!(t.uplink, 0);
        assert_eq!(t.downlink, 0);
    }

    #[test]
    fn stats_snapshot_default_empty() {
        let s = StatsSnapshot::default();
        assert!(s.inbound.is_empty());
        assert!(s.outbound.is_empty());
        assert!(s.user.is_empty());
    }

    #[test]
    fn noop_http_server_listen_ok() {
        let s = NoopHttpServer;
        let stats: Arc<dyn StatsCollector> = Arc::new(ConstStats(0));
        let r = s.start_http_listen("127.0.0.1:0", stats, None);
        assert!(r.is_ok());
    }

    #[test]
    fn noop_http_server_serve_outbound_ok() {
        let s = NoopHttpServer;
        let listener = OutboundListener::new();
        let outbound = Arc::new(Outbound::new("t", listener));
        let stats: Arc<dyn StatsCollector> = Arc::new(ConstStats(0));
        let r = s.serve_outbound(outbound, stats, None);
        assert!(r.is_ok());
    }

    #[test]
    fn recording_registrar_records_remove() {
        let r = RecordingOutboundRegistrar::new();
        r.remove("foo").unwrap();
        assert_eq!(r.last_removed_tag().as_deref(), Some("foo"));
        assert!(r.last_added_tag().is_none());
    }

    #[test]
    fn recording_registrar_records_add_tag() {
        let r = RecordingOutboundRegistrar::new();
        let listener = OutboundListener::new();
        let outbound = Arc::new(Outbound::new("tag_x", listener));
        r.add(outbound).unwrap();
        assert_eq!(r.last_added_tag().as_deref(), Some("tag_x"));
    }

    #[test]
    fn metrics_handler_exposes_config() {
        let cfg = MetricsConfig { tag: "metrics_out".into(), listen: "127.0.0.1:9090".into() };
        let h = MetricsHandler::new(cfg.clone());
        assert_eq!(h.config().tag, "metrics_out");
        assert_eq!(h.config().listen, "127.0.0.1:9090");
    }

    #[test]
    fn metrics_handler_start_registers_outbound() {
        let cfg = MetricsConfig { tag: "m".into(), listen: "".into() };
        let h = MetricsHandler::new(cfg);
        let http = NoopHttpServer;
        let stats: Arc<dyn StatsCollector> = Arc::new(ConstStats(0));
        let obs: Option<Arc<dyn ObservationCollector>> = Some(Arc::new(NoneObs));
        let reg = RecordingOutboundRegistrar::new();

        h.start(&http, stats, obs, &reg).unwrap();

        assert!(h.registered_outbound().is_some());
        assert_eq!(reg.last_removed_tag().as_deref(), Some("m"));
        assert_eq!(reg.last_added_tag().as_deref(), Some("m"));
    }

    #[test]
    fn metrics_handler_start_with_listen_calls_http_listen() {
        // 使用计数 registrar 验证 start_http_listen 被调用过：通过 NoopHttpServer 总返回 Ok
        // 这里仅验证带 listen 的 start 流程不报错
        let cfg = MetricsConfig { tag: "m".into(), listen: "127.0.0.1:0".into() };
        let h = MetricsHandler::new(cfg);
        let http = NoopHttpServer;
        let stats: Arc<dyn StatsCollector> = Arc::new(ConstStats(0));
        let reg = RecordingOutboundRegistrar::new();
        h.start(&http, stats, None, &reg).unwrap();
        assert!(h.registered_outbound().is_some());
    }

    #[test]
    fn metrics_handler_close_releases_outbound() {
        let cfg = MetricsConfig { tag: "m".into(), listen: "".into() };
        let h = MetricsHandler::new(cfg);
        let http = NoopHttpServer;
        let stats: Arc<dyn StatsCollector> = Arc::new(ConstStats(0));
        let reg = RecordingOutboundRegistrar::new();
        h.start(&http, stats, None, &reg).unwrap();
        assert!(h.registered_outbound().is_some());
        h.close();
        assert!(h.registered_outbound().is_none());
    }

    #[test]
    fn metrics_handler_close_without_start_is_noop() {
        let cfg = MetricsConfig::default();
        let h = MetricsHandler::new(cfg);
        h.close();
        assert!(h.registered_outbound().is_none());
    }

    #[test]
    fn observation_entry_default_empty() {
        let e = ObservationEntry::default();
        assert!(e.outbound_tag.is_empty());
        assert!(!e.alive);
        assert_eq!(e.delay, 0);
        assert!(e.last_error_reason.is_empty());
        assert_eq!(e.last_seen_time, 0);
        assert_eq!(e.last_try_time, 0);
        assert!(e.health_ping.is_none());
    }

    #[test]
    fn stats_snapshot_eq() {
        let mut s1 = StatsSnapshot::default();
        s1.inbound.insert("a".into(), TrafficCount { uplink: 1, downlink: 2 });
        let s2 = s1.clone();
        assert_eq!(s1, s2);
    }

    // 确保关键类型 Send + Sync
    fn _assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn types_are_send_sync() {
        _assert_send_sync::<Outbound>();
        _assert_send_sync::<OutboundListener>();
        _assert_send_sync::<MetricsHandler>();
        _assert_send_sync::<Arc<dyn StatsCollector>>();
        _assert_send_sync::<Arc<dyn ObservationCollector>>();
        _assert_send_sync::<Arc<Outbound>>();
    }

    // ===== format_prometheus 测试 =====

    #[test]
    fn format_prometheus_empty_stats_returns_only_headers() {
        let stats = StatsSnapshot::default();
        let out = format_prometheus(&stats, None);
        assert!(out.contains("# HELP xray_traffic_bytes"));
        assert!(out.contains("# TYPE xray_traffic_bytes counter"));
        assert!(!out.contains("xray_traffic_bytes{"));
    }

    #[test]
    fn format_prometheus_includes_nonzero_entries() {
        let mut stats = StatsSnapshot::default();
        stats.inbound.insert("tag_a".into(), TrafficCount { uplink: 100, downlink: 0 });
        stats.outbound.insert("out_x".into(), TrafficCount { uplink: 0, downlink: 200 });
        let out = format_prometheus(&stats, None);
        assert!(out.contains(
            "xray_traffic_bytes{type=\"inbound\",tag=\"tag_a\",direction=\"uplink\"} 100"
        ));
        assert!(out.contains(
            "xray_traffic_bytes{type=\"outbound\",tag=\"out_x\",direction=\"downlink\"} 200"
        ));
        // uplink=0 / downlink=0 不输出
        assert!(!out.contains("direction=\"downlink\"} 0\n"));
    }

    #[test]
    fn format_prometheus_escapes_special_chars_in_tag() {
        let mut stats = StatsSnapshot::default();
        stats.user.insert("a\"b\\c\n".into(), TrafficCount { uplink: 1, downlink: 0 });
        let out = format_prometheus(&stats, None);
        // 转义后应为 a\\\"b\\\\c\\n（前后会包双引号）
        assert!(out.contains("tag=\"a\\\"b\\\\c\\n\""));
    }

    /// 校验 Prometheus text exposition 语法：每条样本行为 `name{labels} value`，
    /// 标签转义合法且样本值为有限数值（拒收字符串/NaN/Inf 样本值）。
    fn assert_valid_prometheus(body: &str) {
        for line in body.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (head, value) = line
                .rsplit_once(' ')
                .unwrap_or_else(|| panic!("sample line missing value: {line}"));
            let parsed: f64 =
                value.parse().unwrap_or_else(|_| panic!("non-numeric sample value: {line}"));
            assert!(parsed.is_finite(), "non-finite sample value: {line}");
            let open =
                head.find('{').unwrap_or_else(|| panic!("sample line missing labels: {line}"));
            assert!(head.ends_with('}'), "sample line missing closing brace: {line}");
            let name = &head[..open];
            assert!(
                !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':'),
                "invalid metric name: {line}"
            );
            let labels = &head[open + 1..head.len() - 1];
            let bytes = labels.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let key_start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                assert!(i > key_start, "invalid label name: {line}");
                assert!(bytes[i..].starts_with(b"=\""), "invalid label syntax: {line}");
                i += 2;
                loop {
                    assert!(i < bytes.len(), "unterminated label value: {line}");
                    match bytes[i] {
                        b'"' => {
                            i += 1;
                            break;
                        },
                        b'\\' => {
                            i += 1;
                            assert!(i < bytes.len(), "unterminated label escape: {line}");
                            assert!(
                                matches!(bytes[i], b'\\' | b'"' | b'n'),
                                "invalid label escape: {line}"
                            );
                            i += 1;
                        },
                        b'\n' => panic!("raw newline in label: {line}"),
                        _ => i += 1,
                    }
                }
                if i < bytes.len() {
                    assert_eq!(bytes[i], b',', "expected comma between labels: {line}");
                    i += 1;
                }
            }
        }
    }

    #[test]
    fn format_prometheus_emits_observation_when_provided() {
        let stats = StatsSnapshot::default();
        let mut obs = ObservationSnapshot::default();
        obs.entries.push(ObservationEntry {
            outbound_tag: "out1".into(),
            alive: true,
            delay: 42,
            last_error_reason: String::new(),
            last_seen_time: 1000,
            last_try_time: 1001,
            health_ping: None,
        });
        let out = format_prometheus(&stats, Some(&obs));
        assert!(out.contains("# TYPE xray_observation_alive gauge"));
        assert!(out.contains("xray_observation_alive{outbound=\"out1\"} 1"));
        assert!(out.contains("xray_observation_delay_ms{outbound=\"out1\"} 42"));
        assert!(out.contains("xray_observation_last_seen_time_seconds{outbound=\"out1\"} 1000"));
        assert!(out.contains("xray_observation_last_try_time_seconds{outbound=\"out1\"} 1001"));
        assert!(!out.contains("xray_observation_last_error_info{"));
        assert_valid_prometheus(&out);
    }

    #[test]
    fn format_prometheus_emits_zero_for_dead_outbound() {
        let obs = ObservationSnapshot {
            entries: vec![ObservationEntry {
                outbound_tag: "dead".into(),
                alive: false,
                delay: 99_999_999,
                last_seen_time: 10,
                last_try_time: 20,
                ..ObservationEntry::default()
            }],
        };
        let out = format_prometheus(&StatsSnapshot::default(), Some(&obs));
        assert!(out.contains("xray_observation_alive{outbound=\"dead\"} 0"));
        assert_valid_prometheus(&out);
    }

    #[test]
    fn format_prometheus_emits_health_ping_fields_numerically() {
        let obs = ObservationSnapshot {
            entries: vec![ObservationEntry {
                outbound_tag: "hp".into(),
                alive: true,
                delay: 12,
                last_seen_time: 100,
                last_try_time: 101,
                health_ping: Some(ObservationHealthPing {
                    all: 3,
                    fail: 1,
                    deviation: 500,
                    average: 1_000,
                    max: 2_000,
                    min: 100,
                }),
                ..ObservationEntry::default()
            }],
        };
        let out = format_prometheus(&StatsSnapshot::default(), Some(&obs));
        for (metric, value) in [
            ("xray_observation_health_ping_all", 3),
            ("xray_observation_health_ping_fail", 1),
            ("xray_observation_health_ping_deviation_nanoseconds", 500),
            ("xray_observation_health_ping_average_nanoseconds", 1_000),
            ("xray_observation_health_ping_max_nanoseconds", 2_000),
            ("xray_observation_health_ping_min_nanoseconds", 100),
        ] {
            assert!(
                out.contains(&format!("{metric}{{outbound=\"hp\"}} {value}")),
                "missing {metric} sample in: {out}"
            );
        }
        assert_valid_prometheus(&out);
    }

    #[test]
    fn format_prometheus_escapes_error_reason_as_label() {
        let reason = "line1 \"quoted\" \\ path\nline2 with spaces";
        let obs = ObservationSnapshot {
            entries: vec![ObservationEntry {
                outbound_tag: "err".into(),
                last_error_reason: reason.into(),
                ..ObservationEntry::default()
            }],
        };
        let out = format_prometheus(&StatsSnapshot::default(), Some(&obs));
        assert!(
            out.contains(
                r#"xray_observation_last_error_info{outbound="err",reason="line1 \"quoted\" \\ path\nline2 with spaces"} 1"#
            ),
            "error reason must be an escaped info label: {out}"
        );
        // 错误文本不得出现在样本值位置。
        assert!(!out.contains("} line1"));
        assert_valid_prometheus(&out);
    }

    #[test]
    fn format_prometheus_without_observation_is_valid() {
        assert_valid_prometheus(&format_prometheus(&StatsSnapshot::default(), None));
    }

    #[test]
    fn format_prometheus_skips_observation_section_when_none() {
        let stats = StatsSnapshot::default();
        let out = format_prometheus(&stats, None);
        assert!(!out.contains("xray_observation_"));
    }

    /// 票 fu4y：Prometheus 抓取句柄不随连接数累积——每连接 task 由 JoinSet
    /// 完成即收割，join_handles 只保留 accept-loop 自身（恒 ≤1）。
    #[tokio::test]
    async fn repeated_scrapes_do_not_accumulate_handles() {
        // TOCTOU 加固：bind(:0)→drop→start_http_listen 之间端口可能被并行测试
        // /其他进程抢占（Windows 10048 / Unix EADDRINUSE）——占用时换端口重试。
        let (addr, server) = loop {
            let port = xray_common::testing::pick_free_ports(1).await[0];
            let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let server = TokioHttpServer::new();
            match server.start_http_listen(&addr.to_string(), Arc::new(ConstStats(1)), None) {
                Ok(()) => break (addr, server),
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("start_http_listen: {e}"),
            }
        };

        // 千次抓取（票验收口径）
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for _ in 0..1000 {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: t\r\n\r\n").await.unwrap();
            let mut buf = Vec::new();
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut buf));
            assert!(read.await.is_ok(), "scrape response must complete");
            assert!(buf.starts_with(b"HTTP/1.1 200 OK"), "scrape must succeed");
        }

        // 所有连接 task 收割后：句柄簿记归零（只剩 accept-loop 1 个）
        for _ in 0..200 {
            if server.inner.join_handles.lock().len() <= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            server.inner.join_handles.lock().len() <= 1,
            "per-connection JoinHandles must be reaped, not accumulated"
        );
    }

    // ===== 票 #377：请求头跨 TCP 分片累积 =====

    /// 起一个 serve_one 处理 duplex 服务端，返回客户端半边。
    /// `capacity` 控制单次 read 可见字节上限：1 = 确定性逐字节分段。
    fn spawn_serve_one_capacity(capacity: usize) -> tokio::io::DuplexStream {
        let (client, server) = tokio::io::duplex(capacity);
        let stats: Arc<dyn StatsCollector> = Arc::new(ConstStats(7));
        let (_source, token) = skeleton_infra::fx::cancel_pair();
        let uptime = ServiceUptime::new(Arc::new(SystemClock));
        xray_common::testing::spawn("serve-one", serve_one(server, stats, None, token, uptime));
        client
    }

    async fn read_response(client: &mut tokio::io::DuplexStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(2), client.read_to_end(&mut buf))
            .await
            .expect("response within 2s")
            .expect("read");
        String::from_utf8(buf).expect("utf8")
    }

    /// duplex 容量 1 ⇒ 每次 read 只能拿到 1 字节，等于把请求头切在每个字节边界。
    /// 旧实现单次 `read(&mut [u8; 1024])` 会把首字节 "G" 当请求行解析后误报 404。
    #[tokio::test]
    async fn serve_one_accepts_request_head_fragmented_at_every_boundary() {
        use tokio::io::AsyncWriteExt;
        let head = b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut client = spawn_serve_one_capacity(1);
        client.write_all(head).await.expect("write head");
        let resp = read_response(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
    }

    /// 请求头未收全即 EOF → 有界 400，而不是把残行当请求行后误报 404。
    #[tokio::test]
    async fn serve_one_eof_mid_head_returns_400() {
        use tokio::io::AsyncWriteExt;
        let mut client = spawn_serve_one_capacity(64 * 1024);
        client.write_all(b"GET /metr").await.expect("write partial");
        client.shutdown().await.expect("shutdown write side");
        let resp = read_response(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "got: {resp}");
    }

    /// 无终止空行且超出上限 → 431（有界拒绝，不无限累积）。
    #[tokio::test]
    async fn serve_one_oversized_head_returns_431() {
        use tokio::io::AsyncWriteExt;
        let mut client = spawn_serve_one_capacity(64 * 1024);
        let mut oversized = Vec::with_capacity(MAX_REQUEST_HEAD + 512);
        oversized.extend_from_slice(b"GET /metrics HTTP/1.1\r\n");
        while oversized.len() <= MAX_REQUEST_HEAD + 256 {
            oversized.extend_from_slice(b"X: y\r\n");
        }
        client.write_all(&oversized).await.expect("write oversized head");
        let resp = read_response(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 431"), "got: {resp}");
    }

    /// 请求行缺 HTTP 版本 → 400（旧实现遇此返回 404）。
    #[tokio::test]
    async fn serve_one_malformed_request_line_returns_400() {
        use tokio::io::AsyncWriteExt;
        let mut client = spawn_serve_one_capacity(64 * 1024);
        client.write_all(b"GET /metrics\r\n\r\n").await.expect("write");
        let resp = read_response(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "got: {resp}");
    }

    /// GH #382 回归（HTTP 面端到端，fake clock 零 sleep）：服务构造后推进 1h，
    /// 首个 `/debug/vars` 请求必须报 uptime=3600——旧 LazyLock 态首抓才锚定
    /// （报 ≈0；RED 探针 2026-12-17 实证 2s 延迟首抓报 0）。
    #[tokio::test]
    async fn debug_vars_reports_uptime_from_construction_anchor_not_first_scrape() {
        let clock = Arc::new(skeleton::clock::MockClock::new());
        let uptime = ServiceUptime::new(clock.clone());
        clock.advance(std::time::Duration::from_secs(3600));

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let stats: Arc<dyn StatsCollector> = Arc::new(ConstStats(7));
        let (_source, token) = skeleton_infra::fx::cancel_pair();
        xray_common::testing::spawn("serve-one", serve_one(server, stats, None, token, uptime));
        use tokio::io::AsyncWriteExt;
        client.write_all(b"GET /debug/vars HTTP/1.1\r\nHost: t\r\n\r\n").await.expect("write");
        let resp = read_response(&mut client).await;
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("valid json");
        assert_eq!(
            parsed["metrics_service_uptime_seconds"], 3600,
            "首抓必须报构造起算的 1h（旧 LazyLock 态报 ≈0）"
        );
        // mock 挂钟面起点 UNIX_EPOCH：start = now_system(3600) − uptime(3600) = 0
        assert_eq!(parsed["metrics_service_start_time_unix"], 0);
    }
}
