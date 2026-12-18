//! MetricsFeature —— 将 Metrics app 接入 Feature 系统。
//!
//! 对应 Go `app/metrics/metrics.go` 中 `Handler` 作为 `features.Feature`。
//!
//! ## `Feature::start` 编排（对应 Go `MetricsHandler.Start`，metrics.go:87-123）
//!
//! 1. 若 `MetricsConfig::listen` 非空：`TokioHttpServer::start_http_listen` 绑端口 并 经 FxScope
//!    托管 spawn accept loop（坑约束 5），处理 `GET /metrics` 返回 Prometheus 文本。
//! 2. 创建 `Outbound`（`OutboundListener` + tag）并经 registrar add。
//! 3. 幂等：第二次 `start` 仅返回 `Ok(())`，不重复 spawn。
//!
//! `Feature::start` 假设在 tokio runtime 内被调用（与 `Commander::start` 一致，
//! 由 `xray_core` Instance 保证）。
//!
//! ## 依赖注入
//!
//! 默认情况下 `MetricsFeature` 内部持有：
//! - [`TokioHttpServer`]：真实 HTTP server（已实现）。
//! - `EmptyStats` collector：返回空 `StatsSnapshot`；HTTP body 仅含 `# HELP`/`# TYPE` 头，仍能 curl
//!   到合法 Prometheus exposition format。
//! - `RecordingOutboundRegistrar`：仅记 tag。
//!
//! 上层可经 [`MetricsFeature::with_stats_collector`] / `with_obs_collector`
//! 注入真实 stats/observability 收集器。

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use skeleton::clock::{Clock, SystemClock};
use xray_features::Feature;

use crate::{
    config::MetricsConfig,
    metrics::{
        MetricsHandler, ObservationCollector, OutboundRegistrar, RecordingOutboundRegistrar,
        StatsCollector, TokioHttpServer,
    },
};

/// 空 StatsCollector：返回空快照；HTTP body 仍含 `# HELP`/`# TYPE`。
struct EmptyStats;
impl StatsCollector for EmptyStats {
    fn collect(&self) -> crate::metrics::StatsSnapshot {
        crate::metrics::StatsSnapshot::default()
    }
}

/// Metrics app Feature 实现。包装 [`MetricsHandler`] + 默认依赖。
pub struct MetricsFeature {
    handler: MetricsHandler,
    http_server: TokioHttpServer,
    stats: parking_lot::RwLock<Arc<dyn StatsCollector>>,
    obs: parking_lot::RwLock<Option<Arc<dyn ObservationCollector>>>,
    /// 出站注册面（bd 0z7zt）：默认 [`RecordingOutboundRegistrar`]（只记账不接线，
    /// 测试态）；装配面经 [`MetricsFeature::set_outbound_registrar`] 注入
    /// `SimpleOhmOutboundRegistrar` 后，tag 形态才真正挂进出站表（Go
    /// metrics.go:82-94 ohm.AddHandler）。RwLock：Instance 持 `Arc<MetricsFeature>`
    /// 时装配点只有 `&self`（同 stats/obs 注入形态）。
    registrar: parking_lot::RwLock<Arc<dyn OutboundRegistrar>>,
    started: AtomicBool,
}

impl MetricsFeature {
    /// 从配置创建 MetricsFeature。
    ///
    /// uptime 锚点（GH #382）在本构造调用内以真实钟捕获；确定性时钟
    /// （测试）走 [`Self::with_clock`]。
    pub fn new(config: MetricsConfig) -> Self {
        Self::with_clock(config, Arc::new(SystemClock))
    }

    /// 注入时钟创建 MetricsFeature（713x6 P1-12 同款 `Arc<dyn Clock>`）。
    ///
    /// uptime 锚点 = 本构造调用内 `clock.now_instant()` 捕获——语义 scope =
    /// **metrics 服务构造**（字段名 `metrics_service_start_time_unix` /
    /// `metrics_service_uptime_seconds` 与此对应）：重启 MetricsFeature
    /// （重新构造）即复位锚点；仅重启 metrics HTTP server 不复位
    /// （见 [`crate::debug::ServiceUptime`]）。
    pub fn with_clock(config: MetricsConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            handler: MetricsHandler::new(config),
            http_server: TokioHttpServer::with_clock(clock),
            stats: parking_lot::RwLock::new(Arc::new(EmptyStats)),
            obs: parking_lot::RwLock::new(None),
            registrar: parking_lot::RwLock::new(Arc::new(RecordingOutboundRegistrar::new())),
            started: AtomicBool::new(false),
        }
    }

    /// 注入出站注册面（bd 0z7zt，应在 `start` 前调用；内部 RwLock，start 前生效）。
    ///
    /// 生产装配（`xray-core/functions.rs`）注入 `SimpleOhmOutboundRegistrar`，
    /// 对应 Go `NewMetricsHandler` RequireFeatures 拿 `outbound.Manager`。
    pub fn set_outbound_registrar(&self, registrar: Arc<dyn OutboundRegistrar>) {
        *self.registrar.write() = registrar;
    }

    /// 注入 stats 收集器（应在 `start` 前调用）。
    #[must_use]
    pub fn with_stats_collector(self, stats: Arc<dyn StatsCollector>) -> Self {
        *self.stats.write() = stats;
        self
    }

    /// 装配阶段注入 stats 收集器（`&self` 版本：Instance 持 `Arc<MetricsFeature>`
    /// 时调用，bd 3xmjx；内部 RwLock，start 前生效）。
    pub fn set_stats_collector(&self, stats: Arc<dyn StatsCollector>) {
        *self.stats.write() = stats;
    }

    /// 注入 observation 收集器。
    #[must_use]
    pub fn with_obs_collector(self, obs: Arc<dyn ObservationCollector>) -> Self {
        *self.obs.write() = Some(obs);
        self
    }

    /// 装配阶段注入 observation 收集器（`&self` 版本：Instance 持
    /// `Arc<MetricsFeature>` 时调用，bd sex3y—— `with_obs_collector` 吃所有权，
    /// 装配点只有 `Arc` 句柄）。内部 RwLock，start 前生效。
    ///
    /// 生产缺口（审计 2026-10-31）：`metrics_factory` 造出的 feature 无人注入
    /// obs collector ⇒ `/debug/vars` 的 `observatory` 恒 `null`。注入方 = 持
    /// observatory `StatusStore` 的装配面（xray-core functions.rs 的 stats 注入
    /// 块旁），由它把状态转成 [`crate::ObservationSnapshot`]。
    pub fn set_obs_collector(&self, obs: Arc<dyn ObservationCollector>) {
        *self.obs.write() = Some(obs);
    }

    /// 获取内部 MetricsHandler 引用。
    pub fn handler(&self) -> &MetricsHandler {
        &self.handler
    }
}

impl Feature for MetricsFeature {
    fn feature_name(&self) -> &'static str {
        "metrics"
    }

    fn start(&self) -> xray_features::Result<()> {
        // 幂等保护。
        if self.started.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let stats = self.stats.read().clone();
        let obs = self.obs.read().clone();
        let registrar = self.registrar.read().clone();
        // GH #375：handler.start 失败（含内部事务回滚）必须复位 started——
        // 否则永久标记「已启动」但不可用，后续 start 不再重试。
        match self.handler.start(&self.http_server, stats, obs, registrar.as_ref()) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.started.store(false, Ordering::SeqCst);
                Err(xray_features::FeatureError::StartFailed {
                    name: "metrics",
                    message: format!("{e}"),
                })
            },
        }
    }

    fn close(&self) -> xray_features::Result<()> {
        let was_started = self.started.swap(false, Ordering::SeqCst);
        // #725 第 5 步：同步关闭 HTTP 面——abort accept-loop + 释放 listener，
        // close 返回即端口不再接受连接（原先 fire-and-forget 的优雅任务可能在
        // Instance::close 返回后仍在 accept）。异步优雅面 `TokioHttpServer::shutdown`
        // 保留给异步调用方。
        // abort 是异步请求，返回瞬间在飞计数未归零属常态——不打 WARN（否则每次
        // 正常关闭都告警）。
        let _ = self.http_server.close_now();
        self.handler.close();
        // bd 0z7zt：Go metrics.go:113-118 Close 时 `ohm.RemoveHandler(tag)`（容忍
        // 失败仅 LogInfo）。仅对真实启动过且配了 tag 的实例反注册。
        if was_started {
            let tag = &self.handler.config().tag;
            if !tag.is_empty() {
                let _ = self.registrar.read().remove(tag);
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use std::net::TcpListener as StdListener;

    use xray_features::FeatureError;

    use super::*;
    use crate::{error::MetricsError, metrics::MetricsHttpServer};

    /// GH #375：直接 listen bind 失败 ⇒ started 保持 false，释放端口后重试成功
    /// （旧行为：started 先置 true，失败后永不重试）。
    #[tokio::test]
    async fn start_failure_keeps_started_false_and_retry_succeeds() {
        // 先占住一个真实端口让 bind 冲突（确定性失败注入）。
        let holder = StdListener::bind("127.0.0.1:0").expect("holder bind");
        let port = holder.local_addr().expect("addr").port();

        let f = MetricsFeature::new(MetricsConfig {
            listen: format!("127.0.0.1:{port}"),
            ..MetricsConfig::default()
        });
        f.start().expect_err("bind 冲突必须 StartFailed");
        // started 已复位（GH #375）：再次 start 会真正重试并再次报 StartFailed；
        // 旧行为（started 恒 true）此处会走幂等 Ok ⇒ 本断言即判别器。
        f.start()
            .err()
            .map(|e| assert!(matches!(e, FeatureError::StartFailed { .. })))
            .expect("第二次 start 必须重试并再次失败（非幂等 Ok）");
        drop(holder);
        f.start().expect("端口释放后重试必须成功（GH #375 retryable）");
        f.close().expect("close");
    }

    // ---- handler 级启动事务回滚（GH #375：stub 注入失败点，验证逆序回滚）----

    struct StubServer {
        serve_ok: bool,
        stopped: std::sync::atomic::AtomicBool,
    }

    impl MetricsHttpServer for StubServer {
        fn start_http_listen(
            &self,
            _listen: &str,
            _stats: Arc<dyn StatsCollector>,
            _obs: Option<Arc<dyn ObservationCollector>>,
        ) -> Result<(), MetricsError> {
            Ok(()) // listen 恒成功——失败注入在后续段
        }

        fn stop_http_listen(&self) {
            self.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn serve_outbound(
            &self,
            _outbound: Arc<crate::outbound::Outbound>,
            _stats: Arc<dyn StatsCollector>,
            _obs: Option<Arc<dyn ObservationCollector>>,
        ) -> Result<(), MetricsError> {
            self.serve_ok
                .then_some(())
                .ok_or_else(|| MetricsError::ListenInvalid("forced serve failure".into()))
        }
    }

    /// registrar.add 恒败的替身。
    struct FailingAddRegistrar;
    impl OutboundRegistrar for FailingAddRegistrar {
        fn remove(&self, _tag: &str) -> Result<(), MetricsError> {
            Ok(())
        }

        fn add(&self, _outbound: Arc<crate::outbound::Outbound>) -> Result<(), MetricsError> {
            Err(MetricsError::ListenInvalid("forced add failure".into()))
        }
    }

    fn handler() -> MetricsHandler {
        // MetricsConfig 恰两字段——逐字段构造（needless_update 闸）。
        MetricsHandler::new(MetricsConfig {
            listen: "127.0.0.1:0".into(),
            tag: "metrics-rollback".into(),
        })
    }

    #[test]
    fn serve_outbound_failure_rolls_back_direct_listener_and_outbound() {
        let server = StubServer { serve_ok: false, stopped: AtomicBool::new(false) };
        let h = handler();
        h.start(&server, Arc::new(EmptyStats), None, &RecordingOutboundRegistrar::new())
            .expect_err("serve 失败必须上抛");
        assert!(
            server.stopped.load(std::sync::atomic::Ordering::SeqCst),
            "直连 listener 必须已回滚"
        );
        assert!(h.registered_outbound().is_none(), "失败的 outbound 不得登记");
    }

    #[test]
    fn registrar_add_failure_rolls_back_everything() {
        let server = StubServer { serve_ok: true, stopped: AtomicBool::new(false) };
        let h = handler();
        h.start(&server, Arc::new(EmptyStats), None, &FailingAddRegistrar)
            .expect_err("add 失败必须上抛");
        assert!(
            server.stopped.load(std::sync::atomic::Ordering::SeqCst),
            "直连 listener 必须已回滚"
        );
        assert!(h.registered_outbound().is_none(), "失败的 outbound 不得登记");
    }
}
