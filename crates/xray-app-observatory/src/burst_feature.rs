//! BurstObservatoryFeature —— 将 burst Observatory app 接入 Feature 系统。
//!
//! 对应 Go `app/observatory/burst/burstobserver.go`：`Start()` 在
//! `SubjectSelector` 非空时启动 background 探测循环。
//!
//! IO 注入：
//! - selector：`set_outbound_selector` / `init_dependencies` 注入 outbound 表视图，
//!   [`BurstObservatoryFeature::start`] 用它构造 selector 闭包——每轮把 `subject_selector`
//!   前缀解析成当前 tag 列表（Go `SubjectSelector` 语义）。
//! - executor：通过 `set_io` 在装配阶段注入 （对应 Go `New()` 中 RequireFeatures 拿
//!   outbound.Manager + dispatcher）。
//!
//! `set_io` 注入后 `start` 启动 `BurstObserver::start_scheduler`。
//! 未注入时 `start` 返 StartFailed——让 Instance 装配失败早暴露（f23r 模式）。

use std::sync::Arc;

use parking_lot::Mutex;
use xray_features::{DepBag, Feature, FeatureError, OutboundTagSelector, Result};

use crate::{
    burst::{BurstObserver, HealthPingConfig, HealthPingSettings, burst_observer::TagSelector},
    error::ObservatoryError,
    observer::ProbeExecutor,
};

/// Burst Observatory app Feature 实现。包装 [`BurstObserver`] + 调度 IO。
pub struct BurstObservatoryFeature {
    observer: Arc<BurstObserver>,
    /// 受观察 outbound 的**前缀**列表（Go `Config.SubjectSelector`）。
    subject_selector: Vec<String>,
    /// outbound 表视图（Go `outbound.Manager` 的 `HandlerSelector`）：每轮把
    /// `subject_selector` 解析成当前 tag 列表，运行中增删的 outbound 即时生效。
    tag_selector: Mutex<Option<Arc<dyn OutboundTagSelector>>>,
    /// 探测 executor，set_io 注入后 start 才启动循环。
    executor: Mutex<Option<Arc<dyn ProbeExecutor>>>,
}

impl BurstObservatoryFeature {
    /// `subject_selector` 对应 Go `Config.SubjectSelector`（数组，bd z9ma；
    /// 此前是 `SubjectSelector[0]` 单值方言）。空列表 = 观测器 no-op
    /// （与 Go burstobserver.go:69 一致）。
    /// `ping_config` 是 JSON Value（BurstObservatoryConfig.ping_config），
    /// 反序列化为 [`HealthPingConfig`] 后用 [`HealthPingSettings::from_config`]
    /// 归一化（默认值/最小约束）。
    ///
    /// `ping_config` 缺失 → `Err`（对应 Go `BurstObservatoryConfig.Build`
    /// infra/conf/observatory.go:30-32 的硬错，文案 `BurstObservatory requires a
    /// valid pingConfig`）；此前静默走默认会让观测循环跑在未经配置的默认探测 URL 上。
    /// 字段类型非法 / Go duration 字符串解析不了 / 非对象 → 同样 `Err` 并点名出错字段
    /// （Go 在 JSON 解码期即硬错：infra/conf/router_strategy.go:47-54 的字段类型 +
    /// duration.go:18-34 只接受 duration 字符串）。
    pub fn new(
        subject_selector: Vec<String>,
        ping_config: Option<&serde_json::Value>,
    ) -> std::result::Result<Self, ObservatoryError> {
        let Some(ping_config) = ping_config else {
            return Err(ObservatoryError::InvalidConfig(
                "burstObservatory requires a valid pingConfig".to_string(),
            ));
        };
        // Go JSON 解码对类型偏差硬错（`cannot unmarshal string into Go struct
        // field ...pingConfig.interval`；router_strategy.go:47-54 +
        // duration.go:18-34）——不回退默认值，否则观测循环跑在用户没配的
        // destination/采样数上（bd bbhu0）。
        let hp_config =
            serde_json::from_value::<HealthPingConfig>(ping_config.clone()).map_err(|e| {
                ObservatoryError::InvalidConfig(match offending_ping_config_field(ping_config) {
                    Some(field) => {
                        format!("invalid burstObservatory pingConfig field `{field}`: {e}")
                    },
                    None => format!("invalid burstObservatory pingConfig: {e}"),
                })
            })?;
        let settings = HealthPingSettings::from_config(Some(&hp_config));
        settings.validate()?;
        Ok(Self {
            observer: Arc::new(BurstObserver::new(settings)?),
            subject_selector,
            tag_selector: Mutex::new(None),
            executor: Mutex::new(None),
        })
    }

    /// 获取内部 BurstObserver 引用（读观测快照）。
    pub fn observer(&self) -> &Arc<BurstObserver> {
        &self.observer
    }

    /// 注入探测 executor（对应 Go `New()` 中 RequireFeatures 拿 dispatcher）。
    /// 须在 `Feature::start` 前调用。
    pub fn set_io(&self, executor: Arc<dyn ProbeExecutor>) {
        *self.executor.lock() = Some(executor);
    }

    /// 注入 outbound 表视图（对应 Go `New()` 中 RequireFeatures 拿到的
    /// outbound.Manager；`Select` 每次读 live `taggedHandler`，见
    /// app/proxyman/outbound/outbound.go:164-187）。scheduler 每轮经它把
    /// `subject_selector` 前缀解析成当前 tag 列表。须在 `Feature::start` 前调用。
    pub fn set_outbound_selector(&self, selector: Arc<dyn OutboundTagSelector>) {
        *self.tag_selector.lock() = Some(selector);
    }
}

/// serde 派生反序列化的错误不带字段名；整体解析失败后逐键用同一反序列化器重放，
/// 定位出错的键（字段彼此独立，单键解析失败即该键非法）。
fn offending_ping_config_field(ping_config: &serde_json::Value) -> Option<String> {
    let entries = ping_config.as_object()?;
    entries
        .iter()
        .find(|(key, value)| {
            let single = std::iter::once(((*key).clone(), (*value).clone()));
            serde_json::from_value::<HealthPingConfig>(single.collect()).is_err()
        })
        .map(|(key, _)| key.clone())
}

impl Feature for BurstObservatoryFeature {
    fn feature_name(&self) -> &'static str {
        "burstObservatory"
    }

    /// 对应 Go `burstobserver.go:68-82 Start()`：
    /// - `SubjectSelector` 空 → 静默 no-op（Go `len(SubjectSelector) != 0` 才起调度，
    ///   burstobserver.go:69；与 Go observer.go:50 一致）。
    /// - `SubjectSelector` 非空但未注入 executor / outbound 表视图 → StartFailed （f23r 模式；Go 缺
    ///   outbound.Manager 时 `New()` 的 RequireFeatures 直接报错， burstobserver.go:95-101）。
    /// - 正常启动 → `BurstObserver::start_scheduler` 进入循环。
    fn start(&self) -> Result<()> {
        if self.subject_selector.is_empty() {
            return Ok(()); // 与 Go burstobserver.go:69/observer.go:50 一致
        }

        let executor = self.executor.lock().clone();
        let tag_selector = self.tag_selector.lock().clone();
        let (Some(executor), Some(tag_selector)) = (executor, tag_selector) else {
            return Err(FeatureError::StartFailed {
                name: "burstObservatory",
                message: "tag-aware probe executor and/or outbound selector not injected \
                          (call set_io + set_outbound_selector before start; GH #446: \
                          init_dependencies never installs a direct probe executor fallback)"
                    .to_string(),
            });
        };
        // Go burstobserver.go:71-79：每轮 `Select(o.config.SubjectSelector)`——前缀
        // 对 live outbound 表解析（proxyman/outbound/outbound.go:164-187），不是
        // 启动时的字面量快照。
        let subject = self.subject_selector.clone();
        let selector: TagSelector = Arc::new(move || tag_selector.select_by_prefix(&subject));
        self.observer.clone().start_scheduler(selector, executor);
        Ok(())
    }

    fn close(&self) -> Result<()> {
        // GH #329：返回前取消并排空在途 probe；超时仍有残留显式 CloseFailed
        // （不把未排空报成已停）。
        self.observer.stop_scheduler_draining().map_err(|e| FeatureError::CloseFailed {
            name: "burstObservatory",
            message: e.to_string(),
        })
    }

    /// bd 2umqf：装配阶段接线（对应 Go RequireFeatures 拿 outbound.Manager +
    /// dispatcher）。每个 Instance 装配**恰好调用一次**（GH #655）：
    /// - `outbound_selector` 到场即存为 outbound 表视图（已显式注入的不覆盖）。
    ///
    /// GH #446：**不再装直连 probe executor 兜底**——Go burst HealthPing 每次
    /// 探测都走 `tagged.Dialer(ctx, dispatcher, dest, handler)`，直连兜底会把
    /// 本机网络状况冒充成每个 outbound 的健康度。只拿到 selector 而 executor
    /// 缺席时，[`Feature::start`](Self::start) 维持既有 StartFailed（点名缺
    /// tag-aware executor）——宿主要么显式注入，要么由生产装配面
    /// （xray-core functions.rs，bag 之前 `set_io` 注入
    /// [`RealOutboundProbeExecutor`](crate::observer::RealOutboundProbeExecutor)）
    /// 供给，且显式注入优先、装配不覆盖。
    fn init_dependencies(&self, deps: &DepBag) -> Result<()> {
        let Some(backend) = deps.outbound_selector.clone() else {
            return Ok(());
        };
        self.tag_selector.lock().get_or_insert(backend);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use super::*;
    use crate::{
        config::ProbeResult,
        observer::{FixedProbeExecutor, GateProbe},
    };

    /// 最小合法 pingConfig：destination 指向本地必败端口，探测循环不碰外网。
    fn ping_json() -> serde_json::Value {
        serde_json::json!({
            "destination": "http://127.0.0.1:1/",
            "interval": 3_600_000_000_000i64,
            "timeout": 500_000_000i64,
        })
    }

    #[test]
    fn extreme_interval_sampling_overflow_is_rejected() {
        let ping = serde_json::json!({
            "destination": "http://127.0.0.1:1/",
            "interval": i64::MAX / 2,
            "samplingCount": 10,
            "timeout": 500_000_000i64,
        });
        let err = match BurstObservatoryFeature::new(vec!["out-a".to_string()], Some(&ping)) {
            Ok(_) => panic!("overflowing interval * sampling_count must be rejected"),
            Err(e) => e,
        };
        assert!(matches!(err, ObservatoryError::InvalidConfig(_)), "got: {err}");
    }

    #[test]
    fn new_missing_ping_config_is_rejected() {
        // Go BurstObservatoryConfig.Build（infra/conf/observatory.go:30-32）硬错拒启。
        let err = match BurstObservatoryFeature::new(vec!["out-a".to_string()], None) {
            Ok(_) => panic!("missing pingConfig must be rejected"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("pingConfig"),
            "error must name the missing field, got: {err}"
        );
    }

    #[test]
    fn new_empty_subject_noop() {
        let f =
            BurstObservatoryFeature::new(Vec::new(), Some(&ping_json())).expect("valid pingConfig");
        assert!(f.start().is_ok(), "empty subject → noop");
    }

    #[test]
    fn start_without_executor_fails() {
        let f = BurstObservatoryFeature::new(vec!["out-a".to_string()], Some(&ping_json()))
            .expect("valid pingConfig");
        let err = f.start().expect_err("must fail without executor");
        assert!(matches!(err, FeatureError::StartFailed { .. }));
    }

    #[test]
    fn feature_name_is_burst_observatory() {
        let f =
            BurstObservatoryFeature::new(Vec::new(), Some(&ping_json())).expect("valid pingConfig");
        assert_eq!(f.feature_name(), "burstObservatory");
    }

    #[tokio::test]
    async fn start_with_executor_runs_scheduler() {
        let f = BurstObservatoryFeature::new(vec!["out-a".to_string()], Some(&ping_json()))
            .expect("valid pingConfig");
        let executor: Arc<dyn ProbeExecutor> = Arc::new(FixedProbeExecutor::new().with_result(
            "out-a",
            ProbeResult { alive: true, delay: 100, last_error_reason: String::new() },
        ));
        f.set_io(executor);
        f.set_outbound_selector(Arc::new(LiveTags::new(vec!["out-a"])));
        f.start().expect("with executor should start");
        assert!(f.observer.is_scheduler_running());
        f.close().expect("close");
        assert!(!f.observer.is_scheduler_running());
    }

    #[test]
    fn new_with_ping_config_applies_settings() {
        let ping = serde_json::json!({
            "destination": "https://custom.test/204",
            "interval": 15_000_000_000i64,
            "samplingCount": 5,
            "timeout": 3_000_000_000i64,
            "httpMethod": "GET",
        });
        let f = BurstObservatoryFeature::new(vec!["out-a".to_string()], Some(&ping))
            .expect("valid pingConfig");
        let s = f.observer.settings();
        assert_eq!(s.destination, "https://custom.test/204");
        assert_eq!(s.interval, 15_000_000_000);
        assert_eq!(s.timeout, 3_000_000_000);
        assert_eq!(s.http_method, "GET");
    }

    struct NoTags;
    impl xray_features::OutboundTagSelector for NoTags {
        fn select_by_prefix(&self, _prefixes: &[String]) -> Vec<String> {
            Vec::new()
        }
    }

    /// bd 2umqf + GH #446：init_dependencies 只接 selector（**不再装直连
    /// executor 兜底**）——bag 只带 outbound_selector 时 start 必须 StartFailed
    /// 点名缺 tag-aware executor；显式 set_io 后 init 不覆盖、start 正常。
    #[tokio::test]
    async fn init_dependencies_with_only_selector_fails_start_until_executor_injected() {
        let f = BurstObservatoryFeature::new(vec!["out-a".to_string()], Some(&ping_json()))
            .expect("valid pingConfig");

        let sel: Arc<dyn xray_features::OutboundTagSelector> = Arc::new(NoTags);
        let bag = xray_features::DepBag::new().with_outbound_selector(sel);
        f.init_dependencies(&bag).expect("dependency injection should succeed");
        let err = f
            .start()
            .expect_err("selector alone must NOT install a direct probe executor (GH #446)");
        let FeatureError::StartFailed { message, .. } = err else {
            panic!("expected StartFailed");
        };
        assert!(message.contains("executor"), "错误必须点名缺 executor：{message}");

        // 显式注入 tag-aware executor 后 start 正常；init_dependencies 不覆盖。
        let executor: Arc<dyn ProbeExecutor> = Arc::new(FixedProbeExecutor::new().with_result(
            "out-a",
            crate::config::ProbeResult { alive: true, delay: 5, last_error_reason: String::new() },
        ));
        f.set_io(executor);
        f.init_dependencies(&bag).expect("second pass must not overwrite explicit set_io");
        f.start().expect("start with injected executor must succeed");
        assert!(f.observer.is_scheduler_running());
        f.close().expect("close");
    }

    #[test]
    fn init_dependencies_without_selector_stays_unwired() {
        let f = BurstObservatoryFeature::new(vec!["out-a".to_string()], Some(&ping_json()))
            .expect("valid pingConfig");
        f.init_dependencies(&xray_features::DepBag::new()).expect("empty bag is legal at assembly");
        let err = f.start().expect_err("no selector → no executor → StartFailed");
        assert!(matches!(err, FeatureError::StartFailed { .. }));
    }

    /// bd bbhu0（GH #318）：pingConfig 类型非法 = Go JSON 解码硬错（`cannot unmarshal
    /// string into Go struct field ...pingConfig.interval`）——此前 warn 后回退默认探测
    /// 参数，观测循环跑在用户没配的 destination/采样数上。错误须点名出错字段。
    #[test]
    fn new_with_unparseable_ping_config_is_rejected_naming_the_field() {
        for (bad, field) in [
            (serde_json::json!({"interval": "not-a-duration", "samplingCount": 5}), "interval"),
            (
                serde_json::json!({"destination": "http://127.0.0.1:1/", "sampling": "five"}),
                "sampling",
            ),
            (serde_json::json!("http://127.0.0.1:1/"), "pingConfig"),
        ] {
            let err = match BurstObservatoryFeature::new(vec!["out-a".to_string()], Some(&bad)) {
                Ok(_) => panic!("unparseable pingConfig must be rejected: {bad}"),
                Err(e) => e,
            };
            assert!(matches!(err, ObservatoryError::InvalidConfig(_)), "got: {err}");
            assert!(
                err.to_string().contains(field),
                "error must name the offending field `{field}`, got: {err}"
            );
        }
    }

    /// 可变的 outbound tag 表（对应 `outbound.Manager.taggedHandler` 的运行中增删）+
    /// 生产 `OhmTagSelector` 同款前缀过滤。scheduler 每轮恰好选择一次 ⇒
    /// `select_calls` 即已触达轮次的读数。
    struct LiveTags {
        tags: Mutex<Vec<String>>,
        select_calls: AtomicUsize,
        selected: tokio::sync::Notify,
    }

    impl LiveTags {
        fn new(tags: Vec<&str>) -> Self {
            Self {
                tags: Mutex::new(tags.into_iter().map(str::to_string).collect()),
                select_calls: AtomicUsize::new(0),
                selected: tokio::sync::Notify::new(),
            }
        }

        /// 等到 scheduler 第 n 次选择。`advance` 只拨快虚拟钟，到期定时器要到
        /// 运行时 park 时才派发 ⇒ 必须真挂起；current_thread 运行时下 select
        /// 计数与 round spawn 在主循环同一 poll 内同步完成 ⇒ 返回时该轮已起，
        /// 探测落地由 `wait_probe_count` 冻结钟收齐（bd 4vksn）。
        async fn wait_for_select_call(&self, n: usize) {
            while self.select_calls.load(Ordering::SeqCst) < n {
                self.selected.notified().await;
            }
        }
    }

    impl xray_features::OutboundTagSelector for LiveTags {
        fn select_by_prefix(&self, prefixes: &[String]) -> Vec<String> {
            self.select_calls.fetch_add(1, Ordering::SeqCst);
            self.selected.notify_waiters();
            self.tags
                .lock()
                .iter()
                .filter(|tag| prefixes.iter().any(|prefix| tag.starts_with(prefix.as_str())))
                .cloned()
                .collect()
        }
    }

    /// 按调用顺序记录被探测的 tag。
    struct RecordingExecutor(Mutex<Vec<String>>);

    impl ProbeExecutor for RecordingExecutor {
        fn probe(&self, tag: &str) -> ProbeResult {
            self.0.lock().push(tag.to_string());
            ProbeResult { alive: true, delay: 1, last_error_reason: String::new() }
        }
    }

    /// 每轮只探一次（`sampling` = 1）：探测序列即「轮次 → 受观察对象」的直接读数。
    fn tick_ping_json() -> serde_json::Value {
        serde_json::json!({
            "destination": "http://127.0.0.1:1/",
            "interval": "10s",
            "sampling": 1,
            "timeout": "500ms",
        })
    }

    /// 等到第 n 条探测落地。**冻结钟轮询，不推进虚拟钟**——bd 4vksn 根因：探测
    /// 在 blocking 线程落地，1ms 虚拟步进会把线程时滞折算成虚拟时间越冲，越过
    /// 下一轮 tick 边界后该轮用旧 tags 起轮（幻影探测，[a,a,a,b,b] 偶发红）。
    /// 调用点保证本轮 spread 定时器已到期（deadline 严格 `< interval`，由各
    /// advance 处注释论证），剩下的只有线程时滞 ⇒ yield + 真实短睡轮询，
    /// 20s 真实预算上限防死循环。
    async fn wait_probe_count(recorded: &Mutex<Vec<String>>, n: usize) {
        for _ in 0..20_000 {
            if recorded.lock().len() >= n {
                return;
            }
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("probe #{n} never recorded");
    }

    /// 等到观测快照恰为 `expected`（本轮 run_round 的轮末 cleanup 已落表）。
    /// 同为冻结钟轮询——推进虚拟钟等 cleanup 会越过下一 tick 边界（bd 4vksn）。
    async fn wait_observation(f: &BurstObservatoryFeature, expected: &[&str]) -> Vec<String> {
        let expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        for _ in 0..20_000 {
            let observed: Vec<String> =
                f.observer().get_observation().status.into_iter().map(|s| s.outbound_tag).collect();
            if observed == expected {
                return observed;
            }
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("observation never reached {expected:?} (round-end cleanup did not land)");
    }

    /// bd 1z8m5（GH #440）：`subjectSelector` 是**前缀**，每轮对 live outbound 表解析
    /// （Go burstobserver.go:71-75 每轮 `Select(o.config.SubjectSelector)`）。此前
    /// selector 是 `subject_selector.clone()` 固定快照 ⇒ 字面量 `"proxy-"` 被当成 tag
    /// 探测，前缀永不匹配，outbound 增删对探测对象零影响。
    ///
    /// 虚拟时间（start_paused）驱动 ticker：interval 下限 10s（Go 同款），不真实等待。
    /// bd 4vksn：同步改**轮次驱动**——tags 变更先于会触发下一 tick 的推进，探测
    /// 落地一律冻结钟轮询；1ms 虚拟步进会把 blocking 线程时滞折算成虚拟越冲，
    /// 越过 tick 边界让下一轮读到旧 tags（幻影轮 → [a,a,a,b,b] 偶发红）。
    #[tokio::test(start_paused = true)]
    async fn burst_selector_prefix_matches_live_outbounds() {
        let backend: Arc<LiveTags> = Arc::new(LiveTags::new(vec!["proxy-a"]));
        let f = BurstObservatoryFeature::new(vec!["proxy-".to_string()], Some(&tick_ping_json()))
            .expect("valid pingConfig");
        let executor = Arc::new(RecordingExecutor(Mutex::new(Vec::new())));
        f.set_io(executor.clone());
        f.init_dependencies(&xray_features::DepBag::new().with_outbound_selector(backend.clone()))
            .expect("dependency injection should succeed");
        let probed = || executor.0.lock().clone();

        // 初始快测（GH #311 起为托管后台任务，start 不再被探测拖住）：前缀
        // 解析到 live 表里的 proxy-a。时钟未动 ⇒ 首个计划轮（GH #312：tick@0
        // 立即起轮）的 spread 定时器未到期，探测数到 1 即断言。
        f.start().expect("start");
        wait_probe_count(&executor.0, 1).await;
        assert_eq!(probed(), vec!["proxy-a"], "前缀命中 live tag，而非字面量 proxy-");

        // advance(10s) 同时到期 R1 的 spread 定时器（deadline 严格 < interval）
        // 与 tick@10 ⇒ 首个计划轮起轮（tags 仍 [a]，本段共 3 次 a 探测）。
        tokio::time::advance(Duration::from_secs(10)).await;
        backend.wait_for_select_call(3).await;

        // 运行中摘除 proxy-a、上线 proxy-b：变更先于会触发 tick@20 的推进 ⇒
        // 该轮（3dkvq GH #310：采样在 [0, interval) 随机铺开）必读到新表；
        // 旧两轮探测的 deadline 已随上面两次推进全部到期，冻结钟收齐记录。
        *backend.tags.lock() = vec!["proxy-b".to_string()];
        tokio::time::advance(Duration::from_secs(10)).await;
        backend.wait_for_select_call(4).await;
        wait_probe_count(&executor.0, 3).await;
        assert_eq!(probed(), vec!["proxy-a", "proxy-a", "proxy-a"]);

        // R3（tick@20 起，tags=[b]）的 spread deadline ∈ (20, 30)：推进到
        // tick@30 前 1ns 必到期、必不触发下一轮；冻结钟收记录后等轮末 cleanup
        // 落表再读快照——推进等收尾会越过 tick@30（bd 4vksn 幻影轮来源）。
        tokio::time::advance(Duration::from_secs(10) - Duration::from_nanos(1)).await;
        wait_probe_count(&executor.0, 4).await;
        assert_eq!(
            probed(),
            vec!["proxy-a", "proxy-a", "proxy-a", "proxy-b"],
            "摘除的 tag 下一轮不再探"
        );
        let observed = wait_observation(&f, &["proxy-b"]).await;
        assert_eq!(observed, vec!["proxy-b"], "cleanup 后快照只剩当前受观察 tag");

        // 全部摘除 → 该轮零探测（本次推进触发 tick@30，tags 已在上方清空）。
        backend.tags.lock().clear();
        tokio::time::advance(Duration::from_secs(10)).await;
        backend.wait_for_select_call(5).await;
        assert_eq!(
            probed(),
            vec!["proxy-a", "proxy-a", "proxy-a", "proxy-b"],
            "无匹配 tag 的轮次不探测"
        );

        // 重新上线 → 恢复探测。advance 先拨钟到目标值再处理到期定时器 ⇒ 须用
        // 1ns 微推进让 tick@40 恰在整点被处理（R5 的 spread 窗口落回 [40, 50)
        // 区间），再推进到 tick@50 前 1ns：R5 的 spread deadline 严格 < interval
        // 必到期、下一轮必不触发，冻结钟收齐后断言完整精确序列。
        *backend.tags.lock() = vec!["proxy-a".to_string()];
        tokio::time::advance(Duration::from_nanos(1)).await;
        backend.wait_for_select_call(6).await;
        tokio::time::advance(Duration::from_secs(10) - Duration::from_nanos(1)).await;
        wait_probe_count(&executor.0, 5).await;
        assert_eq!(probed(), vec!["proxy-a", "proxy-a", "proxy-a", "proxy-b", "proxy-a"]);
        f.close().expect("close");
    }

    #[tokio::test]
    async fn start_without_outbound_selector_fails() {
        // 前缀 subject 离开 outbound 表视图无法解析——缺 selector 即 fail-fast，
        // 不回退成字面量 tag（那正是 GH #440 的旧缺陷）。对应 Go `New()` 缺
        // outbound.Manager 时 RequireFeatures 硬错（burstobserver.go:95-101）。
        let f = BurstObservatoryFeature::new(vec!["proxy-".to_string()], Some(&tick_ping_json()))
            .expect("valid pingConfig");
        f.set_io(Arc::new(FixedProbeExecutor::new()));
        let err = f.start().expect_err("must fail without outbound selector");
        assert!(matches!(err, FeatureError::StartFailed { .. }));
    }

    /// GH #329：Feature::close 返回前取消并排空在途 probe；取消的探测不得写样本。
    #[tokio::test]
    async fn feature_close_cancels_and_drains_inflight_probe() {
        let f = BurstObservatoryFeature::new(vec!["out-a".to_string()], Some(&tick_ping_json()))
            .expect("valid pingConfig");
        let probe = GateProbe::new();
        let exec: Arc<dyn ProbeExecutor> = probe.clone();
        f.set_io(exec);
        f.set_outbound_selector(Arc::new(LiveTags::new(vec!["out-a"])));
        f.start().expect("start");
        for _ in 0..100_000 {
            if probe.started() >= 1 {
                break;
            }
            tokio::task::yield_now().await;
            std::thread::yield_now();
        }
        assert!(probe.started() >= 1, "initial burst probe must start");

        let result = f.close();
        let finished_at_return = probe.finished();
        let cancelled_at_return = probe.cancelled();
        probe.release(); // RED 清理：旧实现不取消时放行阻塞探测
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        assert!(result.is_ok(), "feature close must drain cancellable probe: {result:?}");
        assert!(cancelled_at_return >= 1, "feature close must cancel in-flight probe");
        assert!(
            finished_at_return >= 1,
            "feature close must await probe termination before returning"
        );
        assert!(!f.observer().is_scheduler_running());
        assert!(
            f.observer().get_observation().status.is_empty(),
            "cancelled probe must not publish a sample"
        );
    }
}
