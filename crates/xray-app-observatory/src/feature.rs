//! ObservatoryFeature —— 将 Observatory app 接入 Feature 系统。
//!
//! 对应 Go `app/observatory/observer.go`：`Start()` 在 SubjectSelector 非空时
//! 启动 background 探测 goroutine；探测 IO（outbound.Manager 的 Select +
//! dispatcher dial）通过 [`Observer::start`] 的 trait 注入，实例装配阶段用
//! [`ObservatoryFeature::set_io`] 提供（对应 Go `New()` 里 RequireFeatures）。
//!
//! # 装配路径（bd issue f23r wiring 双断点修复）
//!
//! - 直接构造后手动 `set_io` 后 [`start`](Feature::start)； 适用测试。
//! - 通过 [`init_dependencies`](Feature::init_dependencies) 走 [`DepBag`]： Instance 装配期
//!   **恰好调用一次**（provider 就绪后、start 前），本方法从 bag 拿 `OutboundTagSelector` 后端注入
//!   [`RealOutboundSelector`]（**只 selector——GH #497 不再装直连 executor**；tag-aware executor
//!   须显式 `set_io`，生产装配面 functions.rs 在 bag 之前注入）。`bag.outbound_selector` 为
//!   `None`（proxyman 尚未装配） 时 fail-fast： `SubjectSelector` 非空但缺 IO → 返
//!   [`FeatureError::StartFailed`]； `SubjectSelector` 为空 → 与 Go observer.go:50 一致静默 no-op。

use std::sync::Arc;

use parking_lot::RwLock;
use xray_features::{DepBag, Feature, FeatureError, Result};

use crate::{
    config::ObservatoryConfig,
    observer::{Observer, OutboundSelector, ProbeExecutor, RealOutboundSelector},
};

/// Observatory app Feature 实现。包装 [`Observer`]。
pub struct ObservatoryFeature {
    observer: Observer,
    /// 受观察 outbound 的 selector（Go `outbound.HandlerSelector`）。
    selector: RwLock<Option<Arc<dyn OutboundSelector>>>,
    /// 探测 executor（**必须 tag-aware**——GH #497：装配兜底不再造直连
    /// `HttpProbeExecutor`，缺它 start 即 StartFailed）。
    executor: RwLock<Option<Arc<dyn ProbeExecutor>>>,
}

impl ObservatoryFeature {
    /// 从配置创建 ObservatoryFeature。
    ///
    /// P3-3：默认接通统一观测流出口（`xray_frame::observe::ObserveSink`，
    /// target `xray_frame::observatory`，secrets 空——探测事件 tag/URL/delay
    /// 不含密钥面）。conn_id 指纹命名空间 = `stable64("observatory")`，与装配
    /// 根监听地址派生的指纹空间分离。
    pub fn new(config: ObservatoryConfig) -> Self {
        let sink = Arc::new(xray_frame::observe::ObserveSink::new("observatory", Vec::new()));
        Self {
            observer: Observer::new(config).with_observe(sink),
            selector: RwLock::new(None),
            executor: RwLock::new(None),
        }
    }

    /// 获取内部 Observer 引用（读观测快照 / 上层桥接 ObservationProvider）。
    pub fn observer(&self) -> &Observer {
        &self.observer
    }

    /// 注入探测 IO（对应 Go `New()` 中 RequireFeatures 拿 outbound.Manager
    /// + dispatcher）。须在 `Feature::start` 前调用。
    ///
    /// 重复调用：后者覆盖前者（fail-fast 装配阶段使用）。
    pub fn set_io(&self, selector: Arc<dyn OutboundSelector>, executor: Arc<dyn ProbeExecutor>) {
        *self.selector.write() = Some(selector);
        *self.executor.write() = Some(executor);
    }
}

impl Feature for ObservatoryFeature {
    fn feature_name(&self) -> &'static str {
        "observatory"
    }

    /// 对应 Go `Observer.Start()`（observer.go:49-55）：SubjectSelector 非空时
    /// 启动 background 探测循环。
    ///
    /// # 行为变化（bd issue f23r）
    ///
    /// 旧版：未注入 IO 时 `tracing::warn!` + `Ok(())`（探测静默失败）。
    /// 新版：`SubjectSelector` 非空但缺 IO → 返 [`FeatureError::StartFailed`]，
    /// 让 Instance 装配失败早暴露；`SubjectSelector` 空 → 静默 no-op（与 Go
    /// observer.go:50 一致，避免空配置误报）。
    fn start(&self) -> Result<()> {
        // 与 Go observer.go:50 一致：subject_selector 空时 background 永不启动，
        // 这里同样不报错（配置语义合法，只是没活可干）。
        if self.observer.config().subject_selector.is_empty() {
            return Ok(());
        }

        let selector = self.selector.read().clone();
        let executor = self.executor.read().clone();
        match (selector, executor) {
            (Some(selector), Some(executor)) => {
                self.observer.start(selector, executor).map_err(|e| FeatureError::StartFailed {
                    name: "observatory",
                    message: e.to_string(),
                })
            },
            (Some(_), None) => Err(FeatureError::StartFailed {
                name: "observatory",
                message: "no tag-aware probe executor injected (GH #497: assembly fallback \
                          never builds a direct-network executor; call set_io or inject a \
                          dispatcher-backed executor before start)"
                    .to_string(),
            }),
            (None, _) => Err(FeatureError::StartFailed {
                name: "observatory",
                message: "selector/executor not injected (call set_io before start, \
                          or wire init_dependencies with DepBag.outbound_selector)"
                    .to_string(),
            }),
        }
    }

    fn close(&self) -> Result<()> {
        self.observer
            .close()
            .map_err(|e| FeatureError::CloseFailed { name: "observatory", message: e.to_string() })
    }

    /// 装配阶段依赖注入（兜底）：bag 提供 `OutboundTagSelector` 时注入
    /// [`RealOutboundSelector`]——**只注入 selector，不装直连 executor**
    /// （GH #497：Go plain Observatory 每次探测都走
    /// `tagged.Dialer(ctx, dispatcher, dest, outbound)`；直连兜底会把本机网络
    /// 状况冒充成每个 selected outbound 的健康度。tag-aware executor 须显式
    /// `set_io` 注入（生产装配面 = xray-core functions.rs 在 bag 之前注入
    /// `RealOutboundProbeExecutor`），缺席时 [`start`](Self::start) StartFailed
    /// 点名缺 executor）。
    ///
    /// 每个 Instance 装配**恰好调用一次**（GH #655），bag 即最终快照。
    /// 已显式注入的面不覆盖。
    ///
    /// `bag.outbound_selector` 为 `None` 时**不注入也不报错**——start 阶段
    /// 由 [`start`](Self::start) 负责 fail-fast 决策（IO 缺失 + selector 非空
    /// → StartFailed）。
    fn init_dependencies(&self, deps: &DepBag) -> Result<()> {
        let Some(backend) = deps.outbound_selector.clone() else {
            return Ok(());
        };
        self.selector.write().get_or_insert(Arc::new(RealOutboundSelector::with_selector(backend)));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use super::*;
    use crate::observer::{CountingProbeExecutor, NoopOutboundSelector};

    fn fast_cfg() -> ObservatoryConfig {
        ObservatoryConfig {
            subject_selector: vec!["a".into()],
            probe_interval: 50_000_000, // 50ms（单位 ns，GH #512）
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn feature_start_spawns_probe_loop() {
        let f = ObservatoryFeature::new(fast_cfg());
        let executor = Arc::new(CountingProbeExecutor::new(true));
        f.set_io(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), executor.clone());
        f.start().unwrap();
        assert!(f.observer().is_started());
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            executor.count() >= 1,
            "probe loop should run after Feature::start, got {}",
            executor.count()
        );
        let obs = f.observer().get_observation();
        assert!(obs.status.iter().any(|s| s.outbound_tag == "a" && s.alive));
    }

    #[tokio::test]
    async fn feature_close_cancels_probe_loop() {
        let f = ObservatoryFeature::new(fast_cfg());
        let executor = Arc::new(CountingProbeExecutor::new(true));
        f.set_io(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), executor.clone());
        f.start().unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(executor.count() >= 1);
        f.close().unwrap();
        let frozen = executor.count();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(executor.count(), frozen, "probe loop must stop after Feature::close");
    }

    #[tokio::test]
    async fn feature_start_without_io_fails_fast_when_selector_nonempty() {
        // bd f23r：未 set_io + subject_selector 非空 → 返 StartFailed，
        // 旧版返回 Ok + warn 静默失败。改 fail-fast 让装配错误早暴露。
        let f = ObservatoryFeature::new(fast_cfg());
        let err = f.start().expect_err("start must fail without set_io");
        match err {
            xray_features::FeatureError::StartFailed { name, .. } => {
                assert_eq!(name, "observatory");
            },
            other => panic!("unexpected error variant: {other:?}"),
        }
        assert!(!f.observer().is_started());
    }

    #[tokio::test]
    async fn feature_init_dependencies_with_only_selector_fails_start() {
        // bd f23r + GH #497：init_dependencies(bag) + bag.outbound_selector=Some
        // → 只注入 selector，start 必须 StartFailed（点名缺 tag-aware executor）；
        // 显式 set_io 后 start 正常、二次 init 不覆盖。
        use xray_features::{DepBag, OutboundTagSelector};

        struct EchoSelector;
        impl OutboundTagSelector for EchoSelector {
            fn select_by_prefix(&self, prefixes: &[String]) -> Vec<String> {
                prefixes.to_vec()
            }
        }

        // 60s（ns）长间隔防探测（仅验装配语义）。
        let cfg = ObservatoryConfig {
            subject_selector: vec!["node1".into()],
            probe_url: "http://127.0.0.1:1/".into(), // 必连失败
            probe_interval: 60_000_000_000,
            ..Default::default()
        };
        let f = ObservatoryFeature::new(cfg);
        let bag = DepBag::new()
            .with_outbound_selector(Arc::new(EchoSelector) as Arc<dyn OutboundTagSelector>);
        f.init_dependencies(&bag).expect("dependency injection should succeed");
        let err =
            f.start().expect_err("selector alone must NOT install a direct executor (GH #497)");
        let xray_features::FeatureError::StartFailed { message, .. } = err else {
            panic!("expected StartFailed");
        };
        assert!(message.contains("executor"), "错误必须点名缺 executor：{message}");

        // 显式注入 tag-aware executor 后 start 正常；二次 init 不覆盖。
        let executor: Arc<dyn ProbeExecutor> =
            Arc::new(crate::observer::FixedProbeExecutor::new().with_result(
                "node1",
                crate::config::ProbeResult {
                    alive: true,
                    delay: 5,
                    last_error_reason: String::new(),
                },
            ));
        f.set_io(Arc::new(NoopOutboundSelector::new(vec!["node1".into()])), executor);
        f.init_dependencies(&bag).expect("second pass must not overwrite explicit set_io");
        f.start().expect("start with injected executor must succeed");
        assert!(f.observer().is_started());
        f.close().expect("close");
    }

    #[tokio::test]
    async fn feature_init_dependencies_without_backend_no_op() {
        // bag.outbound_selector=None → 不注入 IO，start 仍 fail-fast。
        use xray_features::DepBag;
        let f = ObservatoryFeature::new(fast_cfg());
        f.init_dependencies(&DepBag::new()).expect("empty bag is legal at assembly");
        let err = f.start().expect_err("start must still fail with no backend in bag");
        assert!(matches!(
            err,
            xray_features::FeatureError::StartFailed { name: "observatory", message: _ }
        ));
    }

    #[tokio::test]
    async fn feature_explicit_set_io_overrides_init_dependencies() {
        // 已 set_io → init_dependencies 不覆盖（显式优先）。
        use xray_features::{DepBag, OutboundTagSelector};

        use crate::observer::FixedProbeExecutor;
        struct BoomSelector;
        impl OutboundTagSelector for BoomSelector {
            fn select_by_prefix(&self, _p: &[String]) -> Vec<String> {
                panic!("init_dependencies should not call this when set_io is already set")
            }
        }
        let f = ObservatoryFeature::new(fast_cfg());
        let exec = Arc::new(FixedProbeExecutor::new().with_result(
            "a",
            crate::config::ProbeResult { alive: true, delay: 5, last_error_reason: String::new() },
        ));
        f.set_io(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), exec.clone());
        f.init_dependencies(&DepBag::new().with_outbound_selector(
            Arc::new(BoomSelector) as Arc<dyn xray_features::OutboundTagSelector>
        ))
        .expect("explicit set_io wins, injection is a no-op");
        f.start().unwrap();
        assert!(f.observer().is_started());
    }

    #[tokio::test]
    async fn feature_start_empty_subject_selector_noop() {
        // Go observer.go:50：SubjectSelector 空 → 不启动 background
        let cfg = ObservatoryConfig { probe_interval: 50_000_000, ..Default::default() };
        let f = ObservatoryFeature::new(cfg);
        let executor = Arc::new(CountingProbeExecutor::new(true));
        f.set_io(Arc::new(NoopOutboundSelector::new(vec!["a".into()])), executor.clone());
        f.start().unwrap();
        assert!(!f.observer().is_started());
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(executor.count(), 0);
    }
}
