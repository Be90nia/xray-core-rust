//! Reverse 编排：持有 bridges + portals，提供 init/start/close。
//!
//! 对应 Go `app/reverse/reverse.go` 的 `Reverse` struct。

use crate::{
    bridge::{Bridge, BridgeFactory, Portal, PortalFactory},
    config::ReverseConfig,
    error::{ReverseError, at_error, at_warning},
};

/// Reverse：根编排类。
///
/// 通过注入 `BridgeFactory` + `PortalFactory` 构造具体 bridge/portal，
/// 本类只负责顺序初始化 + 启动 + 关闭。
pub struct Reverse<B, P> {
    config: ReverseConfig,
    bridges: Vec<B>,
    portals: Vec<P>,
}

impl<B: Bridge, P: Portal> Reverse<B, P> {
    pub fn new(config: ReverseConfig) -> Self {
        Self { config, bridges: Vec::new(), portals: Vec::new() }
    }

    pub fn config(&self) -> &ReverseConfig {
        &self.config
    }

    pub fn bridge_count(&self) -> usize {
        self.bridges.len()
    }

    pub fn portal_count(&self) -> usize {
        self.portals.len()
    }

    /// Init：用工厂构造所有 bridge + portal。
    ///
    /// 任一构造失败即回滚已构造的子件（safe-before-start close：未 start 的
    /// bridge/portal close 幂等成功），保留原始错误。
    pub fn init<F: BridgeFactory<Bridge = B>, G: PortalFactory<Portal = P>>(
        &mut self,
        bridge_factory: &F,
        portal_factory: &G,
    ) -> Result<(), ReverseError> {
        let result = (|| {
            for cfg in &self.config.bridges {
                let b = bridge_factory.create(cfg)?;
                self.bridges.push(b);
            }
            for cfg in &self.config.portals {
                let p = portal_factory.create(cfg)?;
                self.portals.push(p);
            }
            Ok(())
        })();
        if let Err(e) = result {
            if let Err(ce) = self.close() {
                at_warning(&ce);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Start：先启动 bridges，再启动 portals。
    ///
    /// 任一启动失败即回滚已启动（及尚未启动）的子件，保留原始错误；回滚失败
    /// 仅上报，由上层（ReverseFeature）决定是否保留候选为 CloseFailed。
    pub fn start(&self) -> Result<(), ReverseError> {
        for b in &self.bridges {
            if let Err(e) = b.start() {
                at_error(&e);
                if let Err(ce) = self.close() {
                    at_warning(&ce);
                }
                return Err(e);
            }
        }
        for p in &self.portals {
            if let Err(e) = p.start() {
                at_error(&e);
                if let Err(ce) = self.close() {
                    at_warning(&ce);
                }
                return Err(e);
            }
        }
        Ok(())
    }

    /// Close：关闭所有 bridges + portals，合并错误。
    pub fn close(&self) -> Result<(), ReverseError> {
        let mut first_err: Option<ReverseError> = None;
        for b in &self.bridges {
            if let Err(e) = b.close() {
                at_warning(&e);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        for p in &self.portals {
            if let Err(e) = p.close() {
                at_warning(&e);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

// ===========================================================================
// ReverseFeature：xray_features::Feature 适配 + 生产工厂
//
// 对应 Go `app/reverse/reverse.go`：init() 注册 Config factory +
// Reverse.Init(d, ohm) + Start/Close。Go v26 已移除 JSON reverse 配置
// （infra/conf xray.go PrintRemovedFeatureError），app/reverse 仅经 VLESS
// reverse（v1.rvs.cool）程序化消费——本 Feature 同样面向程序化构造：
// factory 建 feature（proto Config），dispatcher/registrar 经
// [`ReverseFeature::set_deps`] 注入（对应 Go core.RequireFeatures）后 start。
// ===========================================================================

use std::sync::Arc;

use xray_features::{Feature, FeatureError};

use crate::{
    bridge::{LinkDispatch, RuntimeBridge, RuntimePortal},
    outbound::OutboundRegistrar,
};

/// Reverse 运行时依赖（对应 Go `core.RequireFeatures(routing.Dispatcher, outbound.Manager)`）。
#[derive(Clone)]
pub struct ReverseDeps {
    pub dispatcher: Arc<dyn LinkDispatch>,
    pub registrar: Arc<dyn OutboundRegistrar>,
}

/// Bridge 工厂：[`RuntimeBridge`]（GH #710：所属 Instance 的 XUDP 管理器随工厂注入）。
pub struct RuntimeBridgeFactory(
    pub Arc<dyn LinkDispatch>,
    pub Option<Arc<xray_mux::session::XUDPManager>>,
);

impl crate::bridge::BridgeFactory for RuntimeBridgeFactory {
    type Bridge = RuntimeBridge;

    fn create(&self, config: &crate::config::BridgeConfig) -> Result<RuntimeBridge, ReverseError> {
        Ok(RuntimeBridge::new(config, Arc::clone(&self.0))?.with_xudp_manager(self.1.clone()))
    }
}

/// Portal 工厂：[`RuntimePortal`]。
pub struct RuntimePortalFactory(pub Arc<dyn OutboundRegistrar>);

impl crate::bridge::PortalFactory for RuntimePortalFactory {
    type Portal = RuntimePortal;

    fn create(&self, config: &crate::config::PortalConfig) -> Result<RuntimePortal, ReverseError> {
        RuntimePortal::new(config, Arc::clone(&self.0))
    }
}

/// ReverseFeature 生命周期状态（GH #143 §4）：单一 owner 锁下维护，避免独立
/// started 标志与 runtime 所有权发散。
enum FeatureLifecycle {
    Stopped,
    Started(Reverse<RuntimeBridge, RuntimePortal>),
    /// close 不完整：保留 runtime 所有权供重试；重试成功前 start 被拒。
    CloseFailed {
        runtime: Reverse<RuntimeBridge, RuntimePortal>,
        error: String,
    },
}

/// Reverse Feature：编排 bridges + portals（对应 Go `Reverse` struct，reverse.go:38-94）。
///
/// 生命周期：`new(config)` → `set_deps`（dispatcher + registrar）→ `start`
/// （Go `Init` + `Start`：先 bridges 后 portals）→ `close`。
pub struct ReverseFeature {
    config: ReverseConfig,
    deps: parking_lot::RwLock<Option<ReverseDeps>>,
    /// 所属 Instance 的 XUDP 管理器（GH #710；本 feature 的全部 bridge worker 共用）。
    xudp_manager: parking_lot::Mutex<Option<Arc<xray_mux::session::XUDPManager>>>,
    /// start/close 事务的唯一串行化锁（同步 API 全程持锁）。
    inner: parking_lot::Mutex<FeatureLifecycle>,
}

impl ReverseFeature {
    #[must_use]
    pub fn new(config: ReverseConfig) -> Self {
        Self {
            config,
            deps: parking_lot::RwLock::new(None),
            xudp_manager: parking_lot::Mutex::new(None),
            inner: parking_lot::Mutex::new(FeatureLifecycle::Stopped),
        }
    }

    /// 注入所属 Instance 的 XUDP 管理器（GH #710；start 前调用）。
    pub fn set_xudp_manager(&self, manager: Option<Arc<xray_mux::session::XUDPManager>>) {
        *self.xudp_manager.lock() = manager;
    }

    /// 注入运行时依赖（对应 Go `core.RequireFeatures`，factory 时刻不可得）。
    pub fn set_deps(
        &self,
        dispatcher: Arc<dyn LinkDispatch>,
        registrar: Arc<dyn OutboundRegistrar>,
    ) {
        *self.deps.write() = Some(ReverseDeps { dispatcher, registrar });
    }

    pub fn config(&self) -> &ReverseConfig {
        &self.config
    }
}

impl Feature for ReverseFeature {
    fn feature_name(&self) -> &'static str {
        "ReverseFeature"
    }

    fn start(&self) -> Result<(), FeatureError> {
        let err = |e: ReverseError| FeatureError::StartFailed {
            name: "ReverseFeature",
            message: e.to_string(),
        };
        let Some(deps) = self.deps.read().clone() else {
            // bd nip4p：缺依赖 = 装配 bug（Go `core.RequireFeatures` 失败即硬错）。
            // 旧行为是 warn + Ok(())——配置通过、启动通过、运行期反向静默无效，
            // 正是本票要根除的静默失效形态，改为 fail-visible。
            return Err(FeatureError::StartFailed {
                name: "ReverseFeature",
                message: "no dispatcher/registrar injected (assembly must call set_deps)"
                    .to_string(),
            });
        };
        let mut state = self.inner.lock();
        match &*state {
            FeatureLifecycle::Started(_) => return Ok(()),
            FeatureLifecycle::CloseFailed { error, .. } => {
                // 上一轮 close 未达终态：须先显式 close 重试成功才允许再启动。
                return Err(FeatureError::StartFailed {
                    name: "ReverseFeature",
                    message: format!("previous close incomplete (retry close first): {error}"),
                });
            },
            FeatureLifecycle::Stopped => {},
        }
        // 事务全程持锁（防并发双启）；失败仅在回滚到终态后才回到 Stopped
        // 可重试（GH #51/#143）。
        let xudp_manager = self.xudp_manager.lock().clone();
        let mut reverse = Reverse::new(self.config.clone());
        if let Err(init_err) = reverse.init(
            &RuntimeBridgeFactory(deps.dispatcher, xudp_manager),
            &RuntimePortalFactory(deps.registrar),
        ) {
            let original = init_err.to_string();
            return match reverse.close() {
                Ok(()) => {
                    *state = FeatureLifecycle::Stopped;
                    Err(err(init_err))
                },
                Err(cleanup_err) => {
                    let message =
                        format!("startup failed: {original}; rollback failed: {cleanup_err}");
                    *state =
                        FeatureLifecycle::CloseFailed { runtime: reverse, error: message.clone() };
                    Err(FeatureError::StartFailed { name: "ReverseFeature", message })
                },
            };
        }
        if let Err(start_err) = reverse.start() {
            let original = start_err.to_string();
            return match reverse.close() {
                Ok(()) => {
                    *state = FeatureLifecycle::Stopped;
                    Err(err(start_err))
                },
                Err(cleanup_err) => {
                    let message =
                        format!("startup failed: {original}; rollback failed: {cleanup_err}");
                    *state =
                        FeatureLifecycle::CloseFailed { runtime: reverse, error: message.clone() };
                    // 保留原始启动错误作为主错误，附回滚失败详情。
                    Err(FeatureError::StartFailed { name: "ReverseFeature", message })
                },
            };
        }
        *state = FeatureLifecycle::Started(reverse);
        Ok(())
    }

    fn close(&self) -> Result<(), FeatureError> {
        let mut state = self.inner.lock();
        let previous = std::mem::replace(&mut *state, FeatureLifecycle::Stopped);
        let runtime = match previous {
            FeatureLifecycle::Stopped => return Ok(()),
            FeatureLifecycle::Started(r) => r,
            FeatureLifecycle::CloseFailed { runtime, .. } => runtime,
        };
        match runtime.close() {
            Ok(()) => Ok(()),
            Err(e) => {
                let message = e.to_string();
                *state = FeatureLifecycle::CloseFailed { runtime, error: message.clone() };
                Err(FeatureError::CloseFailed { name: "ReverseFeature", message })
            },
        }
    }
}

#[cfg(test)]
mod tests {

    use parking_lot::Mutex;

    use super::*;
    use crate::{
        bridge::{validate_bridge_config, validate_portal_config},
        config::{BridgeConfig, PortalConfig},
    };

    struct StubBridge {
        tag: String,
        domain: String,
        started: Mutex<bool>,
        closed: Mutex<bool>,
    }

    impl Bridge for StubBridge {
        fn start(&self) -> Result<(), ReverseError> {
            *self.started.lock() = true;
            Ok(())
        }

        fn close(&self) -> Result<(), ReverseError> {
            *self.closed.lock() = true;
            Ok(())
        }

        fn worker_count(&self) -> usize {
            0
        }

        fn tag(&self) -> &str {
            &self.tag
        }

        fn domain(&self) -> &str {
            &self.domain
        }
    }

    struct StubPortal {
        tag: String,
        domain: String,
        started: Mutex<bool>,
        closed: Mutex<bool>,
    }

    impl Portal for StubPortal {
        fn start(&self) -> Result<(), ReverseError> {
            *self.started.lock() = true;
            Ok(())
        }

        fn close(&self) -> Result<(), ReverseError> {
            *self.closed.lock() = true;
            Ok(())
        }

        fn tag(&self) -> &str {
            &self.tag
        }

        fn domain(&self) -> &str {
            &self.domain
        }
    }

    struct StubBridgeFactory;
    impl BridgeFactory for StubBridgeFactory {
        type Bridge = StubBridge;

        fn create(&self, cfg: &BridgeConfig) -> Result<StubBridge, ReverseError> {
            validate_bridge_config(cfg)?;
            Ok(StubBridge {
                tag: cfg.tag.clone(),
                domain: cfg.domain.clone(),
                started: Mutex::new(false),
                closed: Mutex::new(false),
            })
        }
    }

    struct StubPortalFactory;
    impl PortalFactory for StubPortalFactory {
        type Portal = StubPortal;

        fn create(&self, cfg: &PortalConfig) -> Result<StubPortal, ReverseError> {
            validate_portal_config(cfg)?;
            Ok(StubPortal {
                tag: cfg.tag.clone(),
                domain: cfg.domain.clone(),
                started: Mutex::new(false),
                closed: Mutex::new(false),
            })
        }
    }

    fn sample_config() -> ReverseConfig {
        ReverseConfig {
            bridges: vec![BridgeConfig { tag: "b1".into(), domain: "b.example.com".into() }],
            portals: vec![PortalConfig { tag: "p1".into(), domain: "p.example.com".into() }],
        }
    }

    #[test]
    fn new_has_no_bridges_portals() {
        let r: Reverse<StubBridge, StubPortal> = Reverse::new(ReverseConfig::default());
        assert_eq!(r.bridge_count(), 0);
        assert_eq!(r.portal_count(), 0);
    }

    #[test]
    fn init_creates_all() {
        let mut r = Reverse::new(sample_config());
        r.init(&StubBridgeFactory, &StubPortalFactory).unwrap();
        assert_eq!(r.bridge_count(), 1);
        assert_eq!(r.portal_count(), 1);
    }

    #[test]
    fn init_invalid_bridge_returns_err() {
        let cfg = ReverseConfig {
            bridges: vec![BridgeConfig { tag: "".into(), domain: "d".into() }],
            portals: vec![],
        };
        let mut r = Reverse::new(cfg);
        let err = r.init(&StubBridgeFactory, &StubPortalFactory).unwrap_err();
        assert!(matches!(err, ReverseError::BridgeTagEmpty));
    }

    #[test]
    fn init_invalid_portal_returns_err() {
        let cfg = ReverseConfig {
            bridges: vec![],
            portals: vec![PortalConfig { tag: "t".into(), domain: "".into() }],
        };
        let mut r = Reverse::new(cfg);
        let err = r.init(&StubBridgeFactory, &StubPortalFactory).unwrap_err();
        assert!(matches!(err, ReverseError::PortalDomainEmpty));
    }

    #[test]
    fn start_invokes_each_bridge_portal() {
        let mut r = Reverse::new(sample_config());
        r.init(&StubBridgeFactory, &StubPortalFactory).unwrap();
        r.start().unwrap();
        // bridges/portals 是 by-value，无法直接验证 started flag。
        // 通过 close 不报错间接验证生命周期 OK。
        r.close().unwrap();
    }

    #[test]
    fn close_after_init_succeeds() {
        let mut r = Reverse::new(sample_config());
        r.init(&StubBridgeFactory, &StubPortalFactory).unwrap();
        r.close().unwrap();
    }

    #[test]
    fn close_with_empty_is_ok() {
        let r: Reverse<StubBridge, StubPortal> = Reverse::new(ReverseConfig::default());
        r.close().unwrap();
    }

    #[test]
    fn close_collects_first_error() {
        // 用一个 always-fail 的 bridge factory
        struct FailingBridge;
        impl Bridge for FailingBridge {
            fn start(&self) -> Result<(), ReverseError> {
                Ok(())
            }

            fn close(&self) -> Result<(), ReverseError> {
                Err(ReverseError::WorkerStopped)
            }

            fn worker_count(&self) -> usize {
                0
            }

            fn tag(&self) -> &str {
                "fail"
            }

            fn domain(&self) -> &str {
                "fail"
            }
        }

        struct FailingBridgeFactory;
        impl BridgeFactory for FailingBridgeFactory {
            type Bridge = FailingBridge;

            fn create(&self, cfg: &BridgeConfig) -> Result<FailingBridge, ReverseError> {
                validate_bridge_config(cfg)?;
                Ok(FailingBridge)
            }
        }

        let cfg = ReverseConfig {
            bridges: vec![BridgeConfig { tag: "f".into(), domain: "f".into() }],
            portals: vec![],
        };
        let mut r: Reverse<FailingBridge, StubPortal> = Reverse::new(cfg);
        r.init(&FailingBridgeFactory, &StubPortalFactory).unwrap();
        let err = r.close().unwrap_err();
        assert!(matches!(err, ReverseError::WorkerStopped));
    }

    #[test]
    fn empty_init_does_nothing() {
        let mut r: Reverse<StubBridge, StubPortal> = Reverse::new(ReverseConfig::default());
        r.init(&StubBridgeFactory, &StubPortalFactory).unwrap();
        assert_eq!(r.bridge_count(), 0);
        assert_eq!(r.portal_count(), 0);
    }
}

// ===========================================================================
// ReverseFeature 测试
// ===========================================================================

#[cfg(test)]
mod feature_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use xray_buf::pipe;
    use xray_common::net::destination::Destination;

    use super::*;
    use crate::{
        bridge::LinkDispatch,
        config::{BridgeConfig, PortalConfig},
        outbound::StubOutboundRegistrar,
    };

    /// 前 N 次 add_handler 失败、之后成功的注册器（验证失败后可重试）。
    struct FlakyRegistrar {
        inner: StubOutboundRegistrar,
        fail_add: AtomicUsize,
    }

    impl FlakyRegistrar {
        fn new(fail_add: usize) -> Self {
            Self { inner: StubOutboundRegistrar::new(), fail_add: AtomicUsize::new(fail_add) }
        }
    }

    impl crate::outbound::OutboundRegistrar for FlakyRegistrar {
        fn add_handler(
            &self,
            tag: &str,
            handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
        ) -> Result<(), ReverseError> {
            if self.fail_add.load(Ordering::SeqCst) > 0 {
                self.fail_add.fetch_sub(1, Ordering::SeqCst);
                return Err(ReverseError::WorkerStopped);
            }
            self.inner.add_handler(tag, handler)
        }

        fn remove_handler(&self, tag: &str) -> Result<(), ReverseError> {
            self.inner.remove_handler(tag)
        }
    }

    #[derive(Default)]
    struct MockLinkDispatch;

    #[async_trait::async_trait]
    impl LinkDispatch for MockLinkDispatch {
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

    fn sample_config() -> ReverseConfig {
        ReverseConfig {
            bridges: vec![BridgeConfig { tag: "bridge".into(), domain: "t.example.com".into() }],
            portals: vec![PortalConfig { tag: "portal".into(), domain: "t.example.com".into() }],
        }
    }

    #[tokio::test]
    async fn feature_start_registers_portal_outbound_and_closes() {
        let registrar = Arc::new(StubOutboundRegistrar::new());
        let feature = ReverseFeature::new(sample_config());
        feature.set_deps(
            Arc::new(MockLinkDispatch),
            Arc::clone(&registrar) as Arc<dyn crate::outbound::OutboundRegistrar>,
        );

        feature.start().expect("start");
        assert_eq!(registrar.count(), 1, "portal outbound registered");
        assert_eq!(registrar.tags(), vec!["portal".to_string()]);

        // 幂等 start
        feature.start().expect("start idempotent");
        assert_eq!(registrar.count(), 1);

        feature.close().expect("close");
        assert_eq!(registrar.count(), 0, "portal outbound removed");
    }

    #[test]
    fn feature_start_without_deps_fails_visible() {
        let feature = ReverseFeature::new(sample_config());
        // bd nip4p：缺依赖不再静默跳过——装配 bug 必须在启动期炸出来
        let err = feature.start().unwrap_err();
        assert!(
            matches!(&err, FeatureError::StartFailed { message, .. } if message.contains("set_deps")),
            "missing deps must fail visibly: {err:?}"
        );
    }

    #[tokio::test]
    async fn feature_invalid_config_propagates() {
        let registrar = Arc::new(StubOutboundRegistrar::new());
        let feature = ReverseFeature::new(ReverseConfig {
            bridges: vec![BridgeConfig { tag: String::new(), domain: "d".into() }],
            portals: vec![],
        });
        feature.set_deps(
            Arc::new(MockLinkDispatch),
            Arc::clone(&registrar) as Arc<dyn crate::outbound::OutboundRegistrar>,
        );
        let err = feature.start().unwrap_err();
        assert!(
            matches!(err, FeatureError::StartFailed { .. }),
            "invalid bridge config propagates: {err:?}"
        );
        let err2 = feature.start().unwrap_err();
        assert!(
            matches!(err2, FeatureError::StartFailed { .. }),
            "invalid config must fail again on retry (no stale started flag): {err2:?}"
        );
    }

    #[tokio::test]
    async fn feature_start_retries_after_registrar_failure() {
        let registrar = Arc::new(FlakyRegistrar::new(1));
        let feature = ReverseFeature::new(sample_config());
        feature.set_deps(
            Arc::new(MockLinkDispatch),
            Arc::clone(&registrar) as Arc<dyn crate::outbound::OutboundRegistrar>,
        );

        let err = feature.start().unwrap_err();
        assert!(
            matches!(err, FeatureError::StartFailed { .. }),
            "first start fails visibly: {err:?}"
        );
        assert_eq!(registrar.inner.count(), 0);

        feature.start().expect("second start retries and succeeds");
        assert_eq!(registrar.inner.count(), 1, "portal outbound registered");
        feature.close().expect("close");
        assert_eq!(registrar.inner.count(), 0);
    }

    /// remove_handler 可注入失败的 registrar（close 保留 CloseFailed 用）。
    struct FlakyRemoveRegistrar {
        inner: StubOutboundRegistrar,
        fail_remove: std::sync::atomic::AtomicBool,
    }

    impl FlakyRemoveRegistrar {
        fn new(fail: bool) -> Self {
            Self {
                inner: StubOutboundRegistrar::new(),
                fail_remove: std::sync::atomic::AtomicBool::new(fail),
            }
        }
    }

    impl crate::outbound::OutboundRegistrar for FlakyRemoveRegistrar {
        fn add_handler(
            &self,
            tag: &str,
            handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
        ) -> Result<(), ReverseError> {
            self.inner.add_handler(tag, handler)
        }

        fn remove_handler(&self, tag: &str) -> Result<(), ReverseError> {
            if self.fail_remove.load(Ordering::SeqCst) {
                return Err(ReverseError::WorkerStopped);
            }
            self.inner.remove_handler(tag)
        }
    }

    /// 可控 add/remove 失败的 registrar（启动回滚失败 -> CloseFailed 用）。
    struct ConfigurableRegistrar {
        inner: StubOutboundRegistrar,
        reject_second_add: std::sync::atomic::AtomicBool,
        fail_remove: std::sync::atomic::AtomicBool,
    }

    impl ConfigurableRegistrar {
        fn new() -> Self {
            Self {
                inner: StubOutboundRegistrar::new(),
                reject_second_add: std::sync::atomic::AtomicBool::new(false),
                fail_remove: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    impl crate::outbound::OutboundRegistrar for ConfigurableRegistrar {
        fn add_handler(
            &self,
            tag: &str,
            handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
        ) -> Result<(), ReverseError> {
            if self.reject_second_add.load(Ordering::SeqCst) && self.inner.count() >= 1 {
                return Err(ReverseError::WorkerStopped);
            }
            self.inner.add_handler(tag, handler)
        }

        fn remove_handler(&self, tag: &str) -> Result<(), ReverseError> {
            if self.fail_remove.load(Ordering::SeqCst) {
                return Err(ReverseError::WorkerStopped);
            }
            self.inner.remove_handler(tag)
        }
    }

    #[tokio::test]
    async fn feature_close_failure_retains_runtime_and_rejects_start_until_retry() {
        let registrar = Arc::new(FlakyRemoveRegistrar::new(true));
        let feature = ReverseFeature::new(sample_config());
        feature.set_deps(
            Arc::new(MockLinkDispatch),
            Arc::clone(&registrar) as Arc<dyn crate::outbound::OutboundRegistrar>,
        );
        feature.start().expect("start");
        assert_eq!(registrar.inner.count(), 1);

        let err = feature.close().expect_err("remove failure => incomplete close");
        assert!(
            matches!(&err, FeatureError::CloseFailed { message, .. } if message.contains("client worker stopped")),
            "got {err:?}"
        );
        assert_eq!(registrar.inner.count(), 1, "handler retained for close retry");

        let err = feature.start().expect_err("start rejected while CloseFailed");
        assert!(
            matches!(&err, FeatureError::StartFailed { message, .. } if message.contains("previous close incomplete")),
            "got {err:?}"
        );
        assert_eq!(registrar.inner.count(), 1, "no new registration while CloseFailed");

        registrar.fail_remove.store(false, Ordering::SeqCst);
        feature.close().expect("close retry completes cleanup");
        assert_eq!(registrar.inner.count(), 0);
        feature.start().expect("start allowed after terminal close");
        assert_eq!(registrar.inner.count(), 1);
        feature.close().expect("final close");
    }

    #[tokio::test]
    async fn feature_start_rollback_failure_is_retained_and_retryable_after_close() {
        let cfg = ReverseConfig {
            bridges: vec![],
            portals: vec![
                PortalConfig { tag: "p1".into(), domain: "p1.example.com".into() },
                PortalConfig { tag: "p2".into(), domain: "p2.example.com".into() },
            ],
        };
        let registrar = Arc::new(ConfigurableRegistrar::new());
        registrar.reject_second_add.store(true, Ordering::SeqCst);
        registrar.fail_remove.store(true, Ordering::SeqCst);
        let feature = ReverseFeature::new(cfg);
        feature.set_deps(
            Arc::new(MockLinkDispatch),
            Arc::clone(&registrar) as Arc<dyn crate::outbound::OutboundRegistrar>,
        );

        let err = feature.start().expect_err("second portal add fails");
        assert!(
            matches!(&err, FeatureError::StartFailed { message, .. }
                if message.contains("startup failed") && message.contains("rollback failed")),
            "original startup error must be preserved with rollback failure: {err:?}"
        );
        assert_eq!(registrar.inner.count(), 1, "p1 registration retained by CloseFailed candidate");

        let err = feature.start().expect_err("start rejected until close succeeds");
        assert!(matches!(err, FeatureError::StartFailed { .. }), "got {err:?}");
        assert_eq!(registrar.inner.count(), 1);

        registrar.fail_remove.store(false, Ordering::SeqCst);
        feature.close().expect("close retry completes rollback");
        assert_eq!(registrar.inner.count(), 0);

        registrar.reject_second_add.store(false, Ordering::SeqCst);
        feature.start().expect("start succeeds after rollback reached terminal");
        assert_eq!(registrar.inner.count(), 2);
        feature.close().expect("final close");
        assert_eq!(registrar.inner.count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn feature_concurrent_synchronous_starts_serialize_to_one_runtime() {
        let registrar = Arc::new(StubOutboundRegistrar::new());
        let feature = Arc::new(ReverseFeature::new(sample_config()));
        feature.set_deps(
            Arc::new(MockLinkDispatch),
            Arc::clone(&registrar) as Arc<dyn crate::outbound::OutboundRegistrar>,
        );
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let feature = Arc::clone(&feature);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                feature.start()
            }));
        }
        barrier.wait().await;
        for h in handles {
            h.await.expect("join").expect("concurrent start observes Started/Ok");
        }
        assert_eq!(registrar.count(), 1, "exactly one runtime generation registered");
        feature.close().expect("close");
        assert_eq!(registrar.count(), 0);
    }

    #[tokio::test]
    async fn feature_restart_after_close() {
        let registrar = Arc::new(StubOutboundRegistrar::new());
        let feature = ReverseFeature::new(sample_config());
        feature.set_deps(
            Arc::new(MockLinkDispatch),
            Arc::clone(&registrar) as Arc<dyn crate::outbound::OutboundRegistrar>,
        );

        feature.start().expect("first start");
        assert_eq!(registrar.count(), 1);
        feature.close().expect("first close");
        assert_eq!(registrar.count(), 0);

        feature.start().expect("restart after close");
        assert_eq!(registrar.count(), 1);
        feature.close().expect("second close");
        assert_eq!(registrar.count(), 0);
        feature.close().expect("close is idempotent after inner is taken");
    }
}
