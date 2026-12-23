//! Instance —— Xray 运行时实例的 Feature 容器与生命周期管理。
//!
//! 对应 Go `core.Instance`（`core/xray.go`），但 DI resolution 模式不同：
//!
//! - **Go**：`RequireFeatures(callback)` 用 reflect 扫描回调参数类型，匹配 features
//!   列表中的实现，注入并调用回调。这是一种运行时反射 DI。
//! - **Rust**：暴露 `get_feature::<T>()` 显式类型化获取 API，调用方自己取所需 features
//!   编译期类型安全。若需要「等待多个 feature 就绪后执行」的语义， 调用方在初始化阶段顺序
//!   add_feature + 显式校验所需 feature 已注册即可。
//!
//! 这避免了 Go 端因 reflect 带来的 panic 风险与错误处理模糊。

use std::{any::TypeId, sync::Arc, time::Duration};

use tokio_util::sync::CancellationToken;
use xray_features::{Feature, FeatureError, Result};
use xray_frame::scope::ComponentScope;

use crate::assembly_owner::InstanceAssemblyOwner;

/// DNS 后台任务排空预算：对齐 shutdown_bridge::DEFAULT_CLOSE_TIMEOUT（P0-8 5s）。
const DNS_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// 安装 panic → tracing hook（幂等，进程一次）。
///
/// 对应 Go `defer recover` 的观测语义（Go 主链路 proxyman/dispatcher 实际无
/// recover，goroutine panic 直接杀进程；Rust tokio task panic 仅取消该 task、
/// 资源随 unwind drop——本就比 Go 更安全，唯缺可见性）：task panic 统一记
/// `tracing::error` 后转发默认 hook，不破坏测试 harness / stderr 行为。
fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let payload = info.payload();
            let msg = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("<non-string panic payload>");
            let location = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_else(|| "<unknown>".into());
            tracing::error!(
                thread = std::thread::current().name().unwrap_or("<unnamed>"),
                location = %location,
                panic = %msg,
                "task panicked"
            );
            default_hook(info);
        }));
    });
}

/// 实例生命周期状态（bd s18yh）：`Constructed` → `Running` → `Closed`。
///
/// 区分未启动与已关闭，close 之后拒绝注册与重启（此前仅靠 `running=false`，
/// 已关闭实例仍静默接受 `add_feature`，Feature 永不 start/close）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecycleState {
    /// 已构造、尚未 `start`：`add_feature` 只登记。
    Constructed,
    /// 已 `start` 且未 `close`：`add_feature` 走晚期注册事务。
    Running,
    /// 已 `close`：拒绝注册与重启，重复 `close` 幂等。
    Closed,
}

/// Xray 实例。一个实例承载一整套 Feature（dns/router/policy/stats/inbound/outbound 等），
/// 注册顺序决定 `start` 顺序，`close` 顺序为 `start` 的逆序。
///
/// 同一 [`TypeId`] 可多次注册（与 Go 一致）；[`Self::get_feature`] 返回首份。
pub struct Instance {
    /// feature 容器 + 依赖快照 + 装配 scope 存活锚（#725 第 1 步）。
    assembly: InstanceAssemblyOwner,
    /// 生命周期状态（`Constructed`/`Running`/`Closed`）。`Running` 后 `add_feature`
    /// 走晚期注册事务（注入依赖快照 → `start` → 登记；失败不登记，GH #725）。
    state: LifecycleState,
    /// 生命周期状态锁，保证 `start`/`close`/`add_feature` 互斥。
    state_lock: parking_lot::Mutex<()>,
    /// 关闭时取消此 token，所有监听此 token 的连接/任务应主动终止。
    shutdown_token: CancellationToken,
    /// inbound arm scope 登记表（bd a9xgp）：装配期经 `InboundRuntime` 注入
    /// 到每个 inbound arm 的 `PluginContext`，`spawn_inbound_serve` 登记；`close`
    /// 在 token cancel 后**逆序 `cancel_all_reverse`**（广播父闸 → `ConnScope`
    /// 级联取消在途连接）。
    arm_scopes: Arc<xray_frame::ArmScopeRegistry>,
    /// TUN DNS 接管探针全局槽的 owner token（bd zofd0）：close/Drop 按 token
    /// compare-and-clear 摘除，不误伤后注册的新探针。
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "windows"
    ))]
    dns_probe_token: Option<xray_proxy_tun::DnsProbeToken>,
    /// 本实例的 system dialer DNS 客户端（GH #712）：DomainStrategy 预解析
    /// 数据源，取自 DnsService 或 essential `DefaultDnsFeature` fallback。
    /// 实例私有——构造/关闭互不影响，不经进程级全局槽。
    system_dns_client: Option<Arc<dyn xray_features::dns::DnsClient>>,
    /// UDP 会话准入预留（GH #597）：本实例 cap + 进程聚合两级准入；close/Drop 释放。
    udp_session_reservation: Option<xray_app_dispatcher::udp_session::UdpSessionReservation>,
    /// 进程 MemoryCoordinator 身份化预留（GH #597）：连接软阈值/listener 闸/握手预算
    /// 归本代；close/Drop 释放，陈旧 close 不释放新代。
    memory_reservation: Option<xray_frame::budget::coordinator::InstanceMemoryReservation>,
    /// 本实例的 system dialer 出站网卡策略（GH #713）：TUN 入站绑定租约与
    /// outbound handler dispatch 作用域共用的唯一槽；实例私有，跨实例不可见。
    outbound_iface_policy: xray_transport::system_dialer::OutboundInterfacePolicy,
    /// 本实例的 XUDP 会话管理器（GH #710）：同实例所有 mux/reverse carrier
    /// 共享一份（cone-NAT 复用），不同实例互不可见。关闭时封口并中断其条目。
    xudp_manager: Arc<xray_mux::session::XUDPManager>,
}

impl Instance {
    /// 构造空实例。后续通过 [`Self::add_feature`] 注册所需 feature，
    /// 再调用 [`Self::start`] 启动。
    pub fn new() -> Self {
        Self {
            assembly: InstanceAssemblyOwner::new(),
            state: LifecycleState::Constructed,
            state_lock: parking_lot::Mutex::new(()),
            shutdown_token: CancellationToken::new(),
            arm_scopes: Arc::new(xray_frame::ArmScopeRegistry::new()),
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "windows"
            ))]
            dns_probe_token: None,
            system_dns_client: None,
            udp_session_reservation: None,
            memory_reservation: None,
            outbound_iface_policy: xray_transport::system_dialer::OutboundInterfacePolicy::new(),
            xudp_manager: {
                let mut manager = xray_mux::session::XUDPManager::new();
                manager.start_cleanup();
                Arc::new(manager)
            },
        }
    }

    /// 记录装配期注册的 TUN DNS 探针凭据（bd zofd0），关闭/销毁时摘除。
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "windows"
    ))]
    pub(crate) fn set_dns_probe_token(&mut self, token: xray_proxy_tun::DnsProbeToken) {
        self.dns_probe_token = Some(token);
    }

    /// 运行时 type-erased 注册入口（不要求编译时知道具体类型）。
    ///
    /// 对应 Go `Instance.AddFeature(feature features.Feature)`。
    /// 与 [`Self::add_feature`] 区别：本方法接收 `Arc<dyn Feature>`，
    /// 适合配置驱动的运行时 dispatch（如 [`Self::new_from_built`]）。
    ///
    /// 行为与 `add_feature` 完全一致（同一注册原语、同一身份口径，gh #651）：
    /// `feature_typed` 按**具体类型**建键，`feature_type()` 覆盖值只作类别键。
    /// 若已 `start`，走与装配期同一的晚期注册事务 （验证依赖快照 →
    ///   `init_dependencies` → `start` → 登记；失败不登记，GH #725）。
    pub fn add_feature_dyn(&mut self, feature: Arc<dyn Feature>) -> Result<()> {
        let _guard = self.state_lock.lock();
        match self.state {
            LifecycleState::Closed => {
                return Err(FeatureError::StartFailed {
                    name: feature.feature_name(),
                    message: "instance already closed".into(),
                });
            },
            LifecycleState::Running => self.assembly.late_register(&feature)?,
            LifecycleState::Constructed => {},
        }
        self.assembly.register(feature);
        Ok(())
    }

    /// 从 `BuiltConfig` 构造 Instance（核心启动路径第一步）。
    ///
    /// 对应 Go `core.New(config)` → `initInstanceWithConfig` 的 App 循环部分：
    /// 遍历 `built.apps`，按 `kind` 查全局 [`FeatureFactory`](xray_features::registry) 表，
    /// factory 返回 `Arc<dyn Feature>` → [`Self::add_feature_dyn`]。
    ///
    /// **不在此方法实现**（留给后续任务）：
    /// - essentialFeatures 兜底（dns/policy/router/stats 默认实现，待各 crate 切片2）
    /// - InitSystemDialer（依赖 outbound Manager）
    /// - addInboundHandlers/addOutboundHandlers（依赖 proxyman 切片2 + 各 proxy crate 切片2）
    ///
    /// 返回**未启动**的 Instance，由调用方按需 `start()`。
    ///
    /// # 容错策略
    ///
    /// 与 Go `initInstanceWithConfig` 一致（`core/xray.go:196-210`：任一 app 的
    /// 创建/工厂错误一律 `return err`）——**任何** app 错误都致命：
    ///
    /// - 未注册的 `kind`（`NotFound`）：配置声明了本二进制不认识的 app ⇒ 拒启 （旧实现
    ///   warn+skip：app 静默不生效，vdl95/o91s4 同族 fail-open，bd 16uis）
    /// - stub 未实现（`StartFailed`）：同上拒启（stub factory 只挂代理协议 kind 与
    ///   tun，`built.apps` 由 conf 层 12 个白名单 kind 产出、全部有真实 factory ⇒
    ///   本条在配置文件主路不可达，保留为防「新 app kind 忘注册」静默）
    /// - 配置硬错（`ConfigInvalid`）：致命（bd onx4）
    /// - factory 内部错误：立即返回（如 prost decode 失败）
    pub fn new_from_built(built: &xray_conf::BuiltConfig) -> Result<Self> {
        install_panic_hook();
        // GH #569：Go `core/xray.go:192 initInstanceWithConfig` 首步
        // `platform.ReloadEnvSettings()`——环境派生默认值在**每次**实例初始化
        // 时重新解析。Rust 对应两处：既有 env 闸门（splice 等）+ policy 的
        // SessionDefault per-connection buffer（`reload_default_buffer_connection`，
        // 对应 Go features/policy `reloadEnvSettings` 的 defaultBufferSize 刷新）。
        xray_common::platform::env::reload_env_settings();
        xray_features::policy::reload_default_buffer_connection();
        let mut inst = Self::new();
        // GH #373：logger 是启动引导依赖——无 log app 时注入默认 LogFeature，
        // 且始终先于其它 app 注册（start 顺序 = 注册序），保证首个 Feature 启动前
        // 已有默认 logger，不依赖配置字段顺序。
        if !built.apps.iter().any(|e| e.kind == "log") {
            let feature = xray_app_log::LogFeature::new(xray_app_log::LogConfig::default())?;
            inst.add_feature_dyn(Arc::new(feature))?;
        }
        let log_idx = built.apps.iter().position(|e| e.kind == "log");
        let order: Vec<usize> = log_idx
            .into_iter()
            .chain((0..built.apps.len()).filter(|&i| Some(i) != log_idx))
            .collect();
        for idx in order {
            let entry = &built.apps[idx];
            match xray_features::registry::create_feature(&entry.kind, &entry.data) {
                Ok(feat) => {
                    tracing::debug!(
                        kind = %entry.kind,
                        name = feat.feature_name(),
                        "feature created from built config"
                    );
                    inst.add_feature_dyn(feat)?;
                },
                Err(FeatureError::NotFound { ref name }) => {
                    // bd 16uis（S4）：无 factory = 该 app 无法装配。旧 warn+skip 让
                    // 「配置写了但静默不生效」成为可能（vdl95/o91s4 同族 fail-open）。
                    tracing::error!(kind = %name, "no FeatureFactory registered for kind");
                    return Err(FeatureError::NotFound { name: name.clone() });
                },
                Err(FeatureError::ConfigInvalid { ref name, ref message }) => {
                    // 真实配置硬错（bd onx4，对齐 Go：config Build 硬错 →
                    // initInstanceWithConfig 返回错误 → InstanceStart 失败，
                    // core/xray.go:196-210）。致命。
                    tracing::error!(kind = %name, message = %message, "invalid app config");
                    return Err(FeatureError::ConfigInvalid { name, message: message.clone() });
                },
                Err(FeatureError::StartFailed { ref name, ref message }) => {
                    // bd 16uis（S4）：stub 未实现同样拒启——Go 无「app 静默跳过」语义。
                    tracing::error!(kind = %name, message = %message, "app feature factory failed");
                    return Err(FeatureError::StartFailed { name, message: message.clone() });
                },
                Err(e) => return Err(e),
            }
        }

        // GH #267：DNS 服务若含 `servers: ["fakedns"]`，在发布/启动前校验
        // provider 并绑定本实例 `FakeDnsFeature` 的同一引擎（缺 provider 即
        // 构造失败，不落入任何未登记 fake IP 兜底）。
        bind_fake_dns_dependency(&inst)?;

        // essentialFeatures: 当配置中缺少关键 app 时，注入默认空实现，
        // 确保最小配置也能正常启动（对应 Go xray-core essentialFeatures）。
        ensure_essential_features(&mut inst);

        // InitSystemDialer: 本实例的 system dialer DNS 客户端（LookupForIP
        // 数据源）。对应 Go InitSystemDialer(dc dns.Client, om)：dc 取已配置
        // DNS app，无则 essentialFeatures 的 localdns（DefaultDnsFeature）。
        // GH #712：客户端归本实例所有，不写进程级全局槽——构造/关闭 A 不得
        // 覆盖或清掉 B 的解析器；启动失败亦不会把 DnsService 泄漏到全局。
        let dns_client: Option<Arc<dyn xray_features::dns::DnsClient>> = inst
            .get_feature::<xray_app_dns::DnsService>()
            .map(|d| d as Arc<dyn xray_features::dns::DnsClient>)
            .or_else(|| {
                inst.get_feature::<xray_features::dns::DefaultDnsFeature>()
                    .map(|d| d as Arc<dyn xray_features::dns::DnsClient>)
            });
        inst.system_dns_client = dns_client;

        // 依赖注入不在此处（GH #655）：provider 尚未就绪，空 bag 也不代表最终
        // 快照。调用方在全部 provider 构建完成后调 `bind_dependencies` 恰好一次。
        tracing::info!(
            app_count = inst.feature_count(),
            inbound_count = built.inbound_count(),
            outbound_count = built.outbound_count(),
            "Instance constructed from BuiltConfig (inbound/outbound handler registration pending c2v)"
        );
        Ok(inst)
    }

    /// 装配阶段依赖注入：按注册序调用每个 feature 的 [`Feature::init_dependencies`]。
    ///
    /// **每个 Instance 恰好调用一次**，由启动入口保证：`start_from_built` 传空 bag，
    /// `start_full_dispatched` 在 outbound/dispatcher/observatory provider 就绪后传带
    /// selector 的 bag（GH #655）。必须在任何 [`Feature::start`] 之前调用。
    ///
    /// 首个 `Err` 即返回（带 feature 名上下文），其余 feature 不注入也不启动——
    /// 缺必需依赖在装配期 fail-visible。本方法不做去重，重复调用会重复注入；
    /// 单次调用契约由调用点保证。交出的 bag 同时被记为依赖快照（最后写入者
    /// 赢），供实例 running 后的晚期注册复用（GH #725）。
    pub fn bind_dependencies(&self, deps: &xray_features::DepBag) -> Result<()> {
        self.assembly.bind_dependencies(deps)
    }

    /// 注册一个 Feature 到实例。同一 [`TypeId`] 可多次注册（与 Go 一致：
    /// `features` slice 追加，[`Self::get_feature`] 返回首份）。
    ///
    /// 未 `start` 时只登记，依赖注入留给 [`Self::bind_dependencies`]。已 `start`
    /// 时新 feature 走与装配期相同的**事务**：验证依赖快照 → `init_dependencies`
    /// → `start` → 登记；任一步失败返回 `Err` 且**不登记**（GH #725：不留
    /// 「已登记但未运行」的 feature）。
    pub fn add_feature<T>(&mut self, feature: Arc<T>) -> Result<()>
    where
        T: Feature,
    {
        let _guard = self.state_lock.lock();
        let erased: Arc<dyn Feature> = feature;
        match self.state {
            LifecycleState::Closed => {
                return Err(FeatureError::StartFailed {
                    name: erased.feature_name(),
                    message: "instance already closed".into(),
                });
            },
            LifecycleState::Running => self.assembly.late_register(&erased)?,
            LifecycleState::Constructed => {},
        }
        self.assembly.register(erased);
        Ok(())
    }

    /// 按 [`TypeId`] 判断是否已注册。
    pub fn has_feature<T>(&self) -> bool
    where
        T: Feature,
    {
        self.assembly.has_feature::<T>()
    }

    /// 按 [`TypeId`] 获取已注册 Feature 的强类型 `Arc<T>`。
    ///
    /// 返回 `None` 表示该类型未注册。调用方应优雅降级或返回配置错误。
    /// 返回的 `Arc` 与容器内部共享引用计数。
    pub fn get_feature<T>(&self) -> Option<Arc<T>>
    where
        T: Feature,
    {
        self.assembly.get_feature::<T>()
    }

    /// 按 `Feature::feature_type()` 声明值（Go `Feature.Type()` 键）取首个注册者。
    ///
    /// 默认 `feature_type()` 返回具体类型的 [`TypeId`]，与 [`Self::get_feature`]
    /// 同键；覆盖为归并/类别键时，本方法是按该键查询的唯一入口——一个类别键
    /// 可对应多个具体实现，这里返回注册序首个（枚举全部实现用 [`Self::features`]
    /// 过滤 `feature_type()`）。typed 查询不受覆盖影响（gh #651）。
    pub fn feature_by_type(&self, feature_type: TypeId) -> Option<Arc<dyn Feature>> {
        self.assembly.feature_by_type(feature_type)
    }

    /// 获取所有已注册 feature 的不可变切片（按注册顺序）。用于诊断、统计、
    /// 或自定义遍历逻辑。
    pub fn features(&self) -> &[Arc<dyn Feature>] {
        self.assembly.features()
    }

    /// 已注册 feature 数量。
    pub fn feature_count(&self) -> usize {
        self.assembly.feature_count()
    }

    /// 实例是否处于运行态（已 `start` 且未 `close`）。
    pub fn is_running(&self) -> bool {
        self.state == LifecycleState::Running
    }

    /// 启动实例：标记为运行态，按注册顺序调用所有 feature 的 `start`。
    ///
    /// 启动编排（feature `shutdown-coordinator`，默认开）交 xray-frame
    /// `assembly::Framework`：任一 feature 启动失败 → 已启动者**逆序回滚**
    /// （stop → close）+ `running` 复位，返回错误（框架 P0-4 拍板语义；
    /// Go 原语义「失败不回滚」废止——半启动实例不外泄）。
    /// 关 = 旧注册序循环：失败不回滚（与 Go 一致，由调用方决定是否 `close` 兜底）。
    ///
    /// 重复 `start` 不会重新调用 feature.start（仅切换 running 标志）。
    pub fn start(&mut self) -> Result<()> {
        let _guard = self.state_lock.lock();
        match self.state {
            LifecycleState::Running => return Ok(()),
            LifecycleState::Closed => {
                return Err(FeatureError::StartFailed {
                    name: "instance",
                    message: "instance already closed".into(),
                });
            },
            LifecycleState::Constructed => {},
        }
        // 先标记 Running，让 add_feature 的延迟启动路径生效。
        // 注意：Go 是先调用 Start 再设 running；这里把状态设到 start 调用前
        // 是为了让本批 features 的 Start 内部若有 add_feature 也能立即启动。
        self.state = LifecycleState::Running;
        // W1-1b：启动编排权交 xray-frame（Feature→Plugin 适配壳 + Framework
        // register→build→bring_up），装配 scope 留在 owner 作存活锚（#725）。
        // 失败路径已由框架回滚关停已启动者，状态复位 Constructed。
        if let Err(e) = self.assembly.bring_up() {
            self.state = LifecycleState::Constructed;
            return Err(e);
        }
        // 注意：本方法只启动 feature，inbound listener 由调用方随后绑定
        // （functions.rs::start_full_dispatched → spawn_inbounds）。此日志若写成
        // "started" 会在 bind 失败前先打出「已启动」，监管方按 stdout 判活会误判
        // （2026-10-20 bind 冲突现场：先 started、后 bind failed aborting）。
        tracing::info!(
            version = super::version(),
            "Xray instance initialized (features started; inbounds bound by caller)"
        );
        Ok(())
    }

    /// 返回 shutdown token 的引用，供 worker/连接监听关闭信号。
    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown_token
    }

    /// inbound arm scope 登记表句柄（装配期注入 `InboundRuntime` → 各 inbound
    /// arm 的 `PluginContext`；bd a9xgp 停机级联）。
    pub fn arm_scopes(&self) -> Arc<xray_frame::ArmScopeRegistry> {
        Arc::clone(&self.arm_scopes)
    }

    /// 注入本实例的 UDP 会话准入预留（GH #597；`prepare_start_dispatched` 生产/集成
    /// 装配期调用；`cfg(test)` lib 单测不登记预留，见 functions.rs 注释）。
    #[cfg(not(test))]
    pub(crate) fn set_udp_session_reservation(
        &mut self,
        reservation: xray_app_dispatcher::udp_session::UdpSessionReservation,
    ) {
        self.udp_session_reservation = Some(reservation);
    }

    /// 注入本实例的 MemoryCoordinator 预留（GH #597；生产/集成装配期调用）。
    #[cfg(not(test))]
    pub(crate) fn set_memory_reservation(
        &mut self,
        reservation: xray_frame::budget::coordinator::InstanceMemoryReservation,
    ) {
        self.memory_reservation = Some(reservation);
    }

    /// 本实例的 MemoryCoordinator 预留描述（连接软阈值/listener 闸上限/承诺字节）。
    #[must_use]
    pub fn memory_limits(&self) -> Option<xray_frame::budget::coordinator::InstanceMemoryLimits> {
        self.memory_reservation.as_ref().map(|r| r.limits())
    }

    /// 本实例的 MemoryCoordinator 快照（本代 limits + 进程聚合）。
    #[must_use]
    pub fn memory_reservation_snapshot(
        &self,
    ) -> Option<xray_frame::budget::coordinator::InstanceMemorySnapshot> {
        self.memory_reservation.as_ref().map(|r| r.snapshot())
    }

    /// 本实例 UDP 会话准入 owner（GH #597；随 Dispatcher → inbound handler 链下传）。
    #[must_use]
    pub fn udp_session_owner(
        &self,
    ) -> Option<Arc<xray_app_dispatcher::udp_session::UdpSessionOwner>> {
        self.udp_session_reservation.as_ref().map(|r| r.owner())
    }

    /// 本实例 UDP 会话准入快照（诊断/测试读取面）。
    #[must_use]
    pub fn udp_session_admission_snapshot(
        &self,
    ) -> Option<xray_app_dispatcher::udp_session::UdpSessionAdmissionSnapshot> {
        self.udp_session_reservation.as_ref().map(|r| r.snapshot())
    }

    /// 本实例的 system dialer DNS 客户端（GH #712，`LookupForIP` 数据源）。
    #[must_use]
    pub fn system_dns_client(&self) -> Option<Arc<dyn xray_features::dns::DnsClient>> {
        self.system_dns_client.clone()
    }

    /// 显式设置本实例的 system dialer DNS 客户端（测试/自定义装配注入；
    /// 不触碰任何进程级槽）。
    pub fn set_system_dns_client(&mut self, client: Arc<dyn xray_features::dns::DnsClient>) {
        self.system_dns_client = Some(client);
    }

    /// 本实例的出站网卡绑定策略（GH #713）：TUN 入站向它发布本实例的绑定
    /// 租约，outbound dispatch 作用域携带同一份句柄。
    #[must_use]
    pub fn outbound_iface_policy(&self) -> xray_transport::system_dialer::OutboundInterfacePolicy {
        self.outbound_iface_policy.clone()
    }

    /// 本实例的 XUDP 会话管理器（GH #710）：同实例多 carrier 共享。
    #[must_use]
    pub fn xudp_manager(&self) -> Arc<xray_mux::session::XUDPManager> {
        Arc::clone(&self.xudp_manager)
    }

    /// 本实例的显式拨号上下文（GH #712/#713）：携带本实例的 system DNS 客户端
    /// 与出站网卡绑定策略。
    ///
    /// 显式 [`DialContext`](xray_transport::system_dialer::DialContext) 的
    /// dialerProxy 钩子/链由调用方按操作给定（`DialContext::new`）；本入口绑定
    /// 实例级 DNS 解析器与出站网卡策略，供 system dial 经
    /// `dial_system_with_context` 使用。
    #[must_use]
    pub fn dial_context(&self) -> xray_transport::system_dialer::DialContext {
        xray_transport::system_dialer::DialContext::direct()
            .with_dns_client(self.system_dns_client.clone())
            .with_outbound_iface_policy(Some(self.outbound_iface_policy.clone()))
    }

    /// 关闭实例：按注册**逆序**调用所有 feature 的 `close`，聚合所有错误。
    ///
    /// 关闭后实例不可重启（与 Go 一致）。即使部分 feature close 失败，
    /// 仍会尝试关闭其余 feature，最终把所有错误聚合返回。
    ///
    /// 编排双路（feature `shutdown-coordinator`，默认开）：开 = udf
    /// `ShutdownCoordinator` 编排——组件默认 5s 超时（对齐 xray-frame
    /// `DEFAULT_SHUTDOWN_TIMEOUT`，P0-8）、panic 隔离、outcome 全量入报告、
    /// 非 clean 行走 general 通道 warn；关 = 旧逆序循环（无超时/无隔离）。
    ///
    /// 装配 scope（feature 经框架 ctx 派生的任务）在 feature 关闭**之前**取消
    /// （#725 第 1 步）：任务先收到取消信号，再停 feature 自有资源。
    ///
    /// GH #709：同步形态在 multi-thread Tokio runtime 内经 `block_in_place`
    /// 等待 DNS 服务 scope 排空；current_thread runtime 的唯一线程就是调用方，
    /// 阻塞等待会自锁 ⇒ 有在途 DNS 任务时显式返回 `CloseFailed`（不静默返回），
    /// 调用方改用 [`Self::close_async`]。
    pub fn close(&mut self) -> Result<()> {
        let (was_running, mut result, dns_scopes) = self.begin_close();
        if let Err(err) = drain_dns_scopes_blocking(dns_scopes, DNS_DRAIN_TIMEOUT)
            && result.is_ok()
        {
            result = Err(err);
        }
        if let Err(err) = drain_xudp_manager_blocking(Arc::clone(&self.xudp_manager))
            && result.is_ok()
        {
            result = Err(err);
        }
        if was_running {
            release_shared_transports();
        }
        result
    }

    /// 异步权威关闭入口（GH #709）：与 [`Self::close`] 相同的关闸/取消/feature
    /// stop 序，但等待每个 DNS 服务 scope 在预算内 abort + join 至在途归零；
    /// 超时/panic/未确认终止显式并入 `CloseFailed`（禁把未排空报成 Stopped）。
    pub async fn close_async(&mut self) -> Result<()> {
        let (was_running, mut result, dns_scopes) = self.begin_close();
        // GH #491：Commander 的 gRPC serve task 由 Feature::close 请求停止，
        // 终局回执在 async drain 段有界等待（同步 Feature::close 不阻塞）。
        let features: Vec<Arc<dyn Feature>> = self.features().to_vec();
        for feat in &features {
            let any: &dyn std::any::Any = feat.as_ref();
            if let Some(commander) = any.downcast_ref::<xray_app_commander::Commander>()
                && let Err(err) = commander.close_async().await
                && result.is_ok()
            {
                result =
                    Err(FeatureError::CloseFailed { name: "commander", message: err.to_string() });
            }
        }
        if let Err(err) = drain_dns_scopes(dns_scopes, DNS_DRAIN_TIMEOUT).await
            && result.is_ok()
        {
            result = Err(err);
        }
        // GH #710：XUDP 管理器收口（封口已在 begin_close 完成；这里中断条目 I/O
        // 并 join 清理任务，保证关闭返回时 manager 计数/task 计数回基线）。
        self.xudp_manager.close().await;
        if was_running {
            release_shared_transports();
        }
        result
    }

    /// 同步关闭前半段（持 state lock）：摘本实例自有全局槽 → 置非运行态 + 取消
    /// token → 级联取消 inbound arm → 逆序关 feature；返回 DNS 服务 scope 快照供
    /// 调用方做异步/阻塞排空。`running == false` 时仍返回 scope 快照：前次
    /// current_thread 同步 close 显式报错后，`close_async` 可据此补排空。
    fn begin_close(&mut self) -> (bool, Result<()>, Vec<ComponentScope>) {
        let _guard = self.state_lock.lock();
        // GH #198/#286/#267：本实例 DNS 查询 dialer 归本实例 DnsService 所有、
        // DialerProxy 钩子挂本实例出站表槽，fakeDns 也已实例级绑定（旧进程级
        // 共享槽已删除）——关闭本实例不得摘其他活实例的槽。
        // bd zofd0：第四个装配期全局槽——TUN DNS 接管探针（`dns_probe::install`
        // 写 `register_dns_probe`）。按 owner token 摘除旧 ohm/router，关闭/失败
        // 回滚后不钉住、不跨实例串扰。
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "windows"
        ))]
        release_dns_probe_slot(&mut self.dns_probe_token);
        // GH #710：先封口本实例 XUDP 管理器（禁新 New 认领，摘出在位条目；
        // 中断 I/O 与 join 清理任务在异步收口段完成）。
        self.xudp_manager.seal();
        // GH #712：只释放本实例的 DNS 客户端强引用（其他实例/作用域各持
        // 自己的 Arc，不受影响；本实例的 Arc 不再被关闭后的对象保留）。
        self.system_dns_client = None;
        // GH #597：关闭本实例 UDP 会话预留（无在途即时摘除；有在途则拒新会话，
        // 最后一条会话归还时摘除本代记录，不触碰同 tag/其他代预留）。
        if let Some(reservation) = self.udp_session_reservation.as_mut() {
            reservation.close();
        }
        // GH #597：释放本实例 MemoryCoordinator 预留（幂等；不触碰其它实例/新代）。
        if let Some(reservation) = self.memory_reservation.as_mut() {
            reservation.close();
        }

        if self.state != LifecycleState::Running {
            self.state = LifecycleState::Closed;
            return (false, Ok(()), self.dns_scopes());
        }
        self.state = LifecycleState::Closed;
        // 取消 shutdown token，通知所有监听此 token 的连接/任务主动终止。
        self.shutdown_token.cancel();

        // 停机级联（bd a9xgp）：token cancel 之后、feature stop 序列之前，逆序
        // 显式取消全部 inbound arm scope——arm 自有取消源发信号 + 级联子
        // `ConnScope` 取消在途连接（泵/每连接任务）；arm 内残余任务由各 arm
        // 停机监视任务（spawn_inbound_serve 壳）有界排空（abort + 超时兜底）。
        // 幂等：裸 token cancel 形态下监视任务已取消过的 arm 在此重复 cancel
        // 无害。
        let closed_arms = self.arm_scopes.cancel_all_reverse();
        if closed_arms > 0 {
            tracing::info!(
                arms = closed_arms,
                "inbound arm scopes closed (reverse registration order), cascading to in-flight connections"
            );
        }

        let result = self.assembly.close();
        (true, result, self.dns_scopes())
    }

    /// 已注册 `DnsService` 的服务级 scope 快照（含同类型多条目；各实例独立）。
    fn dns_scopes(&self) -> Vec<ComponentScope> {
        self.assembly
            .features()
            .iter()
            .filter_map(|feat| {
                let any: &dyn std::any::Any = feat.as_ref();
                any.downcast_ref::<xray_app_dns::DnsService>().map(|svc| svc.scope().clone())
            })
            .collect()
    }
}

/// 按 owner token 摘除本实例登记的 TUN DNS 探针（幂等）。
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "windows"
))]
fn release_dns_probe_slot(slot: &mut Option<xray_proxy_tun::DnsProbeToken>) {
    if let Some(token) = slot.take() {
        xray_proxy_tun::clear_dns_probe(token);
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        // 启动失败早于 close 的实例（`?` 提前返回）也摘掉本实例登记的探针槽。
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "windows"
        ))]
        release_dns_probe_slot(&mut self.dns_probe_token);
    }
}

impl Default for Instance {
    fn default() -> Self {
        Self::new()
    }
}

/// 停机末段：释放进程级 QUIC 客户端 endpoint 池（每个端点 8 MiB 内核缓冲 ×2）。
/// 挂在这里而非装配期全局槽清理段——那些槽只是摘引用，端点要等在途连接自然结束后的
/// 关闭动作才好落（审计 2026-11-08 CQ P2 #2）。
fn release_shared_transports() {
    xray_transport_quic::transport::close_shared_client_endpoints();
    // 同段释放进程级 gRPC 客户端 h2 连接池（GH #479）：清池 + abort 驱动任务，
    // 空闲连接不跨实例存活。
    xray_transport_grpc::transport::close_shared_clients();
}

/// 排空每个 DNS 服务 scope（关闸 → abort 在途 → 等净），共享总预算 `budget`。
/// 任意 scope 出现超时/panic/失败/未确认终止即显式 `CloseFailed`（首个错误）。
async fn drain_dns_scopes(scopes: Vec<ComponentScope>, budget: Duration) -> Result<()> {
    let start = xray_frame::deadline::Budget::tokio();
    let mut first_err: Option<FeatureError> = None;
    for (idx, scope) in scopes.into_iter().enumerate() {
        let report = scope.drain(start.remaining(budget)).await;
        let clean = report.timed_out == 0
            && report.still_running == 0
            && report.failed == 0
            && report.panicked.is_empty()
            && !report.drain_interrupted;
        if clean {
            tracing::info!(
                target: "xray_frame::shutdown",
                index = idx,
                completed = report.completed,
                cancelled = report.cancelled,
                "instance close: dns scope drained"
            );
        } else {
            let message = format!(
                "dns scope #{idx} drain incomplete: completed={} cancelled={} panicked={} failed={} timed_out={} still_running={} interrupted={}",
                report.completed,
                report.cancelled,
                report.panicked.len(),
                report.failed,
                report.timed_out,
                report.still_running,
                report.drain_interrupted
            );
            tracing::warn!(target: "xray_frame::shutdown", "{message}");
            first_err.get_or_insert(FeatureError::CloseFailed { name: "dns", message });
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// 同步入口的 XUDP 管理器收口（GH #710）：multi-thread runtime 用
/// `block_in_place` 驱动 `close()`；current_thread 内有待中断条目时报错指向
/// `close_async`，仅剩清理任务时同步 abort 即可；无 runtime 时建临时 runtime。
fn drain_xudp_manager_blocking(manager: Arc<xray_mux::session::XUDPManager>) -> Result<()> {
    if manager.is_closed() && manager.in_flight() == 0 && !manager.has_pending() {
        return Ok(());
    }
    match tokio::runtime::Handle::try_current() {
        Ok(handle)
            if matches!(handle.runtime_flavor(), tokio::runtime::RuntimeFlavor::MultiThread) =>
        {
            tokio::task::block_in_place(|| handle.block_on(manager.close()));
            Ok(())
        },
        Ok(_) => {
            if manager.has_pending() {
                Err(FeatureError::CloseFailed {
                    name: "mux xudp",
                    message:
                        "pending XUDP entries on current_thread runtime; use Instance::close_async"
                            .to_string(),
                })
            } else {
                manager.close_sync();
                Ok(())
            }
        },
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(
                |err| FeatureError::CloseFailed {
                    name: "mux xudp",
                    message: format!("cannot build drain runtime: {err}"),
                },
            )?;
            rt.block_on(manager.close());
            Ok(())
        },
    }
}

/// 同步入口的 DNS 排空：无在途任务直接返回；multi-thread runtime 用
/// `block_in_place` + `Handle::block_on` 驱动排空；无 runtime 时建临时
/// current_thread runtime；current_thread runtime 内无法阻塞（唯一线程即调用方）
/// ⇒ 显式报错指向 [`Instance::close_async`]。
fn drain_dns_scopes_blocking(scopes: Vec<ComponentScope>, budget: Duration) -> Result<()> {
    if scopes.iter().all(|scope| scope.in_flight() == 0) {
        return Ok(());
    }
    match tokio::runtime::Handle::try_current() {
        Ok(handle)
            if matches!(handle.runtime_flavor(), tokio::runtime::RuntimeFlavor::MultiThread) =>
        {
            tokio::task::block_in_place(|| handle.block_on(drain_dns_scopes(scopes, budget)))
        },
        Ok(_) => {
            let pending: usize = scopes.iter().map(|scope| scope.in_flight()).sum();
            Err(FeatureError::CloseFailed {
                name: "dns",
                message: format!(
                    "{pending} dns background task(s) still in flight on current_thread runtime; use Instance::close_async"
                ),
            })
        },
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(
                |err| FeatureError::CloseFailed {
                    name: "dns",
                    message: format!("cannot build drain runtime: {err}"),
                },
            )?;
            rt.block_on(drain_dns_scopes(scopes, budget))
        },
    }
}

#[allow(clippy::items_after_test_module)] // 存量清零批次
#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::outbound::with_dialer_proxy_hook_lock;
    #[test]
    fn panic_hook_install_is_idempotent() {
        install_panic_hook();
        install_panic_hook();
    }

    #[tokio::test]
    async fn spawned_task_panic_is_contained_and_visible() {
        install_panic_hook();
        // task panic 只取消该 task（JoinError），进程与其余 task 存活
        #[allow(clippy::disallowed_methods, reason = "测试：panic 隔离断言任务（panicked）")]
        let panicked = tokio::spawn(async { panic!("boom") });
        #[allow(clippy::disallowed_methods, reason = "测试：panic 隔离对照任务（healthy）")]
        let healthy = tokio::spawn(async { 42 });
        assert!(panicked.await.is_err(), "panic surfaces as JoinError");
        assert_eq!(healthy.await.unwrap(), 42, "other tasks unaffected");
    }

    /// 测试用 feature：记录 start/close 调用次数与顺序。
    struct CountingFeature {
        name: &'static str,
        start_count: Arc<AtomicUsize>,
        close_count: Arc<AtomicUsize>,
        start_fails: bool,
    }

    impl Feature for CountingFeature {
        fn feature_name(&self) -> &'static str {
            self.name
        }

        fn start(&self) -> Result<()> {
            self.start_count.fetch_add(1, Ordering::SeqCst);
            if self.start_fails {
                return Err(FeatureError::StartFailed {
                    name: self.name,
                    message: "injected failure".into(),
                });
            }
            Ok(())
        }

        fn close(&self) -> Result<()> {
            self.close_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn add_and_get_feature() {
        let mut inst = Instance::new();
        let counter = Arc::new(AtomicUsize::new(0));
        let feat = Arc::new(CountingFeature {
            name: "a",
            start_count: counter.clone(),
            close_count: Arc::new(AtomicUsize::new(0)),
            start_fails: false,
        });
        inst.add_feature(feat).unwrap();
        assert!(inst.has_feature::<CountingFeature>());
        assert_eq!(inst.feature_count(), 1);
        let got = inst.get_feature::<CountingFeature>();
        assert!(got.is_some());
        assert_eq!(got.unwrap().name, "a");
    }

    /// gh #651：声明归并键的 feature——`feature_type()` 返回共享类别 `TypeId`，
    /// 具体类型仍是自己的（typed 查询恒按具体类型命中）。
    struct AliasFamily;

    struct AliasFeatureA;

    struct AliasFeatureB;

    impl Feature for AliasFeatureA {
        fn feature_type(&self) -> TypeId {
            TypeId::of::<AliasFamily>()
        }
    }

    impl Feature for AliasFeatureB {
        fn feature_type(&self) -> TypeId {
            TypeId::of::<AliasFamily>()
        }
    }

    #[test]
    fn feature_type_override_keeps_typed_lookup_by_concrete_type() {
        let mut inst = Instance::new();
        inst.add_feature_dyn(Arc::new(AliasFeatureA)).unwrap();

        assert!(inst.has_feature::<AliasFeatureA>(), "dyn 注册后 typed 面必须命中");
        assert!(inst.get_feature::<AliasFeatureA>().is_some());
        assert!(inst.get_feature::<AliasFeatureB>().is_none(), "未注册的具体类型仍 None");
        let by_alias = inst.feature_by_type(TypeId::of::<AliasFamily>());
        assert!(by_alias.is_some(), "类别键可查");
        assert!(by_alias.unwrap().feature_name().contains("AliasFeatureA"));
    }

    #[test]
    fn same_alias_two_concrete_features_stay_independently_retrievable() {
        let mut inst = Instance::new();
        // 两条注册入口混用：typed 入口 + dyn 入口，身份口径必须一致。
        inst.add_feature(Arc::new(AliasFeatureA)).unwrap();
        inst.add_feature_dyn(Arc::new(AliasFeatureB)).unwrap();

        assert_eq!(inst.feature_count(), 2, "同类别键不得坍缩成一条");
        assert!(inst.get_feature::<AliasFeatureA>().is_some());
        assert!(inst.get_feature::<AliasFeatureB>().is_some());
        // 类别键一对多：首个注册者（Go `GetFeature` 取首份）。
        let got = inst.feature_by_type(TypeId::of::<AliasFamily>()).unwrap();
        assert!(got.feature_name().contains("AliasFeatureA"));
    }

    #[test]
    fn builtin_feature_hits_typed_and_type_key_lookup() {
        let mut inst = Instance::new();
        inst.add_feature(Arc::new(CountingFeature {
            name: "builtin",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: Arc::new(AtomicUsize::new(0)),
            start_fails: false,
        }))
        .unwrap();

        assert!(inst.get_feature::<CountingFeature>().is_some());
        let by_key = inst.feature_by_type(TypeId::of::<CountingFeature>());
        assert!(by_key.is_some(), "未覆盖 feature_type 时两种口径同键");
        assert!(inst.feature_by_type(TypeId::of::<AliasFamily>()).is_none(), "未注册类别键 None");
    }

    #[test]
    fn duplicate_registration_keeps_both() {
        // 与 Go 一致：同类型多实例允许，get_feature 返回首份。
        let mut inst = Instance::new();
        let mk = || {
            Arc::new(CountingFeature {
                name: "dup",
                start_count: Arc::new(AtomicUsize::new(0)),
                close_count: Arc::new(AtomicUsize::new(0)),
                start_fails: false,
            })
        };
        inst.add_feature(mk()).unwrap();
        inst.add_feature(mk()).unwrap();
        assert_eq!(inst.feature_count(), 2);
        assert_eq!(inst.get_feature::<CountingFeature>().unwrap().name, "dup");
    }

    /// GH #655：记录 init_dependencies 调用次数 + bag 是否带 outbound selector。
    struct DepRecordingFeature {
        calls: Arc<AtomicUsize>,
        saw_selector: Arc<AtomicBool>,
    }

    impl Feature for DepRecordingFeature {
        fn init_dependencies(&self, deps: &xray_features::DepBag) -> Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if deps.outbound_selector.is_some() {
                self.saw_selector.store(true, Ordering::SeqCst);
            }
            Ok(())
        }
    }

    struct FixedSelector;

    impl xray_features::OutboundTagSelector for FixedSelector {
        fn select_by_prefix(&self, prefixes: &[String]) -> Vec<String> {
            prefixes.to_vec()
        }
    }

    /// GH #655：`bind_dependencies` 是显式动作——每次调用都注入一次（不做静默
    /// 去重），并把调用方给的 bag 原样交给 feature。单次调用契约由启动入口
    /// （`start_from_built` / `start_full_dispatched`）保证，两路各有测试锁。
    #[test]
    fn bind_dependencies_injects_explicitly_once_per_invocation() {
        let mut inst = Instance::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let saw_selector = Arc::new(AtomicBool::new(false));
        inst.add_feature(Arc::new(DepRecordingFeature {
            calls: calls.clone(),
            saw_selector: saw_selector.clone(),
        }))
        .unwrap();

        inst.bind_dependencies(&xray_features::DepBag::new()).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one injection per call");
        assert!(!saw_selector.load(Ordering::SeqCst), "empty bag carries no selector");

        let bag = xray_features::DepBag::new().with_outbound_selector(
            Arc::new(FixedSelector) as Arc<dyn xray_features::OutboundTagSelector>
        );
        inst.bind_dependencies(&bag).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2, "explicit action, not deduped");
        assert!(saw_selector.load(Ordering::SeqCst), "provider-ready bag is visible to feature");
    }

    #[test]
    fn start_invokes_all_features_in_order() {
        let mut inst = Instance::new();
        let s1 = Arc::new(AtomicUsize::new(0));
        let s2 = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::new(AtomicUsize::new(0));
        inst.add_feature(Arc::new(CountingFeature {
            name: "f1",
            start_count: s1.clone(),
            close_count: c1.clone(),
            start_fails: false,
        }))
        .unwrap();
        inst.add_feature(Arc::new(CountingFeature {
            name: "f2",
            start_count: s2.clone(),
            close_count: c2.clone(),
            start_fails: false,
        }))
        .unwrap();
        inst.start().unwrap();
        assert_eq!(s1.load(Ordering::SeqCst), 1);
        assert_eq!(s2.load(Ordering::SeqCst), 1);
        assert!(inst.is_running());
    }

    #[test]
    fn close_invokes_in_reverse_order() {
        // 用共享序号记录器校验调用顺序：f1 -> f2 (start), f2 -> f1 (close)。
        let order = Arc::new(parking_lot::Mutex::new(Vec::new()));

        struct OrderSensitive {
            tag: &'static str,
            order: Arc<parking_lot::Mutex<Vec<String>>>,
        }
        impl Feature for OrderSensitive {
            fn feature_name(&self) -> &'static str {
                self.tag
            }

            fn start(&self) -> Result<()> {
                self.order.lock().push(format!("start:{}", self.tag));
                Ok(())
            }

            fn close(&self) -> Result<()> {
                self.order.lock().push(format!("close:{}", self.tag));
                Ok(())
            }
        }

        let mut inst = Instance::new();
        inst.add_feature(Arc::new(OrderSensitive { tag: "f1", order: order.clone() })).unwrap();
        inst.add_feature(Arc::new(OrderSensitive { tag: "f2", order: order.clone() })).unwrap();
        inst.start().unwrap();
        with_dialer_proxy_hook_lock(|| inst.close()).unwrap();
        let recorded = order.lock().clone();
        assert_eq!(
            recorded,
            vec![
                "start:f1".to_string(),
                "start:f2".to_string(),
                "close:f2".to_string(),
                "close:f1".to_string(),
            ]
        );
    }

    #[test]
    fn start_failure_propagates() {
        let mut inst = Instance::new();
        inst.add_feature(Arc::new(CountingFeature {
            name: "ok",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: Arc::new(AtomicUsize::new(0)),
            start_fails: false,
        }))
        .unwrap();
        inst.add_feature(Arc::new(CountingFeature {
            name: "bad",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: Arc::new(AtomicUsize::new(0)),
            start_fails: true,
        }))
        .unwrap();
        let err = inst.start().unwrap_err();
        assert!(matches!(err, FeatureError::StartFailed { .. }));
    }

    #[test]
    fn close_after_failed_start_still_runs() {
        let mut inst = Instance::new();
        let close_calls = Arc::new(AtomicUsize::new(0));
        inst.add_feature(Arc::new(CountingFeature {
            name: "ok",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: close_calls.clone(),
            start_fails: false,
        }))
        .unwrap();
        // start 失败但实例进入 running 态（设计：失败不回滚）。
        let _ = inst.start();
        with_dialer_proxy_hook_lock(|| inst.close()).unwrap();
        assert_eq!(close_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn late_registration_starts_immediately() {
        let mut inst = Instance::new();
        // GH #725：晚期注册要求依赖快照已 bind（无快照即 Err，见下组测试）。
        inst.bind_dependencies(&xray_features::DepBag::new()).unwrap();
        inst.start().unwrap();
        let started = Arc::new(AtomicBool::new(false));
        struct LateStarted {
            flag: Arc<AtomicBool>,
        }
        impl Feature for LateStarted {
            fn start(&self) -> Result<()> {
                self.flag.store(true, Ordering::SeqCst);
                Ok(())
            }
        }
        inst.add_feature(Arc::new(LateStarted { flag: started.clone() })).unwrap();
        assert!(started.load(Ordering::SeqCst));
    }

    /// GH #725：晚期注册事务探针——记录 init/start/close 次数，可按需失败。
    struct TxnFeature {
        init_calls: Arc<AtomicUsize>,
        start_calls: Arc<AtomicUsize>,
        close_calls: Arc<AtomicUsize>,
        init_fails: bool,
        start_fails: bool,
    }

    impl TxnFeature {
        fn new(init_fails: bool, start_fails: bool) -> (Self, [Arc<AtomicUsize>; 3]) {
            let init = Arc::new(AtomicUsize::new(0));
            let start = Arc::new(AtomicUsize::new(0));
            let close = Arc::new(AtomicUsize::new(0));
            let feat = Self {
                init_calls: Arc::clone(&init),
                start_calls: Arc::clone(&start),
                close_calls: Arc::clone(&close),
                init_fails,
                start_fails,
            };
            (feat, [init, start, close])
        }
    }

    impl Feature for TxnFeature {
        fn feature_name(&self) -> &'static str {
            "TxnFeature"
        }

        fn init_dependencies(&self, _deps: &xray_features::DepBag) -> Result<()> {
            self.init_calls.fetch_add(1, Ordering::SeqCst);
            if self.init_fails {
                return Err(FeatureError::StartFailed {
                    name: self.feature_name(),
                    message: "init boom".into(),
                });
            }
            Ok(())
        }

        fn start(&self) -> Result<()> {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            if self.start_fails {
                return Err(FeatureError::StartFailed {
                    name: self.feature_name(),
                    message: "start boom".into(),
                });
            }
            Ok(())
        }

        fn close(&self) -> Result<()> {
            self.close_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// GH #725：running 后注册成功 = 注入快照恰一次 + 启动恰一次 + 登记恰一次。
    #[test]
    fn late_registration_transaction_publishes_on_success() {
        let mut inst = Instance::new();
        inst.bind_dependencies(&xray_features::DepBag::new()).unwrap();
        inst.start().unwrap();

        let (feat, [init, start, close]) = TxnFeature::new(false, false);
        inst.add_feature(Arc::new(feat)).unwrap();

        assert_eq!(init.load(Ordering::SeqCst), 1, "late feature sees the bound snapshot");
        assert_eq!(start.load(Ordering::SeqCst), 1, "started exactly once");
        assert_eq!(close.load(Ordering::SeqCst), 0, "no close without shutdown");
        assert_eq!(inst.feature_count(), 1, "published exactly once");
        assert!(inst.has_feature::<TxnFeature>());
    }

    /// GH #725：running 后 start 失败 → Err 且不登记（无「已登记但未运行」）。
    #[test]
    fn late_registration_start_failure_does_not_register() {
        let mut inst = Instance::new();
        inst.bind_dependencies(&xray_features::DepBag::new()).unwrap();
        inst.start().unwrap();

        let (feat, [init, start, close]) = TxnFeature::new(false, true);
        let err = inst.add_feature(Arc::new(feat)).unwrap_err();

        assert!(matches!(err, FeatureError::StartFailed { .. }), "{err:?}");
        assert_eq!(init.load(Ordering::SeqCst), 1, "init ran before the failed start");
        assert_eq!(start.load(Ordering::SeqCst), 1);
        assert_eq!(close.load(Ordering::SeqCst), 0, "unregistered feature needs no close");
        assert_eq!(inst.feature_count(), 0, "failed late registration must not register");
        assert!(!inst.has_feature::<TxnFeature>());
    }

    /// GH #725：running 后 init_dependencies 失败 → Err 且不登记、不启动。
    #[test]
    fn late_registration_init_failure_does_not_register() {
        let mut inst = Instance::new();
        inst.bind_dependencies(&xray_features::DepBag::new()).unwrap();
        inst.start().unwrap();

        let (feat, [_init, start, _close]) = TxnFeature::new(true, false);
        let err = inst.add_feature(Arc::new(feat)).unwrap_err();

        assert!(matches!(err, FeatureError::StartFailed { .. }), "{err:?}");
        assert_eq!(start.load(Ordering::SeqCst), 0, "dependency failure aborts before start");
        assert_eq!(inst.feature_count(), 0, "failed late registration must not register");
    }

    /// GH #725：running 后无依赖快照 → fail-visible Err（不登记、不启动）。
    #[test]
    fn late_registration_without_dependency_snapshot_returns_err() {
        let mut inst = Instance::new();
        inst.start().unwrap();
        assert!(inst.is_running());

        let (feat, [init, start, _close]) = TxnFeature::new(false, false);
        let err = inst.add_feature(Arc::new(feat)).unwrap_err();

        match &err {
            FeatureError::StartFailed { message, .. } => {
                assert!(message.contains("dependency snapshot not bound"), "{message}");
            },
            other => panic!("expected StartFailed, got {other:?}"),
        }
        assert_eq!(init.load(Ordering::SeqCst), 0, "no snapshot, no injection");
        assert_eq!(start.load(Ordering::SeqCst), 0);
        assert_eq!(inst.feature_count(), 0);
    }

    /// GH #725：未 running 时只登记——注入/启动留给 bind + start。
    #[test]
    fn registration_before_start_does_not_init_or_start() {
        let mut inst = Instance::new();
        let (feat, [init, start, _close]) = TxnFeature::new(false, false);
        inst.add_feature(Arc::new(feat)).unwrap();

        assert_eq!(init.load(Ordering::SeqCst), 0, "injection belongs to bind_dependencies");
        assert_eq!(start.load(Ordering::SeqCst), 0, "start belongs to Instance::start");
        assert_eq!(inst.feature_count(), 1);
    }

    #[test]
    fn get_feature_returns_none_when_unregistered() {
        let inst = Instance::new();
        struct UnusedFeature;
        impl Feature for UnusedFeature {}
        assert!(inst.get_feature::<UnusedFeature>().is_none());
        assert!(!inst.has_feature::<UnusedFeature>());
    }

    #[test]
    fn double_start_is_idempotent() {
        let mut inst = Instance::new();
        let start_calls = Arc::new(AtomicUsize::new(0));
        inst.add_feature(Arc::new(CountingFeature {
            name: "x",
            start_count: start_calls.clone(),
            close_count: Arc::new(AtomicUsize::new(0)),
            start_fails: false,
        }))
        .unwrap();
        inst.start().unwrap();
        inst.start().unwrap();
        assert_eq!(start_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn double_close_after_start_is_safe() {
        let mut inst = Instance::new();
        inst.add_feature(Arc::new(CountingFeature {
            name: "x",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: Arc::new(AtomicUsize::new(0)),
            start_fails: false,
        }))
        .unwrap();
        inst.start().unwrap();
        with_dialer_proxy_hook_lock(|| inst.close()).unwrap();
        // 二次 close 应短路返回 Ok（running=false）。
        with_dialer_proxy_hook_lock(|| inst.close()).unwrap();
    }

    /// bd s18yh：close 之后 `add_feature` 必须 Err 且不登记（此前静默登记，
    /// Feature 永不 start 也不 close）。
    #[test]
    fn add_feature_after_close_is_rejected_without_registering() {
        let mut inst = Instance::new();
        inst.add_feature(Arc::new(CountingFeature {
            name: "before",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: Arc::new(AtomicUsize::new(0)),
            start_fails: false,
        }))
        .unwrap();
        inst.start().unwrap();
        with_dialer_proxy_hook_lock(|| inst.close()).unwrap();
        assert!(!inst.is_running(), "closed instance is not running");
        let before = inst.feature_count();

        let err = inst
            .add_feature(Arc::new(CountingFeature {
                name: "after-typed",
                start_count: Arc::new(AtomicUsize::new(0)),
                close_count: Arc::new(AtomicUsize::new(0)),
                start_fails: false,
            }))
            .unwrap_err();
        assert!(matches!(err, FeatureError::StartFailed { .. }), "{err:?}");
        assert_eq!(inst.feature_count(), before, "rejected typed add_feature must not register");

        let err = inst
            .add_feature_dyn(Arc::new(CountingFeature {
                name: "after-dyn",
                start_count: Arc::new(AtomicUsize::new(0)),
                close_count: Arc::new(AtomicUsize::new(0)),
                start_fails: false,
            }))
            .unwrap_err();
        assert!(matches!(err, FeatureError::StartFailed { .. }), "{err:?}");
        assert_eq!(inst.feature_count(), before, "rejected dyn add_feature must not register");
    }

    /// bd s18yh：从未 start 的实例 close 后同样进入 Closed，注册被拒。
    #[test]
    fn close_before_start_rejects_registration() {
        let mut inst = Instance::new();
        with_dialer_proxy_hook_lock(|| inst.close()).unwrap();
        let err = inst
            .add_feature(Arc::new(CountingFeature {
                name: "late",
                start_count: Arc::new(AtomicUsize::new(0)),
                close_count: Arc::new(AtomicUsize::new(0)),
                start_fails: false,
            }))
            .unwrap_err();
        assert!(matches!(err, FeatureError::StartFailed { .. }), "{err:?}");
        assert_eq!(inst.feature_count(), 0);
    }

    /// bd s18yh：close 后实例不可重启（Go 同语义），start 返 Err。
    #[test]
    fn start_after_close_returns_err() {
        let mut inst = Instance::new();
        inst.start().unwrap();
        with_dialer_proxy_hook_lock(|| inst.close()).unwrap();
        let err = inst.start().unwrap_err();
        assert!(matches!(err, FeatureError::StartFailed { .. }), "{err:?}");
        assert!(!inst.is_running());
    }

    /// #725 第 1 步：装配 scope 必须随实例留存（改前 `Framework` 就地丢弃 ⇒
    /// Arc 归零 ⇒ 生命周期集 Drop abort 全部任务），`close` 先取消它——在飞
    /// 任务收到取消令牌而不是被静默 abort。
    #[cfg(feature = "shutdown-coordinator")]
    #[tokio::test]
    async fn close_cancels_retained_assembly_scope() {
        let mut inst = Instance::new();
        inst.add_feature(Arc::new(CountingFeature {
            name: "scope-anchor",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: Arc::new(AtomicUsize::new(0)),
            start_fails: false,
        }))
        .unwrap();
        inst.start().unwrap();
        let scope = Arc::clone(
            inst.assembly
                .assembly_scope()
                .expect("started instance must retain its assembly scope"),
        );
        assert!(!scope.is_closed(), "a live instance keeps its scope open");

        // 探针任务住进装配 scope 的生命周期集（与插件经 ctx 派生的任务同集）：
        // close 前存活，close 的 cancel 必须送达到任务体。
        let woken = Arc::new(AtomicBool::new(false));
        let token = scope.token();
        let flag = Arc::clone(&woken);
        let task = scope
            .spawn(async move {
                token.cancelled().await;
                flag.store(true, Ordering::SeqCst);
            })
            .expect("open scope admits the probe task");

        with_dialer_proxy_hook_lock(|| inst.close()).unwrap();

        assert!(scope.is_closed(), "close must cancel the retained assembly scope");
        task.join().await.expect("probe task ends by cancellation, not by drop-abort");
        assert!(woken.load(Ordering::SeqCst), "task body observed the cancel token");
    }
    /// T1.1 panic 隔离：close 中 panic 的 feature 不再炸穿 close；其余 feature
    /// 照常关闭；API 返回 CloseFailed（fail-visible）。
    #[test]
    fn close_panicking_feature_is_isolated_and_others_still_closed() {
        let mut inst = Instance::new();
        let close_a = Arc::new(AtomicUsize::new(0));
        let close_c = Arc::new(AtomicUsize::new(0));
        // 注册序 A → B(panic) → C；关闭序 C → B → A。
        inst.add_feature(Arc::new(CountingFeature {
            name: "close-panicking-a",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: Arc::clone(&close_a),
            start_fails: false,
        }))
        .unwrap();
        inst.add_feature(Arc::new(PanickyClose)).unwrap();
        inst.add_feature(Arc::new(CountingFeature {
            name: "close-panicking-c",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: Arc::clone(&close_c),
            start_fails: false,
        }))
        .unwrap();
        inst.start().unwrap();
        let err = with_dialer_proxy_hook_lock(|| inst.close()).unwrap_err();
        assert!(matches!(err, FeatureError::CloseFailed { .. }), "{err}");
        // panic 不阻断后续关闭：C（panic 前已关）与 A（panic 后仍关）各 1 次。
        assert_eq!(close_c.load(Ordering::SeqCst), 1);
        assert_eq!(close_a.load(Ordering::SeqCst), 1);
    }

    /// T1.1 panic 隔离载体：close 即 panic。
    struct PanickyClose;

    impl Feature for PanickyClose {
        fn feature_name(&self) -> &'static str {
            "panicky-close"
        }

        fn close(&self) -> Result<()> {
            panic!("injected close panic");
        }
    }

    /// T1.1 超时：挂死组件被协调器放弃等待（watchdog 线程照跑），API 返回
    /// CloseFailed；短超时档由桥注入参数提供（生产恒 5s 默认）。
    #[test]
    fn close_timeout_abandons_stuck_feature_and_returns_err() {
        let features: Vec<Arc<dyn Feature>> = vec![Arc::new(StuckClose)];
        let err = crate::shutdown_bridge::close_features_with_timeout(
            &features,
            std::time::Duration::from_millis(50),
        )
        .unwrap_err();
        assert!(matches!(err, FeatureError::CloseFailed { .. }), "{err}");
        // detach 的 watchdog 线程自行睡到期结束，测试不 join（libtest 语义）。
    }
    /// T1.1 报告可见性（注入面断言）：close() 编排的逐组件 outcome（clean=info、
    /// 非 clean=warning）与汇总行内容严格断言（级别 + 文案双断言）。
    ///
    /// 取证面选择：general 通道是**进程级一通道一 sink、二次注册即拒且不可注销**
    /// （udf `logx::ChannelRegistry`）——同二进制内任一测试经 app-log 占用 General
    /// 槽后，全局捕获即失真（实测全量跑捕获 0 行、单跑假绿）。故断言直驱桥的
    /// 报告注入面（与生产 close 同一编排实现，仅输出目标不同）：零全局依赖、
    /// 无并发竞态、全量跑确定性。
    #[cfg(feature = "shutdown-coordinator")]
    #[test]
    fn close_emits_per_component_outcomes_on_report_sink() {
        use std::sync::Mutex as StdMutex;
        let captured: Arc<StdMutex<Vec<(xray_common::log::Severity, String)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let sink = {
            let captured = Arc::clone(&captured);
            move |severity: xray_common::log::Severity, message: String| {
                captured.lock().expect("capture ledger").push((severity, message));
            }
        };
        let mut inst = Instance::new();
        inst.add_feature(Arc::new(CountingFeature {
            name: "report-a",
            start_count: Arc::new(AtomicUsize::new(0)),
            close_count: Arc::new(AtomicUsize::new(0)),
            start_fails: false,
        }))
        .unwrap();
        inst.add_feature(Arc::new(PanickyClose)).unwrap();
        inst.start().unwrap();
        // 直驱报告注入面：与生产 close 同一编排实现（仅输出目标不同）。
        let err = crate::shutdown_bridge::close_features_with_sink(
            inst.features(),
            std::time::Duration::from_secs(5),
            &sink,
        )
        .unwrap_err();
        assert!(matches!(err, FeatureError::CloseFailed { .. }), "{err}");

        let captured = captured.lock().expect("capture ledger");
        let has = |sev: xray_common::log::Severity, needle: &str| {
            captured.iter().any(|(s, m)| *s == sev && m.contains(needle))
        };
        assert!(
            has(xray_common::log::Severity::Info, "report-a stopped"),
            "clean outcome info line missing: {captured:?}"
        );
        assert!(
            has(xray_common::log::Severity::Warning, "panicky-close")
                && has(xray_common::log::Severity::Warning, "close panicked (isolated)"),
            "failed outcome warn line missing: {captured:?}"
        );
        assert!(
            has(
                xray_common::log::Severity::Info,
                "instance close report: 2 components (1 stopped, 1 tainted)"
            ),
            "summary line missing: {captured:?}"
        );
    }

    /// T1.1 超时载体：close 长睡（1s ≫ 50ms 测试超时档）。
    struct StuckClose;

    impl Feature for StuckClose {
        fn feature_name(&self) -> &'static str {
            "stuck-close"
        }

        fn close(&self) -> Result<()> {
            std::thread::sleep(std::time::Duration::from_secs(1));
            Ok(())
        }
    }

    #[test]
    fn default_creates_empty_instance() {
        let inst = Instance::default();
        assert_eq!(inst.feature_count(), 0);
        assert!(!inst.is_running());
    }

    /// GH #373：log app 在配置顺序中靠后也先注册（start 序 log 首位）。
    #[test]
    fn new_from_built_registers_log_feature_first_regardless_of_app_order() {
        struct Probe;
        impl Feature for Probe {
            fn feature_name(&self) -> &'static str {
                "log-order-probe"
            }
        }
        let _ = xray_features::registry::register_feature(
            "xray.test.log_order_probe",
            Arc::new(|_data: &[u8]| Ok(Arc::new(Probe) as Arc<dyn Feature>)),
        );
        crate::register::register_all_features();
        let built = xray_conf::BuiltConfig {
            apps: vec![
                xray_conf::BuiltEntry {
                    kind: "xray.test.log_order_probe".into(),
                    data: b"{}".to_vec(),
                },
                xray_conf::BuiltEntry { kind: "log".into(), data: b"{}".to_vec() },
            ],
            ..Default::default()
        };
        let inst = Instance::new_from_built(&built).expect("build");
        let names: Vec<&str> = inst.features().iter().map(|f| f.feature_name()).collect();
        assert_eq!(names.first().copied(), Some("log"), "{names:?}");
        assert!(names.contains(&"log-order-probe"), "{names:?}");
    }

    /// GH #373：logger 构造失败时在其它 Feature 构造前中止（不先占资源）。
    #[test]
    fn new_from_built_invalid_log_config_fails_before_other_factories() {
        let created = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let created_for_factory = Arc::clone(&created);
        let _ = xray_features::registry::register_feature(
            "xray.test.log_fail_probe",
            Arc::new(move |_data: &[u8]| {
                created_for_factory.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Arc::new(xray_features::routing::DefaultRouterFeature) as Arc<dyn Feature>)
            }),
        );
        crate::register::register_all_features();
        let built = xray_conf::BuiltConfig {
            apps: vec![
                xray_conf::BuiltEntry {
                    kind: "xray.test.log_fail_probe".into(),
                    data: b"{}".to_vec(),
                },
                xray_conf::BuiltEntry { kind: "log".into(), data: b"not-json".to_vec() },
            ],
            ..Default::default()
        };
        let err = Instance::new_from_built(&built).err().expect("invalid log config must fail");
        assert!(matches!(err, FeatureError::ConfigInvalid { name: "log", .. }), "{err:?}");
        assert_eq!(
            created.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "other factories must not run before log bootstrap"
        );
    }

    /// GH #373：即使先注册其它 Feature，LogFeature 也排到启动序首位。
    #[test]
    fn log_feature_registers_first_even_when_added_after_others() {
        struct Probe;
        impl Feature for Probe {
            fn feature_name(&self) -> &'static str {
                "log-order-probe"
            }
        }
        let mut inst = Instance::new();
        inst.add_feature(Arc::new(Probe)).unwrap();
        inst.add_feature(Arc::new(
            xray_app_log::LogFeature::new(xray_app_log::LogConfig::default()).unwrap(),
        ))
        .unwrap();
        let names: Vec<&str> = inst.features().iter().map(|f| f.feature_name()).collect();
        assert_eq!(names, vec!["log", "log-order-probe"]);
    }

    #[test]
    fn essential_features_inject_real_stats_manager() {
        // 空配置 → ensure_essential_features 注入 AppStatsFeature（真实计数，非 Noop）。
        let built = xray_conf::BuiltConfig::default();
        let inst = Instance::new_from_built(&built).expect("empty config should build");

        use xray_features::stats::Manager as _;
        let stats = inst
            .get_feature::<crate::register::AppStatsFeature>()
            .expect("stats should be injected when absent from config");
        let counter = stats.register_counter("inbound>>>tag[in]>>>traffic>>>downlink").unwrap();
        counter.add(512);
        assert_eq!(counter.value(), 512, "injected stats must count for real");
    }

    /// bd d881④ 回归：dns 判定类型与实际产物（DnsService）同型——DnsService
    /// 在场不得误报 "no dns feature configured" 并注入 DefaultDnsFeature 兜底。
    #[test]
    fn essential_dns_check_matches_real_dns_service() {
        let mut inst = Instance::new();
        let cfg: xray_app_dns::DnsAppConfig =
            serde_json::from_str("{}").expect("empty dns config json");
        inst.add_feature(Arc::new(xray_app_dns::DnsService::new(cfg.build().unwrap()))).unwrap();
        ensure_essential_features(&mut inst);
        assert!(inst.get_feature::<xray_app_dns::DnsService>().is_some());
        assert!(
            inst.get_feature::<xray_features::dns::DefaultDnsFeature>().is_none(),
            "DnsService 在场时不得再注入 DefaultDnsFeature（误报修复 bd d881④）"
        );
    }

    /// 无 dns app 时仍注入 DefaultDnsFeature 兜底（既有语义保留）。
    #[test]
    fn essential_dns_fallback_injected_when_absent() {
        let mut inst = Instance::new();
        ensure_essential_features(&mut inst);
        assert!(inst.get_feature::<xray_features::dns::DefaultDnsFeature>().is_some());
    }

    /// GH #198/#286：关闭一个实例不得摘掉仍在世的进程级兼容槽（旧实现无条件
    /// `set_shared_dialer(None)` / `clear_dialer_proxy_hook()`，会打断别的活实例）。
    mod global_dialer_slots {
        use std::{
            future::Future,
            io,
            pin::Pin,
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
        };

        use xray_app_dns::dial::{DnsStream, QueryDialer, UdpPacketSession};
        use xray_common::net::{address::Address, destination::Destination, port::Port};
        use xray_transport::{
            connection::Connection,
            sockopt::SocketOptions,
            system_dialer::{DialerProxyChain, dial_system},
        };

        use super::{CountingFeature, Instance};
        use crate::outbound::DIALER_PROXY_HOOK_TEST_LOCK;

        /// 惰性假 DNS 拨号器：本测试只关心槽内引用身份，从不真拨号。
        struct InertDialer;

        impl QueryDialer for InertDialer {
            fn dial_tcp(
                &self,
                _dest: &Destination,
            ) -> Pin<Box<dyn Future<Output = io::Result<DnsStream>> + Send + '_>> {
                Box::pin(async { Err(io::Error::other("inert dialer")) })
            }

            fn dial_udp(
                &self,
                _dest: &Destination,
            ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn UdpPacketSession>>> + Send + '_>>
            {
                Box::pin(async { Err(io::Error::other("inert dialer")) })
            }
        }

        /// 装一个「记录被触达次数」的 DialerProxy 钩子，返回计数句柄。
        fn install_counting_hook() -> Arc<AtomicUsize> {
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&calls);
            xray_transport::system_dialer::set_dialer_proxy_hook(Arc::new(
                move |_tag: &str, _dest: &Destination, _chain: &DialerProxyChain| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async {
                        Err::<Box<dyn Connection>, io::Error>(io::Error::other(
                            "stale hook from a closed instance was reached",
                        ))
                    })
                },
            ));
            calls
        }

        /// 走一次 dialerProxy 拨号：只命中外层可兼容槽，或直接报「无 outbound manager」。
        async fn probe_dialer_proxy() {
            let sockopt = SocketOptions { dialer_proxy: "live-slot".into(), ..Default::default() };
            let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1));
            let _ = dial_system(&dest, &sockopt).await;
        }

        fn instance_with_one_feature() -> Instance {
            let mut inst = Instance::new();
            inst.add_feature(Arc::new(CountingFeature {
                name: "slot-owner",
                start_count: Arc::new(AtomicUsize::new(0)),
                close_count: Arc::new(AtomicUsize::new(0)),
                start_fails: false,
            }))
            .expect("add feature");
            inst
        }

        #[tokio::test]
        #[allow(clippy::await_holding_lock)] // 测试槽锁刻意持有到用例末（bd 4esho，见锁文档）
        async fn closing_one_instance_keeps_other_live_slots() {
            let _guard = DIALER_PROXY_HOOK_TEST_LOCK.lock();
            let live_dialer: Arc<dyn QueryDialer> = Arc::new(InertDialer);
            xray_app_dns::dial::set_shared_dialer(Some(Arc::clone(&live_dialer)));
            let hook_calls = install_counting_hook();

            let mut a = instance_with_one_feature();
            a.start().expect("instance A starts");
            a.close().expect("instance A closes");
            a.close().expect("close 幂等：重复关闭仍 Ok");

            assert!(
                xray_app_dns::dial::shared_dialer()
                    .is_some_and(|installed| Arc::ptr_eq(&installed, &live_dialer)),
                "关闭 A 不得清掉仍在世的 DNS shared dialer（别的实例/兼容槽）"
            );
            probe_dialer_proxy().await;
            assert_eq!(
                hook_calls.load(Ordering::SeqCst),
                1,
                "关闭 A 不得清掉仍在世的 DialerProxy 钩子"
            );

            // 清槽作为对照：探针确实只命中该全局钩子，清后不再触达。
            xray_app_dns::dial::set_shared_dialer(None);
            xray_transport::system_dialer::clear_dialer_proxy_hook();
            probe_dialer_proxy().await;
            assert_eq!(hook_calls.load(Ordering::SeqCst), 1, "清槽后拨号不得再触达钩子");
        }
    }

    /// GH #267：FakeDNS 引擎按实例绑定（无进程级共享槽）——缺 provider 拒启、
    /// 配置后同引擎可分配+反查、第二实例不能改写第一实例引擎。
    mod fakedns_instance_dependency {
        use std::sync::Arc;

        use xray_conf::{BuiltConfig, BuiltEntry};
        use xray_features::FeatureError;

        use super::Instance;
        use crate::register::register_all_features;

        fn built_with_dns_and_fakedns(fake_dns_json: Option<&str>) -> BuiltConfig {
            let mut apps = vec![BuiltEntry {
                kind: "dns".to_string(),
                data: br#"{"servers":["fakedns"]}"#.to_vec(),
            }];
            if let Some(json) = fake_dns_json {
                apps.push(BuiltEntry {
                    kind: "fakeDns".to_string(),
                    data: json.as_bytes().to_vec(),
                });
            }
            BuiltConfig { apps, ..Default::default() }
        }

        #[tokio::test]
        async fn missing_fakedns_provider_rejects_dns_service_publication() {
            register_all_features();
            let built = built_with_dns_and_fakedns(None);
            match Instance::new_from_built(&built) {
                Err(FeatureError::ConfigInvalid { name, message }) => {
                    assert_eq!(name, "dns");
                    assert!(
                        message.contains("fakeDns") && message.contains("fakedns"),
                        "error must name the missing provider: {message}"
                    );
                },
                Ok(_) => panic!("missing fakeDns must reject instance construction"),
                Err(other) => {
                    panic!("missing fakeDns must reject with ConfigInvalid, got {other:?}")
                },
            }
        }

        async fn query_fake_ip(inst: &Instance, domain: &str) -> std::net::IpAddr {
            use xray_app_dns::config::IpOption;
            let dns = inst.get_feature::<xray_app_dns::DnsService>().expect("dns service");
            let (ips, ttl) = dns
                .lookup_ip(
                    domain,
                    IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: true },
                )
                .await
                .expect("fakedns lookup must succeed");
            assert_eq!(ttl, 1);
            assert_eq!(ips.len(), 1);
            ips[0]
        }

        #[tokio::test]
        async fn configured_provider_allows_allocation_and_dispatcher_reverse_lookup() {
            register_all_features();
            let built =
                built_with_dns_and_fakedns(Some(r#"{"ipPool":"198.18.0.0/15","poolSize":1024}"#));
            let inst = Instance::new_from_built(&built).expect("configured fakeDns must build");
            let fake = inst.get_feature::<crate::register::FakeDnsFeature>().expect("fakeDns");
            let bridge = crate::register::fake_dns_engine_bridge(fake.engine());

            let ip = query_fake_ip(&inst, "example.com").await;
            assert!(fake.engine().is_ip_in_pool(ip), "IP must come from configured pool: {ip}");
            assert_eq!(bridge.get_domain_from_fake_dns(&ip), "example.com");

            // DNS 侧槽已绑定该引擎（再次绑定被拒，不替换），且与 dispatcher 桥同一 Arc。
            let dns = inst.get_feature::<xray_app_dns::DnsService>().expect("dns service");
            let dns_engine = dns.bound_fake_dns_engine().expect("dns fakedns slot bound");
            let feature_engine: Arc<dyn xray_app_dns::nameserver::fakedns::FakeDnsEngine> =
                fake.engine();
            assert!(
                Arc::ptr_eq(&dns_engine, &feature_engine),
                "DNS-side fakedns engine and dispatcher bridge must be the same Arc"
            );
            let other: Arc<dyn xray_app_dns::nameserver::fakedns::FakeDnsEngine> =
                Arc::new(xray_app_dns::fakedns::Holder::new_default().expect("holder"));
            assert!(
                dns.bind_fake_dns_engine(other).is_err(),
                "already-bound slot must reject replacement"
            );
            let ip_again = query_fake_ip(&inst, "example.com").await;
            assert_eq!(ip, ip_again, "engine must remain the same instance-owned one");
        }

        #[tokio::test]
        async fn second_instance_cannot_change_first_instance_engine() {
            register_all_features();
            let built_a =
                built_with_dns_and_fakedns(Some(r#"{"ipPool":"198.18.0.0/15","poolSize":1024}"#));
            let built_b =
                built_with_dns_and_fakedns(Some(r#"{"ipPool":"172.16.0.0/12","poolSize":1024}"#));
            let inst_a = Instance::new_from_built(&built_a).expect("instance A");
            let fake_a =
                inst_a.get_feature::<crate::register::FakeDnsFeature>().expect("A fakeDns");
            let ip_a_before = query_fake_ip(&inst_a, "first.example").await;
            assert!(fake_a.engine().is_ip_in_pool(ip_a_before));

            let inst_b = Instance::new_from_built(&built_b).expect("instance B");
            let fake_b =
                inst_b.get_feature::<crate::register::FakeDnsFeature>().expect("B fakeDns");
            let ip_b = query_fake_ip(&inst_b, "second.example").await;
            assert!(fake_b.engine().is_ip_in_pool(ip_b));
            assert!(!fake_a.engine().is_ip_in_pool(ip_b), "B's IP must not be in A's pool");
            assert!(!fake_b.engine().is_ip_in_pool(ip_a_before), "A's IP must not be in B's pool");

            let ip_a_after = query_fake_ip(&inst_a, "third.example").await;
            assert!(
                fake_a.engine().is_ip_in_pool(ip_a_after),
                "instance B must not change instance A's engine: {ip_a_after}"
            );
            assert_eq!(
                fake_a.engine().get_domain_from_fake_dns(ip_a_after).as_deref(),
                Some("third.example"),
                "A's engine must own A's newly allocated fake IP"
            );
        }

        /// GH #192：并发 A/B 两实例各自 DNS 侧分配与 dispatcher 侧反查互不串——
        /// A 的池只产 A 的 IP、A 的桥只反查 A 的域名，B 同理。
        #[tokio::test]
        async fn concurrent_instances_keep_fake_dns_allocation_and_reverse_lookup_isolated() {
            register_all_features();
            let mut inst_a = Instance::new_from_built(&built_with_dns_and_fakedns(Some(
                r#"{"ipPool":"198.18.0.0/15","poolSize":1024}"#,
            )))
            .expect("instance A");
            let mut inst_b = Instance::new_from_built(&built_with_dns_and_fakedns(Some(
                r#"{"ipPool":"172.16.0.0/12","poolSize":1024}"#,
            )))
            .expect("instance B");
            inst_a.start().expect("instance A start");
            inst_b.start().expect("instance B start");

            let fake_a =
                inst_a.get_feature::<crate::register::FakeDnsFeature>().expect("A fakeDns");
            let fake_b =
                inst_b.get_feature::<crate::register::FakeDnsFeature>().expect("B fakeDns");
            let bridge_a = crate::register::fake_dns_engine_bridge(fake_a.engine());
            let bridge_b = crate::register::fake_dns_engine_bridge(fake_b.engine());

            let (a1, a2, b1, b2) = tokio::join!(
                query_fake_ip(&inst_a, "a1.example"),
                query_fake_ip(&inst_a, "a2.example"),
                query_fake_ip(&inst_b, "b1.example"),
                query_fake_ip(&inst_b, "b2.example"),
            );
            for (ip, domain) in
                [(a1, "a1.example"), (a2, "a2.example"), (b1, "b1.example"), (b2, "b2.example")]
            {
                let is_a = domain.starts_with('a');
                let (own, other, own_bridge, other_bridge) = if is_a {
                    (&fake_a, &fake_b, &bridge_a, &bridge_b)
                } else {
                    (&fake_b, &fake_a, &bridge_b, &bridge_a)
                };
                assert!(own.engine().is_ip_in_pool(ip), "{domain}: {ip} must be in own pool");
                assert!(
                    !other.engine().is_ip_in_pool(ip),
                    "{domain}: {ip} must not be in the other instance's pool"
                );
                assert_eq!(
                    own_bridge.get_domain_from_fake_dns(&ip),
                    domain,
                    "{domain}: own dispatcher bridge must reverse-resolve {ip}"
                );
                assert_eq!(
                    other_bridge.get_domain_from_fake_dns(&ip),
                    "",
                    "{domain}: other instance's bridge must not resolve {ip}"
                );
            }

            inst_a.close_async().await.expect("close A");
            inst_b.close_async().await.expect("close B");
        }

        /// GH #192：A 启动 → B 启动 → 关 A → B 继续用 B 池；再启动替换实例 C，
        /// B 的分配/反查仍不受影响（无进程级共享槽可被关闭/替换清空）。
        #[tokio::test]
        async fn closing_a_keeps_b_and_replacement_instance_isolated() {
            register_all_features();
            let mut inst_a = Instance::new_from_built(&built_with_dns_and_fakedns(Some(
                r#"{"ipPool":"198.18.0.0/15","poolSize":1024}"#,
            )))
            .expect("instance A");
            let mut inst_b = Instance::new_from_built(&built_with_dns_and_fakedns(Some(
                r#"{"ipPool":"172.16.0.0/12","poolSize":1024}"#,
            )))
            .expect("instance B");
            inst_a.start().expect("instance A start");
            inst_b.start().expect("instance B start");

            let fake_a =
                inst_a.get_feature::<crate::register::FakeDnsFeature>().expect("A fakeDns");
            let fake_b =
                inst_b.get_feature::<crate::register::FakeDnsFeature>().expect("B fakeDns");
            let bridge_a = crate::register::fake_dns_engine_bridge(fake_a.engine());
            let bridge_b = crate::register::fake_dns_engine_bridge(fake_b.engine());

            let ip_a = query_fake_ip(&inst_a, "a-before-close.example").await;
            assert!(fake_a.engine().is_ip_in_pool(ip_a));
            assert_eq!(bridge_a.get_domain_from_fake_dns(&ip_a), "a-before-close.example");

            let ip_b_before = query_fake_ip(&inst_b, "b-before-close.example").await;
            assert!(fake_b.engine().is_ip_in_pool(ip_b_before));
            assert_eq!(bridge_b.get_domain_from_fake_dns(&ip_b_before), "b-before-close.example");

            inst_a.close_async().await.expect("close A");
            drop(inst_a);

            let ip_b_after = query_fake_ip(&inst_b, "b-after-close.example").await;
            assert!(
                fake_b.engine().is_ip_in_pool(ip_b_after),
                "B must keep allocating from pool B"
            );
            assert!(!fake_a.engine().is_ip_in_pool(ip_b_after), "B must not drift into A's pool");
            assert_eq!(
                bridge_b.get_domain_from_fake_dns(&ip_b_after),
                "b-after-close.example",
                "B's dispatcher bridge must keep reverse-resolving after A closes"
            );

            // 替换/热重载顺序：A 关闭后启动 C，C 池独立且不改写 B。
            let mut inst_c = Instance::new_from_built(&built_with_dns_and_fakedns(Some(
                r#"{"ipPool":"192.168.0.0/16","poolSize":1024}"#,
            )))
            .expect("replacement instance C");
            inst_c.start().expect("instance C start");
            let fake_c =
                inst_c.get_feature::<crate::register::FakeDnsFeature>().expect("C fakeDns");
            let bridge_c = crate::register::fake_dns_engine_bridge(fake_c.engine());

            let ip_c = query_fake_ip(&inst_c, "c-replacement.example").await;
            assert!(fake_c.engine().is_ip_in_pool(ip_c));
            assert!(!fake_b.engine().is_ip_in_pool(ip_c), "C must not allocate from B's pool");
            assert_eq!(bridge_c.get_domain_from_fake_dns(&ip_c), "c-replacement.example");

            let ip_b_still = query_fake_ip(&inst_b, "b-after-c.example").await;
            assert!(
                fake_b.engine().is_ip_in_pool(ip_b_still),
                "B must remain on pool B after C starts"
            );
            assert!(!fake_c.engine().is_ip_in_pool(ip_b_still));
            assert_eq!(bridge_b.get_domain_from_fake_dns(&ip_b_still), "b-after-c.example");
            assert_eq!(bridge_c.get_domain_from_fake_dns(&ip_b_still), "");

            inst_b.close_async().await.expect("close B");
            inst_c.close_async().await.expect("close C");
        }
    }

    /// GH #712：system dialer 的 DNS 客户端随 Instance 作用域，多实例交错
    /// 拨号各命中自己的 recording resolver；关闭 A 不清掉/不保留 B 的解析器。
    mod system_dialer_dns_scope {
        use std::{
            net::{IpAddr, Ipv4Addr},
            sync::Arc,
        };

        use parking_lot::Mutex;
        use xray_app_dispatcher::{DispatchHandler, default::PinFuture};
        use xray_common::net::{address::Address, destination::Destination, port::Port};
        use xray_features::dns::{DnsClient, DnsError, IpOption};
        use xray_transport::{
            link::Link,
            sockopt::{DomainStrategy, SocketOptions},
            system_dialer::dial_system_with_context,
        };

        use super::Instance;
        use crate::outbound::{scope_handler_system_dns, with_dialer_proxy_hook_lock};

        /// recording resolver：固定返回 127.0.0.1，记录收到的 (domain, IpOption)。
        struct RecordingDns {
            seen: Mutex<Vec<(String, IpOption)>>,
        }

        impl RecordingDns {
            fn new() -> Arc<Self> {
                Arc::new(Self { seen: Mutex::new(Vec::new()) })
            }

            fn queries(&self) -> Vec<(String, IpOption)> {
                self.seen.lock().clone()
            }
        }

        #[async_trait::async_trait]
        impl DnsClient for RecordingDns {
            async fn lookup_ip(
                &self,
                domain: &str,
                option: IpOption,
            ) -> Result<(Vec<IpAddr>, u32), DnsError> {
                self.seen.lock().push((domain.to_string(), option));
                Ok((vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], 300))
            }
        }

        fn force_ipv4_sockopt() -> SocketOptions {
            SocketOptions { domain_strategy: DomainStrategy::ForceIPv4, ..SocketOptions::default() }
        }

        /// 经实例显式拨号上下文跑一次 DomainStrategy 预解析 system dial。
        async fn dial_via(inst: &Instance, domain: &str, port: u16) {
            let dest = Destination::tcp(Address::new_domain(domain), Port::new(port));
            let ctx = inst.dial_context();
            let conn = dial_system_with_context(&dest, &force_ipv4_sockopt(), &ctx)
                .await
                .unwrap_or_else(|e| panic!("dial {domain} via instance resolver failed: {e}"));
            drop(conn);
        }

        fn expected_force_v4_option() -> IpOption {
            IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false }
        }

        #[tokio::test]
        async fn instances_interleave_system_dials_and_use_own_resolver() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let resolver_a = RecordingDns::new();
            let resolver_b = RecordingDns::new();
            let mut a = Instance::new();
            let mut b = Instance::new();
            a.set_system_dns_client(Arc::clone(&resolver_a) as Arc<dyn DnsClient>);
            b.set_system_dns_client(Arc::clone(&resolver_b) as Arc<dyn DnsClient>);

            // 交错拨号 A/B/A/B：各 resolver 只见到自己的域名原文（大小写保留 =
            // 域名解析不改写目标 hostname）与 Go LookupForIP 的 ForceIPv4 族策略。
            dial_via(&a, "Alpha.example.test", port).await;
            dial_via(&b, "beta.example.test", port).await;
            dial_via(&a, "gamma.example.test", port).await;
            dial_via(&b, "Delta.example.test", port).await;

            let opt = expected_force_v4_option();
            assert_eq!(
                resolver_a.queries(),
                vec![
                    ("Alpha.example.test".to_string(), opt),
                    ("gamma.example.test".to_string(), opt),
                ],
                "A 只命中 A 的 resolver"
            );
            assert_eq!(
                resolver_b.queries(),
                vec![
                    ("beta.example.test".to_string(), opt),
                    ("Delta.example.test".to_string(), opt),
                ],
                "B 只命中 B 的 resolver"
            );
            drop(listener);
        }

        #[tokio::test]
        async fn closing_a_keeps_b_resolver_and_releases_a() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let resolver_a = RecordingDns::new();
            let resolver_b = RecordingDns::new();
            // 构造顺序 B 先 A 后：老全局槽最后一个写入者是 A。
            let mut b = Instance::new();
            b.set_system_dns_client(Arc::clone(&resolver_b) as Arc<dyn DnsClient>);
            let mut a = Instance::new();
            a.set_system_dns_client(Arc::clone(&resolver_a) as Arc<dyn DnsClient>);

            let weak_a = Arc::downgrade(&resolver_a);
            drop(resolver_a);
            dial_via(&b, "b-before-close.example.test", port).await;
            with_dialer_proxy_hook_lock(|| a.close()).expect("close A ok");

            dial_via(&b, "b-after-close.example.test", port).await;
            assert_eq!(
                resolver_b.queries().into_iter().map(|(domain, _)| domain).collect::<Vec<_>>(),
                vec!["b-before-close.example.test", "b-after-close.example.test"],
                "B 的 resolver 不受 A 构造/关闭影响"
            );
            assert!(
                weak_a.upgrade().is_none(),
                "关闭 A 后其 system DNS client Arc 仍被实例/全局保留"
            );
            // 实例构造与关闭均未触碰进程级兼容槽（本测试未注入该槽 → 作用域外
            // lookup 必报未初始化，而非命中 A/B 的 resolver）。
            let err = xray_transport::system_dialer::lookup_for_ip(
                "no-global.example.test",
                DomainStrategy::UseIPv4,
                None,
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("DNS client not initialized"), "got: {err}");
            drop(listener);
        }

        /// 生产接线面：outbound handler 经 [`scope_handler_system_dns`] 进入实例
        /// 作用域后，兼容入口 `dial_system` 在 dispatch future 内解析到本实例
        /// resolver（两实例并发 dispatch 互不串扰）。
        struct DialProbe {
            sockopt: SocketOptions,
            outcomes: Arc<Mutex<Vec<String>>>,
        }

        impl std::fmt::Debug for DialProbe {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("DialProbe").finish()
            }
        }

        impl DispatchHandler for DialProbe {
            fn tag(&self) -> &str {
                "probe"
            }

            fn dispatch(&self, dest: &Destination, _link: Link) -> PinFuture<()> {
                let dest = dest.clone();
                let sockopt = self.sockopt.clone();
                let outcomes = Arc::clone(&self.outcomes);
                Box::pin(async move {
                    let outcome =
                        match xray_transport::system_dialer::dial_system(&dest, &sockopt).await {
                            Ok(conn) => {
                                drop(conn);
                                "ok".to_string()
                            },
                            Err(e) => format!("err: {e}"),
                        };
                    outcomes.lock().push(outcome);
                })
            }
        }

        fn probe_link() -> Link {
            let (client, _server) = tokio::io::duplex(64);
            let (reader, writer) = tokio::io::split(client);
            Link::new(xray_buf::io::new_reader(reader), xray_buf::io::new_writer(writer))
        }

        #[tokio::test]
        async fn production_handler_scope_interleaves_two_instances() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let resolver_a = RecordingDns::new();
            let resolver_b = RecordingDns::new();
            let mut a = Instance::new();
            let mut b = Instance::new();
            a.set_system_dns_client(Arc::clone(&resolver_a) as Arc<dyn DnsClient>);
            b.set_system_dns_client(Arc::clone(&resolver_b) as Arc<dyn DnsClient>);

            let outcomes_a = Arc::new(Mutex::new(Vec::new()));
            let outcomes_b = Arc::new(Mutex::new(Vec::new()));
            let handler_a = scope_handler_system_dns(
                Arc::new(DialProbe {
                    sockopt: force_ipv4_sockopt(),
                    outcomes: Arc::clone(&outcomes_a),
                }),
                a.system_dns_client(),
            );
            let handler_b = scope_handler_system_dns(
                Arc::new(DialProbe {
                    sockopt: force_ipv4_sockopt(),
                    outcomes: Arc::clone(&outcomes_b),
                }),
                b.system_dns_client(),
            );
            let dest_a =
                Destination::tcp(Address::new_domain("scope-a.example.test"), Port::new(port));
            let dest_b =
                Destination::tcp(Address::new_domain("scope-b.example.test"), Port::new(port));

            tokio::join!(
                handler_a.dispatch(&dest_a, probe_link()),
                handler_b.dispatch(&dest_b, probe_link()),
            );

            assert_eq!(outcomes_a.lock().as_slice(), &["ok".to_string()], "A 拨号成功");
            assert_eq!(outcomes_b.lock().as_slice(), &["ok".to_string()], "B 拨号成功");
            let opt = expected_force_v4_option();
            assert_eq!(resolver_a.queries(), vec![("scope-a.example.test".to_string(), opt)]);
            assert_eq!(resolver_b.queries(), vec![("scope-b.example.test".to_string(), opt)]);
            drop(listener);
        }
    }

    /// GH #709：DNS 服务后台任务生命周期——Instance 关闭必须排空 DnsService scope，
    /// 重复实例循环不残留控制器/任务，A/B 实例互相隔离。
    mod dns_lifecycle {
        use std::sync::Arc;

        use super::Instance;
        use crate::outbound::{DIALER_PROXY_HOOK_TEST_LOCK, with_dialer_proxy_hook_lock};

        fn instance_with_dns() -> (Instance, Arc<xray_app_dns::DnsService>) {
            let cfg: xray_app_dns::DnsAppConfig =
                serde_json::from_str(r#"{"servers":[{"address":"8.8.8.8","port":53}]}"#)
                    .expect("dns config json");
            let dns =
                Arc::new(xray_app_dns::DnsService::new(cfg.build().expect("dns config build")));
            let mut inst = Instance::new();
            inst.add_feature(Arc::clone(&dns)).expect("register dns feature");
            inst.start().expect("instance start");
            (inst, dns)
        }

        /// 异步权威入口：DNS 服务 scope 在途任务（cleanup + 任意托管后台任务）
        /// 必须在 close_async 返回前归零，且 scope 已关。
        #[tokio::test]
        #[allow(clippy::await_holding_lock)] // 测试持槽锁跨 await：close 摘进程级 dialer 钩子槽
        async fn close_async_drains_dns_service_scope() {
            let _guard = DIALER_PROXY_HOOK_TEST_LOCK.lock();
            let (mut inst, dns) = instance_with_dns();
            assert!(dns.scope().in_flight() >= 1, "start registers DNS cleanup task");
            // 模拟 DoH h2 连接驱动等常驻后台任务：挂在同一服务 scope。
            let _blocked = dns
                .scope()
                .spawn(async { std::future::pending::<()>().await })
                .expect("scope open admits background task");
            assert!(dns.scope().in_flight() >= 2);

            inst.close_async().await.expect("close_async drains DNS scope");
            assert_eq!(
                dns.scope().in_flight(),
                0,
                "close_async returns only after DNS tasks drained"
            );
            assert!(dns.scope().fx_scope().is_closed(), "DNS scope gate closed on close");

            // 幂等：二次 close 不 panic、仍 Ok。
            inst.close_async().await.expect("second close_async is idempotent");
            assert_eq!(dns.scope().in_flight(), 0);
        }

        /// 生产 CLI 走 multi-thread runtime 的同步 close：必须同样排空 DNS scope。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn sync_close_drains_dns_scope_on_multi_thread_runtime() {
            let (mut inst, dns) = instance_with_dns();
            assert!(dns.scope().in_flight() >= 1);
            with_dialer_proxy_hook_lock(|| inst.close()).expect("sync close drains DNS scope");
            assert_eq!(
                dns.scope().in_flight(),
                0,
                "sync close returns only after DNS tasks drained"
            );
        }

        /// current_thread runtime 的唯一线程即调用方：同步 close 不得阻塞自锁，
        /// 必须显式报在途未排空；随后 close_async 可补排空至归零。
        #[tokio::test]
        #[allow(clippy::await_holding_lock)] // 测试持槽锁跨 await：close 摘进程级 dialer 钩子槽
        async fn sync_close_reports_pending_on_current_thread_then_close_async_drains() {
            let _guard = DIALER_PROXY_HOOK_TEST_LOCK.lock();
            let (mut inst, dns) = instance_with_dns();
            let err = inst.close().expect_err("current_thread sync close cannot block-wait");
            assert!(
                matches!(&err, xray_features::FeatureError::CloseFailed { name: "dns", .. }),
                "unexpected error: {err}"
            );
            assert!(dns.scope().in_flight() >= 1, "pending DNS task explicitly reported");

            inst.close_async().await.expect("close_async drains pending DNS scope");
            assert_eq!(dns.scope().in_flight(), 0);
        }

        /// A/B DNS 实例互相隔离；重复 create/start/close 循环不累积在途任务。
        #[tokio::test]
        #[allow(clippy::await_holding_lock)] // 测试持槽锁跨 await：close 摘进程级 dialer 钩子槽
        async fn dns_instances_close_independently_and_cycles_do_not_accumulate() {
            let _guard = DIALER_PROXY_HOOK_TEST_LOCK.lock();
            for cycle in 0..3 {
                let (mut a, dns_a) = instance_with_dns();
                let (mut b, dns_b) = instance_with_dns();
                assert!(
                    !std::ptr::eq(dns_a.scope().fx_scope(), dns_b.scope().fx_scope()),
                    "each instance owns its scope"
                );
                assert!(dns_a.scope().in_flight() >= 1 && dns_b.scope().in_flight() >= 1);

                a.close_async().await.expect("close A");
                assert_eq!(dns_a.scope().in_flight(), 0, "cycle {cycle}: A drained");
                assert!(dns_a.scope().fx_scope().is_closed());
                assert!(dns_b.scope().in_flight() >= 1, "cycle {cycle}: closing A must not stop B");
                assert!(!dns_b.scope().fx_scope().is_closed(), "cycle {cycle}: B gate stays open");

                b.close_async().await.expect("close B");
                assert_eq!(dns_b.scope().in_flight(), 0, "cycle {cycle}: B drained");
                drop(a);
                drop(b);
                drop(dns_a);
                drop(dns_b);
            }
        }
    }

    /// GH #491：Instance::close_async 等待 Commander gRPC serve task 终止后返回
    /// （同步 Feature::close 只请求停止，异步 drain 段补齐终局回执）。
    #[tokio::test]
    async fn close_async_awaits_commander_serve_task() {
        use std::sync::Arc;

        let port = xray_common::testing::pick_free_ports(1).await[0];
        let commander =
            Arc::new(xray_app_commander::Commander::new("api", Some(format!("127.0.0.1:{port}"))));
        let mut inst = Instance::new();
        inst.add_feature(Arc::clone(&commander)).expect("register commander feature");
        inst.start().expect("instance start");
        assert!(commander.running());
        let _ = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("commander must be listening");
        inst.close_async().await.expect("instance close_async");
        assert!(!commander.running(), "feature close marks commander stopped");
        let rebound = tokio::net::TcpListener::bind(("127.0.0.1", port)).await;
        assert!(
            rebound.is_ok(),
            "commander listener must be released before close_async returns: {:?}",
            rebound.err()
        );
    }
}

/// GH #267：校验并绑定本实例 FakeDNS 依赖（对应 Go `nodeserver.go` 经
/// `RequireFeatures` 取 `FakeDNSEngine`，缺失即 nameserver 构造失败）。
///
/// 只在 DNS 服务含 `servers: ["fakedns"]` 时动作：缺 `FakeDnsFeature` 返回
/// `ConfigInvalid` 拒启；在则把该 feature 的同一 `Arc<HolderMulti>` 绑进
/// DNS 侧槽（与 dispatcher 桥同引擎）。槽按实例独立，第二实例无法改写本实例。
fn bind_fake_dns_dependency(inst: &Instance) -> Result<()> {
    let Some(dns) = inst.get_feature::<xray_app_dns::DnsService>() else {
        return Ok(());
    };
    if !dns.requires_fake_dns() {
        return Ok(());
    }
    let Some(fake) = inst.get_feature::<crate::register::FakeDnsFeature>() else {
        return Err(FeatureError::ConfigInvalid {
            name: "dns",
            message: "dns nameserver \"fakedns\" requires a configured fakeDns app/feature"
                .to_string(),
        });
    };
    let engine: Arc<dyn xray_app_dns::nameserver::fakedns::FakeDnsEngine> = fake.engine();
    dns.bind_fake_dns_engine(engine).map_err(|e| FeatureError::ConfigInvalid {
        name: "dns",
        message: format!("bind fakeDns engine: {e}"),
    })
}

/// essentialFeatures: 当配置中缺少关键 app 时，注入默认实现。
/// 对应 Go xray-core `essentialFeatures` 函数。
///
/// stats 注入真实 [`AppStatsFeature`]（Go 同样注入真实 app/stats.Instance），
/// 其余为占位实现。
fn ensure_essential_features(inst: &mut Instance) {
    use xray_features::{
        dns::DefaultDnsFeature, policy::DefaultPolicyFeature, routing::DefaultRouterFeature,
    };

    // bd d881④：判定类型必须是实际产物 `DnsService`（register.rs dns_factory
    // 注册的类型）。此前查 `DefaultDnsFeature` 恒 None → 每次启动误报
    // "no dns feature configured" 并多注入一个兜底。
    if inst.get_feature::<xray_app_dns::DnsService>().is_none() {
        tracing::info!("no dns feature configured, injecting default");
        inst.add_feature(Arc::new(DefaultDnsFeature)).ok();
    }
    if inst.get_feature::<DefaultPolicyFeature>().is_none() {
        tracing::info!("no policy feature configured, injecting default");
        inst.add_feature(Arc::new(DefaultPolicyFeature)).ok();
    }
    if inst.get_feature::<DefaultRouterFeature>().is_none() {
        tracing::info!("no router feature configured, injecting default");
        inst.add_feature(Arc::new(DefaultRouterFeature)).ok();
    }
    if inst.get_feature::<crate::register::AppStatsFeature>().is_none() {
        tracing::info!("no stats feature configured, injecting real stats manager");
        inst.add_feature(Arc::new(crate::register::AppStatsFeature::new())).ok();
    }
}

/// GH #710/#713：Instance 级 XUDP 会话表与出站网卡策略隔离（真实双实例 harness）。
#[cfg(test)]
mod instance_isolation_tests {
    use std::{
        collections::HashMap,
        net::Ipv4Addr,
        sync::{
            Arc, LazyLock, Once,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use parking_lot::Mutex;
    use tokio::sync::Mutex as AsyncMutex;
    use xray_buf::{
        io::{Reader as IoReader, Writer as IoWriter},
        pipe,
        reader::BufferedReader,
    };
    use xray_common::net::{
        address::Address, destination::Destination, network::Network, port::Port,
    };
    use xray_mux::{
        client::Link as MuxLink,
        frame::FrameMetadata,
        session::XudpStatus,
        worker::{DispatchError, Dispatcher, ServerWorker},
    };
    use xray_transport::{
        sockopt::SocketOptions,
        system_dialer::{
            DialerController, TUN_OUTBOUND_IFACE, dial_system_with_context,
            register_dialer_controller,
        },
    };

    use super::Instance;

    fn udp_dest() -> Destination {
        Destination::new(Address::ipv4(Ipv4Addr::new(8, 8, 8, 8)), Port::new(53), Network::UDP)
    }

    type KeptIo = (Box<dyn IoReader>, Box<dyn IoWriter>);

    /// 记录 dispatch 次数并持有链接两端（防 pump 立即 EOF）。
    struct RecordingDispatcher {
        dispatches: Arc<AtomicUsize>,
        keepers: Arc<Mutex<Vec<KeptIo>>>,
    }

    #[async_trait::async_trait]
    impl Dispatcher for RecordingDispatcher {
        async fn dispatch(&self, _dest: Destination) -> Result<MuxLink, DispatchError> {
            self.dispatches.fetch_add(1, Ordering::SeqCst);
            let (ret_r, ret_w) = pipe::new();
            let (pay_r, pay_w) = pipe::new();
            self.keepers.lock().push((Box::new(pay_r), Box::new(ret_w)));
            Ok(MuxLink { reader: Box::new(ret_r), writer: Box::new(pay_w) })
        }
    }

    async fn send_xudp_new(
        worker: &ServerWorker,
        gid: [u8; 8],
        sid: u16,
        payload: &[u8],
    ) -> (pipe::Reader, Arc<AsyncMutex<Option<Box<dyn IoWriter>>>>) {
        let mut meta = FrameMetadata::new_session(sid, udp_dest());
        meta.set_global_id(gid);
        let mut wire = meta.to_bytes().expect("meta encode");
        wire.extend_from_slice(&xray_common::serial::write_uint16(payload.len() as u16));
        wire.extend_from_slice(payload);
        let mut reader = BufferedReader::new(xray_buf::io::new_reader(std::io::Cursor::new(wire)));
        let (carrier_r, carrier_w) = pipe::new();
        let lw: Arc<AsyncMutex<Option<Box<dyn IoWriter>>>> =
            Arc::new(AsyncMutex::new(Some(Box::new(carrier_w))));
        assert!(worker.process_frame(&mut reader, &lw).await.expect("XUDP New frame"));
        (carrier_r, lw)
    }

    /// GH #710：两 Instance 同 GlobalID 独立上游；A 内两 carrier 复用 A 的 entry；
    /// 关闭 A 只封口/清空 A 的 manager，B 仍可用且计数回基线。
    #[tokio::test]
    async fn xudp_registry_is_instance_scoped_and_close_isolated() {
        let mut a = Instance::new();
        let mut b = Instance::new();
        let manager_a = a.xudp_manager();
        let manager_b = b.xudp_manager();
        assert!(!Arc::ptr_eq(&manager_a, &manager_b), "每 Instance 一份 XUDP 表");

        let dispatches_a = Arc::new(AtomicUsize::new(0));
        let dispatches_b = Arc::new(AtomicUsize::new(0));
        let dispatcher_a = Arc::new(RecordingDispatcher {
            dispatches: Arc::clone(&dispatches_a),
            keepers: Arc::new(Mutex::new(Vec::new())),
        });
        let dispatcher_b = Arc::new(RecordingDispatcher {
            dispatches: Arc::clone(&dispatches_b),
            keepers: Arc::new(Mutex::new(Vec::new())),
        });
        let gid = [0x91u8; 8];
        let worker_a1 =
            ServerWorker::new(dispatcher_a.clone()).with_xudp_manager(Arc::clone(&manager_a));
        let worker_a2 = ServerWorker::new(dispatcher_a).with_xudp_manager(Arc::clone(&manager_a));
        let worker_b = ServerWorker::new(dispatcher_b).with_xudp_manager(Arc::clone(&manager_b));

        // A carrier 1：New 建上游。
        let (_ka1, _lwa1) = send_xudp_new(&worker_a1, gid, 1, b"a-first").await;
        assert_eq!(dispatches_a.load(Ordering::SeqCst), 1);
        // A carrier 2：同 GlobalID 命中 A 的 entry → rebind 复用上游，不再 dispatch。
        let (_ka2, _lwa2) = send_xudp_new(&worker_a2, gid, 2, b"a-rebind").await;
        assert_eq!(dispatches_a.load(Ordering::SeqCst), 1, "A 内多 carrier 复用 A 的 entry");
        assert_eq!(manager_a.len().await, 1);
        // B：同 GlobalID 独立上游（不与 A 串表）。
        let (_kb, _lwb) = send_xudp_new(&worker_b, gid, 1, b"b-first").await;
        assert_eq!(dispatches_b.load(Ordering::SeqCst), 1);
        assert_eq!(manager_b.len().await, 1);
        let entry_a = manager_a.get(&gid).await.expect("A entry");
        let entry_b = manager_b.get(&gid).await.expect("B entry");
        let a_session = entry_a.mux().and_then(|w| w.upgrade()).expect("A session");
        let b_session = entry_b.mux().and_then(|w| w.upgrade()).expect("B session");
        assert!(!Arc::ptr_eq(&a_session, &b_session), "A/B 会话/上游互相独立");

        // 关闭 A：A 表封口清空、清理任务归零；B 条目仍 Active 且可继续接新会话。
        a.close_async().await.expect("close A");
        assert!(manager_a.is_closed());
        assert_eq!(manager_a.len().await, 0, "关闭后 A 表为空");
        assert_eq!(manager_a.in_flight(), 0, "A 清理任务 join 后计数回基线");
        assert!(!manager_b.is_closed(), "B manager 未被 A 关闭影响");
        assert_eq!(manager_b.get(&gid).await.expect("B entry alive").status, XudpStatus::Active);
        let (_kb2, _lwb2) = send_xudp_new(&worker_b, [0x92u8; 8], 2, b"b-after").await;
        assert_eq!(dispatches_b.load(Ordering::SeqCst), 2, "关闭 A 后 B 仍可建立新上游");
        assert_eq!(manager_b.len().await, 2);

        // 收尾：B 关闭也回基线。
        b.close_async().await.expect("close B");
        assert_eq!(manager_b.len().await, 0);
        assert_eq!(manager_b.in_flight(), 0);
    }

    type SeenPorts = Arc<Mutex<HashMap<u16, Option<u32>>>>;
    static PROBE_SEEN: LazyLock<SeenPorts> = LazyLock::new(|| Arc::new(Mutex::new(HashMap::new())));

    /// 注册记录型 DialerController：记录每个目标端口在 system dial 时看到的
    /// Instance 策略网卡索引（真实拨号路径，loopback 连接、不绑定 OS 网卡）。
    fn probe_seen() -> SeenPorts {
        static REGISTERED: Once = Once::new();
        REGISTERED.call_once(|| {
            let controller: DialerController = Arc::new(move |_socket, dest| {
                let index = TUN_OUTBOUND_IFACE
                    .try_with(|policy| {
                        policy
                            .as_ref()
                            .and_then(
                                xray_transport::system_dialer::OutboundInterfacePolicy::current,
                            )
                            .map(|binding| binding.index)
                    })
                    .ok()
                    .flatten();
                PROBE_SEEN.lock().insert(dest.port(), index);
                Ok(())
            });
            let _ = register_dialer_controller(controller);
        });
        Arc::clone(&PROBE_SEEN)
    }

    /// GH #713：两 Instance 的 dial_context 携带各自网卡策略；真实 system dial
    /// 各看到自己的索引；A 撤销租约/关闭不破坏 B 的绑定。
    #[tokio::test]
    async fn outbound_iface_policies_are_instance_scoped_and_close_isolated() {
        let seen = probe_seen();
        let mut a = Instance::new();
        let mut b = Instance::new();
        let policy_a = a.outbound_iface_policy();
        let policy_b = b.outbound_iface_policy();
        let lease_a = policy_a.bind(2, "eth0");
        let lease_b = policy_b.bind(7, "wlan0");

        let listen_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("listen A");
        let listen_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("listen B");
        let port_a = listen_a.local_addr().unwrap().port();
        let port_b = listen_b.local_addr().unwrap().port();
        let sock = SocketOptions::default();
        let dest_a = Destination::tcp(Address::ipv4(Ipv4Addr::LOCALHOST), Port::new(port_a));
        let dest_b = Destination::tcp(Address::ipv4(Ipv4Addr::LOCALHOST), Port::new(port_b));

        let ctx_a = a.dial_context();
        let ctx_b = b.dial_context();
        let (ra, rb) = tokio::join!(
            dial_system_with_context(&dest_a, &sock, &ctx_a),
            dial_system_with_context(&dest_b, &sock, &ctx_b),
        );
        drop(ra.expect("dial A"));
        drop(rb.expect("dial B"));
        assert_eq!(seen.lock().get(&port_a).copied().flatten(), Some(2), "A 拨号看到索引 2");
        assert_eq!(seen.lock().get(&port_b).copied().flatten(), Some(7), "B 拨号看到索引 7");

        // A 撤销（TUN 关闭/回滚路径）：A 变无绑定，B 仍 7；A stale revoke 无副作用。
        assert!(lease_a.revoke());
        let ctx_a = a.dial_context();
        let ctx_b = b.dial_context();
        let (ra, rb) = tokio::join!(
            dial_system_with_context(&dest_a, &sock, &ctx_a),
            dial_system_with_context(&dest_b, &sock, &ctx_b),
        );
        drop(ra.expect("dial A after revoke"));
        drop(rb.expect("dial B after A revoke"));
        assert!(matches!(seen.lock().get(&port_a), Some(None)), "A 撤销后无绑定");
        assert_eq!(seen.lock().get(&port_b).copied().flatten(), Some(7), "B 绑定不受 A 撤销影响");
        assert!(!lease_a.revoke(), "stale A revoke no-op");
        assert_eq!(policy_b.current().map(|b| b.index), Some(7));

        // 关闭 A（Instance 级）不碰 B 的策略/租约。
        a.close_async().await.expect("close A");
        assert_eq!(policy_b.current().map(|b| b.index), Some(7));
        let ctx_b = b.dial_context();
        let rb = dial_system_with_context(&dest_b, &sock, &ctx_b).await;
        drop(rb.expect("dial B after close A"));
        assert_eq!(seen.lock().get(&port_b).copied().flatten(), Some(7));

        assert!(lease_b.revoke());
        b.close_async().await.expect("close B");
    }
}
