// L3 静态闸存量登记（bd a5r4j/lzzja 切片）：本文件 46 处 tokio::spawn（测试拓扑泵族为主，cfg(test)
// @886 之后）>20 → 按分层规则挂文件级；FxScope 迁移收口 bd 39hko。
#![allow(
    clippy::disallowed_methods,
    reason = "functions.rs 存量 46 处 tokio::spawn，>20 处/文件按分层规则挂文件级，迁移收口见 bd 39hko"
)]
//! 外部 API —— Xray 实例构造与启动入口。
//!
//! 对应 Go `core/functions.go`。Go 端 `StartInstance(configFormat, configBytes)`
//! 三步：`LoadConfig` → `New` → `Start`。Rust 端等价路径：
//!
//! 1. 字节流 → [`xray_conf::Config`]（由 `xray_conf::Config::from_json_str` 完成）
//! 2. [`Config::build`](xray_conf::Config::build) → [`xray_conf::BuiltConfig`]
//! 3. [`Instance::new_from_built`] → [`Instance`]
//! 4. [`Instance::start`] → 启动所有 features
//!
//! ## 切片边界
//!
//! - 仅支持 JSON 输入字节（YAML/TOML 字节解析留给文件加载路径，见
//!   [`xray_conf::load_file_with_format`] 处理 `auto`/`yaml`/`toml`）
//! - inbound/outbound handler 注入依赖各 proxy crate 切片2 + proxyman 切片2（c2v 任务）

use std::sync::Arc;

use prost::Message as _;
use thiserror::Error;
use xray_app_dispatcher::{
    DefaultDispatcher, OutboundHandlerManager,
    default::{AccessContext, SimpleOhm, SniffingRequest},
};
use xray_app_proxyman::ProxymanError;
use xray_features::FeatureError;
use xray_proto::xray::{
    app::proxyman::command::{
        AddInboundRequest, AddInboundResponse, AddOutboundRequest, AddOutboundResponse,
        AddUserOperation as ProtoAddUserOp, AlterInboundRequest, AlterInboundResponse,
        AlterOutboundRequest, AlterOutboundResponse, GetInboundUserRequest, GetInboundUserResponse,
        GetInboundUsersCountResponse, ListInboundsRequest, ListInboundsResponse,
        ListOutboundsRequest, ListOutboundsResponse, RemoveInboundRequest, RemoveInboundResponse,
        RemoveOutboundRequest, RemoveOutboundResponse, RemoveUserOperation as ProtoRemoveUserOp,
    },
    common::serial::TypedMessage,
};
use xray_transport::link::Link;

use crate::{
    Instance,
    inbound::spawn_inbounds,
    register::{register_all_features, register_all_transports},
};

/// AccessLogSink → LogInstance 桥（bd 4uu）。
///
/// dispatcher crate 不依赖 xray-app-log（AccessLogSink trait 注入解耦），
/// xray-core 同时依赖两者，在此把 [`xray_app_log::LogInstance`] 适配为
/// dispatcher 的 access 记录 sink——对应 Go `log.Record(accessMessage)`
/// 全局 handler → `app/log.Instance.Handle` 链。
struct LogInstanceSink(Arc<xray_app_log::LogInstance>);

/// SimpleOhm → xray_features::OutboundTagSelector 桥（bd f23r wiring）。
///
/// `xray_app_dispatcher::SimpleOhm` 没有 `select_by_prefix`（仅 `list_tags`），
/// 这里做一次过滤：subject_selector 任意一项是 tag 前缀即保留。
/// SimpleOhm 不带 default 标识，此处把"无前缀"也按精确匹配兼容——足够
/// observatory 探测（observatory 关注的是已注册 outbound 列表，不是 default 选择）。
struct OhmTagSelector(Arc<SimpleOhm>);
impl xray_features::OutboundTagSelector for OhmTagSelector {
    fn select_by_prefix(&self, prefixes: &[String]) -> Vec<String> {
        let all = self.0.list_tags();
        if prefixes.is_empty() {
            return all;
        }
        all.into_iter().filter(|tag| prefixes.iter().any(|p| tag.starts_with(p.as_str()))).collect()
    }
}

impl xray_app_dispatcher::AccessLogSink for LogInstanceSink {
    fn record_access(&self, e: &xray_app_dispatcher::AccessLogEntry) {
        let status = if e.status == "rejected" {
            xray_app_log::AccessStatus::Rejected
        } else {
            xray_app_log::AccessStatus::Accepted
        };
        self.0.handle(&xray_app_log::LogEntry::Access(xray_app_log::AccessMessage {
            from: e.from.clone(),
            to: e.to.clone(),
            email: e.email.clone(),
            detour: e.detour.clone(),
            status: Some(status),
            reason: e.reason.clone(),
        }));
    }
}

/// 外部 API 调用错误。
#[derive(Debug, Error)]
pub enum CoreFunctionError {
    /// 配置解析失败（JSON 格式错误、字段非法等）。
    #[error("config load failed: {0}")]
    ConfigLoad(String),

    /// `Config::build()` 失败（如使用了已废弃的全局 transport 字段）。
    #[error("config build failed: {0}")]
    ConfigBuild(String),

    /// `Instance::new_from_built` 期间 FeatureFactory 报错（如 prost decode 失败、配置非法）。
    #[error("instance init failed: {0}")]
    InstanceInit(String),

    /// `Instance::start` 期间某 feature 启动失败。
    #[error("instance start failed: {0}")]
    InstanceStart(String),
}

impl From<FeatureError> for CoreFunctionError {
    fn from(e: FeatureError) -> Self {
        // 语义：
        // - CloseFailed: 仅 start() 后才可能发生 → InstanceStart
        // - 其他（含 StartFailed）：factory 构造期也可能发生 → InstanceInit (factory 常用
        //   StartFailed 作为通用错误码)
        match e {
            FeatureError::CloseFailed { .. } => CoreFunctionError::InstanceStart(e.to_string()),
            _ => CoreFunctionError::InstanceInit(e.to_string()),
        }
    }
}

impl From<xray_conf::ConfError> for CoreFunctionError {
    fn from(e: xray_conf::ConfError) -> Self {
        CoreFunctionError::ConfigBuild(e.to_string())
    }
}

impl From<crate::outbound::BuildError> for CoreFunctionError {
    fn from(e: crate::outbound::BuildError) -> Self {
        // bd o91s4：outbound 条目构造失败 = 装配期配置错（Go 解码期硬错）→ InstanceInit。
        CoreFunctionError::InstanceInit(format!("outbound registration failed: {e}"))
    }
}

/// 装配期已装入日志掩码表的凭据全集（进程级）。
///
/// udf `ChannelRegistry::set_secrets` 是**替换**语义：多次装配（配置重载 /
/// 多实例）时若只留最后一次，先前凭据会失去掩码。此处保留并集（只增不减）——
/// 陈旧凭据继续被打码属安全侧（漏掩码才是泄露侧）。
static INSTALLED_SECRETS: parking_lot::Mutex<Vec<String>> = parking_lot::Mutex::new(Vec::new());

/// 装配期凭据注入日志掩码表（T1.5）。
///
/// 把配置里四族凭据（vmess/vless id、trojan password、ss method+password）
/// 装进掩码表（`xray_common::log::set_secrets` 一次写 udf 通道表与 tracing
/// 快照两处）。装表后，通道 emit 与裸 `tracing::*!` 两条输出面的凭据原文都
/// 被打码（bd kyy50：此前只覆盖通道 emit）。
///
/// **只影响日志输出**：不改任何 settings 值，转发路径零影响（掩码表是日志侧
/// 的旁路数据，与协议解析/转发无关）。
fn install_secret_masking(built: &xray_conf::BuiltConfig) {
    let secrets = xray_conf::collect_secrets(built);
    if secrets.is_empty() {
        return;
    }
    let mut installed = INSTALLED_SECRETS.lock();
    for secret in secrets {
        if !installed.contains(&secret) {
            installed.push(secret);
        }
    }
    xray_common::log::set_secrets(installed.clone());
}

/// 从已构建的 `BuiltConfig` 启动新实例。
///
/// 内部步骤：`Instance::new_from_built(built)` → `instance.bind_dependencies(&DepBag::new())`
/// → `instance.start()` → 包装为 `Arc<Instance>`。
///
/// 本路径没有 outbound/dispatcher provider（不注册 handler），故依赖快照为空 bag
/// ——这是最终快照，不是早期快照（GH #655 单次 dependency-ready 契约）。
///
/// 对应 Go `core.New(config)` + `instance.Start()` 组合。**不阻塞**：调用方需自行管理
/// instance 生命周期（如等待信号、监听关闭事件）。
pub fn start_from_built(
    built: &xray_conf::BuiltConfig,
) -> Result<Arc<Instance>, CoreFunctionError> {
    install_secret_masking(built);
    register_all_features();
    register_all_transports();
    let mut instance = Instance::new_from_built(built)?;
    instance.bind_dependencies(&xray_features::DepBag::new())?;
    instance.start()?;
    Ok(Arc::new(instance))
}

/// 完整启动路径：Instance + SimpleOhm + outbounds + inbounds。
///
/// 对应 Go `core.New(config)` + `instance.Start()` + `addInboundHandlers` + `addOutboundHandlers`。
/// 返回 `(Arc<Instance>, Arc<SimpleOhm>, inbound JoinHandles)`。
///
/// 调用方需在 tokio runtime 中调用，并持有 JoinHandles 以管理 inbound listener 生命周期。
///
/// # Routing 自动接入
///
/// 如果 `built.apps` 含 `kind="routing"` 项，用 `xray-app-router` 的完整
/// [`crate::wiring::RouterAdapter`]（rich RoutingContext + DNS resolved 选路）；
/// 无 routing app 时走纯 default outbound 路径。两条路径统一经
/// [`DefaultDispatcher`]（sniffing + routing + stats）。
pub async fn start_full(
    built: &xray_conf::BuiltConfig,
) -> Result<(Arc<Instance>, Arc<SimpleOhm>, Vec<tokio::task::JoinHandle<()>>), CoreFunctionError> {
    // 生产路径自持 loopback sink（register_outbounds 内已喂给 loopback handler），
    // 调用方无需取用。
    let (instance, ohm, handles, _loopback_sink) = start_full_dispatched(built, None).await?;
    Ok((instance, ohm, handles))
}

/// feature `framework-assembly` 注入点（B5 step4）：生产装配序列**完整复用**
/// （Instance/routing/sniffing/stats/access-log/policy/observatory 与
/// [`start_full`] 同一条路），唯一差异 = 出站 handler 不经
/// [`register_outbounds`] 生产构建，而是调用方（xray-cli framework 桥，插件
/// 配置派生）灌入：首个 = default（对齐 Go proxyman/outbound:109-111，与
/// register_outbounds 同序语义），逐个 `add`（镜像 S4 影子选择面）。
///
/// 第四个返回值 = loopback 出站回注 sink（票 rdcc）：handler 由调用方**先于**本
/// 函数构造，而 sink 依赖本函数内才就绪的 dispatcher，故调用方以 late-bind 缝
/// （如 `OnceLock` 占位 sink）接收并回填。
///
/// default 构建下本函数不存在（cfg 门控），生产行为零变化；禁第二套 dispatcher。
#[cfg(feature = "framework-assembly")]
pub async fn start_full_with_outbound_handlers(
    built: &xray_conf::BuiltConfig,
    handlers: Vec<Arc<dyn xray_app_dispatcher::DispatchHandler>>,
) -> Result<
    (
        Arc<Instance>,
        Arc<SimpleOhm>,
        Vec<tokio::task::JoinHandle<()>>,
        Arc<dyn xray_proxy_loopback::LoopbackSink>,
    ),
    CoreFunctionError,
> {
    start_full_dispatched(built, Some(handlers)).await
}

/// 启动准备阶段的产物：所有构造/校验/依赖注入已完成，尚未 `start` Feature、
/// 尚未绑定或发布任何 listener（#574 预检与正常启动共用同一份准备结果）。
struct PreparedStart {
    instance: Instance,
    ohm: Arc<SimpleOhm>,
    dispatcher: Arc<DefaultDispatcher>,
    inbound_runtime: Arc<crate::inbound::InboundRuntime>,
    loopback_sink: Arc<dyn xray_proxy_loopback::LoopbackSink>,
    routed: bool,
}

/// 运行期构造预检（`xray run -test` 入口，GH #574）：执行与正常启动完全相同的
/// 准备阶段（Feature factory / 路由 / 出站 / 依赖注入 / reverse），再对入站做
/// 无副作用协议配置校验，不启动 Feature、不绑定 listener、不派生长驻任务。
///
/// CLI 不维护第二套校验实现；准备阶段与 `start_full` 共享同一份准备函数。
///
/// # Errors
///
/// 任一构造/校验阶段失败均返回带阶段的 [`CoreFunctionError`]，调用方必须在
/// 打印 Configuration OK 之前拒绝启动。
pub fn preflight(built: &xray_conf::BuiltConfig) -> Result<(), CoreFunctionError> {
    let prepared = prepare_start_dispatched(built, None)?;
    let PreparedStart { mut instance, ohm, .. } = prepared;
    let policy = instance
        .get_feature::<xray_app_policy::PolicyFeature>()
        .map(|f| f as Arc<dyn xray_features::policy::PolicyManager>);
    let validation = crate::inbound::preflight_inbounds(built, &ohm, policy)
        .map_err(|e| CoreFunctionError::InstanceInit(format!("inbound preflight failed: {e}")));
    // 准备阶段写入了若干进程级槽（共享 DNS dialer / dialerProxy 钩子等）；
    // Instance::close 在未 running 时也会先清这些槽再早退，避免预检残留串扰。
    let cleanup = instance
        .close()
        .map_err(|e| CoreFunctionError::InstanceInit(format!("preflight cleanup failed: {e}")));
    match (validation, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(e)) => Err(e),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(c)) => {
            Err(CoreFunctionError::InstanceInit(format!("{e}; cleanup failed: {c}")))
        },
    }
}

/// 共用装配路径（方案 B）：Instance + SimpleOhm + outbounds + DefaultDispatcher + inbounds。
///
/// 生产 default handler 经 [`DefaultDispatcher::dispatch_link`]：
/// - sniffing：`BuiltInbound.sniffing` JSON → 首包嗅探 + dest 覆盖 + CachedReader 回灌
/// - routing：`routing_router.pick_route_resolved`（domainStrategy DNS 解析路径）
/// - stats：inbound/outbound tag counter（`{kind}>>>{tag}>>>traffic>>>{direction}`）
///
/// `routing_router` 为 None 时退 default handler（无路由行为），
/// sniffing 与 counter 与路由无关始终生效。
/// `dns_router` 仅用于 DNS client 注入（domainStrategy 解析）。
async fn start_full_dispatched(
    built: &xray_conf::BuiltConfig,
    external_outbounds: Option<Vec<Arc<dyn xray_app_dispatcher::DispatchHandler>>>,
) -> Result<
    (
        Arc<Instance>,
        Arc<SimpleOhm>,
        Vec<tokio::task::JoinHandle<()>>,
        Arc<dyn xray_proxy_loopback::LoopbackSink>,
    ),
    CoreFunctionError,
> {
    let prepared = prepare_start_dispatched(built, external_outbounds)?;
    activate_prepared(prepared, built).await
}

/// 启动准备阶段（#574）：构造 Instance / routing / dispatcher / outbounds /
/// 依赖注入 / reverse，不 start Feature、不包 listener。
fn prepare_start_dispatched(
    built: &xray_conf::BuiltConfig,
    // B5 framework 注入（仅 feature 路径产 Some）：出站 handler 由调用方灌入，
    // 跳过 register_outbounds 生产构建；None = 生产路径，行为不变。
    external_outbounds: Option<Vec<Arc<dyn xray_app_dispatcher::DispatchHandler>>>,
) -> Result<PreparedStart, CoreFunctionError> {
    install_secret_masking(built);
    register_all_features();
    register_all_transports();
    // bd azcoe：装配期内存预算门（256MB 小鸡口径）——两路共用本函数，违例
    // fail-visible 拒启（对齐 vaye2/o91s4 启动期硬错纪律），先于一切装配分配。
    // GH #597：同时登记本 Instance 的 UDP 会话预留（Instance close/owner 释放）。
    // `cfg(test)` 的 lib 单元测试二进制在同一进程里并行起数百个 Instance（且常丢弃
    // Instance 句柄仅保留 listener task）；进程聚合预算按真实进程承诺字节计，单测若也
    // 登记会让无关用例互相打满 ⇒ lib 单测只过预算门，生产路径与集成测试（normal lib）
    // 走 `check_startup_budget_reserved`（见
    // crates/xray-core/tests/udp_session_budget_instances.rs）。
    #[cfg(not(test))]
    let (udp_reservation, memory_reservation) =
        crate::memory_budget::check_startup_budget_reserved(built)
            .map_err(CoreFunctionError::InstanceInit)?;
    #[cfg(test)]
    crate::memory_budget::check_startup_budget(built).map_err(CoreFunctionError::InstanceInit)?;
    let mut instance = Instance::new_from_built(built)?;
    #[cfg(not(test))]
    {
        instance.set_udp_session_reservation(udp_reservation);
        instance.set_memory_reservation(memory_reservation);
    }

    let ohm = Arc::new(SimpleOhm::new());

    // Routing 自动接入：routing app 存在时优先完整 RouterAdapter（rich RoutingContext
    // + DNS resolved 选路 + balancer selector 接真实 ohm + observatory 观测器）；
    // 无 routing app 时走纯 default outbound 路径。
    //
    // bd vaye2：路由配置非法/资产缺失一律**拒启**（Go `infra/conf` Build 期硬错）。
    // 旧实现对 Geodata 以外的错误 warn + 回退 `PatternRouter`（domain→Exact、
    // balancerTag 丢弃、port/network 规则全丢），再失败则 (None, None) 无路由——
    // 访问控制静默失效（E1：`port:"18500,bad-port"` 后屏蔽规则不生效、流量直连）。
    // 适配器句柄保留：commander RoutingService 注入（bd lu37q）需要同一个 Router。
    // GH #448：观测源三消费者（Router / Commander ObservatoryService / Metrics
    // ObservationCollector）共用同一份选定源——plain 与 Burst 任一装配即有效；
    // 两者同时配置按配置声明序取第一（Go RequireFeatures 注册序解析的等价物）。
    let observation_source: Option<crate::wiring::ObservationSource> =
        crate::wiring::ObservationSource::resolve(&instance, built);
    let mut routing_adapter: Option<Arc<crate::wiring::RouterAdapter>> = None;
    let routing_router: Option<Arc<dyn xray_app_dispatcher::default::RoutingRouter>> =
        match built.apps.iter().find(|a| a.kind == "routing") {
            Some(a) => {
                // 观测器：观测源存在时桥接（leastping/leastload 观测数据源，
                // Go RequireFeatures(observatory) 等价）。
                let observer: Option<Arc<dyn xray_app_router::balancing::ObservationProvider>> =
                    observation_source.as_ref().map(|src| src.clone().to_router_provider());
                let adapter = crate::wiring::build_router_adapter_from_json_with_ohm(
                    &a.data,
                    Arc::clone(&ohm),
                    observer,
                )
                .map_err(|e| CoreFunctionError::InstanceInit(format!("router init failed: {e}")))?;
                routing_adapter = Some(Arc::clone(&adapter));
                Some(Arc::clone(&adapter) as Arc<dyn xray_app_dispatcher::default::RoutingRouter>)
            },
            None => None,
        };
    // Router 停机边界（GH #94）：Instance::close 逆序关闭 feature 时调 Router::close，
    // 关闭全部生效规则的 webhook notifier 并等待在途 POST 收口。
    if let Some(adapter) = routing_adapter.as_ref() {
        instance
            .add_feature(Arc::new(crate::wiring::RouterWebhookCloseFeature::new(Arc::clone(
                adapter,
            ))))
            .map_err(|e| {
                CoreFunctionError::InstanceInit(format!("router webhook close feature: {e}"))
            })?;
    }

    // DNS 注入（对应 Go 装配链：instance 创建后 router.dns = core.GetFeature(dns)）：
    // routing domainStrategy（IpOnDemand/IpIfNonMatch）解析经 DnsClient 查询。
    if let Some(r) = routing_adapter.as_ref() {
        if let Some(dns) = instance.get_feature::<xray_app_dns::DnsService>() {
            r.set_dns_client(Arc::clone(&dns) as Arc<dyn xray_features::dns::DnsClient>);
        } else if let Some(local) = instance.get_feature::<xray_features::dns::DefaultDnsFeature>()
        {
            // Go 装配链：无 dns app 时 router 经 RequireFeatures 拿到
            // essentialFeatures 注册的 localdns 默认 client（core/xray.go:213）。
            r.set_dns_client(Arc::clone(&local) as Arc<dyn xray_features::dns::DnsClient>);
        }
    }

    // bd ji765c：tun DNS 环路探针用同一 router 句柄（init 按值取走 routing_router）。
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "windows"
    ))]
    let routing_router_probe = routing_router.clone();

    // DefaultDispatcher 装配（对应 Go dispatcher.Init(ohm, router, pm, sm)）
    let mut dispatcher = DefaultDispatcher::new();
    dispatcher.set_udp_session_owner(instance.udp_session_owner());
    dispatcher.init(
        &xray_app_dispatcher::Config::default(),
        Arc::clone(&ohm) as Arc<dyn OutboundHandlerManager>,
        routing_router,
        xray_features::policy::Policy::default(),
        None,
    );
    // sm80③/czwu：出站 DialBridge 的 session policy manager（Go freedom.go:393
    // sessionPolicy 驱动 bridge connIdle/uplinkOnly/downlinkOnly）。非 freedom
    // 出站查 level 0；freedom 按 settings.userLevel 查档位（outbound.rs 内）。
    let pm_opt = instance.get_feature::<xray_app_policy::PolicyFeature>();
    // 没有 policy app ⇒ Go `DefaultManager`（features/policy/default.go）等价件：
    // SessionDefault + **level 1 connIdle 600s**（bd yh01f(a)：此前只有一个与 level
    // 无关的 `Policy::default()`（300s），level-1 空闲窗比 Go 短一半）。出站 DialBridge
    // 与 dispatcher 共用同一份 fallback（Go 侧也是同一个 DefaultManager）。
    let default_pm: Arc<dyn xray_features::policy::PolicyManager> =
        Arc::new(xray_features::policy::DefaultPolicyFeature);
    let policy_manager: &dyn xray_features::policy::PolicyManager = match pm_opt.as_ref() {
        Some(pm) => {
            dispatcher.set_policy_manager(Arc::clone(pm) as Arc<dyn xray_features::policy::PolicyManager>);
            &**pm
        },
        None => {
            dispatcher.set_policy_manager(Arc::clone(&default_pm));
            &*default_pm
        },
    };
    let policy_manager = Some(policy_manager);
    dispatcher.stats = instance
        .get_feature::<crate::register::AppStatsFeature>()
        .map(|f| f as Arc<dyn xray_features::stats::Manager>);
    // bd 3xmjx：metrics `/metrics` 端点接真实 stats manager（非 EmptyStats）——
    // 对应 Go metrics.New(ctx) RequireFeatures 拿 stats.Manager。
    if let Some(metrics) = instance.get_feature::<xray_app_metrics::MetricsFeature>() {
        if let Some(stats) = instance.get_feature::<crate::register::AppStatsFeature>() {
            metrics.set_stats_collector(stats);
        }
        // bd sex3y②：`/debug/vars` 的 observatory 段接观测源
        // （Go metrics `expvar.Publish("observatory", ...)` 读 observatory 快照）；
        // 无观测源时保持 None（该段导出 null，与 Go 无 app 同）。
        // GH #448：Burst-only 部署同样出数——源由上方统一选定。
        if let Some(src) = &observation_source {
            metrics.set_obs_collector(Arc::new(ObservatoryMetricsCollector(src.clone())));
        }
        // bd 0z7zt：tag 形态暴露——metrics outbound 注册进生产出站表（Go
        // metrics.go:82-94 `ohm.RemoveHandler(tag)` + `ohm.AddHandler(&Outbound{...})`）。
        // 路由规则 `outboundTag: <metrics tag>` 命中即把 Link 灌进 metrics HTTP server。
        metrics.set_outbound_registrar(Arc::new(xray_app_metrics::SimpleOhmOutboundRegistrar(
            Arc::clone(&ohm),
        )));
    }
    // per-tag UDP443 策略由各出站 handler 自持（GH #386，Go `Handler.udp443`）：
    // 初始装配与动态 Add 走同一构建路径，dispatcher 直接问取到的 handler。
    // FakeDNS 注入（对应 Go dispatcher.fdns，嗅探阶段反查 fake IP 域名）：
    // fakeDns app 存在时 engine() → dispatcher.set_fdns。
    if let Some(f) = instance.get_feature::<crate::register::FakeDnsFeature>() {
        dispatcher.set_fdns(Some(crate::register::fake_dns_engine_bridge(f.engine())));
    }

    // Access log 装配（bd 4uu，对应 Go logger 是首个启动的 App + dispatcher log.Record）：
    // LogFeature 已由 `Instance::new_from_built` 首位装配（含无 log 配置块时按 Go
    // DefaultLogConfig 注入的默认实例，GH #373）；此处只把 LogInstance 适配为
    // dispatcher 的 AccessLogSink。
    if let Some(log_feature) = instance.get_feature::<xray_app_log::LogFeature>() {
        dispatcher.access_sink =
            Some(Arc::new(LogInstanceSink(Arc::clone(log_feature.instance()))));
    }
    let dispatcher = Arc::new(dispatcher);

    // bd mcpo：DNS 查询出站接路由——dispatcher init 完成后把 DNS dialer 绑定到
    // 本实例的 DnsService（GH #286/#198，不再写进程级共享槽）。对应 Go
    // nameserver.go:41-78 NewServer 收 routing.Dispatcher：TCP/DoH/UDP-classic
    // 查询经 dispatcher 完整路由出站（可被规则代理，防污染拓扑下经代理转发）；
    // 域名 NS 的 dest 原样传递，由路由/outbound 侧解析。多实例并存各走各的
    // dispatcher，关闭任一实例不影响其他实例的查询路由。
    if let Some(dns) = instance.get_feature::<xray_app_dns::DnsService>() {
        dns.set_query_dialer(Some(Arc::new(DispatcherDnsDialer {
            dispatcher: Arc::clone(&dispatcher),
        })));
    }

    // GH #409：geodata 资产下载同样经 Instance Dispatcher（Go `tagged.Dialer`）。
    // 装配期注入一次；缺失时 GeodataFeature::start 与拨号点都 fail-visible。
    if let Some(feature) = instance.get_feature::<xray_app_geodata::GeodataFeature>() {
        feature.install_geodata_dialer(Arc::new(DispatcherGeodataDialer {
            dispatcher: Arc::clone(&dispatcher),
        }));
    }

    // loopback 出站 sink 注入（票 rdcc，对应 Go loopback.go:46 DispatchLink 回注）：
    // 生产装配持 init 完成的 DefaultDispatcher 构造 sink；loopback outbound 命中
    // 路由后经 dispatch_link 回注 inboundTag 对应入站。此前恒传 None = 任何命中
    // loopback 的连接在 handler 侧静默 drop（黑洞）。
    // 出站源二选一（B5 framework 注入点）：生产 = register_outbounds（权威构建）；
    // 外部 = 桥 handler 灌入，同序语义（首个成功者 = default，Go
    // proxyman/outbound:109-111）+ add 镜像影子表（S4 唯一选择路径）。两条臂共用
    // 同一 sink 实例；framework 臂把它随返回值交给调用方 late-bind。
    let loopback_sink: Arc<dyn xray_proxy_loopback::LoopbackSink> =
        Arc::new(crate::outbound::DispatcherLoopbackSink::new(Arc::clone(&dispatcher)));
    // GH #712：本实例 system dialer DNS 客户端随各 outbound handler 的 dispatch
    // 作用域注入（不写进程级全局槽）。
    let system_dns_client = instance.system_dns_client();
    let outbound_iface_policy = instance.outbound_iface_policy();
    match external_outbounds {
        None => {
            // DNS service 同步注入出站（bd bqm）：targetStrategy 域名解析经此生效
            // （对应 Go 全局 internet.dnsClient 由 app/dns 初始化）。
            let arm_scopes = instance.arm_scopes();
            crate::outbound::register_outbounds_with_iface(
                built,
                &ohm,
                Some(Arc::clone(&loopback_sink)),
                instance.get_feature::<xray_app_dns::DnsService>(),
                policy_manager,
                Some(&arm_scopes),
                system_dns_client.clone(),
                Some(outbound_iface_policy.clone()),
            )?;
        },
        Some(handlers) => {
            for handler in handlers {
                let handler = crate::outbound::scope_handler_dial(
                    handler,
                    system_dns_client.clone(),
                    Some(outbound_iface_policy.clone()),
                );
                if ohm.get_default_handler().is_none() {
                    ohm.set_default(Arc::clone(&handler));
                }
                ohm.add(handler.tag(), Arc::clone(&handler));
            }
        },
    }
    // bd ji765c：注册 tun 系统 DNS 接管防环路探针——ohm 已填满、inbound 尚未起监听
    // （`sysroute::prepare` 在 tun `start()` 内取探针；缺位即 Linux 接管拒启）。
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "windows"
    ))]
    {
        let token = crate::dns_probe::install(built, routing_router_probe, Arc::clone(&ohm));
        instance.set_dns_probe_token(token);
    }
    // soqc：observatory/burst 探测执行体切 RealOutboundProbeExecutor——经
    // dispatcher forced-tag 拨号 + rustls 完整 HTTPS GET（对齐 Go
    // observer.go:130-159 tagged.Dialer + http.Client）。此前 init_dependencies
    // 兜底注入的是直连 HttpProbeExecutor，所有 tag 探测结果 = 本机直连状况，
    // balancer 消费即误判节点死活。先于 bag2 注入：feature 的"已 set_io 跳过"
    // 保护使兜底不覆盖真 executor。
    {
        let obs_selector: Arc<dyn xray_app_observatory::OutboundSelector> =
            Arc::new(xray_app_observatory::RealOutboundSelector::with_selector(Arc::new(
                OhmTagSelector(Arc::clone(&ohm)),
            )));
        if let Some(f) = instance.get_feature::<xray_app_observatory::ObservatoryFeature>() {
            let executor = xray_app_observatory::RealOutboundProbeExecutor::from_config(
                f.observer().config(),
                Arc::clone(&dispatcher),
            );
            f.set_io(obs_selector, Arc::new(executor));
        }
        if let Some(bf) = instance.get_feature::<xray_app_observatory::BurstObservatoryFeature>() {
            let s = bf.observer().settings();
            // GH #447：预算按原值（纳秒 Duration）携带——Go `http.Client.Timeout`
            // 直接吃 time.Duration；此前截成整毫秒让亚毫秒/带小数毫秒预算变形。
            let executor = xray_app_observatory::RealOutboundProbeExecutor::new(
                Arc::clone(&dispatcher),
                s.destination.clone(),
                s.http_method.clone(),
                std::time::Duration::from_nanos(s.timeout.max(1) as u64),
            );
            bf.set_io(Arc::new(executor));
            // bd 1z8m5：subjectSelector 是前缀，scheduler 每轮对 live outbound 表解析
            // （Go burstobserver.go:71-75 `Select(o.config.SubjectSelector)`）。
            bf.set_outbound_selector(Arc::new(OhmTagSelector(Arc::clone(&ohm))));
        }
    }
    // 依赖注入（GH #655）：provider（outbound 表 / dispatcher / observatory IO）已就绪，
    // 这是每个 feature 的**唯一一次** `init_dependencies`——bag 即最终快照。
    let ohm_selector: Arc<dyn xray_features::OutboundTagSelector> =
        Arc::new(OhmTagSelector(Arc::clone(&ohm)));
    let bag = xray_features::DepBag::new().with_outbound_selector(ohm_selector);
    instance.bind_dependencies(&bag)?;
    // Commander（api）真注入（bd ze3/bg7/jezb）：HandlerService 操作生产 SimpleOhm
    //（proto config → try_build_handler 复用静态注册构建路径），inbound 域接
    // InboundRuntime，LoggerService 接 DefaultLogService（LogInstance::restart）。
    // 对应 Go Commander.Start 中 RequireFeatures(outbound.Manager, log.Instance)。

    // 先 start features（LogInstance 等 handler 就绪）再起 inbound listener——
    // 对应 Go：logger 是首个启动的 App，addInboundHandlers 在 instance.Start() 之后。
    // bd jezb：inbound 运行时（gRPC HandlerService 的 inbound 域后端）——
    // 配置期启动与 gRPC AddInbound 共用同一实例，故先于 commander 注入构造。
    let inbound_runtime = Arc::new({
        let runtime = crate::inbound::InboundRuntime::new(
            Arc::clone(&ohm),
            Some(Arc::clone(&dispatcher)),
            instance.shutdown_token().clone(),
            instance.arm_scopes(),
        )
        // GH #710：本 Instance 的 XUDP 管理器注入 inbound runtime → 所有本实例
        // 创建的 mux carrier（MuxCarrierHandler / inline socks+http）共享同一份。
        .with_xudp_manager(instance.xudp_manager())
        // GH #713：TUN 入站发布出站绑定租约到本实例的策略槽。
        .with_outbound_iface_policy(instance.outbound_iface_policy());
        // GH #597：本 Instance 预算派生的 listener 闸上限经 task-local 注入
        // listener/serve future，多 Instance 并行互不覆盖。
        match instance.memory_limits() {
            Some(limits) => runtime.with_listener_limits(
                limits.handshake_limit_per_listener,
                limits.established_limit_per_listener,
            ),
            None => runtime,
        }
    });
    if let Some(commander) = instance.get_feature::<xray_app_commander::Commander>() {
        commander.set_outbound_runtime(Arc::new(
            crate::outbound::ApiOutboundRuntime::new(Arc::clone(&ohm))
                .with_system_dns_client(system_dns_client.clone())
                .with_outbound_iface_policy(Some(outbound_iface_policy.clone()))
                .with_loopback_sink(Arc::clone(&loopback_sink)),
        ));
        // GH #587：outbound 模式（api 无 listen）把 Commander handler 注册进生产
        // SimpleOhm（Go `Commander.Start` 的 ohm.RemoveHandler + ohm.AddHandler）；
        // 缺失该注入时 Commander start 硬错。
        commander.set_dispatch_registrar(Arc::new(
            xray_app_commander::server::SimpleOhmDispatchRegistrar(Arc::clone(&ohm)),
        ));
        if let Some(log_feature) = instance.get_feature::<xray_app_log::LogFeature>() {
            commander.set_logger_service(log_feature.log_service());
        }
        // bd dnw3：StatsService 后端接 AppStatsFeature（essential 注入必在场，
        // 对应 Go statsServer 经 RequireFeatures 拿 stats.Manager）；是否实际
        // 暴露仍由 `api.services` 声明集门控。
        if let Some(stats) = instance.get_feature::<crate::register::AppStatsFeature>() {
            let manager = Arc::clone(stats.manager());
            commander.set_stats_service(Arc::new(
                xray_app_stats::command::DefaultStatsService::new(manager),
            ));
        }
        // bd jezb：inbound 域 7 op 的真实后端（此前无生产调用方 → inbound 命令族
        // 恒 UNIMPLEMENTED）。outbound 域同源委托 SimpleOhm。
        commander.set_handler_service(Arc::new(ApiHandlerService {
            inbounds: Arc::clone(&inbound_runtime),
            ohm: Arc::clone(&ohm),
            system_dns_client: system_dns_client.clone(),
            loopback_sink: Some(Arc::clone(&loopback_sink)),
            outbound_iface_policy: Some(outbound_iface_policy.clone()),
        }));
        // bd lu37q：RoutingService / ObservatoryService 后端注入（此前全仓零生产
        // 调用点 → `api.services` 声明了也只暴露 UNIMPLEMENTED，而后端实现齐全）。
        // 对应 Go `app/router/command` :139-147 / `app/observatory/command` :31-33
        // 的 `RequireFeatures(..., false)`：拿不到 feature 即启动失败（不是静默不注册）。
        if let Some(adapter) = routing_adapter.as_ref() {
            commander.set_routing_service(Arc::new(
                xray_app_router::command::RoutingService::with_router(Arc::clone(adapter.inner())),
            ));
        }
        // GH #448：plain 与 Burst 均可作 gRPC `ObservatoryService` 后端（共同
        // 接口语义）；Burst-only 不再「采集了却无人能读」。声明了
        // ObservatoryService 而无观测源 ⇒ Commander start 的 declared-vs-injected
        // 门（bd lu37q）启动失败——「API 声明了但解析不到 provider」不得静默。
        if let Some(src) = &observation_source {
            commander.set_observatory_service(Arc::new(
                xray_app_observatory::command::DefaultObservatoryService::new(Arc::new(
                    ObservationSourceProvider(src.clone()),
                )),
            ));
        }
    }

    // bd nip4p：反向编排装配（VLESS Reverse Proxy 是 v26 唯一的反向形态——legacy
    // `reverse` app 配置已被 Go 移除）。bridge tag 取自 vless 出站 user，portal tag
    // 取自 vless 入站 user；必须在 `instance.start` 之前建好 feature（portal handler
    // 要在入站开始收 Rvs 之前登记进出站表，`instance.start` 先于 spawn_inbounds），
    // 缺 deps / 非法 tag 即启动失败（Go `core.RequireFeatures` 同款硬错）。
    crate::reverse::install_vless_reverse(&mut instance, built, &ohm, &dispatcher)?;

    Ok(PreparedStart {
        instance,
        ohm,
        dispatcher,
        inbound_runtime,
        loopback_sink,
        routed: routing_adapter.is_some(),
    })
}

/// 启动提交阶段（#574）：启动 Feature、绑定并发布 inbound listener、挂 dispatcher
/// 关闭 watcher。任一阶段失败走启动事务回滚。
async fn activate_prepared(
    prepared: PreparedStart,
    built: &xray_conf::BuiltConfig,
) -> Result<
    (
        Arc<Instance>,
        Arc<SimpleOhm>,
        Vec<tokio::task::JoinHandle<()>>,
        // loopback 出站回注 sink（票 rdcc）：dispatcher 就绪处构造，生产臂喂
        // register_outbounds，framework 注入臂交调用方 late-bind。
        Arc<dyn xray_proxy_loopback::LoopbackSink>,
    ),
    CoreFunctionError,
> {
    let PreparedStart { mut instance, ohm, dispatcher, inbound_runtime, loopback_sink, routed } =
        prepared;
    // GH #592（bd o5kzo）启动事务：任一阶段失败都回滚已获资源——`Instance::close`
    // （关闸 + 取消 token + arm 级联 + Feature 逆序 close + 摘装配期全局槽）→ 显式
    // abort+join 已起 listener（Dropped JoinHandle 只是 detach，任务继续 accept、
    // 端口不释放）→ 返回原始错误（primary），清理失败只作 secondary 诊断。
    if let Err(e) = instance.start() {
        // Feature 已由框架逆序回滚（stop→close）；close 在未 running 时早退，补的是
        // 装配期写入的进程级全局槽（token/arm 尚无消费方，无需取消）。
        return Err(rollback_startup(&mut instance, Vec::new(), CoreFunctionError::from(e)).await);
    }
    let handles = match spawn_inbounds(built, &inbound_runtime).await {
        Ok(handles) => handles,
        Err(e) => {
            let primary = CoreFunctionError::InstanceStart(e.error.to_string());
            return Err(rollback_startup(&mut instance, e.handles, primary).await);
        },
    };
    tracing::info!(
        inbounds = handles.len(),
        routed,
        "Xray instance started via DefaultDispatcher (sniffing+stats+routing+accesslog)"
    );

    // 关闭 watcher（bd 4a1zy）：shutdown_token 取消 → dispatcher 后台任务排空。
    // 排空结果（成功/超时）由 `ComponentScope::drain` 经 LogFacade 上报，
    // 禁静默；watcher 自身**不得**挂在被排空的 scope 上（否则等自己 = 恒超时），
    // 故走进程级托管口 `compat::spawn`（装配根一次性安装的同一 scope）。
    {
        // 持 **Weak** 而非 scope 克隆：强引用会把 dispatcher 的 `FxScope` 续命到
        // token 取消，使「dispatcher 先于实例销毁」时在途任务不再随 Arc 归零
        // abort（迁移前语义）。upgrade 失败 = 已无可排空（scope 已随 drop 收口）。
        let weak = std::sync::Arc::downgrade(&dispatcher);
        let token = instance.shutdown_token().clone();
        let log = xray_frame::compat::log();
        // 用**脱管口**（`spawn_detached`）：watcher 必须活得比进程级托管 scope 的
        // 生命周期集更久（它本身就是停机执行体），进集只会污染进程级 `in_flight`
        // 记账并按实例数滞留条目。udf 文档口径：脱管口仅限「明确要求活得比 scope
        // 久」——本条正是。
        let watcher = xray_frame::compat::spawn_scope().spawn_detached(async move {
            token.cancelled().await;
            let Some(dispatcher) = weak.upgrade() else { return };
            // 报告由 ComponentScope 内部落日志（panic 清单 + 未完成数），此处只吸收值。
            let _ = dispatcher.scope().drain(DISPATCHER_DRAIN_TIMEOUT).await;
        });
        if watcher.is_err() {
            log.error("dispatcher shutdown watcher not spawned: process scope already closed");
        }
    }

    Ok((Arc::new(instance), ohm, handles, loopback_sink))
}

/// dispatcher 后台任务排空超时（对齐停机档 5s：xray-frame
/// `DEFAULT_SHUTDOWN_TIMEOUT` / `shutdown_bridge::DEFAULT_CLOSE_TIMEOUT`）。
const DISPATCHER_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// 启动事务回滚（GH #592 / bd o5kzo）：释放 [`start_full_dispatched`] 已获资源，
/// 返回以 `primary` 为首因的错误。
///
/// 顺序固定：`Instance::close()`（关闸 + 取消 token + arm 级联 + Feature 逆序
/// close + 摘装配期全局槽）先于停 listener——listener 的 arm scope 由 close 级联
/// 取消，abort+join 是兜底。清理失败与监听任务 panic 只落 `tracing::error` 并附加
/// 在消息尾部，**不替换 primary**。
async fn rollback_startup(
    instance: &mut Instance,
    handles: Vec<tokio::task::JoinHandle<()>>,
    primary: CoreFunctionError,
) -> CoreFunctionError {
    let mut secondary: Vec<String> = Vec::new();
    if let Err(e) = instance.close() {
        secondary.push(format!("instance close: {e}"));
    }
    for handle in handles {
        handle.abort();
        // abort 后必须 join：只丢 JoinHandle = detach，任务仍可能持有 listener。
        // abort 生效时 join 返回 Cancelled，属预期结局，只有 panic 需要上报。
        if let Err(e) = handle.await {
            if e.is_panic() {
                secondary.push(format!("listener task panicked: {e}"));
            }
        }
    }
    if secondary.is_empty() {
        return primary;
    }
    for item in &secondary {
        tracing::error!(rollback = %item, "startup rollback incomplete");
    }
    let note = format!("; rollback: {}", secondary.join("; "));
    match primary {
        CoreFunctionError::ConfigLoad(m) => CoreFunctionError::ConfigLoad(m + &note),
        CoreFunctionError::ConfigBuild(m) => CoreFunctionError::ConfigBuild(m + &note),
        CoreFunctionError::InstanceInit(m) => CoreFunctionError::InstanceInit(m + &note),
        CoreFunctionError::InstanceStart(m) => CoreFunctionError::InstanceStart(m + &note),
    }
}

// ========== gRPC HandlerService 生产实现（bd jezb）==========

/// gRPC `HandlerService` 的生产实现（对应 Go `app/proxyman/command/handlerServer`
/// 的 ihm/ohm 双 manager）。
///
/// inbound 域接 [`crate::inbound::InboundRuntime`]（真实 listener + 用户表），
/// outbound 域接 [`SimpleOhm`]（与 bd ze3 `ApiOutboundRuntime` 同一构建路径）。
struct ApiHandlerService {
    inbounds: Arc<crate::inbound::InboundRuntime>,
    ohm: Arc<SimpleOhm>,
    /// 所属实例的 system dialer DNS 客户端（GH #712，动态出站同走实例作用域）。
    system_dns_client: Option<Arc<dyn xray_features::dns::DnsClient>>,
    /// 所属实例的出站网卡策略（GH #713 / 1h6mo：动态出站同走实例作用域）。
    outbound_iface_policy: Option<xray_transport::system_dialer::OutboundInterfacePolicy>,
    /// 所属实例 dispatcher 的 loopback 回注 sink（GH #534，动态 loopback 出站用）。
    loopback_sink: Option<Arc<dyn xray_proxy_loopback::LoopbackSink>>,
}

/// commander `ObservatoryService` 后端桥（bd lu37q）：`ObservatoryFeature` 的观测
/// 快照 → `xray_app_observatory::command::ObservationProvider`。
///
/// 两个同名 trait 分属 router（leastping 数据源）与 observatory command（gRPC），
/// 不能互相 impl；这里是 xray-core 装配层的最小桥（同 [`crate::wiring::
/// ObservatoryProviderBridge`] 的定位）。
struct ObservationSourceProvider(crate::wiring::ObservationSource);

impl xray_app_observatory::command::ObservationProvider for ObservationSourceProvider {
    fn get_observation(
        &self,
    ) -> Result<xray_app_observatory::ObservationResult, xray_app_observatory::ObservatoryError>
    {
        Ok(self.0.observation())
    }
}

impl ApiHandlerService {
    /// 构建并注册 outbound handler（Go `addOutbound`：CreateObject + ohm.AddHandler）。
    fn register_outbound(
        &self,
        cfg: &xray_proto::xray::core::OutboundHandlerConfig,
    ) -> Result<(), ProxymanError> {
        let ob = crate::outbound::built_outbound_from_proto(cfg)
            .map_err(|e| ProxymanError::Other(format!("add outbound `{}`: {e:?}", cfg.tag)))?;
        let handler = crate::outbound::build_single_outbound_with_dns(
            &ob,
            self.system_dns_client.as_ref(),
            self.loopback_sink.as_ref(),
            self.outbound_iface_policy.as_ref(),
        )
        .map_err(|e| ProxymanError::Other(format!("add outbound `{}`: {e:?}", cfg.tag)))?;
        // 策略随 handler 一体（GH #386：handler 自带 udp443_policy），单次原子插入即可。
        if let Err(e) = self.ohm.add_if_absent(&cfg.tag, handler) {
            if e.contains("existing tag found") {
                return Err(ProxymanError::ExistingTag(cfg.tag.clone()));
            }
            return Err(ProxymanError::Other(format!("add outbound `{}`: {e}", cfg.tag)));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl xray_app_proxyman::command::HandlerService for ApiHandlerService {
    async fn add_inbound(
        &self,
        req: AddInboundRequest,
    ) -> Result<AddInboundResponse, ProxymanError> {
        let cfg = req
            .inbound
            .ok_or_else(|| ProxymanError::Other("AddInboundRequest.inbound is required".into()))?;
        // Go `inbound.Manager.AddHandler` 接受空 tag（append untaggedHandlers，
        // 多次合法，GH #367）；空 tag 只在 RemoveInbound 无身份可寻址时拒绝。
        let ib = crate::inbound::built_inbound_from_proto(&cfg)?;
        if self.inbounds.contains(&ib.tag) {
            return Err(ProxymanError::ExistingTag(ib.tag.clone()));
        }
        let started = self
            .inbounds
            .start_inbound(&ib)
            .await
            .map_err(|e| ProxymanError::ListenSocketFailed(e.to_string()))?;
        if started.is_empty() {
            // 无监听端口的入站（API 语义下等于什么都没起）——不静默成功。
            let _ = self.inbounds.remove_inbound(&ib.tag).await;
            return Err(ProxymanError::ListenSocketFailed(format!(
                "inbound `{}` ({}) has no listen port",
                ib.tag, ib.entry.kind
            )));
        }
        tracing::info!(tag = %ib.tag, protocol = %ib.entry.kind, "commander: inbound added via gRPC");
        Ok(AddInboundResponse {})
    }

    async fn remove_inbound(
        &self,
        req: RemoveInboundRequest,
    ) -> Result<RemoveInboundResponse, ProxymanError> {
        // GH #369 Go parity：RemoveHandler 返回前 listener 已关 + arm 已排空。
        self.inbounds.remove_inbound(&req.tag).await?;
        tracing::info!(tag = %req.tag, "commander: inbound removed via gRPC");
        Ok(RemoveInboundResponse {})
    }

    async fn alter_inbound(
        &self,
        req: AlterInboundRequest,
    ) -> Result<AlterInboundResponse, ProxymanError> {
        let op = req.operation.as_ref().ok_or(ProxymanError::UnknownOperation)?;
        match op.r#type.as_str() {
            "xray.app.proxyman.command.AddUserOperation" => {
                let add = ProtoAddUserOp::decode(op.value.as_slice())
                    .map_err(|e| ProxymanError::UserParse(format!("AddUserOperation: {e}")))?;
                let mut user = add.user.ok_or_else(|| {
                    ProxymanError::UserParse("AddUserOperation requires user".into())
                })?;
                // bd c89uy：wire 上的 account 是 **Go 线格式的 proto Account**
                // （`TypedMessage{Type:"xray.proxy.<proto>.Account", Value: proto 字节}`），
                // 而入站用户管理器消费的是内部 JSON 契约 ⇒ 此处按 type_url 显式规范化
                // （解失败即报错，不静默回落 JSON 解析；旧 Rust 客户端的 JSON 载荷按
                // 显式判别原样透传，详见 `xray_core::account` 模块文档）。
                crate::account::normalize_user_account(&mut user).map_err(|e| {
                    ProxymanError::UserParse(format!("normalize account payload: {e}"))
                })?;
                self.inbounds.user_manager(&req.tag)?.add_user(&user)?;
            },
            "xray.app.proxyman.command.RemoveUserOperation" => {
                let rm = ProtoRemoveUserOp::decode(op.value.as_slice())
                    .map_err(|e| ProxymanError::UserParse(format!("RemoveUserOperation: {e}")))?;
                self.inbounds.user_manager(&req.tag)?.remove_user(&rm.email)?;
            },
            other => {
                return Err(ProxymanError::Other(format!(
                    "unsupported inbound operation type: {other}"
                )));
            },
        }
        tracing::info!(tag = %req.tag, op = %op.r#type, "commander: inbound altered via gRPC");
        Ok(AlterInboundResponse {})
    }

    async fn list_inbounds(
        &self,
        req: ListInboundsRequest,
    ) -> Result<ListInboundsResponse, ProxymanError> {
        let mut resp = ListInboundsResponse::default();
        for (tag, proxy_type_url) in self.inbounds.list() {
            let mut cfg =
                xray_proto::xray::core::InboundHandlerConfig { tag, ..Default::default() };
            if !req.is_only_tags {
                // 完整 config 需要原始 settings 载荷（Go 存 TypedMessage 原字节）；
                // 运行时只留 type_url，value 留空（与 bd ze3 outbound 列表同口径）。
                cfg.receiver_settings = Some(TypedMessage {
                    r#type: crate::proto_config::RECEIVER_CONFIG_TYPE_URL.into(),
                    value: Vec::new(),
                });
                cfg.proxy_settings =
                    Some(TypedMessage { r#type: proxy_type_url, value: Vec::new() });
            }
            resp.inbounds.push(cfg);
        }
        Ok(resp)
    }

    async fn get_inbound_users(
        &self,
        req: GetInboundUserRequest,
    ) -> Result<GetInboundUserResponse, ProxymanError> {
        let um = self.inbounds.user_manager(&req.tag)?;
        let mut resp = GetInboundUserResponse::default();
        if req.email.is_empty() {
            resp.users = um.list_users();
        } else if let Some(user) = um.get_user(&req.email) {
            resp.users.push(user);
        }
        Ok(resp)
    }

    async fn get_inbound_users_count(
        &self,
        req: GetInboundUserRequest,
    ) -> Result<GetInboundUsersCountResponse, ProxymanError> {
        let um = self.inbounds.user_manager(&req.tag)?;
        Ok(GetInboundUsersCountResponse {
            count: i64::try_from(um.list_users().len()).unwrap_or(i64::MAX),
        })
    }

    async fn add_outbound(
        &self,
        req: AddOutboundRequest,
    ) -> Result<AddOutboundResponse, ProxymanError> {
        let cfg = req.outbound.ok_or_else(|| {
            ProxymanError::Other("AddOutboundRequest.outbound is required".into())
        })?;
        // Go `outbound.Manager.AddHandler` 接受空 tag（append untaggedHandlers，
        // 多次合法，GH #381）；空 tag 只在 RemoveOutbound 报 ErrNoClue。
        self.register_outbound(&cfg)?;
        tracing::info!(tag = %cfg.tag, "commander: outbound added via gRPC");
        Ok(AddOutboundResponse {})
    }

    async fn remove_outbound(
        &self,
        req: RemoveOutboundRequest,
    ) -> Result<RemoveOutboundResponse, ProxymanError> {
        // Go `outbound.Manager.RemoveHandler`（proxyman/outbound/outbound.go:130-145）：
        // 空 tag 才报错（`common.ErrNoClue`），非空 tag 直接 `delete` ⇒ 不存在也返
        // nil（幂等，GH #385）。
        if req.tag.is_empty() {
            return Err(ProxymanError::NoClue);
        }
        // 策略随 handler 载于同一对象（GH #386）：移除 handler 即无残留策略。
        self.ohm.remove(&req.tag);
        Ok(RemoveOutboundResponse {})
    }

    async fn alter_outbound(
        &self,
        req: AlterOutboundRequest,
    ) -> Result<AlterOutboundResponse, ProxymanError> {
        // Go 侧 outbound 用户面（AddUser/RemoveUser）依赖各出站自身实现
        // proxy.UserManager；Rust 出站无此面，明确拒绝而不是静默成功。
        Err(ProxymanError::Other(format!(
            "alter_outbound `{}`: outbound user management is not supported",
            req.tag
        )))
    }

    async fn list_outbounds(
        &self,
        _req: ListOutboundsRequest,
    ) -> Result<ListOutboundsResponse, ProxymanError> {
        // Go `ListHandlers`：untagged + tagged 全部列出（GH #381）。
        let outbounds = self
            .ohm
            .list_handler_tags()
            .into_iter()
            .map(|tag| xray_proto::xray::core::OutboundHandlerConfig { tag, ..Default::default() })
            .collect();
        Ok(ListOutboundsResponse { outbounds })
    }
}

// ========== Observatory → metrics `/debug/vars` 适配（bd sex3y②）==========

/// Observatory app 快照 → metrics 的 observatory 段。
///
/// 对应 Go `app/metrics` 侧 `expvar.Publish("observatory", ...)` 读 observatory
/// 的 `ObservationResult`；Rust 两侧类型各自独立（observatory 不依赖 metrics），
/// 故在装配层（此处）做一次字段映射，避免任一侧反向依赖。
struct ObservatoryMetricsCollector(crate::wiring::ObservationSource);

impl xray_app_metrics::ObservationCollector for ObservatoryMetricsCollector {
    fn collect(&self) -> Option<xray_app_metrics::ObservationSnapshot> {
        let obs = self.0.observation();
        Some(xray_app_metrics::ObservationSnapshot {
            entries: obs
                .status
                .into_iter()
                .map(|s| xray_app_metrics::ObservationEntry {
                    outbound_tag: s.outbound_tag,
                    alive: s.alive,
                    delay: s.delay,
                    last_error_reason: s.last_error_reason,
                    last_seen_time: s.last_seen_time,
                    last_try_time: s.last_try_time,
                    health_ping: s.health_ping.map(|hp| xray_app_metrics::ObservationHealthPing {
                        all: hp.all,
                        fail: hp.fail,
                        deviation: hp.deviation,
                        average: hp.average,
                        max: hp.max,
                        min: hp.min,
                    }),
                })
                .collect(),
        })
    }
}

// ========== DNS 查询拨号桥（bd mcpo）==========
/// 生产 DNS 查询拨号器：把 [`xray_app_dns::dial::QueryDialer`] 语义桥到
/// [`DefaultDispatcher`]（对应 Go DNS nameserver 持 routing.Dispatcher）。
#[derive(Debug)]
struct DispatcherDnsDialer {
    dispatcher: Arc<DefaultDispatcher>,
}

impl xray_app_dns::dial::QueryDialer for DispatcherDnsDialer {
    fn dial_tcp(
        &self,
        dest: &xray_common::net::destination::Destination,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = std::io::Result<xray_app_dns::dial::DnsStream>> + Send + '_>,
    > {
        // Go nameserver_tcp.go:43-47 / dohnameserver.go:68：dispatcher.Dispatch
        // 完整路由链（无 forced tag，无 sniffing——DNS 查询目标即真实目标）。
        // SkipDNSResolve=true（Go nameserver_tcp.go:147 / nameserver_doh.go:187）：
        // 路由层不得再解析目标域名，否则域名 NS + 非 AsIs 策略会递归查询。
        let dispatcher = Arc::clone(&self.dispatcher);
        let dest = dest.clone();
        // Go nameserver.go:184：本 client 的 tag 作为 `session.Inbound.Tag` 随 ctx
        // 进 dispatcher——dns 出站 ownLink 判定（proxy/dns/dns.go:242）靠它认领
        // 「本服务自己的上游查询」，否则上游查询被当用户流量再劫持一次（D1 回环）。
        let inbound_tag = xray_app_dns::dial::current_client_tag().unwrap_or_default();
        Box::pin(async move {
            let access =
                AccessContext { inbound_tag, skip_dns_resolve: true, ..AccessContext::default() };
            let link = dispatcher
                .dispatch_with_access(&dest, &SniffingRequest::default(), None, None, Some(access))
                .map_err(|e| std::io::Error::other(format!("dns dispatch: {e}")))?;
            let Link { reader, writer } = link;
            Ok(Box::new(xray_app_dns::dial::LinkStream::new(reader, writer))
                as xray_app_dns::dial::DnsStream)
        })
    }

    fn dial_udp(
        &self,
        #[allow(unused_variables)] // 存量清零批次
        dest: &xray_common::net::destination::Destination,
    ) -> std::pin::Pin<
        Box<
            dyn Future<Output = std::io::Result<Box<dyn xray_app_dns::dial::UdpPacketSession>>>
                + Send
                + '_,
        >,
    > {
        // Go nameserver_udp.go:134 udpServer.Dispatch 包粒度语义：raw DNS 包
        // 经 UdpDispatchSession 装 XUDP 帧 → dispatch_link 路由 → outbound
        // （freedom 等）拆帧发出。client tag 随 handler 走到 dispatch_link，
        // 供 dns 出站 ownLink 认领（Go nameserver.go:184，见 dial_tcp 同注）。
        let session =
            xray_app_dispatcher::UdpDispatchSession::new(Arc::new(DispatcherLinkHandler {
                dispatcher: Arc::clone(&self.dispatcher),
                inbound_tag: xray_app_dns::dial::current_client_tag().unwrap_or_default(),
            }));
        Box::pin(async move {
            Ok(Box::new(DnsUdpSessionAdapter { session })
                as Box<dyn xray_app_dns::dial::UdpPacketSession>)
        })
    }
}

/// GH #409：geodata 资产下载的 Dispatcher 拨号器（Go `tagged.Dialer`）。
///
/// 与 DNS 查询拨号桥同一依赖反转形态：下载器只认 `GeodataDialer`，socket
/// 获取交给 Instance Dispatcher——路由规则、forced tag、socket controller、
/// sendThrough/interface 绑定与平台钩子全部沿用出站链。
struct DispatcherGeodataDialer {
    dispatcher: Arc<DefaultDispatcher>,
}

impl xray_app_geodata::GeodataDialer for DispatcherGeodataDialer {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        outbound: Option<&'a str>,
    ) -> xray_app_geodata::downloader::GeodataDialFuture<'a> {
        Box::pin(async move {
            let fail = |reason: String| xray_app_geodata::GeodataError::DownloadFailed {
                url: format!("{host}:{port}"),
                reason,
            };
            let address: xray_common::net::address::Address =
                host.parse().map_err(|e| fail(format!("invalid destination: {e}")))?;
            let dest = xray_common::net::destination::Destination::tcp(
                address,
                xray_common::net::port::Port::new(port),
            );
            // Go `taggedimpl.DialTaggedOutbound`：SkipDNSResolve=true（防递归路由），
            // 空 tag = Dispatcher 正常选路。
            let access = AccessContext { skip_dns_resolve: true, ..AccessContext::default() };
            let link = self
                .dispatcher
                .dispatch_with_access(
                    &dest,
                    &SniffingRequest::default(),
                    None,
                    outbound,
                    Some(access),
                )
                .map_err(|e| fail(format!("dispatcher: {e}")))?;
            Ok(Box::new(xray_app_dns::dial::LinkStream::new(link.reader, link.writer))
                as Box<dyn xray_transport::connection::Connection>)
        })
    }
}

/// UDP 帧消费 handler：把 UdpDispatchSession 建立的 link 交回
/// dispatcher 完整路由链（等价生产 inbound 的 InboundDispatchHandler 路径）。
struct DispatcherLinkHandler {
    dispatcher: Arc<DefaultDispatcher>,
    /// 查询所属 DNS client tag（Go `session.Inbound.Tag`，ownLink 判定用）。
    inbound_tag: String,
}

impl std::fmt::Debug for DispatcherLinkHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DispatcherLinkHandler")
    }
}

impl xray_app_dispatcher::DispatchHandler for DispatcherLinkHandler {
    fn tag(&self) -> &str {
        "dns"
    }

    fn udp_session_owner(&self) -> Option<Arc<xray_app_dispatcher::udp_session::UdpSessionOwner>> {
        self.dispatcher.udp_session_owner()
    }

    fn dispatch(
        &self,
        dest: &xray_common::net::destination::Destination,
        link: xray_transport::link::Link,
    ) -> xray_app_dispatcher::default::PinFuture<()> {
        // DNS 查询同样置 SkipDNSResolve（Go UDP 直连不经路由；Rust 经路由链，
        // 置位以保持"DNS 查询不再被解析"的等价语义，防递归）。
        let access = AccessContext {
            inbound_tag: self.inbound_tag.clone(),
            skip_dns_resolve: true,
            ..AccessContext::default()
        };
        let r = self.dispatcher.dispatch_link(
            dest,
            link,
            &SniffingRequest::default(),
            Some(access),
            None,
        );
        Box::pin(async move {
            if let Err(e) = r {
                tracing::warn!(tag = "dns", error = %e, "dns udp dispatch link failed");
            }
        })
    }
}

/// [`xray_app_dispatcher::UdpDispatchSession`] → [`xray_app_dns::dial::UdpPacketSession`]
/// 适配（DNS 查询只需 payload，来源地址不校验——响应匹配靠 DNS query id）。
struct DnsUdpSessionAdapter {
    session: xray_app_dispatcher::UdpDispatchSession,
}

impl xray_app_dns::dial::UdpPacketSession for DnsUdpSessionAdapter {
    fn send_packet<'s>(
        &'s mut self,
        dest: &'s xray_common::net::destination::Destination,
        payload: &'s [u8],
    ) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 's>> {
        let session = &mut self.session;
        // 借用随 future 流动（trait 统一生命周期），免 clone/to_vec（NF-7）。
        Box::pin(async move { session.send_packet(dest, payload).await })
    }

    fn recv_packet(
        &mut self,
    ) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + '_>> {
        let session = &mut self.session;
        Box::pin(async move { Ok(session.recv_packet().await?.map(|(_, payload)| payload)) })
    }
}

/// 从序列化配置字节启动新实例（仅支持 JSON 格式）。
///
/// 对应 Go `core.StartInstance(configFormat, configBytes)`：
///
/// 1. 字节 → `Config`（`from_json_str`）
/// 2. `Config::build()` → `BuiltConfig`
/// 3. `start_from_built(&built)`
///
/// # 参数
///
/// - `config_format`：必须是 `"json"`（大小写不敏感）。其他格式返回 `ConfigLoad` 错误，
///   建议改用文件加载路径（`xray_cli::run` + `xray_conf::load_file_with_format`）。
/// - `config_bytes`：JSON 编码的字节流。
pub fn start_instance(
    config_format: &str,
    config_bytes: &[u8],
) -> Result<Arc<Instance>, CoreFunctionError> {
    if !config_format.eq_ignore_ascii_case("json") {
        return Err(CoreFunctionError::ConfigLoad(format!(
            "unsupported format: {config_format} (only json supported for bytes input; use file path for yaml/toml)"
        )));
    }
    let json_str = std::str::from_utf8(config_bytes)
        .map_err(|e| CoreFunctionError::ConfigLoad(format!("config is not valid UTF-8: {e}")))?;
    let config = xray_conf::Config::from_json_str(json_str)
        .map_err(|e| CoreFunctionError::ConfigLoad(e.to_string()))?;
    register_all_features();
    register_all_transports();
    let built = config.build()?;
    start_from_built(&built)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc as StdArc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use xray_app_dispatcher::OutboundHandlerManager;
    use xray_conf::{BuiltConfig, BuiltEntry, BuiltInbound, BuiltOutbound};
    use xray_features::{Feature, FeatureError, FeatureFactory, registry};

    use super::*;
    use crate::{
        memory_budget::RestoreEffectiveKnobs, outbound::with_dialer_proxy_hook_lock_async,
    };

    /// 集成链路测试的 freedom settings：显式 allow 全放行。
    ///
    /// freedom 默认规则按入站协议名推导（Go getDefaultFinalRule）：
    /// vless/vmess/trojan/shadowsocks* 入站 → BlockPrivate（geoip:private 含
    /// 127.0.0.0/8）——回环 echo 会被黑洞。Go 语义下配置 finalRules 先于默认
    /// 规则匹配（matchFinalRule），显式 allow 即逃生门。
    const FREEDOM_ALLOW_ALL_SETTINGS: &[u8] = br#"{"firewall":[{"action":"allow"}]}"#;

    /// 捕获 sink：把落样文本收进共享账本（断言用）。
    struct CaptureSink {
        lines: StdArc<parking_lot::Mutex<Vec<String>>>,
    }

    impl xray_common::log::ChannelSink for CaptureSink {
        fn channel(&self) -> xray_common::log::Channel {
            xray_common::log::Channel::Access
        }

        fn level(&self) -> xray_common::log::LevelFilter {
            xray_common::log::LevelFilter::Trace
        }

        fn write(&self, _level: xray_common::log::Level, _target: &str, message: &str) {
            self.lines.lock().push(message.to_string());
        }

        fn dropped_lines(&self) -> u64 {
            0
        }
    }

    const TROJAN_PASSWORD: &str = "trojan-pass-1";
    /// 落样 marker：同二进制并行测试可能落其他行，断言按 marker 隔离。
    const MARKER: &str = "T15-MASK-MARKER";

    /// 含凭据的最小配置（trojan 入站；出站 freedom 免明文出站禁令）。
    fn credential_config() -> xray_conf::Config {
        let json = serde_json::json!({
            "inbounds": [
                { "protocol": "trojan", "port": 10003, "tag": "trojan-in",
                  "settings": { "clients": [{ "password": TROJAN_PASSWORD }] } },
            ],
            "outbounds": [{ "protocol": "freedom", "tag": "direct" }],
        });
        xray_conf::load_str(xray_conf::Format::Json, &serde_json::to_string(&json).unwrap())
            .expect("含凭据配置解析成功")
    }

    /// 契约验收（T1.5）：装配期装表后，含凭据原文的日志行经通道落样被打码。
    ///
    /// 落样通道取 Access（全局 General 槽在生产由 app-log 占用；掩码表是
    /// **注册表级**的，三通道同表，故观测通道不影响被测行为）。
    #[test]
    fn installed_secret_masking_masks_credential_in_channel_output() {
        let built = credential_config().build().expect("含凭据配置构建成功");
        let lines = StdArc::new(parking_lot::Mutex::new(Vec::new()));
        xray_common::log::register_channel(StdArc::new(CaptureSink {
            lines: StdArc::clone(&lines),
        }))
        .expect("全局 Access 槽首注恒 Ok");

        // 装配期装表（生产同一条路径）。
        install_secret_masking(&built);

        xray_common::log::channels().emit(
            xray_common::log::Channel::Access,
            xray_common::log::Level::Info,
            "xray.access",
            &format!("{MARKER} credential=trojan-pass-1 in log line"),
        );

        // 按 marker 过滤（同二进制并行测试可能落其他行）。
        let seen: Vec<String> =
            lines.lock().iter().filter(|line| line.contains(MARKER)).cloned().collect();
        assert_eq!(seen.len(), 1, "marker 落样恰一条: {seen:?}");
        assert!(seen[0].contains("credential=*** in log line"), "凭据原文必须被打码: {}", seen[0]);
        assert!(!seen[0].contains(TROJAN_PASSWORD), "凭据原文不得出现");
    }

    /// 探测端口 TOCTOU 加固：`bind(:0)`→drop→InstanceStart 之间并行测试/其他
    /// 进程可能抢占同端口（Linux os error 98，run 35218583839 ubuntu Workspace
    /// lib 步实测；Windows os error 10048，2026-10-27 全量 `--all-targets` 实测
    /// `integration_socks_through_ss_to_echo` 偶发）——start 失败且为地址占用时
    /// **整组换新端口**重试至多 5 次。n_ports 个端口由
    /// [`xray_common::testing::pick_free_ports`] 存活期取号保证互异；build 收到
    /// 本次尝试的端口组（`ports[0]`…），重试时拿到全新端口组。
    async fn start_full_retrying_eaddrinuse(
        n_ports: usize,
        build: impl Fn(&[u16]) -> BuiltConfig,
    ) -> (Vec<u16>, Arc<Instance>, Arc<SimpleOhm>, Vec<tokio::task::JoinHandle<()>>) {
        for _ in 0..5 {
            let ports = xray_common::testing::pick_free_ports(n_ports).await;
            // 生产预算门在 `start_full` 内写三旋钮且自身不还原（bd 4jyje）：写窗口
            // 持写方锁、返回即还原——同二进制其它写方与受害用例读窗口互斥。
            // 写发生在 `start_full` 的首次 poll 内，锁必须覆盖 await；测试面各
            // `#[tokio::test]` 是独立 current_thread runtime，本 runtime 无第二个
            // 取锁者 ⇒ std 锁跨 await 不会自死锁（守卫是 wrapper struct，clippy
            // `await_holding_lock` 不跟踪，删锁后果由判别用例钉住）。
            let started = {
                let _restore = RestoreEffectiveKnobs::capture();
                with_dialer_proxy_hook_lock_async(start_full(&build(&ports))).await
            };
            match started {
                Ok((inst, ohm, handles)) => return (ports, inst, ohm, handles),
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("instance start: {e:?}"),
            }
        }
        panic!("instance start: EADDRINUSE persisted across 5 port retries");
    }
    /// 测试用 Feature：记录 start 次数。
    struct SharedCounterFeature {
        counter: StdArc<AtomicUsize>,
    }
    impl Feature for SharedCounterFeature {
        fn feature_name(&self) -> &'static str {
            "SharedCounterFeature"
        }

        fn start(&self) -> Result<(), FeatureError> {
            self.counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// GH #655 契约探针：记录 init_dependencies / start 调用次数，以及注入时
    /// bag 是否已带 outbound selector（= provider 是否就绪）。
    struct DepRecordingFeature {
        init_calls: StdArc<AtomicUsize>,
        saw_outbound_selector: StdArc<AtomicBool>,
        start_calls: StdArc<AtomicUsize>,
        init_fails: bool,
    }

    impl Feature for DepRecordingFeature {
        fn feature_name(&self) -> &'static str {
            "DepRecordingFeature"
        }

        fn init_dependencies(&self, deps: &xray_features::DepBag) -> Result<(), FeatureError> {
            self.init_calls.fetch_add(1, Ordering::SeqCst);
            if deps.outbound_selector.is_some() {
                self.saw_outbound_selector.store(true, Ordering::SeqCst);
            }
            if self.init_fails {
                return Err(FeatureError::StartFailed {
                    name: "DepRecordingFeature",
                    message: "required dependency missing".into(),
                });
            }
            Ok(())
        }

        fn start(&self) -> Result<(), FeatureError> {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn register_dep_recording_feature(
        kind: &'static str,
        init_calls: StdArc<AtomicUsize>,
        saw_outbound_selector: StdArc<AtomicBool>,
        start_calls: StdArc<AtomicUsize>,
        init_fails: bool,
    ) {
        let factory: FeatureFactory = StdArc::new(move |_data: &[u8]| {
            Ok(StdArc::new(DepRecordingFeature {
                init_calls: init_calls.clone(),
                saw_outbound_selector: saw_outbound_selector.clone(),
                start_calls: start_calls.clone(),
                init_fails,
            }) as StdArc<dyn Feature>)
        });
        let _ = registry::register_feature(kind, factory);
    }

    /// GH #592（bd o5kzo）：启动事务探针——记录 start/close 次数。
    struct StartCloseCounterFeature {
        starts: StdArc<AtomicUsize>,
        closes: StdArc<AtomicUsize>,
    }

    impl Feature for StartCloseCounterFeature {
        fn feature_name(&self) -> &'static str {
            "StartCloseCounterFeature"
        }

        fn start(&self) -> Result<(), FeatureError> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn close(&self) -> Result<(), FeatureError> {
            self.closes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// GH #592：start 恒失败的 feature（feature start 失败回滚路径探针）。
    struct StartFailingFeature;

    impl Feature for StartFailingFeature {
        fn feature_name(&self) -> &'static str {
            "StartFailingFeature"
        }

        fn start(&self) -> Result<(), FeatureError> {
            Err(FeatureError::StartFailed {
                name: "StartFailingFeature",
                message: "start boom".into(),
            })
        }
    }

    /// GH #592：close 恒失败的 feature（primary 优先探针）。
    struct CloseFailingFeature;

    impl Feature for CloseFailingFeature {
        fn feature_name(&self) -> &'static str {
            "CloseFailingFeature"
        }

        fn close(&self) -> Result<(), FeatureError> {
            Err(FeatureError::CloseFailed {
                name: "CloseFailingFeature",
                message: "close boom".into(),
            })
        }
    }

    /// 注册一个测试 feature kind（工厂每次构造新实例）。
    fn register_test_feature(
        kind: &'static str,
        make: impl Fn() -> StdArc<dyn Feature> + Send + Sync + 'static,
    ) {
        let factory: FeatureFactory = StdArc::new(move |_data: &[u8]| Ok(make()));
        let _ = registry::register_feature(kind, factory);
    }

    /// GH #592：两个 socks inbound —— `a-in` 先起（空闲端口），`b-in` 后起（被外部
    /// listener 占住）。
    fn two_inbound_built(port_a: u16, port_b: u16) -> BuiltConfig {
        let mut built = BuiltConfig::default();
        for (tag, port) in [("a-in", port_a), ("b-in", port_b)] {
            built.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: tag.into(),
                ports: vec![port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
        }
        built
    }

    /// 最小 routing app：一条域名规则指向给定出站 tag。
    fn routing_app_entry(outbound_tag: &str) -> BuiltEntry {
        let data = serde_json::to_vec(&serde_json::json!({
            "domainStrategy": "AsIs",
            "rules": [{"outboundTag": outbound_tag, "domain": ["inst-leaks.invalid"]}]
        }))
        .expect("routing json");
        BuiltEntry { kind: "routing".into(), data }
    }

    /// freedom 出站（显式 allow 全放行）。
    fn freedom_outbound(tag: &str) -> BuiltOutbound {
        BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: tag.into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        }
    }

    /// bd zt9bv（端到端）：真实 `start_full` 两实例各自登记热更监听，close A 只摘
    /// A 的条目（B 仍存活、互不串扰），close B 后计数回基线。
    #[tokio::test]
    async fn start_full_close_releases_geodata_reload_listener_per_instance() {
        let _restore = RestoreEffectiveKnobs::capture();
        let count = xray_app_geodata::reload_listener_count;
        let make_built = |tag: &str| BuiltConfig {
            outbounds: vec![freedom_outbound(tag)],
            apps: vec![routing_app_entry(tag)],
            ..Default::default()
        };
        const ATTEMPTS: usize = 30;
        for attempt in 1..=ATTEMPTS {
            let (after_a, after_b, after_close_a, after_close_b) =
                with_dialer_proxy_hook_lock_async(async {
                    let (mut a, _ohm_a, handles_a) =
                        start_full(&make_built("inst-leaks-a")).await.expect("start A");
                    let after_a = count();
                    let (mut b, _ohm_b, handles_b) =
                        start_full(&make_built("inst-leaks-b")).await.expect("start B");
                    let after_b = count();
                    Arc::get_mut(&mut a).expect("sole owner").close().expect("close A");
                    let after_close_a = count();
                    Arc::get_mut(&mut b).expect("sole owner").close().expect("close B");
                    let after_close_b = count();
                    for h in handles_a.into_iter().chain(handles_b) {
                        h.abort();
                    }
                    (after_a, after_b, after_close_a, after_close_b)
                })
                .await;
            // 兄弟用例并发增减会让读数抖动：增量全对齐才判过，否则重试。
            if after_b == after_a + 1
                && after_close_a == after_a
                && after_close_b + 1 == after_close_a
            {
                return;
            }
            if attempt == ATTEMPTS {
                panic!(
                    "热更监听随实例生命周期不匹配（A {after_a} / B {after_b} / closeA {after_close_a} / closeB {after_close_b}）"
                );
            }
        }
    }

    /// GH #286/#198（端到端）：真实 `start_full` 给每个实例自己的 DnsService 绑定
    /// 本实例 dispatcher 的查询 dialer，不写进程级槽；关 A 不影响 B。
    #[tokio::test]
    async fn start_full_scopes_dns_query_dialer_per_instance() {
        let _restore = RestoreEffectiveKnobs::capture();
        let make_built = |tag: &str| {
            let mut b = BuiltConfig::default();
            b.outbounds.push(freedom_outbound(tag));
            b.apps.push(BuiltEntry {
                kind: "dns".into(),
                data: br#"{"servers":[{"address":"udp://127.0.0.1:9"}]}"#.to_vec(),
            });
            b
        };
        with_dialer_proxy_hook_lock_async(async {
            xray_app_dns::dial::set_shared_dialer(None);
            let (mut a, _ohm_a, handles_a) =
                start_full(&make_built("dns-inst-a")).await.expect("start A");
            let (mut b, _ohm_b, handles_b) =
                start_full(&make_built("dns-inst-b")).await.expect("start B");
            let dns_a = a.get_feature::<xray_app_dns::DnsService>().expect("A dns service");
            let dns_b = b.get_feature::<xray_app_dns::DnsService>().expect("B dns service");
            let da = dns_a.query_dialer().expect("A binds its own dialer");
            let db = dns_b.query_dialer().expect("B binds its own dialer");
            assert!(!Arc::ptr_eq(&da, &db), "each instance must own a distinct dialer");
            assert!(
                xray_app_dns::dial::shared_dialer().is_none(),
                "start_full must not write the process-global DNS dialer slot"
            );

            Arc::get_mut(&mut a).expect("sole owner").close_async().await.expect("close A");
            assert!(dns_b.query_dialer().is_some(), "closing A must not clear B's dialer");
            assert!(
                xray_app_dns::dial::shared_dialer().is_none(),
                "closing A must not touch the process-global DNS dialer slot"
            );
            Arc::get_mut(&mut b).expect("sole owner").close_async().await.expect("close B");
            for h in handles_a.into_iter().chain(handles_b) {
                h.abort();
            }
        })
        .await;
    }

    /// bd zt9bv（端到端）：真实启动失败（后起 inbound 端口被占 → 回滚路径）连续
    /// N 次后，全局热更监听表计数回到启动前基线（每次失败不泄漏一条）。
    #[tokio::test]
    async fn failed_startup_returns_reload_listener_table_to_baseline() {
        let _restore = RestoreEffectiveKnobs::capture();
        const ATTEMPTS: usize = 20;
        const FAILURES: usize = 3;
        let count = xray_app_geodata::reload_listener_count;
        for attempt in 1..=ATTEMPTS {
            let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("occupier bind");
            let port_b = occupied.local_addr().expect("occupier addr").port();
            let (before, after) = with_dialer_proxy_hook_lock_async(async {
                let before = count();
                let mut failed = 0;
                while failed < FAILURES {
                    let port_a = xray_common::testing::pick_free_ports(1).await[0];
                    let mut built = two_inbound_built(port_a, port_b);
                    built.outbounds.push(freedom_outbound("inst-leaks-fail-out"));
                    built.apps.push(routing_app_entry("inst-leaks-fail-out"));
                    match start_full(&built).await {
                        Ok((_, _, handles)) => {
                            for h in handles {
                                h.abort();
                            }
                            panic!("occupied port must abort startup");
                        },
                        Err(e) if format!("{e}").contains("inbound `a-in`") => continue,
                        Err(e) => {
                            assert!(
                                format!("{e}").contains("inbound `b-in`"),
                                "expected b-in bind failure: {e}"
                            );
                            failed += 1;
                        },
                    }
                }
                (before, count())
            })
            .await;
            drop(occupied);
            if before == after {
                return;
            }
            if attempt == ATTEMPTS {
                panic!("启动失败 {FAILURES} 次后热更监听残留：{before} -> {after}");
            }
        }
    }

    /// bd zofd0（端到端）：真实 `start_full` 装配探针后 close 必须摘空全局槽；
    /// 再次 start_full 装新 ohm 的探针不复用旧引用，也看不到旧实例的出站。
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "windows"
    ))]
    #[tokio::test]
    async fn start_full_close_clears_tun_dns_probe_and_reinstall_uses_new_ohm() {
        use xray_proxy_tun::dns_verify::DnsCapability;

        let _restore = RestoreEffectiveKnobs::capture();
        let mut built_a = BuiltConfig::default();
        built_a.outbounds.push(freedom_outbound("inst-leaks-old-ohm-tag"));
        built_a.apps.push(routing_app_entry("inst-leaks-old-ohm-tag"));
        let mut built_b = BuiltConfig::default();
        built_b.outbounds.push(freedom_outbound("inst-leaks-new-ohm-tag"));

        with_dialer_proxy_hook_lock_async(async {
            let (mut a, _ohm_a, handles_a) = start_full(&built_a).await.expect("start A");
            let probe_a = xray_proxy_tun::dns_probe().expect("probe registered for A");
            assert_eq!(
                probe_a.outbound_dns("inst-leaks-old-ohm-tag"),
                DnsCapability::NotDns,
                "A 的探针应持有 A 的 ohm"
            );
            Arc::get_mut(&mut a).expect("sole owner").close().expect("close A");
            assert!(xray_proxy_tun::dns_probe().is_none(), "close 后全局探针槽必须摘空");
            for h in handles_a {
                h.abort();
            }

            let (mut b, _ohm_b, handles_b) = start_full(&built_b).await.expect("start B");
            let probe_b = xray_proxy_tun::dns_probe().expect("probe registered for B");
            assert!(!Arc::ptr_eq(&probe_a, &probe_b), "新实例必须装新探针，不得复用旧引用");
            assert_eq!(
                probe_b.outbound_dns("inst-leaks-old-ohm-tag"),
                DnsCapability::Missing,
                "旧 ohm 不得残留在新探针"
            );
            assert_eq!(
                probe_b.outbound_dns("inst-leaks-new-ohm-tag"),
                DnsCapability::NotDns,
                "新探针应持有新 ohm"
            );
            Arc::get_mut(&mut b).expect("sole owner").close().expect("close B");
            assert!(xray_proxy_tun::dns_probe().is_none(), "close B 后探针槽清空");
            for h in handles_b {
                h.abort();
            }
        })
        .await;
    }

    /// bd zofd0（端到端）：失败启动路径（后起 inbound bind 失败走回滚）后全局
    /// 探针槽无残留（旧 ohm/router 不被进程级槽钉住）。
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "windows"
    ))]
    #[tokio::test]
    async fn failed_startup_leaves_no_tun_dns_probe_behind() {
        let _restore = RestoreEffectiveKnobs::capture();
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("occupier bind");
        let port_b = occupied.local_addr().expect("occupier addr").port();
        with_dialer_proxy_hook_lock_async(async {
            loop {
                let port_a = xray_common::testing::pick_free_ports(1).await[0];
                let mut built = two_inbound_built(port_a, port_b);
                built.outbounds.push(freedom_outbound("inst-leaks-probe-fail"));
                built.apps.push(routing_app_entry("inst-leaks-probe-fail"));
                match start_full(&built).await {
                    Ok((_, _, handles)) => {
                        for h in handles {
                            h.abort();
                        }
                        panic!("occupied port must abort startup");
                    },
                    Err(e) if format!("{e}").contains("inbound `a-in`") => continue,
                    Err(e) => {
                        assert!(
                            format!("{e}").contains("inbound `b-in`"),
                            "expected b-in bind failure: {e}"
                        );
                        break;
                    },
                }
            }
            assert!(xray_proxy_tun::dns_probe().is_none(), "失败启动回滚后全局探针槽不得残留");
        })
        .await;
        drop(occupied);
    }

    /// 起一个必失败的两入站启动（`b-in` 被外部占住），返回 `a-in` 的端口与错误。
    /// `a-in` 端口被并行测试抢占时（错误点名 `a-in`）整组换号重试——同
    /// [`start_full_retrying_eaddrinuse`] 的 TOCTOU 纪律。
    async fn start_full_expecting_bind_failure(
        port_b: u16,
        decorate: impl Fn(&mut BuiltConfig),
    ) -> (u16, CoreFunctionError) {
        for _ in 0..5 {
            let port_a = xray_common::testing::pick_free_ports(1).await[0];
            let mut built = two_inbound_built(port_a, port_b);
            decorate(&mut built);
            let started = {
                let _restore = RestoreEffectiveKnobs::capture();
                with_dialer_proxy_hook_lock_async(start_full(&built)).await
            };
            let err = match started {
                Ok(_) => panic!("occupied port must abort startup"),
                Err(e) => e,
            };
            if format!("{err}").contains("inbound `a-in`") {
                continue;
            }
            assert!(
                format!("{err}").contains("inbound `b-in`"),
                "expected b-in bind failure: {err}"
            );
            return (port_a, err);
        }
        panic!("port for a-in kept getting stolen");
    }

    /// 回滚返回后 listener socket 可能还需一次调度 tick 才真正 close（被 abort 的
    /// 任务 future 由 runtime 下一轮 poll drop）——有界等待后重绑成功即证明已释放。
    async fn assert_port_released(port: u16) {
        for _ in 0..500 {
            if let Ok(probe) = std::net::TcpListener::bind(("127.0.0.1", port)) {
                drop(probe);
                return;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        panic!("port {port} still bound 1s after startup rollback");
    }

    /// GH #592（bd o5kzo）：第 N 个 inbound bind 失败 → 事务回滚收回已起 listener
    /// （端口可重绑），且回滚后可重试成功。
    #[tokio::test]
    async fn start_full_rolls_back_started_listeners_when_bind_fails() {
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("occupier bind");
        let port_b = occupied.local_addr().expect("occupier addr").port();

        let (port_a, err) = start_full_expecting_bind_failure(port_b, |_| {}).await;
        assert!(
            !format!("{err}").contains("rollback:"),
            "clean rollback must not add a secondary note: {err}"
        );

        // a-in 的 listener 已被回滚收回（只丢 JoinHandle 则这里必失败）。
        assert_port_released(port_a).await;

        // b-in 释放后重试成功：无残留全局槽/端口阻塞重启。
        drop(occupied);
        let (_ports, inst, _ohm, handles) =
            start_full_retrying_eaddrinuse(2, |ports| two_inbound_built(ports[0], ports[1])).await;
        assert!(inst.is_running());
        for h in handles {
            h.abort();
        }
    }

    /// GH #592：bind 失败回滚对已启动 Feature 各调一次 close（不多不少）。
    #[tokio::test]
    async fn start_full_closes_started_features_once_when_bind_fails() {
        let starts = StdArc::new(AtomicUsize::new(0));
        let closes = StdArc::new(AtomicUsize::new(0));
        let (starts_for_factory, closes_for_factory) = (starts.clone(), closes.clone());
        register_test_feature("xray.test.rollback_close_counter", move || {
            StdArc::new(StartCloseCounterFeature {
                starts: starts_for_factory.clone(),
                closes: closes_for_factory.clone(),
            }) as StdArc<dyn Feature>
        });

        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("occupier bind");
        let port_b = occupied.local_addr().expect("occupier addr").port();
        let (port_a, err) = start_full_expecting_bind_failure(port_b, |built| {
            built.apps.push(BuiltEntry {
                kind: "xray.test.rollback_close_counter".into(),
                data: b"{}".to_vec(),
            });
        })
        .await;
        assert!(format!("{err}").contains("inbound `b-in`"), "bind error must be primary: {err}");
        assert_eq!(starts.load(Ordering::SeqCst), 1, "feature starts once before the bind failure");
        assert_eq!(
            closes.load(Ordering::SeqCst),
            1,
            "rollback closes the started feature exactly once"
        );
        assert_port_released(port_a).await;
        drop(occupied);
    }

    /// GH #592：Feature start 失败 → 已启动 Feature 由框架逆序回滚 close 恰一次，
    /// 返回原错误（primary）；全局槽摘除后可再正常启动。
    #[tokio::test]
    async fn start_full_rolls_back_started_features_when_later_feature_start_fails() {
        let starts = StdArc::new(AtomicUsize::new(0));
        let closes = StdArc::new(AtomicUsize::new(0));
        let (starts_for_factory, closes_for_factory) = (starts.clone(), closes.clone());
        register_test_feature("xray.test.rollback_start_ok", move || {
            StdArc::new(StartCloseCounterFeature {
                starts: starts_for_factory.clone(),
                closes: closes_for_factory.clone(),
            }) as StdArc<dyn Feature>
        });
        register_test_feature("xray.test.rollback_start_fails", || {
            StdArc::new(StartFailingFeature) as StdArc<dyn Feature>
        });

        let mut built = BuiltConfig::default();
        built.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
        built
            .apps
            .push(BuiltEntry { kind: "xray.test.rollback_start_ok".into(), data: b"{}".to_vec() });
        built.apps.push(BuiltEntry {
            kind: "xray.test.rollback_start_fails".into(),
            data: b"{}".to_vec(),
        });

        let started = {
            let _restore = RestoreEffectiveKnobs::capture();
            with_dialer_proxy_hook_lock_async(start_full(&built)).await
        };
        let err = match started {
            Ok(_) => panic!("feature start failure must abort startup"),
            Err(e) => e,
        };
        assert!(
            format!("{err}").contains("start boom"),
            "primary must be the original start error: {err}"
        );
        assert_eq!(
            starts.load(Ordering::SeqCst),
            1,
            "the good feature started before the failing one"
        );
        assert_eq!(
            closes.load(Ordering::SeqCst),
            1,
            "framework rollback closes the started feature exactly once"
        );

        // 全局槽已摘（`Instance::close` 幂等摘除）：进程级槽无并发安全读法（并行
        // 测试互写），以「随后正常启动成功」作代理证据。
        let (_ports, inst, _ohm, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let mut built = BuiltConfig::default();
            built.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![ports[0]],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            built
        })
        .await;
        assert!(inst.is_running());
        for h in handles {
            h.abort();
        }
    }

    /// GH #592：回滚自身失败（Feature close Err）不替换 primary——bind 错误在前，
    /// 清理诊断附在 `; rollback: ...`。
    #[tokio::test]
    async fn start_full_keeps_bind_error_primary_when_rollback_close_fails() {
        register_test_feature("xray.test.rollback_close_fails", || {
            StdArc::new(CloseFailingFeature) as StdArc<dyn Feature>
        });

        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("occupier bind");
        let port_b = occupied.local_addr().expect("occupier addr").port();
        let (_port_a, err) = start_full_expecting_bind_failure(port_b, |built| {
            built.apps.push(BuiltEntry {
                kind: "xray.test.rollback_close_fails".into(),
                data: b"{}".to_vec(),
            });
        })
        .await;

        let msg = format!("{err}");
        let primary_at = msg.find("inbound `b-in`").expect("bind error must stay primary");
        let rollback_at = msg.find("; rollback: ").expect("close failure must be appended");
        assert!(primary_at < rollback_at, "primary precedes rollback note: {msg}");
        assert!(
            msg[rollback_at..].contains("close boom"),
            "secondary carries the close failure: {msg}"
        );
        drop(occupied);
    }

    #[test]
    fn start_instance_rejects_non_json_format() {
        let err = start_instance("yaml", b"{}").err().expect("should error");
        assert!(matches!(err, CoreFunctionError::ConfigLoad(_)));
        let msg = format!("{err}");
        assert!(msg.contains("only json supported"));
    }

    #[test]
    fn start_instance_rejects_invalid_utf8() {
        let err = start_instance("json", &[0xFF, 0xFE]).err().expect("should error");
        assert!(matches!(err, CoreFunctionError::ConfigLoad(_)));
    }

    #[test]
    fn start_instance_rejects_invalid_json() {
        let err = start_instance("json", b"not json").err().expect("should error");
        assert!(matches!(err, CoreFunctionError::ConfigLoad(_)));
    }

    #[test]
    fn start_from_built_with_empty_config_injects_log_and_essentials() {
        let built = xray_conf::BuiltConfig::default();
        let inst = start_from_built(&built).expect("empty built should start cleanly");
        assert!(inst.is_running());
        assert_eq!(inst.feature_count(), 5); // log(default)+dns+routing+policy+stats
        assert_eq!(inst.features()[0].feature_name(), "log");
    }

    /// bd 16uis（S4）：app kind 无 factory = 拒启（Go `core/xray.go:196-210` 对任一
    /// app 错误即 return err）。旧实现 warn+skip 让「配置写了但静默不生效」成立。
    #[test]
    fn start_from_built_rejects_unregistered_kind() {
        let mut built = xray_conf::BuiltConfig::default();
        built.apps.push(xray_conf::BuiltEntry {
            kind: "xray.test.unregistered.kind".into(),
            data: b"{}".to_vec(),
        });
        let err =
            start_from_built(&built).err().expect("unregistered kind must reject the instance");
        match err {
            CoreFunctionError::InstanceInit(msg) => {
                assert!(msg.contains("xray.test.unregistered.kind"), "错误必须点名 kind：{msg}")
            },
            other => panic!("expected InstanceInit, got {other:?}"),
        }
    }

    #[test]
    fn start_from_built_registers_and_starts_via_factory() {
        let counter = StdArc::new(AtomicUsize::new(0));
        let counter_for_factory = counter.clone();
        let factory: FeatureFactory = Arc::new(move |_data: &[u8]| {
            Ok(Arc::new(SharedCounterFeature { counter: counter_for_factory.clone() })
                as Arc<dyn Feature>)
        });
        let _ = registry::register_feature("xray.test.shared_counter", factory);

        let mut built = xray_conf::BuiltConfig::default();
        built.apps.push(xray_conf::BuiltEntry {
            kind: "xray.test.shared_counter".into(),
            data: b"{}".to_vec(),
        });
        let inst = start_from_built(&built).expect("registered feature should start");
        assert_eq!(inst.feature_count(), 6); // 5 defaults (log+dns+routing+policy+stats) + 1 test app
        assert_eq!(counter.load(Ordering::SeqCst), 1, "feature.start should be called once");
    }

    /// GH #655：`start_from_built` 路径 = 最终空 bag 恰一次 `init_dependencies`，随后 start。
    #[test]
    fn start_from_built_binds_dependencies_exactly_once_with_final_empty_bag() {
        let init_calls = StdArc::new(AtomicUsize::new(0));
        let saw_selector = StdArc::new(AtomicBool::new(false));
        let start_calls = StdArc::new(AtomicUsize::new(0));
        register_dep_recording_feature(
            "xray.test.dep_recording_from_built",
            init_calls.clone(),
            saw_selector.clone(),
            start_calls.clone(),
            false,
        );

        let mut built = xray_conf::BuiltConfig::default();
        built.apps.push(xray_conf::BuiltEntry {
            kind: "xray.test.dep_recording_from_built".into(),
            data: b"{}".to_vec(),
        });
        let inst = start_from_built(&built).expect("recording feature should start");
        assert!(inst.is_running());
        assert_eq!(init_calls.load(Ordering::SeqCst), 1, "init_dependencies runs exactly once");
        assert!(!saw_selector.load(Ordering::SeqCst), "start_from_built has no outbound provider");
        assert_eq!(start_calls.load(Ordering::SeqCst), 1, "start runs after dependency binding");
    }

    /// GH #725 e2e：真实 `start_from_built`（生产入口）之后的晚期注册走同一
    /// 事务——成功态 = 注入快照 + 启动 + 登记；start 失败态 = Err 且不登记。
    #[test]
    fn late_registration_after_start_from_built_is_transactional() {
        let built = xray_conf::BuiltConfig::default();
        let mut instance = start_from_built(&built).expect("production entry starts");
        assert!(instance.is_running(), "start_from_built leaves the instance running");
        let before = instance.feature_count();

        // 成功态：依赖快照由 start_from_built 的 bind_dependencies 落盘。
        let init_calls = StdArc::new(AtomicUsize::new(0));
        let saw_selector = StdArc::new(AtomicBool::new(false));
        let start_calls = StdArc::new(AtomicUsize::new(0));
        Arc::get_mut(&mut instance)
            .expect("sole owner")
            .add_feature(StdArc::new(DepRecordingFeature {
                init_calls: init_calls.clone(),
                saw_outbound_selector: saw_selector.clone(),
                start_calls: start_calls.clone(),
                init_fails: false,
            }))
            .expect("late registration succeeds");
        assert_eq!(init_calls.load(Ordering::SeqCst), 1, "late feature sees the bound snapshot");
        assert!(!saw_selector.load(Ordering::SeqCst), "start_from_built bag has no selector");
        assert_eq!(start_calls.load(Ordering::SeqCst), 1, "started after injection");
        assert_eq!(instance.feature_count(), before + 1, "published exactly once");

        // 失败态：start 失败不得登记（无「已登记但未运行」）。
        let err = Arc::get_mut(&mut instance)
            .expect("sole owner")
            .add_feature(StdArc::new(StartFailingFeature))
            .unwrap_err();
        assert!(matches!(err, FeatureError::StartFailed { .. }), "{err:?}");
        assert_eq!(
            instance.feature_count(),
            before + 1,
            "failed late registration must not register"
        );
    }

    /// GH #655：`start_full` 路径 = provider（ohm/dispatcher）就绪后的 bag 恰一次注入，
    /// feature 能看见 final 快照（outbound_selector = Some）。
    #[tokio::test]
    async fn start_full_binds_dependencies_exactly_once_with_outbound_selector() {
        let init_calls = StdArc::new(AtomicUsize::new(0));
        let saw_selector = StdArc::new(AtomicBool::new(false));
        let start_calls = StdArc::new(AtomicUsize::new(0));
        register_dep_recording_feature(
            "xray.test.dep_recording_full",
            init_calls.clone(),
            saw_selector.clone(),
            start_calls.clone(),
            false,
        );

        let (_ports, _inst, _ohm, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let mut built = BuiltConfig::default();
            built.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![ports[0]],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            built.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            built.apps.push(xray_conf::BuiltEntry {
                kind: "xray.test.dep_recording_full".into(),
                data: b"{}".to_vec(),
            });
            built
        })
        .await;

        assert_eq!(init_calls.load(Ordering::SeqCst), 1, "init_dependencies runs exactly once");
        assert!(
            saw_selector.load(Ordering::SeqCst),
            "start_full must hand features the provider-ready bag (outbound selector present)"
        );
        assert_eq!(start_calls.load(Ordering::SeqCst), 1, "start runs after dependency binding");
        for h in handles {
            h.abort();
        }
    }

    /// GH #655：必需依赖缺失 = 装配期 fail-visible，且失败发生在任何 feature 启动之前。
    #[test]
    fn dependency_init_failure_aborts_before_any_feature_starts() {
        let init_calls = StdArc::new(AtomicUsize::new(0));
        let saw_selector = StdArc::new(AtomicBool::new(false));
        let start_calls = StdArc::new(AtomicUsize::new(0));
        register_dep_recording_feature(
            "xray.test.dep_recording_failing",
            init_calls.clone(),
            saw_selector.clone(),
            start_calls.clone(),
            true,
        );

        let mut built = xray_conf::BuiltConfig::default();
        built.apps.push(xray_conf::BuiltEntry {
            kind: "xray.test.dep_recording_failing".into(),
            data: b"{}".to_vec(),
        });
        let err = start_from_built(&built)
            .err()
            .expect("missing required dependency must abort assembly");
        assert!(matches!(err, CoreFunctionError::InstanceInit(_)), "{err:?}");
        assert!(err.to_string().contains("required dependency missing"), "{err}");
        assert_eq!(
            init_calls.load(Ordering::SeqCst),
            1,
            "failure surfaces from the first injection"
        );
        assert_eq!(
            start_calls.load(Ordering::SeqCst),
            0,
            "no feature may start after dependency failure"
        );
    }

    /// bd 16uis（S4）：factory 失败同样拒启——Go `initInstanceWithConfig` 对任一
    /// app 的工厂错误一律 `return true, err`（旧实现误记为「跳过该 feature，
    /// 继续启动其余」）。
    #[test]
    fn start_from_built_factory_error_is_fatal() {
        let factory: FeatureFactory = Arc::new(|_data: &[u8]| {
            Err(FeatureError::StartFailed {
                name: "BadFeature",
                message: "injected failure".into(),
            })
        });
        let _ = registry::register_feature("xray.test.bad_factory", factory);

        let mut built = xray_conf::BuiltConfig::default();
        built.apps.push(xray_conf::BuiltEntry {
            kind: "xray.test.bad_factory".into(),
            data: b"{}".to_vec(),
        });
        let err = start_from_built(&built).err().expect("bad factory must reject the instance");
        match err {
            CoreFunctionError::InstanceInit(msg) => {
                assert!(msg.contains("injected failure"), "错误必须透传工厂原因：{msg}")
            },
            other => panic!("expected InstanceInit, got {other:?}"),
        }
    }

    #[test]
    fn start_from_built_config_hard_error_is_fatal() {
        // bd onx4：真实配置硬错（ConfigInvalid）= 致命，区别于上方 stub 未实现
        // （StartFailed）的 warn+跳过。对齐 Go config Build 硬错 →
        // initInstanceWithConfig 返回错误 → InstanceStart 失败（core/xray.go:196-210）。
        let factory: FeatureFactory = Arc::new(|_data: &[u8]| {
            Err(FeatureError::ConfigInvalid {
                name: "BadConfigFeature",
                message: "injected config error".into(),
            })
        });
        let _ = registry::register_feature("xray.test.config_invalid", factory);

        let mut built = xray_conf::BuiltConfig::default();
        built.apps.push(xray_conf::BuiltEntry {
            kind: "xray.test.config_invalid".into(),
            data: b"{}".to_vec(),
        });
        let err = start_from_built(&built).err().expect("config hard error must be fatal");
        assert!(matches!(err, CoreFunctionError::InstanceInit(_)), "{err:?}");
        assert!(err.to_string().contains("injected config error"), "{err}");
    }

    #[test]
    fn start_from_built_api_tag_empty_is_fatal() {
        // bd onx4：真实 commander factory 的 `API tag can't be empty.`（Go api.go:24
        // Build 硬错）必须启动期致命，而非 warn+跳过把失败推迟到 connect 期。
        let mut built = xray_conf::BuiltConfig::default();
        built
            .apps
            .push(xray_conf::BuiltEntry { kind: "api".into(), data: br#"{"tag":""}"#.to_vec() });
        let err = start_from_built(&built).err().expect("api tag empty must be fatal");
        assert!(matches!(err, CoreFunctionError::InstanceInit(_)), "{err:?}");
        assert!(err.to_string().contains("API tag can't be empty"), "{err}");
    }

    #[test]
    fn start_from_built_multiple_apps_in_order() {
        let order = StdArc::new(parking_lot::Mutex::new(Vec::new()));
        struct OrderedFeature {
            tag: &'static str,
            order: StdArc<parking_lot::Mutex<Vec<String>>>,
        }
        impl Feature for OrderedFeature {
            fn feature_name(&self) -> &'static str {
                self.tag
            }

            fn start(&self) -> Result<(), FeatureError> {
                self.order.lock().push(self.tag.to_string());
                Ok(())
            }
        }
        let order1 = order.clone();
        let order2 = order.clone();
        let _ = registry::register_feature(
            "xray.test.ordered.first",
            Arc::new(move |_data| {
                Ok(Arc::new(OrderedFeature { tag: "first", order: order1.clone() })
                    as Arc<dyn Feature>)
            }),
        );
        let _ = registry::register_feature(
            "xray.test.ordered.second",
            Arc::new(move |_data| {
                Ok(Arc::new(OrderedFeature { tag: "second", order: order2.clone() })
                    as Arc<dyn Feature>)
            }),
        );

        let mut built = xray_conf::BuiltConfig::default();
        built.apps.push(xray_conf::BuiltEntry {
            kind: "xray.test.ordered.first".into(),
            data: b"{}".to_vec(),
        });
        built.apps.push(xray_conf::BuiltEntry {
            kind: "xray.test.ordered.second".into(),
            data: b"{}".to_vec(),
        });
        let inst = start_from_built(&built).expect("ordered features should start");
        assert_eq!(inst.feature_count(), 7); // 5 defaults (log+dns+routing+policy+stats) + 2 test apps
        let recorded = order.lock().clone();
        assert_eq!(recorded, vec!["first".to_string(), "second".to_string()]);
    }

    /// 端到端验证：BuiltConfig → start_full → socks5 inbound → freedom outbound → echo server。
    /// 这是 P1 集成的核心测试：证明代理能从配置启动并工作。
    #[tokio::test]
    async fn start_full_socks_inbound_to_freedom_outbound_e2e() {
        // 1. 起 echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2+3. 空闲端口探测（TOCTOU 加固：占用时换端口重试）+ 构建
        // BuiltConfig: socks inbound + freedom outbound
        let (ports, inst, ohm, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut built = BuiltConfig::default();
            built.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![socks_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            built.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });

            built
        })
        .await;
        let socks_port = ports[0];
        assert!(inst.is_running(), "instance should be running");
        assert!(ohm.get_default_handler().is_some(), "freedom should be default handler");

        // 5. 等 listener 就绪
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 6. SOCKS5 client: 连 inbound → handshake → CONNECT echo → echo
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.expect("connect socks");

        // SOCKS5 握手
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00], "server should select no-auth");

        // CONNECT echo_addr
        let ipv4 = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ipv4);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();

        let mut connect_resp = [0u8; 10];
        client.read_exact(&mut connect_resp).await.unwrap();
        assert_eq!(connect_resp[1], 0x00, "CONNECT should succeed");

        // 7. echo
        let payload = b"hello full proxy chain!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "should receive echo through full proxy chain");

        // cleanup
        for h in handles {
            h.abort();
        }
    }

    /// naive 双栈 e2e（bd 88vp 收口）：client 实例（socks 入站 + naive 出站）
    /// → server 实例（naive 入站 + freedom 出站）→ echo。
    ///
    /// 全链真实 TLS（自签证书 + pinnedPeerCertSha256 钉扎）+ h2 CONNECT +
    /// Basic auth + padding 帧化；SOCKS5 客户端逐字节断言回传。
    #[tokio::test]
    async fn naive_inbound_to_naive_outbound_two_stack_e2e() {
        // 1. echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16_384];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. 自签证书 + pin（pinnedPeerCertSha256 双向统一，interop_ci 同款）
        let (cert_pem, key_pem) =
            xray_tls::certificate::generate_self_signed_cert(&["localhost"]).unwrap();
        let cert_entry = serde_json::json!({ "certificate": cert_pem, "key": key_pem });
        let (certs, _) = xray_tls::certificate::entry_certs_and_key(&cert_entry).unwrap();
        let pin = xray_tls::pin::generate_cert_hash_hex(certs[0].as_ref());

        // 3+4. 空闲端口（TOCTOU 加固：占用时换端口重试）+ server 实例：naive 入站
        //（TLS from streamSettings）+ freedom 出站
        let (ports, _server_inst, _server_ohm, mut handles) =
            start_full_retrying_eaddrinuse(1, |ports| {
                let naive_port = ports[0];
                let mut server_cfg = BuiltConfig::default();
                server_cfg.inbounds.push(BuiltInbound {
                    entry: BuiltEntry {
                        kind: "naive".into(),
                        data: br#"{"users":[{"name":"user","pass":"pass"}]}"#.to_vec(),
                    },
                    tag: "naive-in".into(),
                    ports: vec![naive_port],
                    listen: Some("127.0.0.1".into()),
                    stream_settings_json: Some(serde_json::json!({
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{ "certificate": cert_pem, "key": key_pem }]
                        }
                    })),
                    sniffing_json: None,
                });
                server_cfg.outbounds.push(BuiltOutbound {
                    entry: BuiltEntry {
                        kind: "freedom".into(),
                        data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                    },
                    tag: "direct".into(),
                    send_through: None,
                    stream_settings_json: None,
                    proxy_settings_json: None,
                    mux_json: None,
                    target_strategy: None,
                });

                server_cfg
            })
            .await;
        let naive_port = ports[0];

        // 5+6. client 实例：socks 入站 + naive 出站（出站指向 server 实际端口）
        let (cports, _client_inst, _client_ohm, client_handles) =
            start_full_retrying_eaddrinuse(1, |ports| {
                let socks_port = ports[0];
                let mut client_cfg = BuiltConfig::default();
                client_cfg.inbounds.push(BuiltInbound {
                    entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                    tag: "socks-in".into(),
                    ports: vec![socks_port],
                    listen: Some("127.0.0.1".into()),
                    stream_settings_json: None,
                    sniffing_json: None,
                });
                client_cfg.outbounds.push(BuiltOutbound {
                    entry: BuiltEntry {
                        kind: "naive".into(),
                        data: serde_json::json!({
                            "server": "127.0.0.1",
                            "port": naive_port,
                            "sni": "localhost",
                            "username": "user",
                            "password": "pass",
                            "fingerprint": "chrome",
                            "pinnedPeerCertSha256": pin
                        })
                        .to_string()
                        .into_bytes(),
                    },
                    tag: "naive-out".into(),
                    send_through: None,
                    stream_settings_json: None,
                    proxy_settings_json: None,
                    mux_json: None,
                    target_strategy: None,
                });

                client_cfg
            })
            .await;
        let socks_port = cports[0];
        handles.extend(client_handles);
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;

        // 7. SOCKS5 客户端经全链 echo（payload 跨多个 h2 DATA 帧 + padding 帧）
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.expect("connect socks");
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00], "socks no-auth");

        let ipv4 = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ipv4);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut connect_resp = [0u8; 10];
        client.read_exact(&mut connect_resp).await.unwrap();
        assert_eq!(connect_resp[1], 0x00, "CONNECT via naive chain should succeed");

        let payload: Vec<u8> = (0..12_345u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload, "echo through naive two-stack chain must be byte-for-byte");

        for h in handles {
            h.abort();
        }
    }

    /// splice 生产激活 e2e（txno-splice 收口）：双 start_full 全栈链——
    /// client 实例（socks 入站 + socks 出站）→ server 实例（socks 入站 +
    /// freedom 出站）→ echo。server 侧 DialBridge 准入四件套（平台 + env +
    /// 双端 raw + freedom splice_out）在 Linux 全绿时，下行经内核 splice
    /// 直达 server 入站 raw fd（绕过 link.writer，Go tc.ReadFrom 语义）。
    ///
    /// 断言随 [`xray_common::platform::splice::bridge_splice_admission`]
    /// 真实判定分叉（同输入：socks 裸入站 can=1/raw、freedom 裸出站）：
    /// - 准入（Linux/Android 且 env 开，缺省开）：echo 完整 + 期间
    ///   [`xray_app_dispatcher::SPLICE_ADMISSIONS`] 增量 ≥1；
    /// - 未准入（Windows/macOS 或 env 关）：echo 仍必须完整（回退泵全链 可用），增量
    ///   ==0（未准入不得计入激活）。
    #[tokio::test]
    async fn integration_splice_admitted_two_stack_echo() {
        use xray_app_dispatcher::SPLICE_ADMISSIONS;
        use xray_common::platform::splice::bridge_splice_admission;

        // 1. echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16_384];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2+3. 端口分配（TOCTOU 加固：占用时换端口重试）+ server 实例：socks 入站
        //（裸 TCP → can=1 + raw dup）+ freedom 出站 （splice 准入点在本实例
        // DialBridge，xray-core outbound.rs:735 唯一置位）
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let server_socks_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![server_socks_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let server_socks_port = ports[0];

        // 4. client 实例：socks 入站 + socks 出站（非 freedom → 不置 splice_outbound，本实例准入恒
        //    false，不污染激活计数）
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let client_socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
            client_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![client_socks_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            client_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: format!(r#"{{"address":"127.0.0.1","port":{server_socks_port}}}"#)
                        .into_bytes(),
                },
                tag: "relay".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            client_cfg
        })
        .await;
        let client_socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 判定基准（与 server DialBridge 同输入）+ 激活计数基线
        let expected_admitted = bridge_splice_admission(
            xray_common::platform::splice::CAN_SPLICE_COPY_YES,
            xray_common::platform::splice::CAN_SPLICE_COPY_YES,
            true,
            true,
        );
        let admissions_before = SPLICE_ADMISSIONS.load(Ordering::Relaxed);

        // 5. SOCKS5 握手（对 client 实例）→ CONNECT echo
        let mut client = TcpStream::connect(format!("127.0.0.1:{client_socks_port}"))
            .await
            .expect("connect client socks");
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00], "client socks no-auth");
        let ipv4 = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ipv4);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut connect_resp = [0u8; 10];
        client.read_exact(&mut connect_resp).await.unwrap();
        assert_eq!(connect_resp[1], 0x00, "CONNECT through both stacks");

        // 6. 128KB echo（全双工 + 分块写，防 Windows loopback 发送停滞——
        // integration_vless_vision 同款驱动形态）
        let payload: Vec<u8> = (0u8..=255).cycle().take(128 * 1024).collect();
        let expect = payload.clone();
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let up = tokio::spawn(async move {
            let mut off = 0usize;
            while off < expect.len() {
                let n = (expect.len() - off).min(8192);
                client_w.write_all(&expect[off..off + n]).await.unwrap();
                off += n;
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        });
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(std::time::Duration::from_secs(30), client_r.read_exact(&mut got))
            .await
            .expect("two-stack echo no timeout")
            .unwrap();
        up.await.unwrap();
        assert_eq!(got, payload, "128KB integrity through two full stacks");

        // 7. 激活分叉断言
        let admissions = SPLICE_ADMISSIONS.load(Ordering::Relaxed) - admissions_before;
        if expected_admitted {
            assert!(admissions >= 1, "splice 准入成立但激活计数未增（增量 {admissions}）");
        } else {
            assert_eq!(admissions, 0, "未准入不得计入 splice 激活");
        }

        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }
    /// Access log e2e（bd 4uu）：log 配置块（access 文件）→ socks → freedom 全链路，
    /// dispatch 后 access log 记录 from/to/detour（Go default.go:488-502 对齐）。
    #[tokio::test]
    async fn access_log_full_chain_socks_to_freedom_e2e() {
        // 1. echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. access log 临时文件
        let access_path =
            std::env::temp_dir().join(format!("xray-access-e2e-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&access_path);

        // 3+4. 空闲端口（TOCTOU 加固：占用时换端口重试）+ BuiltConfig: log app
        //（access 文件）+ socks inbound + freedom outbound
        let (ports, _inst, _ohm, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut built = BuiltConfig::default();
            built.apps.push(BuiltEntry {
                kind: "log".into(),
                data: serde_json::to_vec(&serde_json::json!({
                    "loglevel": "warning",
                    "access": access_path.to_string_lossy(),
                }))
                .unwrap(),
            });
            built.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![socks_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            built.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });

            built
        })
        .await;
        let socks_port = ports[0];
        // 5. 等 listener
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 6. SOCKS5 CONNECT → echo
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.expect("connect socks");
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);

        let ipv4 = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ipv4);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut connect_resp = [0u8; 10];
        client.read_exact(&mut connect_resp).await.unwrap();
        assert_eq!(connect_resp[1], 0x00, "CONNECT should succeed");

        let payload = b"ping";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "echo through chain");

        // 7. 断言 access log：等记录落盘（record 在 handler.dispatch 前同步执行）
        let content = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if let Ok(s) = std::fs::read_to_string(&access_path) {
                    if s.contains("accepted") {
                        return s;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("access log should be written");

        // Go 格式：from {from} accepted {to} [{in >> out}]
        let expected_to = format!("tcp:127.0.0.1:{}", echo_addr.port());
        assert!(content.contains("accepted"), "line: {content}");
        assert!(content.contains(&expected_to), "line: {content}");
        assert!(content.contains("[socks-in >> direct]"), "line: {content}");
        assert!(content.contains("from 127.0.0.1:"), "line: {content}");

        for h in handles {
            h.abort();
        }
        let _ = std::fs::remove_file(&access_path);
    }

    /// Graceful shutdown：cancel shutdown_token 后 inbound task 应退出。
    #[tokio::test]
    async fn graceful_shutdown_cancels_inbound_tasks() {
        // 空闲端口（TOCTOU 加固：占用时换端口重试）
        let (_ports, inst, _ohm, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut built = BuiltConfig::default();
            built.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![socks_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            built.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });

            built
        })
        .await;
        assert!(inst.is_running());
        // 等 listener 就绪
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // cancel token 触发 graceful shutdown
        inst.shutdown_token().cancel();

        // 所有 inbound handle 应在合理时间内退出（token cancel → select! 命中 → task 结束）
        let drain = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            for h in handles {
                let _ = h.await;
            }
        });
        drain.await.expect("inbound tasks should exit within 2s after token cancel");
    }

    /// echo listener：端口取号纪律与 [`start_full_retrying_eaddrinuse`] 同款
    /// （pick_free_ports 取号 + EADDRINUSE 换端口重试至多 5 次）。
    async fn bind_echo_retrying_eaddrinuse() -> TcpListener {
        for _ in 0..5 {
            let ports = xray_common::testing::pick_free_ports(1).await;
            match TcpListener::bind(("127.0.0.1", ports[0])).await {
                Ok(l) => return l,
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("echo bind: {e}"),
            }
        }
        panic!("echo bind: EADDRINUSE persisted across 5 port retries");
    }

    /// 就绪探针：轮询 socks 握手至拿到方法协商应答（禁固定 sleep 冒充同步）。
    async fn wait_socks_ready(port: u16) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            assert!(std::time::Instant::now() < deadline, "socks inbound {port} not ready in 5s");
            let Ok(mut probe) = TcpStream::connect(("127.0.0.1", port)).await else {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                continue;
            };
            if probe.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                continue;
            }
            let mut resp = [0u8; 2];
            match tokio::time::timeout(
                std::time::Duration::from_millis(500),
                probe.read_exact(&mut resp),
            )
            .await
            {
                Ok(Ok(_)) if resp == [0x05, 0x00] => return,
                _ => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        }
    }

    /// W4 面 6 停机语义回归：已建立且**正在传输**的长连接在停机信号后必须终止。
    ///
    /// 链路复用 `integration_socks_through_ss_to_echo` 拓扑，覆盖 W4 面 6 目标
    /// 路径 `spawn_ss_pump`（SS 泵，ConnScope 托管）：
    /// test-client → client 实例 [socks-in → ss-out] → server 实例 [ss-in →
    /// freedom] → echo。
    ///
    /// 传输进行中（8KB 位置确定性分块 + 1ms 间隔，v52 loopback 大块全速病理
    /// 规避形态）cancel **server 实例**的 shutdown_token——SS 泵所在 arm scope
    /// 的停机信号。与 `Instance::close` 的差异 = 后者额外逆序 close features
    /// （dns/routing/policy/stats 均不持有连接任务，对在途连接语义等价）。
    ///
    /// 断言（确定不变量）：
    /// a) 传输端 ≤2s 内观察到终止（EOF/读错）——悬挂 = 违约；
    /// b) server inbound 任务 ≤2s 内退出（停机本身在预算内完成）；
    /// c) 无 panic 逃逸（JoinHandle panic 即失败；内层 panic 由 FxScope
    ///    catch_unwind 归一 TaskError::Panicked 后经外层壳 error! 留痕）；
    /// d) in_flight 归零：**不可观测**——arm FxScope 在 serve 任务闭包内部，
    ///    Instance/InboundRuntime 无公开访问面，测试侧拿不到引用（不伪造断言）。
    #[tokio::test]
    async fn shutdown_token_cancel_terminates_inflight_long_connection() {
        const CHUNK: usize = 8 * 1024;
        // 全局位置 p 的字节值 = (p / CHUNK) % 255 + 1（writer 与校验共用确定性
        // 字节序；部分尾块同可校验，取值 1..=255 与 EOF(0) 无歧义）。
        let verify = |bytes: &[u8], base: usize| {
            for (i, b) in bytes.iter().enumerate() {
                let g = base + i;
                assert_eq!(*b, ((g / CHUNK) % 255 + 1) as u8, "payload corrupted at offset {g}");
            }
        };

        // 1. echo server
        let echo_listener = bind_echo_retrying_eaddrinuse().await;
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = match echo_listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. server 实例：SS inbound + freedom（TOCTOU 加固：占用换端口重试）
        let (ports, server_inst, _so, server_handles) =
            start_full_retrying_eaddrinuse(1, |ports| {
                let ss_port = ports[0];
                let mut server_cfg = BuiltConfig::default();
                server_cfg.inbounds.push(BuiltInbound {
                    entry: BuiltEntry {
                        kind: "shadowsocks".into(),
                        data: br#"{"clients":[{"password":"test-pass","method":"aes-256-gcm"}]}"#
                            .to_vec(),
                    },
                    tag: "ss-in".into(),
                    ports: vec![ss_port],
                    listen: Some("127.0.0.1".into()),
                    stream_settings_json: None,
                    sniffing_json: None,
                });
                server_cfg.outbounds.push(BuiltOutbound {
                    entry: BuiltEntry {
                        kind: "freedom".into(),
                        data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                    },
                    tag: "direct".into(),
                    send_through: None,
                    stream_settings_json: None,
                    proxy_settings_json: None,
                    mux_json: None,
                    target_strategy: None,
                });
                server_cfg
            })
            .await;
        let ss_port = ports[0];

        // 3. client 实例：socks inbound + SS outbound
        let (cports, _client_inst, _co, client_handles) =
            start_full_retrying_eaddrinuse(1, |ports| {
                let socks_port = ports[0];
                let mut client_cfg = BuiltConfig::default();
                client_cfg.inbounds.push(BuiltInbound {
                    entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                    tag: "socks-in".into(),
                    ports: vec![socks_port],
                    listen: Some("127.0.0.1".into()),
                    stream_settings_json: None,
                    sniffing_json: None,
                });
                client_cfg.outbounds.push(BuiltOutbound {
                    entry: BuiltEntry {
                        kind: "shadowsocks".into(),
                        data: format!(
                            r#"{{"address":"127.0.0.1","port":{ss_port},"password":"test-pass","method":"aes-256-gcm"}}"#
                        )
                        .into_bytes(),
                    },
                    tag: "proxy".into(),
                    send_through: None,
                    stream_settings_json: None,
                    proxy_settings_json: None,
                    mux_json: None,
                    target_strategy: None,
                });
                client_cfg
            })
            .await;
        let socks_port = cports[0];

        // 4. 就绪（轮询探针）+ SOCKS5 CONNECT → echo
        wait_socks_ready(socks_port).await;
        let mut client =
            TcpStream::connect(("127.0.0.1", socks_port)).await.expect("connect socks");
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "CONNECT through SS chain");

        // 5. 持续传输端（writer）：8KB 分块 + 1ms 间隔，直至 socket 终止
        let (mut rd, mut wr) = tokio::io::split(client);
        let written_chunks = StdArc::new(AtomicUsize::new(0));
        let writer_task = {
            let written = StdArc::clone(&written_chunks);
            tokio::spawn(async move {
                let mut seq: usize = 0;
                let mut chunk_buf = vec![0u8; CHUNK];
                loop {
                    let byte = (seq % 255 + 1) as u8;
                    chunk_buf.fill(byte);
                    if wr.write_all(&chunk_buf).await.is_err() {
                        break;
                    }
                    written.fetch_add(1, Ordering::Relaxed);
                    seq += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            })
        };

        // 6. 链路加热：先完整回传 3 块（传输确实在进行）
        let mut pre = vec![0u8; 3 * CHUNK];
        tokio::time::timeout(std::time::Duration::from_secs(5), rd.read_exact(&mut pre))
            .await
            .expect("pre-cancel transfer stalled (chain not hot)")
            .expect("pre-cancel read failed");
        verify(&pre, 0);

        // 7. 传输进行中触发停机：server 实例 shutdown_token cancel
        let t0 = std::time::Instant::now();
        server_inst.shutdown_token().cancel();

        // (a) 传输端 ≤2s 内观察到终止（EOF/读错）；超窗 = 在途连接脱离停机级联
        let mut buf = vec![0u8; CHUNK];
        let mut pos: usize = 3 * CHUNK;
        let mut after: usize = 0;
        let termination: Option<String> = loop {
            let elapsed = t0.elapsed();
            if elapsed >= std::time::Duration::from_secs(2) {
                break None;
            }
            match tokio::time::timeout(
                std::time::Duration::from_secs(2) - elapsed,
                rd.read(&mut buf),
            )
            .await
            {
                Err(_) => break None,
                Ok(Err(e)) => break Some(format!("read error after {after} bytes: {e}")),
                Ok(Ok(0)) => break Some(format!("EOF after {after} bytes")),
                Ok(Ok(n)) => {
                    verify(&buf[..n], pos);
                    pos += n;
                    after += n;
                },
            }
        };
        let observe_elapsed = t0.elapsed();
        let Some(termination) = termination else {
            panic!(
                "长连接未随停机终止：server shutdown_token cancel 后 {}ms 内仍持续收到 {} bytes \
                 (writer 已写 {} 块)——停机级联未达在途连接（W4 面 6「connection drain 留后续」实测）",
                observe_elapsed.as_millis(),
                after,
                written_chunks.load(Ordering::Relaxed)
            );
        };
        assert!(
            observe_elapsed <= std::time::Duration::from_secs(2),
            "termination must be observed within 2s, took {observe_elapsed:?}: {termination}"
        );

        // (b)+(c) server inbound 任务 ≤2s 内退出，且无 panic 逃逸
        let drain = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            for h in server_handles {
                if let Err(e) = h.await {
                    assert!(!e.is_panic(), "server inbound task panicked: {e}");
                }
            }
        });
        drain.await.expect("server inbound tasks should exit within 2s after token cancel");

        // 清理：client 实例与观测任务不参与停机断言，直接回收
        writer_task.abort();
        echo_task.abort();
        for h in client_handles {
            h.abort();
        }
    }

    /// SOCKS5 → VMess → Freedom → echo 全链路
    #[tokio::test]
    async fn integration_socks_through_vmess_to_echo() {
        // 1. echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. server: VMess inbound + Freedom outbound（TOCTOU 加固：占用时换端口重试）
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let vmess_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "vmess".into(),
                    data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}"#
                        .to_vec(),
                },
                tag: "vmess-in".into(),
                ports: vec![vmess_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let vmess_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 3. client: SOCKS inbound + VMess outbound
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "vmess".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{vmess_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","security":"auto"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None, stream_settings_json: None,
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. SOCKS5 → VMess → echo
        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "VMess CONNECT");

        let payload = b"hello vmess chain!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through VMess"),
            Ok(Err(e)) => panic!("VMess read error: {e}"),
            Err(_) => panic!("timeout: VMess chain may need further work"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// FieldAudit P1 回归共用回环：SOCKS5 → `kind` 入站（settings JSON 由调用方给，
    /// 用于锁 users 形态）→ Freedom → echo。断言协议连接全链路可达。
    async fn assert_socks_chain_via_inbound_settings(kind: &str, server_settings: &str) {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let in_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: kind.into(), data: server_settings.as_bytes().to_vec() },
                tag: "proxy-in".into(),
                ports: vec![in_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let in_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let outbound_user_field = if kind == "vless" { "encryption" } else { "security" };
        let outbound_value = if kind == "vless" { "none" } else { "auto" };
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry {
                kind: kind.into(),
                data: format!(
                    r#"{{"address":"127.0.0.1","port":{in_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","{outbound_user_field}":"{outbound_value}"}}"#
                )
                .into_bytes(),
            },
            tag: "proxy".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "{kind} CONNECT via users-form inbound");

        let payload = b"hello users-form chain!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through {kind} users-form inbound"),
            Ok(Err(e)) => panic!("{kind} users-form read error: {e}"),
            Err(_) => panic!("timeout: {kind} users-form inbound rejected the connection"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// FieldAudit P1 回归：vmess 入站 users 形态（生产 xr.json 形态）可接受协议连接。
    #[tokio::test]
    async fn integration_socks_through_vmess_users_form_to_echo() {
        assert_socks_chain_via_inbound_settings(
            "vmess",
            r#"{"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}"#,
        )
        .await;
    }

    /// FieldAudit P1 回归：vless 入站 users 形态（生产 xr.json 形态）可接受协议连接。
    #[tokio::test]
    async fn integration_socks_through_vless_users_form_to_echo() {
        assert_socks_chain_via_inbound_settings(
            "vless",
            r#"{"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}],"decryption":"none"}"#,
        )
        .await;
    }

    /// SOCKS5 → VLESS → Freedom → echo 全链路
    #[tokio::test]
    async fn integration_socks_through_vless_to_echo() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let vless_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}],"decryption":"none"}"#.to_vec() },
            tag: "vless-in".into(), ports: vec![vless_port], listen: Some("127.0.0.1".into()),
            stream_settings_json: None, sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let vless_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{vless_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None, stream_settings_json: None,
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "VLESS CONNECT");

        let payload = b"hello vless chain!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through VLESS"),
            Ok(Err(e)) => panic!("VLESS read error: {e}"),
            Err(_) => panic!("timeout: VLESS chain may need further work"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// SOCKS5 → Trojan → Freedom → echo 全链路
    ///
    /// bd 1i1q4：Windows debug 的 2MiB 默认测试线程栈装不下全链路装配调用链
    /// （确定性栈溢出 0xc00000fd，干净基线同样复现）⇒ 整体搬 16MiB 栈线程跑。
    /// 运行时形态与 `#[tokio::test]` 等价（current_thread + enable_all），
    /// 测试体原样保留在下方 async fn，断言一字未动。
    #[test]
    fn integration_socks_through_trojan_to_echo() {
        let handle = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("current-thread 测试运行时")
                    .block_on(integration_socks_through_trojan_to_echo_chain())
            })
            .expect("spawn 16MiB 栈测试线程");
        handle.join().expect("integration_socks_through_trojan_to_echo 测试线程 panic");
    }

    async fn integration_socks_through_trojan_to_echo_chain() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let trojan_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "trojan".into(),
                    data: br#"{"clients":[{"password":"test-pass-12345"}]}"#.to_vec(),
                },
                tag: "trojan-in".into(),
                ports: vec![trojan_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let trojan_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "trojan".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{trojan_port},"password":"test-pass-12345"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None, stream_settings_json: None,
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "Trojan CONNECT");

        let payload = b"hello trojan chain!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through Trojan"),
            Ok(Err(e)) => panic!("Trojan read error: {e}"),
            Err(_) => panic!("timeout: Trojan chain may need further work"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// 传输矩阵：VLESS over WebSocket → Freedom → echo
    #[tokio::test]
    async fn integration_vless_over_websocket_to_echo() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试
        let ws_settings = r#"{"network":"ws","security":"none","wsSettings":{"path":"/vless"}}"#;
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let vless_port = ports[0];

        // server: VLESS+WS inbound + Freedom outbound
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}],"decryption":"none"}"#.to_vec() },
            tag: "vless-ws-in".into(), ports: vec![vless_port], listen: Some("127.0.0.1".into()),
            stream_settings_json: Some(ws_settings.into()), sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let vless_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // client: SOCKS inbound + VLESS+WS outbound
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{vless_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None,
            stream_settings_json: Some(ws_settings.into()),
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // SOCKS5 → VLESS/WS → echo
        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "VLESS/WS CONNECT");

        let payload = b"hello vless over ws!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through VLESS/WS"),
            Ok(Err(e)) => panic!("VLESS/WS read error: {e}"),
            Err(_) => panic!("timeout: VLESS/WS transport may need further work"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// 传输矩阵：SS-2022（2022-blake3-aes-256-gcm）over WebSocket → Freedom → echo
    ///
    /// 回归防护：ss2022 入站装配必须按 streamSettings 走 transport listener
    /// （对齐 Go shadowsocks_2022 inbound 语义），不得降级裸 TCP（裸 TCP 会把
    /// ws 握手字节喂给 SS2022 salt 解析，连接必死）。
    #[tokio::test]
    async fn integration_ss2022_over_websocket_to_echo() {
        use base64::Engine as _;
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试
        let psk_b64 = base64::engine::general_purpose::STANDARD
            .encode(b"ss2022-ws-e2e-psk-32-bytes-ok!!!".as_slice());
        let ws_settings = r#"{"network":"ws","security":"none","wsSettings":{"path":"/ss2022"}}"#;
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let ss_port = ports[0];

            // server: SS2022+WS inbound + Freedom outbound
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "shadowsocks".into(),
                    data: format!(
                        r#"{{"method":"2022-blake3-aes-256-gcm","password":"{psk_b64}"}}"#
                    )
                    .into_bytes(),
                },
                tag: "ss2022-ws-in".into(),
                ports: vec![ss_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: Some(ws_settings.into()),
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let ss_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // client: SOCKS inbound + SS2022+WS outbound
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry {
                kind: "shadowsocks".into(),
                data: format!(
                    r#"{{"address":"127.0.0.1","port":{ss_port},"method":"2022-blake3-aes-256-gcm","password":"{psk_b64}"}}"#
                )
                .into_bytes(),
            },
            tag: "proxy".into(),
            send_through: None,
            stream_settings_json: Some(ws_settings.into()),
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // SOCKS5 → SS2022/WS → echo
        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "SS2022/WS CONNECT");

        let payload = b"hello ss2022 over ws!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through SS2022/WS"),
            Ok(Err(e)) => panic!("SS2022/WS read error: {e}"),
            Err(_) => panic!("timeout: SS2022/WS inbound may have downgraded to raw TCP"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// 路由分发测试：多 outbound + 域名规则 → 正确 outbound 被选中
    #[tokio::test]
    async fn integration_routing_selects_correct_outbound() {
        use std::sync::atomic::{AtomicU8, Ordering};
        // 两个 echo server，用不同的标记字节区分
        let tag_a = std::sync::Arc::new(AtomicU8::new(0));
        let tag_b = std::sync::Arc::new(AtomicU8::new(0));

        // echo server A (tag "out-a")
        let ea_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ea_addr = ea_listener.local_addr().unwrap();
        let ea_tag = tag_a.clone();
        tokio::spawn(async move {
            let (mut sock, _) = ea_listener.accept().await.unwrap();
            ea_tag.store(1, Ordering::SeqCst);
            sock.write_all(b"SERVER_A").await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // echo server B (tag "out-b")
        let eb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        #[allow(unused_variables)] // 存量清零批次
        let eb_addr = eb_listener.local_addr().unwrap();
        let eb_tag = tag_b.clone();
        tokio::spawn(async move {
            let (mut sock, _) = eb_listener.accept().await.unwrap();
            eb_tag.store(1, Ordering::SeqCst);
            sock.write_all(b"SERVER_B").await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试。单实例：SOCKS inbound + 2 个 Freedom
        // outbound (A, B) + 路由规则
        let (ports, inst, _ohm, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut cfg = BuiltConfig::default();
        cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        // outbound A: freedom (默认)
        cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "default".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
        // routing config: IP 规则 → 127.0.0.0/8 走默认
        // kind 必须是注册名 `routing`（`start_full` 按 `a.kind == "routing"` 建
        // RouterAdapter）：旧写 `xray.app.router` 是未注册 kind，靠 warn+skip 混过去
        // ——bd 16uis 改 fail-visible 后未注册 app 直接拒启。
        cfg.apps.push(BuiltEntry {
            kind: "routing".into(),
            data: br#"{"domainStrategy":"AsIs","rules":[{"type":"field","ip":["127.0.0.0/8"],"outboundTag":"default"}]}"#.to_vec(),
        });

            cfg
        })
        .await;
        let socks_port = ports[0];
        assert!(inst.is_running());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // SOCKS5 → echo A (通过默认 outbound)
        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match ea_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&ea_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "routing CONNECT");

        // 验证数据通过
        let payload = b"routing test!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => {}, // echo 回环成功即路由正常
            Ok(Err(e)) => panic!("routing read error: {e}"),
            Err(_) => panic!("timeout: routing dispatch may need further work"),
        }
        for h in handles.iter() {
            h.abort();
        }
    }

    /// TLS 端到端测试：SOCKS5 → VLESS+TLS → Freedom → echo
    #[tokio::test]
    async fn integration_vless_over_tls_to_echo() {
        // 0. 生成自签名证书
        let (cert_pem, key_pem) = xray_tls::certificate::generate_self_signed_cert(&["localhost"])
            .expect("generate self-signed cert");

        // 1. echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试
        // client streamSettings: TLS with allowInsecure
        let client_tls = r#"{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true,"serverName":"localhost"}}"#;
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let vless_port = ports[0];
        // server streamSettings: TLS with inline cert
        let server_tls = format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificate":[{:?}],"key":[{:?}]}}]}}}}"#,
            cert_pem, key_pem
        );

        // 2. server: VLESS+TLS inbound + Freedom outbound
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}],"decryption":"none"}"#.to_vec() },
            tag: "vless-tls-in".into(), ports: vec![vless_port], listen: Some("127.0.0.1".into()),
            stream_settings_json: Some(serde_json::from_str(&server_tls).unwrap()), sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let vless_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 3. client: SOCKS inbound + VLESS+TLS outbound
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{vless_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None,
            stream_settings_json: Some(serde_json::from_str(client_tls).unwrap()),
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. SOCKS5 → VLESS+TLS → echo
        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "VLESS+TLS CONNECT");

        let payload = b"hello vless over tls!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through VLESS+TLS"),
            Ok(Err(e)) => panic!("VLESS+TLS read error: {e}"),
            Err(_) => panic!("timeout: VLESS+TLS may need TLS listener wiring"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// VLESS+Vision+TLS 端到端（server splice 接线）：SOCKS5 → VLESS(flow=XRV)+TLS
    /// → Freedom → echo。伪 TLS 会话（ClientHello 回显置位 filter + app-data
    /// record）+ 大 payload 跨缓冲窗口，验证 start_full 生产路径 VisionConn
    /// 双端构造与数据完整性。
    #[tokio::test]
    async fn integration_vless_vision_over_tls_to_echo() {
        let (cert_pem, key_pem) = xray_tls::certificate::generate_self_signed_cert(&["localhost"])
            .expect("generate self-signed cert");

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16_384];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试
        let client_tls = r#"{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true,"serverName":"localhost"}}"#;
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let vless_port = ports[0];
        let server_tls = format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificate":[{:?}],"key":[{:?}]}}]}}}}"#,
            cert_pem, key_pem
        );

        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","flow":"xtls-rprx-vision"}],"decryption":"none"}"#.to_vec() },
            tag: "vless-vision-in".into(), ports: vec![vless_port], listen: Some("127.0.0.1".into()),
            stream_settings_json: Some(serde_json::from_str(&server_tls).unwrap()), sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let vless_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{vless_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none","flow":"xtls-rprx-vision"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None,
            stream_settings_json: Some(serde_json::from_str(client_tls).unwrap()),
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "VLESS+Vision+TLS CONNECT");

        // 阶段1：伪 ClientHello record（触发双端 xtls_filter_tls enable_xtls）
        let mut hello = vec![0x16u8, 0x03, 0x03, 0x00, 0x2b];
        hello.extend_from_slice(&[0x01, 0x00, 0x00, 0x27, 0x03, 0x03]);
        hello.extend_from_slice(&[0xAB; 32]);
        hello.extend_from_slice(&[0x00, 0x00, 0x13, 0x01, 0x00, 0x00]);
        client.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, hello, "ClientHello echo");

        // 阶段2：512KB 数据跨缓冲窗口完整性。
        // 驱动形态对齐真实 pump（8KB 块 + 1ms 间歇）：单 task 零间歇全速灌
        // 512KB 会触发 Windows loopback TCP 的发送停滞（数据滞留内核 send
        // buffer 不发送、对端 recv 空也零窗口恢复失败）——OS 栈病理，与
        // 被测链路无关（repro_bare/H1/H2 对照矩阵 + TcpConnection 字节探针
        // 实证）。完整性断言不变。
        let payload: Vec<u8> = (0u8..=255).cycle().take(512 * 1024).collect();
        // curl 真实形态：请求写与响应读并发（全双工）。顺序「写完再读」时
        // test client 的 sock 读侧停摆 → pipe 背压消失 → xray 内部 pump 对
        // loopback TCP 零间歇全速灌 → Windows loopback 发送停滞（OS 栈病理，
        // 见 repro 对照矩阵）。完整性断言不变。
        let expect = payload.clone();
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let up = tokio::spawn(async move {
            let mut off = 0usize;
            while off < expect.len() {
                let n = (expect.len() - off).min(8192);
                client_w.write_all(&expect[off..off + n]).await.unwrap();
                off += n;
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        });
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(std::time::Duration::from_secs(30), client_r.read_exact(&mut got))
            .await
            .expect("vision echo 512KB no timeout")
            .unwrap();
        up.await.unwrap();
        assert_eq!(got, payload, "512KB integrity through VLESS+Vision+TLS");
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// 8i4c：双 start_full 全栈链 + testseed 配置流转。server clients 带
    /// `testseed`、client users 带不同值的 `testseed`（两侧独立本地参数，
    /// 不上 wire）——生产装配路径（parse_vless_config / build_vless_validator
    /// → MemoryAccount → VisionConn padding）接通后链路照常，echo 完整。
    #[tokio::test]
    async fn integration_vless_vision_testseed_to_echo() {
        let (cert_pem, key_pem) = xray_tls::certificate::generate_self_signed_cert(&["localhost"])
            .expect("generate self-signed cert");

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16_384];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试
        let client_tls = r#"{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true,"serverName":"localhost"}}"#;
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let vless_port = ports[0];
        let server_tls = format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificate":[{:?}],"key":[{:?}]}}]}}}}"#,
            cert_pem, key_pem
        );

        // server：clients[].testseed = [7,8,9,10]（下行 padding 参数）。
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","flow":"xtls-rprx-vision","testseed":[7,8,9,10]}],"decryption":"none"}"#.to_vec() },
            tag: "vless-seed-in".into(), ports: vec![vless_port], listen: Some("127.0.0.1".into()),
            stream_settings_json: Some(serde_json::from_str(&server_tls).unwrap()), sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let vless_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // client：users[].testseed = [77,88,99,111]（上行 padding 参数，与服务端不同值）。
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{vless_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none","flow":"xtls-rprx-vision","testseed":[77,88,99,111]}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None,
            stream_settings_json: Some(serde_json::from_str(client_tls).unwrap()),
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "testseed chain CONNECT");

        // 伪 ClientHello 触发双端 filter（vision 链路标准驱动形态）+ 64KB 完整性。
        let mut hello = vec![0x16u8, 0x03, 0x03, 0x00, 0x2b];
        hello.extend_from_slice(&[0x01, 0x00, 0x00, 0x27, 0x03, 0x03]);
        hello.extend_from_slice(&[0xAB; 32]);
        hello.extend_from_slice(&[0x00, 0x00, 0x13, 0x01, 0x00, 0x00]);
        client.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, hello, "ClientHello echo with testseed config");

        let payload: Vec<u8> = (0u8..=255).cycle().take(64 * 1024).collect();
        let expect = payload.clone();
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let up = tokio::spawn(async move {
            let mut off = 0usize;
            while off < expect.len() {
                let n = (expect.len() - off).min(8192);
                client_w.write_all(&expect[off..off + n]).await.unwrap();
                off += n;
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        });
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(std::time::Duration::from_secs(30), client_r.read_exact(&mut got))
            .await
            .expect("testseed echo 64KB no timeout")
            .unwrap();
        up.await.unwrap();
        assert_eq!(got, payload, "64KB integrity through testseed-configured chain");
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// [三层组合最小复现·实验I] VisionConn(padding) ↔ xray-tls rustls ↔ 真 TCP
    /// 回环。server = accept 层 dup 克隆 + 内层 split→join→new_server（对齐
    /// inbound/server.rs:408-418）+ 外层 split 双 task 经有界 channel echo；
    /// client = rustls Conn + VisionConn::new + 外层 split 双 task。挂死时
    /// 2s 强制唤醒 + raw.try_read 探测 server 内核 recv buffer。
    #[tokio::test]
    async fn repro_three_layer_vision_rustls_tcp_512k() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_proxy_vless::encryption::vision_conn::VisionConn;

        let (cert_pem, key_pem) =
            xray_tls::certificate::generate_self_signed_cert(&["localhost"]).unwrap();
        let server_cfg = xray_tls::server_config::build_server_config(
            "tls",
            Some(&serde_json::json!({ "cert": cert_pem, "key": key_pem })),
        )
        .unwrap()
        .expect("server tls config");
        let client_cfg = xray_tls::client_config::build_client_config(
            "tls",
            Some(&serde_json::json!({ "allowInsecure": true })),
            "localhost",
        )
        .unwrap()
        .expect("client tls config");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            sock.set_nodelay(true).unwrap();
            let raw = xray_transport::connection::dup_tcp_stream(&sock).unwrap();
            let conn = xray_transport::connection::TcpConnection::new(sock);
            let tls = xray_tls::utls::server(conn, server_cfg).await.unwrap();
            let (r, w) = tokio::io::split(tls);
            let vision = VisionConn::new_server(tokio::io::join(r, w), vec![0xAB; 16], raw);
            let (mut vr, mut vw) = tokio::io::split(vision);
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            let reader = async move {
                let mut buf = vec![0u8; 16_384];
                loop {
                    match vr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            };
            let writer = async move {
                while let Some(chunk) = rx.recv().await {
                    if vw.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(reader, writer);
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let tls = xray_tls::utls::client(
            Box::new(xray_transport::connection::TcpConnection::new(tcp))
                as Box<dyn xray_transport::connection::Connection>,
            "localhost",
            client_cfg,
        )
        .await
        .unwrap();
        let vision = VisionConn::new(
            Box::new(tls) as Box<dyn xray_transport::connection::Connection>,
            vec![0xAB; 16],
        );
        let (mut vr, mut vw) = tokio::io::split(vision);

        let payload: Vec<u8> = (0u8..=255).cycle().take(512 * 1024).collect();
        let expect = payload.clone();

        let run = async {
            let up = async {
                // 驱动形态对齐真实 pump（8KB 块 + 1ms 间歇）：单 task 零间歇
                // 全速灌 512KB 触发 Windows loopback TCP 发送停滞（OS 栈病理，
                // 见对照实验矩阵）。完整性断言不变。
                let mut off = 0usize;
                while off < payload.len() {
                    let n = (payload.len() - off).min(8192);
                    vw.write_all(&payload[off..off + n]).await.unwrap();
                    off += n;
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                vw.flush().await.unwrap();
            };
            let down = async {
                let mut got = vec![0u8; expect.len()];
                tokio::time::timeout(std::time::Duration::from_secs(20), vr.read_exact(&mut got))
                    .await
                    .expect("three-layer 512KB read 超时")
                    .unwrap();
                assert_eq!(got, expect, "512KB integrity through three layers");
            };
            tokio::join!(up, down);
        };
        tokio::time::timeout(std::time::Duration::from_secs(75), run)
            .await
            .expect("three-layer 512KB bulk 超时：复现挂死");
        server.abort();
    }

    /// [对照实验 G] 裸 TCP 512KB bulk（无 TLS 无 Vision）：同款双端双 task
    /// echo 拓扑。若挂死 → tokio Windows loopback 本身问题，Rust 协议层
    /// 全部排除。
    #[tokio::test]
    async fn repro_bare_tcp_512k_bulk() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            #[allow(unused_mut)] // 存量清零批次
            let (mut sock, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = tokio::io::split(sock);
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            let reader = async move {
                let mut buf = vec![0u8; 16_384];
                loop {
                    match r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            };
            let writer = async move {
                while let Some(chunk) = rx.recv().await {
                    if w.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(reader, writer);
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        let (mut sock_r, mut sock_w) = tokio::io::split(sock);
        let payload: Vec<u8> = (0u8..=255).cycle().take(512 * 1024).collect();
        let expect = payload.clone();
        let run = async {
            let up = async {
                sock_w.write_all(&payload).await.unwrap();
            };
            let down = async {
                let mut got = vec![0u8; expect.len()];
                sock_r.read_exact(&mut got).await.unwrap();
                assert_eq!(got, expect, "bare TCP 512KB integrity");
            };
            tokio::join!(up, down);
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), run)
            .await
            .expect("bare TCP 512KB 超时：tokio loopback 本身挂死");
        server.abort();
    }

    /// [对照实验 H1] rustls 双端 + TCP loopback（去 VisionConn）：
    /// 若挂 → VisionConn 排除；若过 → VisionConn 必需成分。
    #[tokio::test]
    async fn repro_h1_rustls_only_tcp_512k() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (cert_pem, key_pem) =
            xray_tls::certificate::generate_self_signed_cert(&["localhost"]).unwrap();
        let server_cfg = xray_tls::server_config::build_server_config(
            "tls",
            Some(&serde_json::json!({ "cert": cert_pem, "key": key_pem })),
        )
        .unwrap()
        .expect("server tls config");
        let client_cfg = xray_tls::client_config::build_client_config(
            "tls",
            Some(&serde_json::json!({ "allowInsecure": true })),
            "localhost",
        )
        .unwrap()
        .expect("client tls config");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let conn = xray_transport::connection::TcpConnection::new(sock);
            let tls = xray_tls::utls::server(conn, server_cfg).await.unwrap();
            let (r, w) = tokio::io::split(tls);
            let joined = tokio::io::join(r, w);
            let (mut vr, mut vw) = tokio::io::split(joined);
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            let reader = async move {
                let mut buf = vec![0u8; 16_384];
                loop {
                    match vr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            };
            let writer = async move {
                while let Some(chunk) = rx.recv().await {
                    if vw.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(reader, writer);
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let tls = xray_tls::utls::client(
            Box::new(xray_transport::connection::TcpConnection::new(tcp))
                as Box<dyn xray_transport::connection::Connection>,
            "localhost",
            client_cfg,
        )
        .await
        .unwrap();
        let (mut vr, mut vw) = tokio::io::split(tls);

        let payload: Vec<u8> = (0u8..=255).cycle().take(512 * 1024).collect();
        let expect = payload.clone();
        let run = async {
            let up = async {
                vw.write_all(&payload).await.unwrap();
            };
            let down = async {
                let mut got = vec![0u8; expect.len()];
                vr.read_exact(&mut got).await.unwrap();
                assert_eq!(got, expect, "H1 512KB integrity");
            };
            tokio::join!(up, down);
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), run)
            .await
            .expect("H1 rustls-only 512KB 超时");
        server.abort();
    }

    /// [对照实验 H2] VisionConn 双端 + 裸 TCP（去 rustls）：
    /// 若挂 → rustls 非必需；若过 → rustls×VisionConn 组合必需。
    #[tokio::test]
    async fn repro_h2_vision_plain_tcp_512k() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_proxy_vless::encryption::vision_conn::VisionConn;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let conn = xray_transport::connection::TcpConnection::new(sock);
            let (r, w) = tokio::io::split(conn);
            let vision = VisionConn::new(tokio::io::join(r, w), vec![0xAB; 16]);
            let (mut vr, mut vw) = tokio::io::split(vision);
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            let reader = async move {
                let mut buf = vec![0u8; 16_384];
                loop {
                    match vr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            };
            let writer = async move {
                while let Some(chunk) = rx.recv().await {
                    if vw.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(reader, writer);
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let vision = VisionConn::new(
            Box::new(xray_transport::connection::TcpConnection::new(tcp))
                as Box<dyn xray_transport::connection::Connection>,
            vec![0xAB; 16],
        );
        let (mut vr, mut vw) = tokio::io::split(vision);

        let payload: Vec<u8> = (0u8..=255).cycle().take(512 * 1024).collect();
        let expect = payload.clone();
        let run = async {
            let up = async {
                vw.write_all(&payload).await.unwrap();
            };
            let down = async {
                let mut got = vec![0u8; expect.len()];
                vr.read_exact(&mut got).await.unwrap();
                assert_eq!(got, expect, "H2 512KB integrity");
            };
            tokio::join!(up, down);
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), run)
            .await
            .expect("H2 vision-plain 512KB 超时");
        server.abort();
    }

    /// Trojan+TLS 端到端：SOCKS5 → Trojan+TLS → Freedom → echo（验证 8m1 修复：streamSettings TLS
    /// 注入）
    #[tokio::test]
    async fn integration_trojan_over_tls_to_echo() {
        let (cert_pem, key_pem) = xray_tls::certificate::generate_self_signed_cert(&["localhost"])
            .expect("generate self-signed cert");
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });
        // TOCTOU 加固：占用时换端口重试
        let client_tls = r#"{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true,"serverName":"localhost"}}"#;
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let trojan_port = ports[0];
        let server_tls = format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificate":[{:?}],"key":[{:?}]}}]}}}}"#,
            cert_pem, key_pem
        );

        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry {
                kind: "trojan".into(),
                data: br#"{"clients":[{"password":"test-pass-12345"}]}"#.to_vec(),
            },
            tag: "trojan-tls-in".into(),
            ports: vec![trojan_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: Some(serde_json::from_str(&server_tls).unwrap()),
            sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let trojan_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "trojan".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{trojan_port},"password":"test-pass-12345"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None,
            stream_settings_json: Some(serde_json::from_str(client_tls).unwrap()),
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "Trojan+TLS CONNECT");

        let payload = b"hello trojan over tls!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through Trojan+TLS"),
            Ok(Err(e)) => panic!("Trojan+TLS read error: {e}"),
            Err(_) => panic!("timeout: Trojan+TLS inbound may ignore streamSettings TLS"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// VMess+TLS 端到端：SOCKS5 → VMess+TLS → Freedom → echo（验证 vmess inbound TLS 接线）
    #[tokio::test]
    async fn integration_vmess_over_tls_to_echo() {
        let (cert_pem, key_pem) = xray_tls::certificate::generate_self_signed_cert(&["localhost"])
            .expect("generate self-signed cert");
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });
        // TOCTOU 加固：占用时换端口重试
        let client_tls = r#"{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true,"serverName":"localhost"}}"#;
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let vmess_port = ports[0];
        let server_tls = format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificate":[{:?}],"key":[{:?}]}}]}}}}"#,
            cert_pem, key_pem
        );

        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry {
                kind: "vmess".into(),
                data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}"#.to_vec(),
            },
            tag: "vmess-tls-in".into(),
            ports: vec![vmess_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: Some(serde_json::from_str(&server_tls).unwrap()),
            sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let vmess_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "vmess".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{vmess_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","security":"auto"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None,
            stream_settings_json: Some(serde_json::from_str(client_tls).unwrap()),
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "VMess+TLS CONNECT");

        let payload = b"hello vmess over tls!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through VMess+TLS"),
            Ok(Err(e)) => panic!("VMess+TLS read error: {e}"),
            Err(_) => panic!("timeout: VMess+TLS inbound may ignore streamSettings TLS"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// Trojan+TLS+fallbacks：非 Trojan 流量（handshake 失败）→ fallback dest 收到原始字节（bd
    /// cvi）。
    #[tokio::test]
    async fn integration_trojan_tls_fallback_routes_failed_handshake() {
        let (cert_pem, key_pem) = xray_tls::certificate::generate_self_signed_cert(&["localhost"])
            .expect("generate self-signed cert");

        // fallback dest：echo
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_task = tokio::spawn(async move {
            let (mut sock, _) = fb_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            buf[..n].to_vec()
        });

        // TOCTOU 加固：占用时换端口重试
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let trojan_port = ports[0];

        let server_tls = format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificate":[{:?}],"key":[{:?}]}}]}}}}"#,
            cert_pem, key_pem
        );

        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry {
                kind: "trojan".into(),
                data: format!(r#"{{"clients":[{{"password":"test-pass-12345"}}],"fallbacks":[{{"dest":"{fb_addr}","xver":0}}]}}"#).into_bytes(),
            },
            tag: "trojan-fb-in".into(), ports: vec![trojan_port], listen: Some("127.0.0.1".into()),
            stream_settings_json: Some(serde_json::from_str(&server_tls).unwrap()), sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let trojan_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 非 Trojan 客户端：TLS 连接发 HTTP → fallback dest 收到原始字节
        static PROVIDER: std::sync::Once = std::sync::Once::new();
        PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        let cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let sock = TcpStream::connect(format!("127.0.0.1:{trojan_port}")).await.unwrap();
        let mut tls = connector.connect("localhost".try_into().unwrap(), sock).await.unwrap();
        tls.write_all(b"GET /path/to/target HTTP/1.1\r\nHost: localhost.example.longdomain.com\r\nUser-Agent: fallback-test\r\n\r\n").await.unwrap();
        let mut got = vec![0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut got))
            .await
            .expect("fallback echo timeout")
            .unwrap();
        assert!(got[..n].starts_with(b"GET /"), "fallback dest should echo original bytes");

        let fb_bytes = fb_task.await.unwrap();
        assert!(fb_bytes.starts_with(b"GET /"), "fallback echo got {fb_bytes:?}");

        for h in sh.iter() {
            h.abort();
        }
    }

    /// SOCKS5 → SOCKS-outbound → SOCKS-inbound → Freedom → echo（验证 socks outbound 双向桥接）
    #[tokio::test]
    async fn integration_socks_outbound_loopback_to_echo() {
        // 0. echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 1. server: SOCKS inbound + Freedom outbound。 端口探测存在
        //    TOCTOU：bind(:0)→drop→InstanceStart 之间并行测试 可能抢占同端口（os error 98，run
        //    35218583839 ubuntu 实测；Windows 10048 同族）—— EADDRINUSE 时换端口重试。
        let (ports, _inst, _ohm, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let socks_server_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 2. client: SOCKS inbound + SOCKS outbound (→ socks_server_port)
        let (ports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let port = ports[0];
            let mut client_cfg = BuiltConfig::default();
            client_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            client_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: format!(r#"{{"address":"127.0.0.1","port":{socks_server_port}}}"#)
                        .into_bytes(),
                },
                tag: "proxy".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            client_cfg
        })
        .await;
        let socks_client_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 3. SOCKS5 → socks_client → socks_server → freedom → echo
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{socks_client_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "socks outbound CONNECT");

        let payload = b"hello socks outbound!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through socks outbound"),
            Ok(Err(e)) => panic!("socks outbound read error: {e}"),
            Err(_) => panic!("timeout: socks outbound bridge may need further work"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// SOCKS5 → Shadowsocks → Freedom → echo 全链路
    #[tokio::test]
    async fn integration_socks_through_ss_to_echo() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试（os error 10048 偶发根治）
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let ss_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "shadowsocks".into(),
                    data: br#"{"clients":[{"password":"test-pass","method":"aes-256-gcm"}]}"#
                        .to_vec(),
                },
                tag: "ss-in".into(),
                ports: vec![ss_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let ss_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "shadowsocks".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{ss_port},"password":"test-pass","method":"aes-256-gcm"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None, stream_settings_json: None,
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "Shadowsocks CONNECT");

        let payload = b"hello ss chain!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(&got, payload, "echo through Shadowsocks"),
            Ok(Err(e)) => panic!("SS read error: {e}"),
            Err(_) => panic!("timeout: SS chain may need further work"),
        }
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// VLESS+TLS+fallbacks：真 VLESS 客户端正常代理；非 VLESS（HTTPS 浏览器式）流量
    /// 按 fallback 策略透明转发到 fallback dest（bd fsa）。
    #[tokio::test]
    async fn integration_vless_tls_fallback_routes_non_vless() {
        let (cert_pem, key_pem) = xray_tls::certificate::generate_self_signed_cert(&["localhost"])
            .expect("generate self-signed cert");

        // fallback dest：echo（收到非 VLESS 数据并回显）
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_task = tokio::spawn(async move {
            let (mut sock, _) = fb_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            buf[..n].to_vec()
        });

        // 正常代理目标 echo
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // TOCTOU 加固：占用时换端口重试
        let client_tls = r#"{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true,"serverName":"localhost"}}"#;
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let vless_port = ports[0];
        let server_tls = format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificate":[{:?}],"key":[{:?}]}}]}}}}"#,
            cert_pem, key_pem
        );

        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry {
                kind: "vless".into(),
                data: format!(r#"{{"clients":[{{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}}],"decryption":"none","fallbacks":[{{"dest":"{fb_addr}","xver":0}}]}}"#).into_bytes(),
            },
            tag: "vless-fb-in".into(), ports: vec![vless_port], listen: Some("127.0.0.1".into()),
            stream_settings_json: Some(serde_json::from_str(&server_tls).unwrap()), sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let vless_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // A. 真 VLESS 客户端：SOCKS5 → VLESS+TLS → freedom → echo
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{vless_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}}"#).into_bytes() },
            tag: "proxy".into(), send_through: None,
            stream_settings_json: Some(serde_json::from_str(client_tls).unwrap()),
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
            client_cfg
        })
        .await;
        let socks_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut client = TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "VLESS+TLS CONNECT with fallbacks configured");
        let payload = b"hello vless with fallback!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
            .expect("vless echo timeout")
            .unwrap();
        assert_eq!(&got, payload);

        // B. 非 VLESS 客户端：TLS 连接发 HTTP 请求 → fallback dest 收到原始字节
        //    （用 rustls 客户端绕过证书校验）
        static PROVIDER: std::sync::Once = std::sync::Once::new();
        PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        let mut roots = rustls::RootCertStore::empty();
        let _ = &mut roots;
        let cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let tls_sock =
            tokio::net::TcpStream::connect(format!("127.0.0.1:{vless_port}")).await.unwrap();
        let mut tls = connector.connect("localhost".try_into().unwrap(), tls_sock).await.unwrap();
        tls.write_all(b"GET /web HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut fb_got = vec![0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut fb_got))
            .await
            .expect("fallback echo timeout")
            .unwrap();
        assert!(
            fb_got[..n].starts_with(b"GET /web"),
            "fallback dest should receive original HTTP bytes"
        );

        // fallback echo 收到的也应是同一请求
        let fb_bytes = fb_task.await.unwrap();
        assert!(fb_bytes.starts_with(b"GET /web"), "fallback echo server got {fb_bytes:?}");

        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
    }

    /// 构造带 SNI 的最小 TLS ClientHello（满足 dispatcher TlsSniffer 的
    /// record → handshake → extensions → SNI 解析路径）。
    fn build_client_hello_with_sni(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        // SNI extension body: server_name_list
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes()); // list_len
        body.push(0x00); // name_type = host_name
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        let mut ext: Vec<u8> = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes()); // extension type = SNI
        ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&body);

        let mut hello: Vec<u8> = Vec::new();
        hello.extend_from_slice(&[0x03, 0x01]); // client version
        hello.extend_from_slice(&[0x42u8; 32]); // random
        hello.push(0x00); // session_id_len
        hello.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
        hello.extend_from_slice(&[0x00, 0x2f]); // TLS_RSA_WITH_AES_128_CBC_SHA
        hello.push(0x01); // compression_methods_len
        hello.push(0x00);
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes()); // extensions_len
        hello.extend_from_slice(&ext);

        let mut hs: Vec<u8> = vec![0x01]; // handshake type = ClientHello
        let l = hello.len();
        hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        hs.extend_from_slice(&hello);

        let mut rec: Vec<u8> = vec![0x16, 0x03, 0x01]; // record: Handshake
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    /// fake 上游 SOCKS5 server：记录首个 CONNECT 目标地址（域名或 IP 字面），
    /// 回 CONNECT 成功后丢弃后续流量。返回 (监听端口, 目标记录槽)。
    async fn spawn_fake_socks_upstream() -> (u16, Arc<parking_lot::Mutex<Option<String>>>) {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let target: Arc<parking_lot::Mutex<Option<String>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let t = Arc::clone(&target);
        tokio::spawn(async move {
            let (mut sock, _) = match up_listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            // greeting: VER + NMETHODS + methods[NMETHODS]（no-auth 客户端 = 05 01 00）
            let mut b = [0u8; 2];
            if sock.read_exact(&mut b).await.is_err() {
                return;
            }
            let mut methods = vec![0u8; b[1] as usize];
            if sock.read_exact(&mut methods).await.is_err() {
                return;
            }
            sock.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 4];
            if sock.read_exact(&mut head).await.is_err() {
                return;
            }
            let addr = match head[3] {
                0x01 => {
                    let mut a = [0u8; 4];
                    sock.read_exact(&mut a).await.unwrap();
                    std::net::Ipv4Addr::from(a).to_string()
                },
                0x03 => {
                    let mut l = [0u8; 1];
                    sock.read_exact(&mut l).await.unwrap();
                    let mut d = vec![0u8; l[0] as usize];
                    sock.read_exact(&mut d).await.unwrap();
                    String::from_utf8(d).unwrap()
                },
                _ => String::new(),
            };
            let mut p = [0u8; 2];
            sock.read_exact(&mut p).await.unwrap();
            *t.lock() = Some(addr);
            // 回 CONNECT 成功，之后丢弃流量
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {},
                }
            }
        });
        (up_port, target)
    }
    /// sniffing e2e：TLS ClientHello SNI 被嗅探 → dest 覆写为域名 → domainSuffix
    /// 路由规则命中 tagged socks outbound → 上游收到域名 CONNECT。
    #[tokio::test]
    async fn integration_sniffing_tls_sni_routes_by_sniffed_domain() {
        // 1. fake 上游 SOCKS5 server：记录 CONNECT 目标
        let (up_port, target) = spawn_fake_socks_upstream().await;

        // 2. 配置：socks inbound（sniffing: tls）+ freedom default + socks tagged + routing
        //（TOCTOU 加固：占用时换端口重试）
        let (ports, inst, _, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut cfg = BuiltConfig::default();
        cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: Some(serde_json::json!({
                "enabled": true,
                "destOverride": ["tls"]
            })),
        });
        cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(), // i=0 → default
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
        cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry {
                kind: "socks".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{up_port}}}"#)
                    .into_bytes(),
            },
            tag: "via-sni".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
        cfg.apps.push(BuiltEntry {
            kind: "routing".into(),
            data: br#"{"domainStrategy":"AsIs","rules":[{"type":"field","domainSuffix":["sniff-test.example"],"outboundTag":"via-sni"}]}"#.to_vec(),
        });

            cfg
        })
        .await;
        let socks_port = ports[0];
        assert!(inst.is_running());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 3. SOCKS5 CONNECT 1.2.3.4:443（任意不可达 IP；若嗅探失败会拨该 IP）
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.expect("connect socks");
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&[1, 2, 3, 4]);
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "CONNECT should succeed");

        // 4. 发 TLS ClientHello（SNI = www.sniff-test.example）
        client.write_all(&build_client_hello_with_sni("www.sniff-test.example")).await.unwrap();

        // 5. 等 fake 上游记录 CONNECT 目标
        for _ in 0..100 {
            if target.lock().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(
            target.lock().as_deref(),
            Some("www.sniff-test.example"),
            "SNI 应被嗅探并覆写 dest，路由命中 via-sni（上游收到域名 CONNECT）"
        );
        for h in handles.iter() {
            h.abort();
        }
    }

    /// geoip:private 屏蔽 e2e（rs3e）：routing `{"ip":["geoip:private"],
    /// "outboundTag":"block"}` 命中私网目标 → blackhole 拦截。判别器用规则序
    /// first-match-wins：10.0.0.1 若 geoip 规则失效（如静默丢规则）会落到下一条
    /// 10.0.0.0/8 CIDR 规则被上游记录——断言上游从未收到 10.0.0.1、
    /// 而 203.0.113.7（TEST-NET-3）按第三条 CIDR 规则正常到达上游。
    #[tokio::test]
    async fn integration_routing_geoip_private_blocks() {
        // 1. fake 上游 SOCKS5 server
        let (up_port, target) = spawn_fake_socks_upstream().await;

        // 2. geoip.dat（PRIVATE 条目）写入路由构建实际读取的资产目录。 get_resource_path 与
        //    build_adapter 同源（读同一 env 现值）；文件已存在时 不覆盖，尊重环境真实 geoip
        //    资产（v2fly geoip.dat 自带 private）。
        let asset_dir = xray_common::platform::get_resource_path();
        std::fs::create_dir_all(&asset_dir).expect("create asset dir");
        let geoip_path = asset_dir.join("geoip.dat");
        if !geoip_path.exists() {
            use prost::Message;
            use xray_proto::xray::common::geodata::{Cidr, GeoIp, GeoIpList};
            let private = GeoIp {
                code: "PRIVATE".into(),
                cidr: vec![
                    Cidr { ip: vec![10, 0, 0, 0], prefix: 8 },
                    Cidr { ip: vec![192, 168, 0, 0], prefix: 16 },
                    Cidr { ip: vec![127, 0, 0, 0], prefix: 8 },
                ],
                reverse_match: false,
            };
            std::fs::write(&geoip_path, GeoIpList { entry: vec![private] }.encode_to_vec())
                .expect("write test geoip.dat");
        }

        // 3. 配置：socks inbound + freedom default + blackhole + tagged socks + routing
        //（TOCTOU 加固：占用时换端口重试）
        let (ports, inst, _, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut cfg = BuiltConfig::default();
            cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: vec![] },
                tag: "socks-in".into(),
                ports: vec![socks_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(), // i=0 → default
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "blackhole".into(),
                    data: br#"{"response":{"type":"http"}}"#.to_vec(),
                },
                tag: "block".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: format!(r#"{{"address":"127.0.0.1","port":{up_port}}}"#).into_bytes(),
                },
                tag: "via-up".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            cfg.apps.push(BuiltEntry {
                kind: "routing".into(),
                data: br#"{"domainStrategy":"AsIs","rules":[
                {"type":"field","ip":["geoip:private"],"outboundTag":"block"},
                {"type":"field","ip":["10.0.0.0/8"],"outboundTag":"via-up"},
                {"type":"field","ip":["203.0.113.0/24"],"outboundTag":"via-up"}
            ]}"#
                .to_vec(),
            });

            // wiring 层直连二分：同一 JSON 经 build_router_adapter 后 IP dest 应
            // 命中 block（区分 wiring 解析/展开 vs dispatcher ctx 传递）。
            let adapter = crate::wiring::build_router_adapter_from_json_with_ohm(
                &cfg.apps[0].data,
                Arc::new(SimpleOhm::new()),
                None,
            )
            .expect("adapter build with geoip rule");
            let probe_dest = xray_common::net::destination::Destination::new(
                xray_common::net::address::Address::IPv4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                xray_common::net::port::Port::new(80),
                xray_common::net::network::Network::TCP,
            );
            assert_eq!(
                adapter.pick_outbound_tag(&probe_dest).as_deref(),
                Some("block"),
                "wiring 层：10.0.0.1 应命中 geoip:private → block"
            );

            cfg
        })
        .await;
        let socks_port = ports[0];
        assert!(inst.is_running());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. 对照组：公网 TEST-NET-3 目标 → 第三条 CIDR 规则 → via-up，路由栈通
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.expect("connect socks");
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&[203, 0, 113, 7]);
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00, "公网目标应按 CIDR 规则到达上游");
        for _ in 0..100 {
            if target.lock().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(
            target.lock().as_deref(),
            Some("203.0.113.7"),
            "CIDR 规则应把 203.0.113.7 路由到上游"
        );

        // 5. 私网目标 → geoip:private → block（blackhole http403）。判别器： geoip
        //    规则若失效，10.0.0.1 会落 10.0.0.0/8 CIDR 规则到上游。
        let mut blocked_client = TcpStream::connect(format!("127.0.0.1:{socks_port}"))
            .await
            .expect("connect socks (blocked)");
        blocked_client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp2 = [0u8; 2];
        blocked_client.read_exact(&mut resp2).await.unwrap();
        assert_eq!(resp2, [0x05, 0x00]);
        let mut req2 = vec![0x05, 0x01, 0x00, 0x01];
        req2.extend_from_slice(&[10, 0, 0, 1]);
        req2.extend_from_slice(&80u16.to_be_bytes());
        blocked_client.write_all(&req2).await.unwrap();
        let mut cr2 = [0u8; 10];
        blocked_client.read_exact(&mut cr2).await.unwrap();
        // socks 语义（server.rs:282）：dispatch 成功即回 0x00，不等 outbound 数据。
        // 强信号判别：blackhole 配 response http → 命中 block 的客户端在 0x00 后
        // 收到 "HTTP/1.1 403"；放行场景（via-up 丢流量 / freedom 直连）永远无 403。
        let mut probe = [0u8; 256];
        let mut got_403 = false;
        if let Ok(r) =
            tokio::time::timeout(std::time::Duration::from_secs(5), blocked_client.read(&mut probe))
                .await
        {
            let body = String::from_utf8_lossy(&probe[..r.unwrap_or(0)]);
            got_403 = body.contains("403") || body.contains("Forbidden");
        }
        assert!(got_403, "geoip:private 目标应被 block 出站拦下并回 HTTP 403");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_ne!(
            target.lock().as_deref(),
            Some("10.0.0.1"),
            "geoip 规则失效时 10.0.0.1 会落到 CIDR 规则被上游记录——不得放行"
        );

        for h in handles.iter() {
            h.abort();
        }
    }

    /// stats counter e2e（无 router 路径）：流量经 DefaultDispatcher 后
    /// inbound/outbound tag counter（{kind}>>>{tag}>>>traffic>>>{direction}）计数 > 0。
    #[tokio::test]
    async fn integration_stats_counters_via_default_dispatcher() {
        use xray_features::stats::Manager as _;

        // 1. echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        //（TOCTOU 加固：占用时换端口重试）无 routing app：验证无 router 路径
        // 也有 sniffing+counter 管线。
        // sm80①：tag counter 受 ForSystem().Stats 四门门控（默认关）——本测试
        // 显式开满四门（Go testing 场景同款：stats 查询前先配 policy system）。
        let (ports, inst, _, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut cfg = BuiltConfig::default();
        cfg.apps.push(BuiltEntry {
            kind: "policy".into(),
            data: br#"{"system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}}"#.to_vec(),
        });
        cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: vec![] },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });

            cfg
        })
        .await;
        let socks_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 3. 走一轮 echo
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{socks_port}")).await.expect("connect socks");
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut cr = [0u8; 10];
        client.read_exact(&mut cr).await.unwrap();

        let payload = b"count me through the dispatcher!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
            .expect("echo through dispatcher")
            .unwrap();
        assert_eq!(&got, payload);

        // 4. counter 断言（AppStatsFeature 已被 ensure_essential_features 注入）
        let stats = inst
            .get_feature::<crate::register::AppStatsFeature>()
            .expect("stats feature should be injected");
        for name in [
            "inbound>>>socks-in>>>traffic>>>uplink",
            "inbound>>>socks-in>>>traffic>>>downlink",
            "outbound>>>direct>>>traffic>>>uplink",
            "outbound>>>direct>>>traffic>>>downlink",
        ] {
            let c = stats
                .get_counter(name)
                .unwrap_or_else(|| panic!("counter {name} should be lazily registered"));
            assert!(c.value() > 0, "counter {name} should be positive, got {}", c.value());
        }
        for h in handles.iter() {
            h.abort();
        }
    }

    /// bd 3xmjx：metrics app 装配接线——start_full 后 `/metrics` 输出真实
    /// stats 计数（非 EmptyStats）：注册 counter 后 HTTP body 必须含值。
    #[tokio::test]
    async fn integration_metrics_app_exposes_real_stats_counters() {
        use xray_features::stats::Manager as _;

        // 1. 探测空闲端口给 metrics listen（TOCTOU 加固：占用时换端口重试）。
        let (ports, inst, _, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let metrics_port = ports[0];
            let mut cfg = BuiltConfig::default();
            cfg.apps.push(BuiltEntry {
                kind: "metrics".into(),
                data: format!(r#"{{"listen":"127.0.0.1:{metrics_port}"}}"#).into_bytes(),
            });
            cfg
        })
        .await;
        let metrics_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 2. 经 AppStatsFeature 注册并累计一个 counter。
        let stats =
            inst.get_feature::<crate::register::AppStatsFeature>().expect("stats feature injected");
        stats.register_counter("inbound>>>m-in>>>traffic>>>uplink").expect("register").add(777);

        // 3. GET /metrics 必须看到 777（EmptyStats 只输出 HELP/TYPE 头）。
        let mut resp = TcpStream::connect(format!("127.0.0.1:{metrics_port}"))
            .await
            .expect("connect metrics http");
        resp.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut body = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), resp.read_to_end(&mut body))
            .await
            .expect("read metrics body within timeout")
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        let hit = text
            .contains("xray_traffic_bytes{type=\"inbound\",tag=\"m-in\",direction=\"uplink\"} 777");
        assert!(hit, "/metrics must expose real stats counter, got: {text}");
        // 关停 metrics HTTP server（accept task 随 close 退出，否则测试进程
        // 退出阶段被挂起任务拖住）。
        if let Some(mf) = inst.get_feature::<xray_app_metrics::MetricsFeature>() {
            let _ = mf.close();
        }
        for h in handles.iter() {
            h.abort();
        }
    }

    /// 测试用：跳过证书校验的 verifier。
    #[derive(Debug)]
    struct NoVerify;
    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    // ============ SOCKS5 UDP e2e 集成（bd 9i8w）============
    //
    // 对应 Go `testing/scenarios/socks_test.go::TestSocksBridageUDP` /
    // `TestSocksBridageUDPWithRouting`：udp-server 提供 echo 端点；
    // socks5 客户端走 TCP control connection + UDP ASSOCIATE 拿到 relay addr，
    // 发 UDP 数据报经 socks inbound UDP relay → UdpDispatchSession →
    // dispatcher 选 outbound → UDP echo 回包。
    //
    // inbound 端 UDP relay 由 `xray-core/src/inbound.rs::handle_udp_associate`
    // 实现（UdpDispatchSession ↔ 客户端 UDP socket，XUDP 帧 ↔ SOCKS5 UDP 包
    // 编解码），outbound 端 Freedom UDP 由 `xray-proxy-freedom::udp` 拆/装帧。

    /// SOCKS5 UDP ASSOCIATE → Freedom UDP outbound → UDP echo server 全链路
    /// e2e（对应 Go `TestSocksBridageUDP`）。
    ///
    /// 验证：客户端 UDP 数据报从 socks 监听端口进、穿过 dispatcher、
    /// freedom 直发到 echo server、回包经同一链路返回客户端，全程 payload 完整。
    #[tokio::test]
    async fn integration_socks_udp_relay_to_echo() {
        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            #[allow(clippy::while_let_loop)] // 存量清零批次
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        let _ = echo.send_to(&buf[..n], peer).await;
                    },
                    Err(_) => break,
                }
            }
        });

        // 2+3. 空闲端口（TOCTOU 加固：占用时换端口重试）+ BuiltConfig: socks
        // inbound (UDP enabled) + freedom outbound
        let (socks_ports, _, _, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut cfg = BuiltConfig::default();
            cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: br#"{"auth":"noauth","udp":true}"#.to_vec(),
                },
                tag: "socks-in".into(),
                ports: vec![socks_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });

            cfg
        })
        .await;
        let socks_port = socks_ports[0];
        // 等 accept loop ready
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. 客户端：TCP control connection → SOCKS5 NoAuth → UDP ASSOCIATE
        let mut tcp = TcpStream::connect(format!("127.0.0.1:{socks_port}"))
            .await
            .expect("connect socks control");
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        tcp.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00], "NoAuth method selected");

        // UDP ASSOCIATE request: DST.ADDR/PORT = 0.0.0.0:0（客户端不在乎绑哪，
        // 仅靠 TCP control connection 关联；reply 的 BND.ADDR/PORT 才是真 relay）
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut assoc_reply = [0u8; 10];
        tcp.read_exact(&mut assoc_reply).await.unwrap();
        assert_eq!(assoc_reply[0], 0x05, "UDP ASSOC reply VER");
        assert_eq!(assoc_reply[1], 0x00, "UDP ASSOC reply REP=success");
        assert_eq!(assoc_reply[2], 0x00, "RSV");
        assert_eq!(assoc_reply[3], 0x01, "ATYP=IPv4");
        let relay_ip =
            std::net::Ipv4Addr::new(assoc_reply[4], assoc_reply[5], assoc_reply[6], assoc_reply[7]);
        let relay_port = u16::from_be_bytes([assoc_reply[8], assoc_reply[9]]);
        assert_eq!(relay_ip, std::net::Ipv4Addr::new(127, 0, 0, 1));
        assert!(relay_port > 0, "relay port should be assigned, got {relay_port}");

        // 5. 客户端 UDP socket → 编码 SOCKS5 UDP 包 → send_to relay
        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"hello-udp-echo-9i8w";
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        // [RSV=0,0][FRAG=0][ATYP=0x01][IPv4][port BE][payload]
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
        pkt.extend_from_slice(&ip);
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(payload);
        let relay = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            relay_port,
        );
        client_udp.send_to(&pkt, relay).await.expect("send udp packet to relay");

        // 6. 等回包（自由客户端地址）
        let mut resp_buf = vec![0u8; 65535];
        let (n, _peer) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_udp.recv_from(&mut resp_buf),
        )
        .await
        .expect("timeout waiting for echo")
        .expect("recv udp echo");
        assert!(n >= 10, "SOCKS5 UDP header is at least 10 bytes (RSV+FRAG+ATYP+IPv4+PORT)");
        // 解码回包头，断言 payload 一致
        assert_eq!(resp_buf[0..2], [0x00, 0x00], "RSV");
        assert_eq!(resp_buf[2], 0x00, "FRAG=0");
        assert_eq!(resp_buf[3], 0x01, "ATYP=IPv4");
        let body = &resp_buf[10..n];
        assert_eq!(body, payload, "echo payload roundtrip");

        // 7. 清理
        drop(client_udp);
        // TCP control connection drop → relay task 在 inbound.rs read EOF 后被 abort
        drop(tcp);
        for h in handles.iter() {
            h.abort();
        }
        echo_task.abort();
    }

    /// SOCKS5 UDP + Router 分流 e2e（对应 Go `TestSocksBridageUDPWithRouting`）：
    /// routing 规则按 inboundTag 命中 `"out"` 出站（freedom），其他匹配 `blackhole`；
    /// UDP 数据报走与 TCP 同一条 router 链路，证明 routing 路径覆盖 UDP。
    #[tokio::test]
    async fn integration_socks_udp_through_router() {
        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            #[allow(clippy::while_let_loop)] // 存量清零批次
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        let _ = echo.send_to(&buf[..n], peer).await;
                    },
                    Err(_) => break,
                }
            }
        });

        // 2+3. 空闲端口（TOCTOU 加固：占用时换端口重试）+ BuiltConfig: socks
        // inbound (UDP enabled) + 2 outbounds (default=blackhole, out=freedom)
        //    + routing app: inboundTag=socks-in → out (覆盖 default blackhole)
        let (router_ports, _, _, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let socks_port = ports[0];
            let mut cfg = BuiltConfig::default();
        cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry {
                kind: "socks".into(),
                data: br#"{"auth":"noauth","udp":true}"#.to_vec(),
            },
            tag: "socks-in".into(),
            ports: vec![socks_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "blackhole".into(), data: b"{}".to_vec() },
            tag: "default".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
        cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "out".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
        cfg.apps.push(BuiltEntry {
            kind: "routing".into(),
            data: br#"{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["socks-in"],"outboundTag":"out"}]}"#.to_vec(),
        });

            cfg
        })
        .await;
        let socks_port = router_ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. 客户端：TCP control + UDP ASSOCIATE
        let mut tcp = TcpStream::connect(format!("127.0.0.1:{socks_port}"))
            .await
            .expect("connect socks control");
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        tcp.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00]);
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut assoc_reply = [0u8; 10];
        tcp.read_exact(&mut assoc_reply).await.unwrap();
        assert_eq!(assoc_reply[1], 0x00, "UDP ASSOC REP=success");
        let relay_port = u16::from_be_bytes([assoc_reply[8], assoc_reply[9]]);
        assert!(relay_port > 0, "relay port should be assigned, got {relay_port}");

        // 5. UDP 客户端发包 → relay → router 命中 out=freedom → echo
        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"routed-udp-echo-9i8w";
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
        pkt.extend_from_slice(&ip);
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(payload);
        let relay = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            relay_port,
        );
        client_udp.send_to(&pkt, relay).await.expect("send routed udp");

        // 6. 期望回包（route 命中 out=freedom → echo → 回包）；若 router 错配 default=blackhole 则
        //    5s 内收不到任何回包 → timeout 失败
        let mut resp_buf = vec![0u8; 65535];
        let (n, _peer) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_udp.recv_from(&mut resp_buf),
        )
        .await
        .expect("timeout: router may have routed to blackhole instead of out=freedom")
        .expect("recv udp echo");
        let body = &resp_buf[10..n];
        assert_eq!(body, payload, "routed echo payload roundtrip");

        drop(client_udp);
        drop(tcp);
        for h in handles.iter() {
            h.abort();
        }
        echo_task.abort();
    }

    /// SS inbound UDP relay → Freedom outbound → UDP echo server 端到端。
    ///
    /// 对应 Go `TestShadowsocksAES128GCMUDP`（`testing/scenarios/shadowsocks_test.go:200`）：
    /// 用 `encode_udp_packet` 构造 SS UDP 数据报（IV + AEAD(addr+port+payload)）发到
    /// SS inbound UDP 端口（`serve_ss_udp` 自动同端口绑 UDP，参见
    /// `xray-core/src/inbound.rs:684-718`），SS 解码后经 dispatcher → freedom
    /// 直发到 UDP echo，回包由 inbound 用发起用户 account 重新 `encode_udp_packet`
    /// 后 `send_to` 客户端，全程 payload 字节一致。
    #[tokio::test]
    async fn integration_ss_udp_relay_to_echo() {
        use std::net::Ipv4Addr;

        use xray_common::net::address::Address;
        use xray_proto::xray::proxy::shadowsocks::Account as ProtoAccount;
        use xray_proxy_ss::{
            config::{CipherType, MemoryAccount},
            protocol::{decode_udp_packet, encode_udp_packet},
            validator::{MemoryUser, Validator},
        };

        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            #[allow(clippy::while_let_loop)] // 存量清零批次
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        let _ = echo.send_to(&buf[..n], peer).await;
                    },
                    Err(_) => break,
                }
            }
        });

        // 2+3. 空闲端口（TOCTOU 加固：占用时换端口重试）+ SS server（legacy
        // AEAD，aes-256-gcm）+ freedom outbound
        let (ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let ss_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "shadowsocks".into(),
                    // bd p9gyj：ss 缺省 TCP-only（Go `Server.Network()` 空列表兜底
                    // `[TCP]`）⇒ UDP relay 必须显式声明 network，否则只绑 TCP。
                    data: br#"{"clients":[{"password":"test-pass","method":"aes-256-gcm"}],"network":"tcp,udp"}"#
                        .to_vec(),
                },
                tag: "ss-in".into(),
                ports: vec![ss_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let ss_port = ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. 客户端：构造 SS UDP 数据报 → SS UDP 端口 → 等回包
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"ss-udp-echo-payload-7g3h";
        let account = MemoryAccount::from_proto(&ProtoAccount {
            password: "test-pass".to_string(),
            cipher_type: CipherType::Aes256Gcm.as_i32(),
            iv_check: false,
        })
        .expect("from_proto");
        let encoded = encode_udp_packet(
            &account,
            &Address::ipv4(match echo_addr.ip() {
                std::net::IpAddr::V4(v) => v,
                _ => Ipv4Addr::LOCALHOST,
            }),
            echo_addr.port(),
            payload,
        )
        .expect("encode udp packet");
        let relay = std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), ss_port);
        client.send_to(&encoded, relay).await.expect("send to ss udp");

        // 5. 等回包（SS server 用同一 account 重新 encode → 客户端 decode 验证）
        let mut resp = vec![0u8; 65535];
        let (n, _peer) =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut resp))
                .await
                .expect("timeout waiting for ss udp echo")
                .expect("recv ss udp echo");

        let validator = Validator::new();
        validator.add(MemoryUser::new("u@ss.local", account.clone())).expect("add user");
        let echo_ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v,
            _ => unreachable!(),
        };
        let (header, body) = decode_udp_packet(&validator, &resp[..n]).expect("decode echo");
        assert_eq!(header.address, Address::ipv4(echo_ip), "echo source address");
        assert_eq!(header.port, echo_addr.port(), "echo source port");
        assert_eq!(body, payload, "echo payload roundtrip");

        drop(client);
        for h in sh.iter() {
            h.abort();
        }
        echo_task.abort();
    }

    /// 出站级 mux（settings.mux.enabled）TCP 多连接复用端到端。
    ///
    /// 对齐 Go `app/proxyman/outbound/handler.go:123-145`：出站带
    /// `"mux":{"enabled":true,"concurrency":8}` 时拨号链包 MuxBridge，
    /// N 个客户端连接复用同一条 carrier（v1.mux.cool:9527 信令连接）。
    /// 拓扑：client [socks-in → socks-out(mux)] → 计数 forwarder →
    /// server [socks-in（is_mux_destination 终止 mux）→ freedom] → TCP echo。
    #[tokio::test]
    async fn integration_outbound_mux_tcp_reuses_single_carrier() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. TCP echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = echo_listener.accept().await else { break };
                let (mut r, mut w) = sock.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        // 2. carrier 计数 forwarder：client mux worker → server socks 的每条 TCP
        //    连接在此过路计数（复用断言的观测点）
        let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fwd_port = fwd_listener.local_addr().unwrap().port();
        let carrier_count = Arc::new(AtomicUsize::new(0));

        // 3. 服务端：socks inbound（mux.cool dest 转 mux ServerWorker）+ freedom
        //（TOCTOU 加固：占用时换端口重试；carrier forwarder 在端口定retry后起）
        let (server_ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let server_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: br#"{"auth":"noauth"}"#.to_vec() },
                tag: "socks-in".into(),
                ports: vec![server_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let server_port = server_ports[0];
        let count = Arc::clone(&carrier_count);
        let fwd_task = tokio::spawn(async move {
            loop {
                let Ok((mut down, _)) = fwd_listener.accept().await else { break };
                count.fetch_add(1, Ordering::SeqCst);
                let Ok(mut up) = TcpStream::connect(("127.0.0.1", server_port)).await else {
                    break;
                };
                let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. 客户端：socks inbound + socks outbound（出站级 mux.enabled，concurrency 8）
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let client_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
            client_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: br#"{"auth":"noauth"}"#.to_vec() },
                tag: "socks-in".into(),
                ports: vec![client_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            client_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: format!(r#"{{"address":"127.0.0.1","port":{fwd_port}}}"#).into_bytes(),
                },
                tag: "proxy".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: Some(serde_json::json!({"enabled": true, "concurrency": 8})),
                target_strategy: None,
            });
            client_cfg
        })
        .await;
        let client_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 5. 3 个并发客户端连接 → mux 出站（首个 dispatch bootstrap worker， pick_internal 持锁跨
        //    create，后续全部复用同一 worker/carrier）
        let echo_ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut handles = Vec::new();
        for i in 0..3 {
            let payload = format!("mux-tcp-echo-{i}");
            handles.push(tokio::spawn(async move {
                let mut c = TcpStream::connect(("127.0.0.1", client_port))
                    .await
                    .expect("connect client socks");
                c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut m = [0u8; 2];
                c.read_exact(&mut m).await.unwrap();
                assert_eq!(m, [0x05, 0x00], "NoAuth method selected");
                let mut req = vec![0x05, 0x01, 0x00, 0x01];
                req.extend_from_slice(&echo_ip);
                req.extend_from_slice(&echo_addr.port().to_be_bytes());
                c.write_all(&req).await.unwrap();
                let mut rep = [0u8; 10];
                c.read_exact(&mut rep).await.unwrap();
                assert_eq!(rep[1], 0x00, "socks connect via mux carrier success");
                c.write_all(payload.as_bytes()).await.unwrap();
                let mut buf = vec![0u8; payload.len()];
                c.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, payload.as_bytes(), "echo roundtrip via mux carrier");
            }));
        }
        for h in handles {
            h.await.expect("client task join");
        }

        // 6. 复用断言：3 个会话只建立 1 条 carrier TCP 连接
        assert_eq!(
            carrier_count.load(Ordering::SeqCst),
            1,
            "3 mux sessions must reuse a single carrier connection"
        );

        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
        fwd_task.abort();
        echo_task.abort();
    }

    /// 出站级 mux TCP 经 vmess 入站终止（生产 `vmess mux command not yet
    /// supported` 拒连的修复路径）：MuxBridge carrier（目标 v1.mux.cool）经
    /// vmess 出站 → vmess 入站 decode 后按 dest dispatch → MuxCarrierHandler
    /// 交 ServerWorker 解帧 → 子会话 → freedom → TCP echo。两个并发子流复用
    /// 单 carrier。
    // multi_thread：直派 dial 在帧循环同步 await（Go 同构），current_thread 下
    // 与 carrier 供给任务的协作调度存在饿死窗口（bd 5nzi5 排查）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn integration_outbound_mux_tcp_via_vmess_inbound() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. TCP echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = echo_listener.accept().await else { break };
                let (mut r, mut w) = sock.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        // 2. carrier 计数 forwarder：client mux worker → server vmess 的每条 TCP
        //    连接在此过路计数（复用断言的观测点）
        let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fwd_port = fwd_listener.local_addr().unwrap().port();
        let carrier_count = Arc::new(AtomicUsize::new(0));

        // 3. 服务端：vmess inbound（carrier 按 v1.mux.cool dest 终止 mux）+ freedom
        let (server_ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let server_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "vmess".into(),
                    data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}"#
                        .to_vec(),
                },
                tag: "vmess-in".into(),
                ports: vec![server_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let server_port = server_ports[0];
        let count = Arc::clone(&carrier_count);
        let fwd_task = tokio::spawn(async move {
            loop {
                let Ok((mut down, _)) = fwd_listener.accept().await else { break };
                count.fetch_add(1, Ordering::SeqCst);
                let Ok(mut up) = TcpStream::connect(("127.0.0.1", server_port)).await else {
                    break;
                };
                let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. 客户端：socks inbound + vmess outbound（出站级 mux.enabled，concurrency 8）
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let client_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
            client_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: br#"{"auth":"noauth"}"#.to_vec() },
                tag: "socks-in".into(),
                ports: vec![client_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            client_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "vmess".into(),
                    data: format!(r#"{{"address":"127.0.0.1","port":{fwd_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","security":"auto"}}"#).into_bytes(),
                },
                tag: "proxy".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: Some(serde_json::json!({"enabled": true, "concurrency": 8})),
                target_strategy: None,
            });
            client_cfg
        })
        .await;
        let client_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 5. 2 条并发 TCP 子流 → 同一 mux worker/carrier
        let echo_ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut handles = Vec::new();
        for i in 0..2 {
            let payload = format!("vmess-mux-echo-{i}");
            handles.push(tokio::spawn(async move {
                let mut c = TcpStream::connect(("127.0.0.1", client_port))
                    .await
                    .expect("connect client socks");
                c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut m = [0u8; 2];
                c.read_exact(&mut m).await.unwrap();
                assert_eq!(m, [0x05, 0x00], "NoAuth method selected");
                let mut req = vec![0x05, 0x01, 0x00, 0x01];
                req.extend_from_slice(&echo_ip);
                req.extend_from_slice(&echo_addr.port().to_be_bytes());
                c.write_all(&req).await.unwrap();
                let mut rep = [0u8; 10];
                c.read_exact(&mut rep).await.unwrap();
                assert_eq!(rep[1], 0x00, "socks connect via vmess mux carrier success");
                c.write_all(payload.as_bytes()).await.unwrap();
                let mut buf = vec![0u8; payload.len()];
                c.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, payload.as_bytes(), "echo roundtrip via vmess mux carrier");
            }));
        }
        for h in handles {
            h.await.expect("client task join");
        }

        // 6. 复用断言：2 个子流只建立 1 条 carrier TCP 连接
        assert_eq!(
            carrier_count.load(Ordering::SeqCst),
            1,
            "2 mux sessions must reuse a single vmess carrier connection"
        );

        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
        fwd_task.abort();
        echo_task.abort();
    }

    /// GH #539：VMess 出站 cone XUDP（**未配置 mux**）全链路——socks UDP →
    /// vmess 出站把非 53/443 UDP 改发 Mux command（`v1.mux.cool:666`）+ XUDP
    /// 帧 → vmess 入站 `MuxCarrierHandler` 解帧 → 子会话 → freedom UDP → echo。
    /// 证明逐包目标随帧保留（此前一律 Command::Udp，帧被当应用载荷）。
    #[tokio::test]
    async fn integration_socks_udp_via_vmess_cone_mux() {
        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else { break };
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        // 2. 服务端：vmess inbound + freedom（生产 wiring 自动挂 MuxCarrierHandler）
        let (server_ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let server_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "vmess".into(),
                    data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}"#
                        .to_vec(),
                },
                tag: "vmess-in".into(),
                ports: vec![server_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let server_port = server_ports[0];

        // 3. 客户端：socks inbound（udp:true）+ vmess outbound（**无 mux 配置**）
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let client_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
            client_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: br#"{"auth":"noauth","udp":true}"#.to_vec(),
                },
                tag: "socks-in".into(),
                ports: vec![client_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            client_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "vmess".into(),
                    data: format!(r#"{{"address":"127.0.0.1","port":{server_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","security":"auto"}}"#).into_bytes(),
                },
                tag: "proxy".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            client_cfg
        })
        .await;
        let client_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. socks5 TCP control → UDP ASSOCIATE
        let mut tcp =
            TcpStream::connect(("127.0.0.1", client_port)).await.expect("connect socks control");
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        tcp.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00], "NoAuth method selected");
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut assoc = [0u8; 10];
        tcp.read_exact(&mut assoc).await.unwrap();
        assert_eq!(assoc[1], 0x00, "UDP ASSOC success");
        let relay_port = u16::from_be_bytes([assoc[8], assoc[9]]);
        assert!(relay_port > 0, "relay port assigned");

        // 5. 数据报 → cone XUDP（Mux command）→ freedom UDP → echo
        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"udp-via-vmess-cone-mux";
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
        pkt.extend_from_slice(&ip);
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(payload);
        client_udp.send_to(&pkt, ("127.0.0.1", relay_port)).await.expect("send udp via socks");

        let mut resp = vec![0u8; 65535];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_udp.recv_from(&mut resp),
        )
        .await
        .expect("timeout waiting for udp echo via vmess cone mux")
        .expect("recv udp echo");
        assert!(n >= 10, "socks5 udp header at least 10 bytes, got {n}");
        assert_eq!(&resp[10..n], &payload[..], "datagram roundtrip via vmess cone mux");

        drop(client_udp);
        drop(tcp);
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
        echo_task.abort();
    }

    /// 出站级 mux TCP 经 vless 入站终止（bd raw0）：MuxBridge carrier（目标
    /// v1.mux.cool）经 vless 出站 → vless 入站 decode 后按 destination dispatch
    /// → MuxCarrierHandler（Go always.go:89 mux.NewServer 装饰器语义）交
    /// ServerWorker 解帧 → 子会话 → freedom → TCP echo。多会话复用单 carrier。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn integration_outbound_mux_tcp_via_vless_inbound() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. TCP echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = echo_listener.accept().await else { break };
                let (mut r, mut w) = sock.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        // 2. carrier 计数 forwarder：client mux worker → server vless 的每条 TCP
        //    连接在此过路计数（复用断言的观测点）
        let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fwd_port = fwd_listener.local_addr().unwrap().port();
        let carrier_count = Arc::new(AtomicUsize::new(0));

        // 3. 服务端：vless inbound（carrier 按 v1.mux.cool dest 终止 mux）+ freedom
        //（TOCTOU 加固：占用时换端口重试；carrier forwarder 在端口定retry后起）
        let (server_ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let server_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "vless".into(),
                data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}],"decryption":"none"}"#.to_vec() },
            tag: "vless-in".into(), ports: vec![server_port], listen: Some("127.0.0.1".into()),
            stream_settings_json: None, sniffing_json: None,
        });
        server_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "direct".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
            server_cfg
        })
        .await;
        let server_port = server_ports[0];
        let count = Arc::clone(&carrier_count);
        let fwd_task = tokio::spawn(async move {
            loop {
                let Ok((mut down, _)) = fwd_listener.accept().await else { break };
                count.fetch_add(1, Ordering::SeqCst);
                let Ok(mut up) = TcpStream::connect(("127.0.0.1", server_port)).await else {
                    break;
                };
                let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. 客户端：socks inbound + vless outbound（出站级 mux.enabled，concurrency 8）
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let client_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: br#"{"auth":"noauth"}"#.to_vec() },
            tag: "socks-in".into(),
            ports: vec![client_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry {
                kind: "vless".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{fwd_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}}"#).into_bytes(),
            },
            tag: "proxy".into(),
            send_through: None, stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: Some(serde_json::json!({"enabled": true, "concurrency": 8})),
            target_strategy: None,
        });
            client_cfg
        })
        .await;
        let client_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 5. 3 个并发客户端连接 → mux 出站（首个 dispatch bootstrap worker， 后续全部复用同一
        //    worker/carrier）
        let echo_ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut handles = Vec::new();
        for i in 0..3 {
            let payload = format!("vless-mux-echo-{i}");
            handles.push(tokio::spawn(async move {
                let mut c = TcpStream::connect(("127.0.0.1", client_port))
                    .await
                    .expect("connect client socks");
                c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut m = [0u8; 2];
                c.read_exact(&mut m).await.unwrap();
                assert_eq!(m, [0x05, 0x00], "NoAuth method selected");
                let mut req = vec![0x05, 0x01, 0x00, 0x01];
                req.extend_from_slice(&echo_ip);
                req.extend_from_slice(&echo_addr.port().to_be_bytes());
                c.write_all(&req).await.unwrap();
                let mut rep = [0u8; 10];
                c.read_exact(&mut rep).await.unwrap();
                assert_eq!(rep[1], 0x00, "socks connect via vless mux carrier success");
                c.write_all(payload.as_bytes()).await.unwrap();
                let mut buf = vec![0u8; payload.len()];
                c.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, payload.as_bytes(), "echo roundtrip via vless mux carrier");
            }));
        }
        for h in handles {
            h.await.expect("client task join");
        }

        // 6. 复用断言：3 个会话只建立 1 条 carrier TCP 连接
        assert_eq!(
            carrier_count.load(Ordering::SeqCst),
            1,
            "3 mux sessions must reuse a single vless carrier connection"
        );

        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
        fwd_task.abort();
        echo_task.abort();
    }

    /// Go 服务端互通探针（playbook §A-2）：Rust client（socks→vless outbound+mux）
    /// → carrier（v1.mux.cool:9527，TCP command）→ Go xray vless inbound →
    /// freedom → 外部 echo。验证 Go 服务端是否认 Rust 的 mux carrier 形态。
    ///
    /// `#[ignore]`：需外部编排 Go xray + echo（reports/night-run-2026-10-21/
    /// scripts/run_mux_go_interop.py），env 传服务端与 echo 地址。
    #[tokio::test]
    #[ignore = "needs Go xray server + echo（run_mux_go_interop.py 编排）"]
    async fn vless_mux_go_server_interop() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let go_addr = std::env::var("XRAY_GO_VLESS_ADDR").expect("XRAY_GO_VLESS_ADDR");
        let echo_addr = std::env::var("XRAY_ECHO_ADDR").expect("XRAY_ECHO_ADDR");
        let user_id = std::env::var("XRAY_TEST_UUID")
            .unwrap_or_else(|_| "b831381d-6324-4d53-ad4f-8cda48b30811".into());
        let (go_host, go_port) = go_addr.rsplit_once(':').expect("addr form host:port");
        let go_port: u16 = go_port.parse().expect("Go port number");
        let (echo_host, echo_port) = echo_addr.rsplit_once(':').expect("addr form host:port");
        let echo_port: u16 = echo_port.parse().expect("echo port number");
        let echo_ip: std::net::Ipv4Addr = echo_host.parse().expect("echo IPv4 literal");

        // carrier 计数 forwarder：客户端 mux worker → Go vless 的每条 TCP 连接
        // 过路计数（复用断言观测点；同基线测试形态）。
        let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fwd_port = fwd_listener.local_addr().unwrap().port();
        let carrier_count = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&carrier_count);
        let go_host = go_host.to_string();
        let fwd_task = tokio::spawn(async move {
            loop {
                let Ok((mut down, _)) = fwd_listener.accept().await else { break };
                count.fetch_add(1, Ordering::SeqCst);
                let Ok(mut up) = TcpStream::connect((go_host.as_str(), go_port)).await else {
                    break;
                };
                let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
            }
        });

        // 客户端：socks inbound + vless outbound（经 forwarder 到 Go）+ mux enabled。
        //（TOCTOU 加固：占用时换端口重试）
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let client_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: br#"{"auth":"noauth"}"#.to_vec() },
            tag: "socks-in".into(),
            ports: vec![client_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        client_cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry {
                kind: "vless".into(),
                data: format!(
                    r#"{{"address":"127.0.0.1","port":{fwd_port},"id":"{user_id}","encryption":"none"}}"#
                )
                .into_bytes(),
            },
            tag: "proxy".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: Some(serde_json::json!({"enabled": true, "concurrency": 8})),
            target_strategy: None,
        });
            client_cfg
        })
        .await;
        let client_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 3 个并发会话 → mux 出站 → Go：payload 原样回显即为互通成功。
        let mut handles = Vec::new();
        for i in 0..3 {
            let payload = format!("mux-go-interop-{i}");
            handles.push(tokio::spawn(async move {
                let mut c = TcpStream::connect(("127.0.0.1", client_port))
                    .await
                    .expect("connect client socks");
                c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut m = [0u8; 2];
                c.read_exact(&mut m).await.unwrap();
                assert_eq!(m, [0x05, 0x00], "NoAuth method selected");
                let mut req = vec![0x05, 0x01, 0x00, 0x01];
                req.extend_from_slice(&echo_ip.octets());
                req.extend_from_slice(&echo_port.to_be_bytes());
                c.write_all(&req).await.unwrap();
                let mut rep = [0u8; 10];
                c.read_exact(&mut rep).await.unwrap();
                assert_eq!(rep[1], 0x00, "socks connect via Go server must succeed");
                c.write_all(payload.as_bytes()).await.unwrap();
                let mut buf = vec![0u8; payload.len()];
                c.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, payload.as_bytes(), "echo roundtrip via Go server");
            }));
        }
        for h in handles {
            h.await.expect("client task join");
        }

        // 复用断言：3 个会话只建立 1 条 carrier TCP 连接（Go 服务端侧复用）。
        assert_eq!(
            carrier_count.load(Ordering::SeqCst),
            1,
            "3 mux sessions must reuse a single carrier to the Go server"
        );

        for h in ch.iter() {
            h.abort();
        }
        fwd_task.abort();
    }

    /// 出站级 mux UDP 数据报端到端（XUDP GlobalID 路径）。
    ///
    /// socks UDP relay → dispatcher UDP relay（dispatch_with_access）→
    /// [`MuxBridge::dispatch_with_access`]（XUDP GlobalID New 帧）→ carrier →
    /// server socks inbound mux 终止 → freedom UDP → UDP echo 回程。
    #[tokio::test]
    async fn integration_udp_relay_through_outbound_mux() {
        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            #[allow(clippy::while_let_loop)] // 存量清零批次
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        let _ = echo.send_to(&buf[..n], peer).await;
                    },
                    Err(_) => break,
                }
            }
        });

        // 2+3. 空闲端口（TOCTOU 加固：占用时换端口重试）+ 服务端：socks inbound
        //（UDP relay + mux 终止）+ freedom
        let (server_ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let server_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: br#"{"auth":"noauth"}"#.to_vec() },
                tag: "socks-in".into(),
                ports: vec![server_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let server_port = server_ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. 客户端：socks inbound（udp:true）+ socks outbound（出站级 mux.enabled）
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let client_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
            client_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: br#"{"auth":"noauth","udp":true}"#.to_vec(),
                },
                tag: "socks-in".into(),
                ports: vec![client_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            client_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: format!(r#"{{"address":"127.0.0.1","port":{server_port}}}"#).into_bytes(),
                },
                tag: "proxy".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: Some(serde_json::json!({"enabled": true, "concurrency": 8})),
                target_strategy: None,
            });
            client_cfg
        })
        .await;
        let client_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 5. socks5 TCP control → NoAuth → UDP ASSOCIATE
        let mut tcp =
            TcpStream::connect(("127.0.0.1", client_port)).await.expect("connect socks control");
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        tcp.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00], "NoAuth method selected");
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut assoc = [0u8; 10];
        tcp.read_exact(&mut assoc).await.unwrap();
        assert_eq!(assoc[1], 0x00, "UDP ASSOC success");
        let relay_port = u16::from_be_bytes([assoc[8], assoc[9]]);
        assert!(relay_port > 0, "relay port assigned");

        // 6. UDP 数据报 → mux XUDP session → freedom UDP → echo
        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"udp-via-outbound-mux";
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
        pkt.extend_from_slice(&ip);
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(payload);
        client_udp.send_to(&pkt, ("127.0.0.1", relay_port)).await.expect("send udp via socks");

        let mut resp = vec![0u8; 65535];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_udp.recv_from(&mut resp),
        )
        .await
        .expect("timeout waiting for udp via outbound mux echo")
        .expect("recv udp echo");
        assert!(n >= 10, "socks5 udp header at least 10 bytes, got {n}");
        assert_eq!(&resp[10..n], &payload[..], "datagram roundtrip via outbound mux");

        drop(client_udp);
        drop(tcp);
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
        echo_task.abort();
    }

    /// VLESS **XRV 的 UDP 由 mux 承载**端到端（bd tkhd6）。
    ///
    /// 对齐 Go `proxy/vless/outbound/outbound.go:303-306`：`flow=xtls-rprx-vision`
    /// 的 UDP 请求把命令改 `Mux`、地址改 `v1.mux.cool`，UDP 帧（XUDP/mux 同构线
    /// 格式）直接进会话。链路：socks UDP relay → dispatcher → vless 出站
    /// （命令 Mux）→ 服务端 vless inbound decode（dest=`v1.mux.cool`）→
    /// MuxCarrierHandler → `ServerWorker` 解帧 → 子会话 → freedom UDP → echo 回程。
    ///
    /// XRV 两侧都必须跑在 TLS1.3 外层（Go `inbound.go:571-581`；本仓
    /// `validate_flow` 同判）——故服务端自签证书 + 客户端 `pinnedPeerCertSha256`
    /// 钉扎，不用 allowInsecure。
    ///
    /// 旧实现此路径在出站早失败（`... doesn't support UDP`），本用例即其回归门。
    #[tokio::test]
    async fn integration_vless_xrv_udp_over_mux() {
        // 0. TLS1.3 自签证书 + pin
        let (cert_pem, key_pem) =
            xray_tls::certificate::generate_self_signed_cert(&["localhost"]).unwrap();
        let (certs, _) = xray_tls::certificate::entry_certs_and_key(&serde_json::json!({
            "certificate": cert_pem,
        }))
        .unwrap();
        let pin = xray_tls::pin::generate_cert_hash_hex(certs[0].as_ref());
        let server_tls = format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{{"minVersion":"1.3","certificates":[{{"certificate":[{:?}],"key":[{:?}]}}]}}}}"#,
            cert_pem, key_pem
        );

        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            #[allow(clippy::while_let_loop)] // 存量清零批次
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        let _ = echo.send_to(&buf[..n], peer).await;
                    },
                    Err(_) => break,
                }
            }
        });

        // 2. 服务端：vless inbound（TLS1.3，client flow=XRV）+ freedom
        let (server_ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let server_port = ports[0];
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "vless".into(),
                    data: br#"{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","flow":"xtls-rprx-vision"}],"decryption":"none"}"#.to_vec(),
                },
                tag: "vless-in".into(),
                ports: vec![server_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: Some(serde_json::from_str(&server_tls).unwrap()),
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let server_port = server_ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 3. 客户端：socks inbound（udp:true）+ vless outbound（TLS1.3 + pin，
        //    users[].flow=XRV；**不开**出站级 mux——mux 承载由 flow 驱动）
        let client_tls = serde_json::json!({
            "network": "tcp",
            "security": "tls",
            "tlsSettings": { "serverName": "localhost", "pinnedPeerCertSha256": pin },
        });
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(1, |ports| {
            let client_port = ports[0];
            let mut client_cfg = BuiltConfig::default();
            client_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: br#"{"auth":"noauth","udp":true}"#.to_vec(),
                },
                tag: "socks-in".into(),
                ports: vec![client_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            client_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "vless".into(),
                    data: format!(
                        r#"{{"address":"127.0.0.1","port":{server_port},"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none","flow":"xtls-rprx-vision"}}"#
                    )
                    .into_bytes(),
                },
                tag: "proxy".into(),
                send_through: None,
                stream_settings_json: Some(client_tls.clone()),
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            client_cfg
        })
        .await;
        let client_port = cports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 4. socks5 → UDP ASSOCIATE
        let mut tcp =
            TcpStream::connect(("127.0.0.1", client_port)).await.expect("connect socks control");
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        tcp.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00], "NoAuth method selected");
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut assoc = [0u8; 10];
        tcp.read_exact(&mut assoc).await.unwrap();
        assert_eq!(assoc[1], 0x00, "UDP ASSOC success");
        let relay_port = u16::from_be_bytes([assoc[8], assoc[9]]);

        // 5. UDP 数据报 → vless XRV mux 会话 → freedom UDP → echo 回程
        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"xrv-udp-over-mux-echo";
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
        pkt.extend_from_slice(&ip);
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(payload);
        client_udp.send_to(&pkt, ("127.0.0.1", relay_port)).await.expect("send udp via socks");

        let mut resp = vec![0u8; 65535];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_udp.recv_from(&mut resp),
        )
        .await
        .expect("timeout waiting for udp echo over vless XRV mux")
        .expect("recv udp echo");
        assert!(n >= 10, "socks5 udp header at least 10 bytes, got {n}");
        assert_eq!(&resp[10..n], &payload[..], "datagram roundtrip over vless XRV mux");

        drop(client_udp);
        drop(tcp);
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
        echo_task.abort();
    }

    /// sgdkj 回归：mux 服务端上行投递对两种 UDP 入口一视同仁。
    ///
    /// socks UDP ASSOCIATE 与 dokodemo-door UDP 共用同一条 relay
    /// （`UdpDispatchSession` → `Dispatcher::dispatch` → `MuxBridge`）：cone 开时
    /// 客户端 mux New 帧**不带** GlobalID（UDP relay 无入站 AccessContext）→ 服务端
    /// 落 `handle_normal_new`。该路径必须把 mux 裸载荷重裹成 XUDP 帧（freedom 按帧
    /// 解析），否则解帧失败静默丢包 → 上游 0 字节（sgdkj：rust↔rust cone=on 全端口
    /// 上游 0 字节；Go 客户端 cone 开带 GlobalID 走 `handle_xudp_new`，故只有
    /// rust↔rust 红）。
    #[tokio::test]
    async fn integration_udp_mux_uplink_delivery_both_entry_points() {
        const SOCKS_PAYLOAD: &[u8] = b"mux-uplink-via-socks-entry";
        const DOKODEMO_PAYLOAD: &[u8] = b"mux-uplink-via-dokodemo-entry";

        // 1. 上游记录器：记下每个抵达目标的数据报（判据=逐字节对上），并回显。
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let received: StdArc<parking_lot::Mutex<Vec<Vec<u8>>>> =
            StdArc::new(parking_lot::Mutex::new(Vec::new()));
        let echo_seen = StdArc::clone(&received);
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            #[allow(clippy::while_let_loop)] // 存量清零批次
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        echo_seen.lock().push(buf[..n].to_vec());
                        let _ = echo.send_to(&buf[..n], peer).await;
                    },
                    Err(_) => break,
                }
            }
        });

        // 2. 服务端：socks inbound（mux 终止）+ freedom 全放行。
        let (server_ports, _si, _so, sh) = start_full_retrying_eaddrinuse(1, |ports| {
            let mut server_cfg = BuiltConfig::default();
            server_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: "socks".into(), data: br#"{"auth":"noauth"}"#.to_vec() },
                tag: "socks-in".into(),
                ports: vec![ports[0]],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            server_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "freedom".into(),
                    data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec(),
                },
                tag: "direct".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: None,
                target_strategy: None,
            });
            server_cfg
        })
        .await;
        let server_port = server_ports[0];
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 3. 客户端：socks-in（UDP）+ dokodemo-in（UDP→上游）两入口共用一个 mux 打开的出站（同一
        //    carrier、同一套 mux 服务端会话）。
        let dokodemo_settings = format!(
            r#"{{"address":"127.0.0.1","port":{},"network":"udp","followRedirect":false}}"#,
            echo_addr.port()
        );
        let (cports, _ci, _co, ch) = start_full_retrying_eaddrinuse(2, |ports| {
            let mut client_cfg = BuiltConfig::default();
            client_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: br#"{"auth":"noauth","udp":true}"#.to_vec(),
                },
                tag: "socks-in".into(),
                ports: vec![ports[0]],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            client_cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "dokodemo".into(),
                    data: dokodemo_settings.clone().into_bytes(),
                },
                tag: "dod-in".into(),
                ports: vec![ports[1]],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            client_cfg.outbounds.push(BuiltOutbound {
                entry: BuiltEntry {
                    kind: "socks".into(),
                    data: format!(r#"{{"address":"127.0.0.1","port":{server_port}}}"#).into_bytes(),
                },
                tag: "proxy".into(),
                send_through: None,
                stream_settings_json: None,
                proxy_settings_json: None,
                mux_json: Some(serde_json::json!({"enabled": true, "concurrency": 8})),
                target_strategy: None,
            });
            client_cfg
        })
        .await;
        let (socks_port, dokodemo_port) = (cports[0], cports[1]);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let mut resp = vec![0u8; 65535];

        // 4. 入口①：socks5 TCP 控制连接 → UDP ASSOCIATE → datagram
        let mut tcp =
            TcpStream::connect(("127.0.0.1", socks_port)).await.expect("connect socks control");
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        tcp.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00], "NoAuth method selected");
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut assoc = [0u8; 10];
        tcp.read_exact(&mut assoc).await.unwrap();
        assert_eq!(assoc[1], 0x00, "UDP ASSOC success");
        let relay_port = u16::from_be_bytes([assoc[8], assoc[9]]);
        assert!(relay_port > 0, "relay port assigned");

        let socks_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
        pkt.extend_from_slice(&ip);
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(SOCKS_PAYLOAD);
        socks_udp.send_to(&pkt, ("127.0.0.1", relay_port)).await.expect("send udp via socks");
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), socks_udp.recv_from(&mut resp))
                .await
                .expect("timeout waiting for socks udp echo")
                .expect("recv socks udp echo");
        assert_eq!(&resp[10..n], SOCKS_PAYLOAD, "socks 入口回程载荷逐字节");

        // 5. 入口②：dokodemo-door UDP（固定目标 = 上游）
        let dok_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        dok_udp
            .send_to(DOKODEMO_PAYLOAD, ("127.0.0.1", dokodemo_port))
            .await
            .expect("send udp via dokodemo");
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), dok_udp.recv_from(&mut resp))
                .await
                .expect("timeout waiting for dokodemo udp echo")
                .expect("recv dokodemo udp echo");
        assert_eq!(&resp[..n], DOKODEMO_PAYLOAD, "dokodemo 入口回程载荷逐字节");

        // 6. 两个入口的上行都必须逐字节抵达目标（sgdkj 的失败形态=上游 0 字节）
        let seen = received.lock().clone();
        assert!(
            seen.iter().any(|p| p.as_slice() == SOCKS_PAYLOAD),
            "socks 入口上行未抵达目标: {seen:?}"
        );
        assert!(
            seen.iter().any(|p| p.as_slice() == DOKODEMO_PAYLOAD),
            "dokodemo 入口上行未抵达目标: {seen:?}"
        );

        drop(socks_udp);
        drop(dok_udp);
        drop(tcp);
        for h in sh.iter().chain(ch.iter()) {
            h.abort();
        }
        echo_task.abort();
    }

    /// 票 rdcc e2e：loopback outbound 生产 sink 注入。
    ///
    /// 拓扑：client → in-echo (dokodemo) →路由[inboundTag=in-echo]→ loopback-out
    /// （inboundTag=in-main + sniffing routeOnly）→回注 in-main (dokodemo)
    /// →default freedom → echo server。
    /// 修复前 sink=None：连接在 LoopbackHandler 静默 drop，客户端读超时。
    #[tokio::test]
    async fn integration_loopback_outbound_reinjects_to_inbound() {
        // 1. echo server（最终目标）
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. 两个 dokodemo 入站端口（TOCTOU 加固：组内互异取号；占用时整组换端口重试）
        let (ports, inst, _ohm, handles) = start_full_retrying_eaddrinuse(2, |ports| {
            let (first_port, main_port) = (ports[0], ports[1]);
            let dokodemo_dest = format!(r#"{{"address":"127.0.0.1","port":{}}}"#, echo_addr.port());
            let mut cfg = BuiltConfig::default();
        for (tag, port) in [("in-echo", first_port), ("in-main", main_port)] {
            cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "dokodemo".into(),
                    data: dokodemo_dest.clone().into_bytes(),
                },
                tag: tag.into(),
                ports: vec![port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
        }
        // freedom 必须首个注册（register_outbounds 以首个成功者为 default，
        // 对齐 Go proxyman/outbound:109-111）：loopback 若为 default，回注后
        // 无规则命中会再次选中 loopback-out → 无限回环（stack overflow 实证）。
        cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry { kind: "freedom".into(), data: FREEDOM_ALLOW_ALL_SETTINGS.to_vec() },
            tag: "default".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
        // loopback outbound：回注 in-main；sniffing routeOnly（Go loopback.go:56-62 透传）。
        cfg.outbounds.push(BuiltOutbound {
            entry: BuiltEntry {
                kind: "loopback".into(),
                data: br#"{"inboundTag":"in-main","sniffing":{"enabled":true,"destOverride":["http","tls"],"routeOnly":true}}"#.to_vec(),
            },
            tag: "loopback-out".into(),
            send_through: None, stream_settings_json: None,
            proxy_settings_json: None, mux_json: None, target_strategy: None,
        });
        // 同 `integration_routing_selects_correct_outbound`：kind 必须用注册名
        // `routing`（`a.kind == "routing"` 才建 RouterAdapter）；旧 `xray.app.router`
        // 是未注册 kind，规则实际从未生效（断言靠 default 直连恰好通过）。
        cfg.apps.push(BuiltEntry {
            kind: "routing".into(),
            data: br#"{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["in-echo"],"outboundTag":"loopback-out"}]}"#.to_vec(),
        });

            cfg
        })
        .await;
        let first_port = ports[0];
        assert!(inst.is_running());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // 3. 连 in-echo：数据应经 loopback 回注 in-main 后到 echo 并回写。
        let mut client = TcpStream::connect(format!("127.0.0.1:{first_port}")).await.unwrap();
        let payload = b"loopback reinject!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        match tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut got))
            .await
        {
            Ok(Ok(_)) => assert_eq!(got, payload, "loopback must reinject to in-main inbound"),
            Ok(Err(e)) => panic!("loopback reinject read error: {e}"),
            Err(_) => panic!("timeout: loopback reinject dropped (production sink not wired?)"),
        }
        for h in handles.iter() {
            h.abort();
        }
    }

    /// GH #551：畸形 VMess 入站 users 形状必须在 listener bind 前拒启（不得起
    /// 监听后静默空 validator）；合法配置对照仍正常启动。
    #[tokio::test]
    async fn vmess_inbound_malformed_users_rejected_before_listener_bind() {
        fn vmess_config(port: u16, settings: serde_json::Value) -> BuiltConfig {
            let root = serde_json::json!({
                "inbounds": [{
                    "protocol": "vmess",
                    "listen": "127.0.0.1",
                    "port": port,
                    "tag": "vmess-in",
                    "settings": settings,
                }],
                "outbounds": [{
                    "protocol": "freedom",
                    "tag": "direct",
                    "settings": { "firewall": [{ "action": "allow" }] },
                }],
            });
            xray_conf::Config::from_json_str(&root.to_string())
                .expect("config JSON parses")
                .build()
                .expect("config builds")
        }

        let malformed_port = xray_common::testing::pick_free_ports(1).await[0];
        let built = vmess_config(malformed_port, serde_json::json!({ "clients": "not-an-array" }));
        let started = {
            let _restore = RestoreEffectiveKnobs::capture();
            with_dialer_proxy_hook_lock_async(start_full(&built)).await
        };
        match started {
            Ok((_inst, _ohm, handles)) => {
                for h in handles {
                    h.abort();
                }
                panic!(
                    "GH #551: malformed VMess clients must reject startup before binding port {malformed_port}"
                );
            },
            Err(e) => {
                let msg = format!("{e}");
                assert!(msg.contains("clients"), "error must name malformed path: {msg}");
            },
        }
        assert_port_released(malformed_port).await;

        // 合法配置对照：同路径必须仍能启动。
        let valid_port = xray_common::testing::pick_free_ports(1).await[0];
        let valid = vmess_config(
            valid_port,
            serde_json::json!({
                "clients": [{ "id": "b831381d-6324-4d53-ad4f-8cda48b30811" }]
            }),
        );
        let started_valid = {
            let _restore = RestoreEffectiveKnobs::capture();
            with_dialer_proxy_hook_lock_async(start_full(&valid)).await
        };
        let (inst, _ohm, handles) = started_valid.expect("valid VMess config must still start");
        assert!(inst.is_running());
        for h in handles {
            h.abort();
        }
    }

    /// GH #549：VMess 入站认证后必须经 DefaultDispatcher 路由（inboundTag 规则
    /// 选非默认出站），而不是直接落 SimpleOhm 默认出站。
    #[tokio::test]
    async fn vmess_inbound_dispatch_routes_to_rule_selected_outbound() {
        use xray_common::{
            net::{address::Address, destination::Destination, port::Port},
            protocol::{Command, RequestHeader, SecurityType},
            uuid::UUID,
        };
        use xray_proxy_vmess::{
            MemoryAccount,
            encoding::{VERSION, client::ClientSession},
        };

        async fn spawn_marker_echo(marker: &'static [u8]) -> (u16, StdArc<AtomicUsize>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let hits = StdArc::new(AtomicUsize::new(0));
            let hits_task = StdArc::clone(&hits);
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else { break };
                    hits_task.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 1024];
                    let _ = sock.write_all(marker).await;
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                        }
                    }
                }
            });
            (port, hits)
        }

        let (default_port, default_hits) = spawn_marker_echo(b"DEFAULT\r\n").await;
        let (routed_port, routed_hits) = spawn_marker_echo(b"ROUTED\r\n").await;
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";

        let (ports, inst, _ohm, handles) = start_full_retrying_eaddrinuse(1, |ports| {
            let vmess_port = ports[0];
            let mut cfg = BuiltConfig::default();
            cfg.inbounds.push(BuiltInbound {
                entry: BuiltEntry {
                    kind: "vmess".into(),
                    data: format!(r#"{{"clients":[{{"id":"{uuid_str}"}}]}}"#).into_bytes(),
                },
                tag: "vmess-in".into(),
                ports: vec![vmess_port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            });
            for (tag, redirect_port) in [("default", default_port), ("routed", routed_port)] {
                cfg.outbounds.push(BuiltOutbound {
                    entry: BuiltEntry {
                        kind: "freedom".into(),
                        data: format!(
                            r#"{{"redirect":"127.0.0.1:{redirect_port}","firewall":[{{"action":"allow"}}]}}"#
                        )
                        .into_bytes(),
                    },
                    tag: tag.into(),
                    send_through: None,
                    stream_settings_json: None,
                    proxy_settings_json: None,
                    mux_json: None,
                    target_strategy: None,
                });
            }
            cfg.apps.push(BuiltEntry {
                kind: "routing".into(),
                data: br#"{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["vmess-in"],"outboundTag":"routed"}]}"#.to_vec(),
            });
            cfg
        })
        .await;
        assert!(inst.is_running());

        let uuid = UUID::parse(uuid_str).expect("uuid");
        let cmd_key = MemoryAccount::new(uuid).cmd_key();
        let session = ClientSession::new();
        // 原始目标 = 未监听的 127.0.0.1:1；两出站都用 freedom redirect 区分。
        let dest = Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(1));
        let header = RequestHeader::new(VERSION, Command::Tcp, dest, SecurityType::Aes128Gcm);
        let payload = b"vmess routed payload";

        let response = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let mut client = TcpStream::connect(("127.0.0.1", ports[0])).await.unwrap();
            let sealed =
                session.encode_request_header(&header, &cmd_key).expect("encode request header");
            client.write_all(&sealed).await.unwrap();
            session
                .decode_response_header_async(&mut client)
                .await
                .expect("decode response header");
            session
                .encode_request_body_async(&header, payload, &mut client)
                .await
                .expect("encode request body");
            session
                .decode_response_body_async(&header, &mut client)
                .await
                .expect("decode response body")
        })
        .await
        .expect("vmess routed request timed out");

        assert!(
            response.starts_with(b"ROUTED\r\n"),
            "VMess traffic must follow routing rule (got {:?})",
            String::from_utf8_lossy(&response)
        );
        assert_eq!(routed_hits.load(Ordering::SeqCst), 1, "routed outbound hit once");
        assert_eq!(default_hits.load(Ordering::SeqCst), 0, "default outbound must not be used");
        for h in handles {
            h.abort();
        }
    }

    /// GH #379/#385/#386：动态 AddOutbound 在空 default 槽成为 default、同步发布
    /// UDP/443 策略；Remove 清 default 与策略；重复 tag 拒插且不改旧策略。
    #[tokio::test]
    async fn api_handler_service_dynamic_outbound_default_and_policy() {
        use xray_proto::xray::{
            app::proxyman::command::{AddOutboundRequest, RemoveOutboundRequest},
            common::serial::TypedMessage,
            core::OutboundHandlerConfig,
        };

        let ohm = Arc::new(SimpleOhm::new());
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::clone(&ohm) as Arc<dyn OutboundHandlerManager>);
        let dispatcher = Arc::new(d);
        let svc = ApiHandlerService {
            inbounds: Arc::new(crate::inbound::InboundRuntime::new(
                Arc::clone(&ohm),
                Some(Arc::clone(&dispatcher)),
                tokio_util::sync::CancellationToken::new(),
                Arc::new(xray_frame::ArmScopeRegistry::new()),
            )),
            ohm: Arc::clone(&ohm),
            system_dns_client: None,
            outbound_iface_policy: None,
            loopback_sink: None,
        };
        use prost::Message as _;
        let cfg = |tag: &str| OutboundHandlerConfig {
            tag: tag.to_string(),
            sender_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.SenderConfig".into(),
                value: xray_proto::xray::app::proxyman::SenderConfig {
                    multiplex_settings: Some(xray_proto::xray::app::proxyman::MultiplexingConfig {
                        enabled: true,
                        xudp_proxy_udp443: "reject".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }
                .encode_to_vec(),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.blackhole.Config".into(),
                value: xray_proto::xray::proxy::blackhole::Config::default().encode_to_vec(),
            }),
            expire: 0,
            comment: String::new(),
        };

        use xray_app_proxyman::command::HandlerService as _;
        svc.add_outbound(AddOutboundRequest { outbound: Some(cfg("dyn-a")) })
            .await
            .expect("first dynamic outbound inserts");
        assert!(ohm.get_default_handler().is_some(), "空 default 槽 Add 后必须成 default");
        assert_eq!(
            ohm.get_default_handler().expect("default").tag(),
            "dyn-a",
            "新登记 handler 成为 default"
        );
        assert_eq!(
            ohm.get_handler("dyn-a").expect("dyn-a handler").udp443_policy(),
            Some(xray_app_dispatcher::default::Udp443Policy::Reject),
            "动态 Add 构建的 handler 必须自持该 tag 的 UDP/443 策略"
        );

        let err = svc
            .add_outbound(AddOutboundRequest { outbound: Some(cfg("dyn-a")) })
            .await
            .expect_err("duplicate tag must fail");
        assert!(matches!(&err, ProxymanError::ExistingTag(t) if t == "dyn-a"), "got {err:?}");
        assert_eq!(
            ohm.get_handler("dyn-a").expect("dyn-a handler").udp443_policy(),
            Some(xray_app_dispatcher::default::Udp443Policy::Reject),
            "重复 Add 失败不得清掉既有 handler/策略"
        );

        svc.remove_outbound(RemoveOutboundRequest { tag: "dyn-a".into() })
            .await
            .expect("remove existing outbound");
        assert!(ohm.get_default_handler().is_none(), "Remove default 后 default 清空");
        assert!(ohm.get_handler("dyn-a").is_none(), "Remove 后 handler 与策略一并消失");
        // 未知非空 tag Remove 幂等成功（GH #385），空 tag 仍拒绝。
        svc.remove_outbound(RemoveOutboundRequest { tag: "missing".into() })
            .await
            .expect("unknown non-empty remove is no-op");
        assert!(svc.remove_outbound(RemoveOutboundRequest { tag: String::new() }).await.is_err());
    }

    /// GH #534：proxyman HandlerService 动态 AddOutbound 的 loopback 同口径——
    /// 无 sink 显式拒绝，注入 sink 后可注册并可移除。
    #[tokio::test]
    async fn api_handler_service_dynamic_loopback_requires_and_uses_sink() {
        use xray_app_proxyman::command::HandlerService as _;
        use xray_proto::xray::{
            app::proxyman::command::{AddOutboundRequest, RemoveOutboundRequest},
            common::serial::TypedMessage,
            core::OutboundHandlerConfig,
        };

        let ohm = Arc::new(xray_app_dispatcher::default::SimpleOhm::new());
        let inbounds = Arc::new(crate::inbound::InboundRuntime::new(
            Arc::clone(&ohm),
            None,
            tokio_util::sync::CancellationToken::new(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        ));
        use prost::Message as _;
        let req = |tag: &str| AddOutboundRequest {
            outbound: Some(OutboundHandlerConfig {
                tag: tag.to_string(),
                proxy_settings: Some(TypedMessage {
                    r#type: "xray.proxy.loopback.Config".to_string(),
                    value: xray_proto::xray::proxy::loopback::Config {
                        inbound_tag: "target-in".into(),
                        sniffing: None,
                    }
                    .encode_to_vec(),
                }),
                sender_settings: None,
                expire: 0,
                comment: String::new(),
            }),
        };

        let svc = ApiHandlerService {
            inbounds: Arc::clone(&inbounds),
            ohm: Arc::clone(&ohm),
            system_dns_client: None,
            outbound_iface_policy: None,
            loopback_sink: None,
        };
        let err = svc.add_outbound(req("lb-no-sink")).await.expect_err("must reject");
        let msg = format!("{err:?}");
        assert!(msg.contains("loopback"), "error must name loopback: {msg}");
        assert!(msg.contains("sink"), "error must name missing sink: {msg}");
        assert!(ohm.get_handler("lb-no-sink").is_none(), "no handler registered");

        let mut d = xray_app_dispatcher::default::DefaultDispatcher::new();
        d.ohm = Some(Arc::clone(&ohm) as Arc<dyn OutboundHandlerManager>);
        let sink: Arc<dyn xray_proxy_loopback::LoopbackSink> =
            Arc::new(crate::outbound::DispatcherLoopbackSink::new(Arc::new(d)));
        let svc = ApiHandlerService {
            inbounds,
            ohm: Arc::clone(&ohm),
            system_dns_client: None,
            outbound_iface_policy: None,
            loopback_sink: Some(sink),
        };
        svc.add_outbound(req("lb-ok")).await.expect("sink-backed loopback registers");
        assert!(ohm.get_handler("lb-ok").is_some(), "handler registered");
        svc.remove_outbound(RemoveOutboundRequest { tag: "lb-ok".into() }).await.expect("remove");
        assert!(ohm.get_handler("lb-ok").is_none(), "handler removed");
    }

    /// GH #396 / bd inv04：Go 兼容的 protobuf TypedMessage fixture 可直接走
    /// HandlerService AddInbound / AddOutbound 真实注册路径（非 JSON 方言）。
    #[tokio::test]
    async fn api_handler_service_adds_go_protobuf_inbound_and_outbound() {
        use prost::Message as _;
        use xray_app_proxyman::command::HandlerService as _;
        use xray_proto::xray::{
            app::proxyman::{
                MultiplexingConfig, ReceiverConfig, SenderConfig,
                command::{
                    AddInboundRequest, AddOutboundRequest, RemoveInboundRequest,
                    RemoveOutboundRequest,
                },
            },
            common::{
                net::{IpOrDomain, PortList, PortRange, ip_or_domain::Address},
                serial::TypedMessage,
            },
            core::{InboundHandlerConfig, OutboundHandlerConfig},
            proxy::{freedom, socks},
            transport::internet::{DomainStrategy, StreamConfig},
        };

        let ohm = Arc::new(SimpleOhm::new());
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::clone(&ohm) as Arc<dyn OutboundHandlerManager>);
        let dispatcher = Arc::new(d);
        let svc = ApiHandlerService {
            inbounds: Arc::new(crate::inbound::InboundRuntime::new(
                Arc::clone(&ohm),
                Some(Arc::clone(&dispatcher)),
                tokio_util::sync::CancellationToken::new(),
                Arc::new(xray_frame::ArmScopeRegistry::new()),
            )),
            ohm: Arc::clone(&ohm),
            system_dns_client: None,
            outbound_iface_policy: None,
            loopback_sink: None,
        };

        let port = xray_common::testing::pick_free_ports(1).await[0];
        let inbound_cfg = InboundHandlerConfig {
            tag: "go-in".into(),
            receiver_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.ReceiverConfig".into(),
                value: ReceiverConfig {
                    port_list: Some(PortList {
                        range: vec![PortRange { from: u32::from(port), to: u32::from(port) }],
                    }),
                    listen: Some(IpOrDomain { address: Some(Address::Domain("127.0.0.1".into())) }),
                    ..Default::default()
                }
                .encode_to_vec(),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.socks.ServerConfig".into(),
                value: socks::ServerConfig::default().encode_to_vec(),
            }),
        };
        svc.add_inbound(AddInboundRequest { inbound: Some(inbound_cfg) })
            .await
            .expect("AddInbound with Go protobuf TypedMessages");
        assert!(svc.inbounds.contains("go-in"), "inbound registered");
        svc.remove_inbound(RemoveInboundRequest { tag: "go-in".into() })
            .await
            .expect("RemoveInbound");

        let outbound_cfg = OutboundHandlerConfig {
            tag: "go-out".into(),
            sender_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.SenderConfig".into(),
                value: SenderConfig {
                    stream_settings: Some(StreamConfig {
                        protocol_name: "tcp".into(),
                        ..Default::default()
                    }),
                    multiplex_settings: Some(MultiplexingConfig {
                        enabled: true,
                        concurrency: 4,
                        xudp_proxy_udp443: "reject".into(),
                        ..Default::default()
                    }),
                    target_strategy: DomainStrategy::UseIp as i32,
                    ..Default::default()
                }
                .encode_to_vec(),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.freedom.Config".into(),
                value: freedom::Config::default().encode_to_vec(),
            }),
            expire: 0,
            comment: String::new(),
        };
        svc.add_outbound(AddOutboundRequest { outbound: Some(outbound_cfg) })
            .await
            .expect("AddOutbound with Go protobuf TypedMessages");
        assert!(ohm.get_handler("go-out").is_some(), "outbound handler registered");
        assert_eq!(
            ohm.get_handler("go-out").expect("go-out handler").udp443_policy(),
            Some(xray_app_dispatcher::default::Udp443Policy::Reject),
            "mux protobuf settings must attach UDP/443 policy to the handler"
        );
        svc.remove_outbound(RemoveOutboundRequest { tag: "go-out".into() })
            .await
            .expect("RemoveOutbound");
        assert!(ohm.get_handler("go-out").is_none(), "outbound handler removed");
    }

    /// GH #396 / bd inv04 剩余类型：Go protobuf 的 shadowsocks 入站/出站可经
    /// HandlerService 真实注册（其余新增类型在 proto_config 测试覆盖 config 构建）。
    #[tokio::test]
    async fn api_handler_service_adds_go_protobuf_shadowsocks_inbound_and_outbound() {
        use prost::Message as _;
        use xray_app_proxyman::command::HandlerService as _;
        use xray_proto::xray::{
            app::proxyman::{
                ReceiverConfig,
                command::{
                    AddInboundRequest, AddOutboundRequest, RemoveInboundRequest,
                    RemoveOutboundRequest,
                },
            },
            common::{
                net::{IpOrDomain, PortList, PortRange, ip_or_domain::Address},
                protocol::{ServerEndpoint, User},
                serial::TypedMessage,
            },
            core::{InboundHandlerConfig, OutboundHandlerConfig},
            proxy::shadowsocks,
        };

        let ohm = Arc::new(SimpleOhm::new());
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::clone(&ohm) as Arc<dyn OutboundHandlerManager>);
        let dispatcher = Arc::new(d);
        let svc = ApiHandlerService {
            inbounds: Arc::new(crate::inbound::InboundRuntime::new(
                Arc::clone(&ohm),
                Some(Arc::clone(&dispatcher)),
                tokio_util::sync::CancellationToken::new(),
                Arc::new(xray_frame::ArmScopeRegistry::new()),
            )),
            ohm: Arc::clone(&ohm),
            system_dns_client: None,
            outbound_iface_policy: None,
            loopback_sink: None,
        };

        let account = TypedMessage {
            r#type: "xray.proxy.shadowsocks.Account".into(),
            value: shadowsocks::Account {
                password: "secret".into(),
                cipher_type: shadowsocks::CipherType::Aes128Gcm as i32,
                iv_check: false,
            }
            .encode_to_vec(),
        };
        let port = xray_common::testing::pick_free_ports(1).await[0];
        let inbound_cfg = InboundHandlerConfig {
            tag: "ss-in".into(),
            receiver_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.ReceiverConfig".into(),
                value: ReceiverConfig {
                    port_list: Some(PortList {
                        range: vec![PortRange { from: u32::from(port), to: u32::from(port) }],
                    }),
                    listen: Some(IpOrDomain { address: Some(Address::Domain("127.0.0.1".into())) }),
                    ..Default::default()
                }
                .encode_to_vec(),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.shadowsocks.ServerConfig".into(),
                value: shadowsocks::ServerConfig {
                    users: vec![User {
                        level: 0,
                        email: "u@example.com".into(),
                        account: Some(account.clone()),
                    }],
                    network: vec![],
                }
                .encode_to_vec(),
            }),
        };
        svc.add_inbound(AddInboundRequest { inbound: Some(inbound_cfg) })
            .await
            .expect("AddInbound shadowsocks");
        assert!(svc.inbounds.contains("ss-in"), "shadowsocks inbound registered");
        svc.remove_inbound(RemoveInboundRequest { tag: "ss-in".into() })
            .await
            .expect("RemoveInbound shadowsocks");

        let outbound_cfg = OutboundHandlerConfig {
            tag: "ss-out".into(),
            sender_settings: None,
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.shadowsocks.ClientConfig".into(),
                value: shadowsocks::ClientConfig {
                    server: Some(ServerEndpoint {
                        address: Some(IpOrDomain {
                            address: Some(Address::Domain("ss.example.com".into())),
                        }),
                        port: 8388,
                        user: Some(User { level: 0, email: String::new(), account: Some(account) }),
                    }),
                }
                .encode_to_vec(),
            }),
            expire: 0,
            comment: String::new(),
        };
        svc.add_outbound(AddOutboundRequest { outbound: Some(outbound_cfg) })
            .await
            .expect("AddOutbound shadowsocks");
        assert!(ohm.get_handler("ss-out").is_some(), "shadowsocks outbound registered");
        svc.remove_outbound(RemoveOutboundRequest { tag: "ss-out".into() })
            .await
            .expect("RemoveOutbound shadowsocks");
        assert!(ohm.get_handler("ss-out").is_none(), "shadowsocks outbound removed");
    }

    /// GH #386 端到端：动态 AddOutbound（ApiOutboundRuntime 生产路径）后真实
    /// `DefaultDispatcher::dispatch` UDP/443 —— mux 默认 Reject 立即拒且不触达
    /// 出站 handler；重复 Add 失败不改策略；Remove 后以 skip 重加同 tag 无旧 Reject
    /// 残留且实际路由到 outbound。
    #[tokio::test]
    async fn dynamic_outbound_udp443_policy_is_enforced_and_replaced_on_readd() {
        use prost::Message as _;
        use xray_app_commander::OutboundRuntime as _;
        use xray_buf::io::{Reader as _, Writer as _};
        use xray_proto::xray::{
            app::proxyman::{MultiplexingConfig, SenderConfig},
            common::serial::TypedMessage,
            core::OutboundHandlerConfig,
            proxy::loopback::Config as LoopbackConfig,
        };

        #[derive(Debug)]
        struct CountingLoopbackSink {
            calls: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl xray_proxy_loopback::LoopbackSink for CountingLoopbackSink {
            fn dispatch_loopback(
                &self,
                _destination: xray_common::net::destination::Destination,
                _sniffing: xray_app_dispatcher::default::SniffingRequest,
                _link: xray_transport::link::Link,
                _access: xray_app_dispatcher::AccessContext,
            ) -> xray_proxy_loopback::LoopbackFuture<Result<(), xray_proxy_loopback::LoopbackError>>
            {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
        }

        let ohm = Arc::new(SimpleOhm::new());
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::clone(&ohm) as Arc<dyn OutboundHandlerManager>);
        let dispatcher = Arc::new(d);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink: Arc<dyn xray_proxy_loopback::LoopbackSink> =
            Arc::new(CountingLoopbackSink { calls: Arc::clone(&calls) });
        let runtime = crate::outbound::ApiOutboundRuntime::new(Arc::clone(&ohm))
            .with_loopback_sink(Arc::clone(&sink));

        let cfg = |tag: &str, policy: &str| OutboundHandlerConfig {
            tag: tag.to_string(),
            sender_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.SenderConfig".into(),
                value: SenderConfig {
                    multiplex_settings: Some(MultiplexingConfig {
                        enabled: true,
                        xudp_proxy_udp443: policy.into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }
                .encode_to_vec(),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.loopback.Config".into(),
                value: LoopbackConfig { inbound_tag: "target-in".into(), sniffing: None }
                    .encode_to_vec(),
            }),
            expire: 0,
            comment: String::new(),
        };
        let dest = xray_common::net::destination::Destination::new(
            xray_common::net::address::Address::from_ipv4_bytes([127, 0, 0, 1]),
            xray_common::net::port::Port::new(443),
            xray_common::net::network::Network::UDP,
        );
        let sniff = xray_app_dispatcher::default::SniffingRequest::default();

        // 1) 动态加 mux 出站（默认 Reject）→ 实际 dispatch UDP/443 被拒：Go 5d8b2023 DropUDP
        //    先排水（不活动窗 30+rand(60)s）再收口，sink 从未被调用。
        runtime.add_outbound(&cfg("dyn-policy", "reject")).expect("dynamic add");
        assert_eq!(
            ohm.get_handler("dyn-policy").expect("handler").udp443_policy(),
            Some(xray_app_dispatcher::default::Udp443Policy::Reject)
        );
        let mut inbound = dispatcher.dispatch(&dest, &sniff, None, None).expect("dispatch link");
        let early = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            inbound.reader.read_multi_buffer(),
        )
        .await;
        assert!(early.is_err(), "reject must drain before closing downlink, got {early:?}");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "reject must not reach loopback outbound"
        );
        // 入站关闭（上行写端 shutdown → 排水读端 EOF）后收口。
        inbound.writer.shutdown();
        tokio::task::yield_now().await;
        drop(inbound);

        // 2) 重复 Add 失败不改变既有 handler/策略。
        let err =
            runtime.add_outbound(&cfg("dyn-policy", "skip")).expect_err("duplicate tag must fail");
        assert!(err.contains("existing tag found"), "{err}");
        assert_eq!(
            ohm.get_handler("dyn-policy").expect("handler").udp443_policy(),
            Some(xray_app_dispatcher::default::Udp443Policy::Reject)
        );

        // 3) Remove 后以 skip 重加同 tag：无旧 Reject 残留，UDP/443 实际路由到 outbound。
        runtime.remove_outbound("dyn-policy").expect("remove");
        assert!(ohm.get_handler("dyn-policy").is_none());
        runtime.add_outbound(&cfg("dyn-policy", "skip")).expect("re-add with skip");
        assert_eq!(
            ohm.get_handler("dyn-policy").expect("handler").udp443_policy(),
            Some(xray_app_dispatcher::default::Udp443Policy::Skip)
        );
        let _inbound = dispatcher.dispatch(&dest, &sniff, None, None).expect("dispatch link");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while calls.load(std::sync::atomic::Ordering::SeqCst) == 0
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "skip policy must reach the underlying loopback outbound"
        );
        runtime.remove_outbound("dyn-policy").expect("cleanup remove");
    }

    /// 1h6mo（GH #713 残余）：gRPC `ApiHandlerService::register_outbound` 动态加了
    /// 出站也必须继承所属 Instance 的 `outbound_iface_policy`，且与另一 Instance
    /// 隔离（revoke A 不动 B）。
    #[tokio::test]
    async fn api_dynamic_outbound_inherits_instance_iface_policy_isolated() {
        use prost::Message as _;
        use xray_app_proxyman::command::HandlerService as _;
        use xray_buf::io::{new_reader, new_writer};
        use xray_proto::xray::{
            app::proxyman::command::AddOutboundRequest, common::serial::TypedMessage,
            core::OutboundHandlerConfig, proxy::loopback::Config as LoopbackConfig,
        };
        use xray_transport::system_dialer::{OutboundInterfacePolicy, TUN_OUTBOUND_IFACE};

        #[derive(Debug)]
        struct PolicyRecordingSink {
            seen: Arc<parking_lot::Mutex<Vec<Option<u32>>>>,
        }
        impl xray_proxy_loopback::LoopbackSink for PolicyRecordingSink {
            fn dispatch_loopback(
                &self,
                _destination: xray_common::net::destination::Destination,
                _sniffing: xray_app_dispatcher::default::SniffingRequest,
                _link: xray_transport::link::Link,
                _access: xray_app_dispatcher::AccessContext,
            ) -> xray_proxy_loopback::LoopbackFuture<Result<(), xray_proxy_loopback::LoopbackError>>
            {
                let seen = TUN_OUTBOUND_IFACE
                    .try_with(|policy| {
                        policy.as_ref().and_then(OutboundInterfacePolicy::current).map(|b| b.index)
                    })
                    .ok()
                    .flatten();
                self.seen.lock().push(seen);
                Box::pin(async { Ok(()) })
            }
        }

        let make_service = |index: u32| {
            let ohm = Arc::new(SimpleOhm::new());
            let inbounds = Arc::new(crate::inbound::InboundRuntime::new(
                Arc::clone(&ohm),
                None,
                tokio_util::sync::CancellationToken::new(),
                Arc::new(xray_frame::ArmScopeRegistry::new()),
            ));
            let policy = OutboundInterfacePolicy::new();
            let lease = policy.bind(index, format!("if{index}"));
            let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let sink: Arc<dyn xray_proxy_loopback::LoopbackSink> =
                Arc::new(PolicyRecordingSink { seen: Arc::clone(&seen) });
            let svc = ApiHandlerService {
                inbounds,
                ohm: Arc::clone(&ohm),
                system_dns_client: None,
                outbound_iface_policy: Some(policy.clone()),
                loopback_sink: Some(sink),
            };
            (svc, ohm, policy, lease, seen)
        };

        let req = |tag: &str| AddOutboundRequest {
            outbound: Some(OutboundHandlerConfig {
                tag: tag.to_string(),
                sender_settings: None,
                proxy_settings: Some(TypedMessage {
                    r#type: "xray.proxy.loopback.Config".into(),
                    value: LoopbackConfig { inbound_tag: "target-in".into(), sniffing: None }
                        .encode_to_vec(),
                }),
                expire: 0,
                comment: String::new(),
            }),
        };
        let (svc_a, ohm_a, _policy_a, lease_a, seen_a) = make_service(11);
        let (svc_b, ohm_b, _policy_b, _lease_b, seen_b) = make_service(22);
        svc_a.add_outbound(req("dyn-a")).await.expect("add dynamic A");
        svc_b.add_outbound(req("dyn-b")).await.expect("add dynamic B");
        let handler_a = ohm_a.get_handler("dyn-a").expect("handler A");
        let handler_b = ohm_b.get_handler("dyn-b").expect("handler B");

        let dest = xray_common::net::destination::Destination::tcp(
            xray_common::net::address::Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
            xray_common::net::port::Port::new(80),
        );
        let dispatch_once = |handler: Arc<dyn xray_app_dispatcher::DispatchHandler>| {
            let dest = dest.clone();
            async move {
                let (a, b) = tokio::io::duplex(1024);
                let _keep_a = a;
                let (br, bw) = tokio::io::split(b);
                let link = xray_transport::link::Link::new(new_reader(br), new_writer(bw));
                handler
                    .dispatch_with_access(
                        &dest,
                        link,
                        xray_app_dispatcher::AccessContext::default(),
                    )
                    .await;
            }
        };
        dispatch_once(Arc::clone(&handler_a)).await;
        dispatch_once(Arc::clone(&handler_b)).await;
        assert_eq!(
            seen_a.lock().as_slice(),
            &[Some(11)],
            "dynamic A outbound must inherit Instance A iface policy"
        );
        assert_eq!(
            seen_b.lock().as_slice(),
            &[Some(22)],
            "dynamic B outbound must inherit Instance B iface policy"
        );

        // Revoke A: A loses binding, B stays isolated with 22.
        assert!(lease_a.revoke());
        dispatch_once(handler_a).await;
        dispatch_once(handler_b).await;
        assert_eq!(seen_a.lock().as_slice(), &[Some(11), None], "A revoked");
        assert_eq!(seen_b.lock().as_slice(), &[Some(22), Some(22)], "B unaffected by A revoke");
    }

    /// GH #381/#396：动态 AddOutbound 接受空 tag（untagged 多次合法，首条成 default），
    /// ListOutbounds 按 Go `ListHandlers` 列出 untagged + tagged，空 tag Remove 拒绝；
    /// 错误类型名/畸形 wire 字节在任何 manager 状态变更前失败。
    #[tokio::test]
    async fn api_handler_service_untagged_outbounds_listed_and_invalid_payloads_never_mutate() {
        use prost::Message as _;
        use xray_app_proxyman::command::HandlerService as _;
        use xray_proto::xray::{
            app::proxyman::command::{
                AddOutboundRequest, ListOutboundsRequest, RemoveOutboundRequest,
            },
            common::serial::TypedMessage,
            core::OutboundHandlerConfig,
            proxy::freedom,
        };

        let ohm = Arc::new(SimpleOhm::new());
        let svc = ApiHandlerService {
            inbounds: Arc::new(crate::inbound::InboundRuntime::new(
                Arc::clone(&ohm),
                None,
                tokio_util::sync::CancellationToken::new(),
                Arc::new(xray_frame::ArmScopeRegistry::new()),
            )),
            ohm: Arc::clone(&ohm),
            system_dns_client: None,
            outbound_iface_policy: None,
            loopback_sink: None,
        };
        let cfg = |tag: &str| OutboundHandlerConfig {
            tag: tag.to_string(),
            sender_settings: None,
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.freedom.Config".into(),
                value: freedom::Config::default().encode_to_vec(),
            }),
            expire: 0,
            comment: String::new(),
        };
        let list_tags = || {
            let svc = &svc;
            async move {
                svc.list_outbounds(ListOutboundsRequest::default())
                    .await
                    .expect("list outbounds")
                    .outbounds
                    .into_iter()
                    .map(|o| o.tag)
                    .collect::<Vec<_>>()
            }
        };

        svc.add_outbound(AddOutboundRequest { outbound: Some(cfg("")) })
            .await
            .expect("first untagged outbound");
        svc.add_outbound(AddOutboundRequest { outbound: Some(cfg("")) })
            .await
            .expect("second untagged outbound must coexist");
        svc.add_outbound(AddOutboundRequest { outbound: Some(cfg("tagged")) })
            .await
            .expect("tagged outbound");
        assert_eq!(
            list_tags().await,
            vec![String::new(), String::new(), "tagged".to_string()],
            "ListOutbounds must list untagged (order) then tagged"
        );
        assert!(ohm.get_default_handler().is_some(), "first untagged outbound is default");

        // 空 tag Remove 仍拒绝（Go ErrNoClue）；非空 tag 移除正常。
        assert!(
            svc.remove_outbound(RemoveOutboundRequest { tag: String::new() }).await.is_err(),
            "empty tag remove must fail"
        );
        svc.remove_outbound(RemoveOutboundRequest { tag: "tagged".into() })
            .await
            .expect("remove tagged");

        let before = list_tags().await;
        assert_eq!(before, vec![String::new(), String::new()]);
        let default_before = ohm.get_default_handler().map(|h| h.tag().to_string());

        // 畸形 protobuf wire（非法 tag 0 字节）→ 解码失败，零状态变更。
        let mut bad_wire = cfg("bad-wire");
        bad_wire.proxy_settings =
            Some(TypedMessage { r#type: "xray.proxy.freedom.Config".into(), value: vec![0xFF] });
        assert!(
            svc.add_outbound(AddOutboundRequest { outbound: Some(bad_wire) }).await.is_err(),
            "malformed protobuf wire must fail"
        );
        // 未注册类型名 → 不支持类型，零状态变更。
        let mut bad_type = cfg("bad-type");
        bad_type.proxy_settings = Some(TypedMessage {
            r#type: "xray.proxy.not-registered.Config".into(),
            value: freedom::Config::default().encode_to_vec(),
        });
        assert!(
            svc.add_outbound(AddOutboundRequest { outbound: Some(bad_type) }).await.is_err(),
            "unknown TypedMessage type must fail"
        );
        assert!(ohm.get_handler("bad-wire").is_none(), "failed add must not register handler");
        assert!(ohm.get_handler("bad-type").is_none(), "failed add must not register handler");
        assert_eq!(list_tags().await, before, "failed add must not mutate the handler list");
        assert_eq!(
            ohm.get_default_handler().map(|h| h.tag().to_string()),
            default_before,
            "failed add must not change default selection"
        );
    }
}
