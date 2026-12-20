//! Commander 核心：Service 注册框架。
//!
//! 对应 Go `app/commander/commander.go` + `service.go`：
//! - [`Service`] trait：gRPC service 元数据接口（Go 隐式 interface，`Register(*grpc.Server)`
//!   单方法）
//! - [`Commander`] struct：service 容器 + 配置载体（tag/listen）
//! - [`GrpcServerRegistrar`] trait：上层注入的注册器（屏蔽 tonic 等具体实现）
//!
//! ## Rust 化策略（与 P4-4 proxyman / P4-7 stats 一致）
//!
//! - **不引入 tonic**：gRPC server 注册逻辑留 trait，由上层（`xray-core` main）注入 具体实现（封装
//!   tonic `ServerBuilder` 等）
//! - **TypedMessage 解码留 trait**：Go 用全局 `common.RegisterConfig` 注册表 +
//!   `rawConfig.GetInstance()`；Rust 端无副作用全局，由上层显式创建 Service 实例 并通过
//!   [`Commander::add_service`] 注册
//! - **Commander 仅是配置 + service 容器**：实际 gRPC server 启动 / listen / outbound handler
//!   注册全部留 trait + stub（依赖 transport 全链路）

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use parking_lot::{Mutex, RwLock};
use skeleton_infra::fx::{FxScope, Spawned, TaskError};
use xray_features::{Feature, FeatureError};

use crate::{
    error::{CommanderError, log_error, log_warning},
    grpc,
    server::OutboundHandlerRegistry,
};

/// 关闭等待后台 gRPC serve task 终止的默认预算（GH #491，对齐默认停机预算）。
const COMMANDER_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Commander 配置。对应 Go `app/commander/config.proto::Config`。
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// Outbound handler 的 tag（标识 API 流量出口）。
    /// 对应 Go `Config.Tag`。
    pub tag: String,
    /// 监听地址（`Some("127.0.0.1:8080")` / `Some("/path/to/unix.sock")`）。
    /// `None` 表示走 outbound 模式（通过 OutboundHandler 接收连接）。
    /// 对应 Go `Config.Listen`。
    ///
    /// **TCP 形态只许 loopback**（bd tbva2）：此面是 Rust 特有扩展（Go 只有 inband
    /// 模式，门在路由规则），起的 gRPC server **无鉴权无 TLS**，`0.0.0.0`/`[::]`/
    /// 任意网卡地址会在启动期被拒（`parse_listen_spec` 的 loopback 门）。远程管理
    /// 走 SSH 隧道到本机 loopback，或用 Unix socket（权限由文件系统给）。
    pub listen: Option<String>,
    /// Service 配置列表（TypedMessage stub）。
    /// 对应 Go `Config.Service []TypedMessage`。
    pub service_configs: Vec<TypedMessageConfig>,
}

/// TypedMessage 配置载体（对应 Go `xray.common.serial.TypedMessage`）。
///
/// Commander 不直接解码，由上层按 `type_url` 路由到对应 factory 创建 Service 实例。
#[derive(Debug, Clone)]
pub struct TypedMessageConfig {
    /// Proto 类型 URL（如 `type.googleapis.com/xray.app.stats.command.Config`）。
    pub type_url: String,
    /// Proto 编码 payload。
    pub value: Vec<u8>,
}

impl TypedMessageConfig {
    /// 新建。
    #[must_use]
    pub fn new(type_url: impl Into<String>, value: Vec<u8>) -> Self {
        Self { type_url: type_url.into(), value }
    }
}

// ---------------------------------------------------------------------------
// Service trait
// ---------------------------------------------------------------------------

/// Commander service 接口。对应 Go `app/commander.Service` interface。
///
/// Go 原接口仅含 `Register(*grpc.Server)` 单方法。Rust 端去掉 grpc.Server
/// 直接依赖，改为提供元数据（name/type_url），具体注册逻辑由
/// [`GrpcServerRegistrar`] 实现决定。
///
/// 每个 app crate（stats/log/proxyman command 等）实现此 trait 暴露自身。
pub trait Service: Send + Sync {
    /// Service 名（调试用）。
    fn name(&self) -> &str;

    /// Service 的 proto type URL（与 TypedMessage.type_url 对应）。
    fn type_url(&self) -> &str;
}

// ---------------------------------------------------------------------------
// GrpcServerRegistrar trait
// ---------------------------------------------------------------------------

/// gRPC server 注册器接口。
///
/// 屏蔽具体 gRPC 实现（tonic / 自研），由上层（如 `xray-core` main）注入。
/// Commander 的 [`Commander::start_with_registrar`] 调用此 trait 把每个
/// [`Service`] 注册到底层 server。
pub trait GrpcServerRegistrar: Send + Sync {
    /// 注册 service。
    ///
    /// 实现应将 service 转换为具体 gRPC service descriptor 并注册到内部 server。
    fn register(&mut self, service: &dyn Service) -> Result<(), CommanderError>;
}

/// Noop 注册器（测试 / 占位用）。
///
/// 不实际注册，仅记录 type_url 列表。用于验证编排流程。
#[derive(Debug, Default)]
pub struct NoopRegistrar {
    /// 已注册的 type_url 列表（测试断言用）。
    pub registered: Vec<String>,
}

impl NoopRegistrar {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl GrpcServerRegistrar for NoopRegistrar {
    fn register(&mut self, service: &dyn Service) -> Result<(), CommanderError> {
        let url = service.type_url();
        tracing::debug!("NoopRegistrar: register `{url}`");
        self.registered.push(url.to_string());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ReflectionService
// ---------------------------------------------------------------------------

/// gRPC reflection service 占位。对应 Go `reflectionService struct{}`。
///
/// 标准实现：上层注入时调用 `tonic_reflection::server::Builder` 注册。
#[derive(Debug, Default, Clone, Copy)]
pub struct ReflectionService;

impl ReflectionService {
    /// Service type URL（与 Go `(*ReflectionConfig)(nil)` 注册名对应）。
    pub const TYPE_URL: &'static str = "xray.app.commander.ReflectionConfig";

    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Service for ReflectionService {
    fn name(&self) -> &str {
        "reflection"
    }

    fn type_url(&self) -> &str {
        Self::TYPE_URL
    }
}

/// HandlerService 占位 Service（编排/诊断用）。
///
/// 对应 Go `xray.app.proxyman.command.Config`。实际 gRPC HandlerService 由
/// [`crate::grpc`] 在 `Feature::start` 时注册（`build_router`），此 marker 仅用于
/// Commander 的 service 容器记录，使 `service_count` / `services()` 反映配置声明。
#[derive(Debug, Default, Clone, Copy)]
pub struct HandlerServiceMarker;

impl HandlerServiceMarker {
    /// Service type URL（对应 Go `(*proxymancommand.Config)(nil)` 注册名）。
    pub const TYPE_URL: &'static str = "xray.app.proxyman.command.Config";

    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Service for HandlerServiceMarker {
    fn name(&self) -> &str {
        "handler_service"
    }

    fn type_url(&self) -> &str {
        Self::TYPE_URL
    }
}

/// Go `infra/conf/api.go:29-42` 认可的六服务名 type_url 集合。
///
/// `ApiConfig.services` 声明的服务决定 [`Commander`] `Feature::start` 实际暴露的
/// gRPC service 面（Go `Commander.Start` 只注册 `config.Service` 列举的服务，
/// 未声明 = 不暴露）。
pub mod api_services {
    /// HandlerService（Go `handlerservice.Config`）。
    pub const HANDLER: &str = super::HandlerServiceMarker::TYPE_URL;
    /// ReflectionService（Go `commander.ReflectionConfig`）。
    pub const REFLECTION: &str = super::ReflectionService::TYPE_URL;
    /// LoggerService（Go `log/command.Config`）。
    pub const LOGGER: &str = "xray.app.log.command.Config";
    /// StatsService（Go `stats/command.Config`）。
    pub const STATS: &str = "xray.app.stats.command.Config";
    /// RoutingService（Go `router/command.Config`）。
    pub const ROUTING: &str = "xray.app.router.command.Config";
    /// ObservatoryService（Go `core/app/observatory/command.Config`）。
    pub const OBSERVATORY: &str = "xray.core.app.observatory.command.Config";
}

/// 配置声明的 command service marker（Logger/Stats/Routing/Observatory）。
///
/// 对应 Go `serial.ToTypedMessage(&xxx.Config{})` 的 TypedMessage 条目。实际
/// gRPC 实现由装配层注入后端（`set_*_service`），marker 仅记录配置声明，
/// 供 `serve_grpc` 门控实际暴露面。
#[derive(Debug, Clone, Copy)]
pub struct DeclaredServiceMarker {
    name: &'static str,
    type_url: &'static str,
}

impl DeclaredServiceMarker {
    /// 用服务名 + type_url 构造。
    #[must_use]
    pub fn new(name: &'static str, type_url: &'static str) -> Self {
        Self { name, type_url }
    }
}

impl Service for DeclaredServiceMarker {
    fn name(&self) -> &str {
        self.name
    }

    fn type_url(&self) -> &str {
        self.type_url
    }
}

// ---------------------------------------------------------------------------
// Commander
// ---------------------------------------------------------------------------

/// Commander 容器。对应 Go `app/commander.Commander struct`。
///
/// 持有配置（tag/listen）+ services list + running 状态。
/// gRPC server 实例由 [`GrpcServerRegistrar`] 实现持有，Commander 不直接持有
/// `*grpc.Server`（Go 端依赖 tonic 不可在 P4 阶段引入）。
pub struct Commander {
    tag: String,
    listen: Option<String>,
    services: RwLock<Vec<Arc<dyn Service>>>,
    running: AtomicBool,
    /// start/close 串行闸（GH #696）：单靠 `running` CAS 挡不住「A 在 setup 中 →
    /// B close 复位 → C start 再占位」——两代 serve 同时在跑、后者覆盖前者的 task
    /// 句柄。占位→setup、复位→拆除各自整段持锁，任意时刻至多一代。
    /// 锁跨 bind / spawn / registrar 回调持有：注入的 registrar 或 handler 回调里
    /// 禁重入同一 Commander 的 start / close（现状生产实现不回调）。
    lifecycle: Mutex<()>,
    /// HandlerService gRPC 操作的共享 handler 注册中心。
    handler_registry: Arc<OutboundHandlerRegistry>,
    /// gRPC server 后台 task 句柄（listen 模式启动后持有，close 时 abort）。
    /// B6（bd t975）：任务经 FxScope 托管（坑约束 5），句柄为 Spawned（abort 语义同）。
    grpc_task: Mutex<Option<Spawned<()>>>,
    /// B6（bd t975）：gRPC serve 任务唯一托管口（坑约束 5）。scope 随 Commander
    /// drop 兜底 abort；显式停机仍走 close() 的 handle.abort()（语义不变）。
    fx: Arc<FxScope>,
    /// 当前一代 gRPC serve task 的优雅停机信号（GH #491）：同步 close 只发信号
    /// 请求停止；终局等待由 [`Self::close_async`] / `Instance::close_async` 负责。
    serve_shutdown: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    /// 已请求停止、等待终局确认的 serve task 句柄（GH #491）：同步 close 入槽
    /// 不阻塞，`close_async` 取出做有界 await。
    stopped_task: Mutex<Option<Spawned<()>>>,
    /// 可选的 StatsService gRPC 后端（注入后、且 `services` 声明了 StatsService
    /// 时注册到 tonic server）。`RwLock` 支持上层在 `Arc<Commander>` 上注入。
    stats_service: RwLock<Option<Arc<dyn xray_app_stats::command::StatsService>>>,
    /// 可选的 RoutingService gRPC 后端（注入后、且声明时注册到 tonic server）。
    routing_service: RwLock<Option<Arc<xray_app_router::command::RoutingService>>>,
    /// 可选的 ObservatoryService gRPC 后端（注入后、且声明时注册到 tonic server）。
    observatory_service: RwLock<Option<Arc<dyn xray_app_observatory::command::ObservatoryService>>>,
    /// 生产 outbound 运行时（bd ze3）：HandlerService 操作真实 SimpleOhm。
    /// `RwLock` 支持上层在 `Arc<Commander>` 上注入（get_feature 后 set）。
    outbound_runtime: RwLock<Option<Arc<dyn crate::grpc::OutboundRuntime>>>,
    /// LoggerService gRPC 后端（bd ze3）：DefaultLogService → LogInstance::restart。
    logger_service: RwLock<Option<Arc<dyn xray_app_log::command::LogService>>>,
    /// DispatchHandler 注册器（bd pa7）：outbound 模式下把 commander 的
    /// outbound handler 注册进生产 outbound manager（SimpleOhm）。
    dispatch_registrar: RwLock<Option<Arc<dyn crate::server::DispatchRegistrar>>>,
    /// proxyman 领域 HandlerService（bd 7iqw）：inbound 7 op + alter_outbound 委托。
    handler_service: RwLock<Option<Arc<dyn xray_app_proxyman::command::HandlerService>>>,
    /// outbound 模式的 listener（start 后存在；close 时关闭以终止 serve）。
    outbound_listener: RwLock<Option<Arc<crate::server::OutboundListenerImpl>>>,
    /// 本次 outbound 模式注册进出站表的 handler（teardown 时置 closed；只关自己
    /// 这一代，同 tag 已被后一代替换时不影响新 handler）。
    outbound_handler: RwLock<Option<Arc<crate::server::OutboundHandlerImpl>>>,
    /// 本次 unix listen 绑定并拥有的文件系统 socket 守卫（GH #585）；close/回滚
    /// 时 unlink（仅当路径仍是本 listener 创建的 inode）。抽象 socket 不设守卫。
    #[cfg(unix)]
    unix_socket: Mutex<Option<Arc<OwnedUnixSocket>>>,
}

impl Commander {
    /// 新建空 Commander。对应 Go `NewCommander(ctx, config)` 中 config 字段提取部分。
    ///
    /// Go 中 `ctx` 用于 `core.RequireFeatures` 获取 `outbound.Manager`，
    /// Rust 端 outbound handler 注入由 [`crate::outbound`] trait stub 处理，
    /// 不通过 ctx。
    #[must_use]
    pub fn new(tag: impl Into<String>, listen: Option<String>) -> Self {
        Self {
            tag: tag.into(),
            listen,
            services: RwLock::new(Vec::new()),
            running: AtomicBool::new(false),
            lifecycle: Mutex::new(()),
            handler_registry: Arc::new(OutboundHandlerRegistry::new()),
            grpc_task: Mutex::new(None),
            serve_shutdown: Mutex::new(None),
            stopped_task: Mutex::new(None),
            fx: Arc::new(FxScope::new()),
            stats_service: RwLock::new(None),
            routing_service: RwLock::new(None),
            observatory_service: RwLock::new(None),
            outbound_runtime: RwLock::new(None),
            logger_service: RwLock::new(None),
            dispatch_registrar: RwLock::new(None),
            handler_service: RwLock::new(None),
            outbound_listener: RwLock::new(None),
            outbound_handler: RwLock::new(None),
            #[cfg(unix)]
            unix_socket: Mutex::new(None),
        }
    }

    /// 从 [`Config`] 构造（不解码 TypedMessage，仅复制 tag/listen/service_configs 元数据）。
    ///
    /// Service 实例创建由上层负责（依赖具体 factory），通过 [`Self::add_service`] 注册。
    #[must_use]
    pub fn from_config(config: Config) -> Self {
        let c = Self::new(config.tag, config.listen);
        // service_configs 不在此解码（Go 用全局注册表 + CreateObject，Rust 无副作用全局）
        // 上层应基于 config.service_configs 创建 Service 实例后 add_service
        c
    }

    /// Outbound handler tag。
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// 监听地址（`None` 走 outbound 模式）。
    pub fn listen(&self) -> Option<&str> {
        self.listen.as_deref()
    }

    /// 注入 StatsService gRPC 后端。`&self`（内部 RwLock）：上层在
    /// `Arc<Commander>` 上注入；仅当 `services` 声明 StatsService 时实际暴露。
    pub fn set_stats_service(&self, service: Arc<dyn xray_app_stats::command::StatsService>) {
        *self.stats_service.write() = Some(service);
    }

    /// 注入 RoutingService gRPC 后端。`&self`（内部 RwLock）。
    pub fn set_routing_service(&self, service: Arc<xray_app_router::command::RoutingService>) {
        *self.routing_service.write() = Some(service);
    }

    /// 注入 ObservatoryService gRPC 后端。`&self`（内部 RwLock）。
    pub fn set_observatory_service(
        &self,
        service: Arc<dyn xray_app_observatory::command::ObservatoryService>,
    ) {
        *self.observatory_service.write() = Some(service);
    }

    /// 注入生产 outbound 运行时（bd ze3）。`&self`（内部 RwLock）：
    /// 上层经 `instance.get_feature::<Commander>()` 拿到 `Arc` 后、`start()` 前注入。
    pub fn set_outbound_runtime(&self, runtime: Arc<dyn crate::grpc::OutboundRuntime>) {
        *self.outbound_runtime.write() = Some(runtime);
    }

    /// 注入 LoggerService gRPC 后端（bd ze3，`DefaultLogService` → LogInstance::restart）。
    pub fn set_logger_service(&self, service: Arc<dyn xray_app_log::command::LogService>) {
        *self.logger_service.write() = Some(service);
    }

    /// 注入 DispatchHandler 注册器（bd pa7）。`&self`（内部 RwLock）：
    /// outbound 模式 start 前注入，commander 把自身 handler 注册进 SimpleOhm。
    /// outbound 模式缺失即启动失败（GH #587）。
    pub fn set_dispatch_registrar(&self, reg: Arc<dyn crate::server::DispatchRegistrar>) {
        *self.dispatch_registrar.write() = Some(reg);
    }

    /// 注入 proxyman 领域 HandlerService（bd 7iqw）：inbound 7 op + alter_outbound
    /// gRPC 委托（Go `handlerServer` 的 ihm/ohm）。
    pub fn set_handler_service(
        &self,
        service: Arc<dyn xray_app_proxyman::command::HandlerService>,
    ) {
        *self.handler_service.write() = Some(service);
    }

    /// 添加 service。返回是否成功（type_url 重复时拒绝）。
    /// 对应 Go `c.services = append(c.services, service)`，加去重保护。
    pub fn add_service(&self, service: Arc<dyn Service>) -> bool {
        let mut services = self.services.write();
        let type_url = service.type_url();
        if services.iter().any(|s| s.type_url() == type_url) {
            log_warning(format!("service `{type_url}` already registered, ignored"));
            return false;
        }
        services.push(service);
        true
    }

    /// 按 type_url 移除 service。返回是否找到并移除。
    pub fn remove_service(&self, type_url: &str) -> bool {
        let mut services = self.services.write();
        let before = services.len();
        services.retain(|s| s.type_url() != type_url);
        services.len() != before
    }

    /// 当前已注册 service 列表（克隆 Arc 引用）。
    pub fn services(&self) -> Vec<Arc<dyn Service>> {
        self.services.read().clone()
    }

    /// service 数量。
    pub fn service_count(&self) -> usize {
        self.services.read().len()
    }

    /// 是否运行中。对应 Go 隐含的 `c.server != nil` 状态。
    pub fn running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// HandlerService gRPC 操作的共享 handler 注册中心引用。
    ///
    /// 上层（如 dispatcher）可获取此 registry，使 gRPC add/remove outbound 影响
    /// 实际路由。当前 Commander 内部独占使用。
    pub fn handler_registry(&self) -> Arc<OutboundHandlerRegistry> {
        Arc::clone(&self.handler_registry)
    }

    /// 启动 Commander：把所有 service 注册到 registrar，标记 running=true。
    ///
    /// 对应 Go `Commander.Start()`：
    /// 1. 创建 grpc.Server（由 registrar 实现持有）
    /// 2. 调用每个 service.Register(server)
    /// 3. 监听 listen / 注册 outbound handler（依赖 transport 全链路，留 stub）
    ///
    /// **未实现部分**（依赖上层 + transport）：
    /// - `internet.ListenSystem`：TCP/Unix socket 监听
    /// - `ohm.AddHandler`：注册 Outbound handler（接收 API 连接）
    /// - `server.Serve(listener)`：实际 gRPC serve 循环
    ///
    /// 这些由上层 `xray-core` main 注入完成。
    pub fn start_with_registrar<R: GrpcServerRegistrar>(
        &self,
        registrar: &mut R,
    ) -> Result<(), CommanderError> {
        self.start_transaction(|| {
            // 注册每个 service
            let services = self.services.read().clone();
            for s in &services {
                registrar.register(s.as_ref())?;
            }

            // listen 模式判断
            match &self.listen {
                Some(addr) => {
                    tracing::info!("commander would listen on `{addr}` (actual bind deferred)");
                },
                None => {
                    tracing::info!(
                        "commander in outbound mode (tag=`{}`) — no listen address configured",
                        self.tag
                    );
                },
            }
            Ok(())
        })
    }

    /// start 的事务骨架（两个 start 入口共用，GH #696）：占位 running → 执行
    /// `setup`；setup 失败 ⇒ 走 `close` 同一条拆除路径回收本次创建的资源、复位
    /// running、返回原错误——失败的 start 不留「running=true 但没有 listener」的
    /// 僵尸，同一实例可直接重试。真正运行中时幂等（no-op `Ok`）。
    fn start_transaction(
        &self,
        setup: impl FnOnce() -> Result<(), CommanderError>,
    ) -> Result<(), CommanderError> {
        let _lifecycle = self.lifecycle.lock();
        if self.running.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            log_warning("commander already running, start is no-op");
            return Ok(());
        }
        match setup() {
            Ok(()) => Ok(()),
            Err(err) => {
                self.running.store(false, Ordering::SeqCst);
                match self.teardown() {
                    Ok(Some(handle)) => {
                        // 启动失败无异步等待者：显式取消兜底，并留待后续 close_async 确认。
                        handle.abort();
                        if let Some(previous) = self.stopped_task.lock().replace(handle) {
                            previous.abort();
                        }
                    },
                    Ok(None) => {},
                    Err(teardown) => log_error(format!(
                        "commander start rollback hit an error (tag=`{}`): {teardown}",
                        self.tag
                    )),
                }
                Err(err)
            },
        }
    }

    /// 启动 gRPC server（三种模式，对应 Go `Commander.Start` commander.go:64-116）。
    ///
    /// 1. **TCP listen**：`router.serve(addr)` 后台 task；
    /// 2. **Unix listen**（`/`/`@` 前缀）：`UnixListener` + `serve_with_incoming` （Go
    ///    commander.go:81-82；tokio UDS 仅 unix 平台可用）；
    /// 3. **outbound 模式**（listen=None）：`OutboundListenerImpl` +
    ///    `OutboundHandlerImpl`（DispatchHandler，dispatch Link → cnc conn → listener）注册进注入的
    ///    dispatch registrar（SimpleOhm），gRPC serve 循环从 listener accept（Go
    ///    commander.go:101-115）。
    ///
    /// **必须在 tokio runtime 上下文中调用**（`Feature::start` 已保证）。
    fn serve_grpc(&self) -> Result<(), CommanderError> {
        // bd dnw3：services 声明集 = 暴露面 allowlist。对应 Go
        // `Commander.Start`（commander.go:67-69）只注册 `config.Service`
        // 列举的服务——未声明不暴露（Go infra/conf/api.go `Services []string`
        // 六服务名 → TypedMessage 列表）。后端注入（Some）与声明（marker）
        // 双条件同时满足才注册。
        let declared = |url: &str| self.services().iter().any(|s| s.type_url() == url);
        let enable_reflection = declared(api_services::REFLECTION);
        let enable_handler = declared(api_services::HANDLER);
        // bd lu37q：声明了服务但后端未注入 = 装配缺口，**启动即失败**（Go
        // `app/router/command:139-147` 等 `RequireFeatures(callback, false)` +
        // `common.Must`：拿不到 feature 直接 panic = 进程退出）。
        // 旧实现 `.then(|| backend).flatten()` 静默吞 None → 声明的服务恒
        // UNIMPLEMENTED，而后端实现齐全（routing 8 op / observatory 全无入口）。
        //
        // `backend_of` 同时承担「声明集 = 暴露面 allowlist」的老语义：未声明 →
        // None（不暴露），声明了但后端缺失 → 记入 `missing`。
        fn backend_of<T: Clone>(
            declared: bool,
            name: &'static str,
            slot: &RwLock<Option<T>>,
            missing: &mut Vec<&'static str>,
        ) -> Option<T> {
            if !declared {
                return None;
            }
            let value = slot.read().clone();
            if value.is_none() {
                missing.push(name);
            }
            value
        }
        let mut missing: Vec<&'static str> = Vec::new();
        let logger = backend_of(
            declared(api_services::LOGGER),
            "LoggerService",
            &self.logger_service,
            &mut missing,
        );
        let stats = backend_of(
            declared(api_services::STATS),
            "StatsService",
            &self.stats_service,
            &mut missing,
        );
        let routing = backend_of(
            declared(api_services::ROUTING),
            "RoutingService",
            &self.routing_service,
            &mut missing,
        );
        let observatory = backend_of(
            declared(api_services::OBSERVATORY),
            "ObservatoryService",
            &self.observatory_service,
            &mut missing,
        );
        if !missing.is_empty() {
            // 报错文案带声明集与服务名：用户按 Go 文档声明了服务却没后端，必须
            // 立刻看见「声明的服务不存在」而不是拿到恒 UNIMPLEMENTED。
            return Err(CommanderError::ServiceNotRegistered { services: missing.join(", ") });
        }
        if !enable_handler
            && logger.is_none()
            && stats.is_none()
            && routing.is_none()
            && observatory.is_none()
            && !enable_reflection
        {
            tracing::warn!(
                "commander gRPC server exposes no services (services list empty or undeclared)"
            );
        }
        let router = grpc::build_router(
            Arc::clone(&self.handler_registry),
            enable_handler,
            enable_reflection,
            self.handler_service.read().clone(),
            self.outbound_runtime.read().clone(),
            logger,
            stats,
            routing,
            observatory,
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        match self.listen.as_deref().map(grpc::parse_listen_spec) {
            // TCP listen 模式
            Some(Ok(grpc::ListenSpec::Tcp(addr))) => {
                // bd 99n3：bind 同步上抛（对齐 Go commander.go:85-91——ListenSystem
                // 失败 LogErrorInner + return err，即 feature start 失败 = fatal 面；
                // 此前 bind 藏在 tonic serve 内，spawn 后才异步 ERROR、admin 端口
                // 被占不上升）。listening INFO 移到 bind 成功后（Go commander.go:92
                // 同序）。serve_grpc 是同步 fn：std bind + from_std（Feature::start
                // 契约保证 runtime 上下文；unix 分支 tokio UnixListener::bind 同为
                // 同步语义）。
                let std_listener = std::net::TcpListener::bind(addr).map_err(|e| {
                    CommanderError::InvalidListenAddr {
                        addr: addr.to_string(),
                        reason: format!("bind tcp: {e}"),
                    }
                })?;
                std_listener.set_nonblocking(true).map_err(|e| {
                    CommanderError::InvalidListenAddr {
                        addr: addr.to_string(),
                        reason: format!("set nonblocking: {e}"),
                    }
                })?;
                let listener = tokio::net::TcpListener::from_std(std_listener).map_err(|e| {
                    CommanderError::InvalidListenAddr {
                        addr: addr.to_string(),
                        reason: format!("convert tcp listener: {e}"),
                    }
                })?;
                tracing::info!("commander gRPC server listening on {addr} (tag=`{}`)", self.tag);
                // 优雅停机信号（GH #491）：close 发信号停 accept；终局确认走 close_async。
                let shutdown = async move {
                    let mut rx = shutdown_rx;
                    let _ = rx.wait_for(|stopped| *stopped).await;
                };
                let Some(handle) = xray_frame::compat::spawn_tracked_graceful(
                    &self.fx,
                    &xray_frame::compat::log(),
                    "commander grpc serve",
                    async move {
                        if let Err(e) = router
                            .serve_with_incoming_shutdown(
                                tonic::codegen::tokio_stream::wrappers::TcpListenerStream::new(
                                    listener,
                                ),
                                shutdown,
                            )
                            .await
                        {
                            tracing::error!("commander gRPC server exited with error: {e}");
                        }
                    },
                ) else {
                    return Err(CommanderError::GrpcServerFailed(
                        "gRPC serve task spawn rejected".to_string(),
                    ));
                };
                *self.serve_shutdown.lock() = Some(shutdown_tx);
                *self.grpc_task.lock() = Some(handle);
                Ok(())
            },
            // Unix domain socket listen 模式（Go commander.go:81-82）。
            // tokio 的 UnixListener 仍仅 unix 平台（cfg_net_unix = unix+feature=net），
            // 不暴露给 Windows——虽然 Win10 1803+ 底层有 AF_UNIX，但 tokio 不包装。
            // 此处给 Windows 提供更明确的运行期提示，d0yi：明确指出要换 TCP 或
            // 切到 WSL 监听 unix 路径（d0yi：之前是裸错"requires unix platform"
            // 但没有任何 next-step 指引）。
            #[cfg(unix)]
            Some(Ok(grpc::ListenSpec::Unix(path))) => {
                let (listener, owned_socket) =
                    bind_unix_listener(&path).map_err(|e| CommanderError::InvalidListenAddr {
                        addr: path.clone(),
                        reason: format!("bind unix socket: {e}"),
                    })?;
                // bind 成功后立刻登记守卫：后续任何失败回滚/close 都经 teardown 回收
                // 本 listener 创建的路径（GH #585）。
                *self.unix_socket.lock() = owned_socket.clone();
                tracing::info!(
                    "commander gRPC server listening on unix:{path} (tag=`{}`)",
                    self.tag
                );
                let shutdown = async move {
                    let mut rx = shutdown_rx;
                    let _ = rx.wait_for(|stopped| *stopped).await;
                };
                let Some(handle) = xray_frame::compat::spawn_tracked_graceful(
                    &self.fx,
                    &xray_frame::compat::log(),
                    "commander grpc serve",
                    async move {
                        if let Err(e) = router
                            .serve_with_incoming_shutdown(
                                tonic::codegen::tokio_stream::wrappers::UnixListenerStream::new(
                                    listener,
                                ),
                                shutdown,
                            )
                            .await
                        {
                            tracing::error!("commander gRPC server exited with error: {e}");
                        }
                        // serve 正常/异常终止都回收本次绑定的路径（幂等；close 已回收
                        // 时为 no-op）。
                        if let Some(socket) = owned_socket {
                            socket.remove();
                        }
                    },
                ) else {
                    return Err(CommanderError::GrpcServerFailed(
                        "gRPC serve task spawn rejected".to_string(),
                    ));
                };
                *self.serve_shutdown.lock() = Some(shutdown_tx);
                *self.grpc_task.lock() = Some(handle);
                Ok(())
            },
            // d0yi：Windows 走更明确的 next-step 指引——要么改 listen 为 TCP/pipe，
            // 要么在 WSL 中跑 Rust server 监听 unix 路径；裸 cfg(unix) 拒绝没指引。
            #[cfg(not(unix))]
            Some(Ok(grpc::ListenSpec::Unix(path))) => Err(CommanderError::InvalidListenAddr {
                addr: path,
                reason: "commander unix listen not supported on Windows: \
                        tokio::net::UnixListener is unix-only. Use listen: 127.0.0.1:port \
                        (TCP) or run inside WSL/Linux."
                    .into(),
            }),
            Some(Err(reason)) => Err(CommanderError::InvalidListenAddr {
                addr: self.listen.clone().unwrap_or_default(),
                reason,
            }),
            // outbound 模式：cnc dispatch → OutboundListener → gRPC serve
            None => {
                // GH #587：outbound 模式没有出站注册器就没有生产路由——缺失依赖
                // 必须启动期报错（Go RequireFeatures(outbound.Manager)），不是 warn。
                let reg = self.dispatch_registrar.read().clone().ok_or_else(|| {
                    CommanderError::MissingDispatchRegistrar { tag: self.tag.clone() }
                })?;
                let listener = Arc::new(crate::server::OutboundListenerImpl::new());
                let handler = Arc::new(crate::server::OutboundHandlerImpl::new(
                    self.tag.clone(),
                    Arc::clone(&listener),
                ));
                handler.start()?;
                *self.outbound_handler.write() = Some(Arc::clone(&handler));
                // Go commander.go:108-110：RemoveHandler 旧 tag（忽略错误）后 AddHandler。
                let _ = reg.remove_dispatch_handler(&self.tag);
                reg.add_dispatch_handler(&self.tag, handler)?;
                let incoming = grpc::ListenerIncoming::new(Arc::clone(&listener));
                tracing::info!(
                    "commander gRPC server serving via outbound handler (tag=`{}`)",
                    self.tag
                );
                let shutdown = async move {
                    let mut rx = shutdown_rx;
                    let _ = rx.wait_for(|stopped| *stopped).await;
                };
                let Some(handle) = xray_frame::compat::spawn_tracked_graceful(
                    &self.fx,
                    &xray_frame::compat::log(),
                    "commander grpc serve",
                    async move {
                        if let Err(e) =
                            router.serve_with_incoming_shutdown(incoming, shutdown).await
                        {
                            tracing::error!("commander gRPC server exited with error: {e}");
                        }
                    },
                ) else {
                    return Err(CommanderError::GrpcServerFailed(
                        "gRPC serve task spawn rejected".to_string(),
                    ));
                };
                *self.outbound_listener.write() = Some(listener);
                *self.serve_shutdown.lock() = Some(shutdown_tx);
                *self.grpc_task.lock() = Some(handle);
                Ok(())
            },
        }
    }

    /// 拆除本代 start 创建的资源（`close` 与 start 失败回滚共用，GH #696）。
    ///
    /// 返回刚请求停止、尚未确认终局的 serve task 句柄（GH #491）：同步路径
    /// 只发优雅停机信号并归还资源；终局确认留给 `close_async` 有界 await。
    fn teardown(&self) -> Result<Option<Spawned<()>>, CommanderError> {
        // unix：同步回收本 listener 创建的文件系统 socket 路径（Go
        // `net.UnixListener` unlink-on-close，GH #585）；先于等待终止确保 close
        // 返回时路径已消失、原地可立即重绑。
        #[cfg(unix)]
        if let Some(socket) = self.unix_socket.lock().take() {
            socket.remove();
        }
        // outbound 模式：先关本次 handler（置 closed + 关 listener），同 tag 已被
        // 后一代替换时只关自己这一代，不影响新登记的 handler。再关 listener
        //（幂等；accept 返回 None → serve_with_incoming 结束）。
        if let Some(handler) = self.outbound_handler.write().take() {
            handler.close()?;
        }
        use crate::outbound::OutboundListener as _;
        if let Some(listener) = self.outbound_listener.write().take() {
            listener.close()?;
        }
        // 确定性停机序：先关 outbound listener（拒新）→ 发 tonic 优雅停机信号
        // → 句柄交回调用方 await（超时由 close_async 走 abort 兜底）。
        if let Some(shutdown) = self.serve_shutdown.lock().take() {
            let _ = shutdown.send(true);
        }
        let handle = self.grpc_task.lock().take();
        if handle.is_some() {
            tracing::info!("commander gRPC server stop requested (tag=`{}`)", self.tag);
        }
        Ok(handle)
    }

    /// 关闭 Commander（同步）。对应 Go `Commander.Close()` 的“请求停止”半段。
    ///
    /// 标记 running=false、关闭 outbound listener、发优雅停机信号；不阻塞等待
    /// 后台 gRPC serve task 终止（同步 `Feature::close` 在 current_thread
    /// runtime 内无法阻塞等待，否则自锁）。终局回执走 [`Self::close_async`] /
    /// `Instance::close_async` 的 async drain 段（GH #491）。
    pub fn close(&self) -> Result<(), CommanderError> {
        let _lifecycle = self.lifecycle.lock();
        let was_running =
            self.running.compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst);
        if was_running.is_err() {
            log_warning("commander not running, close is no-op");
            return Ok(());
        }
        if let Some(handle) = self.teardown()? {
            if let Some(previous) = self.stopped_task.lock().replace(handle) {
                // 上一代也尚未确认终局：显式取消请求（仍不阻塞）。
                previous.abort();
            }
        }
        tracing::info!("commander closed (tag=`{}`)", self.tag);
        Ok(())
    }

    /// 关闭 Commander 并等待后台 gRPC serve task 有界终止（GH #491）。
    ///
    /// 流程：发停机信号 → 优雅期等待 task 结束 → 超时则 abort 兜底 → 再确认
    /// task future 真正 drop（`fx.in_flight()==0`）。返回 `Ok` 时 listener/
    /// socket 已释放，可立即在同地址重启；超时未确认终止返回
    /// [`CommanderError::CloseTimeout`]（不把未终止报成关闭成功）。
    pub async fn close_async(&self) -> Result<(), CommanderError> {
        if self.running() {
            self.close()?;
        }
        let Some(handle) = self.stopped_task.lock().take() else {
            return Ok(());
        };
        match handle.join_timeout(COMMANDER_CLOSE_TIMEOUT).await {
            Ok(()) | Err(TaskError::Cancelled) => Ok(()),
            Err(TaskError::Panicked(msg)) => {
                log_error(format!(
                    "commander gRPC server task panicked while stopping (tag=`{}`): {msg}",
                    self.tag
                ));
                Ok(())
            },
            Err(TaskError::TimedOut) => {
                // join_timeout 已请求 abort；再绑定等待 in_flight 归零才算终局。
                let wait_aborted = async {
                    while self.fx.in_flight() != 0 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                };
                if tokio::time::timeout(COMMANDER_CLOSE_TIMEOUT, wait_aborted).await.is_err() {
                    return Err(CommanderError::CloseTimeout(COMMANDER_CLOSE_TIMEOUT));
                }
                log_warning(format!(
                    "commander gRPC graceful shutdown timed out; serve task aborted (tag=`{}`)",
                    self.tag
                ));
                Ok(())
            },
        }
    }
}

/// 本 listener 绑定并拥有的文件系统 unix socket 路径（GH #585）。
///
/// 清理前核对 dev/ino：路径已被另一进程替换时不动替身。抽象 socket 无文件系统
/// 节点，不建本守卫。
#[cfg(unix)]
struct OwnedUnixSocket {
    path: std::path::PathBuf,
    dev: u64,
    ino: u64,
    removed: AtomicBool,
}

#[cfg(unix)]
impl OwnedUnixSocket {
    fn from_bound_path(path: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("bound unix path is not a socket: {path}"),
            ));
        }
        Ok(Self {
            path: path.into(),
            dev: meta.dev(),
            ino: meta.ino(),
            removed: AtomicBool::new(false),
        })
    }

    /// 仅当路径仍是本 listener 创建的 socket inode 时删除（幂等）。
    fn remove(&self) {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        if self.removed.swap(true, Ordering::SeqCst) {
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(&self.path) else {
            return;
        };
        if meta.file_type().is_socket() && meta.dev() == self.dev && meta.ino() == self.ino {
            if let Err(e) = std::fs::remove_file(&self.path) {
                tracing::warn!("failed to remove unix socket {}: {e}", self.path.display());
            }
        }
    }
}

#[cfg(unix)]
impl Drop for OwnedUnixSocket {
    fn drop(&mut self) {
        self.remove();
    }
}

/// 绑定 commander 的 unix 监听（Go `net.Listen("unix", addr)` 语义）。
///
/// **仅 Linux** 把前导 `@` 翻译为抽象命名空间（`\0` 前缀，不落文件系统，进程退出即
/// 释放）；其他 unix 平台 `@name` 仍是普通相对路径文件名——与 Go 一致（`@`→NUL 的
/// 重写只存在于 `syscall` 的 Linux 实现，BSD 不翻译）。抽象名允许多实例共存（按名
/// 而非路径做身份），故 bind 成功不代表独占。
///
/// 文件系统路径返回 [`OwnedUnixSocket`] 守卫（close/任务终止时 unlink）；抽象 socket
/// 返回 `None`。
#[cfg(unix)]
fn bind_unix_listener(
    path: &str,
) -> std::io::Result<(tokio::net::UnixListener, Option<Arc<OwnedUnixSocket>>)> {
    #[cfg(target_os = "linux")]
    if let Some(name) = path.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
        let std_listener = std::os::unix::net::UnixListener::bind_addr(&addr)?;
        std_listener.set_nonblocking(true)?;
        return Ok((tokio::net::UnixListener::from_std(std_listener)?, None));
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    match OwnedUnixSocket::from_bound_path(path) {
        Ok(owned) => Ok((listener, Some(Arc::new(owned)))),
        Err(e) => {
            // 刚 bind 的路径必属本 listener；身份读取失败时退回直接清理。
            drop(listener);
            let _ = std::fs::remove_file(path);
            Err(e)
        },
    }
}

impl std::fmt::Debug for Commander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Commander")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("service_count", &self.service_count())
            .field("running", &self.running())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Feature trait impl（生产路径：start 启动 gRPC server）
// ---------------------------------------------------------------------------

/// Commander 作为 Feature：`start` 在配置的 listen 地址启动 gRPC server，
/// `close` abort 后台 serve task。
///
/// 这是 commander 接入 `Instance` 生命周期的生产路径（对应 Go `Commander.Start()`）。
/// `start_with_registrar` / `GrpcServerRegistrar` 仅用于测试 / 编排验证。
impl Feature for Commander {
    fn feature_name(&self) -> &'static str {
        "commander"
    }

    fn start(&self) -> xray_features::Result<()> {
        self.start_transaction(|| self.serve_grpc())
            .map_err(|e| FeatureError::StartFailed { name: "commander", message: e.to_string() })
    }

    fn close(&self) -> xray_features::Result<()> {
        Commander::close(self)
            .map_err(|e| FeatureError::CloseFailed { name: "commander", message: e.to_string() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试 Service 实现。
    #[derive(Debug)]
    struct StatsService;
    impl Service for StatsService {
        fn name(&self) -> &str {
            "stats"
        }

        fn type_url(&self) -> &str {
            "xray.app.stats.command.Config"
        }
    }

    #[derive(Debug)]
    struct LogService;
    impl Service for LogService {
        fn name(&self) -> &str {
            "log"
        }

        fn type_url(&self) -> &str {
            "xray.app.log.command.Config"
        }
    }

    fn make_stats() -> Arc<dyn Service> {
        Arc::new(StatsService)
    }
    fn make_log() -> Arc<dyn Service> {
        Arc::new(LogService)
    }

    // --- Config / TypedMessageConfig ---

    #[test]
    fn typed_message_config_new() {
        let tmc = TypedMessageConfig::new("type.googleapis.com/xray.Foo", vec![1, 2, 3]);
        assert_eq!(tmc.type_url, "type.googleapis.com/xray.Foo");
        assert_eq!(tmc.value, vec![1, 2, 3]);
    }

    #[test]
    fn config_default_empty() {
        let c = Config::default();
        assert!(c.tag.is_empty());
        assert!(c.listen.is_none());
        assert!(c.service_configs.is_empty());
    }

    // --- Service trait ---

    #[test]
    fn reflection_service_type_url() {
        assert_eq!(ReflectionService::TYPE_URL, "xray.app.commander.ReflectionConfig");
        let r = ReflectionService::new();
        assert_eq!(r.name(), "reflection");
        assert_eq!(r.type_url(), ReflectionService::TYPE_URL);
    }

    #[test]
    fn reflection_service_default_constructible() {
        let _r = ReflectionService;
    }

    #[test]
    fn service_trait_object_safe() {
        let s: Arc<dyn Service> = make_stats();
        assert_eq!(s.name(), "stats");
        assert_eq!(s.type_url(), "xray.app.stats.command.Config");
    }

    // --- Commander 构造 ---

    #[test]
    fn commander_new_listen_mode() {
        let c = Commander::new("api", Some("127.0.0.1:8080".into()));
        assert_eq!(c.tag(), "api");
        assert_eq!(c.listen(), Some("127.0.0.1:8080"));
        assert!(!c.running());
        assert_eq!(c.service_count(), 0);
    }

    #[test]
    fn commander_new_outbound_mode() {
        let c = Commander::new("api_out", None);
        assert_eq!(c.tag(), "api_out");
        assert!(c.listen().is_none());
    }

    #[test]
    fn commander_from_config_preserves_tag_listen() {
        let cfg = Config {
            tag: "t1".into(),
            listen: Some(":9999".into()),
            service_configs: vec![TypedMessageConfig::new("foo", vec![])],
        };
        let c = Commander::from_config(cfg);
        assert_eq!(c.tag(), "t1");
        assert_eq!(c.listen(), Some(":9999"));
        // service_configs 不在此解码，services list 仍空
        assert_eq!(c.service_count(), 0);
    }

    // --- add / remove service ---

    #[test]
    fn add_service_increments_count() {
        let c = Commander::new("t", None);
        assert!(c.add_service(make_stats()));
        assert_eq!(c.service_count(), 1);
    }

    #[test]
    fn add_service_duplicate_rejected() {
        let c = Commander::new("t", None);
        assert!(c.add_service(make_stats()));
        assert!(!c.add_service(make_stats()), "duplicate must be rejected");
        assert_eq!(c.service_count(), 1);
    }

    #[test]
    fn add_service_multiple_different() {
        let c = Commander::new("t", None);
        assert!(c.add_service(make_stats()));
        assert!(c.add_service(make_log()));
        assert_eq!(c.service_count(), 2);
    }

    #[test]
    fn remove_service_existing() {
        let c = Commander::new("t", None);
        c.add_service(make_stats());
        assert!(c.remove_service("xray.app.stats.command.Config"));
        assert_eq!(c.service_count(), 0);
    }

    #[test]
    fn remove_service_missing_returns_false() {
        let c = Commander::new("t", None);
        assert!(!c.remove_service("nope"));
    }

    #[test]
    fn services_returns_clone() {
        let c = Commander::new("t", None);
        c.add_service(make_stats());
        c.add_service(make_log());
        let v = c.services();
        assert_eq!(v.len(), 2);
        // 再次取不影响内部
        assert_eq!(c.service_count(), 2);
    }

    // --- start / close ---

    #[test]
    fn start_with_registrar_registers_all() {
        let c = Commander::new("t", None);
        c.add_service(make_stats());
        c.add_service(make_log());
        let mut reg = NoopRegistrar::new();
        c.start_with_registrar(&mut reg).unwrap();
        assert!(c.running());
        assert_eq!(reg.registered.len(), 2);
        assert!(reg.registered.contains(&"xray.app.stats.command.Config".into()));
        assert!(reg.registered.contains(&"xray.app.log.command.Config".into()));
    }

    #[test]
    fn start_idempotent_when_running() {
        let c = Commander::new("t", None);
        c.add_service(make_stats());
        let mut reg = NoopRegistrar::new();
        c.start_with_registrar(&mut reg).unwrap();
        assert!(c.running());
        // 二次 start 不报错，但不重复注册
        c.start_with_registrar(&mut reg).unwrap();
        assert_eq!(reg.registered.len(), 1, "second start must not re-register");
    }

    #[test]
    fn start_with_empty_services() {
        let c = Commander::new("t", None);
        let mut reg = NoopRegistrar::new();
        c.start_with_registrar(&mut reg).unwrap();
        assert!(c.running());
        assert!(reg.registered.is_empty());
    }

    #[test]
    fn close_marks_not_running() {
        let c = Commander::new("t", None);
        let mut reg = NoopRegistrar::new();
        c.start_with_registrar(&mut reg).unwrap();
        c.close().unwrap();
        assert!(!c.running());
    }

    #[test]
    fn close_idempotent_when_not_running() {
        let c = Commander::new("t", None);
        c.close().unwrap(); // 未启动时也 Ok
        assert!(!c.running());
    }

    #[test]
    fn restart_after_close() {
        let c = Commander::new("t", None);
        c.add_service(make_stats());
        let mut reg = NoopRegistrar::new();
        c.start_with_registrar(&mut reg).unwrap();
        c.close().unwrap();
        // 重启重新注册
        let mut reg2 = NoopRegistrar::new();
        c.start_with_registrar(&mut reg2).unwrap();
        assert!(c.running());
        assert_eq!(reg2.registered.len(), 1);
    }

    // --- Debug format ---

    #[test]
    fn debug_format() {
        let c = Commander::new("api", Some(":8080".into()));
        c.add_service(make_stats());
        let s = format!("{c:?}");
        assert!(s.contains("Commander"));
        assert!(s.contains("tag"));
        assert!(s.contains("api"));
        assert!(s.contains("service_count: 1"));
    }
    // --- NoopRegistrar ---

    #[test]
    fn noop_registrar_default_constructible() {
        let reg = NoopRegistrar::default();
        assert!(reg.registered.is_empty());
    }

    // --- Registrar error propagation ---

    /// 对每个 service 的 `register` 都报错的注册器（`GrpcServerRegistrar` 实现侧故障）。
    struct FailingRegistrar;
    impl GrpcServerRegistrar for FailingRegistrar {
        fn register(&mut self, service: &dyn Service) -> Result<(), CommanderError> {
            Err(CommanderError::Registrar(format!("fail on {}", service.type_url())))
        }
    }

    #[test]
    fn registrar_error_propagates() {
        let c = Commander::new("t", None);
        c.add_service(make_stats());
        let mut reg = FailingRegistrar;
        let err = c.start_with_registrar(&mut reg).unwrap_err();
        match err {
            CommanderError::Registrar(msg) => {
                assert!(msg.contains("xray.app.stats.command.Config"));
            },
            e => panic!("expected Registrar, got {e:?}"),
        }
        // GH #696：失败的 start 回滚本次尝试并复位 running。Go 没有 running 标志
        //（每次 `Start` 无条件重建 grpc.Server），不存在「失败后不可重试」的状态。
        assert!(!c.running(), "failed start must not leave running=true");
    }

    /// GH #696：register 失败后换一个能成功的 registrar 可重试，且确实重新注册。
    #[test]
    fn start_with_registrar_is_retryable_after_register_failure() {
        let c = Commander::new("t", None);
        c.add_service(make_stats());
        let mut failing = FailingRegistrar;
        assert!(c.start_with_registrar(&mut failing).is_err());
        let mut reg = NoopRegistrar::new();
        c.start_with_registrar(&mut reg).expect("start must be retryable after a failed register");
        assert!(c.running());
        assert_eq!(reg.registered.len(), 1, "retry must actually register the services");
    }

    // ===== bd pa7：outbound 模式（cnc dispatch → OutboundListener → gRPC）=====

    /// duplex 半边 → tonic channel 的 Service（一次连接）。
    /// `TokioIo` 适配 tokio AsyncRead/Write → hyper rt Read/Write。
    struct DuplexConnector {
        stream: Option<tokio::io::DuplexStream>,
    }

    impl tonic::codegen::Service<tonic::codegen::http::Uri> for DuplexConnector {
        type Error = String;
        type Future =
            std::future::Ready<Result<hyper_util::rt::TokioIo<tokio::io::DuplexStream>, String>>;
        type Response = hyper_util::rt::TokioIo<tokio::io::DuplexStream>;

        fn poll_ready(
            &mut self,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, _req: tonic::codegen::http::Uri) -> Self::Future {
            match self.stream.take() {
                Some(s) => std::future::ready(Ok(hyper_util::rt::TokioIo::new(s))),
                None => std::future::ready(Err("stream already taken".into())),
            }
        }
    }

    /// outbound 模式 e2e：dispatch Link → cnc conn → listener → tonic serve →
    /// gRPC client 完整往返（Go commander.go:101-115 + outbound.go:74-89）。
    #[tokio::test]
    async fn outbound_mode_serves_grpc_via_dispatch() {
        use std::sync::Arc;

        use xray_app_dispatcher::{OutboundHandlerManager as _, default::SimpleOhm};
        use xray_common::net::{
            address::Address, destination::Destination, network::Network, port::Port,
        };
        use xray_features::{Feature as _, stats::Manager as _};
        use xray_proto::xray::app::stats::command::{
            GetStatsRequest, stats_service_client::StatsServiceClient,
        };

        // 1. Commander outbound 模式 + SimpleOhm 注册器 + stats 后端
        let ohm = Arc::new(SimpleOhm::new());
        let stats_mgr = Arc::new(xray_app_stats::Manager::new_running());
        let counter = stats_mgr.register_counter("unit>>>test>>>counter").unwrap();
        counter.add(42);
        assert_eq!(counter.value(), 42, "local counter incremented");
        // bd dnw3：stats 后端仅在 services 声明 StatsService 时暴露——
        // 模拟 factory 解析 `services: ["StatsService"]` 后 add_service。
        let commander = Commander::new("api", None);
        assert!(commander.add_service(Arc::new(DeclaredServiceMarker::new(
            "StatsService",
            api_services::STATS,
        ))));
        commander.set_dispatch_registrar(Arc::new(crate::server::SimpleOhmDispatchRegistrar(
            Arc::clone(&ohm),
        )));
        commander.set_stats_service(Arc::new(xray_app_stats::command::DefaultStatsService::new(
            stats_mgr,
        )));
        commander.start().expect("commander start (outbound mode)");

        // 2. 模拟 dispatcher：duplex → Link → ohm 中注册的 api handler dispatch
        let (client_half, server_half) = tokio::io::duplex(64 * 1024);
        let (s_r, s_w) = tokio::io::split(server_half);
        let link = xray_transport::link::Link::new(
            xray_buf::io::new_reader(s_r),
            xray_buf::io::new_writer(s_w),
        );
        let handler = ohm.get_handler("api").expect("api handler registered in SimpleOhm");
        let dest = Destination::new(
            Address::new_domain("api.internal".to_string()),
            Port::new(0),
            Network::TCP,
        );
        #[allow(
            clippy::disallowed_methods,
            reason = "dispatch 与调用方解耦的后台投递（Go dispatch goroutine 直译）；显式脱管是设计：投递不等结果，寿命随该 gRPC 会话的 duplex 链路（bd hj3jf 裁定）"
        )]
        tokio::spawn(async move {
            handler.dispatch(&dest, link).await;
        });

        // 3. tonic gRPC client 经 duplex 打 StatsService.GetStats
        let channel = tonic::transport::Endpoint::from_static("http://localhost")
            .connect_with_connector(DuplexConnector { stream: Some(client_half) })
            .await
            .expect("channel over duplex");
        let mut client = StatsServiceClient::new(channel);
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client
                .get_stats(GetStatsRequest { name: "unit>>>test>>>counter".into(), reset: false }),
        )
        .await
        .expect("no timeout")
        .expect("GetStats ok")
        .into_inner();
        let stat = resp.stat.expect("stat present");
        assert_eq!(stat.value, 42);

        // 4. close：listener 关闭 + serve task abort
        commander.close().unwrap();
        assert!(!commander.running());
    }

    /// DispatchHandler 直投：dispatch 后 listener 有 pending 连接（未 serve 场景）。
    #[tokio::test]
    async fn dispatch_handler_delivers_conn_to_listener() {
        use std::sync::Arc;

        use xray_common::net::{
            address::Address, destination::Destination, network::Network, port::Port,
        };

        let listener = Arc::new(crate::server::OutboundListenerImpl::new());
        let handler = crate::server::OutboundHandlerImpl::new("api", Arc::clone(&listener));
        handler.start().unwrap();

        let (r, w) = tokio::io::duplex(64);
        let (s_r, s_w) = tokio::io::split(r);
        let (_cr, _cw) = tokio::io::split(w);
        let link = xray_transport::link::Link::new(
            xray_buf::io::new_reader(s_r),
            xray_buf::io::new_writer(s_w),
        );
        let dest =
            Destination::new(Address::new_domain("x".to_string()), Port::new(1), Network::TCP);
        let h2 = Arc::new(handler) as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        let mut fut = Box::pin(h2.dispatch(&dest, link));
        // 轮询 dispatch future（50ms 超时窗内 listener 收到连接；dispatch 本体
        // 阻塞等 conn 关闭，超时返回属预期）
        let _ = tokio::time::timeout(std::time::Duration::from_millis(50), fut.as_mut()).await;
        assert_eq!(listener.pending(), 1, "conn delivered to listener");
        drop(fut);
    }

    // ===== bd dnw3：services 声明集门控实际暴露面（Go api.go/Commander.Start）=====

    /// TOCTOU 加固：bind(:0)→drop→`Commander::start` 之间端口可能被并行测试/
    /// 其他进程抢占（Windows 10048 / Unix EADDRINUSE）——占用时换端口重试至
    /// 多 5 次。setup 收到本次候选端口构建 Commander，返回实际端口与就绪实例。
    async fn start_commander_retrying(setup: impl Fn(u16) -> Commander) -> (u16, Commander) {
        use xray_features::Feature as _;
        for _ in 0..5 {
            let port = xray_common::testing::pick_free_ports(1).await[0];
            let commander = setup(port);
            match commander.start() {
                Ok(()) => return (port, commander),
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("commander start: {e}"),
            }
        }
        panic!("commander start: EADDRINUSE persisted across 5 port retries");
    }

    /// 带 deadline 退避重试的 dial。
    ///
    /// bd 99n3 前：TCP listen 模式在 `tokio::spawn` 的任务里才 bind，spawn 返回
    /// ≠ listener 就绪（CI macos+ubuntu 首跑 Connection refused 实证）。bind 同步化
    /// 后 listener 在 start 返回前已 listen，重试仅兜 accept 循环启动窗口——
    /// 禁 sleep 固定等待，deadline 内指数退避。
    async fn dial_with_retry<T, F, Fut>(mut connect: F, what: &'static str) -> T
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, tonic::transport::Error>>,
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut backoff = std::time::Duration::from_millis(50);
        loop {
            match connect().await {
                Ok(client) => return client,
                Err(e) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "{what}: dial deadline exceeded (server never accepted): {e}"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(std::time::Duration::from_millis(500));
                },
            }
        }
    }

    fn stats_backend(value: i64) -> Arc<dyn xray_app_stats::command::StatsService> {
        use xray_features::stats::Manager as _;
        let mgr = Arc::new(xray_app_stats::Manager::new_running());
        let counter = mgr.register_counter("unit>>>gate>>>counter").unwrap();
        counter.add(value);
        let _: i64 = counter.value();
        Arc::new(xray_app_stats::command::DefaultStatsService::new(mgr))
    }

    /// 声明 StatsService + 注入后端 → GetStats 返回真实计数（API 可达）。
    #[tokio::test]
    async fn listen_mode_exposes_declared_stats_service() {
        use xray_proto::xray::app::stats::command::{
            GetStatsRequest, stats_service_client::StatsServiceClient,
        };

        let (port, commander) = start_commander_retrying(|port| {
            let commander = Commander::new("api", Some(format!("127.0.0.1:{port}")));
            assert!(commander.add_service(Arc::new(DeclaredServiceMarker::new(
                "StatsService",
                api_services::STATS,
            ))));
            commander.set_stats_service(stats_backend(42));
            commander
        })
        .await;
        let mut client = dial_with_retry(
            || StatsServiceClient::connect(format!("http://127.0.0.1:{port}")),
            "dial commander api",
        )
        .await;
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client
                .get_stats(GetStatsRequest { name: "unit>>>gate>>>counter".into(), reset: false }),
        )
        .await
        .expect("no timeout")
        .expect("GetStats ok (declared + backend present)")
        .into_inner();
        assert_eq!(resp.stat.expect("stat").value, 42);
        commander.close().unwrap();
    }

    /// bd 99n3：admin TCP 端口被占 → `Feature::start` 必 Err 且错误串携带地址
    /// 与 bind 原因。bind 同步上升 = 与入站同 fatal 面（Go commander.go:85-91
    /// ListenSystem 失败 return err），不再 spawn 后异步 ERROR 无人上升。
    #[tokio::test]
    async fn tcp_bind_failure_escalates_to_start_error() {
        use xray_features::Feature as _;

        let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = holder.local_addr().unwrap().port();
        let commander = Commander::new("api", Some(format!("127.0.0.1:{port}")));

        let err = commander.start().expect_err("occupied admin port must fail start");
        let msg = err.to_string();
        assert!(
            msg.contains("bind tcp") && msg.contains(&port.to_string()),
            "error must carry addr + bind reason, got: {msg}"
        );
    }

    /// 后端在场但未声明 StatsService → 服务不暴露（UNIMPLEMENTED）。
    /// 对应 Go：`services` 列表不含 statsservice 时 config.Service 无该条目。
    #[tokio::test]
    async fn listen_mode_hides_undeclared_stats_service() {
        use xray_proto::xray::app::stats::command::{
            GetStatsRequest, stats_service_client::StatsServiceClient,
        };

        let (port, commander) = start_commander_retrying(|port| {
            let commander = Commander::new("api", Some(format!("127.0.0.1:{port}")));
            // 只声明 HandlerService；stats 后端注入但不声明。
            assert!(commander.add_service(Arc::new(HandlerServiceMarker)));
            commander.set_stats_service(stats_backend(7));
            commander
        })
        .await;

        let mut client = dial_with_retry(
            || StatsServiceClient::connect(format!("http://127.0.0.1:{port}")),
            "dial commander api",
        )
        .await;
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client
                .get_stats(GetStatsRequest { name: "unit>>>gate>>>counter".into(), reset: false }),
        )
        .await
        .expect("no timeout")
        .expect_err("undeclared service must be unimplemented");
        assert_eq!(err.code(), tonic::Code::Unimplemented, "got: {err:?}");
        commander.close().unwrap();
    }

    /// 声明 StatsService 但后端未注入 → **启动失败**（bd lu37q：对齐 Go
    /// `RequireFeatures(..., false)` + `common.Must` 的 panic 语义）。
    /// 旧行为是"静默不注册"，声明的服务恒 UNIMPLEMENTED 而无人知晓。
    #[tokio::test]
    async fn listen_mode_declared_without_backend_fails_start() {
        use xray_features::Feature as _;

        let commander = Commander::new("api", Some("127.0.0.1:0".to_string()));
        assert!(commander.add_service(Arc::new(DeclaredServiceMarker::new(
            "StatsService",
            api_services::STATS,
        ))));
        // bind 用 :0，不会撞端口；失败必须来自缺失后端的门。
        let err = commander.start().expect_err("declared-but-backendless service must fail start");
        let msg = err.to_string();
        assert!(msg.contains("StatsService"), "error must name the service: {msg}");
        assert!(msg.contains("no backend injected"), "unexpected error: {msg}");
    }

    // ===== GH #696：失败的 start 事务化（回滚本次资源 + 复位 running，可重试）=====

    /// 等本实例的 serve task 归零（abort 是取消请求，任务体在下一个让渡点才
    /// 终止；5s 墙钟上限防挂死）。
    async fn wait_serve_tasks_reaped(commander: &Commander) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while commander.fx.in_flight() != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "leaked serve task(s): {} still in flight after close",
                commander.fx.in_flight()
            );
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    /// GH #696：admin TCP 端口被占 → start 失败 → 释放端口 → **同一实例**再次
    /// start 必须真正 bind 成功并 accept 真实连接。
    ///
    /// 旧行为：失败后 running 留 true，二次 start 走「already running」no-op
    /// 返回 Ok，但没有任何 listener（连接被拒）——直到显式 close 才能恢复。
    #[tokio::test]
    async fn tcp_bind_failure_rolls_back_so_start_is_retryable() {
        use xray_features::Feature as _;

        // 端口 TOCTOU：`drop(holder)` → commander bind 之间端口可能被并行测试抢占
        // ——被抢就换端口重来（Commander 的 listen 不可变，故每轮新建实例）。
        for _ in 0..5 {
            let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = holder.local_addr().unwrap().port();
            let commander = Commander::new("api", Some(format!("127.0.0.1:{port}")));

            let err = commander.start().expect_err("occupied admin port must fail start");
            assert!(err.to_string().contains("bind tcp"), "unexpected error: {err}");
            let running_after_failure = commander.running();
            drop(holder);

            match commander.start() {
                Ok(()) => {
                    // 真实连接：holder 已释放，端口只在本次 start 真正 bind 后才可连。
                    tokio::net::TcpStream::connect(("127.0.0.1", port))
                        .await
                        .expect("retry start must own a live listener (start was a no-op?)");
                    assert!(!running_after_failure, "failed start must not leave running=true");
                    commander.close().unwrap();
                    assert!(!commander.running());
                    return;
                },
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("commander start after freeing the port: {e}"),
            }
        }
        panic!("admin port was re-occupied by other tests 5 times in a row");
    }

    /// GH #696（unix socket 形态）：socket 路径被同名普通文件占住 → bind 失败 →
    /// running 复位 → 移除占位文件后同一实例重试成功并 accept 真实连接。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_bind_failure_rolls_back_so_start_is_retryable() {
        use xray_features::Feature as _;

        // PID 命名的临时目录可能撞上一轮测试的同名残留：先清再建。
        let dir = std::env::temp_dir().join(format!("xray-commander-696-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api.sock");
        let commander = Commander::new("api", Some(path.to_string_lossy().into_owned()));
        std::fs::write(&path, b"").unwrap();

        let err = commander.start().expect_err("occupied unix socket path must fail start");
        assert!(err.to_string().contains("bind unix socket"), "unexpected error: {err}");
        assert!(!commander.running(), "failed start must not leave running=true");
        assert!(path.exists(), "failed start must not remove the foreign path");

        std::fs::remove_file(&path).unwrap();
        commander.start().expect("start must be retryable once the path is free");
        tokio::net::UnixStream::connect(&path)
            .await
            .expect("retry start must own a live unix listener");
        commander.close().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #584（bd r9331）：Linux 上 `listen: "@name"` 走抽象 socket——连通性
    /// 与字节往返证明，且工作目录不得留下同名 socket 文件（旧行为）。
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn abstract_unix_bind_roundtrips_without_filesystem_socket() {
        use std::{io::Write as _, os::linux::net::SocketAddrExt as _};

        use tokio::io::AsyncReadExt as _;

        let name = format!(
            "xray-cmd-abstract-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        );
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_str()).unwrap();
        let (listener, owned_socket) =
            bind_unix_listener(&format!("@{name}")).expect("abstract bind must succeed");
        assert!(owned_socket.is_none(), "abstract socket has no filesystem path to unlink");
        let mut client = std::os::unix::net::UnixStream::connect_addr(&addr)
            .expect("abstract socket must accept connections");
        client.write_all(b"ping").unwrap();
        let (mut server, _) = listener.accept().await.expect("accept from abstract socket");
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.expect("read back from abstract socket");
        assert_eq!(&buf, b"ping");
        assert!(
            !std::path::Path::new(&name).exists()
                && !std::path::Path::new(&format!("@{name}")).exists(),
            "abstract socket must not create a filesystem entry"
        );
    }

    /// GH #584（bd r9331）：生产分派路径 `listen: "@name"` → 抽象 socket 可连。
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn commander_start_binds_abstract_unix_socket() {
        use std::os::linux::net::SocketAddrExt as _;

        let name = format!(
            "xray-cmd-listen-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        );
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_str()).unwrap();
        let commander = Commander::new("api", Some(format!("@{name}")));
        commander.start().expect("abstract unix listen must bind");
        std::os::unix::net::UnixStream::connect_addr(&addr)
            .expect("commander must listen on the abstract name, not a filesystem path");
        assert!(!std::path::Path::new(&format!("@{name}")).exists());
        commander.close().unwrap();
        assert!(
            !std::path::Path::new(&format!("@{name}")).exists(),
            "abstract socket close must not touch the filesystem"
        );
    }

    /// GH #585：文件系统 unix socket 在 close 时移除路径，同一路径可立即重启。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_close_removes_socket_path_and_allows_immediate_rebind() {
        use xray_features::Feature as _;

        let dir = std::env::temp_dir().join(format!("xray-commander-585-a-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api.sock");
        let path_str = path.to_string_lossy().into_owned();

        let first = Commander::new("api", Some(path_str.clone()));
        first.start().expect("first start must bind");
        tokio::net::UnixStream::connect(&path).await.expect("first listener must accept");
        first.close().unwrap();
        assert!(!path.exists(), "close must remove the filesystem socket path");

        let second = Commander::new("api", Some(path_str));
        second.start().expect("restart on same path must succeed without manual cleanup");
        tokio::net::UnixStream::connect(&path).await.expect("second listener must accept");
        second.close().unwrap();
        assert!(!path.exists(), "second close must remove its socket path");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #585：路径被另一进程替换（inode 不同）时，close 不得 unlink 替身。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_close_leaves_replaced_path_untouched() {
        use xray_features::Feature as _;

        let dir = std::env::temp_dir().join(format!("xray-commander-585-b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api.sock");
        let commander = Commander::new("api", Some(path.to_string_lossy().into_owned()));
        commander.start().expect("start must bind");

        std::fs::remove_file(&path).unwrap();
        let replacement = std::os::unix::net::UnixListener::bind(&path).unwrap();
        commander.close().unwrap();
        assert!(path.exists(), "close must not unlink a replacement path");
        std::os::unix::net::UnixStream::connect(&path)
            .expect("replacement listener must remain reachable");
        drop(replacement);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 可切换故障的 dispatch 注册器：`fail_add` 置真时 add 报错（模拟生产
    /// `ohm.AddHandler` 失败面），否则登记进真实 SimpleOhm。
    struct FlakyDispatchRegistrar {
        ohm: Arc<xray_app_dispatcher::default::SimpleOhm>,
        fail_add: AtomicBool,
    }

    impl crate::server::DispatchRegistrar for FlakyDispatchRegistrar {
        fn add_dispatch_handler(
            &self,
            tag: &str,
            handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
        ) -> Result<(), CommanderError> {
            if self.fail_add.load(Ordering::SeqCst) {
                return Err(CommanderError::OutboundRegisterFailed(tag.to_string()));
            }
            self.ohm.add(tag, handler);
            Ok(())
        }

        fn remove_dispatch_handler(&self, tag: &str) -> bool {
            self.ohm.remove(tag)
        }
    }

    /// GH #696：注入的出站注册器报错（`ohm.AddHandler` 失败面）→ start 失败、
    /// running 复位、本次 handler 未进表、无 listener / task 残留；排除故障后
    /// 同一实例重试可用。
    #[tokio::test]
    async fn outbound_register_failure_rolls_back_so_start_is_retryable() {
        use xray_app_dispatcher::{OutboundHandlerManager as _, default::SimpleOhm};
        use xray_features::Feature as _;

        let ohm = Arc::new(SimpleOhm::new());
        let commander = Commander::new("api", None);
        let registrar = Arc::new(FlakyDispatchRegistrar {
            ohm: Arc::clone(&ohm),
            fail_add: AtomicBool::new(true),
        });
        commander.set_dispatch_registrar(registrar.clone());

        let err = commander.start().expect_err("failing dispatch registrar must fail start");
        assert!(
            err.to_string().contains("outbound handler register failed for tag `api`"),
            "original error must surface unchanged: {err}"
        );
        assert!(!commander.running(), "failed start must not leave running=true");
        assert!(ohm.get_handler("api").is_none(), "failed attempt must leave no handler behind");
        assert!(commander.outbound_listener.read().is_none());
        assert!(commander.grpc_task.lock().is_none());

        registrar.fail_add.store(false, Ordering::SeqCst);
        commander.start().expect("start must be retryable once registration succeeds");
        assert!(commander.running());
        assert!(ohm.get_handler("api").is_some(), "retry must register the handler");
        commander.close().unwrap();
        wait_serve_tasks_reaped(&commander).await;
    }

    /// add 时阻塞到闸门放行的注册器：把 start 钉在 setup 中段（已占 running、
    /// 尚未登记 task），让别的线程得以在其间插入 close / start。
    struct GatedDispatchRegistrar {
        entered: std::sync::mpsc::Sender<()>,
        gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }

    impl crate::server::DispatchRegistrar for GatedDispatchRegistrar {
        fn add_dispatch_handler(
            &self,
            _tag: &str,
            _handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
        ) -> Result<(), CommanderError> {
            self.entered.send(()).expect("test thread still listening");
            let (lock, cvar) = &*self.gate;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cvar.wait(open).unwrap();
            }
            Ok(())
        }

        fn remove_dispatch_handler(&self, _tag: &str) -> bool {
            false
        }
    }

    /// GH #696：start 的 setup 中段并发插入 close 与 start——任意交错下都只允许
    /// 一个 generation 拥有 listener 与 serve task，收尾 close 后零残留。
    ///
    /// 仅靠 running CAS 挡不住「A 在 setup 中 → B close 复位 → C start 再占位 →
    /// 放行 A」：A、C 各起一代 serve，后写者覆盖 `grpc_task` 句柄而前者无人
    /// abort（`Spawned` Drop 不 abort）⇒ 泄漏一个永远在跑的 gRPC server。
    #[tokio::test]
    async fn concurrent_start_close_never_leaks_a_generation() {
        use xray_features::Feature as _;

        let commander = Arc::new(Commander::new("api", None));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        commander.set_dispatch_registrar(Arc::new(GatedDispatchRegistrar {
            entered: entered_tx,
            gate: Arc::clone(&gate),
        }));

        // generation A：start 停在 setup 中段。
        let a = Arc::clone(&commander);
        let start_a = tokio::task::spawn_blocking(move || a.start());
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("start A must reach setup");
        // 其间插入 close 与 start（阻塞池线程；两者谁先谁后由调度决定）。
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let b = Arc::clone(&commander);
        let b_ready = ready_tx.clone();
        let close_b = tokio::task::spawn_blocking(move || {
            b_ready.send(()).expect("test thread still listening");
            b.close()
        });
        let c = Arc::clone(&commander);
        let start_c = tokio::task::spawn_blocking(move || {
            ready_tx.send(()).expect("test thread still listening");
            c.start()
        });
        for _ in 0..2 {
            ready_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("close B and start C must be invoked");
        }
        // 放行 A。
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();

        start_a.await.unwrap().expect("start A completes once released");
        close_b.await.unwrap().expect("close B ok");
        start_c.await.unwrap().expect("start C ok (fresh generation or idempotent no-op)");

        // 收尾：无论 B/C 交错序如何，显式 close 后不得残留任何一代。
        commander.close().unwrap();
        wait_serve_tasks_reaped(&commander).await;
        assert!(commander.grpc_task.lock().is_none());
        assert!(commander.outbound_listener.read().is_none());
        assert!(!commander.running());
    }

    // ===== GH #587：outbound 模式必须注册进生产出站表 =====

    /// 无 listen 且未注入 dispatch registrar → 启动失败（typed 错误），不是
    /// warn 后报成功却没有路由。
    #[tokio::test]
    async fn outbound_mode_without_dispatch_registrar_fails_start() {
        use xray_features::Feature as _;

        let commander = Commander::new("api", None);
        let err = commander.start().expect_err("missing dispatch registrar must fail start");
        assert!(
            err.to_string().contains("dispatch registrar") && err.to_string().contains("`api`"),
            "error must name the missing registrar and tag: {err}"
        );
        assert!(!commander.running(), "failed start must not leave running=true");
        assert!(commander.outbound_listener.read().is_none());
        assert!(commander.outbound_handler.read().is_none());
        assert!(commander.grpc_task.lock().is_none());
    }

    /// 同 tag 第二代替换第一代；第一代 close 只关自己的 handler，不摘掉第二代；
    /// 多个 Commander 不同 tag 在同一 SimpleOhm 中互不覆盖。
    #[tokio::test]
    async fn outbound_duplicate_tag_replacement_and_close_are_isolated() {
        use xray_app_dispatcher::{OutboundHandlerManager as _, default::SimpleOhm};
        use xray_features::Feature as _;

        let ohm = Arc::new(SimpleOhm::new());
        let registrar = || {
            Arc::new(crate::server::SimpleOhmDispatchRegistrar(Arc::clone(&ohm)))
                as Arc<dyn crate::server::DispatchRegistrar>
        };

        let first = Commander::new("api", None);
        first.set_dispatch_registrar(registrar());
        first.start().expect("first commander starts");
        let first_round = ohm.get_handler("api").expect("first generation registered");
        let first_handler =
            Arc::clone(first.outbound_handler.read().as_ref().expect("handler tracked"));

        let second = Commander::new("api", None);
        second.set_dispatch_registrar(registrar());
        second.start().expect("second commander replaces tag");
        let second_round = ohm.get_handler("api").expect("replacement registered");
        assert!(
            !Arc::ptr_eq(&first_round, &second_round),
            "replacement must install a new handler"
        );
        let second_handler =
            Arc::clone(second.outbound_handler.read().as_ref().expect("handler tracked"));

        // 陈旧一代 close：只关自己的 handler，不删/不关第二代的登记。
        first.close().unwrap();
        assert!(first_handler.closed(), "closing first generation must close its own handler");
        let current = ohm.get_handler("api").expect("stale close must not remove replacement");
        assert!(Arc::ptr_eq(&current, &second_round), "replacement must stay registered");
        assert!(!second_handler.closed(), "replacement handler must stay open");

        // 不同 tag 在同一 SimpleOhm 中互不覆盖。
        let other = Commander::new("api-alt", None);
        other.set_dispatch_registrar(registrar());
        other.start().expect("other tag commander starts");
        assert!(ohm.get_handler("api").is_some(), "original tag must remain registered");
        assert!(ohm.get_handler("api-alt").is_some(), "second tag must be registered too");

        second.close().unwrap();
        other.close().unwrap();
        wait_serve_tasks_reaped(&second).await;
        wait_serve_tasks_reaped(&other).await;
    }

    // ===== GH #491：close_async 等待 serve task 终局后可同地址重启 =====

    /// 异步关闭返回时 serve task 必须已真正终止（listener 释放）：同 TCP 地址
    /// 立即重启/连接多轮不碰撞、不残留任务。
    #[tokio::test]
    async fn close_async_awaits_serve_task_and_allows_same_addr_restart() {
        use xray_features::Feature as _;

        let (port, commander) = start_commander_retrying(|port| {
            Commander::new("api", Some(format!("127.0.0.1:{port}")))
        })
        .await;
        for round in 0..3 {
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap_or_else(|e| panic!("round {round}: connect: {e}"));
            commander.close_async().await.expect("close_async waits serve task");
            assert!(!commander.running());
            assert_eq!(
                commander.fx.in_flight(),
                0,
                "round {round}: serve task must be terminal before close_async returns"
            );
            assert!(commander.grpc_task.lock().is_none());
            assert!(commander.stopped_task.lock().is_none());
            if round < 2 {
                commander.start().expect("restart on same listen address after close_async");
            }
        }
    }

    /// GH #491（unix）：close_async 等待 serve task 终局，socket 路径已清理、
    /// 同一路径可立即重新绑定。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_close_async_allows_immediate_rebind() {
        use xray_features::Feature as _;

        let dir = std::env::temp_dir().join(format!("xray-commander-491-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api.sock");
        let path_str = path.to_string_lossy().into_owned();

        let commander = Commander::new("api", Some(path_str.clone()));
        commander.start().expect("first unix start");
        tokio::net::UnixStream::connect(&path).await.expect("first listener reachable");
        commander.close_async().await.expect("close_async waits serve task");
        assert!(!path.exists(), "close_async must remove owned socket path");
        assert_eq!(commander.fx.in_flight(), 0);

        commander.start().expect("immediate rebind on same unix path");
        tokio::net::UnixStream::connect(&path).await.expect("second listener reachable");
        commander.close_async().await.expect("second close_async");
        assert!(!path.exists(), "second close_async must remove socket path");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
