//! 默认分发器
//!
//! 对应 Go `app/dispatcher/default.go`。负责将入站连接按路由规则分发到出站处理器。
//!
//! ## 当前状态
//!
//! 业务核心（独立可测）：
//! - [`RoutingContext`] trait + [`DispatcherContext`] owned 实现 — 承载 Go `routing.Context` 语义
//! - [`should_override`] 函数 — sniff 域名是否覆盖原 IP 的判定逻辑
//! - [`SniffingRequest`] — 嗅探请求配置
//!
//! IO 边界（trait + 真实实现）：
//! - [`RoutingRouter`] / [`OutboundHandlerManager`] / [`DispatchHandler`] trait
//! - [`DefaultDispatcher::dispatch`] / [`DefaultDispatcher::dispatch_link`] — 已实装 （嗅探 + 路由
//!   + 计数 + 兜底选择面），依赖 pipe/transport 全链路
//! - [`CachedReader`] — 依赖 `pipe.Reader`，已实装（首包缓存回灌）

use std::{
    borrow::Cow, collections::HashMap, fmt::Debug, future::Future, net::IpAddr, pin::Pin, sync::Arc,
};

use skeleton_infra::memgov::{BoundedRegistry, Eviction};
use xray_buf::multi::MultiBuffer;
use xray_frame::scope::ComponentScope;

use crate::{
    drop_udp::{XTLS_REJECTED_UDP443, drop_udp, udp443_drop_window},
    error::DispatcherError,
    sniffer::{SniffMetadataSource, SniffOutcome, SniffResult},
};

// ========== UDP443 策略（bd g35） ==========

/// UDP/443（QUIC over XUDP）策略，对应 Go `mux` 配置的 `xudpProxyUDP443`。
///
/// Go 基准 `app/proxyman/outbound/handler.go:220-228`：仅当出站启用 mux 时生效——
/// - `Reject`：拒绝（`errors...AtInfo` + Interrupt 双向，Go 默认值）
/// - `Skip`：绕过 mux/xudp 直发（Go `goto out` → `proxy.Process`）
/// - `Allow`：走 xudp ClientManager（bd mbc/nww 接入前等价直发）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Udp443Policy {
    /// 拒绝 UDP/443（默认）。
    Reject,
    /// 绕过 mux/xudp 直发出站。
    Skip,
    /// 允许经 xudp 代理（暂等价直发，mbc/nww 后区分）。
    Allow,
}

impl Udp443Policy {
    /// 从 mux 配置构建策略。
    ///
    /// 对应 Go `infra/conf/xray.go MuxConfig.Build` 的空串→`"reject"` 规范化 +
    /// `NewHandler` 的 enabled 门控（mux 未启用时无 UDP443 检查）。
    /// 非法值返回 `None` 并告警（Go 为启动错误；校验归 conf Build 阶段，此处降级跳过）。
    #[must_use]
    pub fn from_mux(enabled: bool, xudp_proxy_udp_443: &str) -> Option<Self> {
        if !enabled {
            return None;
        }
        match xudp_proxy_udp_443 {
            "" | "reject" => Some(Self::Reject),
            "skip" => Some(Self::Skip),
            "allow" => Some(Self::Allow),
            other => {
                tracing::warn!(value = %other, r#"unknown "xudpProxyUDP443", ignoring"#);
                None
            },
        }
    }
}
use xray_common::net::{network::Network, port::Port};

// ========== RoutingContext ==========

/// 路由上下文 trait（对应 Go `routing.Context`）
///
/// Go 的 `routing.Context` 接口提供 14 个 getter，暴露给 Router 做规则匹配。
/// Rust 端 [`xray_features::routing::Router`] trait API 简化为 `(dest, session) -> tag`，
/// 不携带 source IP/user/protocol 等丰富字段；故本 crate 内部独立定义此 trait 保持语义。
pub trait RoutingContext: Send + Sync + Debug {
    fn get_target_ips(&self) -> &[IpAddr];
    fn get_target_domain(&self) -> &str;
    fn get_target_port(&self) -> Port;
    fn get_source_ips(&self) -> &[IpAddr];
    fn get_source_port(&self) -> Port;
    fn get_local_ips(&self) -> &[IpAddr];
    fn get_local_port(&self) -> Port;
    fn get_vless_route(&self) -> &str;
    fn get_network(&self) -> Network;
    fn get_user(&self) -> &str;
    fn get_attributes(&self) -> &HashMap<String, String>;
    fn get_inbound_tag(&self) -> &str;
    fn get_protocol(&self) -> &str;
    fn get_skip_dns_resolve(&self) -> bool;

    /// 路由目标覆盖（Go `session.Outbound.RouteTarget`：valid 时优先于 Target 参与
    /// 路由）。routeOnly 场景路由用嗅探域名、拨号保持原 dest。默认 None（等价
    /// Go RouteTarget 无效）。
    fn get_route_target(&self) -> Option<&xray_common::net::destination::Destination> {
        None
    }

    // ---- GH #300：webhook 会话元数据（可选，默认 None = 未填）----

    /// 用户策略层级（Go `Inbound.User.Level`；无认证用户 = None）。
    fn get_user_level(&self) -> Option<u32> {
        None
    }

    /// 入站名（Go `Inbound.Name`；未提供 = None）。
    fn get_inbound_name(&self) -> Option<&str> {
        None
    }

    /// 原始目标（Go `Outbound.OriginalTarget.String()`；未提供 = None）。
    fn get_original_target(&self) -> Option<&str> {
        None
    }

    /// 路由目标的字符串形态（Go `Outbound.RouteTarget.String()`；未提供 = None）。
    fn get_route_target_str(&self) -> Option<&str> {
        None
    }
}

/// 拥有所有字段的 [`RoutingContext`] 实现，用 builder 模式构造。
#[derive(Debug, Clone)]
pub struct DispatcherContext {
    /// 目标 IP 列表（可能多个，按 v4/v6 顺序）
    pub target_ips: Vec<IpAddr>,
    /// 目标域名
    pub target_domain: String,
    /// 目标端口
    pub target_port: Port,
    /// 来源 IP 列表
    pub source_ips: Vec<IpAddr>,
    /// 来源端口
    pub source_port: Port,
    /// 本地 IP 列表
    pub local_ips: Vec<IpAddr>,
    /// 本地端口
    pub local_port: Port,
    /// VLESS 路由字符串
    pub vless_route: String,
    /// 网络（TCP/UDP）
    pub network: Network,
    /// 用户标识
    pub user: String,
    /// 属性映射
    pub attributes: HashMap<String, String>,
    /// 入站 tag
    pub inbound_tag: String,
    /// 协议名（sniff 出来的）
    pub protocol: String,
    /// 是否跳过 DNS 解析
    pub skip_dns_resolve: bool,
    /// 路由目标覆盖（Go `RouteTarget`；Some 时路由用此目标，拨号仍用原 dest）。
    pub route_target: Option<xray_common::net::destination::Destination>,
    // ---- GH #300：webhook 会话元数据（Go `enrichFromSession` 载荷面）----
    /// 用户策略层级（Go `Inbound.User.Level`；None = 无认证用户）。
    pub user_level: Option<u32>,
    /// 入站名（Go `Inbound.Name`；None = 未提供）。
    pub inbound_name: Option<String>,
    /// 原始目标（Go `Outbound.OriginalTarget.String()`：dispatch 入口、嗅探改写前）。
    pub original_target: Option<String>,
    /// 路由目标字符串形态（`route_target` 的 `Destination::String()`，webhook 消费）。
    pub route_target_str: Option<String>,
}

impl Default for DispatcherContext {
    fn default() -> Self {
        Self::new()
    }
}

impl DispatcherContext {
    #[must_use]
    pub fn new() -> Self {
        Self {
            target_ips: Vec::new(),
            target_domain: String::new(),
            target_port: Port::new(0),
            source_ips: Vec::new(),
            source_port: Port::new(0),
            local_ips: Vec::new(),
            local_port: Port::new(0),
            vless_route: String::new(),
            network: Network::TCP,
            user: String::new(),
            attributes: HashMap::new(),
            inbound_tag: String::new(),
            protocol: String::new(),
            skip_dns_resolve: false,
            route_target: None,
            user_level: None,
            inbound_name: None,
            original_target: None,
            route_target_str: None,
        }
    }

    pub fn with_target_domain(mut self, d: impl Into<String>) -> Self {
        self.target_domain = d.into();
        self
    }

    pub fn with_target_port(mut self, p: Port) -> Self {
        self.target_port = p;
        self
    }

    pub fn with_network(mut self, n: Network) -> Self {
        self.network = n;
        self
    }

    pub fn with_source_ips(mut self, ips: Vec<IpAddr>) -> Self {
        self.source_ips = ips;
        self
    }

    /// c10t：设置源端口。源端口解析来自 AccessContext.from `ip:port` 字段。
    pub fn with_source_port(mut self, p: Port) -> Self {
        self.source_port = p;
        self
    }

    pub fn with_inbound_tag(mut self, t: impl Into<String>) -> Self {
        self.inbound_tag = t.into();
        self
    }

    pub fn with_user(mut self, u: impl Into<String>) -> Self {
        self.user = u.into();
        self
    }

    pub fn with_protocol(mut self, p: impl Into<String>) -> Self {
        self.protocol = p.into();
        self
    }
}

impl RoutingContext for DispatcherContext {
    fn get_target_ips(&self) -> &[IpAddr] {
        &self.target_ips
    }

    fn get_target_domain(&self) -> &str {
        &self.target_domain
    }

    fn get_target_port(&self) -> Port {
        self.target_port
    }

    fn get_source_ips(&self) -> &[IpAddr] {
        &self.source_ips
    }

    fn get_source_port(&self) -> Port {
        self.source_port
    }

    fn get_local_ips(&self) -> &[IpAddr] {
        &self.local_ips
    }

    fn get_local_port(&self) -> Port {
        self.local_port
    }

    fn get_vless_route(&self) -> &str {
        &self.vless_route
    }

    fn get_network(&self) -> Network {
        self.network
    }

    fn get_user(&self) -> &str {
        &self.user
    }

    fn get_attributes(&self) -> &HashMap<String, String> {
        &self.attributes
    }

    fn get_inbound_tag(&self) -> &str {
        &self.inbound_tag
    }

    fn get_protocol(&self) -> &str {
        &self.protocol
    }

    fn get_skip_dns_resolve(&self) -> bool {
        self.skip_dns_resolve
    }

    fn get_route_target(&self) -> Option<&xray_common::net::destination::Destination> {
        self.route_target.as_ref()
    }

    fn get_user_level(&self) -> Option<u32> {
        self.user_level
    }

    fn get_inbound_name(&self) -> Option<&str> {
        self.inbound_name.as_deref()
    }

    fn get_original_target(&self) -> Option<&str> {
        self.original_target.as_deref()
    }

    fn get_route_target_str(&self) -> Option<&str> {
        self.route_target_str.as_deref()
    }
}

// ========== Router / Outbound traits ==========

/// 路由结果（对应 Go `Route{ outboundTag, ruleTag }`）
#[derive(Debug, Clone, Default)]
pub struct Route {
    /// 出站 tag
    pub outbound_tag: String,
    /// 命中规则 tag
    pub rule_tag: String,
}

impl Route {
    #[must_use]
    pub fn new(outbound_tag: impl Into<String>) -> Self {
        Self { outbound_tag: outbound_tag.into(), rule_tag: String::new() }
    }

    pub fn get_outbound_tag(&self) -> &str {
        &self.outbound_tag
    }

    pub fn get_rule_tag(&self) -> &str {
        &self.rule_tag
    }
}

/// 路由器 trait（对应 Go `routing.Router`，但签名返回 [`Route`]）
///
/// 与 `xray_features::routing::Router` 区别：本 trait 接受 [`RoutingContext`]，保持 Go 语义。
pub trait RoutingRouter: Send + Sync + Debug {
    /// 选路。对应 Go `PickRoute(routing.Context) (Route, error)`。
    fn pick_route(&self, ctx: &dyn RoutingContext) -> Result<Route, DispatcherError>;

    /// 带 DNS 解析的选路（routing domainStrategy IpOnDemand/IpIfNonMatch）。
    ///
    /// 默认退化为同步 [`RoutingRouter::pick_route`]——无 DNS 能力的 router
    /// 或 AsIs 策略等价。生产接线见 `xray-core/src/wiring.rs::RouterAdapter`。
    fn pick_route_resolved<'a>(
        &'a self,
        ctx: &'a dyn RoutingContext,
    ) -> Pin<Box<dyn Future<Output = Result<Route, DispatcherError>> + Send + 'a>> {
        Box::pin(async move { self.pick_route(ctx) })
    }
}

/// 出站 handler trait（对应 Go `outbound.Handler.Dispatch(ctx, link)`）
///
/// 本 trait 是生产 Go 兼容 Link 分发的明确 owner：接收双向
/// [`xray_transport::link::Link`] 并返回完成回执 future（future 完成 = 本次
/// Link 分发结束）。与 `xray_features::outbound::OutboundDialer`（仅按目标拨号
/// 的 Rust 窄契约）区分；Go 兼容的 typed settings facade 见
/// `xray_app_proxyman::outbound::OutboundHandler`。
pub trait DispatchHandler: Send + Sync + Debug {
    /// 返回 handler tag。
    fn tag(&self) -> &str;

    /// 将 link 分发到出站，拨号到 dest 后双向桥接。
    /// 对应 Go `Handler.Dispatch(ctx, link)`——dest 从 ctx/session 获取。
    ///
    /// 返回的 [`PinFuture`] 是完成回执：它完成表示本次 Link 双向转发已收尾。
    fn dispatch(
        &self,
        dest: &xray_common::net::destination::Destination,
        link: xray_transport::link::Link,
    ) -> PinFuture<()>;

    /// 带 access 上下文的 dispatch（对应 Go ctx 携带 `log.AccessMessage`）。
    ///
    /// 默认实现丢弃 access 上下文等价 [`Self::dispatch`]——与 Go 一致：
    /// 协议层未在 ctx 放 AccessMessage 时 dispatcher 不记 access log。
    /// 由 `crate::wiring` 之外的生产入口（`InboundDispatchHandler`）覆写。
    fn dispatch_with_access(
        &self,
        dest: &xray_common::net::destination::Destination,
        link: xray_transport::link::Link,
        access: AccessContext,
    ) -> PinFuture<()> {
        let _ = access;
        self.dispatch(dest, link)
    }

    /// 本出站 handler 自持的 UDP/443（QUIC over XUDP）策略（GH #386）。
    ///
    /// 策略与 handler 同属一个对象 ⇒ 动态 Add/Remove/重加同 tag 时 dispatch 取到
    /// 的 handler 自带其策略，不存在跨注册表短暂错配；默认 None = mux 未启用
    /// （Go `NewHandler` 的 `MultiplexSettings.Enabled` 门控）。
    fn udp443_policy(&self) -> Option<Udp443Policy> {
        None
    }

    /// 所属 Instance 的 UDP 会话准入 owner（GH #597）。
    ///
    /// 生产 inbound handler 链（`InboundDispatchHandler` → `MuxCarrierHandler`）
    /// 把它传给 [`crate::udp_session::UdpDispatchSession`]；None = 无实例预算
    /// （独立装配/测试路径回落旧进程级行为）。
    fn udp_session_owner(&self) -> Option<Arc<crate::udp_session::UdpSessionOwner>> {
        None
    }

    /// A1 mux 子流直派拨号口（bd 5nzi5）：dial 型出站对 TCP 目标直接返回裸连接
    /// 双半部，由 mux 会话泵/帧循环内联读写，绕过 pipe + 桥 4 腿（每 chunk 省
    /// mpsc+pipe hop，结构性消除 carrier queue 回执 RT 的竞争面）。
    ///
    /// 契约（bd 5nzi5 设计 §3-A1 / §6 红线）：
    /// - 外层 `None` = 同步判定不支持（非 dial 型 / UDP / Block 预检命中）→
    ///   调用方回退既有管道路径，零行为变化；
    /// - 内层 `None` = 异步判定不满足（dial 失败等）→ 同样回退（fail-open， 禁产生新错误面）；
    /// - `Some(link)` 的 reader = 连接回程读腿、writer = 连接去程写腿，读腿
    ///   中断语义由包装层（BufferedReader::interrupt）保证。
    ///
    /// 默认 `None`：非 dial 型出站（代理链 / mux outbound / blackhole / XUDP）
    /// 一律走既有管道路径。
    fn dispatch_direct_raw(
        &self,
        _dest: &xray_common::net::destination::Destination,
        _inbound_tag: &str,
    ) -> Option<PinFuture<Option<xray_transport::link::Link>>> {
        None
    }

    /// 诊断用 handler 类型标识（A1 直派归因，bd 5nzi5）：default "generic"，
    /// 各生产实现覆写为稳定短名。非 API 契约面，禁做行为分叉。
    fn handler_kind(&self) -> &'static str {
        "generic"
    }
}

/// 入站连接的 access 上下文（对应 Go ctx 中的 `log.AccessMessage` + `session.Inbound`，
/// 协议层填充）。
///
/// `inbound_tag` 由生产入口（InboundDispatchHandler）填充，协议层只需给
/// `from`（客户端源地址）、`email`（认证用户，无认证协议留空）与 `level`
/// （用户策略层级，对应 Go `session.Inbound.User.Level`，默认 0）。
#[derive(Clone, Default)]
pub struct AccessContext {
    /// 客户端源地址（如 `1.2.3.4:1080`）。
    pub from: String,
    /// 认证用户 email（无认证留空）。
    pub email: String,
    /// 入站 tag（由 InboundDispatchHandler 填充）。
    pub inbound_tag: String,
    /// 入站协议名（Go `session.Inbound.Name`：`"socks"`/`"dokodemo-door"`/
    /// `"shadowsocks"`/`"tun"`/`"vless"`/…）。消费点：XUDP GlobalID 派生的
    /// 入站白名单（Go `xudp.GetGlobalID`，`common/xudp/xudp.go:69-70`——仅
    /// dokodemo-door/socks/shadowsocks/tun 四族派生）。空串 = 未提供（不派生）。
    pub inbound_name: String,
    /// 认证用户策略层级（对应 Go `user.Level`，用于 per-user policy 查询）。
    pub level: u32,
    /// 允许的网络类型（Go `session.ContextWithAllowedNetwork`，context.go:152-154）：
    /// vless XRV+mux 命令（Go inbound.go:607-609）与 splithttp 入站
    /// （Go proxyman inbound.go:177-179）注入，mux 服务端 worker 消费校验
    /// （Go common/mux/server.go:189-192）。
    pub allowed_network: Option<xray_common::net::network::Network>,
    /// 入站本地地址（Go `session.Inbound.Local`，如 `1.1.1.1:443`）。
    ///
    /// txno④：reverse mux portal 写侧随 New 帧下发 source/local（Go
    /// client.go:268-271 writer 携带 inbound）。空串 = 未提供。
    pub local: String,
    /// VLESS 路由字节（Go `session.Inbound.VlessRoute`：UUID 第 7<<8|8 字节）；
    /// 0 = 未提供（Go Port 零值）。vlessRoute 端口规则依赖。
    pub vless_route: u16,
    /// DNS 查询标记（Go `session.Content.SkipDNSResolve`）：DNS 模块经路由出站
    /// 时置位，路由层不再解析目标域名，防止查询递归。
    pub skip_dns_resolve: bool,
    /// txno-splice：入站侧在 dispatch 前 `dup` 出的裸连接；`None` = 非 raw
    /// 传输或未提供（与 Go nil 等价）。`InboundDispatchHandler` 与 outbound
    /// 间经本字段携带「raw fd 可用性」，freedom 出站桥接判定处消费。
    /// `Arc` 共享（Go `net.Conn` 即指针语义；TcpStream 非 Clone）。
    pub conn: Option<Arc<tokio::net::TcpStream>>,
    /// splice copy 决策信号（Go `session.Inbound.CanSpliceCopy`，session.go:75-77）：
    /// 1=可，2=处理后可行，3=不可，0=未挂信号（零值 → splice 天然不启用）。
    pub can_splice_copy: i32,
    /// splice 下行出站计数器（Go proxy.go:761-762 `readCounter.Add(w)` 等价）：
    /// 下行 splice 泵直达 raw fd，绕过 link 端 SizeStat 包装；per-tag
    /// `outbound>>>tag>>>traffic>>>downlink` 由 dispatch_link 随 access 回填
    /// 到泵处计数，否则 Linux splice 路径流量统计恒 0（CI 首跑实证）。
    pub splice_down_out: Option<Arc<dyn xray_features::stats::Counter>>,
    /// splice 下行入站计数器（Go proxy.go:764-765 `writeCounter.Add(w)` 等价）：
    /// `inbound>>>tag>>>traffic>>>downlink`，由 InboundDispatchHandler 回填。
    pub splice_down_in: Option<Arc<dyn xray_features::stats::Counter>>,
    /// 入站预置的 content attributes（Go `session.Content.Attributes`，如 PlainHTTP
    /// 已设置请求头属性）。非空时按 Go `ShouldSniffAttr` 抑制 HTTP 嗅探的合成属性。
    pub attributes: HashMap<String, String>,
    /// 认证用户的在途连接取消令牌（Go 760df396：用户被删除时取消其 `Ctx`）。
    /// `Some` 时 [`DefaultDispatcher::dispatch_link`] 把本次连接的 outbound
    /// future 包进 `run_until_cancelled`——取消触发即 drop link/远端连接。
    pub user_cancel: Option<xray_frame::CancelToken>,
}

impl std::fmt::Debug for AccessContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessContext")
            .field("from", &self.from)
            .field("email", &self.email)
            .field("inbound_tag", &self.inbound_tag)
            .field("inbound_name", &self.inbound_name)
            .field("level", &self.level)
            .field("allowed_network", &self.allowed_network)
            .field("local", &self.local)
            .field("vless_route", &self.vless_route)
            .field("skip_dns_resolve", &self.skip_dns_resolve)
            .field("conn", &self.conn)
            .field("can_splice_copy", &self.can_splice_copy)
            .field("splice_down_out", &self.splice_down_out.is_some())
            .field("splice_down_in", &self.splice_down_in.is_some())
            .field("attributes_len", &self.attributes.len())
            .field("has_user_cancel", &self.user_cancel.is_some())
            .finish()
    }
}

/// 一次 access 记录（对应 Go `log.AccessMessage` 最终形态）。
#[derive(Debug, Clone, Default)]
pub struct AccessLogEntry {
    pub from: String,
    pub to: String,
    /// `"accepted"` / `"rejected"`。
    pub status: &'static str,
    pub reason: String,
    pub email: String,
    /// 命中出站（含 inTag 组合，规则同 Go default.go:488-502）。
    pub detour: String,
}

/// Access 日志记录 sink。
///
/// dispatcher crate 不依赖 xray-app-log（保持零新增依赖），由装配层
/// （xray-core functions.rs）注入 LogInstance 适配实现。
pub trait AccessLogSink: Send + Sync {
    fn record_access(&self, entry: &AccessLogEntry);
}

/// 出站处理器管理器（对应 Go `outbound.Manager`）
pub trait OutboundHandlerManager: Send + Sync + Debug {
    /// 按 tag 取 handler。
    fn get_handler(&self, tag: &str) -> Option<Arc<dyn DispatchHandler>>;

    /// 默认 handler。
    fn get_default_handler(&self) -> Option<Arc<dyn DispatchHandler>>;

    /// 出站选择面：按 tag 解析 handler。
    ///
    /// 等价 [`Self::get_handler`]（双写对照期曾是独立影子表，合表后同名同源）。
    /// 未命中 = `None`，由调用点按 fail-visible 语义处置（禁落默认——
    /// Go `default.go:469-470` DO NOT CHANGE）。实例级归属是硬约束：进程级全局表
    /// 会让多 Instance/多测试同名 tag 互踩。
    fn select_handler(&self, tag: &str) -> Option<Arc<dyn DispatchHandler>> {
        self.get_handler(tag)
    }

    /// 本表所属实例的 DialerProxy 钩子（bd q1p5z）。
    ///
    /// dispatcher 每连接 dispatch future 用
    /// [`xray_transport::system_dialer::DIALER_PROXY`] 作用域绑定它，`dial_system`
    /// 据此把 `sockopt.dialerProxy` 重定向到本实例出站表。默认 `None`（该表未装
    /// 钩子 ⇒ 该实例不做 dialerProxy 重定向，fail-visible）。
    fn dialer_proxy_hook(&self) -> Option<xray_transport::system_dialer::DialerProxyHook> {
        None
    }
}

/// Boxed future 别名（手写风格，不依赖 `async_trait`）
pub type PinFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

// ========== 嗅探请求配置 ==========

/// 嗅探请求配置（对应 Go `session.SniffingRequest`）
///
/// 排除字段是 config 装配期编译好的 typed matcher（Go `proxyman.BuildSniffingRequest`
/// → `geodata.DomainReg.BuildDomainMatcher` / `IPReg.BuildIPMatcher` 同构）：
/// `None` = 无规则（Go nil），由 xray-core 的接线层经 geodata rule_parser 编译。
#[derive(Clone, Default)]
pub struct SniffingRequest {
    /// 是否启用嗅探
    pub enabled: bool,
    /// 仅嗅探元数据（不读 payload）
    pub metadata_only: bool,
    /// 仅对这些协议覆盖目的地
    pub override_destination_for_protocol: Vec<String>,
    /// 排除这些域名（不覆盖）。入参为小写化后的嗅探域名。
    pub exclude_for_domain: Option<Arc<ExcludeDomainMatcher>>,
    /// 排除这些 IP（不覆盖）。入参为原目的地 IP。
    pub exclude_for_ip: Option<Arc<ExcludeIpMatcher>>,
    /// 仅路由（不改 target）
    pub route_only: bool,
}

/// domainsExcluded 编译产物：config 层按 full:/domain:/regexp:/keyword:/无前缀
/// Substr（+ geosite: 展开）形态编译的域名排除判定，对应 Go `geodata.DomainMatcher`。
pub type ExcludeDomainMatcher = dyn Fn(&str) -> bool + Send + Sync;

/// ipsExcluded 编译产物（CIDR / geoip: 展开），对应 Go `geodata.IPMatcher`。
pub type ExcludeIpMatcher = dyn Fn(IpAddr) -> bool + Send + Sync;

impl Debug for SniffingRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniffingRequest")
            .field("enabled", &self.enabled)
            .field("metadata_only", &self.metadata_only)
            .field("override_destination_for_protocol", &self.override_destination_for_protocol)
            .field("exclude_for_domain", &self.exclude_for_domain.is_some())
            .field("exclude_for_ip", &self.exclude_for_ip.is_some())
            .field("route_only", &self.route_only)
            .finish()
    }
}

// ========== should_override 核心逻辑 ==========

/// 判断 sniff 结果是否应覆盖原 destination
///
/// 对应 Go `(*DefaultDispatcher).shouldOverride`（default.go:232-264）。判定流程：
/// 1. domain 为空 → false
/// 2. domain 命中 exclude_for_domain（config 层编译的 typed matcher）→ false
/// 3. dest 是 IP 且命中 exclude_for_ip → false
/// 4. 对每个配置协议 p： a. protocol 前缀互含（任一侧）→ true b. bk8l：p == "fakedns" 且原 dest IP
///    在 fake 池（映射可能丢失）且协议非 bittorrent → true（"Using sniffer ... since the fake DNS
///    missed"） c. bk8l：result 是 DNSThenOthers（fakedns+others），其原始协议是 p 的
///    前缀子集（`SnifferIsProtoSubsetOf`）→ true
///
/// # 参数
/// - `result`: 嗅探结果
/// - `request`: 嗅探请求配置
/// - `dest_address`: 原目的地地址（用于 exclude_for_ip 判断）
/// - `protocol_for_domain`: 若 result 是 CompositeSniffResult，传
///   `Some(protocol_for_domain_result)`； 否则传 `None`，使用 `result.protocol()`
/// - `dest_ip_in_fake_pool`: 原目的地 IP 是否落在 FakeDNS 池区间（由调用方经
///   `FakeDnsEngine::is_ip_in_ip_pool` 判定后传入；Go 在本函数内查 fdns）
/// - `protocol_subset_of`: DNSThenOthersSniffResult 的原始协议名（Go `IsProtoSubsetOf` 的
///   type-assert 等价；非该结果类型传 `None`）
pub fn should_override(
    result: &dyn SniffResult,
    request: &SniffingRequest,
    dest_address: Option<IpAddr>,
    protocol_for_domain: Option<&str>,
    dest_ip_in_fake_pool: bool,
    protocol_subset_of: Option<&str>,
) -> bool {
    let domain = result.domain();
    if domain.is_empty() {
        return false;
    }

    // exclude_for_domain：config 层编译的 typed matcher
    // （Go：request.ExcludeForDomain.MatchAny(strings.ToLower(domain))）
    if let Some(m) = &request.exclude_for_domain {
        if m(domain.to_lowercase().as_str()) {
            return false;
        }
    }

    // exclude_for_ip：仅当 dest 是 IP 且命中
    // （Go：destination.Address.Family().IsIP() 门控 + request.ExcludeForIP.Match(ip)）
    if let Some(addr) = dest_address {
        if let Some(m) = &request.exclude_for_ip {
            if m(addr) {
                return false;
            }
        }
    }

    // 主协议字符串（CompositeSniffResult 用 protocol_for_domain_result）
    let protocol_string = protocol_for_domain.unwrap_or_else(|| result.protocol());

    for p in &request.override_destination_for_protocol {
        if protocol_string.starts_with(p.as_str()) || p.starts_with(protocol_string) {
            return true;
        }
        // bk8l（Go default.go:251-255）：fake IP 在池但映射丢失时，内容嗅探出的
        // 任意协议（bittorrent 除外）都按 fakedns 兜底改写，避免向失效假 IP 拨号
        if dest_ip_in_fake_pool && p == "fakedns" && protocol_string != "bittorrent" {
            return true;
        }
        // bk8l（Go default.go:256-260）：fakedns+others 结果按原始协议子集命中
        if let Some(orig) = protocol_subset_of {
            if p.starts_with(orig) {
                return true;
            }
        }
    }

    false
}

// ========== Sniffing 辅助函数 ==========

/// 嗅探连接首包，返回 destination 决策与结构化嗅探结果。
///
/// 对应 Go `(*DefaultDispatcher).sniffing` 方法。流程：
/// 1. 先做 FakeDns 元数据反查；metadataOnly 时据此早退（不读 payload，Go default.go:384-388）
/// 2. 从 CachedReader 读首包
/// 3. 构造 Sniffer 集合并嗅探
/// 4. 若 should_override → 用 sniffed domain 覆盖 dest 的 IP 为域名
///
/// 返回 `(拨号 dest, 路由覆盖 dest, 嗅探结果)`；`SniffOutcome` 的
/// protocol/domain/attributes 与 destination override 独立（GH #326）。
/// `inbound_attributes` 非空时按 Go `ShouldSniffAttr` 抑制内容嗅探的合成属性。
async fn sniff_connection(
    cr: &mut CachedReader,
    dest: &xray_common::net::destination::Destination,
    req: &SniffingRequest,
    fdns: Option<&dyn crate::fakednssniffer::FakeDnsEngine>,
    inbound_attributes: Option<&HashMap<String, String>>,
) -> Result<
    (
        xray_common::net::destination::Destination,
        Option<xray_common::net::destination::Destination>,
        SniffOutcome,
    ),
    DispatcherError,
> {
    let suppress_attributes = inbound_attributes.is_some_and(|a| !a.is_empty());
    // FakeDns metadata sniff：映射命中 → metadata_domain；仅 IP 在池（映射丢失，
    // fakedns 重启/换池）→ fakedns_ip_in_pool 兜底标志（bk8l）。
    let mut metadata_domain = String::new();
    let mut metadata_protocol = String::new();
    let mut fakedns_ip_in_pool = false;
    if let Some(engine) = fdns {
        if let Some(ip) = dest.address().ip() {
            let domain = engine.get_domain_from_fake_dns(&ip);
            if !domain.is_empty() {
                metadata_domain = domain;
                metadata_protocol = "fakedns".to_string();
            }
            // Go shouldOverride 每次都查 IsIPInIPPool，池内判定独立于映射命中
            fakedns_ip_in_pool = engine.is_ip_in_ip_pool(&ip);
        }
    }

    // m9si（Go default.go:384-388）：metadataOnly 时仅元数据嗅探（上方 fakedns
    // 反查，不读 payload），随后直接返回——内容嗅探不发生，target 不被 TLS 等
    // 内容域名改写；fakedns 命中时仍按 Go DispatchLink 对 metaresult 走
    // shouldOverride 评估（fakedns 拨号必须跟域名 → route_only 传 false）。
    if req.metadata_only {
        if metadata_domain.is_empty() {
            return Ok((dest.clone(), None, SniffOutcome::default()));
        }
        let meta_result = crate::fakednssniffer::FakeDnsSniffResult::new(&metadata_domain);
        let dest_ip = dest.address().ip();
        // GH #326（Go default.go:350-352）：嗅探成功即回填 protocol，是否改写
        // destination 是独立决策。
        let outcome = SniffOutcome {
            protocol: Some(metadata_protocol.clone()),
            domain: metadata_domain.clone(),
            attributes: HashMap::new(),
            metadata_source: SniffMetadataSource::FakeDns,
        };
        if should_override(
            &meta_result,
            req,
            dest_ip,
            Some(&metadata_protocol),
            fakedns_ip_in_pool,
            None,
        ) {
            let (new_dest, route_target) = override_dest(dest, &metadata_domain, false)?;
            return Ok((new_dest, route_target, outcome));
        }
        return Ok((dest.clone(), None, outcome));
    }

    let network = dest.network();
    let mut sniffer = crate::sniffer::new_default_sniffer_set();

    // va51④ + ny1g（Go default.go:390-424）：嗅探预算 200ms 固定递减（脱离用户级
    // 握手超时）；ErrNoClue / 空 payload 计入 totalAttempt（≥2 封顶 → 超时放弃），
    // NeedMoreData 不计数（协议已命中，读到预算耗尽为止）。
    let content_result: Result<Box<dyn SniffResult>, DispatcherError> = {
        let mut cache_deadline = std::time::Duration::from_millis(200);
        let mut total_attempt: u32 = 0;
        let mut first_read = true;
        loop {
            // 713x6 语义判定：保留。嗅探预算实耗测量面——两次取时夹着真实 IO
            // await（read_first/read_more），耗时必须随真实时间推进；MockClock
            // 冻结语义会破坏预算递减（与 tokio timeout 预算同面）。Clock 注入
            // 对本站点无行为收益，随 dispatcher 插件化收口再评估。
            #[allow(
                clippy::disallowed_methods,
                reason = "713x6：IO 实耗测量面（夹真实 await），冻结语义破坏预算递减；见上注释"
            )]
            let caching_started = std::time::Instant::now();
            let read_fut = async {
                if first_read { cr.read_first().await.map(|_| true) } else { cr.read_more().await }
            };
            match tokio::time::timeout(cache_deadline, read_fut).await {
                Ok(Ok(true)) => {},
                Ok(Ok(false)) => {
                    break Err(DispatcherError::Io(
                        "sniffing: stream ended before protocol identified".into(),
                    ));
                },
                Ok(Err(e)) => break Err(e),
                Err(_) => break Err(DispatcherError::SniffingTimeout),
            }
            cache_deadline = cache_deadline.saturating_sub(caching_started.elapsed());
            first_read = false;

            let payload = cr.cached_bytes();
            if payload.is_empty() {
                total_attempt += 1;
            } else {
                match sniffer.sniff(&payload, network) {
                    Ok(result) => break Ok(result),
                    Err(DispatcherError::NoClue) => total_attempt += 1,
                    Err(DispatcherError::NeedMoreData) => {},
                    Err(e) => break Err(e),
                }
            }
            if total_attempt >= 2 || cache_deadline.is_zero() {
                break Err(DispatcherError::SniffingTimeout);
            }
        }
    };

    let dest_ip = dest.address().ip();
    match content_result {
        Ok(content) => {
            // GH #336：内容嗅探产出的路由属性（Go 嗅探器直写 content.Attributes）。
            // Go ShouldSniffAttr：入站已预置属性（PlainHTTP）时不写入合成属性。
            let attributes = if suppress_attributes {
                HashMap::new()
            } else {
                content.attributes().cloned().unwrap_or_default()
            };
            if !metadata_domain.is_empty() {
                // 两者都有 → CompositeSniffResult 语义
                // protocol_for_domain 用 metadata 侧的 protocol
                let composite = crate::sniffer::CompositeSniffResult::new(
                    Box::new(crate::fakednssniffer::FakeDnsSniffResult::new(&metadata_domain))
                        as Box<dyn SniffResult>,
                    content,
                );
                // GH #326（Go CompositeResult.Protocol）：协议取内容侧
                let outcome = SniffOutcome {
                    protocol: Some(composite.protocol().to_string()),
                    domain: metadata_domain.clone(),
                    attributes,
                    metadata_source: SniffMetadataSource::FakeDnsAndContent,
                };
                if should_override(
                    &composite,
                    req,
                    dest_ip,
                    Some(&metadata_protocol),
                    fakedns_ip_in_pool,
                    None,
                ) {
                    // fakedns 路径（Go default.go:311 判 protocol != "fakedns" 才走
                    // RouteOnly）：拨号必须跟域名（fake IP 不可直连）→ 按 false 传。
                    let (new_dest, route_target) = override_dest(dest, &metadata_domain, false)?;
                    return Ok((new_dest, route_target, outcome));
                }
                return Ok((dest.clone(), None, outcome));
            }
            if fakedns_ip_in_pool {
                // bk8l（Go newFakeDNSThenOthers）：IP 在 fake 池但映射丢失 → 内容
                // 结果包成 fakedns+others（原始协议供 SnifferIsProtoSubsetOf 子集
                // 匹配），避免向失效假 IP 拨号黑洞。
                let wrapped = crate::fakednssniffer::DnsThenOthersSniffResult::new(
                    content.domain(),
                    content.protocol(),
                );
                let outcome = SniffOutcome {
                    protocol: Some(wrapped.protocol().to_string()),
                    domain: wrapped.domain().to_string(),
                    attributes,
                    metadata_source: SniffMetadataSource::FakeDns,
                };
                if should_override(&wrapped, req, dest_ip, None, true, Some(content.protocol())) {
                    // Go DispatchLink：isFakeIP（池内）时即使 routeOnly 也拨号跟域名
                    let (new_dest, route_target) = override_dest(dest, wrapped.domain(), false)?;
                    return Ok((new_dest, route_target, outcome));
                }
                return Ok((dest.clone(), None, outcome));
            }
            // 仅 content 结果
            let outcome = SniffOutcome {
                protocol: Some(content.protocol().to_string()),
                domain: content.domain().to_string(),
                attributes,
                metadata_source: SniffMetadataSource::Content,
            };
            if should_override(content.as_ref(), req, dest_ip, None, false, None) {
                let domain = content.domain().to_string();
                let (new_dest, route_target) = override_dest(dest, &domain, req.route_only)?;
                return Ok((new_dest, route_target, outcome));
            }
            Ok((dest.clone(), None, outcome))
        },
        Err(_) => {
            // content sniff 失败，仅用 metadata
            if metadata_domain.is_empty() {
                return Ok((dest.clone(), None, SniffOutcome::default()));
            }
            let meta_result = crate::fakednssniffer::FakeDnsSniffResult::new(&metadata_domain);
            // GH #326：元数据嗅探成功即回填 protocol，改写与否独立判定。
            let outcome = SniffOutcome {
                protocol: Some(metadata_protocol.clone()),
                domain: metadata_domain.clone(),
                attributes: HashMap::new(),
                metadata_source: SniffMetadataSource::FakeDns,
            };
            if should_override(
                &meta_result,
                req,
                dest_ip,
                Some(&metadata_protocol),
                fakedns_ip_in_pool,
                None,
            ) {
                let (new_dest, route_target) = override_dest(dest, &metadata_domain, false)?;
                return Ok((new_dest, route_target, outcome));
            }
            Ok((dest.clone(), None, outcome))
        },
    }
}

/// 根据 sniffing 结果产出拨号目标与路由目标。
///
/// 对应 Go default.go:311-315：非 routeOnly → Target = 域名 dest（拨号与路由都用
/// 域名）；routeOnly → RouteTarget = 域名 dest（仅路由用嗅探域名），拨号保持原
/// dest。fakedns 路径拨号必须跟域名（fake IP 不可直连），由调用方以
/// `route_only=false` 传入。返回 `(拨号 dest, 路由覆盖 dest)`。
fn override_dest(
    dest: &xray_common::net::destination::Destination,
    domain: &str,
    route_only: bool,
) -> Result<
    (
        xray_common::net::destination::Destination,
        Option<xray_common::net::destination::Destination>,
    ),
    DispatcherError,
> {
    // Go default.go:302/357 `net.ParseAddress(domain)`：嗅探域名若本身是 IP 字面量
    // （如 HTTP Host: 127.0.0.1），必须保留为 IP——一律域名化会让 ip/geoip 规则失效，
    // 并把字面量当主机名去解析。
    let new_addr = domain
        .parse::<xray_common::net::address::Address>()
        .unwrap_or_else(|_| xray_common::net::address::Address::new_domain(domain.to_string()));
    let domain_dest =
        xray_common::net::destination::Destination::new(new_addr, dest.port(), dest.network());
    if route_only {
        tracing::debug!(domain = %domain, "sniffed (route_only, dest unchanged, route target set)");
        return Ok((dest.clone(), Some(domain_dest)));
    }
    tracing::debug!(domain = %domain, "sniffed, overriding dest");
    Ok((domain_dest, None))
}

/// 从 destination + 结构化嗅探结果构造 RoutingContext。
///
/// 对应 Go `routing_context` 构造。
fn build_routing_context(
    dest: &xray_common::net::destination::Destination,
    outcome: &SniffOutcome,
) -> DispatcherContext {
    let mut ctx =
        DispatcherContext::new().with_target_port(dest.port()).with_network(dest.network());

    // 地址
    match dest.address().ip() {
        Some(ip) => ctx.target_ips = vec![ip],
        None => ctx = ctx.with_target_domain(dest.address().as_domain().unwrap_or("")),
    }

    // protocol（从 sniffing 结果设置；与 destination 改写独立，GH #326）
    if let Some(proto) = outcome.protocol.as_deref() {
        ctx = ctx.with_protocol(proto);
    }

    // 路由属性（GH #336，Go `content.Attributes` 经 `ctx.GetAttributes()` 供给
    // AttributeMatcher）
    if !outcome.attributes.is_empty() {
        ctx.attributes = outcome.attributes.clone();
    }

    ctx
}

/// 从 `from`（`ip:port`）解析源 IP。c10t：让 SourceIpMatcher 规则命中。
///
/// IPv6 形态为 `[::1]:80`（SocketAddr Display），需去方括号再解析。
fn parse_from_ip(from: &str) -> Option<IpAddr> {
    from.rsplit_once(':')
        .and_then(|(ip_s, _)| ip_s.trim_start_matches('[').trim_end_matches(']').parse().ok())
}

/// 从 `from`（`ip:port`）解析源端口。
fn parse_from_port(from: &str) -> Option<u16> {
    from.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

/// 从 `AccessContext` 投影出站拨号的入站会话信息（Go `session.InboundFromContext` 最小面）。
///
/// 仅 `inbound_name == "tun"` 且 dispatch 目的网络为 UDP、`from` 可解析出非 0 源端口时
/// 产出（Go d0a99089 `avoidDarwinTunUDPPort` 的入站条件）；其余返回 None——不伪造缺失
/// 端口/网络。`network` 取 dispatch 入口目的网络：TUN 入站流与目的同网络（UDP 流/计数
/// 均如此），非 UDP 派发（如 TUN TCP）不产出（等价 Go `inbound.Source.Network != UDP`）。
#[cfg(any(target_os = "macos", test))]
fn dial_inbound_from_access(
    access: Option<&AccessContext>,
    network: Network,
) -> Option<xray_transport::system_dialer::DialInbound> {
    let access = access?;
    if access.inbound_name != "tun" || network != Network::UDP {
        return None;
    }
    let source_port = parse_from_port(&access.from)?;
    if source_port == 0 {
        return None;
    }
    Some(xray_transport::system_dialer::DialInbound {
        name: access.inbound_name.clone(),
        source_network: network,
        source_port,
    })
}

/// 懒注册并取 counter（对应 Go `stats.Manager.GetCounter` 的 create-if-missing 语义）。
///
/// Rust 端 [`xray_features::stats::Manager::get_counter`] 仅查询（miss 返回 None），
/// dispatcher 需要在首次包装时注册 counter 才能被 stats API 查到。
fn get_or_register_counter_opt(
    stats: Option<&Arc<dyn xray_features::stats::Manager>>,
    name: &str,
) -> Option<Arc<dyn xray_features::stats::Counter>> {
    let m = stats?;
    // 不用 `.ok()` 吞错（bd 441no）：注册失败 = 该连接无计数，必须留痕。
    // 可见信号由 manager 侧 warn-once 给出（触顶/容量），此处只留 debug 轨迹——
    // 本函数在每连接 dispatch 路径上，逐次 warn 会刷屏。
    match xray_features::stats::get_or_register_counter(m.as_ref(), name) {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::debug!("stats counter `{name}` unavailable: {e}");
            None
        },
    }
}

/// 懒注册并取 online map（语义同上，`user>>>{email}>>>online` 计数面）。
fn get_or_register_online_map_opt(
    stats: Option<&Arc<dyn xray_features::stats::Manager>>,
    name: &str,
) -> Option<Arc<dyn xray_features::stats::OnlineMap>> {
    let m = stats?;
    match xray_features::stats::get_or_register_online_map(m.as_ref(), name) {
        Ok(om) => Some(om),
        Err(e) => {
            tracing::debug!("stats online map `{name}` unavailable: {e}");
            None
        },
    }
}

/// 从 access.from（`SocketAddr` 字符串形态）提取主机部分。
///
/// 对应 Go `sessionInbound.Source.Address.String()`：`1.2.3.4:80` → `1.2.3.4`、
/// `[::1]:80` → `[::1]`（带方括号，与 OnlineMap localhost 字面量形态一致）。
fn source_host(from: &str) -> &str {
    match from.rfind(':') {
        Some(i) => &from[..i],
        None => from,
    }
}

/// 在线 IP 引用计数守卫：连接 fut 结束（含 early return / panic unwind）时
/// 自动 remove_ip。对应 Go `context.AfterFunc(ctx, func() { om.RemoveIP(ip) })`
/// （default.go:224-229）。
struct OnlineIpGuard {
    om: Option<Arc<dyn xray_features::stats::OnlineMap>>,
    ip: String,
}

impl Drop for OnlineIpGuard {
    fn drop(&mut self) {
        if let Some(om) = &self.om {
            om.remove_ip(&self.ip);
        }
    }
}

// 后台 task 托管自 bd 4a1zy 起走 xray-frame `scope::ComponentScope`（组合包装
// udf `FxScope`）：生命周期集、拒发闸、排空/超时全部归框架件，本 crate 不再自持
// JoinSet 账本（双份账本 = 两套停机语义，已删）。

// ========== 出站选择原因（GH #323） ==========

/// 出站选择原因——Go `routedDispatch` 的 `isPickRoute` 三态（`app/dispatcher/default.go:442-502`）。
///
/// Access log 的 detour 组合按它区分，**只在本类型里拼串**：新增选择路径必须给出
/// 原因，不得自行拼 detour（否则 forced/rule/default 三态又会塌成一个布尔）。
#[derive(Debug, Clone, Copy)]
enum RoutePick {
    /// 平台初始化定向（Go `isPickRoute=1`）：`in ==> out`。
    ForcedTag,
    /// 路由规则命中（Go `isPickRoute=2`）：`in -> out`。
    RuleRoute,
    /// 兜底默认出站（Go `isPickRoute=0`）：`in >> out`。
    Default,
}

impl RoutePick {
    /// 组合 access log detour（Go `default.go:488-502`）：无入站 tag 只记出站 tag。
    fn detour(self, inbound_tag: &str, outbound_tag: &str) -> String {
        if outbound_tag.is_empty() {
            return String::new();
        }
        if inbound_tag.is_empty() {
            return outbound_tag.to_string();
        }
        match self {
            Self::ForcedTag => format!("{inbound_tag} ==> {outbound_tag}"),
            Self::RuleRoute => format!("{inbound_tag} -> {outbound_tag}"),
            Self::Default => format!("{inbound_tag} >> {outbound_tag}"),
        }
    }
}

// ========== DefaultDispatcher ==========

/// 默认分发器
///
/// 对应 Go `DefaultDispatcher struct { ohm, router, policy, stats, fdns }`。
pub struct DefaultDispatcher {
    /// 出站管理器
    pub ohm: Option<Arc<dyn OutboundHandlerManager>>,
    /// 路由器（可选）
    pub router: Option<Arc<dyn RoutingRouter>>,
    /// Policy manager（per-user 策略查询，对应 Go `policy.Manager`）。
    pub policy_manager: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    pub default_policy: xray_features::policy::Policy,
    /// Stats manager（对应 Go `stats.Manager`），用于按 tag 查 counter
    pub stats: Option<Arc<dyn xray_features::stats::Manager>>,
    /// FakeDnsEngine 引用
    pub fdns: Option<Arc<dyn crate::fakednssniffer::FakeDnsEngine>>,
    /// 所属 Instance 的 UDP 会话准入 owner（GH #597）：随 dispatch handler 链
    /// 下传 UdpDispatchSession（每会话两级准入：实例 cap + 进程聚合 cap）。
    udp_session_owner: Option<Arc<crate::udp_session::UdpSessionOwner>>,
    /// Access 日志 sink（对应 Go dispatcher `log.Record(accessMessage)`，bd 4uu）。
    ///
    /// None = 不记 access log（等价 Go ctx 无 AccessMessage → 不 Record）。
    pub access_sink: Option<Arc<dyn AccessLogSink>>,
    /// 活跃 dispatch link 准入预算（GH #254）：条数上界 + 每连接 pipe 字节聚合。
    ///
    /// 默认按档位内存计划派生（[`DispatchLinkBudget::from_memory_plan`]）；
    /// 许可在 `dispatch_link` 入口取得、随 dispatch future 终止归还。
    link_budget: Arc<crate::admission::DispatchLinkBudget>,
    /// 后台 dispatch task 收口（bd 4a1zy）：dispatch_link spawn 的处理 task 全部
    /// 归框架托管 scope（`in_flight` 计数 + 停机排空）。
    ///
    /// 档位 = **排空档**（arm/dispatcher/tun 族口径，ADR-0004 §2.2 Q1 档位表）：
    /// 排空 = 关闸 + abort 在途 + 等净。**stop 面在外部**：本组件无 close 面，
    /// 排空由宿主 watcher 调 `drain(timeout)` 完成（xray-core `functions.rs`）。
    ///
    /// Drop **不作**中止保证（ADR-0004 §2.2 Q3）：账本强引用归零时 udf
    /// `FxScope` 的 JoinSet drop 会中止全组，那是实现事实（时点随其他持有者
    /// 而定），不是契约保证——唯一可声称「在途归零」的口是 `drain`。
    scope: ComponentScope,
}

impl Debug for DefaultDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultDispatcher")
            .field("has_ohm", &self.ohm.is_some())
            .field("has_router", &self.router.is_some())
            .field("has_stats", &self.stats.is_some())
            .field("has_policy_manager", &self.policy_manager.is_some())
            .field("has_fdns", &self.fdns.is_some())
            .field("has_udp_session_owner", &self.udp_session_owner.is_some())
            .finish()
    }
}

impl Default for DefaultDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultDispatcher {
    /// 创建空 dispatcher。
    #[must_use]
    pub fn new() -> Self {
        Self {
            ohm: None,
            router: None,
            default_policy: xray_features::policy::Policy::default(),
            stats: None,
            fdns: None,
            policy_manager: None,
            udp_session_owner: None,
            access_sink: None,
            link_budget: crate::admission::DispatchLinkBudget::from_memory_plan(),
            scope: ComponentScope::new("dispatcher"),
        }
    }

    /// 活跃 dispatch link 准入预算（观测面：`active_links` / `reserved_bytes` /
    /// `rejected` / 峰值）。
    #[must_use]
    pub fn link_budget(&self) -> &Arc<crate::admission::DispatchLinkBudget> {
        &self.link_budget
    }

    /// 替换准入预算（测试用确定值；生产走 [`Self::new`] 的档位派生）。
    pub fn set_link_budget(&mut self, budget: Arc<crate::admission::DispatchLinkBudget>) {
        self.link_budget = budget;
    }

    /// 后台任务托管 scope（宿主停机编排面：`drain` 排空在途 dispatch task，
    /// 超时/失败由 `ComponentScope` 记 error，不静默）。
    pub fn scope(&self) -> &ComponentScope {
        &self.scope
    }

    /// 初始化。对应 Go `(*DefaultDispatcher).Init(config, om, router, pm, sm)`。
    pub fn init(
        &mut self,
        _config: &crate::Config,
        ohm: Arc<dyn OutboundHandlerManager>,
        router: Option<Arc<dyn RoutingRouter>>,
        default_policy: xray_features::policy::Policy,
        fdns: Option<Arc<dyn crate::fakednssniffer::FakeDnsEngine>>,
    ) {
        self.ohm = Some(ohm);
        self.router = router;
        self.default_policy = default_policy;
        self.fdns = fdns;
    }

    /// 设置 Policy Manager。对应 Go `(*DefaultDispatcher).Init` 传入 `pm policy.Manager`。
    ///
    /// 设置后，dispatch 用 `policy_for_level(user_level)` 动态查询策略，
    /// 而非使用硬编码 `default_policy`。当前 user_level 固定 0（dispatch 签名未携带用户信息）。
    pub fn set_policy_manager(&mut self, pm: Arc<dyn xray_features::policy::PolicyManager>) {
        self.policy_manager = Some(pm);
    }

    /// 注入 FakeDNS 引擎（对应 Go `DefaultDispatcher.fdns`，嗅探阶段反查 fake IP 域名）。
    pub fn set_fdns(&mut self, fdns: Option<Arc<dyn crate::fakednssniffer::FakeDnsEngine>>) {
        self.fdns = fdns;
    }

    /// 绑定所属 Instance 的 UDP 会话准入 owner（GH #597；None = 无实例预算）。
    pub fn set_udp_session_owner(
        &mut self,
        owner: Option<Arc<crate::udp_session::UdpSessionOwner>>,
    ) {
        self.udp_session_owner = owner;
    }

    /// 所属 Instance 的 UDP 会话准入 owner（dispatch handler 链转发用）。
    #[must_use]
    pub fn udp_session_owner(&self) -> Option<Arc<crate::udp_session::UdpSessionOwner>> {
        self.udp_session_owner.clone()
    }

    /// Start 钩子（空操作）。对应 Go `(*DefaultDispatcher).Start()`。
    pub fn start(&self) -> Result<(), DispatcherError> {
        Ok(())
    }

    /// Close 钩子（空操作）。对应 Go `(*DefaultDispatcher).Close()`。
    pub fn close(&self) -> Result<(), DispatcherError> {
        Ok(())
    }

    /// 分发入站连接，返回 inbound Link 给 inbound handler。
    ///
    /// 对应 Go `(*DefaultDispatcher).Dispatch(ctx, destination) (*transport.Link, error)`。
    ///
    /// # 流程（对应 Go `getLink` + `routedDispatch`）
    /// 1. 创建两对 pipe：`uplink`（inbound → outbound 上行）+ `downlink`（outbound → inbound 下行）
    /// 2. 拼装 inbound Link（读 downlink/写 uplink）+ outbound Link（读 uplink/写 downlink）
    /// 3. 调 [`Self::dispatch_link`] 在后台 spawn outbound handler
    /// 4. 返回 inbound Link 给 inbound 端
    ///
    /// 当前切片不含 sniffing / routing；handler 选择由 [`Self::dispatch_link`] 内部完成。
    pub fn dispatch(
        &self,
        destination: &xray_common::net::destination::Destination,
        sniffing_request: &SniffingRequest,
        inbound_tag: Option<&str>,
        outbound_tag: Option<&str>,
    ) -> Result<xray_transport::link::Link, DispatcherError> {
        self.dispatch_with_access(destination, sniffing_request, inbound_tag, outbound_tag, None)
    }

    /// 同 [`Self::dispatch`]，额外携带 [`AccessContext`] 进入路由上下文。
    ///
    /// DNS 查询经路由出站时用它置 `skip_dns_resolve`（Go nameserver_doh.go:186 /
    /// nameserver_tcp.go:147），避免路由再解析目标域名造成递归查询。
    pub fn dispatch_with_access(
        &self,
        destination: &xray_common::net::destination::Destination,
        sniffing_request: &SniffingRequest,
        inbound_tag: Option<&str>,
        outbound_tag: Option<&str>,
        access: Option<AccessContext>,
    ) -> Result<xray_transport::link::Link, DispatcherError> {
        // Go `d.policy.ForLevel(user.Level)`（app/dispatcher/default.go:162）：
        // 层级来自 ctx 的 `session.Inbound.User.Level`，不是固定 0——此前
        // per-user `levels.<n>.bufferSize/timeout` 在 IPC/DNS 这类走本入口的
        // 调用上一律失效（bd s6h2j）。
        let level = access.as_ref().map_or(0, |a| a.level);
        let policy = self
            .policy_manager
            .as_ref()
            .map_or(self.default_policy.clone(), |pm| pm.policy_for_level(level));
        // pipe 选项对应 Go transport/pipe.OptionsFromContext：
        // buffer.PerConnection → WithSizeLimit（512KiB 背压上限）。
        let pipe_opt = xray_buf::pipe::PipeOption {
            limit: policy.buffer.connection as i64,
            idle_timeout: Some(policy.timeout.connection_idle),
            ..xray_buf::pipe::PipeOption::default()
        };
        tracing::debug!(
            level,
            limit = pipe_opt.limit,
            idle_ms = policy.timeout.connection_idle.as_millis(),
            "dispatch: per-level policy applied to link pipes"
        );
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);

        // 查 inbound/outbound counter（对应 Go routedDispatch 中 getStatCounter）
        // counter_name 规则："{kind}>>>{tag}>>>traffic>>>{direction}"
        // Go 的 stats.Manager.GetCounter 为 create-if-missing；Rust 端 get_counter 仅查询，
        // 故用 get_or_register_counter 保持懒注册语义。
        // Go: inbound uplink = inbound 写上行 = up_w
        // Go: inbound downlink = inbound 读下行 = dn_r
        // Go: outbound uplink = outbound 读上行 = up_r
        // Go: outbound downlink = outbound 写下行 = dn_w
        // sm80①（原 oz1t 误用 per-user 门）：per-tag 计数受 `ForSystem().Stats`
        // 四门门控（Go proxyman/inbound/always.go:26,34 + outbound/handler.go:39,47），
        // 默认全 false 不计数；`UserUplink/Downlink` 只门控 user>>>email 计数
        // （Go default.go:162-166）。计数范围含协议 overhead：`mb.len()` 已含
        // header+payload，SizeStatWriter/Reader 累加语义与 Go 一致。
        let sys = self
            .policy_manager
            .as_ref()
            .map_or_else(xray_features::policy::SystemStats::default, |pm| pm.for_system());
        let inbound_uplink = if sys.inbound_uplink {
            inbound_tag.and_then(|tag| {
                get_or_register_counter_opt(
                    self.stats.as_ref(),
                    &format!("inbound>>>{tag}>>>traffic>>>uplink"),
                )
            })
        } else {
            None
        };
        let inbound_downlink = if sys.inbound_downlink {
            inbound_tag.and_then(|tag| {
                get_or_register_counter_opt(
                    self.stats.as_ref(),
                    &format!("inbound>>>{tag}>>>traffic>>>downlink"),
                )
            })
        } else {
            None
        };
        let outbound_uplink = if sys.outbound_uplink {
            outbound_tag.and_then(|tag| {
                get_or_register_counter_opt(
                    self.stats.as_ref(),
                    &format!("outbound>>>{tag}>>>traffic>>>uplink"),
                )
            })
        } else {
            None
        };
        let outbound_downlink = if sys.outbound_downlink {
            outbound_tag.and_then(|tag| {
                get_or_register_counter_opt(
                    self.stats.as_ref(),
                    &format!("outbound>>>{tag}>>>traffic>>>downlink"),
                )
            })
        } else {
            None
        };

        // 包装 link 端的 writer/reader
        // inbound 端：写上行（uplink）+ 读下行（downlink）
        let inbound_writer = crate::stats::maybe_wrap_writer(inbound_uplink, Box::new(up_w));
        let inbound_reader = crate::stats::maybe_wrap_reader(inbound_downlink, Box::new(dn_r));
        // outbound 端：读上行（uplink）+ 写下行（downlink）
        let outbound_reader = crate::stats::maybe_wrap_reader(outbound_uplink, Box::new(up_r));
        let outbound_writer = crate::stats::maybe_wrap_writer(outbound_downlink, Box::new(dn_w));

        let inbound = xray_transport::link::Link::new(inbound_reader, inbound_writer);
        let outbound = xray_transport::link::Link::new(outbound_reader, outbound_writer);
        // 启动 outbound handler；dispatch_link 内部 spawn handler.dispatch(outbound)
        self.dispatch_link(destination, outbound, sniffing_request, access, None)?;
        Ok(inbound)
    }

    /// 经 forced tag 定向拨号（对应 Go `tagged/taggedimpl.DialTaggedOutbound`，bd kz1）。
    ///
    /// Go 语义（impl.go:15-36）：设 `Content.SkipDNSResolve=true` + forced outbound tag
    /// 后走 `dispatcher.Dispatch` 完整链，消费点在 routedDispatch（default.go:443-454）：
    /// tag 无效即丢弃链路、不落默认出站。返回 Link 等价 Go `cnc.NewConnection` 包装。
    ///
    /// `SkipDNSResolve` 恒置位（Go taggedimpl/impl.go:18-22 先
    /// `Content{SkipDNSResolve:true}` 再 Dispatch）：本入口是内部拨号（目标通常
    /// 已是 IP，命中的往往是 IP 规则），经路由再解析会与拨号方互相递归。置位后
    /// 路由面不再解析（Go `router.go:205` 同门）、出站解析面见
    /// `default::current_skip_dns_resolve`。
    ///
    /// Go 消费方：geodata 下载（download.go:76）/ observatory（observer.go:146）/
    /// burst ping（ping.go:42）。
    pub fn dispatch_tagged(
        &self,
        destination: &xray_common::net::destination::Destination,
        tag: &str,
    ) -> Result<xray_transport::link::Link, DispatcherError> {
        if tag.is_empty() {
            return Err(DispatcherError::Other("empty forced outbound tag".into()));
        }
        // pipe 选项与 dispatch() 一致（Go DialTaggedOutbound 经同一 Dispatch 入口建链）
        let policy = self
            .policy_manager
            .as_ref()
            .map_or(self.default_policy.clone(), |pm| pm.policy_for_level(0));
        let pipe_opt = xray_buf::pipe::PipeOption {
            limit: policy.buffer.connection as i64,
            idle_timeout: Some(policy.timeout.connection_idle),
            ..xray_buf::pipe::PipeOption::default()
        };
        let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
        // inbound/outbound tag counter 均省略：Go ctx 无 session（DialTaggedOutbound 场景），
        // outbound counter 由 dispatch_link 尾段按命中 handler tag 懒注册。
        let inbound = xray_transport::link::Link::new(Box::new(dn_r), Box::new(up_w));
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));
        // 仅置 SkipDNSResolve（Go 同处无 AccessMessage ⇒ from/email 空）：
        // access 日志会记一条无来源的 accepted，与「内部拨号」这一事实相符。
        let access = AccessContext { skip_dns_resolve: true, ..AccessContext::default() };
        self.dispatch_link(
            destination,
            outbound,
            &SniffingRequest::default(),
            Some(access),
            Some(tag),
        )?;
        Ok(inbound)
    }

    /// 分发已有 link。
    ///
    /// 对应 Go `(*DefaultDispatcher).DispatchLink(ctx, dest, outbound) error`。
    ///
    /// 流程（对应 Go `routedDispatch`）：
    /// 1. 若 sniffing 启用：用 CachedReader 包装 outbound reader，读首包 → sniff → 可能覆盖 dest
    /// 2. `forced_tag` 非空：按 tag 直取 handler，无效即 Err，不回退默认 （Go default.go:443-454
    ///    "platform initialized detour"，tag 不存在直接丢弃不落默认出站）
    /// 3. 若有 router：用 RoutingContext 调 router.pick_route() 选出站 handler
    /// 4. 无 router 或路由失败：用默认 handler
    /// 5. 记 access log（Accepted，含 detour 组合；对应 Go default.go:488-502）
    /// 6. spawn handler.dispatch(link)
    ///
    /// `access` 为 None 时不记（等价 Go ctx 无 AccessMessage）。
    #[allow(clippy::too_many_arguments)] // Go dispatch 上下文五参面直译，打包聚合体属 API 变更
    pub fn dispatch_link(
        &self,
        destination: &xray_common::net::destination::Destination,
        outbound: xray_transport::link::Link,
        sniffing_request: &SniffingRequest,
        access: Option<AccessContext>,
        forced_tag: Option<&str>,
    ) -> Result<(), DispatcherError> {
        let ohm = self.ohm.as_ref().ok_or_else(|| {
            DispatcherError::Other("no outbound handler manager registered".into())
        })?;

        let forced_tag = forced_tag.map(str::to_string);
        // 预检查：forced tag 无效即同步 Err，绝不回退默认出站
        // （Go default.go:449-454 tag 不存在直接丢弃链路，DO NOT CHANGE 注释；
        // Rust 侧提升为同步错误，语义等价且调用方可提前感知）
        if !forced_tag.as_deref().unwrap_or_default().is_empty()
            && ohm.select_handler(forced_tag.as_deref().unwrap_or_default()).is_none()
        {
            return Err(DispatcherError::HandlerNotFound(forced_tag.unwrap_or_default()));
        }

        // 预检查：如果没有 router 也没有 default handler，直接报错
        // （sniffing 后路由可能找到非 default handler，但无 router 无 default = 必定失败）
        if forced_tag.as_deref().unwrap_or_default().is_empty()
            && self.router.is_none()
            && ohm.get_default_handler().is_none()
        // 无路由可用 → Rejected（Go 仅 errors log；rejected 记录为 assignment 要求的扩展）
        {
            if let (Some(sink), Some(ctx)) = (&self.access_sink, access) {
                sink.record_access(&AccessLogEntry {
                    from: ctx.from,
                    to: destination.to_string(),
                    status: "rejected",
                    reason: "no outbound handler available".into(),
                    email: ctx.email,
                    detour: ctx.inbound_tag,
                });
            }
            return Err(DispatcherError::HandlerNotFound("default".into()));
        }

        // 克隆必要数据进入 spawn
        let dest = destination.clone();
        // O2：嗅探关闭时（默认配置）不深拷 —— 其余字段只在 enabled 分支读，
        // 此前无条件 clone 一份 `Vec<String>`。
        let sniff_req = sniffing_request.enabled.then(|| sniffing_request.clone());
        let router = self.router.clone();
        let fdns = self.fdns.clone();
        let stats = self.stats.clone();
        // bd q1p5z：本实例的 DialerProxy 钩子随 dispatch task 绑定（不再走进程级
        // 单槽——多 Instance 并存时那会解析到别的实例的出站表）。
        let dialer_proxy_hook = ohm.dialer_proxy_hook();
        let ohm = Arc::clone(ohm);
        let access_sink = self.access_sink.clone();
        // per-user policy 层级（Go d.policy.ForLevel(user.Level)，default.go:162）：
        // access.level 缺省 0，无用户信息时与既有行为一致。
        let user_level = access.as_ref().map_or(0, |a| a.level);
        let policy = self
            .policy_manager
            .as_ref()
            .map_or(self.default_policy.clone(), |pm| pm.policy_for_level(user_level));
        // per-user stats 上下文（Go getLink default.go:161-185）：email 非空才挂接。
        let user_email = access.as_ref().map_or(String::new(), |a| a.email.clone());
        let user_host = access.as_ref().map_or(String::new(), |a| source_host(&a.from).to_string());
        // sm80①：outbound tag counter 门控（Go proxyman/outbound/handler.go:39,47
        // ForSystem().Stats.Outbound{Uplink,Downlink}），spawn 前取快照进 async。
        let sys_stats = self
            .policy_manager
            .as_ref()
            .map_or_else(xray_features::policy::SystemStats::default, |pm| pm.for_system());
        let policy_stats = policy.stats.clone();
        // s6h2j：level 策略（timeout + bufferSize）挂成 task-local 随 dispatch future
        // 走——出站侧（DialBridge）拿不到 access，只能经此读（Go 走 ctx
        // `policy.ForLevel`）。日志给出「配置生效」的直接观测点。
        tracing::debug!(
            level = user_level,
            buffer = policy.buffer.connection,
            idle_ms = policy.timeout.connection_idle.as_millis(),
            "dispatch_link: per-level policy bound to connection"
        );
        let conn_policy = policy.clone();
        // GH #254：活跃 dispatch link 准入——条数 + 每连接 pipe 字节（满载上界）聚合。
        // 许可移入 dispatch future，任何终态（路由失败/出站失败/取消/停机）随 Drop 归还。
        // pipe 本身惰性分配（建 `new_with_option` 不占缓冲），故此处拒绝时内存尚未分配。
        let Some(link_permit) = self
            .link_budget
            .try_acquire(crate::admission::link_reservation_bytes(policy.buffer.connection))
        else {
            return Err(DispatcherError::Other(format!(
                "dispatch link admission rejected: {}/{} active links, {}/{} pipe bytes reserved",
                self.link_budget.active_links(),
                self.link_budget.max_links(),
                self.link_budget.reserved_bytes(),
                self.link_budget.max_bytes()
            )));
        };
        // DNS 上游查询自身不再解析目标（Go `Content.SkipDNSResolve`）：`DialFn` 无
        // ctx 参数，与 `CONN_POLICY` 同款 task-local 是跨进 outbound 的唯一通道。
        let skip_dns_resolve = access.as_ref().is_some_and(|a| a.skip_dns_resolve);
        // 用户删除关在途连接（Go 760df396）：令牌在 outbound future 外层等取消。
        let user_cancel = access.as_ref().and_then(|a| a.user_cancel.clone());
        // 入站预置属性（Go content.Attributes）：空表不 clone，嗅探侧按 ShouldSniffAttr 抑制。
        let inbound_attributes =
            access.as_ref().map(|a| a.attributes.clone()).filter(|a| !a.is_empty());
        // GH #625：入站客户端源端点随 dispatch 作用域下发（HTTP 出站 {{.Source}} 消费）。
        let inbound_source = access.as_ref().map_or(String::new(), |a| a.from.clone());
        // Darwin TUN 出站 UDP 源口避让（Go d0a99089）：入站会话最小投影随 dispatch
        // 作用域下发（`DialFn` 签名只带 dest，同 `CONN_POLICY`/`INBOUND_SOURCE`）。
        // 非 macOS 生产构建不编译（零开销）；测试构建保留以验证传导。
        #[cfg(any(target_os = "macos", test))]
        let dial_inbound = dial_inbound_from_access(access.as_ref(), destination.network());
        let outbound_reader = outbound.reader;
        let outbound_writer = outbound.writer;
        let fut = CONN_POLICY.scope(conn_policy, async move {
            // GH #254：许可持有到本 future 结束（含所有早退路径）。
            let _link_permit = link_permit;
            // ---- Phase 1: Sniffing ----
            let mut cr = CachedReader::with_inner(outbound_reader);
            let (final_dest, route_target, sniff_outcome) =
                if let Some(sniff_req) = &sniff_req {
                    match sniff_connection(
                        &mut cr,
                        &dest,
                        sniff_req,
                        fdns.as_deref(),
                        inbound_attributes.as_ref(),
                    )
                    .await
                    {
                        Ok((d, rt, outcome)) => (d, rt, outcome),
                        Err(e) => {
                            tracing::debug!(dest = %dest, error = %e, "sniffing failed, using original dest");
                            (dest.clone(), None, SniffOutcome::default())
                        },
                    }
                } else {
                    (dest.clone(), None, SniffOutcome::default())
                };
            // ---- Phase 2: Forced tag 旁路（Go default.go:443-454）----
            let (handler, pick) = if !forced_tag.as_deref().unwrap_or_default().is_empty() {
                let tag = forced_tag.clone().unwrap_or_default();
                match ohm.select_handler(&tag) {
                    Some(h) => {
                        tracing::debug!(tag = %tag, "taking platform initialized detour for [%final_dest]");
                        (Some(h), RoutePick::ForcedTag)
                    },
                    None => {
                        // Go DO NOT CHANGE 注释：指定 tag 不存在时不得落到默认出站
                        tracing::error!(tag = %tag, "non existing tag for platform initialized detour");
                        // k057p（GH #106 同形）：pipe 两端 drop 都不传播 close——
                        // 只关下行会让入站写端静默缓冲（上行挂窗）。
                        outbound_writer.shutdown(); // 关下行 → inbound reader EOF
                        cr.interrupt(); // 断上行 → inbound writer 报错（pipe 转 errord）
                        return;
                    },
                }
            }
            // ---- Phase 2: Routing（resolved：domainStrategy DNS 解析路径） ----
            // pick_route_resolved 默认退化为同步 pick_route；RouterAdapter 生产实现
            // 委托 xray_app_router::Router::pick_route_resolved（携带完整 RoutingContext）。
            else if let Some(r) = &router {
                let mut ctx = build_routing_context(&final_dest, &sniff_outcome);
                // Go routing.Context 携带 inbound tag / source / user（c10t）：
                // InboundTagMatcher / SourceIpMatcher / UserMatcher 依赖这些字段；
                // 此前只回填 inbound_tag，source/user 静默失效 → 对应规则永不命中。
                if let Some(a) = &access {
                    ctx = ctx.with_inbound_tag(a.inbound_tag.as_str());
                    // c10t：源地址解析（`from` 是 "ip:port" 形态）；取 IP 部分。
                    if let Some(ip) = parse_from_ip(&a.from) {
                        ctx = ctx.with_source_ips(vec![ip]);
                    }
                    // c10t：源端口解析；同字符串 split。
                    if let Some(port) = parse_from_port(&a.from) {
                        ctx = ctx.with_source_port(xray_common::net::port::Port::new(port));
                    }
                    if !a.email.is_empty() {
                        ctx = ctx.with_user(a.email.as_str());
                    }
                    // 本地地址（Go `session.Inbound.Local`）：localIP/localPort 规则依赖。
                    if let Some(ip) = parse_from_ip(&a.local) {
                        ctx.local_ips = vec![ip];
                    }
                    if let Some(port) = parse_from_port(&a.local) {
                        ctx.local_port = xray_common::net::port::Port::new(port);
                    }
                    // VLESS 路由字节（Go `Inbound.VlessRoute`）：vlessRoute 端口规则依赖。
                    if a.vless_route != 0 {
                        ctx.vless_route = a.vless_route.to_string();
                    }
                    // DNS 查询防递归（Go `Content.SkipDNSResolve`）。
                    ctx.skip_dns_resolve = a.skip_dns_resolve;
                    // 入站预置属性（Go content.Attributes）：入站已有属性时
                    // 嗅探合成属性已被 ShouldSniffAttr 抑制，整表以入站为准。
                    if !a.attributes.is_empty() {
                        ctx.attributes = a.attributes.clone();
                    }
                    // GH #300：webhook 会话元数据——level 仅认证用户填（Go 只在
                    // `Inbound.User != nil` 时取 Level）；inboundName 同理。
                    if !a.email.is_empty() {
                        ctx.user_level = Some(a.level);
                    }
                    if !a.inbound_name.is_empty() {
                        ctx.inbound_name = Some(a.inbound_name.clone());
                    }
                }
                // GH #300：originalTarget = dispatch 入口目的地（嗅探改写前；
                // Go `Dispatch/DispatchLink` 均在入口 `ob.OriginalTarget = destination`）。
                ctx.original_target = Some(dest.to_string());
                // routeOnly（Go default.go:311-315）：路由用嗅探域名（route_target），
                // 拨号保持 final_dest（原 dest）。
                if let Some(rt) = &route_target {
                    ctx.route_target = Some(rt.clone());
                    // GH #300：webhook routeTarget = Go `Outbound.RouteTarget.String()`。
                    ctx.route_target_str = Some(rt.to_string());
                }
                match r.pick_route_resolved(&ctx).await {
                    Ok(route) => {
                        match ohm.select_handler(&route.outbound_tag) {
                            Some(h) => (Some(h), RoutePick::RuleRoute),
                            None => {
                                // Go default.go:469-470 DO NOT CHANGE：路由指定的 outboundTag
                                // 不存在时不得落默认出站（如 VLESS Reverse Proxy）。
                                tracing::warn!(tag = %route.outbound_tag, "non existing outTag");
                                // k057p（GH #106 同形）：pipe 两端 drop 都不传播 close——
                                // 只关下行会让入站写端静默缓冲（上行挂窗）。
                                outbound_writer.shutdown(); // 关下行 → inbound reader EOF
                                cr.interrupt(); // 断上行 → inbound writer 报错（pipe 转 errord）
                                return;
                            },
                        }
                    },
                    Err(_) => (ohm.get_default_handler(), RoutePick::Default),
                }
            } else {
                (ohm.get_default_handler(), RoutePick::Default)
            };

            let Some(handler) = handler else {
                // 无可用出站 → Rejected（Go 此处仅 errors log 后 return，bd 4uu 扩展记录）
                if let Some(sink) = &access_sink {
                    if let Some(ctx) = &access {
                        sink.record_access(&AccessLogEntry {
                            from: ctx.from.clone(),
                            to: final_dest.to_string(),
                            status: "rejected",
                            reason: "no outbound handler available".into(),
                            email: ctx.email.clone(),
                            detour: ctx.inbound_tag.clone(),
                        });
                    }
                }
                tracing::error!("no outbound handler available");
                // GH #106（Go default.go:484-488 Close+Interrupt）：pipe 两端的
                // drop 都不传播 close——不显式关腿，入站读端永远挂 wait_close、
                // 写端静默缓冲永不报错。
                outbound_writer.shutdown(); // 关下行 → inbound reader EOF
                cr.interrupt(); // 断上行 → inbound writer 报错（pipe 转 errord）
                return;
            };

            // ---- Access log（对应 Go default.go:488-502 routedDispatch 记录点） ----
            // Go: Record 发生在 handler.Dispatch 之前；detour 三态由 `RoutePick` 统一映射。
            if let (Some(sink), Some(ctx)) = (&access_sink, &access) {
                let detour = pick.detour(&ctx.inbound_tag, handler.tag());
                sink.record_access(&AccessLogEntry {
                    from: ctx.from.clone(),
                    to: final_dest.to_string(),
                    status: "accepted",
                    reason: String::new(),
                    email: ctx.email.clone(),
                    detour,
                });
            }
            // outbound counter（对应 Go routedDispatch 的 getStatCounter，按命中 tag 懒注册）：
            // uplink = outbound 读上行（reader），downlink = outbound 写下行（writer）
            let out_tag = handler.tag().to_string();
            // sm80①：同 dispatch()，outbound tag counter 受 ForSystem 门控（默认关）。
            let out_up = if sys_stats.outbound_uplink {
                get_or_register_counter_opt(
                    stats.as_ref(),
                    &format!("outbound>>>{out_tag}>>>traffic>>>uplink"),
                )
            } else {
                None
            };
            let out_dn = if sys_stats.outbound_downlink {
                get_or_register_counter_opt(
                    stats.as_ref(),
                    &format!("outbound>>>{out_tag}>>>traffic>>>downlink"),
                )
            } else {
                None
            };

            // CachedReader 始终包装 outbound_reader，sniffing 时回放缓存首包
            let mut reader: Box<dyn xray_buf::io::Reader> =
                crate::stats::maybe_wrap_reader(out_up, Box::new(cr));
            let mut writer = crate::stats::maybe_wrap_writer(out_dn.clone(), outbound_writer);

            // ---- per-user stats（对应 Go getLink default.go:161-185，email 非空挂接） ----
            // uplink：Go 包 inboundLink.Writer（上行 pipe 入站写端）；Rust inbound 端
            // 包装在生产入口（xray-core wiring），dispatch_link 仅持 outbound 端 →
            // 包 outbound reader（同一数据流的读出端，连接生命周期内计数等价，
            // 瞬时差 ≤ pipe 缓冲）。downlink：Go 包 outboundLink.Writer，同位。
            let _online_guard = if !user_email.is_empty() {
                if policy_stats.user_uplink {
                    let up = get_or_register_counter_opt(
                        stats.as_ref(),
                        &format!("user>>>{user_email}>>>traffic>>>uplink"),
                    );
                    reader = crate::stats::maybe_wrap_reader(up, reader);
                }
                if policy_stats.user_downlink {
                    let dn = get_or_register_counter_opt(
                        stats.as_ref(),
                        &format!("user>>>{user_email}>>>traffic>>>downlink"),
                    );
                    writer = crate::stats::maybe_wrap_writer(dn, writer);
                }
                // Go trackOnlineIP（default.go:224-229）：GetOrRegisterOnlineMap +
                // AddIP；RemoveIP 由 guard 在连接 fut 结束时执行（引用计数归零）。
                if policy_stats.user_online && !user_host.is_empty() {
                    let om = get_or_register_online_map_opt(
                        stats.as_ref(),
                        &format!("user>>>{user_email}>>>online"),
                    );
                    if let Some(om) = &om {
                        om.add_ip(&user_host);
                    }
                    Some(OnlineIpGuard { om, ip: user_host })
                } else {
                    None
                }
            } else {
                None
            };

            // ---- UDP443 policy（bd g35，Go handler.go:220-228；GH #386 归属 handler） ----
            // 策略与 handler 同对象：handler 取到哪一代，就按哪一代的策略裁决；
            // 仅 mux 启用的出站有 Some（Go h.udp443 只在 MultiplexSettings.Enabled 时设置）。
            if final_dest.network() == Network::UDP && final_dest.port().value() == 443 {
                if let Some(Udp443Policy::Reject) = handler.udp443_policy() {
                    // Go multiplex/client.go 5d8b2023 起改 proxy.DropUDP：先排水入向
                    // 数据至不活动窗到期，再中断 reader + 关下行（k057p 两腿收口保留）。
                    tracing::info!(tag = %out_tag, "XUDP rejected UDP/443 traffic");
                    drop_udp(reader, writer, udp443_drop_window()).await;
                    return;
                }
                // skip（Go goto out 直发）/ allow（xudp dispatch，mbc/nww 接入前等价直发）
            }

            // ---- EndpointOverride（bd g35，Go handler.go:206-209） ----
            // UDP 且 sniffing 将 OriginalTarget 改写为 Target 时，改写 XUDP 帧携带的
            // 逐包地址：上行 original→override，下行 override→original。
            let (reader, writer) =
                if final_dest.network() == Network::UDP && final_dest.address() != dest.address() {
                    let original = dest.address().clone();
                    let target = final_dest.address().clone();
                    (
                        Box::new(crate::endpoint_override::EndpointOverrideReader::new(
                            reader,
                            original.clone(),
                            target.clone(),
                        )) as Box<dyn xray_buf::io::Reader>,
                        Box::new(crate::endpoint_override::EndpointOverrideWriter::new(
                            writer, target, original,
                        )) as Box<dyn xray_buf::io::Writer>,
                    )
                } else {
                    (reader, writer)
                };
            let final_link = xray_transport::link::Link::new(reader, writer);

            // splice 下行出站计数器随 access 抵达 splice 泵（Go proxy.go:762
            // readCounter.Add 等价）：下行直达 raw fd 绕过 link.writer 的
            // SizeStat 包装，必须在泵回填，否则 Linux splice 路径统计恒 0。
            let mut access = access;
            if let Some(a) = access.as_mut() {
                a.splice_down_out = out_dn.clone();
            }
            let fut =
                handler.dispatch_with_access(&final_dest, final_link, access.unwrap_or_default());
            let _ = fut.await;
        });
        let fut = SKIP_DNS_RESOLVE.scope(skip_dns_resolve, fut);
        // GH #625：`{{.Source}}` 消费面（HTTP 出站）在 outbound 侧读，scope 与
        // `SKIP_DNS_RESOLVE` 同层——整个 dispatch（含 handler.dispatch_with_access）
        // 都能看到。
        let inbound_source_addr = inbound_source.parse::<std::net::SocketAddr>().ok();
        let fut = INBOUND_SOURCE.scope(inbound_source, fut);
        // finalmask `proxy-protocol` 客户端头源地址（Go `finalmask.go DialTCP`：
        // `dialer.Source = inbound.Source.RawNetAddr()`）；与上面同层。
        let fut = xray_transport::finalmask::proxyprotocol::INBOUND_SOURCE_ADDR
            .scope(inbound_source_addr, fut);
        // bd q1p5z：dispatch scope 内 `dial_system` 读本实例钩子（Go
        // `outbound.ManagerFromContext(ctx)` 同构）——scope 外才退回进程级兼容槽。
        let fut = xray_transport::system_dialer::DIALER_PROXY.scope(dialer_proxy_hook, fut);
        // Go 同款：入站会话信息随 dispatch future 进入出站 UDP 拨号（macOS 消费；
        // Go d0a99089）。总是 scope（含 None）以防嵌套 dispatch 继承外层上下文。
        #[cfg(any(target_os = "macos", test))]
        let fut = xray_transport::system_dialer::DIAL_INBOUND.scope(dial_inbound, fut);

        // 停机窗内 scope 已关 / 容量触顶：拒发必须回错（否则连接静默挂住等对端
        // 超时）。分流留痕与计数归 ComponentScope::spawn（xray-frame R3 共享件），
        // 此处把 typed 原因交给调用方（F-6：容量拒绝不得改写成「shutting down」
        // ——那会让排障指向停机而非过载）。
        let spawned = match user_cancel {
            // 取消 = drop 本连接 outbound future（link 与远端随 drop 关闭）。
            Some(token) => self
                .scope
                .spawn(async move {
                    let _ = token.run_until_cancelled(fut).await;
                })
                .map(|_| ()),
            None => self.scope.spawn(fut).map(|_| ()),
        };
        spawned.map_err(|err| {
            DispatcherError::Other(match err {
                skeleton_infra::fx::AdmissionError::Closed => "dispatcher shutting down".into(),
                other => format!("dispatcher spawn admission rejected: {other}"),
            })
        })
    }

    /// A1 直派的路由决策胶水（bd 5nzi5）：仅做「路由/兜底 → 出站 handler 选择」，
    /// 不拨号、不建 pipe、不 spawn。语义与 [`Self::dispatch_link`] 路由分支一致
    /// （完整 RoutingContext 回填 + resolved 解析；嗅探关闭 → outcome 默认）。
    ///
    /// 返回 `None` = 直派不接管，调用方回退管道路径（无路由可用 / 路由 tag 不
    /// 存在 / 无兜底 handler——三者管道路径各有既定 rejected/warn 语义）。
    /// `detour` 串由私有 `RoutePick::detour` 在本 crate 内拼好返回（拼串纪律不外泄）。
    pub async fn pick_direct_handler(
        &self,
        dest: &xray_common::net::destination::Destination,
        access: &AccessContext,
    ) -> Option<(Arc<dyn DispatchHandler>, String)> {
        let ohm = self.ohm.as_ref()?;
        // 与 dispatch_link 预检查同判据：无 router 且无 default = 必定失败。
        if self.router.is_none() && ohm.get_default_handler().is_none() {
            return None;
        }
        // 嗅探关闭（A1 一期门控）→ 结构化嗅探结果为默认值。
        let mut ctx = build_routing_context(dest, &SniffOutcome::default());
        // 路由上下文回填与 dispatch_link 路由分支逐字段对齐（c10t/GH #300 等同源）。
        ctx = ctx.with_inbound_tag(access.inbound_tag.as_str());
        if let Some(ip) = parse_from_ip(&access.from) {
            ctx = ctx.with_source_ips(vec![ip]);
        }
        if let Some(port) = parse_from_port(&access.from) {
            ctx = ctx.with_source_port(xray_common::net::port::Port::new(port));
        }
        if !access.email.is_empty() {
            ctx = ctx.with_user(access.email.as_str());
        }
        if let Some(ip) = parse_from_ip(&access.local) {
            ctx.local_ips = vec![ip];
        }
        if let Some(port) = parse_from_port(&access.local) {
            ctx.local_port = xray_common::net::port::Port::new(port);
        }
        if access.vless_route != 0 {
            ctx.vless_route = access.vless_route.to_string();
        }
        ctx.skip_dns_resolve = access.skip_dns_resolve;
        if !access.attributes.is_empty() {
            ctx.attributes = access.attributes.clone();
        }
        if !access.email.is_empty() {
            ctx.user_level = Some(access.level);
        }
        if !access.inbound_name.is_empty() {
            ctx.inbound_name = Some(access.inbound_name.clone());
        }
        ctx.original_target = Some(dest.to_string());
        let (handler, pick) = if let Some(r) = &self.router {
            match r.pick_route_resolved(&ctx).await {
                Ok(route) => {
                    // Go default.go:469-470 DO NOT CHANGE：路由 tag 不存在不得落
                    // 默认出站——直派不接管，回退管道路径走既有 warn 语义。
                    match ohm.select_handler(&route.outbound_tag) {
                        Some(h) => (Some(h), RoutePick::RuleRoute),
                        None => return None,
                    }
                },
                Err(_) => (ohm.get_default_handler(), RoutePick::Default),
            }
        } else {
            (ohm.get_default_handler(), RoutePick::Default)
        };
        let handler = handler?;
        let detour = pick.detour(&access.inbound_tag, handler.tag());
        Some((handler, detour))
    }
}

// ========== CachedReader ==========

/// 缓存 reader：嗅探时暂存 payload，避免数据丢失
///
/// 对应 Go `cachedReader struct { sync.Mutex; reader buf.TimeoutReader; cache buf.MultiBuffer }`。
///
/// 读首包时缓存到 `cache`，后续正常读取时先回放缓存再读 inner，确保数据不丢。
pub struct CachedReader {
    /// 内部 reader
    inner: Option<Box<dyn xray_buf::io::Reader>>,
    /// 已缓存的 MultiBuffer（sniffing 时暂存的首包）
    cache: Option<MultiBuffer>,
}

impl Debug for CachedReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedReader")
            .field("has_inner", &self.inner.is_some())
            .field("has_cache", &self.cache.is_some())
            .finish()
    }
}

impl Default for CachedReader {
    fn default() -> Self {
        Self::new()
    }
}

impl CachedReader {
    /// 创建空 cached reader。
    #[must_use]
    pub fn new() -> Self {
        Self { inner: None, cache: None }
    }

    /// 用 inner reader 构造。
    #[must_use]
    pub fn with_inner(r: Box<dyn xray_buf::io::Reader>) -> Self {
        Self { inner: Some(r), cache: None }
    }

    /// 设置内部 reader。
    pub fn set_inner(&mut self, r: Box<dyn xray_buf::io::Reader>) {
        self.inner = Some(r);
    }

    /// 中断：清空 cache 并中断内部 reader。
    pub fn interrupt(&mut self) {
        self.cache = None;
        if let Some(inner) = self.inner.as_ref() {
            inner.interrupt();
        }
    }

    /// 读首包并缓存。返回首包字节的引用（通过 cache）。
    ///
    /// 对应 Go `cachedReader.ReadFirst` — 读 MultiBuffer 存入 cache。
    pub async fn read_first(&mut self) -> Result<(), DispatcherError> {
        if self.cache.is_some() {
            return Ok(());
        }
        let inner = self
            .inner
            .as_mut()
            .ok_or_else(|| DispatcherError::Io("cached reader: no inner reader".into()))?;
        let mb = inner
            .read_multi_buffer()
            .await
            .map_err(|e| DispatcherError::Io(format!("cached reader read_first: {e}")))?;
        if !mb.is_empty() {
            self.cache = Some(mb);
        }
        Ok(())
    }

    /// 在已缓存的首包后追加读一包（need-more 重试用）。返回是否实际读到字节。
    ///
    /// 对应 Go `cachedReader.ReadMore`：sniffer 返回 `ErrProtoNeedMoreData` 时
    /// 200ms×2 次重试预算，等客户端 ClientHello 后续分段到达。仅追加（不清空首包
    /// 缓存）；cache 为空等价单次 read（不视作首包保护，由调用方自决）。
    pub async fn read_more(&mut self) -> Result<bool, DispatcherError> {
        let inner = self
            .inner
            .as_mut()
            .ok_or_else(|| DispatcherError::Io("cached reader: no inner reader".into()))?;
        let mb = inner
            .read_multi_buffer()
            .await
            .map_err(|e| DispatcherError::Io(format!("cached reader read_more: {e}")))?;
        if mb.is_empty() {
            return Ok(false);
        }
        if let Some(c) = self.cache.as_mut() {
            c.merge(mb);
        } else {
            self.cache = Some(mb);
        }
        Ok(true)
    }

    /// 取缓存的首包字节（用于 sniffing）。
    ///
    /// 单缓冲（读路径的常见形态）直接借用池化 Buffer，零拷贝；只有多缓冲才扁平化。
    /// O3：此前每次嗅探尝试都整块拷成新 `Vec`（NoClue 重试最多 3 次/连接）。
    /// 诊断/嗅探快照访问器，非 relay 数据热路径。
    #[allow(
        clippy::disallowed_methods,
        reason = "嗅探快照访问器（非 relay 热路径）：多缓冲才整链扁平化，单缓冲借用；数据面传递仍走池化 MultiBuffer"
    )]
    pub fn cached_bytes(&self) -> Cow<'_, [u8]> {
        match self.cache.as_ref() {
            Some(mb) if mb.buffer_count() > 1 => Cow::Owned(mb.to_vec()),
            Some(mb) => Cow::Borrowed(mb.iter().next().map_or(&[][..], |b| b.as_ref())),
            None => Cow::Borrowed(&[]),
        }
    }
}

impl xray_buf::io::Reader for CachedReader {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer, xray_buf::io::Error>> + Send + '_>> {
        Box::pin(async move {
            // 先回放缓存
            if let Some(cached) = self.cache.take() {
                if !cached.is_empty() {
                    return Ok(cached);
                }
            }
            // 缓存空，读 inner
            let inner = self.inner.as_mut().ok_or_else(|| {
                xray_buf::io::Error::ReadError("cached reader: no inner reader".into())
            })?;
            inner.read_multi_buffer().await
        })
    }

    /// 中断转发（k057p：dispatch 拒绝分支的 reader 腿收口要求中断穿透
    /// `Box<dyn Reader>` 链直达 pipe 读端；trait 默认空操作会吞掉中断）。
    fn interrupt(&self) {
        if let Some(inner) = self.inner.as_ref() {
            inner.interrupt();
        }
    }

    /// 嗅探缓存不改变读端身份（GH #122：mux client 的 pipe 判定须穿透 sniff 层）。
    fn is_pipe_reader(&self) -> bool {
        self.inner.as_ref().is_some_and(|inner| inner.is_pipe_reader())
    }
}

// ========== DialBridge：通用 Dial→Bridge adapter ==========

use xray_transport::{
    bridge::{bridge_link_with_link, bridge_link_with_stream_full},
    connection::Connection,
};

/// 拨号闭包类型：dest → `Box<dyn Connection>`
pub type DialFn = Arc<
    dyn Fn(
            &xray_common::net::destination::Destination,
        ) -> PinFuture<Result<Box<dyn Connection>, String>>
        + Send
        + Sync,
>;

/// 通用 dial→bridge adapter。
///
/// 接收一个拨号闭包（dest → Connection），impl [`DispatchHandler`]。
/// `dispatch(dest, link)` 内部：`dial(dest)` →
/// [`bridge_link_with_stream`](xray_transport::bridge::bridge_link_with_stream)（link, remote）。
///
/// ## 代理链（Proxy Chain）
///
/// 对应 Go `OutboundHandlerEntry.dial()` 中 `senderSettings.ProxySettings.HasTag()` 逻辑。
/// 当 `proxy_chain_tag` 存在时，dispatch 不直接拨号，而是：
/// 1. 通过 `outbound_manager` 按 tag 查找 chained handler
/// 2. 创建 duplex pipe（client 端返回给调用者，proxy 端桥接到 chained handler）
/// 3. 将 link 桥接到 client 端，chained handler 处理真实拨号
pub struct DialBridge {
    tag: String,
    dial: DialFn,
    /// 代理链配置（对应 Go `senderSettings.ProxySettings`）。
    ///
    /// 用 `RwLock` 包裹以支持注册后设置（Phase 1 注册 handler，Phase 2 设置代理链）。
    proxy_chain: parking_lot::RwLock<ProxyChainConfig>,
    /// 可选 policy：None 时 bridge 用 `TimeoutPolicy::default()`。
    /// 由 dispatcher 在装配时通过 [`Self::with_policy`] 注入，按 user_level 查询。
    policy: parking_lot::RwLock<Option<xray_features::policy::TimeoutPolicy>>,
    /// splice 出站信号（Go `ob.CanSpliceCopy = 1`，freedom.go:260 唯一置 1 点）。
    ///
    /// 仅 freedom 装配置 true（xray-core outbound.rs freedom 分支）；代理链
    /// 激活时本标志不生效（Go 链上后续出站 CanSpliceCopy=2/3 天然拒绝）。
    splice_outbound: std::sync::atomic::AtomicBool,
    /// 最近一次 dispatch 的 splice 准入结果（[`Self::splice_admitted`] 读；
    /// Arc 便于 dispatch future（'static）捕获落盘）。
    splice_admitted: Arc<std::sync::atomic::AtomicBool>,
    /// chained dispatch task 收口（bd 4a1zy）：bridge 自持托管 scope。
    ///
    /// 档位 = **排空档**（arm/dispatcher/tun 族口径，ADR-0004 §2.2 Q1 档位表）。
    /// stop 面 = [`Self::close_and_wait`]（GH #143 契约形态：关准入 → 排空 →
    /// 完成回执）或宿主 drop 兜底——Drop 时 `FxScope` 若为最后一份强引用，则
    /// JoinSet drop ⇒ abort 全组（udf 语义，实现事实而非保证）；走 drop 兜底
    /// 即无回执，禁声称「在途归零」。
    scope: ComponentScope,
    /// 代理链失败累计（chain handler 缺失 / 无 outbound manager / 关闸拒发 三种）。
    ///
    /// epyge：前两类原先只记 error 日志后**静默 return**——下行永不关闭，
    /// 客户端侧表现为「挂起」（伪装成慢）。改为显式失败后，此计数 = 断链
    /// 次数（可观测面，配合 error 日志定位「哪条链、哪个 tag」）。
    proxy_chain_failures: Arc<std::sync::atomic::AtomicU64>,
}

/// 入站 splice 元数据的 dispatch 作用域通道（txno-splice）。
///
/// 对应 Go `session.InboundFromContext(ctx).Conn`——入站 raw fd 经 dispatcher
/// ctx 抵达出站桥接判定点。生产链：入站协议层把 `dup` 克隆 + CanSpliceCopy
/// 放进 [`AccessContext`] → freedom 出站（[`crate::AccessContext`] 消费者）
/// 在 `tcp.dispatch` 外层 `.scope(...)` → [`DialBridge::dispatch`] 桥接判定处
/// `try_with` 读取。模式与 freedom 的 `PROXY_PROTO_SRC` task-local 一致。
#[derive(Clone, Default)]
pub struct InboundSpliceMeta {
    /// Go `session.Inbound.CanSpliceCopy`（1=可）。
    pub can_splice_copy: i32,
    /// 入站裸 TCP 克隆（Go `session.Inbound.Conn`，Arc 共享——TcpStream 非
    /// Clone，且 Go `net.Conn` 本就是指针语义）。
    pub raw: Option<Arc<tokio::net::TcpStream>>,
    /// splice 下行出/入站计数器（Go proxy.go:761-765，随 access 自
    /// [`AccessContext`] 复制）；泵回填 splice 字节，语义见
    /// [`AccessContext::splice_down_out`](crate::default::AccessContext::splice_down_out)。
    pub down_out: Option<Arc<dyn xray_features::stats::Counter>>,
    pub down_in: Option<Arc<dyn xray_features::stats::Counter>>,
}

impl std::fmt::Debug for InboundSpliceMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundSpliceMeta")
            .field("can_splice_copy", &self.can_splice_copy)
            .field("raw", &self.raw.is_some())
            .field("down_out", &self.down_out.is_some())
            .field("down_in", &self.down_in.is_some())
            .finish()
    }
}

tokio::task_local! {
    /// 当前 dispatch 的入站 splice 元数据；未 scope 时为 `None`。
    pub static INBOUND_SPLICE: InboundSpliceMeta;
}

tokio::task_local! {
    /// 本连接的 per-level 策略（Go ctx 里的 `policy.ForLevel(user.Level)`），
    /// 随 dispatch future 走（`INBOUND_SPLICE` 同款机制）。
    ///
    /// 设置点 = [`DefaultDispatcher::dispatch_link`]（按 `access.level` 查
    /// `policy_manager`，Go default.go:162）；消费点 = [`DialBridge`] 的桥接
    /// 超时与代理链 pipe 上限——`DispatchHandler::dispatch(dest, link)` 无 ctx
    /// 参数，task-local 是跨进 outbound 的唯一通道（Go 靠 ctx）。
    static CONN_POLICY: xray_features::policy::Policy;
}

tokio::task_local! {
    /// 本次 dispatch 是否为「DNS 上游查询自身」（Go `Content.SkipDNSResolve`，
    /// proxyman/outbound/handler.go:182）。
    ///
    /// 设置点 = [`DefaultDispatcher::dispatch_link`]（取 `access.skip_dns_resolve`）；
    /// 消费点 = 出站解析面（`xray-core` targetStrategy、freedom finalRules 预检）——
    /// 那两处都拿不到 `AccessContext`（`DialFn` 签名只带 dest），`CONN_POLICY`
    /// 同款 task-local 是唯一不新增中间层的通道。
    static SKIP_DNS_RESOLVE: bool;
}

tokio::task_local! {
    /// 当前连接的入站客户端源端点（Go `session.InboundFromContext(ctx).Source`，
    /// `SocketAddr` Display 形态：`192.0.2.10:54321` / `[2001:db8::5]:54321`）。
    ///
    /// 设置点 = [`DefaultDispatcher::dispatch_link`]（取 `access.from`）；消费点 =
    /// HTTP 出站 header 模板 `{{.Source}}`（GH #625：Go `fillRequestHeader` 用
    /// inbound.Source 渲染，此前误用 sendThrough 源 IP `DIAL_SRC`——那是本端
    /// socket bind 语义，不是对端元数据）。`DialFn` 签名只带 dest，task-local
    /// 是跨进 outbound 的唯一通道（`CONN_POLICY` 同款）。未 scope（内部 tagged
    /// dispatch / 直连调用）= 空串，消费方降级 Go fallback `tcp:0.0.0.0:0`。
    pub static INBOUND_SOURCE: String;
}

/// 当前连接的 per-level 策略；不在 dispatch 内（直连调用/测试）时 `None`。
#[must_use]
fn current_conn_policy() -> Option<xray_features::policy::Policy> {
    CONN_POLICY.try_with(Clone::clone).ok()
}

/// 本次 dispatch 是否要求跳过出站域名解析；不在 dispatch 内（直连调用/测试）时
/// `false`（= 正常解析）。
///
/// 出站解析点据此跳过 targetStrategy / finalRules 预检解析，防「NS 地址是域名 →
/// 解析 → 再 dispatch → 再解析」递归（Go proxyman/outbound/handler.go:182）。
#[must_use]
pub fn current_skip_dns_resolve() -> bool {
    SKIP_DNS_RESOLVE.try_with(|v| *v).unwrap_or(false)
}

/// splice 准入激活累计（txno-splice 生产观测：零拷贝下行快路径接管连接数）。
///
/// [`DialBridge::dispatch`] 桥接判定每准入一连接 +1；Windows/macOS（平台闸门）
/// 与未准入连接恒不增。e2e 以增量断言激活路径真实接管
/// （xray-core `integration_splice_admitted_two_stack_echo`）。
pub static SPLICE_ADMISSIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// 代理链配置。
struct ProxyChainConfig {
    /// 代理链目标 tag（对应 Go `senderSettings.ProxySettings.Tag`）。
    chain_tag: Option<String>,
    /// 出站管理器引用（代理链拨号时查找 chained handler）。
    outbound_manager: Option<Arc<dyn OutboundHandlerManager>>,
}

impl DialBridge {
    #[must_use]
    pub fn new(tag: impl Into<String>, dial: DialFn) -> Self {
        let tag: String = tag.into();
        Self {
            scope: ComponentScope::new(format!("dial-bridge:{tag}")),
            tag,
            dial,
            proxy_chain: parking_lot::RwLock::new(ProxyChainConfig {
                chain_tag: None,
                outbound_manager: None,
            }),
            policy: parking_lot::RwLock::new(None),
            splice_outbound: std::sync::atomic::AtomicBool::new(false),
            splice_admitted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            proxy_chain_failures: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    /// 最近一次 dispatch 的 splice 准入结果（Go `CopyRawConn splice` debug
    /// 日志的可观测对应物；并发 dispatch 下为最后完成者，测试/诊断用）。
    #[must_use]
    pub fn splice_admitted(&self) -> bool {
        self.splice_admitted.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// dial 闭包只读句柄（A1 直派，bd 5nzi5）：`FreedomDispatchBridge` 复用同一
    /// 拨号链（targetStrategy / sendThrough / sockopt / fragment / destination
    /// override / retry 预算全在闭包内），语义与管道路径拨号逐字节一致。
    #[must_use]
    pub fn dial_fn(&self) -> DialFn {
        Arc::clone(&self.dial)
    }

    /// 代理链失败累计（chain handler 缺失 / 无 outbound manager / 关闸拒发）。
    ///
    /// epyge 的可观测面：这些失败原先静默 return（连接挂起），现改为显式
    /// 失败并断下行 ⇒ 计数 = 断链次数。
    #[must_use]
    pub fn proxy_chain_failures(&self) -> u64 {
        self.proxy_chain_failures.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 托管 scope 只读句柄（[`DefaultDispatcher::scope`] 同款约定）：宿主/测试
    /// 据此读 `in_flight()` / `is_closed()` 等在途与停机态。
    #[must_use]
    pub fn scope(&self) -> &ComponentScope {
        &self.scope
    }

    /// 排空收口（GH #143 / bd o0zmw：与 reverse portal `RuntimePortal::close_and_wait`
    /// 同一契约形态——关准入 → 排空 → 完成回执）。
    ///
    /// 实现 = 本件托管 scope 的排空档（[`ComponentScope::drain`]：关闸 → abort
    /// 在途 → 等净，带超时），复用框架既有 gate，不新造机制（§3.5.2）。关闸后
    /// 新 chained dispatch 在私有 `dispatch_via_chain` 处拒发并显式断链计数
    /// （fail-visible，见该处）。回执 = udf `ShutdownReport`：`timed_out > 0`
    /// 即排空不完整，调用方禁声称「在途归零」。
    ///
    /// 生产接线残余（与 batch14 残余 #4 同类）：DialBridge 归出站表/装配层所有，
    /// `Feature::close` 同步签名暂无法在实例停机序里 await 本口；宿主（测试 /
    /// framework 装配路径）可显式调用本口做有界收口。
    pub async fn close_and_wait(
        &self,
        timeout: std::time::Duration,
    ) -> skeleton_infra::fx::ShutdownReport {
        self.scope.drain(timeout).await
    }

    /// 标记本桥为 splice 出站（Go `ob.CanSpliceCopy = 1`，freedom.go:260）。
    ///
    /// 仅 freedom 装配调用（xray-core outbound.rs freedom 分支）。用 `&self`
    /// 因为 handler 注册后才能到达协议分支。
    pub fn set_splice_outbound(&self, enabled: bool) {
        self.splice_outbound.store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    /// 注入 per-dispatch 桥接 policy（bd 4-6：bridge 数据面超时接 policy）。
    /// 用 `&self` 因为注册 handler 之后仍可能需要按 per-dispatch 设置。
    pub fn with_policy(&self, p: xray_features::policy::TimeoutPolicy) {
        *self.policy.write() = Some(p);
    }

    /// 取当前 policy（无显式设置时用 default）。
    ///
    /// 只取装配期注入值（`xray-core` 按**出站自己的** `userLevel` 注入，Go
    /// `freedom.go:208 h.policyManager.ForLevel(h.config.UserLevel)` /
    /// `socks/client.go:100` / `vmess/outbound:136` 同语义）——**不**改成入站
    /// 用户层级的 timeout：Go 的出站超时取自出站用户配置，入站层级只决定
    /// relay pipe 的 buffer/空闲窗（见 [`Self::current_pipe_limit`]）。
    fn current_policy(&self) -> xray_features::policy::TimeoutPolicy {
        self.policy.read().clone().unwrap_or_default()
    }

    /// 本连接 pipe 的背压上限（字节，-1 = 无限）。
    ///
    /// Go 全部 relay pipe 出自 `getLink`（app/dispatcher/default.go:140-143 →
    /// transport/pipe/pipe.go:47-61 `OptionsFromContext`：`limit = buffer.PerConnection`），
    /// 即**按用户层级**取值。此前本处硬编码 `BufferPolicy::default()`（只认 env），
    /// 配置的 `levels.<n>.bufferSize` 形同虚设（bd s6h2j）。
    fn current_pipe_limit(&self) -> i64 {
        current_conn_policy().map_or_else(
            || xray_features::policy::BufferPolicy::default().connection as i64,
            |p| p.buffer.connection as i64,
        )
    }

    /// 设置代理链 tag 和出站管理器。
    ///
    /// 对应 Go `senderSettings.ProxySettings.Tag`。
    /// 必须同时设置 `outbound_manager`，否则代理链无法查找 chained handler。
    ///
    /// 因为 `DialBridge` 在注册为 `DispatchHandler` 后仍需设置代理链，
    /// 此方法接受 `&self`（内部用 `RwLock` 保护）。
    pub fn set_proxy_chain(
        &self,
        chain_tag: impl Into<String>,
        manager: Arc<dyn OutboundHandlerManager>,
    ) {
        let mut guard = self.proxy_chain.write();
        guard.chain_tag = Some(chain_tag.into());
        guard.outbound_manager = Some(manager);
    }

    /// 代理链 tag 是否已设置。
    #[must_use]
    pub fn has_proxy_chain(&self) -> bool {
        self.proxy_chain.read().chain_tag.is_some()
    }

    /// 获取代理链配置的快照（chain_tag, outbound_manager clone）。
    fn get_proxy_chain(&self) -> (Option<String>, Option<Arc<dyn OutboundHandlerManager>>) {
        let guard = self.proxy_chain.read();
        (guard.chain_tag.clone(), guard.outbound_manager.clone())
    }
}

impl std::fmt::Debug for DialBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let chain_tag = self.proxy_chain.read().chain_tag.clone();
        f.debug_struct("DialBridge")
            .field("tag", &self.tag)
            .field("proxy_chain_tag", &chain_tag)
            .finish()
    }
}

impl DispatchHandler for DialBridge {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dispatch(
        &self,
        dest: &xray_common::net::destination::Destination,
        link: xray_transport::link::Link,
    ) -> PinFuture<()> {
        // 代理链：如果 proxy_chain_tag 存在，通过 chained handler 拨号
        let (chain_tag, ohm) = self.get_proxy_chain();
        if let Some(chain_tag) = chain_tag {
            return self.dispatch_via_chain(dest, link, chain_tag, ohm);
        }

        // 直接拨号
        let dial = Arc::clone(&self.dial);
        let tag = self.tag.clone();
        let dest = dest.clone();
        let policy = self.current_policy();
        let splice_out = self.splice_outbound.load(std::sync::atomic::Ordering::Relaxed);
        let splice_admitted = Arc::clone(&self.splice_admitted);
        Box::pin(async move {
            match dial(&dest).await {
                Ok(remote) => {
                    // splice 快路径判定（txno-splice，Go freedom.go:428-436 +
                    // proxy.go:718-751 的等价判定点）：入站元数据经
                    // [`INBOUND_SPLICE`] 抵达，出站信号 = splice_out（freedom
                    // 装配唯一置位点）。判定跨平台照跑（Windows 由平台闸门
                    // 恒 false），准入了才走零拷贝泵，其余一律回退既有桥。
                    let inbound = INBOUND_SPLICE.try_with(Clone::clone).unwrap_or_default();
                    let admitted = splice_out
                        && xray_common::platform::splice::bridge_splice_admission(
                            inbound.can_splice_copy,
                            xray_common::platform::splice::CAN_SPLICE_COPY_YES,
                            inbound.raw.is_some(),
                            remote.is_raw_tcp(),
                        );
                    splice_admitted.store(admitted, std::sync::atomic::Ordering::Relaxed);
                    if admitted {
                        SPLICE_ADMISSIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    tracing::debug!(
                        admitted,
                        inbound_can = inbound.can_splice_copy,
                        inbound_raw = inbound.raw.is_some(),
                        outbound_raw = remote.is_raw_tcp(),
                        "dial bridge splice admission"
                    );
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if admitted {
                        if let Some(inbound_raw) = inbound.raw {
                            if let Err(e) =
                                xray_transport::bridge::bridge_link_with_stream_downlink_splice(
                                    link,
                                    remote,
                                    inbound_raw,
                                    &policy,
                                    (inbound.down_out.clone(), inbound.down_in.clone()),
                                )
                                .await
                            {
                                tracing::warn!(tag = %tag, "splice bridge ended: {e}");
                            }
                            return;
                        }
                    }
                    let _ = &inbound; // 非 Linux：元数据仅参与判定日志
                    // 写聚合（bd lqvkk）：非 splice 桥的 wire 写攒批到 32KiB/次
                    // （对齐 sing-box 形态；splice 桥内核零拷贝，聚合不参与）。
                    // 读腿 readv dup 与 is_raw_tcp 信号经聚合壳转发保持。
                    // env 门 XRAY_WRITE_AGG=0 关闭（对照测量）。
                    // **mux carrier（dest=v1.mux.cool）排除**：mux 帧调度器/worker
                    // 泵的写腿 flush 交互与壳不兼容（vless_mux 死锁缺口，矩阵
                    // 实锤 no_data）——carrier 连接不聚合（Go mux 载体，走
                    // 自身帧批 #1093），收益腿全部是普通流。
                    let is_mux_carrier = matches!(
                        dest.address(),
                        xray_common::net::address::Address::Domain(d) if d == "v1.mux.cool"
                    );
                    let remote = if is_mux_carrier {
                        remote
                    } else {
                        xray_transport::writeagg::wrap_conn(remote)
                    };
                    // 候选泵（bd ojda4）：XRAY_BRIDGE_FUSED=1 走熔合泵（读腿→写腿同
                    // 任务直通，省每往返 2 次跨任务唤醒）。回环低 RTT 拓扑的 opt-in
                    // 测量探针，默认关；mux carrier 恒走既有泵。ABBA 后裁定去留。
                    let bridged = if !is_mux_carrier && xray_transport::bridge::fused_pump_enabled()
                    {
                        xray_transport::bridge::bridge_link_with_stream_fused(link, remote, &policy)
                            .await
                    } else {
                        bridge_link_with_stream_full(link, remote, &policy).await
                    };
                    if let Err(e) = bridged {
                        tracing::warn!(tag = %tag, "bridge ended: {e}");
                    }
                },
                Err(e) => {
                    // dest 必须进日志：dial 失败的真实目标是定位"哪个端点被黑"的唯一线索
                    // （无路由/IPv6 与 SYN 静默丢弃是两族错，缺 dest 就只能靠 accepted 行配对猜）。
                    tracing::error!(tag = %tag, dest = %dest, "dial failed: {e}");
                    let (reader, writer) = link.into_parts();
                    // Go proxy.DropUDP（5d8b2023 outbound.go:186-190）：VLESS XRV 拒绝
                    // UDP/443 时先排水入向数据至不活动窗到期再收口，防 QUIC 重连绕过嗅探。
                    if dest.network() == Network::UDP
                        && dest.port().value() == 443
                        && e == XTLS_REJECTED_UDP443
                    {
                        drop_udp(reader, writer, udp443_drop_window()).await;
                    } else {
                        // 拨号失败也必须关下行：pipe Writer 的 drop 不传播 close，
                        // 对端 reader 会永远挂在 wait_close（批次 A 503 兜底实测挂死）。
                        writer.shutdown();
                    }
                },
            }
        })
    }
}

/// 把当前任务的实例拨号作用域（dialerProxy 钩子/链、system DNS 客户端）跨
/// `spawn` 边界重种到子任务 future（GH #198/#555）。外层 `Some(None)` 保持
/// 权威语义——子任务内不退回进程级兼容槽。
fn propagate_dial_scope<F>(
    fut: F,
    hook: Option<Option<xray_transport::system_dialer::DialerProxyHook>>,
    chain: Option<Vec<String>>,
    dns: Option<Option<Arc<dyn xray_features::dns::DnsClient>>>,
    iface: Option<Option<xray_transport::system_dialer::OutboundInterfacePolicy>>,
) -> Pin<Box<dyn Future<Output = ()> + Send>>
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut fut: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(fut);
    if let Some(chain) = chain {
        fut = Box::pin(xray_transport::system_dialer::DIALER_PROXY_CHAIN.scope(chain, fut));
    }
    if let Some(hook) = hook {
        fut = Box::pin(xray_transport::system_dialer::DIALER_PROXY.scope(hook, fut));
    }
    if let Some(dns) = dns {
        fut = Box::pin(xray_transport::system_dialer::SYSTEM_DNS_CLIENT.scope(dns, fut));
    }
    if let Some(iface) = iface {
        fut = Box::pin(xray_transport::system_dialer::TUN_OUTBOUND_IFACE.scope(iface, fut));
    }
    fut
}

impl DialBridge {
    /// 代理链 dispatch：通过 chained handler 拨号。
    ///
    /// 对应 Go `OutboundHandlerEntry.dial()` 中 `senderSettings.ProxySettings.HasTag()` 分支。
    /// 流程：
    /// 1. 通过 outbound_manager 按 chain_tag 查找 chained handler
    /// 2. 创建 duplex pipe（client 端桥接到 link，proxy 端交给 chained handler）
    /// 3. spawn 双向桥接：link ↔ client_stream ↔ proxy_stream ↔ chained handler
    fn dispatch_via_chain(
        &self,
        dest: &xray_common::net::destination::Destination,
        link: xray_transport::link::Link,
        chain_tag: String,
        ohm: Option<Arc<dyn OutboundHandlerManager>>,
    ) -> PinFuture<()> {
        let tag = self.tag.clone();
        let dest = dest.clone();
        // 提前克隆 policy：避免 async move 持 &self 越界
        let policy = self.current_policy();
        // 提前取值：pipe 上限同样来自 per-level 策略（读 task-local，须在本 task 现址）。
        let pipe_limit = self.current_pipe_limit();
        // 提前克隆 scope：chained task 收进 bridge 的托管 scope（bd 4a1zy）
        let scope = self.scope.clone();
        // 提前克隆失败计数句柄：async move 块不能借用 &self（epyge 可观测面）。
        let chain_failures = Arc::clone(&self.proxy_chain_failures);

        Box::pin(async move {
            // epyge：代理链入口的两个失败分支原先只记日志后**静默 return**——
            // 下行永不关闭 ⇒ 客户端侧表现为「挂起」（伪装成慢），运维看不到
            // 流量被丢弃。改为**显式失败**：断下行（客户端立刻见连接关闭）
            // + 计数 + 带原因的 error 日志。
            let Some(ohm) = ohm else {
                chain_failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::error!(
                    tag = %tag,
                    chain_tag = %chain_tag,
                    reason = "no outbound manager for proxy chain",
                    "proxy chain failed"
                );
                link.writer.shutdown();
                return;
            };
            let Some(chained_handler) = ohm.get_handler(&chain_tag) else {
                chain_failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::error!(
                    tag = %tag,
                    chain_tag = %chain_tag,
                    reason = "proxy chain handler not found",
                    "proxy chain failed"
                );
                link.writer.shutdown();
                return;
            };

            // 用两对 pipe 代替 duplex，与 DefaultDispatcher::dispatch 一致。
            // 选项对齐 Go transport/pipe.OptionsFromContext（pipe.go:47-61）：
            // buffer.PerConnection → WithSizeLimit 背压上限。Go 全部 relay pipe
            // 均出自 getLink（default.go:140-143）带界；此前此处用
            // PipeOption::default()（limit=-1 无界）是 exci 票的蓄洪缺口，
            // 后改硬编码 BufferPolicy::default()（只认 env、忽略 levels.<n>.bufferSize
            // ——bd s6h2j）；现按本连接层级取值。
            let limit = pipe_limit;
            tracing::debug!(tag = %tag, chain_tag = %chain_tag, limit, "proxy chain pipes bounded by per-level bufferSize");
            let pipe_opt = xray_buf::pipe::PipeOption {
                limit,
                idle_timeout: Some(policy.connection_idle),
                ..xray_buf::pipe::PipeOption::default()
            };
            let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);

            // client 端 link：读下行（dn_r）+ 写上行（up_w）
            // chained handler 端 link：读上行（up_r）+ 写下行（dn_w）
            let client_link = xray_transport::link::Link::new(
                Box::new(dn_r) as Box<dyn xray_buf::io::Reader>,
                Box::new(up_w) as Box<dyn xray_buf::io::Writer>,
            );
            let chained_link = xray_transport::link::Link::new(
                Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
                Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
            );

            // spawn chained handler dispatch
            let chained_tag = chained_handler.tag().to_string();
            // task-local 不跨 spawn：把外层实例拨号作用域快照重新 seed 进被投递的
            // chained handler 任务（GH #198/#555 嵌套 spawn 边界；Some(None) 权威）。
            let hook_scope =
                xray_transport::system_dialer::DIALER_PROXY.try_with(Clone::clone).ok();
            let chain_scope =
                xray_transport::system_dialer::DIALER_PROXY_CHAIN.try_with(Clone::clone).ok();
            let dns_scope =
                xray_transport::system_dialer::SYSTEM_DNS_CLIENT.try_with(Clone::clone).ok();
            let iface_scope =
                xray_transport::system_dialer::TUN_OUTBOUND_IFACE.try_with(Clone::clone).ok();
            let chained_fut = chained_handler.dispatch(&dest, chained_link);
            let chained_task = async move {
                let _ = chained_fut.await;
                tracing::trace!(tag = %chained_tag, "chained handler dispatch done");
            };
            // 关闸拒发必须 fail-visible（GH #143 契约形态，同 dispatch_link 停机窗
            // 口径）：链任务不 spawn 就无人消费 chained_link——显式断链 + 计数，
            // 禁静默吞 Err（修前 `let _ =` 把停机拒发吞成「泵挂到 pipe 超时」）。
            if scope
                .spawn(propagate_dial_scope(
                    chained_task,
                    hook_scope,
                    chain_scope,
                    dns_scope,
                    iface_scope,
                ))
                .is_err()
            {
                chain_failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(
                    tag = %tag,
                    chain_tag = %chain_tag,
                    reason = "proxy chain rejected: bridge scope closed (draining)",
                    "proxy chain failed"
                );
                link.writer.shutdown();
                return;
            }
            // 立即释放 scope 引用：否则本 future 持 Arc 到桥接结束，
            // bridge drop 时 chained task 不会被 abort。
            drop(scope);
            // 桥接原始 link ↔ client_link
            // link.reader → client_link.writer（上行）
            // client_link.reader → link.writer（下行）
            if let Err(e) = bridge_link_with_link(link, client_link, &policy).await {
                tracing::warn!(tag = %tag, "proxy chain bridge ended: {e}");
            }
        })
    }
}

// ========== SimpleOhm：简单 OutboundHandlerManager ==========

/// tagged 表容量上界（udf `BoundedRegistry` 要求构造期给界）。
///
/// Go `outbound.Manager` 是无界 map；本件必须有界，故取远超真实配置规模的阈值当
/// **故障护栏**：超限 = 配置病，`insert` 走 `Eviction::Reject` 并显式记错
/// （fail-closed，禁静默丢 handler）。
const MAX_TAGGED_HANDLERS: usize = 4096;

/// tag → handler 注册表（udf `BoundedRegistry`：fail-closed insert + 升序确定序 iter）。
type HandlerRegistry = BoundedRegistry<String, Arc<dyn DispatchHandler>>;

/// 空注册表：`Reject` 策略 + [`MAX_TAGGED_HANDLERS`] 上界。
fn new_handler_registry() -> HandlerRegistry {
    BoundedRegistry::new(MAX_TAGGED_HANDLERS, Eviction::Reject)
}

/// 单表插入 = upsert（同 tag 覆盖，len 不变）；超限显式记错，不静默丢 handler。
/// 返回是否已登记（`false` = 表满被拒，调用方不得把它设成 default）。
fn insert_handler(reg: &mut HandlerRegistry, tag: &str, handler: Arc<dyn DispatchHandler>) -> bool {
    if let Err(e) = reg.insert(tag.to_string(), handler) {
        tracing::error!(tag, %e, "outbound handler registry full: handler not registered");
        false
    } else {
        true
    }
}

// 注册表拷贝直接用 udf `BoundedRegistry: Clone`（逐字段深拷贝：map/上限/策略全带，
// 值 `Arc` 仅计数递增 ⇒ 语义 = 共享 handler + 复制 tag）。注册表归一化纪律：
// 复制不得绕过上限，故禁手写重建（那会重新依赖「源 len ≤ max」这个隐含前提）。

/// 简单的 [`OutboundHandlerManager`]：udf `BoundedRegistry` + default。
///
/// 用于测试和简单场景。**生产环境的出站表就是本类型**（`xray-app-proxyman`
/// 无 `OutboundManager` 类型，grep 0 命中；其 `TcpWorker`/`UdpWorker` 生产零消费）。
pub struct SimpleOhm {
    default: parking_lot::RwLock<Option<Arc<dyn DispatchHandler>>>,
    /// tag → handler 唯一表：登记面（[`OutboundHandlerManager::get_handler`]）与
    /// 出站选择面（[`OutboundHandlerManager::select_handler`]）同源读取。
    tagged: parking_lot::RwLock<HandlerRegistry>,
    /// 无 tag handler 列表（Go `Manager.untaggedHandlers`，outbound.go:21）：Go 的
    /// 空 tag 条目追加进 slice 而不是 map（`AddHandler` 尾部分支），故**重复空 tag
    /// 是合法配置**（GH #381）。
    ///
    /// 空 tag 不可寻址：Go `GetHandler("")`/`RemoveHandler("")` 都是「无此 handler」，
    /// 本表同样不查/不摘；入表只登记「已装配」，供 `snapshot` 继承与后续列表面消费。
    untagged: parking_lot::RwLock<Vec<Arc<dyn DispatchHandler>>>,
    /// 注册表**变更**串行闸（bd 9c8k6 ③）：`add`/`remove`/`add_if_absent` 三者
    /// 共用，保证「查重 + 插入」落在同一临界区——并发同 tag 只允许一个赢家，
    /// 输家拿到明确失败（不再 check-then-act 静默覆盖）。
    ///
    /// 锁序纪律：变更闸恒为**第一把**锁（表锁在其内按固定序取）⇒ 无锁序反转。
    mutation: parking_lot::Mutex<()>,
    /// 本表所属实例的 DialerProxy 钩子（bd q1p5z）：dispatcher 在每连接 dispatch
    /// future 上作用域绑定，`dial_system` 优先消费——多 Instance 并存不串表。
    ///
    /// 快照不复制本槽（见 [`Self::snapshot`]）：钩子权威归 master 表，且借用路径
    /// 的钩子持有快照 keepalive，复制会在快照上形成 Arc 环。
    dialer_proxy: parking_lot::RwLock<Option<xray_transport::system_dialer::DialerProxyHook>>,
}

impl SimpleOhm {
    #[must_use]
    pub fn new() -> Self {
        Self {
            default: parking_lot::RwLock::new(None),
            tagged: parking_lot::RwLock::new(new_handler_registry()),
            untagged: parking_lot::RwLock::new(Vec::new()),
            mutation: parking_lot::Mutex::new(()),
            dialer_proxy: parking_lot::RwLock::new(None),
        }
    }

    pub fn set_default(&self, handler: Arc<dyn DispatchHandler>) {
        *self.default.write() = Some(handler);
    }

    /// 浅快照：共享全部 tagged/default handler（Arc clone），后续对快照的
    /// `set_default` 不影响原 ohm。
    ///
    /// 生产接线（`xray-core` 方案 B）用：每个 inbound 一份快照，default 替换为
    /// 携带该 inbound sniffing 配置的 wrapper，master ohm 的 default 保持真实出站。
    /// 若直接在 master 上 set_default 会造成 dispatch_link → get_default_handler
    /// → wrapper 的无限递归。
    #[must_use]
    pub fn snapshot(&self) -> SimpleOhm {
        Self {
            default: parking_lot::RwLock::new(self.default.read().clone()),
            tagged: parking_lot::RwLock::new((*self.tagged.read()).clone()),
            untagged: parking_lot::RwLock::new(self.untagged.read().clone()),
            // 快照是独立实例：变更闸各自独立（快照的变更不影响源表，反之亦然）。
            mutation: parking_lot::Mutex::new(()),
            // 钩子权威归 master 表（bd q1p5z）：快照不复制，避免借用路径
            // keepalive 快照 + 钩子互持成环。
            dialer_proxy: parking_lot::RwLock::new(None),
        }
    }

    /// 安装本实例的 DialerProxy 钩子（`register_outbounds` 装配期调用；区别于
    /// `xray_transport::system_dialer::set_dialer_proxy_hook` 的进程级兼容槽）。
    pub fn install_dialer_proxy_hook(
        &self,
        hook: Option<xray_transport::system_dialer::DialerProxyHook>,
    ) {
        *self.dialer_proxy.write() = hook;
    }

    /// 本实例的 DialerProxy 钩子快照（dispatcher 每连接作用域绑定用）。
    #[must_use]
    pub fn dialer_proxy_hook(&self) -> Option<xray_transport::system_dialer::DialerProxyHook> {
        self.dialer_proxy.read().clone()
    }

    /// 对应 Go `outbound.Manager.AddHandler`。生产调用点：
    /// `xray-core` `register_outbounds`（`functions.rs`）、动态 AddOutbound
    /// （`outbound.rs`）、`xray-cli` framework 装配（`framework.rs`）。
    pub fn add(&self, tag: &str, handler: Arc<dyn DispatchHandler>) {
        // 变更闸：与 `remove`/`add_if_absent` 串行（查重+插入同临界区）。
        let _gate = self.mutation.lock();
        self.register(tag, handler);
    }

    /// Go `AddHandler` 的落表分支（调用方已持变更闸，outbound.go:103-128）：
    /// 空 tag 追加 untagged 列表，非空 tag upsert 进 tagged 表。
    ///
    /// GH #379：manager 原先无 default（空表启动/Remove 掉 default 后）时，新
    /// 登记的 handler 成为 default（Go config 装配语义，动态 Add 同款）。
    fn register(&self, tag: &str, handler: Arc<dyn DispatchHandler>) {
        if tag.is_empty() {
            self.set_default_if_absent(&handler);
            self.untagged.write().push(handler);
        } else if insert_handler(&mut self.tagged.write(), tag, Arc::clone(&handler)) {
            self.set_default_if_absent(&handler);
        }
    }

    /// default 空位才填（不覆盖已设置的 default）。
    fn set_default_if_absent(&self, handler: &Arc<dyn DispatchHandler>) {
        let mut default = self.default.write();
        if default.is_none() {
            *default = Some(Arc::clone(handler));
        }
    }

    /// 原子「不存在才插入」（bd 9c8k6 ③）：查重与插入落在**同一临界区**，
    /// 并发同 tag 只允许一个赢家，其余拿到明确失败（`existing tag found: <tag>`）。
    ///
    /// 与 [`Self::add`]（upsert，覆盖语义）的区别：动态 AddOutbound 必须用本
    /// 形态——旧实现 `get_handler` 查重 + `add` 插入分两步，并发同 tag 两个请求
    /// 都会通过查重，后者**静默覆盖**前者的 handler。
    ///
    /// # Errors
    ///
    /// - tag 已存在 → `existing tag found: <tag>`（调用方转 409/AlreadyExists）
    /// - 注册表满（udf `BoundedRegistry` Reject 策略）→ 显式 Err，不静默丢 handler
    pub fn add_if_absent(
        &self,
        tag: &str,
        handler: Arc<dyn DispatchHandler>,
    ) -> Result<(), String> {
        // 变更闸：第一把锁（表锁在其内）⇒ 与 add/remove 无锁序反转。
        let _gate = self.mutation.lock();
        // 空 tag 无唯一性可言：Go 侧追加 slice（outbound.go:121-122），重复即合法。
        if tag.is_empty() {
            self.register(tag, handler);
            return Ok(());
        }
        let mut tagged = self.tagged.write();
        if tagged.get(tag).is_some() {
            return Err(format!("existing tag found: {tag}"));
        }
        tagged
            .insert(tag.to_string(), Arc::clone(&handler))
            .map_err(|e| format!("outbound handler registry full: {e}"))?;
        self.set_default_if_absent(&handler);
        Ok(())
    }

    /// 移除 tag 对应的 handler。对应 Go `outbound.Manager.RemoveHandler`：
    /// default handler 的 tag 与之相同时 default 一并清空。
    /// 返回 tag 是否存在（不存在 = no-op，由调用方决定是否报错）。
    pub fn remove(&self, tag: &str) -> bool {
        // Go `RemoveHandler` 对空 tag 直接 `ErrNoClue`（outbound.go:131-134）：
        // 空 tag 无身份可摘，动表只会误删同 tag 者的登记（GH #381）。
        if tag.is_empty() {
            return false;
        }
        // 变更闸：与 `add`/`add_if_absent` 串行（避免 remove 落在 add_if_absent 的
        // 查重与插入之间）。
        let _gate = self.mutation.lock();
        // udf `remove<Q: Borrow<Q>>`：String 键以 `&str` 借用摘除，零分配
        // （改前每次摘除 1 次 `to_string()` 堆分配）。
        let existed = self.tagged.write().remove(tag).is_some();
        if !existed {
            return false;
        }
        let default_matches = self.default.read().as_ref().is_some_and(|h| h.tag() == tag);
        if default_matches {
            *self.default.write() = None;
        }
        true
    }

    /// 列出全部 **tag 可寻址** handler 的 tag（前缀选择面：Go `Select` 只遍历
    /// `taggedHandler`，不含 untagged——空 tag 混入会让 balancer/observatory 的
    /// 前缀选择命中不可拨号条目）。
    pub fn list_tags(&self) -> Vec<String> {
        // udf 注册表迭代恒升序（HashMap 时代为任意序）；调用方无顺序依赖。
        self.tagged.read().iter().map(|(tag, _)| tag.clone()).collect()
    }

    /// 列出全部 handler 的 tag（Go `Manager.ListHandlers`，outbound.go:149-162）：
    /// untagged 在前（登记序）、tagged 在后（升序）。gRPC `ListOutbounds` 用本表；
    /// 前缀选择仍用 [`Self::list_tags`]（Go `Select` 只见 tagged，GH #381）。
    pub fn list_handler_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> =
            self.untagged.read().iter().map(|h| h.tag().to_string()).collect();
        tags.extend(self.tagged.read().iter().map(|(tag, _)| tag.clone()));
        tags
    }
}

impl std::fmt::Debug for SimpleOhm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimpleOhm").finish()
    }
}

impl Default for SimpleOhm {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundHandlerManager for SimpleOhm {
    fn get_handler(&self, tag: &str) -> Option<Arc<dyn DispatchHandler>> {
        // 空 tag 恒未命中（Go `GetHandler` 只查 tagged map，outbound.go:93-101）：
        // untagged 不可寻址。
        if tag.is_empty() {
            return None;
        }
        // udf `get<Q: Borrow<Q>>`：String 键用 `&str` 借用查表，零分配。
        self.tagged.read().get(tag).cloned()
    }

    fn get_default_handler(&self) -> Option<Arc<dyn DispatchHandler>> {
        self.default.read().clone()
    }

    fn dialer_proxy_hook(&self) -> Option<xray_transport::system_dialer::DialerProxyHook> {
        // 显式限定：裸 `self.dialer_proxy_hook()` 会命中本 trait 方法自身（无限递归）。
        SimpleOhm::dialer_proxy_hook(self)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use xray_common::net::{destination::Destination, network::Network};

    use super::*;
    use crate::{
        admission::{DispatchLinkBudget, link_reservation_bytes},
        sniffer::SniffResult,
    };

    /// 兼容既有 4 元组断言形态（底层已切 `SniffOutcome` 结构化结果）。
    async fn sniff_compat(
        cr: &mut CachedReader,
        dest: &Destination,
        req: &SniffingRequest,
        fdns: Option<&dyn crate::fakednssniffer::FakeDnsEngine>,
    ) -> Result<
        (Destination, Option<String>, Option<Destination>, Option<HashMap<String, String>>),
        DispatcherError,
    > {
        let (d, rt, outcome) = sniff_connection(cr, dest, req, fdns, None).await?;
        let attrs = (!outcome.attributes.is_empty()).then_some(outcome.attributes);
        Ok((d, outcome.protocol, rt, attrs))
    }

    /// sm80① 测试 mock：`for_system` 四门全开（tag counter 门控路径）。
    #[derive(Debug)]
    struct SystemStatsAllOnPolicyManager;
    impl xray_features::policy::PolicyManager for SystemStatsAllOnPolicyManager {
        fn policy_for_level(&self, _level: u32) -> xray_features::policy::Policy {
            xray_features::policy::Policy::default()
        }

        fn for_system(&self) -> xray_features::policy::SystemStats {
            xray_features::policy::SystemStats {
                inbound_uplink: true,
                inbound_downlink: true,
                outbound_uplink: true,
                outbound_downlink: true,
                ..Default::default()
            }
        }
    }

    /// sm80① 测试 mock：仅 outbound 两门开（验证门是逐方向的）。
    #[derive(Debug)]
    struct OutboundOnlyPolicyManager;
    impl xray_features::policy::PolicyManager for OutboundOnlyPolicyManager {
        fn policy_for_level(&self, _level: u32) -> xray_features::policy::Policy {
            xray_features::policy::Policy::default()
        }

        fn for_system(&self) -> xray_features::policy::SystemStats {
            xray_features::policy::SystemStats {
                outbound_uplink: true,
                outbound_downlink: true,
                ..Default::default()
            }
        }
    }
    use xray_common::net::address::Address;

    /// 测试用 SniffResult
    #[derive(Debug)]
    struct TestSniffResult {
        protocol: &'static str,
        domain: &'static str,
    }
    impl SniffResult for TestSniffResult {
        fn protocol(&self) -> &str {
            self.protocol
        }

        fn domain(&self) -> &str {
            self.domain
        }
    }

    fn make_sniff(protocol: &'static str, domain: &'static str) -> TestSniffResult {
        TestSniffResult { protocol, domain }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    // ---- DispatcherContext ----

    #[test]
    fn context_default_all_empty() {
        let c = DispatcherContext::default();
        assert!(c.get_target_ips().is_empty());
        assert!(c.get_target_domain().is_empty());
        assert!(c.get_user().is_empty());
        assert!(!c.get_skip_dns_resolve());
    }

    #[test]
    fn context_builder_sets_fields() {
        let c = DispatcherContext::new()
            .with_target_domain("example.com")
            .with_network(Network::TCP)
            .with_inbound_tag("inbound")
            .with_user("user@mail")
            .with_protocol("http");
        assert_eq!(c.get_target_domain(), "example.com");
        assert_eq!(c.get_network(), Network::TCP);
        assert_eq!(c.get_inbound_tag(), "inbound");
        assert_eq!(c.get_user(), "user@mail");
        assert_eq!(c.get_protocol(), "http");
    }

    // ---- should_override ----

    #[test]
    fn override_returns_false_when_domain_empty() {
        let r = make_sniff("http", "");
        let req = SniffingRequest::default();
        assert!(!should_override(&r, &req, None, None, false, None));
    }

    #[test]
    fn override_returns_false_when_excluded_by_domain() {
        let r = make_sniff("http", "blocked.example.com");
        let req = SniffingRequest {
            exclude_for_domain: Some(Arc::new(|d: &str| d.contains("blocked"))),
            ..Default::default()
        };
        assert!(!should_override(&r, &req, None, None, false, None));
    }

    #[test]
    fn override_returns_false_when_excluded_by_ip() {
        let r = make_sniff("http", "example.com");
        let req = SniffingRequest {
            exclude_for_ip: Some(Arc::new(|addr: IpAddr| addr == ip("1.2.3.4"))),
            ..Default::default()
        };
        assert!(!should_override(&r, &req, Some(ip("1.2.3.4")), None, false, None));
    }

    #[test]
    fn override_returns_false_when_no_protocol_match() {
        let r = make_sniff("tls", "example.com");
        let req = SniffingRequest {
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        assert!(!should_override(&r, &req, None, None, false, None));
    }

    #[test]
    fn override_returns_true_when_protocol_prefix_matches() {
        let r = make_sniff("http", "example.com");
        let req = SniffingRequest {
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        assert!(should_override(&r, &req, None, None, false, None));
    }

    #[test]
    fn override_returns_true_when_protocol_is_prefix_of_request() {
        // 反向后缀：request="http", protocol="ht" — 用 starts_with 任一侧
        let r = make_sniff("ht", "example.com");
        let req = SniffingRequest {
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        assert!(should_override(&r, &req, None, None, false, None));
    }

    #[test]
    fn override_uses_protocol_for_domain_when_provided() {
        let r = make_sniff("http", "example.com");
        let req = SniffingRequest {
            override_destination_for_protocol: vec!["fakedns".to_string()],
            ..Default::default()
        };
        // 传入 protocol_for_domain = "fakedns" 应命中
        assert!(should_override(&r, &req, None, Some("fakedns"), false, None));
    }

    #[test]
    fn override_skips_ip_exclude_when_dest_is_not_ip() {
        let r = make_sniff("http", "example.com");
        let req = SniffingRequest {
            exclude_for_ip: Some(Arc::new(|addr: IpAddr| addr == ip("1.2.3.4"))),
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        // dest = None 不命中 exclude_for_ip → 继续 protocol 检查 → true
        assert!(should_override(&r, &req, None, None, false, None));
    }

    #[test]
    fn override_domain_exclude_is_case_insensitive() {
        // fv1g：大小写混合嗅探域名经小写化后交给 matcher，同样命中排除
        let r = make_sniff("http", "WWW.Blocked.Example.COM");
        let req = SniffingRequest {
            exclude_for_domain: Some(Arc::new(|d: &str| d.ends_with("blocked.example.com"))),
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        assert!(!should_override(&r, &req, None, None, false, None));
    }

    #[test]
    fn override_ip_exclude_supports_cidr_style_matcher() {
        // fv1g：CIDR 型 IP 排除；命中 → 不覆盖，未命中 → 正常覆盖
        let r = make_sniff("http", "example.com");
        let req = SniffingRequest {
            exclude_for_ip: Some(Arc::new(
                |addr: IpAddr| matches!(addr, IpAddr::V4(v4) if v4.octets()[0] == 10),
            )),
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        assert!(!should_override(&r, &req, Some(ip("10.1.2.3")), None, false, None));
        assert!(should_override(&r, &req, Some(ip("8.8.8.8")), None, false, None));
    }

    #[test]
    fn override_with_no_exclusions_still_overrides() {
        // None = 无规则（Go nil），覆盖判定不受影响
        let r = make_sniff("http", "example.com");
        let req = SniffingRequest {
            exclude_for_domain: None,
            exclude_for_ip: None,
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        assert!(should_override(&r, &req, Some(ip("1.2.3.4")), None, false, None));
    }

    /// bk8l（Go default.go:251-255 step2）：IP 在 fake 池、映射丢失，配置
    /// destOverride=["fakedns"] 时任意内容协议（bittorrent 除外）兜底命中
    #[test]
    fn override_fakedns_fallback_hits_when_ip_in_pool() {
        let r = make_sniff("tls", "example.com");
        let req = SniffingRequest {
            override_destination_for_protocol: vec!["fakedns".to_string()],
            ..Default::default()
        };
        assert!(should_override(&r, &req, Some(ip("198.51.100.7")), None, true, None));
        // 不在池 / 无池信息 → 不命中
        assert!(!should_override(&r, &req, Some(ip("198.51.100.7")), None, false, None));
        // bittorrent 例外（Go protocolString != "bittorrent" 门）
        let bt = make_sniff("bittorrent", "");
        assert!(!should_override(&bt, &req, Some(ip("198.51.100.7")), None, true, None));
    }

    /// bk8l（Go default.go:256-260 step3）：fakedns+others 结果按原始协议子集
    /// 命中 destOverride=["tls"]（SnifferIsProtoSubsetOf 落地）
    #[test]
    fn override_proto_subset_of_original_hits() {
        let wrapped = crate::fakednssniffer::DnsThenOthersSniffResult::new("example.com", "tls");
        let req = SniffingRequest {
            override_destination_for_protocol: vec!["tls".to_string()],
            ..Default::default()
        };
        // protocol "fakedns+others" 与 "tls" 无前缀关系 → 靠子集判定命中
        assert!(should_override(&wrapped, &req, Some(ip("198.51.100.7")), None, true, Some("tls")));
    }
    // ---- DefaultDispatcher ----

    #[test]
    fn dispatcher_default_is_empty() {
        let d = DefaultDispatcher::default();
        assert!(d.ohm.is_none());
        assert!(d.router.is_none());
        assert!(d.stats.is_none());
        assert!(d.fdns.is_none());
    }

    #[test]
    fn dispatcher_start_close_are_noop() {
        let d = DefaultDispatcher::new();
        d.start().expect("start ok");
        d.close().expect("close ok");
    }

    // ---- CachedReader ----

    #[test]
    fn cached_reader_default_is_empty() {
        let r = CachedReader::default();
        assert!(r.inner.is_none());
        assert!(r.cache.is_none());
    }

    #[test]
    fn cached_reader_interrupt_clears_cache() {
        let mut r = CachedReader::new();
        r.cache = Some(MultiBuffer::default());
        r.interrupt();
        assert!(r.cache.is_none());
    }

    // ---- Route ----

    #[test]
    fn route_new_stores_tag() {
        let r = Route::new("proxy");
        assert_eq!(r.get_outbound_tag(), "proxy");
        assert_eq!(r.get_rule_tag(), "");
    }

    // ---- DefaultDispatcher::dispatch ----

    /// bd q1p5z：`dispatch_link` 把本表所属实例的 DialerProxy 钩子绑定进 spawn 的
    /// dispatch task（Go `outbound.ManagerFromContext(ctx)` 同构）。多 Instance
    /// 并存时各表各绑各的钩子；未装钩子的表在作用域内为 `None`（fail-visible，
    /// 不回退进程级兼容槽）。
    #[tokio::test]
    async fn dispatch_binds_instance_dialer_proxy_hook_into_handler_task() {
        use xray_common::net::{address::Address, destination::Destination};
        use xray_transport::system_dialer::{DIALER_PROXY, DialerProxyChain, DialerProxyHook};

        struct ProbeHandler {
            tx: tokio::sync::mpsc::Sender<Option<DialerProxyHook>>,
        }
        impl std::fmt::Debug for ProbeHandler {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("ProbeHandler")
            }
        }
        impl DispatchHandler for ProbeHandler {
            fn tag(&self) -> &str {
                "probe"
            }

            fn dispatch(
                &self,
                _dest: &xray_common::net::destination::Destination,
                _link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                let tx = self.tx.clone();
                Box::pin(async move {
                    let seen = DIALER_PROXY.try_with(|h| h.clone()).ok().flatten();
                    let _ = tx.send(seen).await;
                })
            }
        }

        let dest =
            Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(80), Network::TCP);
        let hooks: Vec<DialerProxyHook> = (0..2)
            .map(|_| -> DialerProxyHook {
                Arc::new(|_tag: &str, _dest: &Destination, _chain: &DialerProxyChain| {
                    Box::pin(async { Err(std::io::Error::other("probe hook never dials")) })
                })
            })
            .collect();

        async fn dispatch_probe(
            dest: &Destination,
            hook: Option<DialerProxyHook>,
        ) -> Option<DialerProxyHook> {
            let ohm = SimpleOhm::new();
            ohm.install_dialer_proxy_hook(hook);
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
            ohm.set_default(Arc::new(ProbeHandler { tx }));
            let mut d = DefaultDispatcher::new();
            d.ohm = Some(Arc::new(ohm));
            let inbound = d
                .dispatch(dest, &SniffingRequest::default(), None, None)
                .expect("dispatch returns inbound Link");
            drop(inbound);
            rx.recv().await.expect("handler task must run")
        }

        // 两实例并发 dispatch：各读各的钩子；未装钩子的表读到 None（不回退
        // 进程级兼容槽——那会借到别的实例的出站表）。
        let (a, b, c) = tokio::join!(
            dispatch_probe(&dest, Some(Arc::clone(&hooks[0]))),
            dispatch_probe(&dest, Some(Arc::clone(&hooks[1]))),
            dispatch_probe(&dest, None),
        );
        let a = a.expect("instance A hook must be bound");
        let b = b.expect("instance B hook must be bound");
        assert!(Arc::ptr_eq(&a, &hooks[0]), "instance A must see its own hook");
        assert!(Arc::ptr_eq(&b, &hooks[1]), "instance B must see its own hook");
        assert!(!Arc::ptr_eq(&a, &b), "instances must not share one hook slot");
        assert!(c.is_none(), "no-hook table must stay authoritatively None");
    }

    #[tokio::test]
    async fn dispatch_creates_pipe_pair_and_spawns_outbound_handler() {
        use std::{
            sync::{
                Arc as StdArc,
                atomic::{AtomicU32, Ordering},
            },
            time::Duration,
        };

        use xray_common::net::{address::Address, destination::Destination};

        // Mock DispatchHandler：递增 counter 证明 spawn 触发
        #[derive(Debug)]
        struct MockHandler {
            called: StdArc<AtomicU32>,
        }
        impl DispatchHandler for MockHandler {
            fn tag(&self) -> &str {
                "mock"
            }

            fn dispatch(
                &self,
                _dest: &xray_common::net::destination::Destination,
                _link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                let c = self.called.clone();
                Box::pin(async move {
                    c.fetch_add(1, Ordering::SeqCst);
                })
            }
        }
        // Mock OutboundHandlerManager 返回 MockHandler
        #[derive(Debug)]
        struct MockOhm {
            handler: StdArc<MockHandler>,
        }
        impl OutboundHandlerManager for MockOhm {
            fn get_handler(&self, _tag: &str) -> Option<Arc<dyn DispatchHandler>> {
                None
            }

            fn get_default_handler(&self) -> Option<Arc<dyn DispatchHandler>> {
                Some(self.handler.clone())
            }
        }

        let called = StdArc::new(AtomicU32::new(0));
        let handler = StdArc::new(MockHandler { called: called.clone() });
        let ohm: Arc<dyn OutboundHandlerManager> = Arc::new(MockOhm { handler });
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(ohm);

        let dest = Destination::new(
            Address::new_domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let inbound = d
            .dispatch(&dest, &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");

        // inbound Link 字段非空（trait object 无法直接比较，仅验证存在）
        let _ = &inbound.reader;
        let _ = &inbound.writer;

        // 等 tokio::spawn 调度完成
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            called.load(Ordering::SeqCst),
            1,
            "dispatch_link should spawn handler.dispatch exactly once"
        );
    }

    #[tokio::test]
    async fn dispatch_errors_when_no_ohm() {
        use xray_common::net::{address::Address, destination::Destination};
        let d = DefaultDispatcher::new(); // 无 ohm
        let dest = Destination::new(
            Address::new_domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let r = d.dispatch(&dest, &SniffingRequest::default(), None, None);
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn dispatch_errors_when_no_default_handler() {
        use xray_common::net::{address::Address, destination::Destination};

        #[derive(Debug)]
        struct EmptyOhm;
        impl OutboundHandlerManager for EmptyOhm {
            fn get_handler(&self, _tag: &str) -> Option<Arc<dyn DispatchHandler>> {
                None
            }

            fn get_default_handler(&self) -> Option<Arc<dyn DispatchHandler>> {
                None
            }
        }

        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(EmptyOhm));
        let dest = Destination::new(
            Address::new_domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let r = d.dispatch(&dest, &SniffingRequest::default(), None, None);
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn dispatch_e2e_dial_bridge_to_echo_server() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };
        use xray_buf::{
            io::{Reader, Writer},
            multi::MultiBuffer,
        };
        use xray_common::net::{
            address::Address, destination::Destination, network::Network, port::Port,
        };
        use xray_transport::connection::TcpConnection;

        // 1. echo server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = sock.write_all(&buf[..n]).await;
                    },
                }
            }
        });

        // 2. DialBridge with TCP connect
        let dial: DialFn = Arc::new(move |_dest: &Destination| {
            Box::pin(async move {
                let stream = TcpStream::connect(("127.0.0.1", echo_port))
                    .await
                    .map_err(|e| format!("connect: {e}"))?;
                Ok(Box::new(TcpConnection::new(stream)) as Box<dyn Connection>)
            })
        });

        // 3. dispatcher + SimpleOhm
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(DialBridge::new("test-freedom", dial)));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));

        // 4. dispatch → inbound Link
        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_port),
            Network::TCP,
        );
        let inbound = d
            .dispatch(&dest, &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");

        // 5. 写上行 → dispatcher spawn bridge → dial → echo → 读下行
        let mut w = inbound.writer;
        let mut r = inbound.reader;

        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"e2e dispatch bridge");
        w.write_multi_buffer(mb).await.unwrap();

        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting for echo response")
            .unwrap();

        assert_eq!(resp.to_vec(), b"e2e dispatch bridge");
        w.shutdown(); // 关闭触发 bridge 结束
    }

    /// bd 4a1zy 验收（dispatcher 侧）：后台任务托管面从自持 `JoinSet` 迁到
    /// `xray-frame` `scope::ComponentScope` 后，实例 scope 的三个契约仍成立——
    /// ①在途 dispatch task 可见（`in_flight`）；②`drain` 收口后归零
    /// 且闸关拒发；③被托管 task panic 不传染 scope（后续 spawn 照常受理，panic
    /// 由 udf `FxScope` 归一 + 进程 panic hook 承接，本 crate 不再自持收割账本）。
    #[tokio::test]
    async fn dispatcher_scope_drains_and_rejects_after_shutdown() {
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };

        let dispatcher = DefaultDispatcher::new();
        assert_eq!(dispatcher.scope().in_flight(), 0, "新建实例零在途任务");

        // ① 在途可见 + ② 收口后归零/拒发
        let finished = Arc::new(AtomicBool::new(false));
        let task_finished = Arc::clone(&finished);
        dispatcher
            .scope()
            .spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                task_finished.store(true, Ordering::SeqCst);
            })
            .expect("新建 scope 必须受理");
        assert_eq!(dispatcher.scope().in_flight(), 1, "spawn 后在途数必须可见");

        let report = dispatcher.scope().drain(Duration::from_secs(5)).await;
        assert_eq!(report.timed_out, 0, "可 abort 的在途任务应能等净");
        assert!(!finished.load(Ordering::SeqCst), "停机走 abort：不得等 30s 任务跑完");
        assert_eq!(dispatcher.scope().in_flight(), 0, "收口后 in_flight 归零（泄漏判据）");
        assert!(dispatcher.scope().spawn(async {}).is_err(), "停机后拒发新任务");

        // ③ panic 隔离：单个 task panic 不把 scope 打成不可用。
        let after_panic = DefaultDispatcher::new();
        after_panic.scope().spawn(async { panic!("managed task blew up") }).expect("受理");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(after_panic.scope().in_flight(), 0, "panic 任务必须收尾（不滞留）");
        assert!(after_panic.scope().spawn(async {}).is_ok(), "panic 后 scope 仍受理新任务");
    }

    /// mvsc/4a1zy：bridge drop 后 chained dispatch task 必须随 bridge 的托管
    /// scope 结构化收尾（abort），不允许 fire-and-forget 孤儿存活。修复前
    /// tokio::spawn 孤儿在 bridge 释放后仍被唤醒跑到 done=true → 红。
    #[tokio::test]
    async fn chained_dispatch_task_dies_with_bridge() {
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };

        #[derive(Debug)]
        struct HangingHandler {
            started: Arc<AtomicBool>,
            release: Arc<tokio::sync::Notify>,
            done: Arc<AtomicBool>,
        }
        impl DispatchHandler for HangingHandler {
            fn tag(&self) -> &str {
                "hanging-chain"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                let started = Arc::clone(&self.started);
                let release = Arc::clone(&self.release);
                let done = Arc::clone(&self.done);
                Box::pin(async move {
                    started.store(true, Ordering::SeqCst);
                    release.notified().await;
                    done.store(true, Ordering::SeqCst);
                })
            }
        }

        let started = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let release = Arc::new(tokio::sync::Notify::new());
        let chained = Arc::new(HangingHandler {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
            done: Arc::clone(&done),
        });
        let ohm = SimpleOhm::new();
        ohm.add("hanging-chain", chained);
        let dial: DialFn = Arc::new(|_dest: &Destination| {
            Box::pin(async { Err("unused: chain never dials".to_string()) })
        });
        let bridge = Arc::new(DialBridge::new("bridge-under-test", dial));
        bridge.set_proxy_chain("hanging-chain", Arc::new(ohm));

        let dest =
            Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1), Network::TCP);
        let (up_r, _up_w) = xray_buf::pipe::new();
        let (_dn_r, dn_w) = xray_buf::pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
        );
        let dispatch_fut = bridge.dispatch(&dest, link);
        tokio::spawn(dispatch_fut);

        // chained task 已启动并挂起在 release
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(started.load(Ordering::SeqCst), "chained task must have started");

        // 释放全部 bridge 持有者（ohm 已 move 进 bridge.proxy_chain）
        drop(bridge);

        // 修复后：chained task 已随 JoinSet drop 被 abort，唤醒无人应答；
        // 修复前：孤儿 task 被唤醒并把 done 置 true（红）。
        release.notify_waiters();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !done.load(Ordering::SeqCst),
            "chained task must not survive bridge drop (orphan task)"
        );
    }

    /// epyge：代理链 handler 缺失必须**显式失败**，不得静默 return。
    ///
    /// 修复前：`dispatch_via_chain` 只记 error 日志后 return，下行 pipe 永不
    /// 关闭 ⇒ 客户端读端永久阻塞（用户侧表现为「挂起」，伪装成慢），且失败
    /// 不可计数。修复后：失败计数 +1 且下行被关闭（客户端立刻见 EOF）。
    #[tokio::test]
    async fn chain_handler_missing_fails_visibly_and_closes_downlink() {
        use std::time::Duration;

        let ohm = SimpleOhm::new(); // 空表：chain tag 必然查不到
        let dial: DialFn = Arc::new(|_dest: &Destination| {
            Box::pin(async { Err("unused: chain never dials".to_string()) })
        });
        let bridge = Arc::new(DialBridge::new("bridge-missing-chain", dial));
        bridge.set_proxy_chain("no-such-chain", Arc::new(ohm));

        let dest =
            Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1), Network::TCP);
        let (up_r, _up_w) = xray_buf::pipe::new();
        let (mut dn_r, dn_w) = xray_buf::pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
        );

        bridge.dispatch(&dest, link).await;

        // ① 失败可见且可计数（不再是「静默成功」）。
        assert_eq!(bridge.proxy_chain_failures(), 1, "chain handler 缺失必须计数");

        // ② 下行已关闭：客户端读到 EOF（修复前此处永久阻塞 = 伪装成慢）。
        let read = tokio::time::timeout(Duration::from_secs(2), dn_r.read_multi_buffer()).await;
        assert!(read.is_ok(), "chain 失败必须断下行（客户端不得挂起）");
        assert!(
            matches!(read, Ok(Err(xray_buf::io::Error::Eof))),
            "下行关闭后必须读到 EOF，实际：{read:?}"
        );
    }
    /// GH #143 / bd o0zmw（dialerProxy 链载体）：准入/排空契约行为级证据——
    /// ①`close_and_wait` 关准入 + 在途 chained task 收口（回执 `timed_out == 0`、
    /// `in_flight` 归零；挂起任务是被取消，不是跑完）；②关闸后新 chain dispatch
    /// 拒发 fail-visible（断链 + 计数，不静默挂起）。机制面另有
    /// `chained_dispatch_task_dies_with_bridge`（drop 兜底）。
    #[tokio::test]
    async fn dial_bridge_close_and_wait_drains_chain_task_and_rejects_new_dispatch() {
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };

        #[derive(Debug)]
        struct HangingChain {
            release: Arc<tokio::sync::Notify>,
            done: Arc<AtomicBool>,
        }
        impl DispatchHandler for HangingChain {
            fn tag(&self) -> &str {
                "hanging-chain"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                let release = Arc::clone(&self.release);
                let done = Arc::clone(&self.done);
                Box::pin(async move {
                    release.notified().await;
                    done.store(true, Ordering::SeqCst);
                })
            }
        }

        let release = Arc::new(tokio::sync::Notify::new());
        let done = Arc::new(AtomicBool::new(false));
        let ohm = SimpleOhm::new();
        ohm.add(
            "hanging-chain",
            Arc::new(HangingChain { release: Arc::clone(&release), done: Arc::clone(&done) }),
        );
        let dial: DialFn = Arc::new(|_dest: &Destination| {
            Box::pin(async { Err("unused: chain never dials".to_string()) })
        });
        let bridge = Arc::new(DialBridge::new("chain-close-under-test", dial));
        bridge.set_proxy_chain("hanging-chain", Arc::new(ohm));

        let dest =
            Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1), Network::TCP);
        let make_link = || {
            let (up_r, _up_w) = xray_buf::pipe::new();
            let (_dn_r, dn_w) = xray_buf::pipe::new();
            xray_transport::link::Link::new(
                Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
                Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
            )
        };

        // ① 在途链任务在 bridge scope 可见。
        tokio::spawn(bridge.dispatch(&dest, make_link()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(bridge.scope().in_flight(), 1, "chained task 必须在 bridge scope 在途可见");

        // ② close_and_wait：关准入 + 排空 + 回执（挂起任务被取消收口，不等 release）。
        let report = tokio::time::timeout(
            Duration::from_secs(5),
            bridge.close_and_wait(Duration::from_secs(2)),
        )
        .await
        .expect("close_and_wait 不得超时包裹层");
        assert_eq!(report.timed_out, 0, "可 abort 的在途链任务必须等净");
        assert_eq!(bridge.scope().in_flight(), 0, "收口后在途归零（泄漏判据）");
        release.notify_waiters();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!done.load(Ordering::SeqCst), "在途链任务是被取消收口，不是跑完");

        // ③ 关闸后新 chain dispatch 拒发：及时失败 + 断链计数 + 客户端读端见 EOF。
        let before = bridge.proxy_chain_failures();
        let (up_r, _up_w) = xray_buf::pipe::new();
        let (mut dn_r, dn_w) = xray_buf::pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
        );
        tokio::time::timeout(Duration::from_secs(2), bridge.dispatch(&dest, link))
            .await
            .expect("关闸后 chain dispatch 必须及时失败而非挂起");
        assert_eq!(
            bridge.proxy_chain_failures(),
            before + 1,
            "关闸拒发必须计入链失败（fail-visible）"
        );
        let read = tokio::time::timeout(Duration::from_secs(2), dn_r.read_multi_buffer()).await;
        assert!(
            matches!(read, Ok(Err(xray_buf::io::Error::Eof))),
            "关闸后链路必须断下行（客户端读到 EOF），实际：{read:?}"
        );
    }

    /// GH #143 / bd o0zmw（dispatcher 出站分发入口）：准入/排空契约行为级证据——
    /// ①在途 dispatch task 随 scope drain 收口（挂起 handler 被 abort，不等它）；
    /// ②排空后新 `dispatch_link` 拒发并回 typed Err（fail-visible，禁静默挂连接）。
    /// 机制面（ComponentScope 契约）另有
    /// `dispatcher_scope_drains_and_rejects_after_shutdown`。
    #[tokio::test]
    async fn dispatch_link_rejects_after_drain_and_aborts_inflight() {
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };

        #[derive(Debug)]
        struct HangingHandler {
            release: Arc<tokio::sync::Notify>,
            done: Arc<AtomicBool>,
        }
        impl DispatchHandler for HangingHandler {
            fn tag(&self) -> &str {
                "hanging-out"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                let release = Arc::clone(&self.release);
                let done = Arc::clone(&self.done);
                Box::pin(async move {
                    release.notified().await;
                    done.store(true, Ordering::SeqCst);
                })
            }
        }

        let release = Arc::new(tokio::sync::Notify::new());
        let done = Arc::new(AtomicBool::new(false));
        let ohm = SimpleOhm::new();
        ohm.add(
            "hanging-out",
            Arc::new(HangingHandler { release: Arc::clone(&release), done: Arc::clone(&done) }),
        );
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));

        let dest =
            Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1), Network::TCP);
        let sniffing = SniffingRequest::default();
        let make_link = || {
            let (up_r, _up_w) = xray_buf::pipe::new();
            let (_dn_r, dn_w) = xray_buf::pipe::new();
            xray_transport::link::Link::new(
                Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
                Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
            )
        };

        // ① 在途 dispatch task 进 dispatcher scope 且可见。
        d.dispatch_link(&dest, make_link(), &sniffing, None, None).expect("关闸前必须受理");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(d.scope().in_flight(), 1, "在途 dispatch 必须可见");

        // 排空：挂起任务被 abort 收口（不等 release），回执零超时。
        let report =
            tokio::time::timeout(Duration::from_secs(5), d.scope().drain(Duration::from_secs(2)))
                .await
                .expect("drain 不得超时包裹层");
        assert_eq!(report.timed_out, 0, "可 abort 的在途 dispatch 必须等净");
        assert_eq!(d.scope().in_flight(), 0, "收口后在途归零（泄漏判据）");
        release.notify_waiters();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!done.load(Ordering::SeqCst), "在途 dispatch 是被取消收口，不是跑完");

        // ② 关闸后新 dispatch_link 拒发：typed Err（停机原因，禁静默受理）。
        let err =
            d.dispatch_link(&dest, make_link(), &sniffing, None, None).expect_err("关闸后必须拒发");
        assert!(
            err.to_string().contains("dispatcher shutting down"),
            "typed 停机拒发原因，实际：{err}"
        );
    }

    /// GH #198/#555：proxy chain 把 chained handler 投递到新任务（task-local 不跨
    /// spawn）——外层实例的 DIALER_PROXY 作用域必须重种进去，否则 chained 出站
    /// 的 dialerProxy 拨号会丢实例钩子（退回全局兼容槽/报无 manager）。
    #[tokio::test]
    async fn chained_dispatch_inherits_dialer_proxy_scope_across_spawn() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::Duration,
        };

        use xray_transport::{
            connection::DuplexConnection,
            link::Link,
            sockopt::SocketOptions,
            system_dialer::{DIALER_PROXY, DialerProxyChain},
        };

        #[derive(Debug)]
        struct ScopeProbe {
            outcome: Arc<parking_lot::Mutex<Option<String>>>,
        }

        impl DispatchHandler for ScopeProbe {
            fn tag(&self) -> &str {
                "scope-probe-chain"
            }

            fn dispatch(&self, dest: &Destination, _link: Link) -> PinFuture<()> {
                let dest = dest.clone();
                let outcome = Arc::clone(&self.outcome);
                Box::pin(async move {
                    let sockopt =
                        SocketOptions { dialer_proxy: "hop".into(), ..SocketOptions::default() };
                    let result =
                        match xray_transport::system_dialer::dial_system(&dest, &sockopt).await {
                            Ok(_) => "ok".to_string(),
                            Err(e) => e.to_string(),
                        };
                    *outcome.lock() = Some(result);
                })
            }
        }

        let outcome = Arc::new(parking_lot::Mutex::new(None::<String>));
        let ohm = SimpleOhm::new();
        ohm.add("scope-probe-chain", Arc::new(ScopeProbe { outcome: Arc::clone(&outcome) }));
        let dial: DialFn = Arc::new(|_dest: &Destination| {
            Box::pin(async { Err("unused: outer bridge chains".to_string()) })
        });
        let bridge = DialBridge::new("outer", dial);
        bridge.set_proxy_chain("scope-probe-chain", Arc::new(ohm));

        let hook_reached = Arc::new(AtomicBool::new(false));
        let reached = Arc::clone(&hook_reached);
        let hook: xray_transport::system_dialer::DialerProxyHook =
            Arc::new(move |_tag: &str, _dest: &Destination, _chain: &DialerProxyChain| {
                reached.store(true, Ordering::SeqCst);
                Box::pin(async {
                    let (client, _server) = tokio::io::duplex(64);
                    Ok(Box::new(DuplexConnection::new(client))
                        as Box<dyn xray_transport::connection::Connection>)
                })
            });

        let dest =
            Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1), Network::TCP);
        let (client, server) = tokio::io::duplex(64);
        drop(server);
        let (reader, writer) = tokio::io::split(client);
        let link = Link::new(xray_buf::io::new_reader(reader), xray_buf::io::new_writer(writer));

        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            DIALER_PROXY.scope(Some(hook), bridge.dispatch(&dest, link)),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while outcome.lock().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("chained handler must run");

        assert_eq!(
            outcome.lock().as_deref(),
            Some("ok"),
            "chained handler 的 dialerProxy 拨号必须命中外层实例钩子，不得丢作用域"
        );
        assert!(hook_reached.load(Ordering::SeqCst), "hook 必须被触达");
    }

    use xray_features::stats::Manager as _;

    /// s6h2j：pipe 上限取值源必须是**本连接层级**的 `bufferSize`（Go getLink →
    /// `OptionsFromContext`：`limit = buffer.PerConnection`），不是 env 缺省。
    #[tokio::test]
    async fn chain_pipe_limit_follows_conn_policy_level() {
        let dial: DialFn = Arc::new(|_dest: &Destination| {
            Box::pin(async { Err("unused: chain never dials".to_string()) })
        });
        let bridge = DialBridge::new("bridge-limit", dial);
        // 无 conn policy（直连调用）→ env 缺省（Go defaultBufferPolicy）。
        assert_eq!(
            bridge.current_pipe_limit(),
            xray_features::policy::BufferPolicy::default().connection as i64
        );
        let level3 = xray_features::policy::Policy {
            buffer: xray_features::policy::BufferPolicy { connection: 4096, write: 1024 },
            ..Default::default()
        };
        let limit = CONN_POLICY.scope(level3.clone(), async { bridge.current_pipe_limit() }).await;
        assert_eq!(limit, 4096, "level 3 的 bufferSize 必须成为 pipe 上限");
        // 出站超时仍取出站自己的 userLevel（Go freedom.go:208），不被入站层级改写。
        assert_eq!(
            CONN_POLICY.scope(level3, async { bridge.current_policy().connection_idle }).await,
            xray_features::policy::TimeoutPolicy::default().connection_idle,
            "入站层级不得改写出站桥接超时"
        );
        // scope 外不得残留（跨连接串味 = 别的连接用错 level）。
        assert!(current_conn_policy().is_none(), "scope 外不得残留");
    }

    /// exci：dispatch_via_chain 的两对 pipe 必须带 BufferPolicy 背压上限——
    /// Go 全部 relay pipe 出自 getLink（app/dispatcher/default.go:140-143，
    /// transport/pipe/pipe.go:47-61 OptionsFromContext → limit=PerConnection，
    /// 默认 512KiB）。行为证明：chained handler 灌 50×64KiB=3.2MiB 下行，桥泵
    /// 出口（4KiB 有界 link.writer、无消费）把泵卡死后，剩余洪峰超过 512KiB
    /// 上限 → 写端阻塞，2s 窗口内灌不完。
    /// 注意 pipe 满判定是「写前 cur>limit」且读者一次 take 全部缓冲（软背压，
    /// Go pipe 同款）：泵卡死前能搬走 ~589KiB，故洪峰量必须远超 limit+泵末次
    /// 搬运量——20 块 (1.28MiB) 实测会被逐次 take 放行灌完（本测试初版教训）。
    /// 修复前 PipeOption::default()（limit=-1 无界）时泵无限搬、洪峰永不卡
    /// （write_done=true，红）。
    #[tokio::test]
    async fn chained_bridge_pipe_applies_backpressure_limit() {
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };

        #[derive(Debug)]
        struct FloodingHandler {
            started: Arc<AtomicBool>,
            write_done: Arc<AtomicBool>,
        }
        impl DispatchHandler for FloodingHandler {
            fn tag(&self) -> &str {
                "flooding-chain"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                mut link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                let started = Arc::clone(&self.started);
                let write_done = Arc::clone(&self.write_done);
                Box::pin(async move {
                    started.store(true, Ordering::SeqCst);
                    drop(link.reader);
                    // 50×64KiB=3.2MiB ≫ 512KiB 上限 + 泵末次 take 量（~589KiB）：
                    // 泵被 4KiB 死出口卡死后，剩余洪峰必触发写端阻塞。
                    let chunk = vec![0u8; 64 * 1024];
                    for _ in 0..50 {
                        let mut mb = xray_buf::multi::MultiBuffer::new();
                        mb.merge_bytes(&chunk);
                        if link.writer.write_multi_buffer(mb).await.is_err() {
                            return; // pipe 关闭/Errord 同样视为未灌完
                        }
                    }
                    write_done.store(true, Ordering::SeqCst);
                })
            }
        }

        let started = Arc::new(AtomicBool::new(false));
        let write_done = Arc::new(AtomicBool::new(false));
        let ohm = SimpleOhm::new();
        ohm.add(
            "flooding-chain",
            Arc::new(FloodingHandler {
                started: Arc::clone(&started),
                write_done: Arc::clone(&write_done),
            }),
        );
        let dial: DialFn = Arc::new(|_dest: &Destination| {
            Box::pin(async { Err("unused: chain never dials".to_string()) })
        });
        let bridge = Arc::new(DialBridge::new("bridge-flood", dial));
        bridge.set_proxy_chain("flooding-chain", Arc::new(ohm));

        let dest =
            Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1), Network::TCP);
        // 出口 pipe 有界且无人消费：卡死桥泵，制造确定性背压链。
        let bounded =
            || xray_buf::pipe::PipeOption { limit: 4096, ..xray_buf::pipe::PipeOption::default() };
        let (up_r, _up_w) = xray_buf::pipe::new_with_option(bounded());
        let (_dn_r, dn_w) = xray_buf::pipe::new_with_option(bounded());
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
        );
        tokio::spawn(bridge.dispatch(&dest, link));

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(started.load(Ordering::SeqCst), "chained task must have started");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !write_done.load(Ordering::SeqCst),
            "1280KiB flood must NOT complete through a bounded pipe without a consumer"
        );
    }

    #[tokio::test]
    async fn pick_route_resolved_default_degenerates_to_sync() {
        #[derive(Debug)]
        struct SyncOnlyRouter;
        impl RoutingRouter for SyncOnlyRouter {
            fn pick_route(&self, ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                Ok(Route::new(format!("sync-{}", ctx.get_target_domain())))
            }
            // 不覆盖 pick_route_resolved：验证 trait 默认实现退化为同步 pick_route
        }

        let ctx = DispatcherContext::new().with_target_domain("example.com");
        let route = SyncOnlyRouter.pick_route_resolved(&ctx).await.unwrap();
        assert_eq!(route.outbound_tag, "sync-example.com");
    }

    #[tokio::test]
    async fn dispatch_link_routes_resolved_and_counts_outbound_traffic() {
        use std::future::Future;

        use xray_buf::multi::MultiBuffer;
        use xray_common::net::{address::Address, destination::Destination};

        /// 一次性 echo handler：记录 dispatch 到的 dest domain，读一段回写后关闭。
        #[derive(Debug)]
        struct EchoHandler {
            tag: &'static str,
            dest_domain: Arc<parking_lot::Mutex<Option<String>>>,
        }
        impl DispatchHandler for EchoHandler {
            fn tag(&self) -> &str {
                self.tag
            }

            fn dispatch(
                &self,
                dest: &Destination,
                link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                let domain = dest.address().as_domain().map(str::to_string);
                let recorded = Arc::clone(&self.dest_domain);
                Box::pin(async move {
                    *recorded.lock() = domain;
                    let mut r = link.reader;
                    let mut w = link.writer;
                    if let Ok(mb) = r.read_multi_buffer().await {
                        if !mb.is_empty() {
                            let _ = w.write_multi_buffer(mb).await;
                        }
                    }
                    w.shutdown();
                })
            }
        }

        /// resolved 版返回 tag-out；同步 pick_route 返回 should-not（若被调用即测试失败信号）。
        #[derive(Debug)]
        struct ResolvedRouter;
        impl RoutingRouter for ResolvedRouter {
            fn pick_route(&self, _ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                Ok(Route::new("should-not"))
            }

            fn pick_route_resolved<'a>(
                &'a self,
                _ctx: &'a dyn RoutingContext,
            ) -> Pin<Box<dyn Future<Output = Result<Route, DispatcherError>> + Send + 'a>>
            {
                Box::pin(async move { Ok(Route::new("tag-out")) })
            }
        }

        let ohm = SimpleOhm::new();
        let hit_out = Arc::new(parking_lot::Mutex::new(None));
        let hit_wrong = Arc::new(parking_lot::Mutex::new(None));
        ohm.add(
            "tag-out",
            Arc::new(EchoHandler { tag: "tag-out", dest_domain: Arc::clone(&hit_out) }),
        );
        ohm.add(
            "should-not",
            Arc::new(EchoHandler { tag: "should-not", dest_domain: Arc::clone(&hit_wrong) }),
        );

        let stats = Arc::new(xray_app_stats::Manager::new_running());
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.router = Some(Arc::new(ResolvedRouter));
        d.stats = Some(Arc::clone(&stats) as Arc<dyn xray_features::stats::Manager>);
        // sm80①：outbound tag counter 受 ForSystem 门控——开启后本测试的
        // 懒注册断言才成立。
        d.set_policy_manager(Arc::new(SystemStatsAllOnPolicyManager));

        let (up_r, up_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        let dest = Destination::new(
            Address::new_domain("routed.example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        d.dispatch_link(&dest, outbound, &SniffingRequest::default(), None, None)
            .expect("dispatch_link should spawn");

        // 写上行
        let mut w: Box<dyn xray_buf::io::Writer> = Box::new(up_w);
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"hello routed");
        w.write_multi_buffer(mb).await.unwrap();

        // 读下行（echo 回来）
        let mut r: Box<dyn xray_buf::io::Reader> = Box::new(dn_r);
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .unwrap();
        assert_eq!(resp.to_vec(), b"hello routed");

        // resolved 路径选中 tag-out；同步版标签未被使用
        assert_eq!(hit_out.lock().as_deref(), Some("routed.example.com"));
        assert!(hit_wrong.lock().is_none());

        // outbound counter 按命中 tag 懒注册并计数
        let up_ctr = stats
            .get_counter("outbound>>>tag-out>>>traffic>>>uplink")
            .expect("uplink counter should be lazily registered");
        let dn_ctr = stats
            .get_counter("outbound>>>tag-out>>>traffic>>>downlink")
            .expect("downlink counter should be lazily registered");
        assert!(up_ctr.value() > 0, "uplink counted {} bytes", up_ctr.value());
        assert!(dn_ctr.value() > 0, "downlink counted {} bytes", dn_ctr.value());
        w.shutdown();
    }

    // ---- per-user stats（cbnj，Go getLink default.go:161-185 + trackOnlineIP:224-229）----

    #[tokio::test]
    async fn dispatch_link_counts_per_user_traffic_and_online_ip() {
        use xray_buf::multi::MultiBuffer;
        use xray_common::net::{address::Address, destination::Destination};

        /// 一次性 echo handler：读一段回写后关闭。
        #[derive(Debug)]
        struct EchoOnce;
        impl DispatchHandler for EchoOnce {
            fn tag(&self) -> &str {
                "echo"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                Box::pin(async move {
                    let mut r = link.reader;
                    let mut w = link.writer;
                    if let Ok(mb) = r.read_multi_buffer().await {
                        if !mb.is_empty() {
                            let _ = w.write_multi_buffer(mb).await;
                        }
                    }
                    w.shutdown();
                })
            }
        }

        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(EchoOnce));

        let stats = Arc::new(xray_app_stats::Manager::new_running());
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.stats = Some(Arc::clone(&stats) as Arc<dyn xray_features::stats::Manager>);
        // Go policy level stats：user{Uplink,Downlink,Online} 三开关全开
        d.default_policy.stats.user_uplink = true;
        d.default_policy.stats.user_downlink = true;
        d.default_policy.stats.user_online = true;

        let (up_r, up_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        let dest = Destination::new(
            Address::new_domain("user.example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let access = AccessContext {
            from: "203.0.113.7:4444".into(),
            email: "alice@x.com".into(),
            inbound_tag: "vless-in".into(),
            level: 0,
            allowed_network: None,
            ..Default::default()
        };
        d.dispatch_link(&dest, outbound, &SniffingRequest::default(), Some(access), None)
            .expect("dispatch_link ok");

        // 在线 IP：连接建立后 map 出现且 count=1（host 提取剥端口）
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let om = stats
            .get_online_map("user>>>alice@x.com>>>online")
            .expect("online map should be lazily registered");
        assert_eq!(om.count(), 1, "source host 203.0.113.7 should be online");
        let mut seen_ip = String::new();
        om.for_each(&mut |ip, _| {
            seen_ip = ip.to_string();
            true
        });
        assert_eq!(seen_ip, "203.0.113.7", "port must be stripped from access.from");

        // 流量：写上行 → echo 回读 → per-user counter 增长
        let mut w: Box<dyn xray_buf::io::Writer> = Box::new(up_w);
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"user traffic probe");
        w.write_multi_buffer(mb).await.unwrap();
        let mut r: Box<dyn xray_buf::io::Reader> = Box::new(dn_r);
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .unwrap();
        assert_eq!(resp.to_vec(), b"user traffic probe");

        let up_ctr = stats
            .get_counter("user>>>alice@x.com>>>traffic>>>uplink")
            .expect("user uplink counter should be lazily registered");
        let dn_ctr = stats
            .get_counter("user>>>alice@x.com>>>traffic>>>downlink")
            .expect("user downlink counter should be lazily registered");
        assert!(up_ctr.value() > 0, "user uplink counted {} bytes", up_ctr.value());
        assert!(dn_ctr.value() > 0, "user downlink counted {} bytes", dn_ctr.value());

        // 连接结束 → guard remove_ip → 在线计数归零
        w.shutdown();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(om.count(), 0, "online ip must be removed after connection ends");
    }

    #[tokio::test]
    async fn dispatch_link_skips_per_user_stats_when_policy_off() {
        use xray_buf::multi::MultiBuffer;
        use xray_common::net::{address::Address, destination::Destination};

        #[derive(Debug)]
        struct EchoOnce;
        impl DispatchHandler for EchoOnce {
            fn tag(&self) -> &str {
                "echo"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                Box::pin(async move {
                    let mut r = link.reader;
                    let mut w = link.writer;
                    if let Ok(mb) = r.read_multi_buffer().await {
                        if !mb.is_empty() {
                            let _ = w.write_multi_buffer(mb).await;
                        }
                    }
                    w.shutdown();
                })
            }
        }

        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(EchoOnce));
        let stats = Arc::new(xray_app_stats::Manager::new_running());
        // 默认 policy stats 全 false：email 非空也不挂 per-user counter/online map
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.stats = Some(Arc::clone(&stats) as Arc<dyn xray_features::stats::Manager>);

        let (up_r, up_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        let dest = Destination::new(
            Address::new_domain("user.example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let access = AccessContext {
            from: "198.51.100.9:5555".into(),
            email: "bob@x.com".into(),
            ..Default::default()
        };
        d.dispatch_link(&dest, outbound, &SniffingRequest::default(), Some(access), None)
            .expect("dispatch_link ok");

        let mut w: Box<dyn xray_buf::io::Writer> = Box::new(up_w);
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"gated probe");
        w.write_multi_buffer(mb).await.unwrap();
        let mut r: Box<dyn xray_buf::io::Reader> = Box::new(dn_r);
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .unwrap();
        assert_eq!(resp.to_vec(), b"gated probe");

        assert!(
            stats.get_counter("user>>>bob@x.com>>>traffic>>>uplink").is_none(),
            "policy off: user uplink counter must not be registered"
        );
        assert!(
            stats.get_online_map("user>>>bob@x.com>>>online").is_none(),
            "policy off: online map must not be registered"
        );
        w.shutdown();
    }

    /// sm80①：outbound tag counter 受 ForSystem().Stats 门控——
    /// 默认（无 policy manager，SystemStats 全 false）流量走完也不注册计数器；
    /// mock 开启 outbound 两门后按方向计数。
    #[tokio::test]
    async fn dispatch_link_tag_counters_default_off_until_for_system_enabled() {
        use xray_buf::multi::MultiBuffer;
        use xray_common::net::{address::Address, destination::Destination};

        #[derive(Debug)]
        struct EchoOnce;
        impl DispatchHandler for EchoOnce {
            fn tag(&self) -> &str {
                "echo"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                Box::pin(async move {
                    let mut r = link.reader;
                    let mut w = link.writer;
                    if let Ok(mb) = r.read_multi_buffer().await {
                        if !mb.is_empty() {
                            let _ = w.write_multi_buffer(mb).await;
                        }
                    }
                    w.shutdown();
                })
            }
        }

        async fn run_echo_traffic(d: &DefaultDispatcher) {
            let (up_r, up_w) =
                xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
            let (dn_r, dn_w) =
                xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
            let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));
            let dest = Destination::new(
                Address::new_domain("gated.example.com".to_string()),
                Port::new(443),
                Network::TCP,
            );
            d.dispatch_link(&dest, outbound, &SniffingRequest::default(), None, None)
                .expect("dispatch_link ok");
            let mut w: Box<dyn xray_buf::io::Writer> = Box::new(up_w);
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(b"tag counter probe");
            w.write_multi_buffer(mb).await.unwrap();
            let mut r: Box<dyn xray_buf::io::Reader> = Box::new(dn_r);
            let resp =
                tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
                    .await
                    .expect("timeout waiting echo")
                    .unwrap();
            assert_eq!(resp.to_vec(), b"tag counter probe");
        }

        // 场景 A：默认（无 pm）不计数。
        let stats = Arc::new(xray_app_stats::Manager::new_running());
        let mut d = DefaultDispatcher::new();
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(EchoOnce));
        d.ohm = Some(Arc::new(ohm));
        d.stats = Some(Arc::clone(&stats) as Arc<dyn xray_features::stats::Manager>);
        run_echo_traffic(&d).await;
        assert!(
            stats.get_counter("outbound>>>echo>>>traffic>>>uplink").is_none(),
            "ForSystem default false: tag counter must NOT be registered"
        );
        assert!(
            stats.get_counter("outbound>>>echo>>>traffic>>>downlink").is_none(),
            "ForSystem default false: tag counter must NOT be registered"
        );

        // 场景 B：OutboundOnly mock 开启 outbound 两门 → 按方向计数。
        let stats = Arc::new(xray_app_stats::Manager::new_running());
        let mut d = DefaultDispatcher::new();
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(EchoOnce));
        d.ohm = Some(Arc::new(ohm));
        d.stats = Some(Arc::clone(&stats) as Arc<dyn xray_features::stats::Manager>);
        d.set_policy_manager(Arc::new(OutboundOnlyPolicyManager));
        run_echo_traffic(&d).await;
        let up = stats
            .get_counter("outbound>>>echo>>>traffic>>>uplink")
            .expect("outbound_uplink enabled: counter must be registered");
        let dn = stats
            .get_counter("outbound>>>echo>>>traffic>>>downlink")
            .expect("outbound_downlink enabled: counter must be registered");
        assert!(up.value() > 0, "uplink counted {} bytes", up.value());
        assert!(dn.value() > 0, "downlink counted {} bytes", dn.value());
    }

    // ---- DialTaggedOutbound（bd kz1，Go tagged/taggedimpl）----

    /// 定向命中：dispatch_tagged("beta") 恰好派发到 beta，alpha 不被触碰；
    /// 数据面经 pipe 回显证明 Link 双向接通（Go impl.go:25-35 Dispatch+NewConnection 等价）。
    #[tokio::test]
    async fn dispatch_tagged_routes_to_tag_handler_with_echo() {
        use xray_buf::multi::MultiBuffer;
        use xray_common::net::{address::Address, destination::Destination};

        let alpha_called = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ohm = SimpleOhm::new();
        ohm.add("alpha", Arc::new(TaggedEchoHandler::new("alpha", alpha_called.clone())));
        ohm.add(
            "beta",
            Arc::new(TaggedEchoHandler::new(
                "beta",
                std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
            )),
        );
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));

        let dest = Destination::new(
            Address::new_domain("geodata.example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let link = d.dispatch_tagged(&dest, "beta").expect("dispatch_tagged should route to beta");

        let mut w = link.writer;
        let mut r = link.reader;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"ping tagged");
        w.write_multi_buffer(mb).await.unwrap();
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .unwrap();
        assert_eq!(resp.to_vec(), b"ping tagged");
        w.shutdown();

        assert_eq!(
            alpha_called.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "forced tag must not touch other handlers"
        );
    }

    /// 未命中：tag 不存在时同步 Err，绝不回退默认出站
    /// （Go default.go:449-454 + DO NOT CHANGE 注释语义）。
    #[tokio::test]
    async fn dispatch_tagged_missing_tag_errors_without_fallback() {
        use xray_common::net::{address::Address, destination::Destination};

        let default_called = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(TaggedEchoHandler::new("default-out", default_called.clone())));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));

        let dest = Destination::new(
            Address::new_domain("geodata.example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let res = d.dispatch_tagged(&dest, "ghost");
        assert!(res.is_err(), "missing tag must be a sync error");

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(
            default_called.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "missing tag must NOT fall back to default handler"
        );
    }

    /// 集成：真实 DialBridge 数据面 + 定向 tag 命中（Go observatory/burst 经
    /// tagged.Dialer 拨指定出站的场景）：real 拨向 echo server，decoy 在册不被触碰。
    #[tokio::test]
    async fn dispatch_tagged_e2e_dial_bridge_to_echo_server() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };
        use xray_buf::{io::Writer, multi::MultiBuffer};
        use xray_common::net::{
            address::Address, destination::Destination, network::Network, port::Port,
        };
        use xray_transport::connection::TcpConnection;

        // 1. echo server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = sock.write_all(&buf[..n]).await;
                    },
                }
            }
        });

        // 2. real：DialBridge → echo；decoy：计数 handler（在册，命中即计数）
        let dial: DialFn = Arc::new(move |_dest: &Destination| {
            Box::pin(async move {
                let stream = TcpStream::connect(("127.0.0.1", echo_port))
                    .await
                    .map_err(|e| format!("connect: {e}"))?;
                Ok(Box::new(TcpConnection::new(stream)) as Box<dyn Connection>)
            })
        });
        let decoy_called = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ohm = SimpleOhm::new();
        ohm.add("real-out", Arc::new(DialBridge::new("real-out", dial)));
        ohm.add("decoy-out", Arc::new(TaggedEchoHandler::new("decoy-out", decoy_called.clone())));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));

        // 3. 定向拨号 real-out → 回显
        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_port),
            Network::TCP,
        );
        let link = d.dispatch_tagged(&dest, "real-out").expect("dispatch_tagged to real-out");
        let mut w = link.writer;
        let mut r = link.reader;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"hello tagged outbound");
        w.write_multi_buffer(mb).await.unwrap();
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .unwrap();
        assert_eq!(resp.to_vec(), b"hello tagged outbound");
        w.shutdown();

        assert_eq!(
            decoy_called.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "decoy outbound must stay untouched"
        );
    }

    /// GH #117（g5sc5）：定向拨号必须置 `SkipDNSResolve`（Go
    /// taggedimpl/impl.go:18-22 先建 `Content{SkipDNSResolve:true}` 再 Dispatch）；
    /// 普通分发不置位（Go ctx 无 Content）。
    #[tokio::test]
    async fn dispatch_tagged_sets_skip_dns_resolve() {
        use xray_common::net::{address::Address, destination::Destination};

        /// 记录 dispatch future 里读到的 SkipDNSResolve（task-local 只在 future 内可见）。
        #[derive(Debug)]
        struct SkipProbe {
            tag: &'static str,
            seen: Arc<parking_lot::Mutex<Option<bool>>>,
        }
        impl DispatchHandler for SkipProbe {
            fn tag(&self) -> &str {
                self.tag
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                *self.seen.lock() = Some(current_skip_dns_resolve());
                drop(link);
                Box::pin(async {})
            }
        }

        async fn wait_seen(seen: &Arc<parking_lot::Mutex<Option<bool>>>) -> Option<bool> {
            for _ in 0..200 {
                if let Some(v) = *seen.lock() {
                    return Some(v);
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            None
        }

        let dest = Destination::new(
            Address::new_domain("geodata.example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );

        // 场景 A：forced tag → skip_dns_resolve = true。
        let tagged_seen = Arc::new(parking_lot::Mutex::new(None));
        let ohm = SimpleOhm::new();
        ohm.add("probe", Arc::new(SkipProbe { tag: "probe", seen: Arc::clone(&tagged_seen) }));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        let link = d.dispatch_tagged(&dest, "probe").expect("tagged dispatch ok");
        drop(link);
        assert_eq!(
            wait_seen(&tagged_seen).await,
            Some(true),
            "tagged 分发必须置 SkipDNSResolve（Go taggedimpl）"
        );

        // 场景 B：普通分发（默认出站）→ false。
        let plain_seen = Arc::new(parking_lot::Mutex::new(None));
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(SkipProbe { tag: "probe", seen: Arc::clone(&plain_seen) }));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        let (up_r, up_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));
        d.dispatch_link(&dest, outbound, &SniffingRequest::default(), None, None)
            .expect("dispatch_link ok");
        assert_eq!(wait_seen(&plain_seen).await, Some(false), "普通分发不得置 SkipDNSResolve");
        let _ = (dn_r, up_w);
    }

    /// 可参数化 tag 的计数+回显 handler（kz1 定向拨号测试）。
    #[derive(Debug)]
    struct TaggedEchoHandler {
        tag: &'static str,
        called: std::sync::Arc<std::sync::atomic::AtomicU32>,
    }
    impl TaggedEchoHandler {
        fn new(tag: &'static str, called: std::sync::Arc<std::sync::atomic::AtomicU32>) -> Self {
            Self { tag, called }
        }
    }
    impl DispatchHandler for TaggedEchoHandler {
        fn tag(&self) -> &str {
            self.tag
        }

        fn dispatch(
            &self,
            _dest: &xray_common::net::destination::Destination,
            link: xray_transport::link::Link,
        ) -> PinFuture<()> {
            let called = std::sync::Arc::clone(&self.called);
            Box::pin(async move {
                called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut r = link.reader;
                let mut w = link.writer;
                if let Ok(mb) = r.read_multi_buffer().await {
                    if !mb.is_empty() {
                        let _ = w.write_multi_buffer(mb).await;
                    }
                }
                w.shutdown();
            })
        }
    }

    // ---- UDP443 策略（bd g35，Go handler.go:220-228） ----

    #[test]
    fn udp443_policy_from_mux_variants() {
        // mux 未启用：无策略（Go NewHandler 的 enabled 门控）
        assert_eq!(Udp443Policy::from_mux(false, "reject"), None);
        // 空串规范化为 reject（Go MuxConfig.Build）
        assert_eq!(Udp443Policy::from_mux(true, ""), Some(Udp443Policy::Reject));
        assert_eq!(Udp443Policy::from_mux(true, "reject"), Some(Udp443Policy::Reject));
        assert_eq!(Udp443Policy::from_mux(true, "skip"), Some(Udp443Policy::Skip));
        assert_eq!(Udp443Policy::from_mux(true, "allow"), Some(Udp443Policy::Allow));
        // 非法值：None（Go 为启动错误，此处降级告警跳过）
        assert_eq!(Udp443Policy::from_mux(true, "bogus"), None);
    }

    /// 计数 + 回显 handler：dispatch 计数，读一段回写后关闭。
    #[derive(Debug)]
    struct CountingEchoHandler {
        called: std::sync::Arc<std::sync::atomic::AtomicU32>,
        policy: Option<Udp443Policy>,
    }
    impl DispatchHandler for CountingEchoHandler {
        fn tag(&self) -> &str {
            "udp-out"
        }

        fn udp443_policy(&self) -> Option<Udp443Policy> {
            self.policy
        }

        fn dispatch(
            &self,
            _dest: &xray_common::net::destination::Destination,
            link: xray_transport::link::Link,
        ) -> PinFuture<()> {
            let called = std::sync::Arc::clone(&self.called);
            Box::pin(async move {
                called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut r = link.reader;
                let mut w = link.writer;
                if let Ok(mb) = r.read_multi_buffer().await {
                    if !mb.is_empty() {
                        let _ = w.write_multi_buffer(mb).await;
                    }
                }
                w.shutdown();
            })
        }
    }

    fn udp443_dispatcher(
        policy: Option<Udp443Policy>,
    ) -> (DefaultDispatcher, std::sync::Arc<std::sync::atomic::AtomicU32>) {
        let called = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ohm = SimpleOhm::new();
        ohm.set_default(std::sync::Arc::new(CountingEchoHandler {
            called: std::sync::Arc::clone(&called),
            policy,
        }));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(std::sync::Arc::new(ohm));
        (d, called)
    }

    fn udp_dest_port_443() -> xray_common::net::destination::Destination {
        use xray_common::net::address::Address;
        Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(443), Network::UDP)
    }

    /// Go multiplex/client.go 5d8b2023：拒绝 UDP/443 后先排水（不活动窗
    /// 30+rand(60)s），窗内不关下行、上行持续被静默丢弃，超时后才收口。
    #[tokio::test(start_paused = true)]
    async fn udp443_reject_drains_then_closes_after_inactivity_window() {
        use xray_buf::{
            io::{Reader, Writer},
            multi::MultiBuffer,
        };
        let (d, called) = udp443_dispatcher(Some(Udp443Policy::Reject));

        let mut inbound = d
            .dispatch(&udp_dest_port_443(), &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");

        // 窗内（下界 30s）不得立即关闭下行。
        let early = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            inbound.reader.read_multi_buffer(),
        )
        .await;
        assert!(early.is_err(), "reject must drain, not close downlink at once: {early:?}");

        // 上行 UDP 数据被静默排水（写成功），不触达 handler，且重置不活动窗。
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"quic-initial");
        inbound.writer.write_multi_buffer(mb).await.expect("uplink drained while rejecting");
        tokio::task::yield_now().await;

        // 距上次活动 29s（< 30s 下界）仍不得关闭。
        let still_open = tokio::time::timeout(
            std::time::Duration::from_secs(29),
            inbound.reader.read_multi_buffer(),
        )
        .await;
        assert!(still_open.is_err(), "activity must reset the drain window: {still_open:?}");

        // 越过上界（30+60-1=89s）不活动后收口：下行 EOF、上行写报错。
        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        let closed = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            inbound.reader.read_multi_buffer(),
        )
        .await
        .expect("drain window expiry must close downlink");
        assert!(closed.is_err(), "downlink must close after inactivity window: {closed:?}");

        let mut late = MultiBuffer::new();
        late.merge_bytes(b"late-quic");
        let write = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            inbound.writer.write_multi_buffer(late),
        )
        .await;
        assert!(matches!(write, Ok(Err(_))), "uplink must error after drain window: {write:?}");
        assert_eq!(
            called.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "reject must not reach handler"
        );
    }

    #[tokio::test]
    async fn udp443_skip_dispatches_udp_443_direct() {
        use xray_buf::{
            io::{Reader, Writer},
            multi::MultiBuffer,
        };
        let (d, called) = udp443_dispatcher(Some(Udp443Policy::Skip));

        let inbound = d
            .dispatch(&udp_dest_port_443(), &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");
        let mut w = inbound.writer;
        let mut r = inbound.reader;

        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"quic-ish");
        w.write_multi_buffer(mb).await.expect("write uplink");

        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .expect("read ok");
        assert_eq!(resp.to_vec(), b"quic-ish");
        assert_eq!(
            called.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "skip = goto out: traffic dispatched direct"
        );
    }

    // ---- EndpointOverride e2e（bd g35，Go handler.go:206-209） ----

    /// fakedns 引擎：198.51.100.7 → sniffed.example.com。
    #[derive(Debug)]
    struct FixedFakeDns;
    impl crate::fakednssniffer::FakeDnsEngine for FixedFakeDns {
        fn get_domain_from_fake_dns(&self, addr: &IpAddr) -> String {
            if *addr == IpAddr::from([198, 51, 100, 7]) {
                String::from("sniffed.example.com")
            } else {
                String::new()
            }
        }
    }

    /// bk8l 测试引擎：203.0.113.9 在 fake 池区间但映射丢失（fakedns 重启语义）。
    #[derive(Debug)]
    struct PoolOnlyFakeDns;
    impl crate::fakednssniffer::FakeDnsEngine for PoolOnlyFakeDns {
        fn get_domain_from_fake_dns(&self, _addr: &IpAddr) -> String {
            String::new()
        }

        fn is_ip_in_ip_pool(&self, addr: &IpAddr) -> bool {
            *addr == IpAddr::from([203, 0, 113, 9])
        }
    }

    /// 记录首帧目标并回写（target = 改写后 dest）的 handler。
    #[derive(Debug)]
    struct FrameEchoHandler {
        seen_target: Arc<parking_lot::Mutex<Option<xray_common::net::address::Address>>>,
    }
    impl DispatchHandler for FrameEchoHandler {
        fn tag(&self) -> &str {
            "frame-out"
        }

        fn dispatch(
            &self,
            dest: &xray_common::net::destination::Destination,
            link: xray_transport::link::Link,
        ) -> PinFuture<()> {
            let seen = Arc::clone(&self.seen_target);
            let dest = dest.clone();
            Box::pin(async move {
                use xray_buf::io::Reader as _;
                let mut r = link.reader;
                let mut w = link.writer;
                // 累积读直到能解出一个 XUDP 帧
                let mut acc = Vec::new();
                let pkt = loop {
                    if let Ok(mb) = r.read_multi_buffer().await {
                        if mb.is_empty() {
                            return;
                        }
                        acc.extend_from_slice(&mb.to_vec());
                    }
                    let mut pr =
                        xray_xudp::packet::PacketReader::new(std::io::Cursor::new(&acc[..]));
                    if let Ok(Some(pkt)) = pr.read_packet() {
                        break pkt;
                    }
                };
                let (data, target) = pkt.into_parts();
                *seen.lock() = target.map(|t| t.address().clone());
                // 回写帧：target = 改写后 dest（模拟 outbound 从改写目标收包）
                let mut frame = Vec::new();
                let mut pw =
                    xray_xudp::packet::PacketWriter::new(&mut frame, dest.clone(), [0xAA; 8]);
                let _ = pw.write_packet(&data);
                drop(pw);
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.merge_bytes(&frame);
                let _ = w.write_multi_buffer(mb).await;
                w.shutdown();
            })
        }
    }

    #[tokio::test]
    async fn dispatch_link_udp_endpoint_override_rewrites_xudp_frames() {
        use xray_buf::{
            io::{Reader as _, Writer as _},
            multi::MultiBuffer,
        };
        use xray_common::net::address::Address;

        let ohm = SimpleOhm::new();
        let seen_target = Arc::new(parking_lot::Mutex::new(None));
        ohm.set_default(Arc::new(FrameEchoHandler { seen_target: Arc::clone(&seen_target) }));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.fdns = Some(Arc::new(FixedFakeDns));

        let sniff = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["fakedns".to_string()],
            ..Default::default()
        };

        // 原始目标 fake IP 198.51.100.7:53 UDP；fakedns sniff 后改写为 domain
        let dest = Destination::new(
            Address::from_ipv4_bytes([198, 51, 100, 7]),
            Port::new(53),
            Network::UDP,
        );
        let inbound = d.dispatch(&dest, &sniff, None, None).expect("dispatch returns inbound Link");
        let mut w = inbound.writer;
        let mut r = inbound.reader;

        // 客户端写 XUDP New 帧（target = 198.51.100.7:53）
        let mut frame = Vec::new();
        {
            let mut pw = xray_xudp::packet::PacketWriter::new(
                &mut frame,
                Destination::udp(Address::from_ipv4_bytes([198, 51, 100, 7]), Port::new(53)),
                [0x11; 8],
            );
            pw.write_packet(b"udp-payload").unwrap();
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frame);
        w.write_multi_buffer(mb).await.expect("write uplink frame");

        // 读回包（下行帧来源应被改回原始 IP）
        let mut acc = Vec::new();
        let pkt = loop {
            let resp =
                tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
                    .await
                    .expect("timeout reading downlink");
            match resp {
                Ok(mb) if !mb.is_empty() => acc.extend_from_slice(&mb.to_vec()),
                _ => panic!("downlink closed before frame"),
            }
            let mut pr = xray_xudp::packet::PacketReader::new(std::io::Cursor::new(&acc[..]));
            if let Ok(Some(pkt)) = pr.read_packet() {
                break pkt;
            }
        };
        let (data, target) = pkt.into_parts();
        assert_eq!(data, b"udp-payload");
        assert_eq!(
            target.expect("downlink frame has source").address(),
            &Address::from_ipv4_bytes([198, 51, 100, 7]),
            "downlink frame source rewritten back to original"
        );

        // handler 侧：上行帧目标应已被改写为 sniffed domain
        let seen = seen_target.lock().clone();
        assert_eq!(
            seen,
            Some(Address::new_domain(String::from("sniffed.example.com"))),
            "uplink frame target rewritten to override dest"
        );
    }

    #[tokio::test]
    async fn udp443_no_policy_flows_untouched() {
        use xray_buf::{
            io::{Reader, Writer},
            multi::MultiBuffer,
        };
        let (d, called) = udp443_dispatcher(None);

        let inbound = d
            .dispatch(&udp_dest_port_443(), &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");
        let mut w = inbound.writer;
        let mut r = inbound.reader;

        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"quic");
        w.write_multi_buffer(mb).await.expect("write uplink");

        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .expect("read ok");
        assert_eq!(resp.to_vec(), b"quic");
        assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // ========== access log（bd 4uu，对应 Go default.go:488-502） ==========

    /// 捕获 AccessLogEntry 的 sink。
    #[derive(Debug, Clone)]
    struct CapturingSink(std::sync::Arc<parking_lot::Mutex<Vec<AccessLogEntry>>>);

    impl AccessLogSink for CapturingSink {
        fn record_access(&self, entry: &AccessLogEntry) {
            self.0.lock().push(entry.clone());
        }
    }

    /// dispatch 完成即发信号的 handler（让记录断言确定性）。
    #[derive(Debug)]
    struct SignalingHandler {
        tag: String,
        signal: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl DispatchHandler for SignalingHandler {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
        ) -> PinFuture<()> {
            self.signal.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
    }

    fn access_dest() -> Destination {
        Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(8080), Network::TCP)
    }

    #[tokio::test]
    async fn dispatch_link_records_accepted_access_with_detour() {
        use xray_buf::pipe;

        let sink = CapturingSink(Default::default());
        let called = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let ohm = SimpleOhm::new();
        ohm.set_default(std::sync::Arc::new(SignalingHandler {
            tag: "direct".into(),
            signal: called.clone(),
        }));

        let mut d = DefaultDispatcher::new();
        d.init(
            &crate::Config::default(),
            std::sync::Arc::new(ohm),
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        d.access_sink = Some(std::sync::Arc::new(sink.clone()));

        let (_r, _w) = pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(_w) as Box<dyn xray_buf::io::Writer>,
        );
        let access = AccessContext {
            from: "1.2.3.4:1080".into(),
            email: "u@x.com".into(),
            inbound_tag: "socks-in".into(),
            level: 0,
            allowed_network: None,
            ..Default::default()
        };
        d.dispatch_link(&access_dest(), link, &SniffingRequest::default(), Some(access), None)
            .expect("dispatch_link ok");

        // 等 handler 被调（record 严格发生在 handler.dispatch 之前）
        for _ in 0..100 {
            if called.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 1);

        let entries = sink.0.lock().clone();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.status, "accepted");
        assert_eq!(e.from, "1.2.3.4:1080");
        assert_eq!(e.to, "tcp:127.0.0.1:8080");
        assert_eq!(e.email, "u@x.com");
        // 无 router → 默认出站组合 "in >> tag"（Go default.go:498）
        assert_eq!(e.detour, "socks-in >> direct");
    }

    /// GH #323：forced tag（Go `isPickRoute=1` 平台初始化定向）→ `in ==> out`。
    #[tokio::test]
    async fn dispatch_link_forced_tag_records_go_forced_detour() {
        use xray_buf::pipe;

        let sink = CapturingSink(Default::default());
        let called = Arc::new(AtomicUsize::new(0));

        let ohm = SimpleOhm::new();
        ohm.add(
            "forced-out",
            Arc::new(SignalingHandler { tag: "forced-out".into(), signal: called.clone() }),
        );

        let mut d = DefaultDispatcher::new();
        d.init(
            &crate::Config::default(),
            Arc::new(ohm),
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        d.access_sink = Some(Arc::new(sink.clone()));

        let (_r, _w) = pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(_w) as Box<dyn xray_buf::io::Writer>,
        );
        let access = AccessContext { inbound_tag: "socks-in".into(), ..Default::default() };
        d.dispatch_link(
            &access_dest(),
            link,
            &SniffingRequest::default(),
            Some(access),
            Some("forced-out"),
        )
        .expect("dispatch_link ok");

        for _ in 0..100 {
            if called.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(sink.0.lock()[0].detour, "socks-in ==> forced-out", "Go isPickRoute=1");
    }

    /// GH #323：路由规则命中（Go `isPickRoute=2`）→ `in -> out`。
    #[tokio::test]
    async fn dispatch_link_rule_route_records_go_rule_detour() {
        use xray_buf::pipe;

        #[derive(Debug)]
        struct FixedRouter;

        impl RoutingRouter for FixedRouter {
            fn pick_route(&self, _ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                Ok(Route::new("rule-out"))
            }
        }

        let sink = CapturingSink(Default::default());
        let called = Arc::new(AtomicUsize::new(0));
        let ohm = SimpleOhm::new();
        ohm.add(
            "rule-out",
            Arc::new(SignalingHandler { tag: "rule-out".into(), signal: called.clone() }),
        );

        let mut d = DefaultDispatcher::new();
        d.init(
            &crate::Config::default(),
            Arc::new(ohm),
            Some(Arc::new(FixedRouter)),
            xray_features::policy::Policy::default(),
            None,
        );
        d.access_sink = Some(Arc::new(sink.clone()));

        let (_r, _w) = pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(_w) as Box<dyn xray_buf::io::Writer>,
        );
        let access = AccessContext { inbound_tag: "socks-in".into(), ..Default::default() };
        d.dispatch_link(&access_dest(), link, &SniffingRequest::default(), Some(access), None)
            .expect("dispatch_link ok");

        for _ in 0..100 {
            if called.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(sink.0.lock()[0].detour, "socks-in -> rule-out", "Go isPickRoute=2");
    }

    /// GH #323：入站 tag 为空只记出站 tag（Go `default.go:490-491`）。
    #[tokio::test]
    async fn dispatch_link_empty_inbound_tag_records_outbound_tag_only() {
        use xray_buf::pipe;

        let sink = CapturingSink(Default::default());
        let called = Arc::new(AtomicUsize::new(0));
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(SignalingHandler {
            tag: "direct".into(),
            signal: called.clone(),
        }));

        let mut d = DefaultDispatcher::new();
        d.init(
            &crate::Config::default(),
            Arc::new(ohm),
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        d.access_sink = Some(Arc::new(sink.clone()));

        let (_r, _w) = pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(_w) as Box<dyn xray_buf::io::Writer>,
        );
        d.dispatch_link(
            &access_dest(),
            link,
            &SniffingRequest::default(),
            Some(AccessContext::default()),
            None,
        )
        .expect("dispatch_link ok");

        for _ in 0..100 {
            if called.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(sink.0.lock()[0].detour, "direct");
    }

    /// GH #254：活跃 dispatch link 触顶时**在建 pipe 前**就 fail-fast 回错，
    /// 且许可随 dispatch future 终止归还（active/reserved 回基线）。
    ///
    /// pipe 上限与准入预算都由本测试显式固定：缺省 buffer 按架构变（x86_64
    /// 512KiB / aarch64 4KiB，Go GOARCH 表）且可被 env 覆写，断言不得依赖它。
    #[tokio::test]
    async fn dispatch_link_rejects_over_admission_cap_and_releases_permit() {
        use xray_buf::pipe;
        use xray_features::policy::BufferPolicy;

        const PIPE_LIMIT: i32 = 64 * 1024;

        let ohm = SimpleOhm::new();
        let called = Arc::new(AtomicUsize::new(0));
        ohm.set_default(Arc::new(SignalingHandler {
            tag: "direct".into(),
            signal: called.clone(),
        }));

        let mut d = DefaultDispatcher::new();
        d.init(
            &crate::Config::default(),
            Arc::new(ohm),
            None,
            xray_features::policy::Policy {
                buffer: BufferPolicy { connection: PIPE_LIMIT, ..BufferPolicy::default() },
                ..xray_features::policy::Policy::default()
            },
            None,
        );
        // 1 条上限，字节充足：第二条必须被拒。
        let budget = DispatchLinkBudget::new(1, usize::MAX);
        d.set_link_budget(Arc::clone(&budget));

        let make_link = || {
            let (_r, _w) = pipe::new();
            xray_transport::link::Link::new(
                Box::new(_r) as Box<dyn xray_buf::io::Reader>,
                Box::new(_w) as Box<dyn xray_buf::io::Writer>,
            )
        };
        d.dispatch_link(&access_dest(), make_link(), &SniffingRequest::default(), None, None)
            .expect("first link admitted");
        assert_eq!(budget.active_links(), 1);
        assert_eq!(budget.reserved_bytes(), link_reservation_bytes(PIPE_LIMIT));

        let err = d
            .dispatch_link(&access_dest(), make_link(), &SniffingRequest::default(), None, None)
            .expect_err("second link must be rejected");
        assert!(
            err.to_string().contains("admission rejected"),
            "rejection must be visible to the inbound protocol: {err}"
        );
        assert_eq!(budget.rejected(), 1);
        assert_eq!(budget.active_links(), 1, "被拒的连接不占许可");

        // 停机排空 → 在途 future 中止 → 许可恰好归还一次。
        let _ = d.scope().drain(std::time::Duration::from_secs(5)).await;
        assert_eq!(budget.active_links(), 0);
        assert_eq!(budget.reserved_bytes(), 0);
    }

    /// GH #254：正常终态（出站 future 结束）同样归还许可，容量可复用。
    #[tokio::test]
    async fn dispatch_link_returns_permit_when_dispatch_finishes() {
        use xray_buf::pipe;

        /// 立即结束的出站（模拟拨号失败/连接关闭的终态）。
        #[derive(Debug)]
        struct DoneHandler;

        impl DispatchHandler for DoneHandler {
            fn tag(&self) -> &str {
                "direct"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                Box::pin(async move {
                    let _ = link;
                })
            }
        }

        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(DoneHandler));

        let mut d = DefaultDispatcher::new();
        d.init(
            &crate::Config::default(),
            Arc::new(ohm),
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        let budget = DispatchLinkBudget::new(1, usize::MAX);
        d.set_link_budget(Arc::clone(&budget));

        let make_link = || {
            let (_r, _w) = pipe::new();
            xray_transport::link::Link::new(
                Box::new(_r) as Box<dyn xray_buf::io::Reader>,
                Box::new(_w) as Box<dyn xray_buf::io::Writer>,
            )
        };
        d.dispatch_link(&access_dest(), make_link(), &SniffingRequest::default(), None, None)
            .expect("first link admitted");
        for _ in 0..100 {
            if budget.active_links() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(budget.active_links(), 0, "终态必须恰好归还一次");
        assert_eq!(budget.reserved_bytes(), 0);
        assert_eq!(budget.rejected(), 0, "正常终态不是拒绝");
        d.dispatch_link(&access_dest(), make_link(), &SniffingRequest::default(), None, None)
            .expect("admission reused after release");
    }

    #[tokio::test]
    async fn dispatch_link_without_access_ctx_records_nothing() {
        use xray_buf::pipe;
        let sink = CapturingSink(Default::default());
        let called = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let ohm = SimpleOhm::new();
        ohm.set_default(std::sync::Arc::new(SignalingHandler {
            tag: "direct".into(),
            signal: called.clone(),
        }));

        let mut d = DefaultDispatcher::new();
        d.init(
            &crate::Config::default(),
            std::sync::Arc::new(ohm),
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        d.access_sink = Some(std::sync::Arc::new(sink.clone()));

        let (_r, _w) = pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(_w) as Box<dyn xray_buf::io::Writer>,
        );
        d.dispatch_link(&access_dest(), link, &SniffingRequest::default(), None, None)
            .expect("dispatch_link ok");

        for _ in 0..100 {
            if called.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // Go 语义：ctx 无 AccessMessage → 不 Record
        assert!(sink.0.lock().is_empty());
    }

    /// GH #568：`dispatch_with_access` 必须先按认证用户 level 解析策略再建两对
    /// relay pipe——buffer 上限与 idle 超时都取该 level（不得回落 level 0）；
    /// 同一解析结果同时进 `dispatch_link`（handler 内 `CONN_POLICY` 可见）。
    /// 无 access（level 0）行为保持不变。
    #[tokio::test]
    async fn dispatch_with_access_applies_authenticated_level_to_relay_pipes() {
        use std::{
            sync::{
                Arc, Mutex,
                atomic::{AtomicUsize, Ordering},
            },
            time::Duration,
        };

        use xray_buf::multi::MultiBuffer;
        use xray_features::policy::{
            BufferPolicy, Policy, PolicyManager, SystemStats, TimeoutPolicy,
        };

        #[derive(Debug)]
        struct LevelPolicyManager {
            level0: Policy,
            level_n: Policy,
            n: u32,
        }
        impl PolicyManager for LevelPolicyManager {
            fn policy_for_level(&self, level: u32) -> Policy {
                if level == self.n { self.level_n.clone() } else { self.level0.clone() }
            }

            fn for_system(&self) -> SystemStats {
                SystemStats::default()
            }
        }

        /// 记录 handler 视界里的 per-connection 策略；不读不写 link，保持 pipe 原地。
        #[derive(Debug)]
        struct Probe {
            seen: Arc<Mutex<Option<Policy>>>,
            calls: Arc<AtomicUsize>,
        }
        impl DispatchHandler for Probe {
            fn tag(&self) -> &str {
                "level-probe"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                *self.seen.lock().unwrap() = current_conn_policy();
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    // 持住对端（dn_w 不关）——背压与 idle 只由 pipe 选项决定。
                    let _held = link;
                    std::future::pending::<()>().await
                })
            }
        }

        let manager: Arc<dyn PolicyManager> = Arc::new(LevelPolicyManager {
            level0: Policy {
                buffer: BufferPolicy { connection: 0, write: 0 },
                timeout: TimeoutPolicy {
                    connection_idle: Duration::from_secs(60),
                    ..Default::default()
                },
                ..Default::default()
            },
            level_n: Policy {
                buffer: BufferPolicy { connection: 1024 * 1024, write: 0 },
                timeout: TimeoutPolicy {
                    connection_idle: Duration::from_millis(50),
                    ..Default::default()
                },
                ..Default::default()
            },
            n: 4,
        });

        // (access.level, 期望命中的 level)；None = 无认证上下文 ⇒ level 0。
        for (level, expected) in [(Some(0u32), 0u32), (Some(4), 4), (None, 0)] {
            let seen = Arc::new(Mutex::new(None));
            let calls = Arc::new(AtomicUsize::new(0));
            let ohm = SimpleOhm::new();
            ohm.set_default(Arc::new(Probe { seen: Arc::clone(&seen), calls: Arc::clone(&calls) }));
            let mut d = DefaultDispatcher::new();
            d.ohm = Some(Arc::new(ohm));
            d.set_policy_manager(Arc::clone(&manager));

            let access = level.map(|level| AccessContext { level, ..Default::default() });
            let link = d
                .dispatch_with_access(
                    &access_dest(),
                    &SniffingRequest::default(),
                    None,
                    None,
                    access,
                )
                .expect("dispatch_with_access ok");
            let (mut reader, mut writer) = (link.reader, link.writer);

            // handler 在 CONN_POLICY scope 内跑：观测策略必须等于期望 level 的解析结果。
            for _ in 0..100 {
                if calls.load(Ordering::SeqCst) > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1, "level={level:?}: handler must run");
            let expected_policy = manager.policy_for_level(expected);
            let observed = seen.lock().unwrap().clone().expect("handler must see CONN_POLICY");
            assert_eq!(
                observed.buffer.connection, expected_policy.buffer.connection,
                "level={level:?}: handler 策略缓冲上限"
            );
            assert_eq!(
                observed.timeout.connection_idle, expected_policy.timeout.connection_idle,
                "level={level:?}: handler 策略 idle 超时"
            );

            // pipe buffer：level 0 的 0 字节上限 ⇒ 第二次写阻塞；level 4 的 1MiB ⇒ 放行。
            let mut first = MultiBuffer::new();
            first.merge_bytes(&[0u8; 64]);
            writer.write_multi_buffer(first).await.unwrap();
            let mut second = MultiBuffer::new();
            second.merge_bytes(&[0u8; 64]);
            let wrote =
                tokio::time::timeout(Duration::from_millis(200), writer.write_multi_buffer(second))
                    .await;
            if expected == 0 {
                assert!(wrote.is_err(), "level 0 的 bufferSize=0 必须让第二次写入阻塞");
            } else {
                assert!(
                    matches!(wrote, Ok(Ok(()))),
                    "level {expected}: 1MiB 上限下第二次写入必须放行，got {wrote:?}"
                );
            }

            // pipe idle：level 0 的 60s ⇒ 300ms 内不 EOF；level 4 的 50ms ⇒ 2s 内 EOF。
            let idle_wait =
                if expected == 0 { Duration::from_millis(300) } else { Duration::from_secs(2) };
            let read = tokio::time::timeout(idle_wait, reader.read_multi_buffer()).await;
            if expected == 0 {
                assert!(read.is_err(), "level 0 的 60s idle 不得在 300ms 内 EOF");
            } else {
                let got = read.expect("level 4 的 50ms idle 必须生效");
                assert!(
                    matches!(got, Err(xray_buf::io::Error::Eof)),
                    "idle 超时必须返回 EOF，got {got:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn dispatch_link_records_rejected_when_no_handler() {
        let sink = CapturingSink(Default::default());
        let mut d = DefaultDispatcher::new();
        // 空 ohm：无 router 无 default → 同步 Err + Rejected 记录
        d.init(
            &crate::Config::default(),
            std::sync::Arc::new(SimpleOhm::new()),
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        d.access_sink = Some(std::sync::Arc::new(sink.clone()));

        let link = xray_transport::link::Link::new(
            Box::new(xray_buf::pipe::new().0) as Box<dyn xray_buf::io::Reader>,
            Box::new(xray_buf::pipe::new().1) as Box<dyn xray_buf::io::Writer>,
        );
        let access = AccessContext {
            from: "1.2.3.4:1080".into(),
            email: String::new(),
            inbound_tag: "socks-in".into(),
            level: 0,
            allowed_network: None,
            ..Default::default()
        };
        let res =
            d.dispatch_link(&access_dest(), link, &SniffingRequest::default(), Some(access), None);
        assert!(res.is_err(), "no handler should be a sync error");

        let entries = sink.0.lock().clone();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].status, "rejected");
        assert_eq!(entries[0].reason, "no outbound handler available");
        assert_eq!(entries[0].to, "tcp:127.0.0.1:8080");
    }

    /// GH #106：Router 在册但选路失败、且无 default handler 时，dispatch task
    /// 必须确定性关闭 inbound 两腿（Go default.go:484-488 Close(Writer)+
    /// Interrupt(Reader)）——下行 reader 短超时内 EOF、上行 writer 报错；
    /// pipe 两端 drop 都不传播 close，静默 return 会让两腿各自挂死。
    #[tokio::test]
    async fn dispatch_link_no_handler_closes_both_legs_not_hang() {
        use xray_buf::pipe;

        #[derive(Debug)]
        struct ErrRouter;
        impl RoutingRouter for ErrRouter {
            fn pick_route(&self, _ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                Err(DispatcherError::Other("route pick failed".into()))
            }

            fn pick_route_resolved<'a>(
                &'a self,
                _ctx: &'a dyn RoutingContext,
            ) -> Pin<Box<dyn Future<Output = Result<Route, DispatcherError>> + Send + 'a>>
            {
                Box::pin(async move { Err(DispatcherError::Other("route pick failed".into())) })
            }
        }

        // Router 在册（绕过「无 router 无 default」同步预检查）但出站表空。
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(std::sync::Arc::new(SimpleOhm::new()));
        d.router = Some(std::sync::Arc::new(ErrRouter));

        let (up_r, mut up_w) = xray_buf::pipe::new_with_option(pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        d.dispatch_link(&access_dest(), outbound, &SniffingRequest::default(), None, None)
            .expect("dispatch_link ok");

        // 下行（inbound reader）：短超时内必须收到 EOF/关闭，而非永久 Pending。
        let mut r: Box<dyn xray_buf::io::Reader> = Box::new(dn_r);
        let eof =
            match tokio::time::timeout(std::time::Duration::from_secs(2), r.read_multi_buffer())
                .await
            {
                Err(_) => panic!("inbound reader hung: no EOF after no-handler rejection"),
                Ok(Err(_)) => true, // shutdown → 管道 EOF
                Ok(Ok(mb)) => mb.is_empty(),
            };
        assert!(eof, "downlink must close deterministically");

        // 上行（inbound writer）：Interrupt（pipe 转 errord）后写入必须报错。
        // 若只靠 reader drop，pipe 保持 open，写入会静默缓冲成功（挂死前兆）。
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"ping");
        let write =
            tokio::time::timeout(std::time::Duration::from_secs(2), up_w.write_multi_buffer(mb))
                .await;
        assert!(
            matches!(write, Ok(Err(_))),
            "uplink write must error after Interrupt, got {write:?}"
        );
    }

    // ---- k057p：其余同构拒绝分支的 reader 腿收口（GH #106 同形） ----

    /// k057p：forced tag 在同步预检查后、async 执行前被摘除（Go default.go:449-454
    /// 的 async 分支）时，必须 deterministic 关闭入站两腿——下行 reader 2s 内 EOF、
    /// 上行 writer 报错；只靠 reader drop 时 pipe 保持 open，写入静默缓冲成功。
    #[tokio::test]
    async fn dispatch_link_forced_tag_missing_closes_both_legs_not_hang() {
        let ohm = std::sync::Arc::new(SimpleOhm::new());
        ohm.add(
            "victim",
            std::sync::Arc::new(TaggedEchoHandler::new(
                "victim",
                std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
            )),
        );
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(ohm.clone() as std::sync::Arc<dyn OutboundHandlerManager>);

        let (up_r, mut up_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        // current_thread runtime：spawn 的 future 在首个 await 前不执行，
        // 此刻摘除 tag 必中 async 分支（同步预检查已按在册通过）。
        d.dispatch_link(
            &access_dest(),
            outbound,
            &SniffingRequest::default(),
            None,
            Some("victim"),
        )
        .expect("tag 在册时 dispatch_link 应成功 spawn");
        assert!(ohm.remove("victim"), "victim 必须可摘除");

        let mut r: Box<dyn xray_buf::io::Reader> = Box::new(dn_r);
        let eof =
            match tokio::time::timeout(std::time::Duration::from_secs(2), r.read_multi_buffer())
                .await
            {
                Err(_) => panic!("inbound reader hung: no EOF after forced-tag rejection"),
                Ok(Err(_)) => true, // shutdown → 管道 EOF
                Ok(Ok(mb)) => mb.is_empty(),
            };
        assert!(eof, "downlink must close deterministically");

        // 上行（inbound writer）：Interrupt（pipe 转 errord）后写入必须报错。
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"late");
        let write =
            tokio::time::timeout(std::time::Duration::from_secs(2), up_w.write_multi_buffer(mb))
                .await;
        assert!(
            matches!(write, Ok(Err(_))),
            "uplink write must error after forced-tag rejection, got {write:?}"
        );
    }

    /// k057p：路由命中的 outboundTag 不存在（Go default.go:469-470 DO NOT CHANGE
    /// 不落默认出站）时，必须 deterministic 关闭入站两腿（同 GH #106 形）。
    #[tokio::test]
    async fn dispatch_link_route_tag_missing_closes_both_legs_not_hang() {
        #[derive(Debug)]
        struct GhostTagRouter;
        impl RoutingRouter for GhostTagRouter {
            fn pick_route(&self, _ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                Ok(Route::new("ghost-tag"))
            }
        }

        let mut d = DefaultDispatcher::new();
        d.ohm = Some(std::sync::Arc::new(SimpleOhm::new()));
        d.router = Some(std::sync::Arc::new(GhostTagRouter));

        let (up_r, mut up_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        d.dispatch_link(&access_dest(), outbound, &SniffingRequest::default(), None, None)
            .expect("dispatch_link ok");

        let mut r: Box<dyn xray_buf::io::Reader> = Box::new(dn_r);
        let eof =
            match tokio::time::timeout(std::time::Duration::from_secs(2), r.read_multi_buffer())
                .await
            {
                Err(_) => panic!("inbound reader hung: no EOF after route-tag rejection"),
                Ok(Err(_)) => true, // shutdown → 管道 EOF
                Ok(Ok(mb)) => mb.is_empty(),
            };
        assert!(eof, "downlink must close deterministically");

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"late");
        let write =
            tokio::time::timeout(std::time::Duration::from_secs(2), up_w.write_multi_buffer(mb))
                .await;
        assert!(
            matches!(write, Ok(Err(_))),
            "uplink write must error after route-tag rejection, got {write:?}"
        );
    }

    /// k057p：UDP/443 Reject 收口必须两腿都关（writer.shutdown + reader.interrupt；
    /// pipe 两端 drop 都不传播 close）。5d8b2023 起收口延后到排水不活动窗到期。
    #[tokio::test(start_paused = true)]
    async fn udp443_reject_closes_both_legs_after_drain_window() {
        use xray_buf::io::Reader;
        let (d, called) = udp443_dispatcher(Some(Udp443Policy::Reject));

        let inbound = d
            .dispatch(&udp_dest_port_443(), &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");
        let mut r = inbound.reader;
        let mut w = inbound.writer;

        // 窗内不关闭。
        let early = tokio::time::timeout(std::time::Duration::from_secs(1), r.read_multi_buffer());
        assert!(early.await.is_err(), "downlink must stay open while draining");

        // 越过最大不活动窗（89s）→ 两腿确定性收口。
        tokio::time::advance(std::time::Duration::from_secs(90)).await;
        let eof =
            match tokio::time::timeout(std::time::Duration::from_secs(1), r.read_multi_buffer())
                .await
            {
                Err(_) => panic!("inbound reader hung: no EOF after UDP/443 drain window"),
                Ok(Err(_)) => true, // shutdown → 管道 EOF
                Ok(Ok(mb)) => mb.is_empty(),
            };
        assert!(eof, "downlink must close deterministically");

        // 上行主判据（k057p）：窗口到期 reader.interrupt 后写入必须报错。
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"late-quic");
        let write =
            tokio::time::timeout(std::time::Duration::from_secs(1), w.write_multi_buffer(mb)).await;
        assert!(
            matches!(write, Ok(Err(_))),
            "uplink write must error after UDP/443 drain window, got {write:?}"
        );
        assert_eq!(
            called.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "reject must not reach handler"
        );
    }

    /// Go proxy.DropUDP（5d8b2023 outbound.go:186-190）：DialBridge 在 VLESS
    /// XRV 拒绝 UDP/443 时先排水入向数据至不活动窗到期，再关下行/中断 reader。
    #[tokio::test(start_paused = true)]
    async fn dial_bridge_xtls_udp443_reject_drains_until_window_then_closes() {
        use xray_buf::multi::MultiBuffer;
        let dial: DialFn =
            Arc::new(|_dest| Box::pin(async { Err(XTLS_REJECTED_UDP443.to_string()) }));
        let bridge = DialBridge::new("vless-xrv", dial);
        let (up_r, mut up_w) = xray_buf::pipe::new();
        let (mut dn_r, dn_w) = xray_buf::pipe::new();
        let dest = udp_dest_port_443();
        let task = tokio::spawn(async move {
            let link = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));
            bridge.dispatch(&dest, link).await;
        });

        let early =
            tokio::time::timeout(std::time::Duration::from_secs(1), dn_r.read_multi_buffer()).await;
        assert!(early.is_err(), "XTLS reject must drain before closing: {early:?}");
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"quic-xrv");
        up_w.write_multi_buffer(mb).await.expect("uplink drained while rejecting");
        tokio::task::yield_now().await;

        // 越过最大不活动窗（89s）：下行关闭、dispatch 结束、上行写报错。
        tokio::time::advance(std::time::Duration::from_secs(90)).await;
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(1), dn_r.read_multi_buffer())
                .await
                .expect("drain window expiry must close downlink");
        assert!(read.is_err(), "downlink must close after window: {read:?}");
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("dispatch must finish after window")
            .expect("join ok");
        let mut late = MultiBuffer::new();
        late.merge_bytes(b"late");
        assert!(
            up_w.write_multi_buffer(late).await.is_err(),
            "uplink must error after drain window"
        );
    }

    /// 连接结束（上行读端 EOF）时 DropUDP 立即收口并关闭两腿。
    #[tokio::test]
    async fn dial_bridge_xtls_udp443_reject_ends_on_reader_eof() {
        use xray_buf::{io::Writer, multi::MultiBuffer};
        let dial: DialFn =
            Arc::new(|_dest| Box::pin(async { Err(XTLS_REJECTED_UDP443.to_string()) }));
        let bridge = DialBridge::new("vless-xrv", dial);
        let (up_r, mut up_w) = xray_buf::pipe::new();
        let (mut dn_r, dn_w) = xray_buf::pipe::new();
        let dest = udp_dest_port_443();
        let task = tokio::spawn(async move {
            let link = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));
            bridge.dispatch(&dest, link).await;
        });

        let early =
            tokio::time::timeout(std::time::Duration::from_millis(100), dn_r.read_multi_buffer())
                .await;
        assert!(early.is_err(), "XTLS reject must drain before closing: {early:?}");
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"quic-xrv");
        up_w.write_multi_buffer(mb).await.expect("uplink drained while rejecting");

        // 对端关闭上行（EOF）：排水立即收口，两腿关闭。
        up_w.shutdown();
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(1), dn_r.read_multi_buffer())
                .await
                .expect("reader EOF must end drain");
        assert!(read.is_err(), "downlink must close on reader EOF: {read:?}");
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("dispatch must finish on reader EOF")
            .expect("join ok");
        let mut late = MultiBuffer::new();
        late.merge_bytes(b"late");
        assert!(
            up_w.write_multi_buffer(late).await.is_err(),
            "uplink must error after drain close"
        );
    }

    // ---- routeOnly / tag 断链（批 3，Go default.go:311-315/469-470）----

    /// 构造最小 TLS ClientHello（含 SNI；sniffer.rs 测试同款构造）。
    fn build_minimal_client_hello(domain: &[u8]) -> Vec<u8> {
        let mut hello = Vec::new();
        hello.push(0x01); // ClientHello

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0x00); // session_id_len = 0
        body.extend_from_slice(&[0x00, 0x02]); // cipher_suites_len = 2
        body.extend_from_slice(&[0x00, 0x2f]); // TLS_RSA_WITH_AES_128_CBC_SHA
        body.push(0x01); // compression_methods_len = 1
        body.push(0x00); // null compression

        let mut extensions = Vec::new();
        let mut sni_data = Vec::new();
        let sni_entry_len = 1 + 2 + domain.len();
        sni_data.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        sni_data.push(0x00); // host_name type
        sni_data.extend_from_slice(&(domain.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(domain);

        extensions.extend_from_slice(&[0x00, 0x00]); // extension type SNI
        extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_data);

        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let body_len = body.len() as u32;
        hello.extend_from_slice(&body_len.to_be_bytes()[1..]);
        hello.extend_from_slice(&body);
        hello
    }

    /// 记录 dispatch 收到的完整 dest 后关闭下行。
    #[derive(Debug)]
    struct RecordingHandler {
        tag: &'static str,
        seen_dest: Arc<parking_lot::Mutex<Option<xray_common::net::destination::Destination>>>,
    }
    impl DispatchHandler for RecordingHandler {
        fn tag(&self) -> &str {
            self.tag
        }

        fn dispatch(
            &self,
            dest: &xray_common::net::destination::Destination,
            link: xray_transport::link::Link,
        ) -> PinFuture<()> {
            let seen = Arc::clone(&self.seen_dest);
            let dest = dest.clone();
            Box::pin(async move {
                *seen.lock() = Some(dest);
                link.writer.shutdown();
            })
        }
    }

    /// 记录路由上下文目标域名；域名命中 routed-tag，否则 ip-tag。
    #[derive(Debug)]
    struct DomainRouter {
        seen_domain: Arc<parking_lot::Mutex<Option<String>>>,
    }
    impl RoutingRouter for DomainRouter {
        fn pick_route(&self, ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
            // 模拟 RouterAdapter::bridge_context（Go GetTarget）：RouteTarget 有效时优先。
            let domain = ctx
                .get_route_target()
                .and_then(|rt| rt.address().as_domain().map(str::to_string))
                .unwrap_or_else(|| ctx.get_target_domain().to_string());
            *self.seen_domain.lock() = Some(domain.clone());
            if domain == "sniffed.example.com" {
                Ok(Route::new("routed-tag"))
            } else {
                Ok(Route::new("ip-tag"))
            }
        }

        fn pick_route_resolved<'a>(
            &'a self,
            ctx: &'a dyn RoutingContext,
        ) -> Pin<Box<dyn Future<Output = Result<Route, DispatcherError>> + Send + 'a>> {
            Box::pin(async move { self.pick_route(ctx) })
        }
    }

    /// routeOnly：路由用嗅探域名（命中域名规则），拨号保持原 dest（IP 不改写）。
    /// 对应 Go default.go:311-315。
    #[tokio::test]
    async fn dispatch_link_route_only_routes_by_sniffed_domain_dials_original_dest() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let ohm = SimpleOhm::new();
        let routed_dest = Arc::new(parking_lot::Mutex::new(None));
        let ip_dest = Arc::new(parking_lot::Mutex::new(None));
        ohm.add(
            "routed-tag",
            Arc::new(RecordingHandler { tag: "routed-tag", seen_dest: Arc::clone(&routed_dest) }),
        );
        ohm.add(
            "ip-tag",
            Arc::new(RecordingHandler { tag: "ip-tag", seen_dest: Arc::clone(&ip_dest) }),
        );
        let seen_domain = Arc::new(parking_lot::Mutex::new(None));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.router = Some(Arc::new(DomainRouter { seen_domain: Arc::clone(&seen_domain) }));

        let sniff = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["tls".to_string()],
            route_only: true,
            ..Default::default()
        };

        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(443),
            Network::TCP,
        );
        let mut payload = vec![0x16, 0x03, 0x01];
        let hello = build_minimal_client_hello(b"sniffed.example.com");
        payload.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        payload.extend_from_slice(&hello);

        let (up_r, mut up_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        d.dispatch_link(&dest, outbound, &sniff, None, None).expect("dispatch_link ok");

        // 发 ClientHello（嗅探读首包）
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        up_w.write_multi_buffer(mb).await.unwrap();

        for _ in 0..200 {
            if routed_dest.lock().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        assert_eq!(
            seen_domain.lock().as_deref(),
            Some("sniffed.example.com"),
            "routing must use sniffed domain under route_only"
        );
        let seen = routed_dest.lock().clone().expect("routed handler dispatched");
        assert_eq!(
            seen.address().ip(),
            Some(std::net::IpAddr::from([1, 2, 3, 4])),
            "dial dest must stay original under route_only"
        );
        assert!(ip_dest.lock().is_none(), "ip-tag must not be picked");
        let _ = dn_r;
        up_w.shutdown();
    }

    /// GH #326 e2e：ProtocolMatcher 规则在 destOverride 未含该协议时照样命中，
    /// 且 destination 不被改写（协议路由与改写解耦）。
    #[tokio::test]
    async fn dispatch_link_protocol_rule_matches_without_destination_rewrite() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        /// 记录路由上下文协议，按 protocol 选 tag。
        #[derive(Debug)]
        struct ProtocolRouter(Arc<parking_lot::Mutex<Option<String>>>);
        impl RoutingRouter for ProtocolRouter {
            fn pick_route(&self, ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                let protocol = ctx.get_protocol().to_string();
                *self.0.lock() = Some(protocol.clone());
                Ok(Route::new(if protocol == "tls" { "tls-tag" } else { "ip-tag" }))
            }

            fn pick_route_resolved<'a>(
                &'a self,
                ctx: &'a dyn RoutingContext,
            ) -> Pin<Box<dyn Future<Output = Result<Route, DispatcherError>> + Send + 'a>>
            {
                Box::pin(async move { self.pick_route(ctx) })
            }
        }

        let ohm = SimpleOhm::new();
        let tls_dest = Arc::new(parking_lot::Mutex::new(None));
        let ip_dest = Arc::new(parking_lot::Mutex::new(None));
        ohm.add(
            "tls-tag",
            Arc::new(RecordingHandler { tag: "tls-tag", seen_dest: Arc::clone(&tls_dest) }),
        );
        ohm.add(
            "ip-tag",
            Arc::new(RecordingHandler { tag: "ip-tag", seen_dest: Arc::clone(&ip_dest) }),
        );
        let seen_protocol = Arc::new(parking_lot::Mutex::new(None));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.router = Some(Arc::new(ProtocolRouter(Arc::clone(&seen_protocol))));

        let sniff = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(443),
            Network::TCP,
        );
        let mut payload = vec![0x16, 0x03, 0x01];
        let hello = build_minimal_client_hello(b"sniffed.example.com");
        payload.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        payload.extend_from_slice(&hello);

        let (up_r, mut up_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        d.dispatch_link(&dest, outbound, &sniff, None, None).expect("dispatch_link ok");

        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        up_w.write_multi_buffer(mb).await.unwrap();

        for _ in 0..200 {
            if tls_dest.lock().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        assert_eq!(seen_protocol.lock().as_deref(), Some("tls"), "routing context must carry tls");
        let seen = tls_dest.lock().clone().expect("protocol rule must pick tls-tag");
        assert_eq!(
            seen.address().ip(),
            Some(std::net::IpAddr::from([1, 2, 3, 4])),
            "destination must stay original without destOverride"
        );
        assert!(ip_dest.lock().is_none(), "ip-tag must not be picked");
        let _ = dn_r;
        up_w.shutdown();
    }

    /// bvot：AccessContext 的 source/local/vless_route/skip_dns_resolve 进入路由上下文
    /// （Go routing.Context GetSourceIPs/GetLocalIPs/GetVlessRoute/GetSkipDNSResolve）。
    #[tokio::test]
    async fn dispatch_link_backfills_access_local_vless_and_skip() {
        use xray_common::net::{address::Address, port::Port as CtxPort};

        #[derive(Debug, Default, Clone)]
        struct Snapshot {
            source_ips: Vec<std::net::IpAddr>,
            source_port: u16,
            local_ips: Vec<std::net::IpAddr>,
            local_port: u16,
            vless_route: String,
            skip: bool,
        }

        #[derive(Debug)]
        struct CaptureRouter(Arc<parking_lot::Mutex<Option<Snapshot>>>);
        impl RoutingRouter for CaptureRouter {
            fn pick_route(&self, ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                *self.0.lock() = Some(Snapshot {
                    source_ips: ctx.get_source_ips().to_vec(),
                    source_port: ctx.get_source_port().value(),
                    local_ips: ctx.get_local_ips().to_vec(),
                    local_port: ctx.get_local_port().value(),
                    vless_route: ctx.get_vless_route().to_string(),
                    skip: ctx.get_skip_dns_resolve(),
                });
                Ok(Route::new("out-tag"))
            }

            fn pick_route_resolved<'a>(
                &'a self,
                ctx: &'a dyn RoutingContext,
            ) -> Pin<Box<dyn Future<Output = Result<Route, DispatcherError>> + Send + 'a>>
            {
                Box::pin(async move { self.pick_route(ctx) })
            }
        }

        let ohm = SimpleOhm::new();
        let seen = Arc::new(parking_lot::Mutex::new(None));
        ohm.add(
            "out-tag",
            Arc::new(RecordingHandler { tag: "out-tag", seen_dest: Arc::clone(&seen) }),
        );
        let captured = Arc::new(parking_lot::Mutex::new(None));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.router = Some(Arc::new(CaptureRouter(Arc::clone(&captured))));

        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([8, 8, 8, 8]),
            CtxPort::new(53),
            Network::UDP,
        );
        let access = AccessContext {
            from: "198.51.100.9:5555".into(),
            local: "[2001:db8::1]:443".into(),
            vless_route: 0x1234,
            skip_dns_resolve: true,
            ..Default::default()
        };
        let (up_r, up_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));
        d.dispatch_link(&dest, outbound, &SniffingRequest::default(), Some(access), None)
            .expect("dispatch_link ok");

        for _ in 0..200 {
            if captured.lock().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let s = captured.lock().clone().expect("router must receive context");
        assert_eq!(s.source_ips, vec![std::net::IpAddr::from([198, 51, 100, 9])]);
        assert_eq!(s.source_port, 5555);
        assert_eq!(s.local_ips, vec!["2001:db8::1".parse::<std::net::IpAddr>().unwrap()]);
        assert_eq!(s.local_port, 443);
        assert_eq!(s.vless_route, "4660");
        assert!(s.skip, "skip_dns_resolve must reach routing context");
        let _ = (dn_r, up_w);
    }

    /// GH #326/#336：入站已预置属性（PlainHTTP 等，Go ShouldSniffAttr）时，
    /// HTTP 嗅探的合成属性不得覆盖入站属性；协议仍正常回填路由上下文。
    #[tokio::test]
    async fn inbound_attributes_suppress_http_sniff_attributes() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        type CapturedAttrs = Arc<parking_lot::Mutex<Option<(String, HashMap<String, String>)>>>;
        #[derive(Debug)]
        struct AttrRouter(CapturedAttrs);
        impl RoutingRouter for AttrRouter {
            fn pick_route(&self, ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                *self.0.lock() =
                    Some((ctx.get_protocol().to_string(), ctx.get_attributes().clone()));
                Ok(Route::new("out-tag"))
            }
        }

        let ohm = SimpleOhm::new();
        let seen = Arc::new(parking_lot::Mutex::new(None));
        ohm.add(
            "out-tag",
            Arc::new(RecordingHandler { tag: "out-tag", seen_dest: Arc::clone(&seen) }),
        );
        let captured = Arc::new(parking_lot::Mutex::new(None));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.router = Some(Arc::new(AttrRouter(Arc::clone(&captured))));
        d.access_sink = None;

        // override 列表为空：不改写 destination，仅验证属性抑制与协议回填。
        let sniff = SniffingRequest { enabled: true, ..Default::default() };
        let dest =
            Destination::new(Address::from_ipv4_bytes([1, 2, 3, 4]), Port::new(80), Network::TCP);
        let (up_r, mut up_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        let mut preset = HashMap::new();
        preset.insert(":method".to_string(), "CONNECT".to_string());
        preset.insert("x-inbound".to_string(), "preset".to_string());
        let access = AccessContext { attributes: preset.clone(), ..Default::default() };
        d.dispatch_link(&dest, outbound, &sniff, Some(access), None).expect("dispatch_link ok");

        let mut mb = MultiBuffer::new();
        mb.merge_bytes(
            b"GET /api HTTP/1.1\r\nHost: sniffed.example.com\r\nX-Custom: marker\r\n\r\n",
        );
        up_w.write_multi_buffer(mb).await.unwrap();

        for _ in 0..200 {
            if captured.lock().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let (protocol, attrs) = captured.lock().clone().expect("router must run");
        assert_eq!(protocol, "http1", "protocol still exposed while attributes suppressed");
        assert_eq!(attrs, preset, "inbound attributes win (Go ShouldSniffAttr)");
        let _ = dn_r;
        up_w.shutdown();
    }

    /// GH #117：DispatchTagged 内部固定 SkipDNSResolve=true（不依赖可选 access
    /// 日志上下文）；forced tag 旁路 router，域名目标绝不触发路由 DNS 解析。
    #[tokio::test]
    async fn dispatch_tagged_forces_skip_dns_resolve_without_access_sink() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Debug)]
        struct SkipProbe {
            seen: Arc<parking_lot::Mutex<Option<(Destination, bool)>>>,
        }
        impl DispatchHandler for SkipProbe {
            fn tag(&self) -> &str {
                "forced-out"
            }

            fn dispatch(
                &self,
                dest: &Destination,
                _link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                let seen = Arc::clone(&self.seen);
                let dest = dest.clone();
                Box::pin(async move {
                    *seen.lock() = Some((dest, current_skip_dns_resolve()));
                })
            }
        }

        #[derive(Debug)]
        struct SpyRouter(Arc<AtomicUsize>);
        impl RoutingRouter for SpyRouter {
            fn pick_route(&self, _ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Route::new("should-not-run"))
            }
        }

        let seen = Arc::new(parking_lot::Mutex::new(None));
        let router_calls = Arc::new(AtomicUsize::new(0));
        let ohm = SimpleOhm::new();
        ohm.add("forced-out", Arc::new(SkipProbe { seen: Arc::clone(&seen) }));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.router = Some(Arc::new(SpyRouter(Arc::clone(&router_calls))));
        d.access_sink = None;

        let dest = Destination::new(
            Address::new_domain("dial-tagged.invalid".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let _inbound = d.dispatch_tagged(&dest, "forced-out").expect("dispatch_tagged ok");
        for _ in 0..200 {
            if seen.lock().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let (seen_dest, skip) = seen.lock().clone().expect("forced handler must run");
        assert!(skip, "DispatchTagged must set SkipDNSResolve=true");
        assert_eq!(seen_dest, dest, "forced tag keeps original domain destination");
        assert_eq!(router_calls.load(Ordering::SeqCst), 0, "forced tag bypasses router/DNS");
    }

    /// GH #336：端到端——带自定义头的 HTTP 请求经 dispatch_link 嗅探后，真实路由
    /// 上下文携带 `:method`/`:path`/头属性（Go `content.Attributes` → `GetAttributes`）。
    #[tokio::test]
    async fn dispatch_link_carries_http_sniff_attributes_to_router() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        #[derive(Debug)]
        struct AttrRouter(
            Arc<parking_lot::Mutex<Option<std::collections::HashMap<String, String>>>>,
        );
        impl RoutingRouter for AttrRouter {
            fn pick_route(&self, ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                *self.0.lock() = Some(ctx.get_attributes().clone());
                Ok(Route::new("out-tag"))
            }
        }

        let ohm = SimpleOhm::new();
        let seen = Arc::new(parking_lot::Mutex::new(None));
        ohm.add(
            "out-tag",
            Arc::new(RecordingHandler { tag: "out-tag", seen_dest: Arc::clone(&seen) }),
        );
        let captured = Arc::new(parking_lot::Mutex::new(None));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.router = Some(Arc::new(AttrRouter(Arc::clone(&captured))));

        let sniff = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(80),
            Network::TCP,
        );
        let (up_r, mut up_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        d.dispatch_link(&dest, outbound, &sniff, None, None).expect("dispatch_link ok");

        let mut mb = MultiBuffer::new();
        mb.merge_bytes(
            b"GET /api/v1 HTTP/1.1\r\nHost: attr.example.com\r\nX-Custom: marker\r\n\r\n",
        );
        up_w.write_multi_buffer(mb).await.unwrap();

        for _ in 0..200 {
            if captured.lock().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let attrs = captured.lock().clone().expect("router must receive attributes");
        assert_eq!(attrs.get(":method").map(String::as_str), Some("GET"));
        assert_eq!(attrs.get(":path").map(String::as_str), Some("/api/v1"));
        assert_eq!(attrs.get("host").map(String::as_str), Some("attr.example.com"));
        assert_eq!(attrs.get("x-custom").map(String::as_str), Some("marker"));
        let _ = dn_r;
        up_w.shutdown();
    }

    /// m9si（Go default.go:384-388）：metadataOnly=true 仅元数据嗅探——不读 payload，
    /// TLS ClientHello 不触发改写，target 保持原 IP 且 metadata 通道为空。
    #[tokio::test]
    async fn sniff_metadata_only_true_skips_payload_and_keeps_target() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let mut payload = vec![0x16, 0x03, 0x01];
        let hello = build_minimal_client_hello(b"sniffed.example.com");
        payload.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        payload.extend_from_slice(&hello);

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            metadata_only: true,
            override_destination_for_protocol: vec!["tls".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(443),
            Network::TCP,
        );

        let (final_dest, proto, route_target, _) =
            sniff_compat(&mut cr, &dest, &req, None).await.expect("sniff ok");

        assert_eq!(
            final_dest.address().ip(),
            Some(std::net::IpAddr::from([1, 2, 3, 4])),
            "metadataOnly must not rewrite target from TLS payload"
        );
        assert!(proto.is_none(), "no metadata domain without fakedns");
        assert!(route_target.is_none());
        assert!(cr.cached_bytes().is_empty(), "payload must not be read under metadataOnly");
    }

    /// 对照（Go default.go:390-424）：metadataOnly=false 行为不变——TLS payload
    /// 嗅探命中 SNI 并按 destOverride 改写 target。
    #[tokio::test]
    async fn sniff_metadata_only_false_still_rewrites_target() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let mut payload = vec![0x16, 0x03, 0x01];
        let hello = build_minimal_client_hello(b"sniffed.example.com");
        payload.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        payload.extend_from_slice(&hello);

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["tls".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(443),
            Network::TCP,
        );

        let (final_dest, proto, route_target, _) =
            sniff_compat(&mut cr, &dest, &req, None).await.expect("sniff ok");

        assert_eq!(
            final_dest.address().as_domain(),
            Some("sniffed.example.com"),
            "content sniff must still rewrite target when metadataOnly=false"
        );
        assert_eq!(proto.as_deref(), Some("tls"));
        assert!(route_target.is_none());
    }

    /// m9si（Go default.go:384-388 + DispatchLink shouldOverride）：metadataOnly=true
    /// 时 fakedns 反查命中（元数据）仍参与改写——元数据可用，内容嗅探跳过。
    #[tokio::test]
    async fn sniff_metadata_only_true_fakedns_hit_applies_metadata() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let mut payload = vec![0x16, 0x03, 0x01];
        let hello = build_minimal_client_hello(b"other.example.com");
        payload.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        payload.extend_from_slice(&hello);

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            metadata_only: true,
            override_destination_for_protocol: vec!["fakedns".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([198, 51, 100, 7]),
            Port::new(443),
            Network::TCP,
        );

        let (final_dest, proto, route_target, _) =
            sniff_compat(&mut cr, &dest, &req, Some(&FixedFakeDns)).await.expect("sniff ok");

        assert_eq!(
            final_dest.address().as_domain(),
            Some("sniffed.example.com"),
            "fakedns metadata hit must still rewrite under metadataOnly"
        );
        assert_eq!(proto.as_deref(), Some("fakedns"));
        assert!(route_target.is_none());
        assert!(
            cr.cached_bytes().is_empty(),
            "payload must not be read under metadataOnly even with fakedns hit"
        );
    }

    /// GH #326（Go default.go:296-299 / 351-354）：嗅探成功即回填 protocol，
    /// destOverride 未列该协议时链路照样拿到协议，destination 不被改写。
    #[tokio::test]
    async fn sniff_protocol_kept_when_override_list_misses() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let mut payload = vec![0x16, 0x03, 0x01];
        let hello = build_minimal_client_hello(b"sniffed.example.com");
        payload.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        payload.extend_from_slice(&hello);

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(443),
            Network::TCP,
        );

        let (final_dest, proto, route_target, _) =
            sniff_compat(&mut cr, &dest, &req, None).await.expect("sniff ok");

        assert_eq!(proto.as_deref(), Some("tls"), "sniffed protocol must survive override miss");
        assert_eq!(
            final_dest.address().ip(),
            Some(std::net::IpAddr::from([1, 2, 3, 4])),
            "destination must stay unchanged when override list misses"
        );
        assert!(route_target.is_none());
    }

    /// GH #326：exclude_for_domain 命中只否决改写，不否决协议回填。
    #[tokio::test]
    async fn sniff_protocol_kept_when_domain_excluded_from_override() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"GET / HTTP/1.1\r\nHost: sniffed.example.com\r\n\r\n");
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["http".to_string()],
            exclude_for_domain: Some(Arc::new(|d: &str| d == "sniffed.example.com")),
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(80),
            Network::TCP,
        );

        let (final_dest, proto, _, _) =
            sniff_compat(&mut cr, &dest, &req, None).await.expect("sniff ok");

        assert_eq!(proto.as_deref(), Some("http1"), "protocol must survive domain exclusion");
        assert_eq!(
            final_dest.address().ip(),
            Some(std::net::IpAddr::from([1, 2, 3, 4])),
            "excluded domain must not rewrite destination"
        );
    }

    /// GH #326：metadataOnly + fakedns 命中、destOverride 未含 fakedns →
    /// 协议仍是 fakedns，target 保持原 IP。
    #[tokio::test]
    async fn sniff_metadata_protocol_kept_when_override_disabled() {
        use xray_common::net::address::Address;

        let (r, _w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            metadata_only: true,
            override_destination_for_protocol: vec!["tls".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([198, 51, 100, 7]),
            Port::new(443),
            Network::TCP,
        );

        let (final_dest, proto, route_target, _) =
            sniff_compat(&mut cr, &dest, &req, Some(&FixedFakeDns)).await.expect("sniff ok");

        assert_eq!(
            proto.as_deref(),
            Some("fakedns"),
            "metadata protocol must survive override miss"
        );
        assert_eq!(
            final_dest.address().ip(),
            Some(std::net::IpAddr::from([198, 51, 100, 7])),
            "destination must stay unchanged when override is disabled for fakedns"
        );
        assert!(route_target.is_none());
    }

    /// GH #326：内容嗅探失败但 fakedns 元数据命中 → 协议仍是 fakedns（Go
    /// `contentErr != nil && metadataErr == nil` 返回 metaresult）。
    #[tokio::test]
    async fn sniff_metadata_protocol_kept_when_content_sniff_fails() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"zzz"); // 全部内容嗅探器均不识别
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["tls".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([198, 51, 100, 7]),
            Port::new(443),
            Network::TCP,
        );

        let (final_dest, proto, _, _) =
            sniff_compat(&mut cr, &dest, &req, Some(&FixedFakeDns)).await.expect("sniff ok");

        assert_eq!(
            proto.as_deref(),
            Some("fakedns"),
            "metadata protocol must survive content miss"
        );
        assert_eq!(
            final_dest.address().ip(),
            Some(std::net::IpAddr::from([198, 51, 100, 7])),
            "content miss must keep original destination"
        );
    }

    /// GH #326（Go CompositeResult.Protocol）：元数据 + 内容双命中时
    /// content.Protocol 取内容侧协议，领域取 metadata 侧（改写到 fakedns 域名）。
    #[tokio::test]
    async fn sniff_composite_protocol_is_content_side() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let mut payload = vec![0x16, 0x03, 0x01];
        let hello = build_minimal_client_hello(b"content.example.com");
        payload.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        payload.extend_from_slice(&hello);

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["fakedns".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([198, 51, 100, 7]),
            Port::new(443),
            Network::TCP,
        );

        let (final_dest, proto, _, _) =
            sniff_compat(&mut cr, &dest, &req, Some(&FixedFakeDns)).await.expect("sniff ok");

        assert_eq!(proto.as_deref(), Some("tls"), "composite protocol must come from content side");
        assert_eq!(
            final_dest.address().as_domain(),
            Some("sniffed.example.com"),
            "composite domain must come from fakedns metadata side"
        );
    }

    /// GH #326：SniffOutcome 结构化结果——内容 / FakeDNS 元数据 / 合成三种来源的
    /// protocol/domain/attributes/metadata_source 与 destination 改写独立。
    #[tokio::test]
    async fn sniff_outcome_carries_protocol_domain_attributes_and_metadata_source() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let mut payload = vec![0x16, 0x03, 0x01];
        let hello = build_minimal_client_hello(b"outcome.example.com");
        payload.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        payload.extend_from_slice(&hello);

        // 1) 内容嗅探 + override 未命中 → protocol/domain 仍进 outcome，dest 不变。
        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();
        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        let dest =
            Destination::new(Address::from_ipv4_bytes([1, 2, 3, 4]), Port::new(443), Network::TCP);
        let (final_dest, route_target, outcome) =
            sniff_connection(&mut cr, &dest, &req, None, None).await.expect("sniff ok");
        assert_eq!(outcome.protocol.as_deref(), Some("tls"));
        assert_eq!(outcome.domain, "outcome.example.com");
        assert!(outcome.attributes.is_empty());
        assert_eq!(outcome.metadata_source, SniffMetadataSource::Content);
        assert_eq!(final_dest.address().ip(), Some(IpAddr::from([1, 2, 3, 4])));
        assert!(route_target.is_none());

        // 2) metadataOnly + FakeDNS override 关闭 → source=FakeDns，协议/域名仍可见。
        let (r, _w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            metadata_only: true,
            override_destination_for_protocol: vec!["tls".to_string()],
            ..Default::default()
        };
        let dest = Destination::new(
            Address::from_ipv4_bytes([198, 51, 100, 7]),
            Port::new(443),
            Network::TCP,
        );
        let (final_dest, _, outcome) =
            sniff_connection(&mut cr, &dest, &req, Some(&FixedFakeDns), None)
                .await
                .expect("sniff ok");
        assert_eq!(outcome.protocol.as_deref(), Some("fakedns"));
        assert_eq!(outcome.domain, "sniffed.example.com");
        assert_eq!(outcome.metadata_source, SniffMetadataSource::FakeDns);
        assert_eq!(final_dest.address().ip(), Some(IpAddr::from([198, 51, 100, 7])));

        // 3) 元数据 + 内容双命中 → 合成来源，协议取内容侧、域名取元数据侧。
        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();
        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["fakedns".to_string()],
            ..Default::default()
        };
        let (final_dest, _, outcome) =
            sniff_connection(&mut cr, &dest, &req, Some(&FixedFakeDns), None)
                .await
                .expect("sniff ok");
        assert_eq!(outcome.protocol.as_deref(), Some("tls"));
        assert_eq!(outcome.domain, "sniffed.example.com");
        assert_eq!(outcome.metadata_source, SniffMetadataSource::FakeDnsAndContent);
        assert_eq!(final_dest.address().as_domain(), Some("sniffed.example.com"));
    }

    /// ny1g（Go default.go:390-424）：HTTP 请求行与 Host 分属两个 TCP 段 →
    /// 首轮 ErrNoClue 计入 totalAttempt 并重读，第二轮完成嗅探改写
    /// （旧实现首轮即放弃按原 IP 路由）。
    #[tokio::test]
    async fn sniff_http_host_in_second_segment_retries() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut first = MultiBuffer::new();
        first.merge_bytes(b"GET /path HTTP/1.1\r\n");
        w.write_multi_buffer(first).await.unwrap();
        let mut second = MultiBuffer::new();
        second.merge_bytes(b"Host: late.example.com\r\n\r\n");
        w.write_multi_buffer(second).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(80),
            Network::TCP,
        );

        let (final_dest, proto, route_target, _) =
            sniff_compat(&mut cr, &dest, &req, None).await.expect("sniff ok");

        assert_eq!(
            final_dest.address().as_domain(),
            Some("late.example.com"),
            "second-segment Host must be picked up after ErrNoClue retry",
        );
        assert_eq!(proto.as_deref(), Some("http1"));
        assert!(route_target.is_none());
    }

    /// 2ppq（Go default.go:302 `net.ParseAddress`）：HTTP Host 是 IP 字面量时
    /// 嗅探改写仍保留 IP——域名化会让 ip/geoip 规则失效，并把字面量当主机名解析。
    #[tokio::test]
    async fn sniff_http_host_ip_literal_keeps_ip_target() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:18080\r\n\r\n");
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(18080),
            Network::TCP,
        );

        let (final_dest, proto, _, _) =
            sniff_compat(&mut cr, &dest, &req, None).await.expect("sniff ok");

        assert_eq!(
            final_dest.address().ip(),
            Some(std::net::IpAddr::from([127, 0, 0, 1])),
            "IP literal Host must stay an IP target",
        );
        assert_eq!(final_dest.port().value(), 18080);
        assert_eq!(proto.as_deref(), Some("http1"));
    }

    /// GH #336（Go http/sniff.go:88-109）：HTTP 嗅探必须把请求头（头名小写）与
    /// `:method`/`:path` 写入路由属性——否则 AttributeMatcher 规则永不命中，
    /// 流量静默落到默认出站。
    #[tokio::test]
    async fn sniff_http_attributes_reach_routing_context() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(
            b"GET /api/v1?q=1 HTTP/1.1\r\nHost: attr.example.com\r\nUser-Agent: Probe/1.0\r\nX-Custom: marker\r\n\r\n",
        );
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["http".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(80),
            Network::TCP,
        );

        let (final_dest, _, outcome) =
            sniff_connection(&mut cr, &dest, &req, None, None).await.expect("sniff ok");
        let ctx = build_routing_context(&final_dest, &outcome);
        let attrs = ctx.get_attributes();

        assert_eq!(attrs.get(":method").map(String::as_str), Some("GET"));
        assert_eq!(attrs.get(":path").map(String::as_str), Some("/api/v1?q=1"));
        assert_eq!(attrs.get("host").map(String::as_str), Some("attr.example.com"));
        assert_eq!(attrs.get("user-agent").map(String::as_str), Some("Probe/1.0"));
        assert_eq!(attrs.get("x-custom").map(String::as_str), Some("marker"));
        // host 嗅探不回归：域名仍被嗅探出来并覆盖目标
        assert_eq!(final_dest.address().as_domain(), Some("attr.example.com"));
        assert_eq!(outcome.protocol.as_deref(), Some("http1"));
        assert_eq!(outcome.metadata_source, SniffMetadataSource::Content);
    }

    /// va51④（Go default.go:391）：嗅探预算 200ms 固定——慢首字节在预算耗尽后
    /// 放弃（SniffingTimeout），不再借用用户级 60s 握手超时占住分发协程。
    #[tokio::test]
    async fn sniff_budget_is_fixed_200ms_not_handshake_timeout() {
        use xray_common::net::address::Address;

        // 永不出数据的 reader：read_first 挂到超时
        struct SilentReader;
        impl xray_buf::io::Reader for SilentReader {
            fn read_multi_buffer(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer, xray_buf::io::Error>> + Send + '_>>
            {
                Box::pin(async {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                    }
                })
            }
        }

        let mut cr = CachedReader::with_inner(Box::new(SilentReader));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["tls".to_string()],
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([1, 2, 3, 4]),
            Port::new(443),
            Network::TCP,
        );

        let started = std::time::Instant::now();
        let result = sniff_compat(&mut cr, &dest, &req, None).await;
        let elapsed = started.elapsed();

        // 预算耗尽 → 放弃嗅探（既有契约：content 失败按原 dest 分发，Go
        // contentErr 同语义），target 不被改写
        let (final_dest, proto, route_target, _) = result.expect("sniff returns gracefully");
        assert!(proto.is_none() && route_target.is_none());
        assert_eq!(
            final_dest.address().ip(),
            Some(std::net::IpAddr::from([1, 2, 3, 4])),
            "budget exhausted must keep original dest"
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(200)
                && elapsed < std::time::Duration::from_secs(5),
            "sniff budget must be ~200ms fixed, got {elapsed:?} (was handshake timeout before va51④)"
        );
    }

    /// bk8l（Go newFakeDNSThenOthers + DispatchLink isFakeIP 门）：IP 在 fake 池
    /// 但映射丢失 → 内容嗅探包成 fakedns+others 命中 destOverride=[fakedns]，
    /// 拨号改写跟域名（不向失效假 IP 黑洞），route_only 不生效。
    #[tokio::test]
    async fn sniff_fake_ip_pool_without_mapping_wraps_fakedns_others() {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::address::Address;

        let mut payload = vec![0x16, 0x03, 0x01];
        let hello = build_minimal_client_hello(b"recovered.example.com");
        payload.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        payload.extend_from_slice(&hello);

        let (r, mut w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&payload);
        w.write_multi_buffer(mb).await.unwrap();
        w.shutdown();

        let mut cr = CachedReader::with_inner(Box::new(r));
        let req = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["fakedns".to_string()],
            route_only: true, // Go：isFakeIP 时 routeOnly 不拦拨号改写
            ..Default::default()
        };
        let dest = xray_common::net::destination::Destination::new(
            Address::from_ipv4_bytes([203, 0, 113, 9]),
            Port::new(443),
            Network::TCP,
        );

        let (final_dest, proto, route_target, _) =
            sniff_compat(&mut cr, &dest, &req, Some(&PoolOnlyFakeDns)).await.expect("sniff ok");

        assert_eq!(
            final_dest.address().as_domain(),
            Some("recovered.example.com"),
            "dial target must follow sniffed domain when fake mapping is lost"
        );
        assert_eq!(proto.as_deref(), Some("fakedns+others"));
        assert!(route_target.is_none(), "isFakeIP overrides route_only");
    }

    /// 路由指定的 outboundTag 不存在 → 关闭下行不落默认出站
    /// （Go default.go:469-470 DO NOT CHANGE）。
    #[tokio::test]
    async fn dispatch_link_missing_routed_tag_shuts_down_instead_of_default() {
        #[derive(Debug)]
        struct MissingRouter;
        impl RoutingRouter for MissingRouter {
            fn pick_route(&self, _ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                Ok(Route::new("missing-tag"))
            }

            fn pick_route_resolved<'a>(
                &'a self,
                _ctx: &'a dyn RoutingContext,
            ) -> Pin<Box<dyn Future<Output = Result<Route, DispatcherError>> + Send + 'a>>
            {
                Box::pin(async move { Ok(Route::new("missing-tag")) })
            }
        }

        let ohm = SimpleOhm::new();
        let default_hit = Arc::new(parking_lot::Mutex::new(None));
        ohm.set_default(Arc::new(RecordingHandler {
            tag: "default-out",
            seen_dest: Arc::clone(&default_hit),
        }));
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::new(ohm));
        d.router = Some(Arc::new(MissingRouter));

        let dest = xray_common::net::destination::Destination::new(
            xray_common::net::address::Address::new_domain("x.test".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let (up_r, up_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));

        d.dispatch_link(&dest, outbound, &SniffingRequest::default(), None, None)
            .expect("dispatch_link ok");
        let mut r: Box<dyn xray_buf::io::Reader> = Box::new(dn_r);
        let eof =
            match tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
                .await
            {
                Err(_) => panic!("timeout waiting EOF"),
                Ok(Err(_)) => true, // writer shutdown → 管道 EOF

                Ok(Ok(mb)) => mb.is_empty(),
            };
        assert!(eof, "downlink should be EOF after missing-tag shutdown");

        // 默认出站不得被触发
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(default_hit.lock().is_none(), "must not fall back to default outbound");
        drop(up_w);
    }

    /// 单表等价性（双表合并回归）：登记 / 覆盖 / 条件登记 / 摘除 / 快照继承五面
    /// 都落在同一张 tag→handler 表上，登记面（`get_handler`）与选择面
    /// （`select_handler`）恒定同解，且未命中不回落 default（fail-visible）。
    #[test]
    fn simple_ohm_single_table_insert_remove_lookup() {
        let silent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mk = |tag: &'static str| {
            Arc::new(SignalingHandler { tag: tag.into(), signal: Arc::clone(&silent) })
                as Arc<dyn DispatchHandler>
        };
        // 两个查表面必须同时命中/同时未命中，且回到同一个 handler 实例。
        let picks = |o: &SimpleOhm, tag: &str| match (o.get_handler(tag), o.select_handler(tag)) {
            (None, None) => None,
            (Some(a), Some(b)) => {
                assert!(Arc::ptr_eq(&a, &b), "{tag} 两个查表面指向不同 handler 实例");
                Some(a.tag().to_string())
            },
            _ => panic!("{tag} 两个查表面不同解"),
        };

        let ohm = SimpleOhm::new();
        assert_eq!(picks(&ohm, "st-ghost"), None, "空表必须未命中");

        ohm.add("st-a", mk("st-a"));
        assert_eq!(picks(&ohm, "st-a").as_deref(), Some("st-a"), "add 后必须命中");
        assert_eq!(ohm.list_tags(), vec!["st-a".to_string()], "list_tags 应只见单表登记项");

        // 同 tag 重复 add = upsert（覆盖，不重复登记）。
        ohm.add("st-a", mk("st-a2"));
        assert_eq!(picks(&ohm, "st-a").as_deref(), Some("st-a2"), "覆盖后两查表面须同解");
        assert_eq!(ohm.list_tags().len(), 1, "重复 add 不得重复登记");

        // add_if_absent：空位插入 / 已存在冲突（存量 handler 不被覆盖）。
        ohm.add_if_absent("st-b", mk("st-b")).expect("未存在应插入");
        assert_eq!(picks(&ohm, "st-b").as_deref(), Some("st-b"));
        assert!(ohm.add_if_absent("st-b", mk("st-b2")).is_err(), "重复 tag 必须失败");
        assert_eq!(picks(&ohm, "st-b").as_deref(), Some("st-b"), "冲突失败不得覆盖 handler");

        // remove：两侧同时摘除；重复 remove 为 no-op。
        assert!(ohm.remove("st-a"), "remove 应命中");
        assert_eq!(picks(&ohm, "st-a"), None, "remove 后必须未命中");
        assert!(!ohm.remove("st-a"), "重复 remove 应 no-op");

        // 快照共享 handler、独立变更；选择面不回落 default。
        ohm.set_default(mk("st-default"));
        assert_eq!(
            picks(&ohm, "st-absent"),
            None,
            "选择面不得回落 default（fail-visible，Go default.go:469-470）"
        );
        let snap = ohm.snapshot();
        assert_eq!(picks(&snap, "st-b").as_deref(), Some("st-b"), "快照未继承登记项");
        snap.add("st-c", mk("st-c"));
        assert_eq!(picks(&snap, "st-c").as_deref(), Some("st-c"));
        assert_eq!(picks(&ohm, "st-c"), None, "快照变更泄漏回源表");
    }

    /// GH #381：空 tag 是 Go 的 untagged 列表（outbound.go:21），重复即合法。
    ///
    /// Go `AddHandler`（outbound.go:103-128）只在非空 tag 上查重；空 tag 一律
    /// `append(untaggedHandlers)`。
    /// 改前一律 `add_if_absent(tag)` ⇒ 第二个空 tag 拿到 `existing tag found`。
    #[test]
    fn simple_ohm_accepts_repeated_empty_tag() {
        let mk = |tag: &str| {
            Arc::new(SignalingHandler {
                tag: tag.into(),
                signal: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }) as Arc<dyn DispatchHandler>
        };

        let ohm = SimpleOhm::new();
        let first = mk("untagged-1");
        let second = mk("untagged-2");
        ohm.add_if_absent("", Arc::clone(&first)).expect("首个空 tag 必须可登记");
        ohm.add_if_absent("", Arc::clone(&second)).expect("第二个空 tag 不得撞 existing tag");

        // Go `GetHandler("")` 恒 nil：untagged 不可按 tag 寻址。
        assert!(ohm.get_handler("").is_none(), "空 tag 不得按 tag 查出 handler");
        assert!(ohm.list_tags().is_empty(), "untagged 不进 tag 列表");
        assert_eq!(ohm.untagged.read().len(), 2, "两条 untagged 都得留在册（Go slice）");

        // 首个空 tag 成 default，后续空 tag 不夺 default，显式 set_default 不被覆盖。
        let d = ohm.get_default_handler().expect("首个 untagged 应成为 default");
        assert!(Arc::ptr_eq(&d, &first), "default 必须是第一个空 tag handler");
        ohm.add("", mk("untagged-3"));
        let d = ohm.get_default_handler().expect("default 不得被后续空 tag 冲掉");
        assert!(Arc::ptr_eq(&d, &first), "default 仍首选首个 handler");
        ohm.set_default(mk("tagged-default"));
        ohm.add("", mk("untagged-4"));
        assert_eq!(
            ohm.get_default_handler().expect("default 已显式设置").tag(),
            "tagged-default",
            "空 tag 追加不得覆盖已设置的 default"
        );

        // Go `RemoveHandler("")` = ErrNoClue：不摘任何 untagged，也不清 default。
        assert!(!ohm.remove(""), "空 tag remove 必须是 no-op");
        assert_eq!(ohm.untagged.read().len(), 4, "remove 空 tag 不得误删 untagged");
        assert!(ohm.get_default_handler().is_some(), "remove 空 tag 不得清 default");

        // 非空 tag 的并发查重语义不变。
        ohm.add_if_absent("tagged", mk("tagged")).expect("空位应插入");
        assert!(ohm.add_if_absent("tagged", mk("tagged-dup")).is_err(), "非空 tag 重复仍须失败");
        assert_eq!(ohm.get_handler("tagged").expect("已登记").tag(), "tagged");

        // GH #381：ListOutbounds 口径（Go ListHandlers）列出 untagged（登记序在前）
        // + tagged（升序在后）；前缀选择面 list_tags 仍只见 tagged。
        assert_eq!(
            ohm.list_handler_tags(),
            vec![
                "untagged-1".to_string(),
                "untagged-2".to_string(),
                "untagged-3".to_string(),
                "untagged-4".to_string(),
                "tagged".to_string(),
            ],
            "ListHandlers 必须包含 untagged 与 tagged 两集合"
        );
        assert_eq!(ohm.list_tags(), vec!["tagged".to_string()], "选择面只见 tagged");
    }

    /// GH #379/#385：空 default 槽时 Add（含非空 tag）填 default；Remove 掉
    /// default 后 Add 替换者成为新 default；Remove 非 default 不清 default。
    #[test]
    fn simple_ohm_add_fills_only_empty_default_and_remove_clears_matching() {
        let mk = |tag: &'static str| {
            Arc::new(SignalingHandler {
                tag: tag.into(),
                signal: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }) as Arc<dyn DispatchHandler>
        };

        let ohm = SimpleOhm::new();
        assert!(ohm.get_default_handler().is_none(), "空表无 default");
        ohm.add("first", mk("first"));
        assert_eq!(
            ohm.get_default_handler().expect("空 default 槽 Add 后填").tag(),
            "first",
            "首个 Add 必须成为 default（GH #379）"
        );

        // 已有 default 时再 Add 不得夺走 default。
        ohm.add("second", mk("second"));
        assert_eq!(ohm.get_default_handler().expect("default 仍在").tag(), "first");
        // GH #379：重复 tag 失败不得改写 default。
        assert!(ohm.add_if_absent("first", mk("first-dup")).is_err());
        assert_eq!(
            ohm.get_default_handler().expect("default 仍在").tag(),
            "first",
            "重复/容量失败不得改写 default"
        );

        // Remove 非 default 不清 default；Remove default 后清空，下一次 Add 补位。
        assert!(ohm.remove("second"));
        assert_eq!(
            ohm.get_default_handler().expect("非 default remove 不动 default").tag(),
            "first"
        );
        assert!(ohm.remove("first"));
        assert!(ohm.get_default_handler().is_none(), "Remove default 后必须清空");
        ohm.add_if_absent("replacement", mk("replacement")).expect("空位可插入");
        assert_eq!(
            ohm.get_default_handler().expect("替换者成为 default").tag(),
            "replacement",
            "Remove default + Add replacement ⇒ 替换者成为 default"
        );
    }

    /// GH #386：UDP/443 策略随 handler 走——同 tag 替换 handler（Remove/Re-Add
    /// 或 upsert）后 dispatch 按新一代 handler 自带策略裁决，无 stale 策略。
    #[tokio::test]
    async fn udp443_policy_follows_handler_replacement() {
        use xray_buf::{
            io::{Reader as _, Writer as _},
            multi::MultiBuffer,
        };
        let called = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ohm = std::sync::Arc::new(SimpleOhm::new());
        ohm.add(
            "udp-out",
            std::sync::Arc::new(CountingEchoHandler {
                called: std::sync::Arc::clone(&called),
                policy: Some(Udp443Policy::Reject),
            }),
        );
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(std::sync::Arc::clone(&ohm) as Arc<dyn OutboundHandlerManager>);

        // 新 handler 自带 Reject → 拒绝并排水（Go 5d8b2023 DropUDP）：窗内不关
        // 下行、不触达 handler；关闭上行读端后排水任务随即收口。
        let mut inbound = d
            .dispatch(&udp_dest_port_443(), &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");
        let no_downlink = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            inbound.reader.read_multi_buffer(),
        )
        .await;
        assert!(no_downlink.is_err(), "reject must drain before closing: {no_downlink:?}");
        assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 0);
        // 结束排水（模拟入站关闭）：关上行写端 → 排水读端 EOF → 两腿收口。
        inbound.writer.shutdown();
        tokio::task::yield_now().await;
        drop(inbound);

        // 同 tag Remove 后以 Allow 重加：dispatch 立即按新策略放行，不残留旧 Reject。
        assert!(ohm.remove("udp-out"), "remove old generation");
        ohm.add(
            "udp-out",
            std::sync::Arc::new(CountingEchoHandler {
                called: std::sync::Arc::clone(&called),
                policy: Some(Udp443Policy::Allow),
            }),
        );
        let inbound = d
            .dispatch(&udp_dest_port_443(), &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");
        let mut w = inbound.writer;
        let mut r = inbound.reader;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"quic-allow");
        w.write_multi_buffer(mb).await.expect("write uplink");
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .expect("read ok");
        assert_eq!(resp.to_vec(), b"quic-allow");
        assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Remove 后再以不同策略（无 mux = None）重新 Add：策略随新 handler，不含旧值。
        assert!(ohm.remove("udp-out"));
        ohm.add(
            "udp-out",
            std::sync::Arc::new(CountingEchoHandler {
                called: std::sync::Arc::clone(&called),
                policy: None,
            }),
        );
        let inbound = d
            .dispatch(&udp_dest_port_443(), &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");
        let mut w = inbound.writer;
        let mut r = inbound.reader;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"quic-plain");
        w.write_multi_buffer(mb).await.expect("write uplink");
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
            .await
            .expect("timeout waiting echo")
            .expect("read ok");
        assert_eq!(resp.to_vec(), b"quic-plain");
        assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// GH #386：并发 Add/Remove 与 dispatch 交错时，策略随 handler 对象一体发布，
    /// 不存在「Reject handler 被放行调用」的混合代际（旧静态 policy map 形态的
    /// stale 状态不可达）。不变量与调度时序无关：Reject handler 的 dispatch 计数恒 0。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_add_remove_dispatch_never_exposes_mixed_handler_policy() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let reject_called = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let allow_called = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ohm = Arc::new(SimpleOhm::new());
        ohm.add(
            "udp-out",
            Arc::new(CountingEchoHandler {
                called: Arc::clone(&reject_called),
                policy: Some(Udp443Policy::Reject),
            }),
        );
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::clone(&ohm) as Arc<dyn OutboundHandlerManager>);
        let d = Arc::new(d);

        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (ohm, stop) = (Arc::clone(&ohm), Arc::clone(&stop));
            let (reject_called, allow_called) =
                (Arc::clone(&reject_called), Arc::clone(&allow_called));
            tokio::spawn(async move {
                let mut generation = 0u32;
                while !stop.load(Ordering::Relaxed) {
                    ohm.remove("udp-out");
                    let (called, policy) = if generation % 2 == 0 {
                        (Arc::clone(&reject_called), Some(Udp443Policy::Reject))
                    } else {
                        (Arc::clone(&allow_called), Some(Udp443Policy::Allow))
                    };
                    ohm.add("udp-out", Arc::new(CountingEchoHandler { called, policy }));
                    generation = generation.wrapping_add(1);
                    tokio::task::yield_now().await;
                }
            })
        };
        for _ in 0..500 {
            if let Ok(inbound) =
                d.dispatch(&udp_dest_port_443(), &SniffingRequest::default(), None, None)
            {
                drop(inbound);
            }
            tokio::task::yield_now().await;
        }
        stop.store(true, Ordering::Relaxed);
        writer.await.expect("writer join");

        assert_eq!(
            reject_called.load(Ordering::SeqCst),
            0,
            "Reject handler must never be dispatched under any add/remove interleaving"
        );
        // 收敛形态：最后一代仍在册且可被原子移除（无残留 default/handler）。
        assert!(ohm.remove("udp-out"));
        assert!(ohm.get_handler("udp-out").is_none());
        assert!(ohm.get_default_handler().is_none());
        let _ = allow_called;
    }

    /// `SimpleOhm::snapshot()` 靠 `BoundedRegistry::Clone` 复制注册表（不手写重建）：
    /// 克隆体必须连 `max` 与 `Eviction::Reject` 一起带过来，否则快照表要么无界、
    /// 要么满时静默淘汰旧 handler（旧手写版靠「源 len ≤ max」这个隐含前提才不撞）。
    /// 生产表 max=`MAX_TAGGED_HANDLERS` 无法填满，故用同型小表验语义（同一个
    /// derived `Clone` 实现）。
    #[test]
    fn cloned_registry_keeps_max_and_reject_policy() {
        let called = || std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mk = |tag: &'static str| {
            std::sync::Arc::new(TaggedEchoHandler::new(tag, called())) as Arc<dyn DispatchHandler>
        };

        let mut src: HandlerRegistry = BoundedRegistry::new(2, Eviction::Reject);
        src.insert("a".to_string(), mk("a")).unwrap();
        src.insert("b".to_string(), mk("b")).unwrap();

        let mut cloned = src.clone();
        assert_eq!(cloned.capacity(), 2, "Clone 丢了 max 上限");
        assert_eq!(cloned.len(), 2, "Clone 丢了登记项");
        // 满表再插：Reject 策略随 Clone 过来 ⇒ 显式 Err，不静默淘汰旧项。
        let err = cloned.insert("c".to_string(), mk("c")).expect_err("克隆体未受 max 约束");
        assert_eq!(err.capacity, 2, "错误里的容量应是克隆体的 max");
        assert_eq!(cloned.len(), 2, "Reject 未随 Clone 过来（静默淘汰了旧项）");
        // 深拷贝非共享句柄：克隆体写入不回灌原件。
        assert!(src.get("a").is_some());
        assert!(src.get("c").is_none(), "克隆体插入泄漏回原件");
    }

    /// #4 分配取证：udf `get<Q: Borrow<Q>>` 让 tag 查表走借用形。测的是**生产路径**
    /// `SimpleOhm::get_handler`：改前（`get(&tag.to_string())`）每次查表 1 次堆分配，
    /// 改后借用形 0 次。计数源复用 udp_session 的线程归属分配器（本 crate 只有一个
    /// `#[global_allocator]`）。
    // lib.rs 的 warn(print_stdout) 排在 test 级 allow 之后覆盖它，取证数字须打印。
    #[allow(clippy::print_stdout)]
    #[test]
    fn tag_lookup_allocates_nothing_after_borrow_generic() {
        use std::cell::Cell;

        use crate::udp_session::tests::THREAD_ALLOCS;

        const LOOKUPS: usize = 64;
        let ohm = SimpleOhm::new();
        ohm.add(
            "alloc-probe",
            Arc::new(TaggedEchoHandler::new(
                "alloc-probe",
                Arc::new(std::sync::atomic::AtomicU32::new(0)),
            )),
        );

        let before = THREAD_ALLOCS.with(Cell::get);
        for _ in 0..LOOKUPS {
            assert!(ohm.get_handler("alloc-probe").is_some());
        }
        let allocs = THREAD_ALLOCS.with(Cell::get) - before;

        println!("tag lookup allocs/lookup: {}", allocs / LOOKUPS);
        assert_eq!(allocs, 0, "借用查表必须零分配（改前每次 1 次 to_string 分配）");
    }

    /// #8 分配取证：udf `remove<Q: Borrow<Q>>` 让 tag 摘除走借用形。测的是**生产路径**
    /// `SimpleOhm::remove`：改前（`let key = tag.to_string()`）每次摘除 1 次堆分配，
    /// 改后借用形 0 次。计数源复用 udp_session 的线程归属分配器（本 crate 只有一个
    /// `#[global_allocator]`）。
    // lib.rs 的 warn(print_stdout) 排在 test 级 allow 之后覆盖它，取证数字须打印。
    #[allow(clippy::print_stdout)]
    #[test]
    fn tag_remove_allocates_nothing_after_borrow_generic() {
        use std::cell::Cell;

        use crate::udp_session::tests::THREAD_ALLOCS;

        const REMOVES: usize = 64;
        let ohm = SimpleOhm::new();
        let handler: Arc<dyn DispatchHandler> = Arc::new(TaggedEchoHandler::new(
            "rm-alloc-probe",
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        ));
        // 登记与 tag 构造都在计数窗之外（登记本身含 to_string 分配，不属被测路径）。
        let tags: Vec<String> = (0..REMOVES).map(|i| format!("rm-alloc-probe-{i}")).collect();
        for tag in &tags {
            ohm.add(tag, Arc::clone(&handler));
        }

        let before = THREAD_ALLOCS.with(Cell::get);
        for tag in &tags {
            assert!(ohm.remove(tag), "登记过的 tag 必须摘除命中");
        }
        let allocs = THREAD_ALLOCS.with(Cell::get) - before;

        println!("tag remove allocs/remove: {}", allocs / REMOVES);
        assert_eq!(allocs, 0, "借用摘除必须零分配（改前每次 1 次 to_string 分配）");
    }

    /// 实例级归属回归：两个 dispatcher 各自注册同名 tag 指向不同 handler，必须
    /// 分别命中各自的 handler（进程级全局表时代会串台：integration_sniffing 成对
    /// 互串 / `tag-out` 跨测试互踩即此根因）。
    #[tokio::test]
    async fn simple_ohm_instances_do_not_share_handler_table() {
        use xray_buf::pipe;
        use xray_common::net::address::Address;

        let hit_a = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hit_b = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let ohm_a = SimpleOhm::new();
        ohm_a.add(
            "shared-tag",
            Arc::new(SignalingHandler { tag: "dw-a".into(), signal: Arc::clone(&hit_a) }),
        );
        let ohm_b = SimpleOhm::new();
        ohm_b.add(
            "shared-tag",
            Arc::new(SignalingHandler { tag: "dw-b".into(), signal: Arc::clone(&hit_b) }),
        );

        let mut da = DefaultDispatcher::new();
        da.ohm = Some(Arc::new(ohm_a));
        let mut db = DefaultDispatcher::new();
        db.ohm = Some(Arc::new(ohm_b));

        let mk_link = || {
            let (r, w) = pipe::new();
            xray_transport::link::Link::new(
                Box::new(r) as Box<dyn xray_buf::io::Reader>,
                Box::new(w) as Box<dyn xray_buf::io::Writer>,
            )
        };
        let dest = Destination::new(
            Address::from_ipv4_bytes([10, 9, 9, 41]),
            Port::new(47131),
            Network::TCP,
        );

        da.dispatch_link(&dest, mk_link(), &SniffingRequest::default(), None, Some("shared-tag"))
            .expect("实例 A dispatch");
        db.dispatch_link(&dest, mk_link(), &SniffingRequest::default(), None, Some("shared-tag"))
            .expect("实例 B dispatch");
        for _ in 0..100 {
            if hit_a.load(std::sync::atomic::Ordering::SeqCst) >= 1
                && hit_b.load(std::sync::atomic::Ordering::SeqCst) >= 1
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            hit_a.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "实例 A 必须命中自己的 handler（dw-a）"
        );
        assert_eq!(
            hit_b.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "实例 B 必须命中自己的 handler（dw-b）——全局表时代会两笔都落到同一 handler"
        );
    }

    /// set_fdns 注入（对应 Go dispatcher.fdns）。
    #[test]
    fn set_fdns_stores_engine() {
        let mut d = DefaultDispatcher::new();
        assert!(d.fdns.is_none());
        d.set_fdns(Some(Arc::new(FixedFakeDns)));
        d.set_fdns(Some(Arc::new(FixedFakeDns)));
        assert!(d.fdns.is_some());
    }

    /// oz1t：per-tag 计数器在 policy gate（stats.user_uplink/user_downlink）
    /// 关闭时不懒注册、不包装——默认 Policy 默认 false → 计数器不存在。
    /// （tag 用本测试专名：出站表是实例级注册表，跨测试同名 tag 只在共享实例时互踩。）
    #[tokio::test]
    async fn dispatch_link_skips_per_tag_counters_when_policy_gate_off() {
        let (stats, d) = build_oz1t_dispatcher(false);
        let (up_w, dn_r) = drive_oz1t_traffic(&d, "gated.example.com", b"x").await;
        drop(up_w);
        drop(dn_r);
        assert!(stats.get_counter("outbound>>>tag-out>>>traffic>>>uplink").is_none());
        assert!(stats.get_counter("outbound>>>tag-out>>>traffic>>>downlink").is_none());
    }

    /// oz1t：policy gate 开启 → per-tag counter 正常懒注册并累计（含 overhead）。
    #[tokio::test]
    async fn dispatch_link_registers_per_tag_counters_when_policy_gate_on() {
        let (stats, d) = build_oz1t_dispatcher(true);
        let payload = b"with-overhead-12345";
        let (up_w, mut dn_r) = drive_oz1t_traffic(&d, "gated2.example.com", payload).await;
        let resp =
            tokio::time::timeout(std::time::Duration::from_secs(5), dn_r.read_multi_buffer())
                .await
                .expect("timeout")
                .unwrap();
        drop(up_w);
        assert_eq!(resp.to_vec(), payload);
        let up =
            stats.get_counter("outbound>>>tag-out>>>traffic>>>uplink").expect("uplink counter");
        let dn =
            stats.get_counter("outbound>>>tag-out>>>traffic>>>downlink").expect("downlink counter");
        assert!(up.value() >= payload.len() as i64, "uplink {} >= payload len", up.value());
        assert!(dn.value() >= payload.len() as i64, "downlink {} >= payload len", dn.value());
    }

    /// oz1t 共享测试装置：构造带 EchoHandler + ResolvedRouter 的 dispatcher，
    /// `gate_on=true` 时经 ForSystem 门开启 tag counter（sm80①：per-tag 计数
    /// 门 = ForSystem().Stats，原 oz1t 直改 default_policy.user_* 是错误的门）。
    fn build_oz1t_dispatcher(gate_on: bool) -> (Arc<xray_app_stats::Manager>, DefaultDispatcher) {
        use std::pin::Pin;

        #[derive(Debug)]
        struct EchoHandler {
            tag: &'static str,
        }
        impl DispatchHandler for EchoHandler {
            fn tag(&self) -> &str {
                self.tag
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> PinFuture<()> {
                Box::pin(async move {
                    let mut r = link.reader;
                    let mut w = link.writer;
                    if let Ok(mb) = r.read_multi_buffer().await {
                        if !mb.is_empty() {
                            let _ = w.write_multi_buffer(mb).await;
                        }
                    }
                    w.shutdown();
                })
            }
        }

        #[derive(Debug)]
        struct TagOutRouter;
        impl RoutingRouter for TagOutRouter {
            fn pick_route(&self, _ctx: &dyn RoutingContext) -> Result<Route, DispatcherError> {
                Ok(Route::new("tag-out"))
            }

            fn pick_route_resolved<'a>(
                &'a self,
                _ctx: &'a dyn RoutingContext,
            ) -> Pin<Box<dyn Future<Output = Result<Route, DispatcherError>> + Send + 'a>>
            {
                Box::pin(async move { Ok(Route::new("tag-out")) })
            }
        }

        let stats = Arc::new(xray_app_stats::Manager::new_running());
        let mut d = DefaultDispatcher::new();
        let ohm = SimpleOhm::new();
        ohm.add("tag-out", Arc::new(EchoHandler { tag: "tag-out" }));
        d.ohm = Some(Arc::new(ohm));
        d.router = Some(Arc::new(TagOutRouter));
        d.stats = Some(Arc::clone(&stats) as Arc<dyn xray_features::stats::Manager>);
        if gate_on {
            d.set_policy_manager(Arc::new(SystemStatsAllOnPolicyManager));
        }
        (stats, d)
    }

    /// oz1t 共享 helper：建链、写 payload、返回 writer/reader。
    async fn drive_oz1t_traffic(
        d: &DefaultDispatcher,
        domain: &str,
        payload: &[u8],
    ) -> (Box<dyn xray_buf::io::Writer>, Box<dyn xray_buf::io::Reader>) {
        let (up_r, up_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let outbound = xray_transport::link::Link::new(Box::new(up_r), Box::new(dn_w));
        let dest = Destination::new(
            xray_common::net::address::Address::new_domain(domain.to_string()),
            xray_common::net::port::Port::new(443),
            Network::TCP,
        );
        d.dispatch_link(&dest, outbound, &SniffingRequest::default(), None, None)
            .expect("dispatch_link");
        let mut w: Box<dyn xray_buf::io::Writer> = Box::new(up_w);
        let mut mb = xray_buf::multi::MultiBuffer::new();
        mb.merge_bytes(payload);
        w.write_multi_buffer(mb).await.unwrap();
        let r: Box<dyn xray_buf::io::Reader> = Box::new(dn_r);
        (w, r)
    }

    /// sm80③：DialBridge.with_policy 注入的 TimeoutPolicy 驱动 bridge 数据面——
    /// 静默远端 + 注入 connection_idle=100ms，bridge 必须在短窗内结束
    /// （无注入时 SessionDefault 300s，外层 5s 守卫必然超时 panic）。
    /// 证明装配层 `policy_for_level(level).timeout` 注入真实生效。
    #[tokio::test]
    async fn dial_bridge_with_policy_drives_conn_idle() {
        use xray_common::net::{address::Address, destination::Destination, port::Port};

        // dial 返回静默 duplex server 端；client 端 forget 保活防 EOF 提前结束。
        let dial: DialFn = Arc::new(move |_dest: &Destination| {
            Box::pin(async move {
                let (client, server) = tokio::io::duplex(4096);
                std::mem::forget(client);
                let conn = Box::new(xray_transport::connection::DuplexConnection::new(server))
                    as Box<dyn Connection>;
                Ok(conn)
            })
        });
        let bridge = DialBridge::new("policy-bridge", dial);
        let policy = xray_features::policy::TimeoutPolicy {
            connection_idle: std::time::Duration::from_millis(100),
            uplink_only: std::time::Duration::from_millis(100),
            downlink_only: std::time::Duration::from_millis(100),
            ..xray_features::policy::TimeoutPolicy::default()
        };
        bridge.with_policy(policy);

        let (up_r, up_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (dn_r, dn_w) = xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        drop(up_w); // 上行无数据：conn_idle 从 bridge 启动起计
        drop(dn_r);
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
        );
        let dest = Destination::new(
            Address::new_domain("idle.example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let started = std::time::Instant::now();
        tokio::time::timeout(std::time::Duration::from_secs(5), bridge.dispatch(&dest, link))
            .await
            .expect("bridge must end on injected conn_idle (100ms), not SessionDefault 300s");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "bridge must honor injected 100ms idle, elapsed {:?}",
            started.elapsed()
        );
    }
    /// txno-splice：DialBridge 桥接判定点的 splice 路径（平台/环境感知断言）。
    ///
    /// 复刻生产装配：freedom 出站置 `set_splice_outbound(true)`，入站元数据经
    /// `INBOUND_SPLICE` scope（freedom `PROXY_PROTO_SRC` 同模式），出站为真裸
    /// TCP。断言随 [`xray_common::platform::splice::splice_allowed`] 的真实
    /// 判定分叉：
    /// - **准入了**（Linux/Android 且 env 开——缺省不设即开，容器床跑法）： 下行零拷贝直达入站 raw
    ///   fd——**绕过 link.writer 正是 splice 的语义** （Go responseDone 直写 inbound.Conn）——echo
    ///   必须从入站 raw conn 读到， 且 `splice_admitted()==true`；
    /// - **未准入**（Windows/macOS 平台闸门，或 env 未开）：回退既有泵， echo 经 link.writer
    ///   流通，`splice_admitted()==false`。
    ///
    /// 激活路径跑法（容器床）：env 不设（三态缺省开）或 `XRAY_BUF_SPLICE=enable
    /// cargo test -p xray-app-dispatcher --lib dialbridge`。注意 `=1` 是
    /// **关闭**值（parse_enabled_env 精确匹配 auto|enable，其余一律禁用）。
    #[tokio::test]
    async fn dialbridge_splice_gated_falls_back_and_flows() {
        use std::net::SocketAddr;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // echo server（出站目标）
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // dial → 真裸 TCP（outbound_raw = true，信号面全绿）
        let dial: DialFn = Arc::new(move |_dest: &Destination| {
            Box::pin(async move {
                let stream =
                    tokio::net::TcpStream::connect(echo_addr).await.map_err(|e| e.to_string())?;
                Ok(Box::new(xray_transport::connection::TcpConnection::new(stream))
                    as Box<dyn Connection>)
            })
        });
        let bridge = DialBridge::new("splice-freedom", dial);
        // 入站元数据：can=1 + raw fd（dup 克隆，跨平台可用；原件保活供
        // splice 激活路径读回下行数据——dup 与原件同 socket）
        let mut in_raw = tokio::net::TcpStream::connect(echo_addr).await.unwrap();
        let meta = InboundSpliceMeta {
            can_splice_copy: xray_common::platform::splice::CAN_SPLICE_COPY_YES,
            raw: Some(Arc::new(xray_transport::connection::dup_tcp_stream(&in_raw).unwrap())),
            ..Default::default()
        };
        // Go freedom.go:260 唯一置 1 点（xray-core outbound.rs freedom 分支同款）
        bridge.set_splice_outbound(true);
        // 判定交叉断言基准（含 env+平台闸门，与 DialBridge 内部同输入）
        let expected_admitted = xray_common::platform::splice::bridge_splice_admission(
            meta.can_splice_copy,
            xray_common::platform::splice::CAN_SPLICE_COPY_YES,
            meta.raw.is_some(),
            true,
        );

        let (up_r, up_w) = xray_buf::pipe::new();
        let (dn_r, dn_w) = xray_buf::pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
        );
        let dest = Destination::new(
            Address::new_domain("splice.example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );

        // freedom scope 模式：INBOUND_SPLICE.scope(meta, dial_bridge.dispatch(...))
        let dispatch_task = tokio::spawn(INBOUND_SPLICE.scope(meta, bridge.dispatch(&dest, link)));
        let mut up_w = up_w;
        let writer_task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(b"ping-splice");
            up_w.write_multi_buffer(mb).await.unwrap();
        });
        writer_task.await.unwrap();

        // 等判定落盘：轮询收敛到基准值（加固：慢 runner/并行负载下 dial 完成
        // 可能晚于固定 sleep，读 AtomicBool 初始值假红。本测试 CI 假红的真根因
        // 是 fc9050c 误删 TcpConnection::is_raw_tcp 覆写，已恢复）。5s 预算上限。
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut admitted = bridge.splice_admitted();
        while admitted != expected_admitted && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            admitted = bridge.splice_admitted();
        }
        assert_eq!(
            admitted, expected_admitted,
            "DialBridge 判定必须与 bridge_splice_admission 基准一致"
        );
        if admitted {
            // splice 激活：下行直达入站 raw fd（绕过 link.writer）
            let mut echo_buf = [0u8; 11];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                in_raw.read_exact(&mut echo_buf),
            )
            .await
            .expect("splice 下行必须在超时内抵达入站 raw conn")
            .expect("read raw");
            assert_eq!(&echo_buf, b"ping-splice", "splice 路径下行必须直达入站 raw conn");
            // link.writer 方向不得再收到数据（splice 绕行语义）
            let mut dn_r = dn_r;
            let leaked = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                dn_r.read_multi_buffer(),
            )
            .await;
            assert!(leaked.is_err(), "splice 激活时 link.writer 不应承载下行");
        } else {
            // 回退泵：echo 经 link.writer 双向流通
            let mut dn_r = dn_r;
            let resp =
                tokio::time::timeout(std::time::Duration::from_secs(5), dn_r.read_multi_buffer())
                    .await
                    .expect("echo within timeout")
                    .expect("read ok");
            let mut out = Vec::new();
            for b in resp.iter() {
                out.extend_from_slice(b.bytes());
            }
            assert_eq!(out, b"ping-splice", "回退泵必须双向流通");
        }

        // 收尾：拆 pipe → 桥结束（up_w 已随 writer_task 结束而 drop）
        let _ = in_raw.shutdown().await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), dispatch_task).await;
    }

    // ===== Darwin TUN UDP 源口避让（Go d0a99089）：AccessContext → DIAL_INBOUND =====

    #[test]
    fn dial_inbound_from_access_projects_only_tun_udp() {
        let tun = AccessContext {
            from: "169.254.10.1:31337".into(),
            inbound_name: "tun".into(),
            ..Default::default()
        };
        assert_eq!(
            dial_inbound_from_access(Some(&tun), Network::UDP),
            Some(xray_transport::system_dialer::DialInbound {
                name: "tun".into(),
                source_network: Network::UDP,
                source_port: 31337,
            })
        );
        // 非 tun / 非 UDP / 无 access / 无端口 / 端口 0 均不产出（Go 门控）。
        assert_eq!(dial_inbound_from_access(None, Network::UDP), None);
        assert_eq!(dial_inbound_from_access(Some(&tun), Network::TCP), None);
        let socks = AccessContext { inbound_name: "socks".into(), ..tun.clone() };
        assert_eq!(dial_inbound_from_access(Some(&socks), Network::UDP), None);
        let no_port = AccessContext { from: "169.254.10.1".into(), ..tun.clone() };
        assert_eq!(dial_inbound_from_access(Some(&no_port), Network::UDP), None);
        let zero_port = AccessContext { from: "169.254.10.1:0".into(), ..tun.clone() };
        assert_eq!(dial_inbound_from_access(Some(&zero_port), Network::UDP), None);
        let v6 = AccessContext { from: "[fd00::1]:5353".into(), ..tun };
        assert_eq!(
            dial_inbound_from_access(Some(&v6), Network::UDP).map(|i| i.source_port),
            Some(5353)
        );
    }

    #[derive(Debug)]
    struct InboundCaptureHandler {
        tag: String,
        tx: parking_lot::Mutex<
            Option<
                tokio::sync::oneshot::Sender<
                    Option<Option<xray_transport::system_dialer::DialInbound>>,
                >,
            >,
        >,
    }

    impl InboundCaptureHandler {
        fn record(&self) {
            let seen = xray_transport::system_dialer::DIAL_INBOUND.try_with(Clone::clone).ok();
            if let Some(tx) = self.tx.lock().take() {
                let _ = tx.send(seen);
            }
        }
    }

    impl DispatchHandler for InboundCaptureHandler {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
        ) -> PinFuture<()> {
            self.record();
            Box::pin(std::future::ready(()))
        }
    }

    async fn observed_dial_inbound(
        access: AccessContext,
        dest: &Destination,
    ) -> Option<Option<xray_transport::system_dialer::DialInbound>> {
        use xray_buf::pipe;

        let (tx, rx) = tokio::sync::oneshot::channel();
        let ohm = SimpleOhm::new();
        ohm.set_default(Arc::new(InboundCaptureHandler {
            tag: "capture-out".into(),
            tx: parking_lot::Mutex::new(Some(tx)),
        }));
        let mut d = DefaultDispatcher::new();
        d.init(
            &crate::Config::default(),
            Arc::new(ohm),
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        let (_r, _w) = pipe::new();
        let link = xray_transport::link::Link::new(
            Box::new(_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(_w) as Box<dyn xray_buf::io::Writer>,
        );
        d.dispatch_link(dest, link, &SniffingRequest::default(), Some(access), None)
            .expect("dispatch_link ok");
        tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("handler must observe dial inbound within timeout")
            .expect("capture channel")
    }

    #[tokio::test]
    async fn dispatch_link_scopes_tun_udp_inbound_for_outbound_dial() {
        let dest = Destination::new(
            Address::from_ipv4_bytes([198, 51, 100, 7]),
            Port::new(53),
            Network::UDP,
        );
        let tun = AccessContext {
            from: "169.254.10.1:31337".into(),
            inbound_name: "tun".into(),
            ..Default::default()
        };
        assert_eq!(
            observed_dial_inbound(tun, &dest).await,
            Some(Some(xray_transport::system_dialer::DialInbound {
                name: "tun".into(),
                source_network: Network::UDP,
                source_port: 31337,
            }))
        );
        // 非 tun 入站：作用域显式为 None（不伪造、不继承外层）。
        let socks = AccessContext {
            from: "198.51.100.9:4567".into(),
            inbound_name: "socks".into(),
            ..Default::default()
        };
        assert_eq!(observed_dial_inbound(socks, &dest).await, Some(None));
        // TUN TCP 派发：源网络非 UDP，不产出。
        let tcp_dest = Destination::new(
            Address::from_ipv4_bytes([198, 51, 100, 7]),
            Port::new(80),
            Network::TCP,
        );
        let tun_tcp = AccessContext {
            from: "169.254.10.1:31337".into(),
            inbound_name: "tun".into(),
            ..Default::default()
        };
        assert_eq!(observed_dial_inbound(tun_tcp, &tcp_dest).await, Some(None));
    }
}
