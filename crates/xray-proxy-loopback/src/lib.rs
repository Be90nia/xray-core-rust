#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![cfg_attr(test, allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr))]
// 测试目标统一豁免（print 断言便利）；spawn 走 xray_common::testing（L3
// 闸不豁免），生产禁令不受影响
#![warn(clippy::print_stdout, clippy::print_stderr)]
// 库代码禁直写控制台（诊断走 tracing）；豁免面见各文件 allow 与 clippy.toml 注释
//! Loopback 代理协议
//!
//! 对应 Go 版本 [`proxy/loopback`](https://github.com/XTLS/Xray-core/tree/main/proxy/loopback)：
//! 把出站连接回环到指定的本机入站 tag，由 dispatcher 重新分发。
//!
//! # 当前实现范围
//!
//! 完整翻译 Go 版本的 [`Loopback`] struct、[`Config`] 解析与构造方法。
//! `Process` 函数依赖 `transport.Link` / `internet.Dialer` / `routing.Dispatcher`，
//! 这些类型在 Rust 端尚未实现。等 `xray-app-dispatcher` 提供等价 Dispatcher trait
//! 与 `xray-transport` 提供等价 Link 后，在 [`Loopback`] 之上加一层 adapter 即可接入。

use std::{
    fmt::Debug,
    future::Future,
    pin::Pin,
    sync::{Arc, LazyLock},
};

use async_trait::async_trait;
use thiserror::Error;
use xray_app_dispatcher::default::{DispatchHandler, SniffingRequest};
use xray_common::net::destination::Destination;
use xray_features::inbound::{InboundError, InboundListener};
use xray_frame::LogFacade;
use xray_proto::xray::proxy::loopback::Config;

// P1-8 插件化（五层强约束第二个全层试点，骨架复用 blackhole 样板）：
// LoopbackPlugin + LoopbackLifecycle；出/入站 handler 构建权威切到插件工厂
// （LoopbackPlugin::handler），既有构造入口保留至 P2 ohm 注册路径切换
// （同 blackhole P1-7 的 make_blackhole_handler 保留）。转发/dial/dispatch
// 面零改动（LB-1 / 坑约束 12）。
pub mod plugin;

pub use plugin::{LoopbackLifecycle, LoopbackPlugin};

/// 分发诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "loopback"，target `xray_frame::loopback`
/// + mask_secrets。只在错误分支发射（非数据面热路径，坑约束⑫不触）。
static LOOPBACK_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("loopback", vec![]));

/// Loopback 错误。
#[derive(Debug, Error)]
pub enum LoopbackError {
    /// 调用方未指定连接目标。
    #[error("target not specified")]
    TargetNotSpecified,
    /// Loopback sink 未注入（dispatcher 尚未接入）。
    #[error("loopback sink not injected (dispatcher hookup pending 切片3)")]
    SinkNotInjected,
    /// Dispatcher 分发失败。
    #[error("dispatch failed: {0}")]
    DispatchFailed(String),
}

/// Loopback 出站处理器：把出站连接回环到指定的本机入站 tag。
///
/// 对应 Go 版本 `proxy/loopback.Loopback`。
///
/// Go 源码中 `Loopback` 持有 `routing.Dispatcher` 引用；Rust 端 Dispatcher trait
/// 尚未实现，故当前 struct 仅持有配置。`process` 方法接受 dispatcher 参数，
/// 等 trait 落地后填入签名即可。
#[derive(Debug, Clone, Default)]
pub struct Loopback {
    config: Config,
}

impl Loopback {
    /// 按 protobuf 配置创建 loopback 处理器。
    ///
    /// 对应 Go `Loopback.init(config, dispatcher)`。Go 同时持有 dispatcher 引用，
    /// Rust 端 Dispatcher trait 未实现，这里只保存配置；dispatch 由 `process` 参数传入。
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    /// 获取配置中指定的入站 tag（用于回环到本机对应入站处理器）。
    ///
    /// 对应 Go `l.config.InboundTag` 的访问。
    pub fn inbound_tag(&self) -> &str {
        &self.config.inbound_tag
    }

    /// 获取持有配置的不可变引用。
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// 校验目标是否有效。
    ///
    /// 对应 Go `Process` 中的前置校验：`if !ob.Target.IsValid() { return TargetNotSpecified }`。
    /// 此处把可独立测试的校验逻辑提取出来，不依赖 session/transport。
    ///
    /// 调用方应在调用未来的 `process` 之前先用此方法验证目标。
    pub fn validate_target(target_specified: bool) -> Result<(), LoopbackError> {
        if target_specified { Ok(()) } else { Err(LoopbackError::TargetNotSpecified) }
    }
}

// ========== 切片2: LoopbackHandler ==========

/// 'static + Send boxed future，与 [`DispatchHandler::dispatch`] 返回类型对齐。
pub type LoopbackFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Loopback dispatcher 注入点。
///
/// 对应 Go `routing.Dispatcher` 接口。Loopback 需要把 outbound 链接重新注入到 dispatcher，
/// 由 dispatcher 回环到指定的本机 inbound tag。
///
/// 切片2 仅定义 trait + 测试 mock；真实实现由 `xray-app-dispatcher` 切片3 提供
/// （DefaultDispatcher 需要暴露 dispatch_loopback(tag, link) API）。
pub trait LoopbackSink: Send + Sync + Debug {
    /// 把 link 连同重分发 access 上下文交回 dispatcher。
    ///
    /// 对应 Go `dispatcherInstance.DispatchLink(ctx, destination, link)`（ctx 内含
    /// 浅拷贝 Inbound + 全新 Content）。`access` 已由 [`LoopbackHandler`] 按 Go
    /// `Process` 语义整形（inbound tag 替换 + `SkipDNSResolve=true`），sink 原样
    /// 下传 dispatch——不再自造 `{inbound_tag, ..Default}` 丢源上下文（GH #435）。
    fn dispatch_loopback(
        &self,
        destination: xray_common::net::destination::Destination,
        sniffing: SniffingRequest,
        link: xray_transport::link::Link,
        access: xray_app_dispatcher::AccessContext,
    ) -> LoopbackFuture<Result<(), LoopbackError>>;
}

/// Loopback 出站 handler：把出站链接回环到指定的本机入站 tag。
///
/// 对应 Go `proxy/loopback.Loopback`（实现 `proxy.Outbound` 接口）。
///
/// Go 版本持有 `routing.Dispatcher`；Rust 切片2 用 [`LoopbackSink`] trait 抽象，
/// 切片3 在 DefaultDispatcher 上实现该 trait 并注入。
pub struct LoopbackHandler {
    tag: String,
    inbound_tag: String,
    /// Go loopback.go:18 `sniffingRequest`：init 时由 config.Sniffing 构建
    /// （loopback.go:56-62），重分发时注入；未配置 = default（不嗅探）。
    sniffing: SniffingRequest,
    /// dispatcher 注入点；None 时 dispatch 显式报错（装配缺失，见 dispatch 文档）。
    sink: Option<Arc<dyn LoopbackSink>>,
}

impl Debug for LoopbackHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackHandler")
            .field("tag", &self.tag)
            .field("inbound_tag", &self.inbound_tag)
            .field("has_sink", &self.sink.is_some())
            .field("sniffing_enabled", &self.sniffing.enabled)
            .finish()
    }
}

impl LoopbackHandler {
    /// 以 tag + inbound_tag 构造（唯一构造面）。
    ///
    /// 对应 Go `Loopback.init(config, dispatcher)` 的 tag 半边：dispatcher（本仓
    /// [`LoopbackSink`]）后置由 [`Self::with_sink`] 注入，sniffing 由
    /// [`Self::with_sniffing_request`] 注入（`Config.Sniffing` 的 proto→
    /// `SniffingRequest` 转换权威在 xray-core wiring；本 crate 不持有 proto 解析）。
    #[must_use]
    pub fn with_inbound_tag(tag: impl Into<String>, inbound_tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            inbound_tag: inbound_tag.into(),
            sniffing: SniffingRequest::default(),
            sink: None,
        }
    }

    /// 注入 dispatcher sink（切片3 由 DefaultDispatcher 调用）。
    #[must_use]
    pub fn with_sink(mut self, sink: Arc<dyn LoopbackSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// 附加嗅探请求（对应 Go `Loopback.init` loopback.go:56-62：config.Sniffing
    /// 启用时 BuildSniffingRequest 注入重分发，否则零值）。
    #[must_use]
    pub fn with_sniffing_request(mut self, sniffing: SniffingRequest) -> Self {
        self.sniffing = sniffing;
        self
    }

    /// 获取本 handler 的 tag。
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// 获取本 handler 回环的目标 inbound tag。
    pub fn inbound_tag(&self) -> &str {
        &self.inbound_tag
    }

    /// 是否已注入 dispatcher sink。
    pub fn has_sink(&self) -> bool {
        self.sink.is_some()
    }
}

impl LoopbackHandler {
    /// GH #435：Go `(*Loopback).Process`（loopback.go:20-49）语义——
    /// 1. 目标校验（Go `ob.Target.IsValid()` → TargetNotSpecified）
    /// 2. inbound 浅拷贝**只换 Tag**（from/email/level/local/vless_route/ raw-splice
    ///    等全保留——路由的 source-IP/user/策略匹配不再失效）
    /// 3. Content 全新：`SkipDNSResolve = true` + 本 handler 的 sniffing
    /// 4. 分发失败可观测：sink Err 时 link 已随 dispatcher 关闭（两端 EOF 即 失败信号）+ error
    ///    留痕，不再伪装成成功分发。
    fn process(
        &self,
        dest: &xray_common::net::destination::Destination,
        link: xray_transport::link::Link,
        origin: xray_app_dispatcher::AccessContext,
    ) -> LoopbackFuture<()> {
        let sink = self.sink.clone();
        let inbound_tag = self.inbound_tag.clone();
        let sniffing = self.sniffing.clone();
        let dest = dest.clone();
        Box::pin(async move {
            // Go loopback.go:22-24：目标无效先拒（复用既有 validate_target 助手，
            // GH #435 ⑤；Rust 地址有效性映射见 `target_specified`）。
            if Loopback::validate_target(target_specified(&dest)).is_err() {
                LOOPBACK_LOG.error(format!(
                    "loopback target not specified: dropping connection inbound_tag={inbound_tag}"
                ));
                drop(link);
                return;
            }
            let Some(s) = sink else {
                // 装配缺失（生产 xray-core functions.rs 应注入 DispatcherLoopbackSink）；
                // 连接无处可去，显式 error 防静默黑洞（票 rdcc）。
                LOOPBACK_LOG.error(format!(
                    "loopback outbound dispatched without sink: dropping connection \
                     (assembly missing DispatcherLoopbackSink) inbound_tag={inbound_tag}"
                ));
                drop(link);
                return;
            };
            let access = xray_app_dispatcher::AccessContext {
                inbound_tag,
                skip_dns_resolve: true,
                ..origin
            };
            if let Err(e) = s.dispatch_loopback(dest, sniffing, link, access).await {
                LOOPBACK_LOG.error(format!("loopback dispatch failed, connection dropped: {e}"));
            }
        })
    }
}

/// `Loopback::process` 的目标有效性判据。
///
/// Go 的 `Destination.IsValid()` 只查 `Network != Unknown`；Rust 的 [`Network`]
/// 无 Unknown 变体 ⇒ 严格映射恒真，guard 等于空转。这里取唯一实际可能的
/// 「未指定」形态：空域名（Go `TargetNotSpecified` 的意图），非空域/任意 IP
/// 一律放行。
fn target_specified(dest: &Destination) -> bool {
    dest.address().as_domain().is_none_or(|d| !d.is_empty())
}

impl DispatchHandler for LoopbackHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    /// 接收 outbound 链接，回环到指定的本机 inbound tag。
    ///
    /// 对应 Go `(*Loopback).Process(ctx, link, _)` 的 ctx 无 inbound 兜底分支
    /// （loopback.go:38-43：`originInbound == nil` 时以零值 Inbound 起底，只带
    /// 新 Tag）。生产路由路径走 [`Self::dispatch_with_access`]。
    fn dispatch(
        &self,
        dest: &xray_common::net::destination::Destination,
        link: xray_transport::link::Link,
    ) -> LoopbackFuture<()> {
        self.process(dest, link, xray_app_dispatcher::AccessContext::default())
    }

    /// 生产路由入口：dispatcher 把原始 access 上下文传到这里（GH #435 ①）——
    /// 重分发保留全部入站元数据，只换 inbound tag。
    fn dispatch_with_access(
        &self,
        dest: &xray_common::net::destination::Destination,
        link: xray_transport::link::Link,
        access: xray_app_dispatcher::AccessContext,
    ) -> LoopbackFuture<()> {
        self.process(dest, link, access)
    }
}

// ========== OutboundDialer 实现已移除（GH #435 ③）==========
//
// 旧 `impl OutboundDialer for LoopbackHandler` 在 `dial` 内自造空 Link（两条
// 新 pipe）再回环——可以报告成功却零载荷，是误导性的不安全备用 API。生产装配
// 唯一把 Loopback 注册为 `DispatchHandler`（arm_builders::build_loopback_outbound，
// 原始 link 随 dispatch 进入回环），Go 侧也只有 `Process(ctx, link, _)` 一条
// 携带 link 的路径，故按票面直接移除而非重新设计签名。

// ========== InboundListener 实现（占位）==========

/// Loopback 是 outbound-only 协议（Go 版没有 inbound），
/// 但 InboundListener trait 仍需实现以满足注册要求。
/// start/close 为 no-op，port 返回 0。
#[async_trait]
impl InboundListener for LoopbackHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    /// Loopback 不监听端口，start 为 no-op。
    async fn start(&self) -> Result<(), InboundError> {
        Ok(())
    }

    /// Loopback 不监听端口，close 为 no-op。
    async fn close(&self) -> Result<(), InboundError> {
        Ok(())
    }

    /// Loopback 不监听端口，返回 0。
    fn port(&self) -> u16 {
        0
    }
}

#[cfg(test)]
mod tests {
    use xray_common::net::{
        address::Address as XrayAddress, destination::Destination, network::Network, port::Port,
    };

    use super::*;

    /// 测试用占位 Destination（loopback 不依赖 dest 内容）。
    fn dummy_dest() -> Destination {
        Destination::new(XrayAddress::from_ipv4_bytes([127, 0, 0, 1]), Port::new(0), Network::TCP)
    }

    fn cfg(tag: &str) -> Config {
        Config { inbound_tag: tag.to_string(), sniffing: None }
    }

    #[test]
    fn loopback_new_stores_tag() {
        let l = Loopback::new(cfg("my-inbound"));
        assert_eq!(l.inbound_tag(), "my-inbound");
    }

    #[test]
    fn loopback_default_has_empty_tag() {
        let l = Loopback::default();
        assert_eq!(l.inbound_tag(), "");
    }

    #[test]
    fn loopback_config_accessor() {
        let l = Loopback::new(cfg("tag-1"));
        assert_eq!(l.config().inbound_tag, "tag-1");
    }

    #[test]
    fn validate_target_accepts_specified() {
        assert!(Loopback::validate_target(true).is_ok());
    }

    #[test]
    fn validate_target_rejects_unspecified() {
        match Loopback::validate_target(false) {
            Err(LoopbackError::TargetNotSpecified) => {},
            other => panic!("expected TargetNotSpecified, got {other:?}"),
        }
    }

    #[test]
    fn loopback_clone_preserves_tag() {
        let l = Loopback::new(cfg("clone-me"));
        let l2 = l.clone();
        assert_eq!(l2.inbound_tag(), "clone-me");
    }

    #[test]
    fn loopback_with_empty_tag() {
        // 配置允许空 tag（构造时不校验，由调用方负责）
        let l = Loopback::new(Config { inbound_tag: String::new(), sniffing: None });
        assert_eq!(l.inbound_tag(), "");
    }

    // ========== 切片2: LoopbackHandler 测试 ==========

    /// Mock sink：记录最后一次收到的 inbound_tag + 调用计数。
    #[derive(Debug, Default)]
    struct MockSink {
        calls: std::sync::Arc<parking_lot::Mutex<Vec<String>>>,
    }

    impl LoopbackSink for MockSink {
        fn dispatch_loopback(
            &self,
            _destination: xray_common::net::destination::Destination,
            _sniffing: SniffingRequest,
            _link: xray_transport::link::Link,
            access: xray_app_dispatcher::AccessContext,
        ) -> LoopbackFuture<std::result::Result<(), LoopbackError>> {
            let calls = self.calls.clone();
            Box::pin(async move {
                calls.lock().push(access.inbound_tag);
                Ok(())
            })
        }
    }

    fn pipe_link() -> xray_transport::link::Link {
        let (r, _w) = xray_buf::pipe::new();
        let (_r2, w2) = xray_buf::pipe::new();
        xray_transport::link::Link::new(Box::new(r), Box::new(w2))
    }

    #[test]
    fn handler_with_inbound_tag_constructor() {
        let h = LoopbackHandler::with_inbound_tag("loopback-out", "target-in");
        assert_eq!(h.tag(), "loopback-out");
        assert_eq!(h.inbound_tag(), "target-in");
        assert!(!h.has_sink());
        assert!(!h.sniffing.enabled, "无 with_sniffing_request → 零值（不嗅探）");
    }

    #[test]
    fn handler_with_sink_marks_has_sink() {
        let sink = std::sync::Arc::new(MockSink::default());
        let h = LoopbackHandler::with_inbound_tag("lb", "in").with_sink(sink);
        assert!(h.has_sink());
    }

    #[tokio::test]
    async fn handler_dispatch_without_sink_logs_and_drops_link() {
        // 无 sink: dispatch 应不 panic，链接被 drop（reader/writer 关闭）。
        let h = LoopbackHandler::with_inbound_tag("lb", "target-in");
        let link = pipe_link();
        // dispatch 返回 future，await 不应 panic。
        h.dispatch(&dummy_dest(), link).await;
        // 到达这里即视为测试桩语义正常。
    }

    /// 记录 sink 收到的 sniffing.enabled（透传验证，票 rdcc）。
    #[derive(Debug, Default)]
    struct SniffCaptureSink {
        enabled: std::sync::Arc<parking_lot::Mutex<Vec<bool>>>,
    }

    impl LoopbackSink for SniffCaptureSink {
        fn dispatch_loopback(
            &self,
            _destination: xray_common::net::destination::Destination,
            sniffing: SniffingRequest,
            _link: xray_transport::link::Link,
            _access: xray_app_dispatcher::AccessContext,
        ) -> LoopbackFuture<std::result::Result<(), LoopbackError>> {
            let enabled = self.enabled.clone();
            Box::pin(async move {
                enabled.lock().push(sniffing.enabled);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn handler_dispatch_passes_sniffing_to_sink() {
        // 默认构造：sniffing disabled 透传（Go loopback.go:56-62 未配置 = 零值）。
        let sink = SniffCaptureSink::default();
        let enabled = sink.enabled.clone();
        let h = LoopbackHandler::with_inbound_tag("lb", "in").with_sink(std::sync::Arc::new(sink));
        h.dispatch(&dummy_dest(), pipe_link()).await;
        assert_eq!(enabled.lock().clone(), [false]);

        // with_sniffing_request：配置的请求透传给 sink（Go loopback.go:34）。
        let sink = SniffCaptureSink::default();
        let enabled = sink.enabled.clone();
        let req = SniffingRequest { enabled: true, ..Default::default() };
        let h = LoopbackHandler::with_inbound_tag("lb", "in")
            .with_sniffing_request(req)
            .with_sink(std::sync::Arc::new(sink));
        h.dispatch(&dummy_dest(), pipe_link()).await;
        assert_eq!(enabled.lock().clone(), [true]);
    }

    #[tokio::test]
    async fn handler_dispatch_with_sink_invokes_dispatch_loopback() {
        let calls = std::sync::Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let sink = std::sync::Arc::new(MockSink { calls: calls.clone() });
        let h = LoopbackHandler::with_inbound_tag("lb", "target-in").with_sink(sink);
        let link = pipe_link();
        h.dispatch(&dummy_dest(), link).await;
        let recorded = calls.lock().clone();
        assert_eq!(
            recorded,
            vec!["target-in".to_string()],
            "dispatch 必须恰好打一次 sink 且换到目标 tag"
        );
    }

    #[tokio::test]
    async fn handler_dispatch_multiple_calls_accumulate_in_sink() {
        let calls = std::sync::Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let sink = std::sync::Arc::new(MockSink { calls: calls.clone() });
        let h = LoopbackHandler::with_inbound_tag("lb", "in").with_sink(sink);
        for _ in 0..3 {
            h.dispatch(&dummy_dest(), pipe_link()).await;
        }
        assert_eq!(calls.lock().len(), 3);
    }

    #[test]
    fn handler_debug_format_includes_fields() {
        let h = LoopbackHandler::with_inbound_tag("tag1", "tag2");
        let s = format!("{h:?}");
        assert!(s.contains("LoopbackHandler"));
        assert!(s.contains("tag1"));
        assert!(s.contains("tag2"));
        assert!(s.contains("has_sink: false"));
    }

    // ========== GH #435：重分发 access 上下文 / 目标校验 / 失败可观测 ==========

    /// 捕获 sink 收到的完整 access（重分发整形结果）。
    #[derive(Debug, Default)]
    struct AccessCaptureSink {
        seen: std::sync::Arc<parking_lot::Mutex<Vec<xray_app_dispatcher::AccessContext>>>,
    }

    impl LoopbackSink for AccessCaptureSink {
        fn dispatch_loopback(
            &self,
            _destination: xray_common::net::destination::Destination,
            _sniffing: SniffingRequest,
            _link: xray_transport::link::Link,
            access: xray_app_dispatcher::AccessContext,
        ) -> LoopbackFuture<std::result::Result<(), LoopbackError>> {
            let seen = self.seen.clone();
            Box::pin(async move {
                seen.lock().push(access);
                Ok(())
            })
        }
    }

    /// GH #435 ① + ②：生产路由路径（dispatch_with_access）下，重分发 access
    /// **只换 inbound tag** + `skip_dns_resolve=true`，其余字段（源地址/认证
    /// 用户/level/local/vless_route/splice 信号）原样保留——Go loopback.go:26-44
    /// 浅拷贝 Inbound + 全新 Content 的等价形态。
    #[tokio::test]
    async fn dispatch_with_access_preserves_inbound_metadata() {
        let sink = AccessCaptureSink::default();
        let seen = sink.seen.clone();
        let h = LoopbackHandler::with_inbound_tag("lb", "target-in")
            .with_sink(std::sync::Arc::new(sink));
        let origin = xray_app_dispatcher::AccessContext {
            from: "10.0.0.9:5555".to_string(),
            email: "user@example.com".to_string(),
            inbound_tag: "client-in".to_string(),
            inbound_name: "vless".to_string(),
            level: 3,
            local: "1.1.1.1:443".to_string(),
            vless_route: 0xBEEF,
            skip_dns_resolve: false,
            can_splice_copy: 1,
            ..Default::default()
        };
        h.dispatch_with_access(&dummy_dest(), pipe_link(), origin).await;
        let snapshot = seen.lock();
        assert_eq!(snapshot.len(), 1, "恰好一次重分发");
        let a = &snapshot[0];
        assert_eq!(a.inbound_tag, "target-in", "inbound tag 必须替换为回环目标");
        assert!(a.skip_dns_resolve, "Go content.SkipDNSResolve=true 必须置位");
        assert_eq!(a.from, "10.0.0.9:5555", "源地址必须保留");
        assert_eq!(a.email, "user@example.com", "认证用户必须保留");
        assert_eq!(a.level, 3, "per-user policy level 必须保留");
        assert_eq!(a.inbound_name, "vless", "入站协议名必须保留");
        assert_eq!(a.local, "1.1.1.1:443", "入站本地地址必须保留");
        assert_eq!(a.vless_route, 0xBEEF, "vless 路由元数据必须保留");
        assert_eq!(a.can_splice_copy, 1, "splice 信号必须保留");
    }

    /// `dispatch()`（无 access 上下文）对应 Go `originInbound == nil` 兜底：
    /// 零值 Inbound 起底、只带新 Tag，但 SkipDNSResolve 仍置位。
    #[tokio::test]
    async fn dispatch_without_access_still_sets_skip_dns_and_tag() {
        let sink = AccessCaptureSink::default();
        let seen = sink.seen.clone();
        let h = LoopbackHandler::with_inbound_tag("lb", "target-in")
            .with_sink(std::sync::Arc::new(sink));
        h.dispatch(&dummy_dest(), pipe_link()).await;
        let snapshot = seen.lock();
        let a = &snapshot[0];
        assert_eq!(a.inbound_tag, "target-in");
        assert!(a.skip_dns_resolve);
    }

    /// GH #435 ⑤：目标未指定（空域名）必须在分发前拒绝——sink 不被调用，
    /// link 关闭（Go loopback.go:22-24 `TargetNotSpecified`）。
    #[tokio::test]
    async fn dispatch_rejects_unspecified_target_without_sink_call() {
        let calls = std::sync::Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let sink = std::sync::Arc::new(MockSink { calls: calls.clone() });
        let h = LoopbackHandler::with_inbound_tag("lb", "target-in").with_sink(sink);
        let bad = Destination::new(XrayAddress::new_domain(""), Port::new(0), Network::TCP);
        h.dispatch_with_access(&bad, pipe_link(), xray_app_dispatcher::AccessContext::default())
            .await;
        assert!(calls.lock().is_empty(), "目标未指定时不得触达 sink（Go TargetNotSpecified）");
    }

    #[test]
    fn outbound_tag_matches_handler_tag() {
        let h = LoopbackHandler::with_inbound_tag("my-tag", "in");
        assert_eq!(h.tag(), "my-tag");
    }

    #[tokio::test]
    async fn inbound_start_is_noop() {
        let h = LoopbackHandler::with_inbound_tag("lb", "in");
        assert!(h.start().await.is_ok());
    }

    #[tokio::test]
    async fn inbound_close_is_noop() {
        let h = LoopbackHandler::with_inbound_tag("lb", "in");
        assert!(h.close().await.is_ok());
    }

    #[test]
    fn inbound_port_is_zero() {
        let h = LoopbackHandler::with_inbound_tag("lb", "in");
        assert_eq!(h.port(), 0);
    }

    #[test]
    fn inbound_tag_matches_handler_tag() {
        let h = LoopbackHandler::with_inbound_tag("my-tag", "in");
        assert_eq!(h.tag(), "my-tag");
    }
}
