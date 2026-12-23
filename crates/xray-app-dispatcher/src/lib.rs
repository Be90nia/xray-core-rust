#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![cfg_attr(test, allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr))] // 测试目标统一豁免（print 宏断言便利），生产禁令不受影响
#![warn(clippy::print_stdout, clippy::print_stderr)]
// 库代码禁直写控制台（诊断走 tracing）；豁免面见各文件 allow 与 clippy.toml 注释
//! 分发器应用服务（Go → Rust 翻译）
//!
//! 对应 Go 版本 `app/dispatcher/`。负责将入站连接按规则分发到出站处理器，
//! 含嗅探（sniff）逻辑、字节计数（stats）和 fake DNS 集成。
//!
//! ## 当前状态
//!
//! 业务核心（独立可测）：
//! - [`sniffer`] — `SniffResult` trait、`Sniffer` 编排框架、`CompositeSniffResult` 组合结果、
//!   `ProtocolSniffer` trait（各协议解析器由 `xray-core` 装配时注入）
//! - [`stats`] — `SizeStatWriter` / `SizeStatReader` 字节计数包装
//! - [`error`] — `DispatcherError` 错误类型
//!
//! IO 边界（trait + 真实实现）：
//! - [`default`] — `DefaultDispatcher`、`DispatchHandler`/`OutboundHandlerManager`/`RoutingRouter`
//!   trait。`dispatch`/`dispatch_link` 流程已实装（嗅探 + 路由 + 计数 + 兜底选择面）
//! - [`fakednssniffer`] — `FakeDnsEngine` trait、`FakeDnsSnifferFactory` 占位
//!
//! ## 关键决策
//!
//! 1. 不实现 `xray_features::routing::Router`：API 简化（`(dest, session) -> tag`）， Go 的
//!    `routing.Context` 含 source IP/user/protocol 等丰富字段。crate 内部定义 独立 `RoutingContext`
//!    trait 保持语义
//! 2. 协议嗅探器（HTTP/TLS/BitTorrent/QUIC/UTP）全 trait + NotImplemented stub
//! 3. 不直接依赖 xray-app-dns / xray-app-router，避免循环依赖，trait 在本 crate 定义

// 数据面分配纪律（P0 护栏，见本 crate clippy.toml）：测试编译单元统一豁免，
// 断言扁平化属测试便利；生产代码禁令不受影响。
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod admission;
pub mod config;
pub mod default;
pub mod drop_udp;
pub mod endpoint_override;
pub mod error;
pub mod fakednssniffer;
pub mod sniffer;
pub mod stats;
pub mod udp_session;

pub use admission::{DispatchLinkBudget, DispatchLinkPermit, link_reservation_bytes};
pub use config::{Config, SessionConfig};
pub use default::{
    AccessContext, AccessLogEntry, AccessLogSink, CachedReader, DefaultDispatcher, DialBridge,
    DispatchHandler, DispatcherContext, INBOUND_SPLICE, InboundSpliceMeta, OutboundHandlerManager,
    RoutingContext, RoutingRouter, SPLICE_ADMISSIONS, SimpleOhm,
};
pub use error::DispatcherError;
pub use fakednssniffer::{
    DnsThenOthersSniffResult, FakeDnsEngine, FakeDnsSniffResult, FakeDnsSnifferFactory,
};
pub use sniffer::{
    CompositeSniffResult, ProtocolSniffer, SniffError, SniffMetadataSource, SniffOutcome,
    SniffResult, Sniffer, SnifferIsProtoSubsetOf, SnifferResultComposite,
};
pub use stats::{SizeStatReader, SizeStatWriter, maybe_wrap_reader, maybe_wrap_writer};
pub use udp_session::UdpDispatchSession;
