#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![cfg_attr(test, allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr))] // 测试目标统一豁免（print 宏断言便利），生产禁令不受影响
#![warn(clippy::print_stdout, clippy::print_stderr)]
// 库代码禁直写控制台（诊断走 tracing）；豁免面见各文件 allow 与 clippy.toml 注释
//! # xray-features
//!
//! Feature trait 定义 + 各功能域 trait 抽象（dns / routing / inbound /
//! outbound / policy / stats / extension）。
//!
//! ## 与 Go `features/` 的边界
//!
//! - [`Feature`] + [`registry`] 对应 Go `features.Feature` 的注册/生命周期模型。
//! - [`inbound::InboundListener`] 与 [`outbound::OutboundDialer`] 是 Rust 特有的
//!   窄契约（监听生命周期 / 目标地址拨号），**不等价于** Go `features/inbound.Handler` 与
//!   `features/outbound.Handler`（后者携带 typed Receiver/Sender/Proxy settings 并通过
//!   `transport.Link` 双向分发）。
//! - Go 兼容的 handler facade 位于可依赖 `xray-transport::Link` 的上层 crate：
//!   `xray-app-proxyman::inbound::InboundHandler` /
//!   `xray-app-proxyman::outbound::OutboundHandler`（typed settings + Link dispatch）； 生产 Link
//!   分发的明确 owner 是 `xray-app-dispatcher::DispatchHandler` / `OutboundHandlerManager`。本
//!   crate 不反向依赖 `xray-transport`（保持依赖图无环）。
//!
//! 所有 trait 都是 `Send + Sync`，约定 Xray 多线程运行时安全共享。

// async-trait 展开对每个脱糖方法加 #[must_use]（其 expand.rs:69），clippy 1.99 起
// 将 Pin<Box<dyn Future>> 判为已 must_use → double_must_use 误报；宏行为非本 crate 可控。
#![allow(clippy::double_must_use)]

pub mod dns;
pub mod extension;
pub mod feature;
pub mod inbound;
pub mod outbound;
pub mod policy;
pub mod registry;
pub mod routing;
pub mod stats;

// 顶层 re-export：Feature trait + 全局工厂注册表。
pub use feature::{Feature, FeatureError, Result};
pub use registry::{FeatureFactory, create_feature, is_registered, register_feature};

pub mod deps;
pub use deps::{DepBag, OutboundTagSelector};
