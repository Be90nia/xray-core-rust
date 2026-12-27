#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![cfg_attr(test, allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr))]
// 测试目标统一豁免（print 断言便利）；spawn 走 xray_common::testing（L3
// 闸不豁免），生产禁令不受影响
#![warn(clippy::print_stdout, clippy::print_stderr)]
// 库代码禁直写控制台（诊断走 tracing）；豁免面见各文件 allow 与 clippy.toml 注释
//! # xray-proxy-anytls
//!
//! AnyTLS 协议层 wrapper——基于 [anytls-rs](https://crates.io/crates/anytls) 0.3.6。
//!
//! ## 协议本质
//!
//! AnyTLS 是社区协议，把代理流量伪装成标准 TLS 连接，缓解 TLS-in-TLS 指纹检测。
//! 协议层结构：
//! 1. 客户端建立 TLS 连接到服务端
//! 2. 客户端在 stream 首帧发送 SOCKS5 格式目标地址
//! 3. 双向透传
//!
//! 见 [anytls-go protocol.md](https://github.com/anytls/anytls-go)。
//!
//! ## 切片边界（批次 A · 协议层 wrapper）
//!
//! - [`client::AnytlsClient`] + [`client::AnytlsConn`]——客户端 outbound，dial 后返回 AsyncRead +
//!   AsyncWrite 的连接
//! - [`socks::SocksAddr`]——SOCKS5 ATYP+ADDR+PORT 编解码
//!
//! 未实现（留 dispatcher 接入后）：
//! - server 端 inbound（待 dispatcher 接入后做）

/// 读批窗口（F3 同型，12-26 读窗波口径）：anytls session 管道按 ≤8KiB PSH 帧
/// 到达，64KiB = 8 帧一批。配 `session_io::SessionReader` 的排水循环后，桥读腿
/// 一次 poll 即可凑满一批，配对裸 TCP 写腿的系统调用数随之同降。
/// 只影响读批容量，wire 上帧边界与填充行为零变化。
pub const READ_WINDOW: usize = 64 * 1024;

pub mod client;
pub mod dispatch_adapter;
pub mod dispatcher;
pub mod error;
pub mod inbound;
pub mod outbound;
// P2 批次 D 插件化：AnytlsPlugin + AnytlsLifecycle。
pub mod plugin;
pub mod server;
/// `Session` → AsyncRead/AsyncWrite 适配（服务端 Link 直连用，不对外）。
mod session_io;
pub mod socks;
pub mod uot;

pub use client::{AnytlsClient, AnytlsConn, ClientConfig};
pub use dispatch_adapter::DispatchUntilLinkClosed;
pub use dispatcher::{AnytlsConnection, make_dial_fn as make_anytls_dial_fn};
pub use error::{AnytlsError, Result};
pub use inbound::AnytlsInboundHandler;
pub use outbound::AnytlsOutboundHandler;
pub use plugin::{AnytlsLifecycle, AnytlsPlugin};
pub use server::AnytlsMockServer;
pub use socks::SocksAddr;
pub use uot::{LEGACY_MAGIC_ADDRESS, MAGIC_ADDRESS};
