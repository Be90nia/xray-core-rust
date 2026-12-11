#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![cfg_attr(test, allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr))]
// 测试目标统一豁免（print 宏断言便利，bd g3cr 家规扩展）；spawn 走 xray_common::testing
// （L3 闸不豁免），生产禁令不受影响
#![warn(clippy::print_stdout, clippy::print_stderr)]
// 库代码禁直写控制台（诊断走 tracing）；豁免面见各文件 allow 与 clippy.toml 注释
//! xray-app-stats：统计应用服务（流量计数 / 在线 IP / pub-sub 通道）。
//!
//! 对应 Go `app/stats/`：
//! - `counter.go` → [`counter::Counter`]（AtomicI64，对应 `atomic.AddInt64/SwapInt64`）
//! - `online_map.go` → [`online_map::OnlineMap`]（refcount + 跳过 localhost）
//! - `channel.go` → [`channel::StatsChannel`]（有界准入队列 + 单 std worker 线程 fan-out）
//! - `stats.go` → [`manager::Manager`]（`RwLock<HashMap>`，含 Start/Close）
//! - `command/command.go` → [`command::DefaultStatsService`]（编排 + trait，gRPC 注册留给上层）
//! - `features/stats/stats.go` 接口层（[`xray_features::stats`]）已重写对齐 Go
//!
//! ## IO 边界范围（与 P4-4 proxyman 一致策略）
//!
//! - **业务核心**：Counter/OnlineMap/Channel/Manager 实现，完全独立可测
//! - **gRPC server 注册留 trait**：[`command::StatsService`] trait +
//!   [`command::DefaultStatsService`] 编排类，不引入 tonic（由 `xray-app-commander` 注册）
//! - **SysStatsProvider 注入**：生产实现是 [`sysstats::ProcessSysStatsProvider`] （真实进程 OS
//!   线程数 / RSS / 虚拟内存 + Tokio 运行时指标）。Go 的 `runtime.ReadMemStats` /
//!   `runtime.NumGoroutine` 在 Rust 无等价物，不可测字段由 [`sysstats::SysStatsCapabilities`]
//!   显式标注，绝不把占位 0 当实测值。
//!
//! ## 关键决策
//!
//! 1. **修正 features/stats.rs**：早期简化版 Counter::add/set 不返回值且缺
//!    OnlineMap/Channel；重写对齐 Go 语义（`add` 返回新值 = `atomic.AddInt64`，GH #358； `set`
//!    返回旧值 = `SwapInt64`）。`xray-app-dispatcher` 的 `Arc<dyn Counter>` 兼容（add
//!    调用忽略返回值）
//! 2. **Channel 准入/投递分离**（票 #353/#454）：单 std worker 线程 fan-out；发布端准入
//!    有界（blocking 模式阻塞调用线程直到有空位，非阻塞模式硬上限触顶返回 typed
//!    `Full`，绝不静默丢），订阅端投递满时等待、`close` 取消。worker 不依赖 Tokio runtime（`start`
//!    在无 runtime 下也真正建出 worker，票 #361）。
//! 3. **Manager 的 Start/Close 独立暴露**（不在 features::stats::Manager trait 中）： Go 通过
//!    features.Feature 嵌入，Rust 端 Manager trait 不含 Start/Close， 由本 crate Manager
//!    结构体额外提供方法
//! 4. **ChannelSubscriber 在 features 层定义**：所有 Channel 实现共用同一订阅句柄类型， 含
//!    `mpsc::Receiver<ChannelMessage>` + ID

pub mod channel;
pub mod command;
pub mod counter;
pub mod error;
pub mod manager;
pub mod online_map;
pub mod sysstats;

// Re-export 主要公共类型
pub use channel::{ChannelConfig, StatsChannel};
pub use command::{
    DefaultStatsService, GetAllOnlineUsersResponse, GetStatsOnlineIpListResponse, GetStatsRequest,
    GetStatsResponse, GetUsersStatsRequest, GetUsersStatsResponse, OnlineIpEntry,
    QueryStatsRequest, QueryStatsResponse, Stat, StatsCommandError, StatsService, SysStats,
    SysStatsProvider, TokioRuntimeStats, TrafficStat, UserStat,
};
pub use counter::Counter;
pub use error::StatsError;
pub use manager::Manager;
pub use online_map::OnlineMap;
pub use sysstats::{ProcessSysStatsProvider, SysStatsCapabilities};
// features 层 trait 透出
pub use xray_features::stats::{
    Channel, ChannelError, ChannelMessage, ChannelSubscriber, Counter as CounterTrait,
    Manager as ManagerTrait, ManagerError, OnlineMap as OnlineMapTrait, get_or_register_channel,
    get_or_register_counter, get_or_register_online_map, subscribe_runnable_channel,
    unsubscribe_closable_channel,
};
