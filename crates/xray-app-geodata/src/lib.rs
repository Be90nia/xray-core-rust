#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![cfg_attr(test, allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr))] // 测试目标统一豁免（print 宏断言便利），生产禁令不受影响
#![warn(clippy::print_stdout, clippy::print_stderr)]
// 库代码禁直写控制台（诊断走 tracing）；豁免面见各文件 allow 与 clippy.toml 注释
//! xray-app-geodata crate.
//!
//! 对应 Go `app/geodata/`：cron 调度的 GeoIP/GeoSite 文件下载 + 原子 swap 更新。
//!
//! ## IO 边界
//!
//! - HTTP 下载 + dispatcher dial：[`downloader::AssetDownloader`] trait
//! - GeoIP/Site reload：[`downloader::GeodataReloader`] trait
//! - cron 调度：[`instance::Scheduler`] trait
//!
//! ## 核心业务
//!
//! - [`swap`] 模块：stage/swap/tx/clean 的 geodata 门面——语义唯一实现在 `xray_frame::reload`（B6
//!   收敛，禁本地第二份）；错误归一回 [`GeodataError`]
//! - [`downloader::reload_with_update`]：download → swap → reload → commit/rollback 编排
//! - [`instance::GeodataInstance`]：start/execute/close 生命周期

pub mod config;
pub mod downloader;
pub mod error;
pub mod feature;
pub mod instance;
pub mod loader;
pub mod scheduler;
pub mod swap;
mod timezone;
pub use config::{ALLOWED_ASSET_EXTENSIONS, GeodataAsset, GeodataConfig, migrate_geodata_url};
pub use downloader::{
    AssetDownloader, DefaultAssetDownloader, GeodataDialer, GeodataReloader, MAX_DOWNLOAD_SIZE,
    NoopReloader, RealAssetDownloader, ReloadListener, ReloadListenerGuard, clear_reload_listeners,
    download_assets, register_reload_listener, reload_listener_count, reload_with_update,
};
pub use error::{GeodataError, at_error, at_warning};
pub use feature::GeodataFeature;
pub use instance::{GeodataInstance, NoopScheduler, ScheduleHandle, Scheduler};
pub use loader::{
    GeodataLoadPool, LoadKind, LoadRequest, LoadedEntry, SubmitError, download_assets_parallel,
};
pub use scheduler::CronScheduler;
