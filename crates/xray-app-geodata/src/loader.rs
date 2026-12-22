//! 启动期 geodata 线程池化加载入口（xray-frame 契约任务书 P1-2 互喂试点）。
//!
//! 把启动期 CPU 密集的 dat 文件扫描 + protobuf 解码搬进 udf
//! [`PooledThreadPool`]（worker 内借缓冲 → 跑 → RAII 还），替代裸
//! `std::thread::spawn`。**硬边界**（契约明列）：只迁启动期文件加载 + 解码、
//! 启动期规则集构建、低频后台更新；数据面 IO / 握手热路径 / 持 socket 的
//! 任务一律禁入。
//!
//! 解码语义零改动：全部原样调用 [`xray_geodata::loader`] 既有公开函数
//! （[`find_into`] / [`find_geo_site_stream`]），本文件不含任何 wire/格式逻辑。
//! GH #429：扫描与 GeoSite 解码均为流式，不把整个 dat 文件读入内存。
//!
//! # 依赖形态（继承派生纪律）
//!
//! 池件直接白拿 udf：[`PooledThreadPool::new`] 组装 `ObjectPool`（缓冲）×
//! `ThreadPool`（worker）；本 crate 不复制任何池逻辑，只做编排（任务构造 /
//! 提交 / 串行收集）。

// 留主仓（方向件：内容域绑定）——壳编排的输入是 geodata dat 文件加载与 geoip/
// geosite 规则集构建，属文件/内容方向件（CLAUDE.md §3.5.3），不进 udf。

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::{
        Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

use prost::Message as _;
use skeleton_infra::{
    objpool::ObjectPool,
    pool::{RejectCause, RejectedTask, ThreadPool, ThreadPoolTuning},
    pooled_thread_pool::PooledThreadPool,
};
use xray_geodata::{
    GeoIp, GeoSite,
    loader::{LoaderError, find_geo_site_stream, find_into},
};

use crate::{
    config::GeodataAsset,
    downloader::AssetDownloader,
    error::GeodataError,
    swap::{self, Stage},
};

// PM 拍板（拍板清单 §2 P1-2.1）：固定默认值 + env 覆盖，不按核数动态取——
// 动态取值削弱可复现性，调参走 env 显式行为。
const DEFAULT_CORE: usize = 2;
const DEFAULT_MAX: usize = 2;
const DEFAULT_QUEUE_CAP: usize = 8;

/// 池参数 env 覆盖项：worker 保活数。
pub const ENV_CORE: &str = "XRAY_GEODATA_POOL_CORE";
/// 池参数 env 覆盖项：worker 上限（同时决定内存池缓冲上限）。
pub const ENV_MAX: &str = "XRAY_GEODATA_POOL_MAX";
/// 池参数 env 覆盖项：中央队列容量（溢出走 RejectedTask 退还，不 panic）。
pub const ENV_QUEUE_CAP: &str = "XRAY_GEODATA_POOL_QUEUE_CAP";

/// 池参数（`core` 保活 / `max` worker 上限 / `queue_cap` 排队上限）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PoolParams {
    core: usize,
    max: usize,
    queue_cap: usize,
}

/// 纯解析：env 覆盖 → 参数 + 告警（不碰真实环境，测试注入闭包）。
/// 非法/退化值（0、core>max）记告警并回落默认/修正——启动配置打错字不应
/// fail-fast 炸进程，但也不能静默吞掉。
fn parse_overrides(get: impl Fn(&str) -> Option<String>) -> (PoolParams, Vec<String>) {
    let mut warnings = Vec::new();
    let num = |name: &str, default: usize, warnings: &mut Vec<String>| -> usize {
        match get(name) {
            None => default,
            Some(raw) => match raw.trim().parse::<usize>() {
                Ok(v) if v > 0 => v,
                _ => {
                    warnings
                        .push(format!("invalid {name}={raw:?}; falling back to default {default}"));
                    default
                },
            },
        }
    };
    let core = num(ENV_CORE, DEFAULT_CORE, &mut warnings);
    let max = num(ENV_MAX, DEFAULT_MAX, &mut warnings);
    let queue_cap = num(ENV_QUEUE_CAP, DEFAULT_QUEUE_CAP, &mut warnings);
    let mut params = PoolParams { core, max, queue_cap };
    if params.core > params.max {
        warnings.push(format!(
            "{ENV_CORE}={} > {ENV_MAX}={}; clamping core to max",
            params.core, params.max
        ));
        params.core = params.max;
    }
    (params, warnings)
}

/// 池内缓冲类型（worker 借还的字节缓冲）。
type PoolBuf = Vec<u8>;
/// 组合池类型（udf `ObjectPool` × `ThreadPool` 互喂）。
type LoadPool = PooledThreadPool<PoolBuf>;

/// 互喂池：worker 内借缓冲 → 跑 → RAII 还。
///
/// **惰性建池**（bd caih2）：udf `ThreadPool::new` 在**构造期**即 spawn `core`
/// 个 OS 线程。本池的生产消费方为零 ⇒ 构造即空转 2 个线程（线程栈 + 调度
/// 开销，256MB 小机器上不值）。故改为**首次 submit 才建池**：无人用 ⇒ 零
/// 线程、零常驻资源；有人用 ⇒ worker 按需拉起，语义不变。
///
/// 构造参数逐项对应 udf 真实签名：
/// - `PooledThreadPool::new(buffers, threads)`
///   （`crates/udf-frame/skeleton-infra/src/pooled_thread_pool.rs`）
/// - `ObjectPool::new(max, idle_cap, factory)`（同目录 `objpool.rs`）
/// - `ThreadPool::new(ThreadPoolTuning)`（同目录 `pool.rs`）
/// - `ThreadPoolTuning::new(core, max, queue_cap)`（同上）
pub struct GeodataLoadPool {
    /// 池体：`None` = 尚未建池（⇒ 零 OS 线程）。
    ///
    /// 用 [`OnceLock`] 而非 [`std::sync::LazyLock`]：LazyLock 只有 `force()`
    /// （一调即初始化），**无法观测「尚未建池」**——而「未建池」正是本件的
    /// 关键状态（零线程判据 + `threads()/buffer_pool()` 返回 `None`）。初始化器
    /// 依赖运行期参数（`params`），非声明期常量。
    pool: OnceLock<LoadPool>,
    /// 建池参数（首次建池时读）。
    params: PoolParams,
    /// 已 shutdown（GH #722）：关闭后提交一律拒绝，绝不内联执行。
    closed: AtomicBool,
    /// 线性化「close 置闸 + shutdown」与「首次建池 + 提交」（GH #722：
    /// 避免关闭与未建池 submit 竞态——close 后绝不再建池/收任务）。
    lifecycle: StdMutex<()>,
}

/// [`GeodataLoadPool::submit`] 的拒绝原因。
#[derive(Debug)]
pub enum SubmitError {
    /// 池已 shutdown（GH #722）：关闭后不再受理任务，且不得为此建池。
    Closed,
    /// 池拒绝本次提交（队列满 / worker 创建失败），原始任务随
    /// [`RejectedTask`] 退还调用方。
    Rejected(RejectedTask),
}

impl GeodataLoadPool {
    /// 组装互喂池（**不建线程**：worker 首次 submit 时才拉起，见 `Self::pool`）。
    ///
    /// 非法参数（0 值 / `core > max` / `queue_cap == 0`）构造期 fail-fast
    /// panic（恒不合法 = 调用方 bug，同 udf 纪律）：udf 的同源校验在
    /// `ThreadPool::new` 内部（私有），惰性化后校验点前移至此，保持
    /// 「构造期即报错」语义不变。
    ///
    /// 缓冲池上限 = `max`：每 worker 至多持 1 块缓冲，恒不降级
    /// （ObjectPool `degraded` 只在误用时才可能非零）。
    pub fn new(core: usize, max: usize, queue_cap: usize) -> Self {
        assert!(core > 0, "GeodataLoadPool::new: core == 0 (no worker is a bug)");
        assert!(max > 0, "GeodataLoadPool::new: max == 0 (a pool that cannot run is a bug)");
        assert!(core <= max, "GeodataLoadPool::new: core > max (illegal tuning)");
        assert!(queue_cap > 0, "GeodataLoadPool::new: queue_cap == 0 (queue must have room)");
        Self {
            pool: OnceLock::new(),
            params: PoolParams { core, max, queue_cap },
            closed: AtomicBool::new(false),
            lifecycle: StdMutex::new(()),
        }
    }

    /// 池是否已进入 shutdown（关闭后不得再受理/内联执行任务）。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn lock_lifecycle(&self) -> StdMutexGuard<'_, ()> {
        self.lifecycle.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 取池体（首次调用才组装 ⇒ 首次组装才 spawn worker 线程）。
    fn pool(&self) -> &LoadPool {
        self.pool.get_or_init(|| {
            let buffers =
                Arc::new(ObjectPool::<PoolBuf>::new(self.params.max, self.params.max, Vec::new));
            let threads = ThreadPool::new(ThreadPoolTuning::new(
                self.params.core,
                self.params.max,
                self.params.queue_cap,
            ));
            PooledThreadPool::new(buffers, threads)
        })
    }

    /// 固定默认值 + env 覆盖装配（PM 拍板 §2 P1-2.1）。非法 env 值记
    /// `tracing::warn` 后回落默认，不 panic。
    pub fn from_env() -> Self {
        let (params, warnings) = parse_overrides(|k| std::env::var(k).ok());
        for w in &warnings {
            tracing::warn!("{w}");
        }
        Self::new(params.core, params.max, params.queue_cap)
    }

    /// 提交一个加载任务（worker 内借缓冲 → 跑 → RAII 还）。
    /// 返回 `Err(SubmitError)` = 池已关闭（GH #722，未建池也不得再建）或
    /// 提交侧拒绝（队列满/worker 创建失败，任务随 `Rejected` 原样退还），
    /// 不 panic。
    pub fn submit(&self, f: impl FnOnce(&mut Vec<u8>) + Send + 'static) -> Result<(), SubmitError> {
        let _lifecycle = self.lock_lifecycle();
        if self.closed.load(Ordering::SeqCst) {
            return Err(SubmitError::Closed);
        }
        self.pool().submit(f).map_err(SubmitError::Rejected)
    }

    /// 线程池管理面（resize / metrics / shutdown+join / 审计订阅）。
    ///
    /// `None` = 池尚未建（无消费方 ⇒ 零线程，见 `Self::pool`）。
    #[must_use]
    pub fn threads(&self) -> Option<&ThreadPool> {
        self.pool.get().map(|p| p.threads())
    }

    /// 缓冲池管理面（metrics / 直接借还）。`None` = 池尚未建。
    #[must_use]
    pub fn buffer_pool(&self) -> Option<&ObjectPool<PoolBuf>> {
        self.pool.get().map(|p| p.buffer_pool())
    }

    /// 停机面：停止接收新任务 → 排空已入队任务 → 等 worker 退役
    /// （契约坑约束 5：后台任务必托管）。幂等。未建池 ⇒ 空操作（零线程）。
    ///
    /// GH #722：置闸与「首次建池 + 提交」同锁线性化——close 返回后
    /// [`Self::submit`] 恒得 [`SubmitError::Closed`]，且不会再为本池起线程。
    /// 锁只护置闸/shutdown 信号（非阻塞），join 在锁外等待。
    pub fn shutdown_join(&self) {
        {
            let _lifecycle = self.lock_lifecycle();
            self.closed.store(true, Ordering::SeqCst);
            if let Some(p) = self.pool.get() {
                p.threads().shutdown();
            }
        }
        if let Some(p) = self.pool.get() {
            p.threads().join();
        }
    }

    /// 并行加载一批 (kind, file, code) 请求：全部提交（worker 内读 dat 文件
    /// 进借来的缓冲 → 原样调用 xray-geodata 解码）→ **串行收集**。
    ///
    /// - 提交侧队列满 = 该请求在本线程内联执行（CallerRuns 等价，有界不 panic）；
    /// - 单请求失败（文件缺/解码坏）不影响其他请求，按请求序返回各自结果；
    /// - 任务 panic 在池边界转成 [`LoaderError::WorkerPanicked`]（GH #412）：每个
    ///   被受理的任务恰好发布一个终态结果，调用线程不崩，其余任务照常收集。
    pub fn load_parallel(
        &self,
        datadir: &Path,
        reqs: &[LoadRequest],
    ) -> Vec<Result<LoadedEntry, LoaderError>> {
        self.load_parallel_with(datadir, reqs, Arc::new(run_load))
    }

    /// [`Self::load_parallel`] 的可注入内核：panic 回归测试注入会 panic 的 loader，
    /// 验证隔离与结果收集（生产调用方只用 `run_load`）。
    fn load_parallel_with(
        &self,
        datadir: &Path,
        reqs: &[LoadRequest],
        load: Arc<LoadFn>,
    ) -> Vec<Result<LoadedEntry, LoaderError>> {
        let (tx, rx) = mpsc::channel();
        let mut queued = 0usize;
        let mut inline: Vec<(usize, Result<LoadedEntry, LoaderError>)> = Vec::new();
        for (idx, req) in reqs.iter().enumerate() {
            let submitted = self.submit({
                let tx = tx.clone();
                let load = Arc::clone(&load);
                let datadir = datadir.to_path_buf();
                let req = req.clone();
                move |buf: &mut Vec<u8>| {
                    let _ = tx.send((idx, catch_load(load.as_ref(), &datadir, &req, buf)));
                }
            });
            match submitted {
                Ok(()) => queued += 1,
                Err(SubmitError::Closed) => {
                    inline.push((
                        idx,
                        Err(LoaderError::PoolUnavailable { message: "pool closed".into() }),
                    ));
                },
                Err(SubmitError::Rejected(rejected)) => {
                    // GH #722：queue-full 策略拒绝才 CallerRuns 内联；shutdown 后
                    // 或 worker 创建失败必须显式报错，绝不内联执行。
                    if self.is_closed() || matches!(rejected.cause(), RejectCause::SpawnFailed(_)) {
                        inline.push((
                            idx,
                            Err(LoaderError::PoolUnavailable {
                                message: format!("{:?}", rejected.cause()),
                            }),
                        ));
                    } else {
                        let mut scratch = Vec::new();
                        inline.push((idx, catch_load(load.as_ref(), datadir, req, &mut scratch)));
                    }
                },
            }
        }
        drop(tx);
        let mut slots: Vec<Option<_>> = (0..reqs.len()).map(|_| None).collect();
        for _ in 0..queued {
            // 通道提前关闭 = 有任务未发布终态（GH #412）：不 panic，缺项按结构化错误填。
            if let Ok((idx, r)) = rx.recv() {
                slots[idx] = Some(r);
            }
        }
        for (idx, r) in inline {
            slots[idx] = Some(r);
        }
        slots
            .into_iter()
            .map(|slot| {
                slot.unwrap_or_else(|| {
                    Err(LoaderError::WorkerPanicked {
                        message: "load task published no result".into(),
                    })
                })
            })
            .collect()
    }
}

/// 加载判型（Go 语义 `loadIP` / `loadSite` 的显式选择面）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadKind {
    /// geoip 条目 → [`LoadedEntry::Ip`]。
    Ip,
    /// geosite 条目 → [`LoadedEntry::Site`]。
    Site,
}

/// 一条启动期加载请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadRequest {
    pub kind: LoadKind,
    /// dat 文件名（如 `geoip.dat`），相对 `datadir`。
    pub file: String,
    /// 国家/地区代码（如 `CN`）。
    pub code: String,
}

/// 加载结果（判型同请求 kind）。
#[derive(Debug, PartialEq)]
pub enum LoadedEntry {
    Ip(GeoIp),
    Site(GeoSite),
}

/// 单条加载函数签名（[`GeodataLoadPool::load_parallel`] 的可注入内核，GH #412 测试用）。
type LoadFn =
    dyn Fn(&Path, &LoadRequest, &mut Vec<u8>) -> Result<LoadedEntry, LoaderError> + Send + Sync;

/// 单条加载：流式扫描 dat 文件（GH #429：不整文件读入内存）。
/// GeoIP 只把**选中条目**的字节读进借来的缓冲（`buf` 由 PooledThreadPool worker
/// 借出，RAII 自动还）后解码；GeoSite 走边解码边过滤的流式路径，连条目原文都不
/// 物化。
fn run_load(
    datadir: &Path,
    req: &LoadRequest,
    buf: &mut Vec<u8>,
) -> Result<LoadedEntry, LoaderError> {
    let path = xray_common::platform::resolve_geodata_file(datadir, &req.file);
    let mut f = std::fs::File::open(path)?;
    match req.kind {
        LoadKind::Ip => {
            find_into(&mut f, &req.code, true, buf)?;
            GeoIp::decode(buf.as_slice()).map(LoadedEntry::Ip).map_err(LoaderError::from)
        },
        LoadKind::Site => find_geo_site_stream(&mut f, &req.code, "").map(LoadedEntry::Site),
    }
}

/// 池任务 panic 隔离（GH #412）：在任务边界把 panic 转成 typed 错误，保证每个
/// 被受理的任务恰好发布一个终态结果（Ok / Err / Panicked）。
fn catch_load(
    load: &LoadFn,
    datadir: &Path,
    req: &LoadRequest,
    buf: &mut Vec<u8>,
) -> Result<LoadedEntry, LoaderError> {
    catch_unwind(AssertUnwindSafe(|| load(datadir, req, buf))).unwrap_or_else(|payload| {
        Err(LoaderError::WorkerPanicked { message: crate::error::panic_message(payload.as_ref()) })
    })
}

/// 下载任务的 panic 隔离（GH #412）：同 [`catch_load`]，转成 [`GeodataError`]。
fn catch_stage(
    downloader: &dyn AssetDownloader,
    asset: &GeodataAsset,
) -> Result<Stage, GeodataError> {
    catch_unwind(AssertUnwindSafe(|| download_stage(downloader, asset))).unwrap_or_else(|payload| {
        Err(GeodataError::WorkerPanicked { message: crate::error::panic_message(payload.as_ref()) })
    })
}

/// 「并行下载 + 串行 swap」的下载半边（PM 拍板 §2 P1-2.2）：每个 asset 一个
/// 池任务（写各自 temp 文件），全部完成后由调用方走**串行**
/// [`crate::swap::swap_all`]——`swap_all` 的顺序交换与失败回滚原样不动。
/// 任一 asset 失败 → clean 已成功 stage 并返回首个（按 asset 序）错误，
/// 语义对齐串行 [`crate::downloader::download_assets`]。
pub fn download_assets_parallel(
    pool: &GeodataLoadPool,
    downloader: Arc<dyn AssetDownloader>,
    assets: &[GeodataAsset],
) -> Result<Vec<Stage>, GeodataError> {
    let (tx, rx) = mpsc::channel();
    let mut queued = 0usize;
    let mut inline: Vec<(usize, Result<Stage, GeodataError>)> = Vec::new();
    for (idx, asset) in assets.iter().enumerate() {
        let submitted = pool.submit({
            let tx = tx.clone();
            let downloader = Arc::clone(&downloader);
            let asset = asset.clone();
            move |_buf: &mut Vec<u8>| {
                // 下载走流式落盘，借来的缓冲闲置即还（factory 为空 Vec，零成本）。
                let _ = tx.send((idx, catch_stage(downloader.as_ref(), &asset)));
            }
        });
        match submitted {
            Ok(()) => queued += 1,
            Err(SubmitError::Closed) => {
                inline.push((
                    idx,
                    Err(GeodataError::Other(
                        format!("asset[{idx}] {:?}: pool unavailable: closed", asset.file).into(),
                    )),
                ));
            },
            Err(SubmitError::Rejected(rejected)) => {
                if pool.is_closed() || matches!(rejected.cause(), RejectCause::SpawnFailed(_)) {
                    inline.push((
                        idx,
                        Err(GeodataError::Other(
                            format!(
                                "asset[{idx}] {:?}: pool unavailable: {:?}",
                                asset.file,
                                rejected.cause()
                            )
                            .into(),
                        )),
                    ));
                } else {
                    let r = catch_stage(downloader.as_ref(), asset);
                    inline.push((idx, r));
                }
            },
        }
    }
    drop(tx);
    let mut slots: Vec<Option<_>> = (0..assets.len()).map(|_| None).collect();
    for _ in 0..queued {
        if let Ok((idx, r)) = rx.recv() {
            slots[idx] = Some(r);
        }
    }
    for (idx, r) in inline {
        slots[idx] = Some(r);
    }
    // GH #414：先收完全部结果，再决定成功/失败——不可在首个 Err 处提前返回，
    // 否则排在后面的成功 Stage 的 temp 文件会泄漏。
    let mut staged: Vec<Stage> = Vec::with_capacity(assets.len());
    let mut first_err: Option<GeodataError> = None;
    for (idx, slot) in slots.into_iter().enumerate() {
        // 缺项 = 任务未发布终态（GH #412）：结构化错误，不 expect panic。
        let result = slot.unwrap_or_else(|| {
            Err(GeodataError::WorkerPanicked {
                message: "download task published no result".into(),
            })
        });
        match result {
            Ok(stage) => staged.push(stage),
            Err(GeodataError::WorkerPanicked { message }) => {
                if first_err.is_none() {
                    first_err = Some(GeodataError::WorkerPanicked {
                        message: format!("asset[{idx}] {:?}: {message}", assets[idx].file),
                    });
                }
            },
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(GeodataError::Other(
                        format!("asset[{}] {:?}: {e}", idx, assets[idx].file).into(),
                    ));
                }
            },
        }
    }
    if let Some(err) = first_err {
        swap::clean(&staged);
        return Err(err);
    }
    Ok(staged)
}

/// 池任务体：与串行 [`crate::downloader::download_assets`] 共用
/// [`crate::downloader::stage_download`]（扩展名白名单 + Lua 守卫头 + 失败清 temp
/// 同一实现，禁第二套 staging）。
fn download_stage(
    downloader: &dyn AssetDownloader,
    asset: &GeodataAsset,
) -> Result<Stage, GeodataError> {
    // 共享 staging（#410）：Lua 守卫头 + 下载器 panic 隔离 + 失败清 temp 全在
    // `downloader::stage_download` 内（串行路径同源），本层只保留池侧 catch
    // （覆盖 `validate_extension` / `resolve_target` 阶段的 panic，#412）。
    crate::downloader::stage_download(downloader, asset)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "713x6：测试计时不得改语义（契约）——unique_dir/perf 断言取时保持原语义，时钟禁令只约束生产路径"
    )]
    use std::{path::PathBuf, time::Duration};

    use prost::Message;
    use xray_geodata::{Cidr, Domain, GeoIpList, GeoSiteList};

    use super::*;

    fn unique_dir(label: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "xray-app-geodata-loader-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// 合成 geoip.dat：`codes.len()` 条目 × 每条 `cidrs` 个网段（确定性的扫描负载）。
    fn make_geoip_dat(codes: usize, cidrs: usize) -> Vec<u8> {
        let mut list = GeoIpList::new();
        for c in 0..codes {
            let code = format!("c{c:03}");
            let mut entry = xray_geodata::GeoIp::new(&code);
            for k in 0..cidrs {
                let o = ((c * 7 + k * 13) % 251) as u8;
                entry = entry.with_cidr(Cidr::new(vec![10, o, o, o], 24));
            }
            list = list.with_entry(entry);
        }
        list.encode_to_vec()
    }

    fn make_geosite_dat(codes: usize, domains: usize) -> Vec<u8> {
        let mut list = GeoSiteList::new();
        for c in 0..codes {
            let code = format!("c{c:03}");
            let mut entry = xray_geodata::GeoSite::new(&code);
            for k in 0..domains {
                entry = entry.with_domain(Domain::domain(&format!("d{c:03}-{k:03}.example")));
            }
            list = list.with_entry(entry);
        }
        list.encode_to_vec()
    }

    fn fixture_dir(label: &str, codes: usize, cidrs: usize, domains: usize) -> PathBuf {
        let dir = unique_dir(label);
        std::fs::write(dir.join("geoip.dat"), make_geoip_dat(codes, cidrs)).unwrap();
        std::fs::write(dir.join("geosite.dat"), make_geosite_dat(codes, domains)).unwrap();
        dir
    }

    fn reqs_per_file(codes: usize, per_file: usize) -> Vec<LoadRequest> {
        (0..per_file)
            .flat_map(|i| {
                let code = format!("c{:03}", i * (codes / per_file));
                [
                    LoadRequest {
                        kind: LoadKind::Ip,
                        file: "geoip.dat".into(),
                        code: code.clone(),
                    },
                    LoadRequest { kind: LoadKind::Site, file: "geosite.dat".into(), code },
                ]
            })
            .collect()
    }

    /// caih2：`GeodataLoadPool` 构造期**不得起线程**——udf `ThreadPool::new`
    /// 在构造期即 spawn `core` 个 OS 线程，而本池的生产消费方为零 ⇒ 那 2 个
    /// 线程纯空转（线程栈 + 调度开销）。修复后：首次 submit 才建池。
    #[test]
    fn pool_spawns_no_threads_until_first_submit() {
        let idle = GeodataLoadPool::new(2, 2, 8);
        // 未提交 ⇒ 池未建 ⇒ 零线程、零缓冲池。
        assert!(idle.threads().is_none(), "构造池不得起线程（未提交即未建池）");
        assert!(idle.buffer_pool().is_none(), "构造池不得分配缓冲池");
        // 停机面在未建池时为空操作（不得 panic，也不得顺带把池建起来）。
        idle.shutdown_join();
        assert!(idle.threads().is_none(), "shutdown_join 不得建池");

        // 首次提交 ⇒ 建池 ⇒ worker 按需拉起（消费方真用时才付线程代价）。
        let pool = GeodataLoadPool::new(2, 2, 8);
        pool.submit(|_buf| {}).expect("首次提交必须被受理");
        let threads = pool.threads().expect("首次提交后池必须已建");
        assert!(threads.metrics().workers >= 1, "首次提交后必须有 worker 在跑");
        pool.shutdown_join();
    }

    #[test]
    fn parse_overrides_defaults_and_invalid_fallback() {
        let (p, warnings) = parse_overrides(|_| None);
        assert_eq!(p.core, 2);
        assert_eq!(p.max, 2);
        assert_eq!(p.queue_cap, 8);
        assert!(warnings.is_empty());

        let (p, warnings) = parse_overrides(|k| {
            Some(match k {
                ENV_CORE => "0".into(),         // 退化值 → 默认 + 告警
                ENV_MAX => "abc".into(),        // 非数字 → 默认 + 告警
                ENV_QUEUE_CAP => " 16 ".into(), // 容忍空白
                _ => return None,
            })
        });
        assert_eq!((p.core, p.max, p.queue_cap), (2, 2, 16));
        assert_eq!(warnings.len(), 2, "0 与非数字各记一条: {warnings:?}");

        // core > max → clamp 修正 + 告警
        let (p, warnings) = parse_overrides(|k| {
            Some(match k {
                ENV_CORE => "4".into(),
                ENV_MAX => "2".into(),
                _ => return None,
            })
        });
        assert_eq!(p.core, 2);
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    // 本测试 fn 内 2 处 Instant::now（墙钟截止轮询，断言不放松）：测试理由归类，
    // Clock 注入待 bd 39hko。
    #[allow(clippy::disallowed_methods, reason = "测试：墙钟截止轮询断言，Clock 注入待 bd 39hko")]
    fn load_parallel_balances_borrow_and_return() {
        let dir = fixture_dir("balance", 8, 40, 40);
        let pool = GeodataLoadPool::new(2, 2, 8);
        let reqs = reqs_per_file(8, 4);
        let results = pool.load_parallel(&dir, &reqs);
        assert_eq!(results.len(), reqs.len());
        for (i, r) in results.iter().enumerate() {
            let entry = r.as_ref().unwrap_or_else(|e| panic!("req[{i}] failed: {e:?}"));
            match (&reqs[i].kind, entry) {
                (LoadKind::Ip, LoadedEntry::Ip(ip)) => assert_eq!(ip.code, reqs[i].code),
                (LoadKind::Site, LoadedEntry::Site(site)) => {
                    assert_eq!(site.code, reqs[i].code)
                },
                (kind, entry) => panic!("kind mismatch: {kind:?} vs {entry:?}"),
            }
        }
        // ① 提交 N 个任务后 degraded==0 且借还计数归零（RAII 归还）。
        pool.shutdown_join();
        // 泄漏判据 = 池宇宙账本闭合，不是「池长满」：ObjectPool 槽件只有三个
        // 去处——idle 槽 / guard 借出 / 降级直构（宇宙外、归还即释放，degraded
        // 计数，本负载容量=max 恒不触发）。borrowed==0
        // （两条 acquire 路径都先 note_borrow 再交 guard，guard 在途 ⟹
        // borrowed>0；join 后 worker 在 catch_unwind 内跑完任务才回环，guard
        // 必已 drop）+ dropped_overflow==0（无件离开池宇宙；本负载无 resize）
        // + idle≥1（至少一次完整借还闭环）⟹ idle == constructed，件件有账。
        // 原 `idle == max` 断的是懒创建池「必长满 2 件」：少核 CI 上 8 个微秒
        // 级任务被串行清空时第二件从未被创建（CI run 40054602144 /
        // 40161183439 的 borrowed=0 idle=1 max=2 = 健康终态，非泄漏）。墙钟
        // 截止轮询保留：真泄漏（borrowed 恒 >0 / dropped_overflow>0）到点必红，
        // 断言不放松。
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let m = pool.buffer_pool().expect("已提交任务 ⇒ 池已建").metrics();
            if m.core.borrowed == 0 && m.core.dropped_overflow == 0 && m.core.idle >= 1 {
                assert_eq!(m.degraded, 0, "容量=max 时不得出现降级直构");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "buffers not returned after shutdown_join: borrowed={} idle={} max={} \
                 dropped_overflow={} watermark={}",
                m.core.borrowed,
                m.core.idle,
                m.core.max,
                m.core.dropped_overflow,
                m.core.watermark
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #412：注入会 panic 的加载任务——批量不崩，panic 那条返回 typed
    /// `WorkerPanicked`，其余请求照常收集。
    #[test]
    fn load_parallel_converts_task_panic_to_typed_error() {
        let dir = fixture_dir("load-panic", 4, 20, 20);
        let pool = GeodataLoadPool::new(2, 2, 8);
        let reqs = reqs_per_file(4, 4);
        let load: Arc<LoadFn> = Arc::new(|datadir, req, buf| {
            if req.code == "c002" {
                panic!("deliberate loader panic");
            }
            run_load(datadir, req, buf)
        });
        let results = pool.load_parallel_with(&dir, &reqs, load);
        assert_eq!(results.len(), reqs.len());
        let mut panicked = 0;
        for (i, r) in results.iter().enumerate() {
            if reqs[i].code == "c002" {
                assert!(
                    matches!(
                        r,
                        Err(LoaderError::WorkerPanicked { message })
                            if message.contains("deliberate loader panic")
                    ),
                    "req[{i}] must be WorkerPanicked, got {r:?}"
                );
                panicked += 1;
            } else {
                assert!(r.is_ok(), "req[{i}] must still succeed: {r:?}");
            }
        }
        assert_eq!(panicked, 2, "c002 出现在两个文件里（geoip + geosite）");
        pool.shutdown_join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn task_panic_does_not_poison_pool_or_leak_buffer() {
        // ② 单任务 panic 不影响其他任务，RAII 归还仍发生（udf 侧已钉 guard
        // unwind 路径；此处验证编排层可用性不回退）。
        let dir = fixture_dir("panic", 4, 20, 20);
        let pool = GeodataLoadPool::new(1, 1, 8);
        let (tx, rx) = mpsc::channel();
        for i in 0..3 {
            let tx = tx.clone();
            let dir2 = dir.clone();
            pool.submit(move |buf: &mut Vec<u8>| {
                let req = LoadRequest {
                    kind: LoadKind::Ip,
                    file: "geoip.dat".into(),
                    code: format!("c{i:03}"),
                };
                let _ = tx.send(run_load(&dir2, &req, buf));
            })
            .unwrap();
        }
        pool.submit(move |_buf| panic!("deliberate task panic")).unwrap();
        drop(tx);
        let mut oks = 0;
        while let Ok(r) = rx.recv() {
            assert!(r.is_ok());
            oks += 1;
        }
        assert_eq!(oks, 3);
        // 池仍可用（shutdown 之前提交）
        let (tx2, rx2) = mpsc::channel();
        pool.submit(move |buf| {
            let _ = tx2.send(buf.capacity());
        })
        .expect("pool must stay usable after a task panic");
        pool.shutdown_join();
        let m = pool.buffer_pool().expect("已提交任务 ⇒ 池已建").metrics();
        assert_eq!(m.degraded, 0);
        assert_eq!(m.core.borrowed, 0, "panic task must still return its buffer");
        assert_eq!(m.core.idle, m.core.max);
        assert!(rx2.recv().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn queue_overflow_rejects_with_refundable_task() {
        // ④ 并发提交有界：queue_cap 溢出 → RejectedTask 退还，不 panic；
        // 退还任务可取回执行（Abort 语义）。
        let pool = GeodataLoadPool::new(1, 1, 1);
        let (started_tx, started_rx) = mpsc::channel();
        let (ack_tx, ack_rx) = mpsc::channel::<()>();
        pool.submit(move |_buf| {
            let _ = started_tx.send(());
            let _ = ack_rx.recv(); // 钉住唯一 worker
        })
        .unwrap();
        started_rx.recv_timeout(Duration::from_secs(5)).expect("first task must claim the worker");

        let (done_tx, done_rx) = mpsc::channel();
        let queued_tx = done_tx.clone();
        // 占满 queue_cap=1
        pool.submit(move |_buf| {
            let _ = queued_tx.send("queued");
        })
        .unwrap();
        // 溢出提交 → Err(RejectedTask)，任务退还
        let rejected = pool
            .submit(move |_buf| {
                let _ = done_tx.send("refunded-inline");
            })
            .expect_err("queue_cap=1 + busy worker must reject");
        let recovered = match rejected {
            SubmitError::Rejected(task) => task.into_task(),
            SubmitError::Closed => panic!("pool must not be closed here"),
        };

        drop(ack_tx);
        pool.shutdown_join();
        assert_eq!(done_rx.recv(), Ok("queued"));
        recovered(); // 退还任务由调用方处置：内联执行仍有效
        assert_eq!(done_rx.recv(), Ok("refunded-inline"));
        let m = pool.buffer_pool().expect("已提交任务 ⇒ 池已建").metrics();
        assert_eq!(m.degraded, 0);
        assert_eq!(m.core.borrowed, 0);
        assert_eq!(m.core.idle, m.core.max);
    }

    #[test]
    fn download_assets_parallel_mirrors_serial_semantics() {
        let dir = unique_dir("dl");
        let pool = GeodataLoadPool::new(2, 2, 8);
        let dl: Arc<dyn AssetDownloader> = Arc::new(CountingDownloader { root: dir.clone() });
        let assets = vec![
            GeodataAsset { url: "u1".into(), file: "a.dat".into() },
            GeodataAsset { url: "u2".into(), file: "b.dat".into() },
        ];
        let staged = download_assets_parallel(&pool, Arc::clone(&dl), &assets).unwrap();
        assert_eq!(staged.len(), 2);
        for s in &staged {
            assert!(s.temp.exists());
        }
        // 失败 asset → clean 本轮已成功 stage + 返回按 asset 序的首个错误
        //（独立目录，断言失败轮零残留）
        let dir2 = unique_dir("dl-fail");
        let dl2: Arc<dyn AssetDownloader> = Arc::new(CountingDownloader { root: dir2.clone() });
        let bad = vec![
            GeodataAsset { url: "u1".into(), file: "a.dat".into() },
            GeodataAsset { url: "boom".into(), file: "bad.dat".into() },
        ];
        let err = download_assets_parallel(&pool, dl2, &bad).unwrap_err();
        assert!(err.to_string().contains("bad.dat"), "{err}");
        let leftovers: Vec<_> = std::fs::read_dir(&dir2)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "tmp"))
            .collect();
        assert!(leftovers.is_empty(), "failed run must clean staged temps: {leftovers:?}");
        pool.shutdown_join();
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// GH #412：下载器 panic → 返回 typed `WorkerPanicked`，且已 stage 的 temp 全清。
    #[test]
    fn download_assets_parallel_converts_panicking_downloader_and_cleans_staged() {
        struct PanicDownloader {
            root: PathBuf,
        }
        impl AssetDownloader for PanicDownloader {
            fn download_to(&self, url: &str, temp: &Path) -> Result<(), GeodataError> {
                if url == "panic" {
                    panic!("deliberate downloader panic");
                }
                std::fs::write(temp, url.as_bytes()).unwrap();
                Ok(())
            }

            fn resolve_target(&self, file: &str) -> Result<PathBuf, GeodataError> {
                Ok(self.root.join(file))
            }
        }

        let dir = unique_dir("dl-panic");
        let pool = GeodataLoadPool::new(2, 2, 8);
        let dl: Arc<dyn AssetDownloader> = Arc::new(PanicDownloader { root: dir.clone() });
        let assets = vec![
            GeodataAsset { url: "u1".into(), file: "a.dat".into() },
            GeodataAsset { url: "panic".into(), file: "b.dat".into() },
        ];
        let err = download_assets_parallel(&pool, dl, &assets).expect_err("panic must not escape");
        assert!(
            matches!(
                &err,
                GeodataError::WorkerPanicked { message }
                    if message.contains("deliberate downloader panic")
            ),
            "{err:?}"
        );
        assert!(err.to_string().contains("b.dat"), "错误必须带 asset 定位: {err}");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "tmp"))
            .collect();
        assert!(leftovers.is_empty(), "failed run must clean staged temps: {leftovers:?}");
        pool.shutdown_join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #414：首个 asset 失败时，后续已成功的 temp 也必须全部清掉；多个
    /// 失败时返回按 asset 序的首个错误，与完成顺序无关。
    #[test]
    fn download_assets_parallel_cleans_later_successes_when_earlier_asset_fails() {
        let dir = unique_dir("dl-clean-late");
        let pool = GeodataLoadPool::new(2, 2, 8);
        let dl: Arc<dyn AssetDownloader> = Arc::new(CountingDownloader { root: dir.clone() });
        let assets = vec![
            GeodataAsset { url: "boom-first".into(), file: "a.dat".into() },
            GeodataAsset { url: "u2".into(), file: "b.dat".into() },
            GeodataAsset { url: "u3".into(), file: "c.dat".into() },
        ];
        let err = download_assets_parallel(&pool, dl, &assets).unwrap_err();
        assert!(err.to_string().contains("a.dat"), "{err}");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "tmp"))
            .collect();
        assert!(leftovers.is_empty(), "later successful stages leaked: {leftovers:?}");
        pool.shutdown_join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #410：Go `luaGuardHeader`（`12 01 00`）是 proto 未知字段，geodata 解析器
    /// 必须像 Go 一样跳过它 —— 守卫后的资产照常加载。
    #[test]
    fn guarded_dat_assets_load_like_go() {
        let dir = unique_dir("guarded");
        let mut geoip = crate::downloader::LUA_GUARD_HEADER.to_vec();
        geoip.extend_from_slice(&make_geoip_dat(2, 3));
        let mut geosite = crate::downloader::LUA_GUARD_HEADER.to_vec();
        geosite.extend_from_slice(&make_geosite_dat(2, 2));
        std::fs::write(dir.join("geoip.dat"), geoip).unwrap();
        std::fs::write(dir.join("geosite.dat"), geosite).unwrap();

        let pool = GeodataLoadPool::new(1, 1, 4);
        let reqs = vec![
            LoadRequest { kind: LoadKind::Ip, file: "geoip.dat".into(), code: "c000".into() },
            LoadRequest { kind: LoadKind::Site, file: "geosite.dat".into(), code: "c001".into() },
        ];
        let results = pool.load_parallel(&dir, &reqs);
        match &results[0] {
            Ok(LoadedEntry::Ip(ip)) => assert_eq!(ip.code, "c000"),
            other => panic!("guarded geoip 必须可加载: {other:?}"),
        }
        match &results[1] {
            Ok(LoadedEntry::Site(site)) => assert_eq!(site.code, "c001"),
            other => panic!("guarded geosite 必须可加载: {other:?}"),
        }
        pool.shutdown_join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #414：多个失败按 asset 输入序返回首个错误（与完成顺序无关）。
    #[test]
    fn download_assets_parallel_returns_first_error_in_input_order() {
        let dir = unique_dir("dl-first-err");
        let pool = GeodataLoadPool::new(2, 2, 8);
        let dl: Arc<dyn AssetDownloader> = Arc::new(CountingDownloader { root: dir.clone() });
        let assets = vec![
            GeodataAsset { url: "u0".into(), file: "ok0.dat".into() },
            GeodataAsset { url: "boom-first".into(), file: "first-bad.dat".into() },
            GeodataAsset { url: "boom-second".into(), file: "second-bad.dat".into() },
        ];
        let err = download_assets_parallel(&pool, dl, &assets).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("first-bad.dat"), "must return input-first error: {msg}");
        assert!(!msg.contains("second-bad.dat"), "must not return later error: {msg}");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "tmp"))
            .collect();
        assert!(leftovers.is_empty(), "staged temps leaked: {leftovers:?}");
        pool.shutdown_join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #722：close 后（即便从未建池）submit 拒绝且不得再起线程；
    /// load_parallel 同样逐项显式失败。
    #[test]
    fn closed_pool_rejects_submit_without_building_workers() {
        let pool = GeodataLoadPool::new(2, 2, 8);
        pool.shutdown_join();
        assert!(pool.threads().is_none(), "close before first submit must not build pool");
        assert!(matches!(pool.submit(|_| {}), Err(SubmitError::Closed)));
        assert!(pool.threads().is_none(), "rejected submit after close must not build pool");

        let reqs =
            vec![LoadRequest { kind: LoadKind::Ip, file: "geoip.dat".into(), code: "CN".into() }];
        let results = pool.load_parallel(Path::new("."), &reqs);
        assert_eq!(results.len(), 1);
        assert!(
            matches!(&results[0], Err(LoaderError::PoolUnavailable { message }) if message.contains("closed")),
            "{:?}",
            results[0]
        );
        assert!(pool.threads().is_none(), "closed load_parallel must not build pool");
    }

    /// 测试下载器：写 url 内容到 temp；url 含 "boom" 则失败。
    struct CountingDownloader {
        root: PathBuf,
    }
    impl AssetDownloader for CountingDownloader {
        fn download_to(&self, url: &str, temp: &Path) -> Result<(), GeodataError> {
            if url.contains("boom") {
                return Err(GeodataError::Other("boom asset".into()));
            }
            std::fs::write(temp, url.as_bytes()).unwrap();
            Ok(())
        }

        fn resolve_target(&self, file: &str) -> Result<PathBuf, GeodataError> {
            Ok(self.root.join(file))
        }
    }
}
