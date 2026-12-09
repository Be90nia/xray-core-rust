//! 生产 [`SysStatsProvider`]：本进程/运行时的**实测**指标。
//!
//! 对应 Go `app/stats/command/command.go::GetSysStats`（`runtime.ReadMemStats` +
//! `runtime.NumGoroutine`）。Rust 没有等价的运行时对象，因此这里只报实测得到的字段，
//! 其余字段由 [`SysStatsCapabilities`] 显式标注为「不可测」——**0 表示不可测，不是测到 0**：
//!
//! | 协议字段 | Rust 来源 | 与 Go 的差异 |
//! |---|---|---|
//! | `NumGoroutine` | 进程 OS 线程数（Linux/Android `/proc/self/status`，Windows Toolhelp32 快照） | Go 数 goroutine，Rust 数 OS 线程；macOS/BSD 无免依赖 API → 不可测 |
//! | `Alloc` | 进程常驻内存 RSS（sysinfo） | Go 是 Go 堆上存活字节，Rust 无 allocator 计量 |
//! | `Sys` | 进程虚拟内存大小（sysinfo） | Go 是向 OS 申请的字节数 |
//! | `TotalAlloc`/`Mallocs`/`Frees`/`LiveObjects` | 不可测（需 jemalloc/mimalloc 计数钩子） | system malloc 无此 API |
//! | `NumGC`/`PauseTotalNs` | 不适用（Rust 无 GC） | 恒 0 |
//! | `Uptime` | 注入的单调时钟 | 一致 |
//!
//! `SysStatsResponse`（`protos/` 只读）没有能力位字段，故能力只走领域
//! [`SysStats::capabilities`](crate::command::SysStats) + 本文档：线上客户端仍会看到 0，
//! 「不是测到 0」的权威来源只有这里。

use std::{sync::Arc, time::Instant};

use skeleton::clock::{Clock, SystemClock};

use crate::command::{SysStats, SysStatsProvider, TokioRuntimeStats};

/// SysStats 各字段是否为本进程实测。
///
/// `false` 的字段恒为 0，语义是「不可测/不适用」；协议层（`SysStatsResponse`）没有
/// 承载能力位的字段，能力只在本进程内可见。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SysStatsCapabilities {
    /// `num_threads` 是进程 OS 线程数实测值。
    pub os_threads: bool,
    /// `alloc_bytes`/`sys_bytes` 是进程内存实测值（RSS / 虚拟内存）。
    pub process_memory: bool,
    /// `total_alloc_bytes`/`mallocs`/`frees`/`live_objects` 来自 allocator 计量
    /// （system malloc 下恒 `false`）。
    pub allocator_counters: bool,
    /// `num_gc`/`pause_total_ns`：Rust 无 GC，恒 `false`（0 = 不适用）。
    pub gc: bool,
}

/// 生产 SysStats 提供者：每次 `snapshot()` 实时采样。
///
/// 不持有后台任务、不在 Manager 锁内采集（一次采样 = 读一次 `/proc` 或一次
/// Toolhelp32 快照 + sysinfo 单进程刷新）。
pub struct ProcessSysStatsProvider {
    start_time: Instant,
    /// uptime 时间源；生产 `SystemClock`，测试可注入 `MockClock`。
    clock: Arc<dyn Clock>,
}

impl ProcessSysStatsProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// 注入时钟（`new` 缺省 `SystemClock`）；起点取自该钟。
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self { start_time: clock.now_instant(), clock }
    }

    /// 显式指定起始时刻（测试用）。
    #[must_use]
    pub fn with_start(start_time: Instant) -> Self {
        Self { start_time, clock: Arc::new(SystemClock) }
    }
}

impl Default for ProcessSysStatsProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl SysStatsProvider for ProcessSysStatsProvider {
    fn snapshot(&self) -> SysStats {
        let uptime = self
            .clock
            .now_instant()
            .checked_duration_since(self.start_time)
            .unwrap_or_default()
            .as_secs();
        let os_threads = os_thread_count();
        let (rss, virtual_memory) = process_memory();
        SysStats {
            uptime_seconds: u32::try_from(uptime).unwrap_or(u32::MAX),
            num_threads: os_threads.unwrap_or(0),
            alloc_bytes: rss.unwrap_or(0),
            sys_bytes: virtual_memory.unwrap_or(0),
            runtime: tokio_runtime_stats(),
            capabilities: SysStatsCapabilities {
                os_threads: os_threads.is_some(),
                process_memory: rss.is_some() && virtual_memory.is_some(),
                allocator_counters: false,
                gc: false,
            },
            ..SysStats::default()
        }
    }
}

/// 进程 OS 线程数。Linux/Android 读 `/proc/self/status` 的 `Threads:`。
#[cfg(any(target_os = "linux", target_os = "android"))]
fn os_thread_count() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| line.strip_prefix("Threads:"))?.trim().parse().ok()
}

/// 进程 OS 线程数。Windows 走 `Toolhelp32` 线程快照，按 owner PID 计数。
#[cfg(windows)]
fn os_thread_count() -> Option<u32> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        },
    };

    let pid = std::process::id();
    // SAFETY: 快照句柄由本函数创建并在所有返回路径上关闭；`entry` 是栈上按 API 要求
    // 置好 `dwSize` 的 THREADENTRY32，`&mut entry` 指向它自身。
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut count = 0_u32;
        let mut has_entry = Thread32First(snapshot, &mut entry) != 0;
        while has_entry {
            if entry.th32OwnerProcessID == pid {
                count += 1;
            }
            has_entry = Thread32Next(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
        Some(count)
    }
}

/// macOS/BSD 等：无免依赖的线程计数 API → 不可测。
#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
fn os_thread_count() -> Option<u32> {
    None
}

/// 本进程常驻内存（RSS）与虚拟内存大小，单位字节。
///
/// 只刷新本进程（不做全量进程扫描），一次 scrape 的成本与「取一次 RSS」同阶。
fn process_memory() -> (Option<u64>, Option<u64>) {
    let Ok(pid) = sysinfo::get_current_pid() else {
        return (None, None);
    };
    let mut system = sysinfo::System::new();
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[pid]),
        false,
        sysinfo::ProcessRefreshKind::nothing().with_memory(),
    );
    match system.process(pid) {
        Some(process) => (Some(process.memory()), Some(process.virtual_memory())),
        None => (None, None),
    }
}

/// 当前 Tokio 运行时指标；不在运行时上下文时 `None`。
fn tokio_runtime_stats() -> Option<TokioRuntimeStats> {
    let metrics = tokio::runtime::Handle::try_current().ok()?.metrics();
    Some(TokioRuntimeStats {
        workers: u32::try_from(metrics.num_workers()).unwrap_or(u32::MAX),
        alive_tasks: u64::try_from(metrics.num_alive_tasks()).unwrap_or(u64::MAX),
    })
}
