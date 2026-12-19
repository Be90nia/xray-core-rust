//! DoQ 连接复用 benchmark（GH #13 / bd i3jdj）。
//!
//! 默认 `#[ignore]`；手动跑：
//! `cargo test --release -p xray-app-dns --test doq_reuse_bench -- --ignored --nocapture
//! --test-threads=1`
//!
//! 口径：
//! - 重复 cache-miss `send_query`（禁用缓存，仅 A 记录，A/AAAA 并发面由功能测试覆盖）。
//! - 共享连接（新实现，`DoqNameServer` 复用连接）vs 每查询 fresh `DoqNameServer` （旧实现等价面：旧
//!   `query_once` 每查询新建 endpoint + QUIC 握手，见 `git show
//!   e59b0516^:crates/xray-app-dns/src/nameserver/quic.rs`；fresh NS 走同一条 `query_once`
//!   路径，仅额外带一个 nameserver 构造，且构造在测量窗口外预创建）。
//! - 场景：localhost（无注入延迟）与 simulated RTT（握手 10ms + 应答 10ms = ~20ms RTT）。
//! - 指标：p50/p95/p99 延迟、handshakes/query（服务端 accepted connection 计数）、
//!   streams/query、CPU（进程 user+kernel 时间/查询）、alloc（进程级计数分配器/查询）。
//! - CPU/alloc 为进程级口径：含同进程 fake DoQ server 与 tokio 运行时开销；两实现同夹具，
//!   差值来自每查询 endpoint/握手生命周期（客户端 + 服务端握手）。

#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "DoQ 复用 benchmark：真实墙钟计时 + [BENCH] stdout 取证行 + 进程级计数分配器；生产代码不受此豁免"
)]

mod common;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use common::{FakeConfig, assert_v4_ok, make_ns, spawn_fake_server, v4_only};
use xray_app_dns::nameserver::{cached::CachedNameserver, quic::DoqNameServer};

struct CountingAlloc;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

// SAFETY: 委托 System 分配器并附加 Relaxed 原子计数；指针/布局契约由调用方与 System 保证。
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: 直接委托系统分配器，layout 由调用方保证合法。
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr/layout 来自本分配器经 System 的分配。
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: 同 alloc。
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        // SAFETY: ptr/layout 来自本分配器；new_size 由调用方保证。
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn snapshot_alloc() -> (u64, u64) {
    (ALLOCS.load(Ordering::Relaxed), ALLOC_BYTES.load(Ordering::Relaxed))
}

/// 进程级 CPU 时间（user+kernel）；非 Windows/Linux 平台返回 None。
#[cfg(windows)]
fn process_cpu_time() -> Option<Duration> {
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    fn to_ticks(ft: &FileTime) -> u64 {
        (u64::from(ft.high) << 32) | u64::from(ft.low)
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn GetProcessTimes(
            process: *mut std::ffi::c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
    }
    let mut creation = FileTime { low: 0, high: 0 };
    let mut exit = FileTime { low: 0, high: 0 };
    let mut kernel = FileTime { low: 0, high: 0 };
    let mut user = FileTime { low: 0, high: 0 };
    // SAFETY: 传到本进程伪句柄与栈上输出缓冲；返回值已检查。
    let ok = unsafe {
        GetProcessTimes(GetCurrentProcess(), &mut creation, &mut exit, &mut kernel, &mut user)
    };
    if ok == 0 {
        return None;
    }
    Some(Duration::from_nanos((to_ticks(&kernel) + to_ticks(&user)) * 100))
}

#[cfg(target_os = "linux")]
fn process_cpu_time() -> Option<Duration> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // field 3 = state -> index 0 after comm; utime = field 14 -> index 11, stime = 15 -> index 12.
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    // shortcut: 假设 USER_HZ=100（常见 Linux）；非 100Hz 内核只影响 CPU
    // 绝对值，两实现对照不受影响。
    Some(Duration::from_millis((utime + stime) * 10))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn process_cpu_time() -> Option<Duration> {
    None
}

#[derive(Clone, Copy)]
enum Kind {
    Shared,
    FreshPerQuery,
}

struct Sample {
    label: String,
    queries: usize,
    p50: Duration,
    p95: Duration,
    p99: Duration,
    handshakes_per_query: f64,
    streams_per_query: f64,
    cpu_total: Option<Duration>,
    cpu_per_query: Option<Duration>,
    allocs_per_query: f64,
    alloc_bytes_per_query: f64,
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn print_sample(s: &Sample) {
    let cpu = match (s.cpu_total, s.cpu_per_query) {
        (Some(total), Some(per)) => {
            format!("{:.1}us (total {:.1}ms)", per.as_secs_f64() * 1e6, total.as_secs_f64() * 1e3)
        },
        _ => "n/a".to_string(),
    };
    println!(
        "[BENCH] {:<44} n={} p50={:>10?} p95={:>10?} p99={:>10?} handshakes/q={:.3} streams/q={:.2} cpu/q={} allocs/q={:.1} alloc_bytes/q={:.0}",
        s.label,
        s.queries,
        s.p50,
        s.p95,
        s.p99,
        s.handshakes_per_query,
        s.streams_per_query,
        cpu,
        s.allocs_per_query,
        s.alloc_bytes_per_query,
    );
}

async fn measure(label: &str, kind: Kind, cfg: FakeConfig, queries: usize) -> Sample {
    let srv = spawn_fake_server(cfg).await;
    let timeout = Duration::from_secs(5);

    // 预热（不进统计；共享模式在同一 nameserver 上先建好连接）。
    let shared_ns = match kind {
        Kind::Shared => Some(make_ns(&srv, timeout)),
        Kind::FreshPerQuery => None,
    };
    match kind {
        Kind::Shared => {
            let ns = shared_ns.as_ref().expect("shared nameserver");
            for i in 0..5 {
                let out = ns.send_query(&format!("warm-{i}.example."), v4_only()).await;
                assert_v4_ok(&out, "warmup");
            }
        },
        Kind::FreshPerQuery => {
            for i in 0..5 {
                let ns = make_ns(&srv, timeout);
                let out = ns.send_query(&format!("warm-{i}.example."), v4_only()).await;
                assert_v4_ok(&out, "warmup");
            }
        },
    }

    let fresh_pool: Vec<Option<std::sync::Arc<DoqNameServer>>> = match kind {
        Kind::Shared => Vec::new(),
        Kind::FreshPerQuery => (0..queries).map(|_| Some(make_ns(&srv, timeout))).collect(),
    };

    let conns_before = srv.conns.load(Ordering::SeqCst);
    let streams_before = srv.streams.load(Ordering::SeqCst);
    let alloc_before = snapshot_alloc();
    let cpu_before = process_cpu_time();
    let wall_start = Instant::now();

    let mut latencies = Vec::with_capacity(queries);
    let mut fresh_iter = fresh_pool.into_iter();
    for i in 0..queries {
        let fqdn = format!("bench-{i}.example.");
        let started = Instant::now();
        let out = match kind {
            Kind::Shared => {
                shared_ns.as_ref().expect("shared nameserver").send_query(&fqdn, v4_only()).await
            },
            Kind::FreshPerQuery => {
                let ns =
                    fresh_iter.next().expect("pre-created nameserver").expect("nameserver slot");
                let out = ns.send_query(&fqdn, v4_only()).await;
                drop(ns);
                out
            },
        };
        let elapsed = started.elapsed();
        assert_v4_ok(&out, label);
        latencies.push(elapsed);
    }

    let wall = wall_start.elapsed();
    let alloc_after = snapshot_alloc();
    let cpu_after = process_cpu_time();
    let conns_after = srv.conns.load(Ordering::SeqCst);
    let streams_after = srv.streams.load(Ordering::SeqCst);
    drop(fresh_iter);
    drop(shared_ns);

    latencies.sort_unstable();
    let sample = Sample {
        label: label.to_string(),
        queries,
        p50: percentile(&latencies, 0.50),
        p95: percentile(&latencies, 0.95),
        p99: percentile(&latencies, 0.99),
        handshakes_per_query: (conns_after - conns_before) as f64 / queries as f64,
        streams_per_query: (streams_after - streams_before) as f64 / queries as f64,
        cpu_total: match (cpu_before, cpu_after) {
            (Some(b), Some(a)) => a.checked_sub(b),
            _ => None,
        },
        cpu_per_query: match (cpu_before, cpu_after) {
            (Some(b), Some(a)) => a.checked_sub(b).map(|d| d / queries as u32),
            _ => None,
        },
        allocs_per_query: (alloc_after.0 - alloc_before.0) as f64 / queries as f64,
        alloc_bytes_per_query: (alloc_after.1 - alloc_before.1) as f64 / queries as f64,
    };
    print_sample(&sample);
    println!(
        "[BENCH] {:<44} wall_total={:?} wall/q={:?}",
        sample.label,
        wall,
        wall / queries as u32
    );
    srv.assert_no_failures();
    sample
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "benchmark：手动 --ignored --nocapture 运行（release 推荐）"]
async fn doq_connection_reuse_bench() {
    let localhost = FakeConfig::default();
    let sim_rtt = FakeConfig {
        handshake_delay: Duration::from_millis(10),
        response_delay: Duration::from_millis(10),
        ..FakeConfig::default()
    };

    let _ = measure("shared/localhost", Kind::Shared, localhost.clone(), 300).await;
    let _ =
        measure("fresh-per-query/localhost (old-equivalent)", Kind::FreshPerQuery, localhost, 300)
            .await;
    let _ = measure("shared/sim-rtt-20ms", Kind::Shared, sim_rtt.clone(), 150).await;
    let _ =
        measure("fresh-per-query/sim-rtt-20ms (old-equivalent)", Kind::FreshPerQuery, sim_rtt, 150)
            .await;
}
