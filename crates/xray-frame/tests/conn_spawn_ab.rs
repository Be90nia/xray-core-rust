//! A/B 每连接建立成本（bd 34nb2）：旧路径 `PluginContext::spawn`（arm 域）vs
//! 新路径 `PluginContext::spawn_conn`（`ConnScope::child_of(arm)`）。
//!
//! 手动探针（`#[ignore]`）：
//! `cargo test -p xray-frame --test conn_spawn_ab -- --ignored --nocapture`
//! 交错多轮（A/B 反相成对），输出每连接成本与比值中位数；另测 child 槽表在
//! 峰值并发后回落（峰值=并发数，任务终局后全部归还）。

#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

struct CountingAlloc;
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: 仅转发 System 分配器并额外累加/扣减 live 字节计数（无指针语义改动）。
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            LIVE_BYTES.fetch_add(new_size, Ordering::Relaxed);
            LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

use skeleton::{clock::SystemClock, config::StdEnv};
use xray_frame::{PluginContext, logging::LogFacade, scope::ArmScope};

fn make_ctx() -> (Arc<ArmScope>, PluginContext) {
    let arm = ArmScope::new();
    let ctx = PluginContext::new(
        "conn-spawn-ab",
        Arc::clone(&arm),
        Arc::new(SystemClock),
        0x5151,
        Arc::new(StdEnv),
        serde_json::json!({}),
        LogFacade::new("conn-spawn-ab", vec![]),
        Arc::new(xray_frame::audit::AuditHandle::new(8)),
    );
    (arm, ctx)
}

const BATCH: usize = 500;

async fn run_old(ctx: &PluginContext) {
    let mut handles = Vec::with_capacity(BATCH);
    for _ in 0..BATCH {
        handles.push(ctx.spawn(async { tokio::task::yield_now().await }).expect("arm spawn"));
    }
    for h in handles {
        h.join().await.expect("old join");
    }
}

async fn run_new(ctx: &PluginContext) {
    let mut handles = Vec::with_capacity(BATCH);
    for _ in 0..BATCH {
        handles.push(ctx.spawn_conn(async { tokio::task::yield_now().await }).expect("conn spawn"));
    }
    for h in handles {
        h.join().await.expect("new join");
    }
}

fn median(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(|a, b| a.partial_cmp(b).expect("non-nan"));
    xs[xs.len() / 2]
}

#[tokio::test]
#[ignore = "A/B manual probe (wall clock); run with --ignored --nocapture"]
async fn conn_spawn_cost_old_vs_new() {
    let (_arm, ctx) = make_ctx();
    // warmup
    run_old(&ctx).await;
    run_new(&ctx).await;

    // 内存 A/B：64 条连接任务同时停在闸上时的 live heap 增量（峰值）与释放后残差。
    let (_, ctx_mem) = make_ctx();
    let n = 64usize;
    let old_gate = Arc::new(tokio::sync::Barrier::new(n + 1));
    let old_before = LIVE_BYTES.load(Ordering::Relaxed);
    let mut old_handles = Vec::with_capacity(n);
    for _ in 0..n {
        let gate = Arc::clone(&old_gate);
        old_handles.push(
            ctx_mem
                .spawn(async move {
                    gate.wait().await;
                })
                .expect("old spawn"),
        );
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    let old_peak = LIVE_BYTES.load(Ordering::Relaxed).saturating_sub(old_before);
    old_gate.wait().await;
    for h in old_handles {
        h.join().await.expect("old join");
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    let old_left = LIVE_BYTES.load(Ordering::Relaxed).saturating_sub(old_before);

    let new_gate = Arc::new(tokio::sync::Barrier::new(n + 1));
    let new_before = LIVE_BYTES.load(Ordering::Relaxed);
    let mut new_handles = Vec::with_capacity(n);
    for _ in 0..n {
        let gate = Arc::clone(&new_gate);
        new_handles.push(
            ctx_mem
                .spawn_conn(async move {
                    gate.wait().await;
                })
                .expect("new spawn"),
        );
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    let new_peak = LIVE_BYTES.load(Ordering::Relaxed).saturating_sub(new_before);
    new_gate.wait().await;
    for h in new_handles {
        h.join().await.expect("new join");
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    let new_left = LIVE_BYTES.load(Ordering::Relaxed).saturating_sub(new_before);
    println!(
        "live heap (64 parked conns): old peak={old_peak}B ({:.0} B/conn) left={old_left}B; new peak={new_peak}B ({:.0} B/conn) left={new_left}B",
        old_peak as f64 / n as f64,
        new_peak as f64 / n as f64
    );

    const ROUNDS: usize = 7;
    let mut old_us = Vec::with_capacity(ROUNDS);
    let mut new_us = Vec::with_capacity(ROUNDS);
    for round in 0..ROUNDS {
        let (t_old, t_new) = if round % 2 == 0 {
            let a = Instant::now();
            run_old(&ctx).await;
            let a = a.elapsed();
            let b = Instant::now();
            run_new(&ctx).await;
            (a, b.elapsed())
        } else {
            let b = Instant::now();
            run_new(&ctx).await;
            let b = b.elapsed();
            let a = Instant::now();
            run_old(&ctx).await;
            (a.elapsed(), b)
        };
        old_us.push(t_old.as_secs_f64() * 1e6 / BATCH as f64);
        new_us.push(t_new.as_secs_f64() * 1e6 / BATCH as f64);
        println!("round {round}: old={:.2}us/conn new={:.2}us/conn", old_us[round], new_us[round]);
    }
    let old_med = median(old_us.clone());
    let new_med = median(new_us.clone());
    let spread = |xs: &[f64]| {
        let med = median(xs.to_vec());
        xs.iter().map(|x| (x - med).abs() / med).fold(0.0_f64, f64::max)
    };
    println!(
        "median old={old_med:.2}us/conn new={new_med:.2}us/conn ratio={:.2}x max_dev old={:.1}% new={:.1}%",
        new_med / old_med,
        spread(&old_us) * 100.0,
        spread(&new_us) * 100.0
    );
}

#[tokio::test]
async fn conn_child_slots_return_to_free_after_tasks_complete() {
    let (arm, ctx) = make_ctx();
    let gate = Arc::new(tokio::sync::Barrier::new(17));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let gate = Arc::clone(&gate);
        handles.push(
            ctx.spawn_conn(async move {
                gate.wait().await;
            })
            .expect("conn spawn"),
        );
    }
    let gate_task = tokio::spawn({
        let gate = Arc::clone(&gate);
        async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            gate.wait().await;
        }
    });
    let (len, _) = arm.child_slot_stats();
    assert!(len >= 16, "peak concurrent connections register child slots: {len}");
    for h in handles {
        h.join().await.expect("conn join");
    }
    gate_task.await.expect("gate task");
    let (len_after, free) = arm.child_slot_stats();
    assert!(len_after >= 16);
    assert!(free >= 16, "all completed connection slots must be returned: ({len_after},{free})");
    assert_eq!(arm.in_flight(), 0, "no arm task leaked");
}
