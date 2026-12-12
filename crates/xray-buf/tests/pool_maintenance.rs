//! GH #480：全局分片池的有界维护——多线程归还与并发收缩，以及池锁不跨 await。
//!
//! 断言口径是**文档承诺的常驻上界**（[`max_retention_bytes`]：分片预算 + 每线程
//! TLS 配额），不是实现细节。

#![allow(
    clippy::disallowed_methods,
    reason = "并发回归测试：OS 线程与运行时构造是并发形态本身（库内测试经 lib.rs cfg_attr 统一豁免，集成测试需自登记）"
)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use xray_buf::alloc::{
    SHARD_POOL_BYTE_BUDGET, SWEEP_INTERVAL_MS, TIER_SIZES, TLS_BYTE_BUDGET, alloc,
    max_retention_bytes, release, stats, sweep_idle,
};

const THREADS: usize = 8;
const BLOCKS_PER_THREAD: usize = 64;

/// 收缩线程的停机闸：断言失败导致测试体提前 unwind 时，也保证自旋线程退出
/// （否则失败用例会留下一个满核自旋的泄漏线程拖垮同进程其余测试）。
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// GH #480 验收②：多线程归还与并发收缩交错时，进程聚合常驻仍不越文档上界。
///
/// 收缩线程按**注入时钟**推进（真实墙钟 60 s 一轮跑不进测试），每轮全部分片到期；
/// 8 线程各归还 64 块最大档（潜在 64 MiB ≫ 分片预算）⇒ 必然边撞上界边被收缩。
#[test]
fn multi_thread_release_under_concurrent_sweep_stays_within_bound() {
    let stop = Arc::new(AtomicBool::new(false));
    let sweeps = Arc::new(AtomicU64::new(0));

    let _stop_on_unwind = StopOnDrop(Arc::clone(&stop));
    let sweeper = {
        let stop = Arc::clone(&stop);
        let sweeps = Arc::clone(&sweeps);
        thread::spawn(move || {
            let mut now = 0u64;
            while !stop.load(Ordering::Relaxed) {
                now += SWEEP_INTERVAL_MS;
                sweep_idle(now);
                sweeps.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    let workers: Vec<_> = (0..THREADS)
        .map(|_| {
            thread::spawn(|| {
                // 先整批借、再整批还：单块「借-还」回环被 TLS LIFO 全额吸收，块根本
                // 进不了分片 ⇒ 上界断言空转。整批借出后 TLS 只收得下 1 块，余量必落分片。
                let bufs: Vec<_> = (0..BLOCKS_PER_THREAD).map(|_| alloc(TIER_SIZES[4])).collect();
                for b in bufs {
                    release(b);
                    // 归还途中即查：收缩与归还交错时，聚合常留在**任一时刻**都不得
                    // 越界（只在收尾查一次会被持续收缩掩盖）。
                    let s = stats();
                    assert!(
                        s.shard_bytes as usize <= SHARD_POOL_BYTE_BUDGET,
                        "分片常驻 {} 超分片预算 {SHARD_POOL_BYTE_BUDGET}",
                        s.shard_bytes
                    );
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().expect("归还线程不得 panic");
    }
    stop.store(true, Ordering::Relaxed);
    sweeper.join().expect("收缩线程不得 panic");

    assert!(sweeps.load(Ordering::Relaxed) > 0, "收缩必须真的与归还并发跑过");
    let s = stats();
    assert!(
        s.shard_bytes as usize <= SHARD_POOL_BYTE_BUDGET,
        "分片常驻 {} 超分片预算 {SHARD_POOL_BYTE_BUDGET}",
        s.shard_bytes
    );
    assert!(s.tls_bytes <= TLS_BYTE_BUDGET as u64, "本线程 TLS 超单线程配额");
    // worker 已退出 ⇒ 它们的 TLS 已随线程 drop；留出 sweeper + 主线程两份余量。
    assert!(
        (s.shard_bytes + s.tls_bytes) as usize <= max_retention_bytes(THREADS + 2),
        "进程聚合常驻 {} 超台账上界 {}",
        s.shard_bytes + s.tls_bytes,
        max_retention_bytes(THREADS + 2)
    );
}

/// GH #480 验收④：池锁只护状态提交，不跨 await——收缩与异步借还同跑不互锁。
///
/// current_thread 运行时上，只要有一把池锁被跨 `await` 持有，同线程另一任务就再也
/// 拿不到它 ⇒ 下方 timeout 必然失败。结构上 [`sweep_idle`] 是同步函数、且在解锁后
/// 才 drop 被裁下的块，故本测试同时钉住「锁内不还堆」。
#[test]
fn sweep_and_async_pool_traffic_share_pool_without_deadlock() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let outcome = rt.block_on(async {
        let traffic = tokio::spawn(async {
            for _ in 0..1024 {
                release(alloc(TIER_SIZES[1]));
                tokio::task::yield_now().await;
            }
        });
        let sweep = tokio::spawn(async {
            for round in 1..=64u64 {
                sweep_idle(round * SWEEP_INTERVAL_MS);
                tokio::task::yield_now().await;
            }
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            traffic.await.expect("借还任务不得 panic");
            sweep.await.expect("收缩任务不得 panic");
        })
        .await
    });
    assert!(outcome.is_ok(), "借还/收缩 10s 内未完成 ⇒ 池锁被跨 await 持有");
}
