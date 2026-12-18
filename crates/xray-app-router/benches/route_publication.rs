//! GH #21/#3enes：Router 热路径发布原语对比——`RwLock<Arc<Snapshot>>`（现实现，
//! GH #112 单锁代快照）vs `arc_swap::ArcSwap<Snapshot>`。
//!
//! 语义等价：两臂持同一份不可变规则代（`Vec<Arc<Rule>>`），读者取代快照后
//! 锁外求值；写者构建新代后整体发布。测量面 = **快照获取 + 规则扫描**（一次
//! route decision 的同步部分），不含 DNS 解析等异步面。
//!
//! 复现（release 档）：
//! ```text
//! cargo bench -p xray-app-router --bench route_publication
//! ```
//!
//! 输出各配置 p50/p95/p99（ns）与 QPS；结论（保留 RwLock 还是切 ArcSwap）
//! 见交付报告——判据：ArcSwap 无实质尾延迟收益且引入新依赖即保留现实现。

// bench = 测量基建：裸时钟（测延迟）、裸线程（并发读者/写者）、直印（自报数）
// 是测量手段本身——与测试面 713x6 豁免同类（计时不得改语义）。
#![allow(clippy::print_stdout, reason = "bench 输出面（harness=false 自报数）")]
#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "bench 测量基建：Instant 测延迟、裸线程做并发读者/写者、println 自报数"
)]
#![allow(dead_code, reason = "对照组件按配置臂选择性使用")]

use std::{sync::Arc, time::Instant};

use arc_swap::ArcSwap;
use parking_lot::RwLock;

/// 简化规则：域名字面全匹配（Memory matcher 的 O(len) 语义近似）。
struct BenchRule {
    domain: String,
}

impl BenchRule {
    fn apply(&self, target: &str) -> bool {
        self.domain == target
    }
}

struct Snapshot {
    rules: Vec<Arc<BenchRule>>,
}

fn build_rules(n: usize, hit_pos: Option<usize>) -> Vec<Arc<BenchRule>> {
    (0..n)
        .map(|i| {
            let domain = if Some(i) == hit_pos {
                "hit.example.com".to_string()
            } else {
                format!("rule{i}.example.com")
            };
            Arc::new(BenchRule { domain })
        })
        .collect()
}

/// 现实现形状：`RwLock<Arc<Snapshot>>`。
struct RwLockRouter(RwLock<Arc<Snapshot>>);

impl RwLockRouter {
    fn pick(&self, target: &str) -> usize {
        // 生产 pick_route 同形：锁内仅 Arc 计数，锁外持代扫描。
        let snap = Arc::clone(&*self.0.read());
        snap.rules.iter().position(|r| r.apply(target)).unwrap_or(usize::MAX)
    }

    fn reload(&self, rules: Vec<Arc<BenchRule>>) {
        *self.0.write() = Arc::new(Snapshot { rules });
    }
}

/// 对照臂：`ArcSwap<Snapshot>`。
struct ArcSwapRouter(ArcSwap<Snapshot>);

impl ArcSwapRouter {
    fn pick(&self, target: &str) -> usize {
        let snap = self.0.load_full();
        snap.rules.iter().position(|r| r.apply(target)).unwrap_or(usize::MAX)
    }

    fn reload(&self, rules: Vec<Arc<BenchRule>>) {
        self.0.store(Arc::new(Snapshot { rules }));
    }
}

/// 单线程采样：返回排序后的延迟样本（ns）。
fn bench_single<R: Fn(&str) -> usize>(pick: &R, target: &str, iters: usize) -> Vec<u64> {
    // 预热（页/cache 驻留）。
    for _ in 0..iters / 10 {
        let _ = pick(target);
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        let _ = pick(target);
        samples.push(t.elapsed().as_nanos() as u64);
    }
    samples.sort_unstable();
    samples
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx]
}

const ITER_SINGLE: usize = 30_000;
/// 并发臂：每线程迭代数（8 读线程）。
const ITER_CONC: usize = 6_000;
/// 并发臂写者 reload 周期（≈ 每 5ms 一代，模拟 geodata 热更节奏）。
const RELOAD_PERIOD: std::time::Duration = std::time::Duration::from_millis(5);

fn report(label: &str, samples: &[u64]) {
    let p50 = percentile(samples, 0.50);
    let p95 = percentile(samples, 0.95);
    let p99 = percentile(samples, 0.99);
    let qps = 1e9 / p50 as f64;
    println!("{label:<58} p50={p50:>6}ns p95={p95:>7}ns p99={p99:>7}ns  ~{qps:>10.0} pick/s/core");
}

fn bench_ruleset_n(n: usize) {
    let rules = build_rules(n, Some(n / 2));
    let rw = RwLockRouter(RwLock::new(Arc::new(Snapshot { rules: rules.clone() })));
    let sw = ArcSwapRouter(ArcSwap::from_pointee(Snapshot { rules: rules.clone() }));

    report(
        &format!("[rwlock  single n={n} hit-mid]"),
        &bench_single(&|t| rw.pick(t), "hit.example.com", ITER_SINGLE),
    );
    report(
        &format!("[arcswap single n={n} hit-mid]"),
        &bench_single(&|t| sw.pick(t), "hit.example.com", ITER_SINGLE),
    );
}

fn bench_miss_n(n: usize) {
    let rules = build_rules(n, None);
    let rw = RwLockRouter(RwLock::new(Arc::new(Snapshot { rules: rules.clone() })));
    let sw = ArcSwapRouter(ArcSwap::from_pointee(Snapshot { rules }));
    report(
        &format!("[rwlock  single n={n} miss]"),
        &bench_single(&|t| rw.pick(t), "miss.example.com", ITER_SINGLE),
    );
    report(
        &format!("[arcswap single n={n} miss]"),
        &bench_single(&|t| sw.pick(t), "miss.example.com", ITER_SINGLE),
    );
}

/// 8 读线程 + 1 reload 写者（每 5ms 一代）：读侧 p50/p95/p99 与「读者见到的代数」。
fn bench_concurrent_with_reload(n: usize) {
    let rules = build_rules(n, Some(n / 2));
    let rw = Arc::new(RwLockRouter(RwLock::new(Arc::new(Snapshot { rules: rules.clone() }))));
    let sw = Arc::new(ArcSwapRouter(ArcSwap::from_pointee(Snapshot { rules })));

    for (name, make_router, reload) in [
        (
            "rwlock",
            Arc::new({
                let rw = Arc::clone(&rw);
                move |t: &str| rw.pick(t)
            }) as Arc<dyn Fn(&str) -> usize + Send + Sync>,
            Box::new({
                let rw = Arc::clone(&rw);
                move |g: usize| rw.reload(build_rules(n, Some(n / 2 + g % 2)))
            }) as Box<dyn Fn(usize) + Send>,
        ),
        (
            "arcswap",
            Arc::new({
                let sw = Arc::clone(&sw);
                move |t: &str| sw.pick(t)
            }),
            Box::new({
                let sw = Arc::clone(&sw);
                move |g: usize| sw.reload(build_rules(n, Some(n / 2 + g % 2)))
            }) as Box<dyn Fn(usize) + Send>,
        ),
    ] {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..8 {
            let router = Arc::clone(&make_router);
            let stop = Arc::clone(&stop);
            readers.push(std::thread::spawn(move || {
                let mut samples = Vec::with_capacity(ITER_CONC);
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let t = Instant::now();
                    let _ = router("hit.example.com");
                    samples.push(t.elapsed().as_nanos() as u64);
                }
                samples.sort_unstable();
                samples
            }));
        }
        let writer_stop = Arc::clone(&stop);
        let writer = std::thread::spawn(move || {
            let mut g = 0usize;
            while !writer_stop.load(std::sync::atomic::Ordering::Relaxed) {
                reload(g);
                g += 1;
                std::thread::sleep(RELOAD_PERIOD);
            }
            g
        });
        // 与单线程臂工作量近似：8 线程 × ITER_CONC。
        std::thread::sleep(std::time::Duration::from_millis((ITER_CONC as u64 * 8) / 200 + 200));
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let reloads = writer.join().unwrap();
        let mut all: Vec<u64> = readers.into_iter().flat_map(|h| h.join().unwrap()).collect();
        all.sort_unstable();
        report(&format!("[{name}   8readers+reload n={n} hit-mid, reloads={reloads}]"), &all);
    }
}

/// 写侧成本：整代构建 + 发布（100 规则），单线程，无读者。
fn bench_reload_write_cost() {
    let rw = RwLockRouter(RwLock::new(Arc::new(Snapshot { rules: Vec::new() })));
    let sw = ArcSwapRouter(ArcSwap::from_pointee(Snapshot { rules: Vec::new() }));
    let iters = 2_000;
    let mut rw_ns = Vec::with_capacity(iters);
    let mut sw_ns = Vec::with_capacity(iters);
    for i in 0..iters {
        let rules = build_rules(100, Some(i % 100));
        let t = Instant::now();
        rw.reload(rules.clone());
        rw_ns.push(t.elapsed().as_nanos() as u64);
        let t = Instant::now();
        sw.reload(rules);
        sw_ns.push(t.elapsed().as_nanos() as u64);
    }
    rw_ns.sort_unstable();
    sw_ns.sort_unstable();
    report("[rwlock  reload-publish n=100 (writer only)]", &rw_ns);
    report("[arcswap reload-publish n=100 (writer only)]", &sw_ns);
}

fn main() {
    println!("# GH #21/#3enes route-decision publication primitive A/B");
    println!(
        "# profile=bench(release) hit=字面全匹配中位位置 miss=全不中 concurrency=8 readers + 1 reload writer/5ms"
    );
    for n in [1usize, 10, 50, 100] {
        bench_ruleset_n(n);
    }
    for n in [10usize, 100] {
        bench_miss_n(n);
    }
    bench_concurrent_with_reload(100);
    bench_reload_write_cost();
}
