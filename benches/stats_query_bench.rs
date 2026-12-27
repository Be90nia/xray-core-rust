//! Stats 大 N 查询/聚合/Prometheus 导出基准（扫盲清单 2026-12-26 §2 面 3，
//! 建议票 P3）。
//!
//! 测量面（清单方案）：N={100,1k,10k} 计数器下的三案——
//! (a) `Manager::visit_counters` 全表扫描 + 值收集（QueryStats 大 N 快照形态）；
//! (b) `xray-app-metrics::aggregate_counters`（parse_counter_name + 三类聚合 +
//!     GH #387 other 命名空间）；
//! (c) `format_prometheus`（每 scrape 全量字符串构建）。
//!
//! Counter Add **不测**（AtomicI64 原子加，机械判定平凡，清单面 3 已收口）。
//! QueryStats 风暴吞吐归 mb8nk。结论限定「开启 stats 的部署」（默认关）。
//!
//! 判据（清单面 3）：ms 级缩放（线性 vs 非线性）。
//! 冒烟：`cargo bench -p xray-benchmarks --bench stats_query_bench -- --test`

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use xray_app_metrics::{StatsSnapshot, aggregate_counters, format_prometheus};
use xray_app_stats::{Manager, ManagerTrait as _};

/// Go `MetricsHandler` 口径的 4 段计数名（user 命名空间，parse_counter_name 可解析）。
fn counter_name(i: usize) -> String {
    format!("user>>>bench-user{i}@example.com>>>traffic>>>uplink")
}

/// 注册 N 个计数器并各赋非零值（快照读取才见真实数据面）。
fn manager_with(n: usize) -> Manager {
    let mgr = Manager::new_running();
    for i in 0..n {
        let c = mgr.get_or_register_counter(&counter_name(i)).expect("register");
        c.add(i as i64 % 1024);
    }
    mgr
}

fn bench_visit_counters(c: &mut Criterion) {
    for n in [100usize, 1_000, 10_000] {
        let mgr = manager_with(n);
        c.bench_function(&format!("stats_visit_counters_snapshot_{n}"), |b| {
            b.iter(|| {
                let mut out: Vec<(String, i64)> = Vec::with_capacity(n);
                mgr.visit_counters(&mut |name, counter| {
                    out.push((name.to_string(), counter.value()));
                    true
                });
                black_box(out.len())
            })
        });
    }
}

fn bench_aggregate(c: &mut Criterion) {
    for n in [100usize, 1_000, 10_000] {
        let mgr = manager_with(n);
        let mut names: Vec<(String, i64)> = Vec::with_capacity(n);
        mgr.visit_counters(&mut |name, counter| {
            names.push((name.to_string(), counter.value()));
            true
        });
        let refs: Vec<(&str, i64)> = names.iter().map(|(s, v)| (s.as_str(), *v)).collect();
        c.bench_function(&format!("stats_aggregate_counters_{n}"), |b| {
            b.iter(|| {
                let snap: StatsSnapshot = aggregate_counters(black_box(refs.iter().copied()));
                black_box(snap.user.len())
            })
        });
    }
}

fn bench_format_prometheus(c: &mut Criterion) {
    for n in [100usize, 1_000, 10_000] {
        let mgr = manager_with(n);
        let mut names: Vec<(String, i64)> = Vec::with_capacity(n);
        mgr.visit_counters(&mut |name, counter| {
            names.push((name.to_string(), counter.value()));
            true
        });
        let snap = aggregate_counters(names.iter().map(|(s, v)| (s.as_str(), *v)));
        c.bench_function(&format!("stats_format_prometheus_{n}"), |b| {
            b.iter(|| black_box(format_prometheus(black_box(&snap), None).len()))
        });
    }
}

criterion_group!(benches, bench_visit_counters, bench_aggregate, bench_format_prometheus);
criterion_main!(benches);
