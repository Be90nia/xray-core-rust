//! DNS 缓存命中微基准（扫盲清单 2026-12-26 §2 面 7 残余空白，建议票 P3）。
//!
//! 面 7 延迟族已判定解决（清单 §8：32k qps risk-test + 根因全族 CLOSED）；本
//! 文件只补命中微路径数字：
//! (a) `CacheController::find_records` 缓存命中（udf `SyncTtlCache` 底座，
//!     get 自带 LRU touch）——键轮转 vs 固定键 + miss 各一案；
//! (b) `CacheController::upsert` 写路径（复合写闸 + 事件广播发送端）；
//! (c) fakedns `Holder` 正查（get_fake_ip_for_domain 命中）与反查
//!     （get_domain_from_fake_dns），udf `LruCache`。
//!
//! 判据（清单面 7）：ns~µs 级命中。dns outbound 全链压测归 mb8nk。
//! 冒烟：`cargo bench -p xray-benchmarks --bench dns_cache_bench -- --test`

use std::{
    hint::black_box,
    net::IpAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use criterion::{Criterion, criterion_group, criterion_main};
use xray_app_dns::{
    cache_controller::CacheController,
    dnscommon::{fqdn, ip_record, rcode},
    fakedns::Holder,
};

/// 预填缓存键数（SpinTtlCache 16k 容量内的工作集口径）。
const KEYS: usize = 4_000;
const TTL: Duration = Duration::from_secs(300);

/// 预填 N 个 A 记录键的控制器。
fn filled_cache() -> (CacheController, Vec<String>) {
    let cc = CacheController::new("bench", false, true, 0, 0);
    let keys: Vec<String> = (0..KEYS).map(|i| fqdn(&format!("host{i}.example.com"))).collect();
    let now = Instant::now();
    for (i, key) in keys.iter().enumerate() {
        let rec = ip_record(
            i as u16,
            vec![IpAddr::V4(std::net::Ipv4Addr::new(10, (i / 256) as u8, (i % 256) as u8, 1))],
            TTL,
            rcode::NO_ERROR,
            now,
        );
        cc.upsert(key, true, rec);
    }
    (cc, keys)
}

fn bench_find_records(c: &mut Criterion) {
    let (cc, keys) = filled_cache();
    // 键轮转命中：覆盖 LRU touch 链路（工作集 4k 键循环）。
    let idx = AtomicUsize::new(0);
    c.bench_function("dns_cache_hit_rotating_4k", |b| {
        b.iter(|| {
            let i = idx.fetch_add(1, Ordering::Relaxed) % KEYS;
            black_box(cc.find_records(black_box(&keys[i])).is_some())
        })
    });
    // 固定键命中：热键反复查询形态。
    c.bench_function("dns_cache_hit_fixed_key", |b| {
        b.iter(|| black_box(cc.find_records(black_box(&keys[0])).is_some()))
    });
    // miss：不存在键的查表路径。
    c.bench_function("dns_cache_miss", |b| {
        b.iter(|| black_box(cc.find_records(black_box("miss.example.com")).is_none()))
    });
}

fn bench_upsert(c: &mut Criterion) {
    let (cc, keys) = filled_cache();
    let idx = AtomicUsize::new(0);
    c.bench_function("dns_cache_upsert_existing_key", |b| {
        b.iter(|| {
            let i = idx.fetch_add(1, Ordering::Relaxed) % KEYS;
            let rec = ip_record(
                1,
                vec![IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, (i % 254 + 1) as u8))],
                TTL,
                rcode::NO_ERROR,
                Instant::now(),
            );
            let _: () = cc.upsert(&keys[i], true, rec);
            black_box(())
        })
    });
}

fn bench_fakedns(c: &mut Criterion) {
    let holder = Holder::new_default().expect("fakedns holder");
    // 正查命中：预热一次后重复取（LruCache hit + 反查表已建）。
    let domain = "warm.example.com";
    let warm = holder.get_fake_ip_for_domain(domain);
    assert!(!warm.is_empty(), "fakedns warm-up must allocate a fake ip");
    let ip = warm[0];
    c.bench_function("dns_fakedns_get_fake_ip_hit", |b| {
        b.iter(|| black_box(holder.get_fake_ip_for_domain(black_box(domain)).len()))
    });
    c.bench_function("dns_fakedns_get_domain_hit", |b| {
        b.iter(|| black_box(holder.get_domain_from_fake_dns(black_box(ip)).is_some()))
    });
}

criterion_group!(benches, bench_find_records, bench_upsert, bench_fakedns);
criterion_main!(benches);
