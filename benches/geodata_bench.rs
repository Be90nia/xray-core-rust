//! Geodata 构建/解码基准（扫盲清单 2026-12-26 §2 面 5，建议票 P2）。
//!
//! 测量面（清单方案 a-c + 热更重建并行度）：
//! (a) `IPSet::from_cidrs` 构建：排序合并 N={1k,100k,1M} v4 区间（查询成本归
//!     router_condition_bench，本文件只测构建，属启动/热更一次性成本）；
//! (b) `MphDomainMatcher::build` 构建：N={1k,100k} Domain 规则（MPH 索引构建
//!     对 key 分布敏感——合成集口径，清单 §8 风险 1）；
//! (c) dat 解码：`loader::find` 在合成 geoip.dat buffer 上的 varint 流式扫描
//!     （吞吐 MB/s，worst-case 目标码排末位）+ body `GeoIp::decode`；
//! (d) 热更/启动并行度：`xray-app-geodata` `GeodataLoadPool::load_parallel`
//!     （生产互喂池，4 worker）vs 串行 `GeoDataLoader::load_ip` 同批 64 码——
//!     若重建显著长于下载，热更窗口内路由判定降级面需出数（清单面 5）。
//!
//! 合成数据集免资产依赖：prost 编码 `GeoIpList` 生成 dat buffer（真 wire 格式）。
//! 判据（清单面 5）：构建 ms 级/条数、解码 MB/s、并行加速比。
//! 冒烟：`cargo bench -p xray-benchmarks --bench geodata_bench -- --test`

use std::{hint::black_box, io::Cursor, path::Path};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use prost::Message as _;
use xray_app_geodata::{GeodataLoadPool, LoadKind, LoadRequest};
use xray_geodata::{
    loader::{GeoDataLoader, find},
    matcher::{
        domain::{DomainRule, MphDomainMatcher},
        ip::IPSet,
    },
    pb::{Cidr, GeoIp, GeoIpList},
};

/// 合成 geoip.dat：`codes` 个国家码 × 每个 `cidrs_per` 条 /24 CIDR。
/// 目标 worst-case 码 "ZZZ" 排在末位（find 全量扫描）。
fn make_geoip_dat(codes: usize, cidrs_per: usize) -> Vec<u8> {
    let mut entries: Vec<GeoIp> = Vec::with_capacity(codes + 1);
    for c in 0..codes {
        entries.push(GeoIp {
            code: format!("C{c:03}"),
            cidr: cidrs(cidrs_per),
            reverse_match: false,
        });
    }
    entries.push(GeoIp { code: "ZZZ".to_string(), cidr: cidrs(cidrs_per), reverse_match: false });
    GeoIpList { entry: entries }.encode_to_vec()
}

/// N 个互异 /24：`h.m.l.0/24`（h.m.l 三字节直承下标，1M 内零碰撞零合并）。
fn cidrs(n: usize) -> Vec<Cidr> {
    (0..n)
        .map(|i| Cidr { ip: vec![(i >> 16) as u8, (i >> 8) as u8, i as u8, 0], prefix: 24 })
        .collect()
}

/// (a) IPSet 构建：排序 + 合并 N 区间。
fn bench_ipset_build(c: &mut Criterion) {
    for n in [1_000usize, 100_000, 1_000_000] {
        let cidr_list = cidrs(n);
        c.bench_function(&format!("geodata_ipset_from_cidrs_build_{n}"), |b| {
            b.iter(|| black_box(IPSet::from_cidrs(black_box(&cidr_list))))
        });
    }
}

/// (b) MPH 域名匹配器构建：N 条 Domain 规则。
fn bench_mph_build(c: &mut Criterion) {
    for n in [1_000usize, 100_000] {
        let rules: Vec<DomainRule> =
            (0..n).map(|i| DomainRule::domain(format!("site{i}.example.org"), i as u32)).collect();
        c.bench_function(&format!("geodata_mph_domain_matcher_build_{n}"), |b| {
            b.iter(|| black_box(MphDomainMatcher::build(black_box(&rules)).is_ok()))
        });
    }
}

/// (c) dat 流式查找：512 码 × 200 CIDR（~1MiB buffer），worst-case 码排末位。
fn bench_dat_find(c: &mut Criterion) {
    let dat = make_geoip_dat(512, 200);
    let mut group = c.benchmark_group("geodata_dat_find");
    group.throughput(Throughput::Bytes(dat.len() as u64));
    // worst-case：目标码排 buffer 末位 = 全量 varint 扫描。
    group.bench_function("find_zzz_read_body", |b| {
        b.iter(|| {
            let mut cur = Cursor::new(&dat[..]);
            black_box(find(&mut cur, "ZZZ", true).is_ok())
        })
    });
    // 中位码：约半量扫描。
    group.bench_function("find_c256_read_body", |b| {
        b.iter(|| {
            let mut cur = Cursor::new(&dat[..]);
            black_box(find(&mut cur, "C256", true).is_ok())
        })
    });
    group.finish();

    // body 解码（find 命中后的 GeoIp::decode 成本，单列不混入扫描吞吐）。
    let mut cur = Cursor::new(&dat[..]);
    let body = find(&mut cur, "ZZZ", true).expect("find ZZZ");
    c.bench_function("geodata_geoip_decode_body", |b| {
        b.iter(|| black_box(GeoIp::decode(black_box(&body[..])).is_ok()))
    });
}

static POOL: std::sync::LazyLock<GeodataLoadPool> =
    std::sync::LazyLock::new(|| GeodataLoadPool::new(4, 8, 64));

/// (d) 启动/热更并行度：64 码批加载——生产互喂池 4 worker vs 串行逐码。
fn bench_load_parallel(c: &mut Criterion) {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("geoip.dat"), make_geoip_dat(64, 200)).expect("write dat");
    let reqs: Vec<LoadRequest> = (0..64)
        .map(|c| LoadRequest {
            kind: LoadKind::Ip,
            file: "geoip.dat".to_string(),
            code: format!("C{c:03}"),
        })
        .collect();
    let datadir: &Path = dir.path();
    let loader = GeoDataLoader::new(datadir.to_path_buf());
    // 预热 + 失败守卫：dat 缺失/解码坏时当场 panic，禁出「全 Err 但数字照跑」的假数。
    let warm = POOL.load_parallel(datadir, &reqs);
    assert!(warm.iter().all(|r| r.is_ok()), "load_parallel warm-up must succeed");
    assert!(loader.load_ip("geoip.dat", "C000").is_ok(), "serial loader warm-up must succeed");

    let mut group = c.benchmark_group("geodata_load_batch_64");
    group.throughput(Throughput::Elements(64));
    group.bench_function("pool_parallel_4w", |b| {
        b.iter(|| black_box(POOL.load_parallel(datadir, &reqs).len()))
    });
    group.bench_function("serial_loader_loop", |b| {
        b.iter(|| {
            let mut n = 0;
            for req in &reqs {
                if loader.load_ip(&req.file, &req.code).is_ok() {
                    n += 1;
                }
            }
            black_box(n)
        })
    });
    group.finish();
}

criterion_group!(benches, bench_ipset_build, bench_mph_build, bench_dat_find, bench_load_parallel,);
criterion_main!(benches);
