//! Router 条件匹配真实 matcher 基准（扫盲清单 2026-12-26 §2 面 1，建议票 P1）。
//!
//! 与 `router_bench.rs`（仅 MemoryPortList 微案）和
//! `crates/xray-app-router/benches/route_publication.rs`（快照发布 + 简化字符串
//! 规则近似）互补：本文件全部走**真实 matcher**——
//! (a) domain MPH：`xray-geodata` `MphDomainMatcher`（MPH 索引）match_any，规则数
//!     缩放 N={100,1k,10k}，命中/未命中；
//! (b) IPSet 二分：`IPSet::contains_v4/contains_v6/contains`（排序区间 +
//!     partition_point），N={1k,100k,1M} ranges，v4 命中/未命中、v6、v4-mapped
//!     归一（`IpAddr::to_canonical` 路径）；构建时长归 geodata_bench，不在此重复；
//! (c) Rule 条件链：`Router::init` 全量构建 N 条 domain+ip+port 混合规则
//!     （真实 `DomainMatcherCondition`/`IPMatcherCondition`/`PortMatcherCondition`
//!     经全局注册表），`pick_route` 命中位置 {首/中/末} + 全 miss + 混合大小写
//!     /unicode 域名（`DomainMatcherCondition::apply` 的 to_lowercase 快径/慢径）。
//!
//! 合成规则集免资产依赖（custom Domain/CIDR 规则不经 dat 读取；tempdir 只作
//! 注册表注入的资产目录占位）。第一版数字为「合成集口径」（清单 §8 风险 1）。
//!
//! 判据（清单面 1）：查询 ns~µs 级 + 缩放曲线（线性 vs 次线性）；构建期单列
//! geodata_bench。正式测量在 U1 pin 后独占窗跑（本文件交付只做冒烟验证）。
//!
//! 冒烟：`cargo bench -p xray-benchmarks --bench router_condition_bench -- --test`

use std::{hint::black_box, net::IpAddr, sync::Arc};

use criterion::{Criterion, criterion_group, criterion_main};
use xray_app_router::{Router, balancing::SimpleSelector, context::RoutingData};
use xray_common::net::port::Port;
use xray_geodata::{
    loader::GeoDataLoader,
    matcher::{
        domain::{DomainMatcher as _, DomainRule, MphDomainMatcher},
        ip::IPSet,
    },
    pb::Cidr,
};
use xray_proto::xray::{
    app::router::{Config as RouterConfig, RoutingRule, routing_rule},
    common::{
        geodata as proto_geo,
        net::{PortList, PortRange},
    },
};

/// PHC 保留段（RFC 5737 TEST-NET-3），合成查询用，不与真实地址撞。
const MISS_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 9);

// ── (a) domain MPH：match_any 查询 ─────────────────────────────

/// N 条 Domain 型规则（`rule{i}.example.com`，展开形态经 `DomainRule::domain`）。
fn mph_rules(n: usize) -> Vec<DomainRule> {
    (0..n).map(|i| DomainRule::domain(format!("rule{i}.example.com"), i as u32)).collect()
}

fn bench_domain_mph(c: &mut Criterion) {
    for n in [100usize, 1_000, 10_000] {
        let matcher = MphDomainMatcher::build(&mph_rules(n)).expect("mph build");
        let hit = format!("rule{}.example.com", n / 2);
        c.bench_function(&format!("mph_domain_match_any_hit_{n}"), |b| {
            b.iter(|| black_box(matcher.match_any(black_box(&hit))))
        });
        c.bench_function(&format!("mph_domain_match_any_miss_{n}"), |b| {
            b.iter(|| black_box(matcher.match_any(black_box("no-such-host.invalid"))))
        });
    }
}

// ── (b) IPSet 二分：contains 查询（构建归 geodata_bench） ──────

/// 10.a.b.0/24 连续排布的 N 个 CIDR（合并后仍为 N 个不相交区间）。
fn cidrs_v4(n: usize) -> Vec<Cidr> {
    (0..n).map(|i| Cidr { ip: vec![10, (i / 256) as u8, (i % 256) as u8, 0], prefix: 24 }).collect()
}

fn bench_ipset_contains(c: &mut Criterion) {
    for n in [1_000usize, 100_000, 1_000_000] {
        let set = IPSet::from_cidrs(&cidrs_v4(n));
        // 命中：第 n/2 个 /24 内的地址；未命中：PHC 保留段（所有区间之外）。
        let hit = std::net::Ipv4Addr::new(10, (n / 2 / 256) as u8, (n / 2 % 256) as u8, 77);
        let id = |name: &str| format!("ipset_contains_{name}_{n}");

        c.bench_function(&id("v4_hit"), |b| b.iter(|| black_box(set.contains_v4(black_box(hit)))));
        c.bench_function(&id("v4_miss"), |b| {
            b.iter(|| black_box(set.contains_v4(black_box(MISS_V4))))
        });
        // v4-mapped：`::ffff:a.b.c.d` 走 to_canonical 归一后查 v4 表。
        let mapped = IpAddr::V6(hit.to_ipv6_mapped());
        c.bench_function(&id("v4mapped"), |b| {
            b.iter(|| black_box(set.contains(black_box(mapped))))
        });
    }

    // v6：2001:db8:i::/56 排布 100k 个互异区间（第 5-6 字节承载 i，第 7 字节
    // 恒 0 为 /56 固定位），命中/未命中各一案。
    let v6: Vec<Cidr> = (0..100_000u32)
        .map(|i| Cidr {
            ip: [0x20, 0x01, 0x0d, 0xb8, (i >> 8) as u8, i as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                .to_vec(),
            prefix: 56,
        })
        .collect();
    let set6 = IPSet::from_cidrs(&v6);
    // 命中：与区间 i=50_000 共享 /56 前缀（前 7 字节），宿主位任意。
    let hit6 = std::net::Ipv6Addr::new(0x2001, 0x0db8, 50_000, 0x1234, 0, 0, 0, 9);
    // 未命中：第 7 字节 = 1，不在任何 /56 区间内。
    let mid6 = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0x0100, 0, 0, 0, 1);
    c.bench_function("ipset_contains_v6_hit_100k", |b| {
        b.iter(|| black_box(set6.contains_v6(black_box(hit6))))
    });
    c.bench_function("ipset_contains_v6_miss_100k", |b| {
        b.iter(|| black_box(set6.contains_v6(black_box(mid6))))
    });
}

// ── (c) Rule 条件链：Router::init + pick_route ─────────────────

/// 第 i 条规则：domain `rule{i}.example.com` AND 10.i/256.i%256.0/24 AND 端口
/// 10000+i——AND 链要求三条件同时命中才算规则命中。
fn chain_rule(i: usize) -> RoutingRule {
    RoutingRule {
        target_tag: Some(routing_rule::TargetTag::Tag("direct".into())),
        rule_tag: format!("r{i}"),
        domain: vec![proto_geo::DomainRule {
            value: Some(proto_geo::domain_rule::Value::Custom(proto_geo::Domain {
                r#type: 2, // proto Domain.Type.Domain（to_proto_type 的字面常量）
                value: format!("rule{i}.example.com"),
                attribute: Vec::new(),
            })),
        }],
        ip: vec![proto_geo::IpRule {
            value: Some(proto_geo::ip_rule::Value::Custom(proto_geo::CidrRule {
                cidr: Some(proto_geo::Cidr {
                    ip: vec![10, (i / 256) as u8, (i % 256) as u8, 0],
                    prefix: 24,
                }),
                reverse_match: false,
            })),
        }],
        port_list: Some(PortList {
            range: vec![PortRange { from: 10_000 + i as u32, to: 10_000 + i as u32 }],
        }),
        ..RoutingRule::default()
    }
}

fn hit_ctx(k: usize) -> RoutingData {
    RoutingData::new()
        .with_target_domain(format!("rule{k}.example.com"))
        .with_target_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            10,
            (k / 256) as u8,
            (k % 256) as u8,
            77,
        )))
        .with_target_port(Port::new((10_000 + k) as u16))
}

/// N 条混合条件规则的真实 Router；datadir 为注册表占位（custom 规则零资产读）。
fn chain_router(n: usize) -> (Arc<Router>, tempfile::TempDir) {
    let config = RouterConfig { rule: (0..n).map(chain_rule).collect(), ..RouterConfig::default() };
    let dir = tempfile::tempdir().expect("tempdir");
    let loader = Arc::new(GeoDataLoader::new(dir.path().to_path_buf()));
    let router =
        Router::init(&config, Arc::new(SimpleSelector::from_tags(["direct"])), None, Some(loader))
            .expect("router init");
    (router, dir)
}

fn bench_rule_chain(c: &mut Criterion) {
    for n in [100usize, 1_000, 10_000] {
        let (router, _dir) = chain_router(n);
        let mid = n / 2;
        let tail = n - 1;
        let miss = RoutingData::new()
            .with_target_domain("no-such-host.invalid".to_string())
            .with_target_ip(IpAddr::V4(MISS_V4))
            .with_target_port(Port::new(65_000));
        // 混合大小写 + unicode 前缀：走 DomainMatcherCondition::apply 的
        // to_lowercase 分配慢径（命中规则 mid，语义同 hit_mid）。
        let mixed = RoutingData::new()
            .with_target_domain(format!("例え.RULE{mid}.EXAMPLE.COM"))
            .with_target_ip(IpAddr::V4(std::net::Ipv4Addr::new(
                10,
                (mid / 256) as u8,
                (mid % 256) as u8,
                77,
            )))
            .with_target_port(Port::new((10_000 + mid) as u16));

        let case = |c: &mut Criterion, name: &str, ctx: &RoutingData| {
            c.bench_function(&format!("rule_chain_pick_route_{name}_{n}"), |b| {
                b.iter(|| black_box(router.pick_route(black_box(ctx)).ok()))
            });
        };
        case(c, "hit_head", &hit_ctx(0));
        case(c, "hit_mid", &hit_ctx(mid));
        case(c, "hit_tail", &hit_ctx(tail));
        case(c, "miss", &miss);
        case(c, "mixed_case_unicode", &mixed);
    }
}

criterion_group!(benches, bench_domain_mph, bench_ipset_contains, bench_rule_chain);
criterion_main!(benches);
