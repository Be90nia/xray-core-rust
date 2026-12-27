//! Conf 启动解析管线分段计时基准（扫盲清单 2026-12-26 §2 面 6，建议票 P3）。
//!
//! 合成配置档：N={10,100,1k,5k} 入站 + 出站条目 + 1000 条路由规则（dokodemo-door /
//! freedom / 自定义 domain+ip+port 规则，零 dat 资产依赖），分段：
//! (a) `confloader::load_file`（udf std_ext::json 严格解码）；
//! (b) `serial::merge_configs`（两文件折叠：base + override）；
//! (c) `lint::post_process`（FakeDNS + Validation 阶段，阶段表按名幂等）；
//! (d) `Config::build()`（自举 + lint 克隆体 + BuiltEntry 展开）；
//! (e) `serial::build_config` 全管线（load + merge + build 一体）。
//!
//! 清单关注点：lint/tag 查重是否存在 O(n²)（大配置爆点）；分段定位。
//! 判据（清单面 6）：ms 级分段分解；1k 条目 <100ms、5k <1s 预期，跑完以实测为准。
//! 冒烟：`cargo bench -p xray-benchmarks --bench conf_bench -- --test`

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use xray_conf::{
    Config,
    confloader::load_file,
    lint::post_process,
    serial::{build_config, merge_configs},
};

/// 条目数阶梯。
const SIZES: [usize; 4] = [10, 100, 1_000, 5_000];
const RULES: usize = 1_000;

/// base 配置：N 入站（dokodemo-door，端口互异）+ N 出站（freedom，tag 互异）
/// + `direct` 兜底出站 + 1000 条路由规则。
fn base_config_json(n: usize) -> String {
    let inbounds: Vec<String> = (0..n)
        .map(|i| {
            format!(
                r#"{{ "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": {}, "tag": "in{i}", "settings": {{ "address": "127.0.0.1" }} }}"#,
                20_000 + i,
            )
        })
        .collect();
    let mut outbounds: Vec<String> =
        (0..n).map(|i| format!(r#"{{ "protocol": "freedom", "tag": "out{i}" }}"#)).collect();
    outbounds.push(r#"{"protocol": "freedom", "tag": "direct"}"#.to_string());
    let rules: Vec<String> = (0..RULES)
        .map(|i| {
            let (a, b) = (i / 256, i % 256);
            format!(
                r#"{{ "type": "field", "domain": ["rule{i}.example.com"], "ip": ["10.{a}.{b}.0/24"], "port": "{}", "outboundTag": "direct" }}"#,
                10_000 + i,
            )
        })
        .collect();
    format!(
        r#"{{ "log": {{ "loglevel": "warning" }}, "inbounds": [{}], "outbounds": [{}], "routing": {{ "domainStrategy": "AsIs", "rules": [{}] }} }}"#,
        inbounds.join(","),
        outbounds.join(","),
        rules.join(","),
    )
}

/// override 配置：追加一层 outbound（merge_configs 折叠面的非平凡输入）。
fn override_config_json() -> String {
    r#"{ "outbounds": [{ "protocol": "blackhole", "tag": "block" }] }"#.to_string()
}

/// 生成 N 档配置文件对（base + override），返回 (dir, base_path, override_path)。
fn write_configs(n: usize) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().join(format!("base_{n}.json"));
    let over = dir.path().join("override.json");
    std::fs::write(&base, base_config_json(n)).expect("write base");
    std::fs::write(&over, override_config_json()).expect("write override");
    (dir, base, over)
}

fn bench_conf_pipeline(c: &mut Criterion) {
    for n in SIZES {
        let (_dir, base, over) = write_configs(n);
        // 合成档一次显式校验：fixture 解析失败必须当场 panic，禁静默假绿。
        load_file(&base).expect("synthetic base config must parse");
        merge_configs(&[base.clone(), over.clone()]).expect("synthetic merge must succeed");

        // (a) 解析
        c.bench_function(&format!("conf_load_file_{n}"), |b| {
            b.iter(|| black_box(load_file(black_box(&base)).is_ok()))
        });

        // (b) 两文件折叠（路径表预构，热循环内零 clone 噪音）
        let merge_paths = vec![base.clone(), over.clone()];
        c.bench_function(&format!("conf_merge_configs_{n}"), |b| {
            b.iter(|| black_box(merge_configs(black_box(&merge_paths)).is_ok()))
        });

        // (c) lint 阶段（同一 Config 重复跑：阶段按名幂等 + FakeDNS 未用即 no-op）
        let mut cfg: Config = load_file(&base).expect("load for lint");
        c.bench_function(&format!("conf_post_process_{n}"), |b| {
            b.iter(|| black_box(post_process(black_box(&mut cfg)).is_ok()))
        });

        // (d) build（内含 lint 自举 + 克隆体阶段 + BuiltEntry 展开）
        let cfg_built = load_file(&base).expect("load for build");
        c.bench_function(&format!("conf_config_build_{n}"), |b| {
            b.iter(|| black_box(cfg_built.build().is_ok()))
        });

        // (e) 全管线
        let whole_paths = vec![base.clone()];
        c.bench_function(&format!("conf_build_config_whole_{n}"), |b| {
            b.iter(|| black_box(build_config(black_box(&whole_paths)).is_ok()))
        });
    }
}

/// 1k 路由规则单独档（清单「1k 路由规则」形态）：条目固定 10，规则 1k。
/// 全管线（load+lint+build）一体计——规则展开是该档的支配项。
fn bench_conf_rules_1k(c: &mut Criterion) {
    let (_dir, base, _over) = write_configs(10);
    let whole_paths = vec![base.clone()];
    c.bench_function("conf_rules_1k_build_config_whole", |b| {
        b.iter(|| black_box(build_config(black_box(&whole_paths)).is_ok()))
    });
}

criterion_group!(benches, bench_conf_pipeline, bench_conf_rules_1k);
criterion_main!(benches);
