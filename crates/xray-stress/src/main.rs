#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr)]
// 压测 harness：stdout 结构化进度行即产品接口（采样/判定报告消费方为脚本）
//! xray-stress：Xray-core-rust 压测 harness 入口。
//!
//! 十九场景矩阵（全部 loopback、真实协议栈）：
//! - s1 短连接风暴：vless+REALITY 链路，连接生命周期内存回环
//! - s2 长连接大流量：同链路持续泵随机数据，稳态吞吐衰减曲线
//! - s3 QUIC 重连循环：hysteria2 0-RTT dial→roundtrip→drop 回环
//! - s4 混合：mKCP（UDP 路径）短连接 + 长连接叠加
//! - s5-s12 协议链扩展：vmess+ws / trojan+grpc / ss+tcp / tuic v5 / anytls / vless+xhttp(auto) /
//!   http 代理 / vmess+xhttp H3（QUIC 承载）， 每场景独立 start_full 双实例，短连接风暴复用 s1
//!   worker 语义
//! - s13/s14 传输面补齐：vless+ws / vless+httpupgrade（审计 F-13 的零覆盖面）
//! - s15 出站级 mux 载体：多连接复用单条 carrier（`v1.mux.cool`）
//! - s16 半开 TLS 握手风暴：只发半个 ClientHello 即断，fd 趋势断言
//! - s17 慢读背压：持续写 + 1KiB/20ms 慢读，RSS 断言
//! - s18 UDP 数据面：socks udp associate → vless udp → freedom UDP → UDP echo
//! - s19 26 入站同进程装配：vless×10 / trojan×8 / vmess×6 / ss×2 单实例 26 listener
//!
//! 长跑启动命令见 run_stress.ps1 / run_stress.sh（保守/标准/激进三档）。

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use clap::Parser;
use xray_stress::{
    error::{Result, StressError},
    quic_loop,
    report::StatsHandle,
    sampler::{CSV_HEADER, Sampler, checkpoint_interval},
    scenarios as sc, topology,
};

#[derive(Parser, Debug)]
#[command(name = "xray-stress", about = "Xray-core-rust stress harness")]
struct Args {
    /// 运行时长（秒）。
    #[arg(long, default_value_t = 600)]
    duration: u64,
    /// S1 短连接并发档位。
    #[arg(long, default_value_t = 8)]
    concurrency: usize,
    /// 场景集，逗号分隔：s1..s12 或 all。
    #[arg(long, default_value = "s1,s2,s3,s4")]
    scenarios: String,
    /// 采样间隔（秒）。
    #[arg(long, default_value_t = 30)]
    sample_interval: u64,
    /// 输出目录（metrics.csv + summary.md）。
    #[arg(long, default_value = "stress-out")]
    out_dir: std::path::PathBuf,
    /// 泄漏判定阈值：RSS 稳态斜率 > X MB/h 判 SUSPECT（bd he2fd：绝对口径，
    /// 默认 1200 MB/h = 20 MB/min，与 tools/check_stress_leak.py --rss-slope-max 同锚；
    /// 旧 %/h 口径在小基线进程上放大斜率造成假阳）。
    #[arg(long, default_value_t = 1200.0)]
    leak_threshold: f64,
    /// S2 长连接条数。
    #[arg(long, default_value_t = 4)]
    s2_conns: usize,
    /// S1/S4 短连接每轮间隔（毫秒）。Windows 动态端口预算内建连节流。
    #[arg(long, default_value_t = 150)]
    s1_delay_ms: u64,
    /// 负载停止后的观察窗（秒），0=关。基础设施（服务端实例）保留运行，
    /// 采样行标 `__drain__`：connIdle 300s 固有堆积会回落/企稳，真泄漏不落——
    /// 供 tools/check_stress_leak.py 区分两者。窗口须 > 300s（connIdle）。
    #[arg(long, default_value_t = 0)]
    drain_secs: u64,
    /// 分组调度组大小：选中场景数超过它时按组顺序跑（bd fgnd6：19 场景同进程
    /// 并发挤兑 Windows 动态端口预算 → WSAEADDRINUSE 10048 风暴；实证安全拆分 =
    /// Group A(17) + s16 + s18，各组独立装配/探针/summary）。0 = 关闭分组。
    #[arg(long, default_value_t = 17)]
    group_size: usize,
    /// 组间冷却秒数：等上一组的 TIME_WAIT / UDP associate 释放后再起下一组。
    #[arg(long, default_value_t = 30)]
    group_cooldown_secs: u64,
    /// 子进程组索引（由 spawn_group_children 传给自身，父进程不感知；隐藏）。
    #[arg(long, hide = true)]
    group_index: Option<usize>,
    /// 全组端口消耗预算（端口/s）：超预算时自动放大 s1/s18/s19 短连接与 s16 风暴
    /// 的每轮间隔。bd fgnd6：每轮 roundtrip 在**同一进程**的动态端口池里消耗
    /// [`ROUND_TRIP_PORTS`] = 3 个端口（harness→socks 1 + xray 客户端→proto 1 +
    /// 服务端 freedom→echo 1），全部落 TIME_WAIT；本机动态端口仅 13977 个、
    /// TIME_WAIT 未设（按 Windows 默认 120s 保守口径）：90 端口/s × 120s =
    /// 10800 < 13977 ✓。CI 已扩容端口范围且 s1-delay-ms 300 本就 ≈27 轮/s
    /// （≈81 端口/s）≈ 默认预算，现行为不受约束；本地全速跑可显式传 0 关闭。
    /// （前两轮复跑教训：只按 harness 轮次算速率、不折算每轮 3 端口，120 轮/s =
    /// 360 端口/s 照样爆 10048。）
    #[arg(long, default_value_t = 90)]
    port_rate_budget: usize,
}

/// 每轮 roundtrip 在进程动态端口池消耗的端口数（bd fgnd6 复跑实证按 harness 轮次
/// 算预算仍爆后钉死折算）：短连接 worker 本体 1 + xray 客户端协议链 1 +
/// 服务端 freedom 1。s16 半开风暴直连 proto 端口，每轮只耗 1 个。
const ROUND_TRIP_PORTS: u64 = 3;

/// 端口速率预算换算：`workers` 个每轮消耗 `ports_per_round` 端口的 worker 压在
/// `budget` 端口/s 内，每轮间隔 = max(base, ceil(workers×ports×1000/budget)) 毫秒；
/// budget=0 关闭预算。
fn effective_delay_ms(base_ms: u64, workers: usize, ports_per_round: u64, budget: usize) -> u64 {
    if budget == 0 || workers == 0 {
        return base_ms;
    }
    let need = (workers as u64 * ports_per_round * 1000).div_ceil(budget as u64);
    base_ms.max(need)
}

/// 本组「每轮一连接」的短连接 worker 总数（bd fgnd6 速率预算的分母）。
/// 只算吃 TCP 动态端口预算的：S1 风暴 / S4 短连接半 / 每条协议链（含 s18 的
/// associate 控制面）/ s19 每链路；S2/S3/S16/S17 不计（长连接、UDP QUIC、
/// 风暴与慢读各自单独换算——S16 用同预算按自身 worker 数换算）。
fn count_short_workers(selected: &[Scenario], concurrency: usize) -> usize {
    let mut n = 0usize;
    if selected.contains(&Scenario::S1) {
        n += concurrency;
    }
    if selected.contains(&Scenario::S4) {
        n += (concurrency / 4).max(2);
    }
    for &(sc, _) in PROTOCOL_SCENARIOS {
        if selected.contains(&sc) {
            n += concurrency;
        }
    }
    if selected.contains(&Scenario::S19) {
        n += 26 * (concurrency / 8).max(1);
    }
    n
}

#[allow(
    clippy::disallowed_methods,
    reason = "压测 run_id 需要真实挂钟（跨进程/跨机对账的唯一键；mock 钟会撞名）；本 crate 是独立 bin，无 ctx.clock() 注入面亦未接 compat::clock → 待压测工具接 Clock 端口后迁"
)]
fn main() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(
            |_| {
                // s16 半开握手风暴**故意**制造 TLS handshake EOF（每轮一条 warn）。
                // 5h × 千次/秒的 warn 洪泛既烧 CPU 又淹没真信号 ⇒ 该 target 默认压到 error；
                // 其余 target 仍按 warn（RUST_LOG 可覆盖）。
                tracing_subscriber::EnvFilter::new("warn,xray_frame::vless=error")
            },
        ))
        .init();
    topology::ensure_crypto_provider();

    let run_id = format!(
        "stress-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    );
    let scenarios = parse_scenarios(&args.scenarios)?;
    let duration = Duration::from_secs(args.duration);
    let interval = Duration::from_secs(args.sample_interval);

    // 子进程模式（--group-index）：scenarios 已是父裁剪好的组列表，直接单组执行。
    // out_dir 由父指向 gN 子目录。
    if let Some(idx) = args.group_index {
        println!(
            "[xray-stress] run={run_id} child group {} duration={}s concurrency={} s2_conns={} scenarios={:?} drain={}s out={}",
            idx + 1,
            args.duration,
            args.concurrency,
            args.s2_conns,
            scenarios,
            args.drain_secs,
            args.out_dir.display()
        );
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
        let res = runtime.block_on(run_group(
            &args,
            run_id,
            scenarios,
            duration,
            interval,
            &args.out_dir,
        ));
        runtime.shutdown_timeout(Duration::from_secs(3));
        return res;
    }

    let groups = group_scenarios(scenarios, args.group_size);
    println!(
        "[xray-stress] run={run_id} duration={}s concurrency={} s2_conns={} scenarios={} group(s) drain={}s out={}",
        args.duration,
        args.concurrency,
        args.s2_conns,
        groups.len(),
        args.drain_secs,
        args.out_dir.display()
    );
    if groups.len() > 1 {
        for (i, g) in groups.iter().enumerate() {
            println!("[xray-stress]   g{}: {:?}", i + 1, g);
        }
        return spawn_group_children(&args, &groups);
    }

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let res = runtime.block_on(run_group(
        &args,
        run_id,
        groups.into_iter().next().expect("groups non-empty"),
        duration,
        interval,
        &args.out_dir,
    ));
    runtime.shutdown_timeout(Duration::from_secs(3));
    res
}

/// 多组编排（bd fgnd6）：每组一个**子进程**（spawn 自身 + --group-index）。
///
/// 先做的同进程顺序分组被复跑证伪：g1（17 场景组）在本机动态端口预算（13977 个）
/// 下爆 10048 风暴之外，后续独组 s18 的 UDP 端态探针仍超时、且该组 RSS 以 200MB
/// 起步——start_full 实例与内存不随组收尾释放，跨组残留污染下一组的采样与探针。
/// 12-24 实证安全形态 = 三个**独立进程**跑 Group A + s16 + s18 全绿；本函数照此
/// 形态固化：组间完全进程隔离 + 组间冷却（TIME_WAIT 释放）+ 末尾合并各组 CSV
/// 保持 CI 门禁读根级 metrics.csv 的路径不变。
fn spawn_group_children(args: &Args, groups: &[Vec<Scenario>]) -> Result<()> {
    let exe =
        std::env::current_exe().map_err(|e| StressError::Start(format!("current_exe: {e}")))?;
    let mut total_failed = 0u64;
    for (i, group) in groups.iter().enumerate() {
        let out_dir = args.out_dir.join(format!("g{}", i + 1));
        let flags: Vec<String> = group
            .iter()
            .map(|sc| {
                format!(
                    "s{}",
                    ALL_SCENARIOS.iter().position(|s| s == sc).expect("scenario in table") + 1
                )
            })
            .collect();
        let status = std::process::Command::new(&exe)
            .arg(format!("--duration={}", args.duration))
            .arg(format!("--concurrency={}", args.concurrency))
            .arg(format!("--s2-conns={}", args.s2_conns))
            .arg(format!("--scenarios={}", flags.join(",")))
            .arg(format!("--sample-interval={}", args.sample_interval))
            .arg(format!("--out-dir={}", out_dir.display()))
            .arg(format!("--leak-threshold={}", args.leak_threshold))
            .arg(format!("--s1-delay-ms={}", args.s1_delay_ms))
            .arg(format!("--drain-secs={}", args.drain_secs))
            .arg(format!("--port-rate-budget={}", args.port_rate_budget))
            .arg(format!("--group-index={i}"))
            .status()
            .map_err(|e| StressError::Start(format!("spawn self: {e}")))?;
        if status.success() {
            println!("[xray-stress] group {}/{} OK", i + 1, groups.len());
        } else {
            total_failed += 1;
            eprintln!("[xray-stress] group {}/{} FAILED (exit {})", i + 1, groups.len(), status);
        }
        if i + 1 < groups.len() && args.group_cooldown_secs > 0 {
            println!(
                "[xray-stress] group cooldown: {}s (TIME_WAIT / UDP associate release)",
                args.group_cooldown_secs
            );
            std::thread::sleep(Duration::from_secs(args.group_cooldown_secs));
        }
    }
    merge_group_csvs(args, groups.len());
    if total_failed > 0 {
        return Err(StressError::RunFailed { count: total_failed });
    }
    Ok(())
}

/// 分组跑完后把各组 metrics.csv 拼回 `out_dir/metrics.csv`（每组前置一行 header）。
/// CI windows 档跑的就是全 19 场景，泄漏门禁与功能断言读根级 `stress-out/metrics.csv`
/// ——没有合并步骤，分组布局会让门禁读不到文件。每组前置 header 复用
/// check_stress_leak.py「重复 header = 新 run，保留最后一个」的既有语义（判最后一组）；
/// 功能断言按场景名聚合全部行，不受分组影响。
fn merge_group_csvs(args: &Args, group_count: usize) {
    let merged = args.out_dir.join("metrics.csv");
    let mut out = match std::fs::File::create(&merged) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[xray-stress] merge group csv failed: {e}");
            return;
        },
    };
    use std::io::Write as _;
    for i in 1..=group_count {
        let path = args.out_dir.join(format!("g{i}")).join("metrics.csv");
        match std::fs::read_to_string(&path) {
            Ok(content) => {
                // 组文件首行自带 header，剥掉后由这里统一前置（避免一行内出现两个 header 行）
                match content.split_once('\n') {
                    Some((_, rows)) => {
                        let _ = writeln!(out, "{CSV_HEADER}");
                        let _ = write!(out, "{rows}");
                    },
                    None => {
                        eprintln!("[xray-stress] group {} csv empty: {}", i + 1, path.display())
                    },
                }
            },
            Err(e) => {
                // 组在装配期就失败、没落到 sampler → CSV 不存在；组失败已在账本里
                eprintln!("[xray-stress] group {} csv missing ({}): {e}", i + 1, path.display());
            },
        }
    }
    println!("[xray-stress] merged group csv: {}", merged.display());
}

/// 单组执行：装配该组场景的 infra → 负载 → 采样 → 端态探针 → summary。
async fn run_group(
    args: &Args,
    run_id: String,
    scenarios: Vec<Scenario>,
    duration: Duration,
    interval: Duration,
    out_dir: &std::path::Path,
) -> Result<()> {
    let failures = Failures::default();
    #[allow(clippy::disallowed_methods, reason = "压测 run 时钟锚点；Clock 端口注入待 bd 39hko")]
    let deadline = Instant::now() + duration;
    // 看门狗兜底（真机 CI 实证：concurrency=32 时 tokio 定时器饿死 ⇒ deadline 永不检查）。
    // grace 120s：留够负载收工（30s）+ 首轮探针的余量。
    #[allow(clippy::disallowed_methods, reason = "压测 run 时钟锚点；Clock 端口注入待 bd 39hko")]
    let watchdog = Watchdog::arm(deadline + Duration::from_secs(120), || {
        println!("[xray-stress] watchdog: run exceeded duration, terminating");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        // 非零退出：挂死 run 必须让 CI 失败（exit(0) 会让后续门禁把挂死读成成功，
        // 压测路径评审 F2）。3 = watchdog 专用码，区别于 load/探针失败。
        std::process::exit(3);
    });
    let mut stats: Vec<StatsHandle> = Vec::new();
    // 负载 worker 与基础设施（协议链服务实例）分池：drain 观察窗停负载、
    // 保留 infra，让服务端 idle 连接按 connIdle 语义自然回收。
    let mut load = tokio::task::JoinSet::new();
    let mut infra = tokio::task::JoinSet::new();

    // --- 拓扑装配（按场景需要起实例） ---
    let echo_port = topology::start_echo().await.port();
    // s18：UDP echo 与 TCP echo 并列（UDP 数据面载荷载体）
    let udp_echo_addr = if scenarios.contains(&Scenario::S18) {
        let addr = topology::start_udp_echo().await;
        println!("[xray-stress] udp echo ready: udp/127.0.0.1:{}", addr.port());
        Some(addr)
    } else {
        None
    };
    let need_socks_link = scenarios.contains(&Scenario::S1) || scenarios.contains(&Scenario::S2);
    let socks_port = if need_socks_link {
        let (port, sh, ch) = topology::start_reality_link(echo_port).await?;
        spawn_infra(&mut infra, "reality infra", sh.into_iter().chain(ch), &failures);
        topology::probe_socks_roundtrip(port, echo_port).await?;
        println!(
            "[xray-stress] reality link ready: socks=127.0.0.1:{port} echo=127.0.0.1:{echo_port}"
        );
        Some(port)
    } else {
        None
    };
    let kcp_socks_port = if scenarios.contains(&Scenario::S4) {
        let (port, sh, ch) = topology::start_kcp_link(echo_port).await?;
        spawn_infra(&mut infra, "kcp infra", sh.into_iter().chain(ch), &failures);
        topology::probe_socks_roundtrip(port, echo_port).await?;
        println!("[xray-stress] kcp link ready: socks=127.0.0.1:{port}");
        Some(port)
    } else {
        None
    };
    // listener 句柄必须活到 run 结束（bd 9xeai）：accept 泵宿主在 listener 的 scope 上，
    // 全程持有期覆盖泵的生命期；提前 drop 的收口**不**由 Drop 兜底保证（ADR-0004 §2.2 Q3）。
    let (quic_addr, _quic_listener) = if scenarios.contains(&Scenario::S3) {
        let (addr, listener) = quic_loop::start_quic_echo_server().await?;
        println!("[xray-stress] quic echo server ready: udp/{addr}");
        (Some(addr), Some(listener))
    } else {
        (None, None)
    };

    // s16/s17：真实 vless+tls 链路（半开握手风暴打它的协议端口；慢读压它的 socks 端口）
    let (tls_proto_port, tls_socks_port) = if scenarios.contains(&Scenario::S16)
        || scenarios.contains(&Scenario::S17)
    {
        let (proto_port, (socks_port, sh, ch)) = topology::start_vless_tls_link(echo_port).await?;
        spawn_infra(&mut infra, "vless-tls infra", sh.into_iter().chain(ch), &failures);
        topology::probe_socks_roundtrip(socks_port, echo_port).await?;
        println!(
            "[xray-stress] vless-tls link ready: proto=127.0.0.1:{proto_port} socks=127.0.0.1:{socks_port}"
        );
        (Some(proto_port), Some(socks_port))
    } else {
        (None, None)
    };

    // s19：26 入站同进程装配（单服务端实例 26 listener + 每链路一个 socks 客户端实例）
    let multi_links = if scenarios.contains(&Scenario::S19) {
        let (links, handles) = topology::start_multi_inbound_group().await?;
        spawn_infra(&mut infra, "multi-inbound infra", handles, &failures);
        for (name, port) in &links {
            topology::probe_socks_roundtrip(*port, echo_port).await?;
            println!("[xray-stress] {name} link ready: socks=127.0.0.1:{port}");
        }
        println!("[xray-stress] 26-inbound group ready: {} links", links.len());
        links
    } else {
        Vec::new()
    };

    // s5-s12：每场景独立协议链（表驱动装配 + 首连探针）
    let mut protocol_links: Vec<(Scenario, u16)> = Vec::new();
    for &(sc, name) in PROTOCOL_SCENARIOS {
        if !scenarios.contains(&sc) {
            continue;
        }
        let (port, sh, ch) = sc.start_link(echo_port).await?;
        spawn_infra(&mut infra, name, sh.into_iter().chain(ch), &failures);
        // 60s 预算：覆盖 QUIC 系握手失败浮现（quinn 对端拒接经 idle timeout ~30s）
        tokio::time::timeout(
            Duration::from_secs(60),
            topology::probe_socks_roundtrip(port, echo_port),
        )
        .await
        .map_err(|_| StressError::ProbeTimeout { name: name.to_string() })??;
        println!("[xray-stress] {name} link ready: socks=127.0.0.1:{port}");
        protocol_links.push((sc, port));
    }

    // --- 场景 spawn ---
    // bd fgnd6：按全组端口速率预算放大每轮间隔（超预算 = TIME_WAIT 顶穿动态端口 → 10048）
    let short_workers = count_short_workers(&scenarios, args.concurrency);
    let short_delay_ms = effective_delay_ms(
        args.s1_delay_ms,
        short_workers,
        ROUND_TRIP_PORTS,
        args.port_rate_budget,
    );
    if short_delay_ms != args.s1_delay_ms {
        println!(
            "[xray-stress] port-rate budget: {} short-burst workers × {} ports/round → per-round delay {}ms (base {}ms, budget {}/s)",
            short_workers,
            ROUND_TRIP_PORTS,
            short_delay_ms,
            args.s1_delay_ms,
            args.port_rate_budget
        );
    }
    if let Some(port) = socks_port {
        if scenarios.contains(&Scenario::S1) {
            let h = StatsHandle::new("s1-short");
            stats.push(h.clone());
            load.spawn(sc::s1_short_burst(
                port,
                echo_port,
                args.concurrency,
                deadline,
                h,
                short_delay_ms,
            ));
        }
        if scenarios.contains(&Scenario::S2) {
            let h = StatsHandle::new("s2-long");
            stats.push(h.clone());
            load.spawn(sc::s2_long_flow(port, echo_port, args.s2_conns, deadline, h));
        }
    }
    if let Some(addr) = quic_addr {
        let h = StatsHandle::new("s3-quic");
        stats.push(h.clone());
        load.spawn(quic_loop::s3_quic_reconnect_loop(addr, deadline, h));
    }
    if let (Some(port), true) = (kcp_socks_port, scenarios.contains(&Scenario::S4)) {
        let h = StatsHandle::new("s4-mixed-kcp");
        stats.push(h.clone());
        let short = (args.concurrency / 4).max(2);
        let long = (args.s2_conns / 2).max(1);
        load.spawn(sc::s4_mixed(port, echo_port, short, long, deadline, h, short_delay_ms));
    }
    for &(sc, port) in &protocol_links {
        let h = StatsHandle::new(sc.stats_name());
        stats.push(h.clone());
        if sc == Scenario::S18 {
            let udp_port = udp_echo_addr.map(|a| a.port()).unwrap_or(echo_port);
            load.spawn(sc::udp_short_burst(
                port,
                udp_port,
                args.concurrency,
                deadline,
                h,
                short_delay_ms,
            ));
        } else {
            load.spawn(sc::s1_short_burst(
                port,
                echo_port,
                args.concurrency,
                deadline,
                h,
                short_delay_ms,
            ));
        }
    }
    if let (Some(port), true) = (tls_proto_port, scenarios.contains(&Scenario::S16)) {
        let h = StatsHandle::new("s16-halfopen");
        stats.push(h.clone());
        // s16 半开直连 proto 端口每轮只耗 1 个：ports_per_round = 1
        let halfopen_delay_ms =
            effective_delay_ms(2, args.concurrency.max(1), 1, args.port_rate_budget);
        if halfopen_delay_ms != 2 {
            println!(
                "[xray-stress] port-rate budget: s16 halfopen → per-round delay {}ms (base 2ms)",
                halfopen_delay_ms
            );
        }
        load.spawn(sc::halfopen_storm(port, args.concurrency, halfopen_delay_ms, deadline, h));
    }
    if let (Some(port), true) = (tls_socks_port, scenarios.contains(&Scenario::S17)) {
        let h = StatsHandle::new("s17-slow-read");
        stats.push(h.clone());
        // 慢读连接数压到 1/4：单连接就在压满对端发送缓冲，条数过多只是抢 CPU
        load.spawn(sc::slow_reader(port, echo_port, (args.concurrency / 4).max(1), deadline, h));
    }
    for (name, port) in &multi_links {
        let h = StatsHandle::new(name);
        stats.push(h.clone());
        // 26 条链路共享并发预算：每链路 1/8 档，避免 26×32 打爆动态端口
        load.spawn(sc::s1_short_burst(
            *port,
            echo_port,
            (args.concurrency / 8).max(1),
            deadline,
            h,
            short_delay_ms,
        ));
    }
    println!("[xray-stress] {} scenario task groups running", stats.len());

    // --- 采样循环 ---
    let stats_for_assert = stats.clone();
    let mut sampler = Sampler::new(&run_id, out_dir, stats, checkpoint_interval(duration))?;
    let label = format!("scenarios={scenarios:?}");
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        #[allow(
            clippy::disallowed_methods,
            reason = "压测 run 时钟锚点；Clock 端口注入待 bd 39hko"
        )]
        let elapsed = duration.as_secs_f64() - (deadline - Instant::now()).as_secs_f64();
        if let Err(e) = sampler.sample_once(elapsed, interval, false) {
            eprintln!("[xray-stress] sampler error: {e}");
        }
        match sampler.maybe_checkpoint(duration, args.leak_threshold, &label) {
            Ok(true) => println!("[xray-stress] checkpoint written"),
            Ok(false) => {},
            Err(e) => eprintln!("[xray-stress] checkpoint error: {e}"),
        }
        #[allow(
            clippy::disallowed_methods,
            reason = "压测 run 时钟锚点；Clock 端口注入待 bd 39hko"
        )]
        if Instant::now() >= deadline {
            break;
        }
    }

    // --- 收尾：停负载（在途 roundtrip 落地），infra 保留供 drain 观察窗 ---
    // load 任务各自在 deadline 收工；30s 未收工 = 挂死证据（F-9），记失败位而非只打印。
    let stop = tokio::time::timeout(
        Duration::from_secs(30),
        drain_join(&mut load, "load worker", &failures),
    );
    if stop.await.is_err() {
        failures.record("load stop", &"timeout 30s, load workers hung");
        load.abort_all();
    }

    // drain 观察窗：负载已停、服务端实例存活，idle 连接按 connIdle 语义回收。
    // 固有堆积（如 s12 H3 connIdle 300s 窗口）→ RSS 回落/企稳；真泄漏 → 不落。
    // 行标 `__drain__`，由 tools/check_stress_leak.py 判定。
    if args.drain_secs > 0 {
        println!(
            "[xray-stress] drain window: {}s (idle-connection reclaim observation)",
            args.drain_secs
        );
        #[allow(
            clippy::disallowed_methods,
            reason = "压测 drain 观察窗时钟锚点；Clock 端口注入待 bd 39hko"
        )]
        let drain_end = Instant::now() + Duration::from_secs(args.drain_secs);
        // drain 窗自己的兜底：drain_secs + 60s（到点仍不退出 = 同样饿死）
        watchdog.extend_to(drain_end + Duration::from_secs(60));
        #[allow(
            clippy::disallowed_methods,
            reason = "压测 drain 观察窗时钟锚点；Clock 端口注入待 bd 39hko"
        )]
        let load_end = Instant::now();
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let elapsed = duration.as_secs_f64() + load_end.elapsed().as_secs_f64();
            if let Err(e) = sampler.sample_once(elapsed, interval, true) {
                eprintln!("[xray-stress] sampler error: {e}");
            }
            #[allow(
                clippy::disallowed_methods,
                reason = "压测 drain 观察窗时钟锚点；Clock 端口注入待 bd 39hko"
            )]
            if Instant::now() >= drain_end {
                break;
            }
        }
    }

    // --- 结束态功能探针（F-9）：进程退出码只证明没崩，不证明功能还活着。
    // drain 结束后每条已建链路再走一轮真实 roundtrip，任一条失败即整 run 失败。
    let mut links: Vec<(&str, u16)> = Vec::new();
    if let Some(port) = socks_port {
        links.push(("s1-s2-reality", port));
    }
    if let Some(port) = kcp_socks_port {
        links.push(("s4-kcp", port));
    }
    for &(sc, port) in &protocol_links {
        links.push((sc.stats_name(), port));
    }
    if let Some(port) = tls_socks_port {
        links.push(("s16-s17-vless-tls", port));
    }
    for (name, port) in &multi_links {
        links.push((name.as_str(), *port));
    }
    // 收尾段兜底：每条链路 30s 探针预算 + 余量（探针自身超时会记账，这里只管不退出的情形）
    #[allow(clippy::disallowed_methods, reason = "压测 run 时钟锚点；Clock 端口注入待 bd 39hko")]
    let probe_budget = Instant::now() + Duration::from_secs(30 * (links.len() as u64 + 2) + 120);
    watchdog.extend_to(probe_budget);
    if let Err(e) = probe_links(&links, echo_port).await {
        failures.record("end-state probe", &e);
    }
    if let Some(addr) = quic_addr {
        match tokio::time::timeout(Duration::from_secs(30), quic_loop::probe_quic_roundtrip(addr))
            .await
        {
            Ok(Ok(())) => println!("[xray-stress] end-state probe ok: s3-quic (udp/{addr})"),
            Ok(Err(e)) => failures.record("end-state probe s3-quic", &e),
            Err(_) => failures.record("end-state probe s3-quic", &"timeout 30s"),
        }
    }
    // s18 的 UDP 数据面必须单独探（TCP 探针过不代表 udp associate 路径活着）
    if let (Some(udp_echo), Some(&(_, socks))) =
        (udp_echo_addr, protocol_links.iter().find(|(sc, _)| *sc == Scenario::S18))
    {
        match tokio::time::timeout(
            Duration::from_secs(30),
            topology::probe_udp_roundtrip(socks, udp_echo.port()),
        )
        .await
        {
            Ok(Ok(())) => {
                println!("[xray-stress] end-state probe ok: s18-udp (udp/{})", udp_echo.port());
            },
            Ok(Err(e)) => failures.record("end-state probe s18-udp", &e),
            Err(_) => failures.record("end-state probe s18-udp", &"timeout 30s"),
        }
    }

    let rest = tokio::time::timeout(
        Duration::from_secs(10),
        drain_join(&mut infra, "infra task", &failures),
    );
    if rest.await.is_err() {
        // 服务端 serve 任务本就长活，10s 未收工是正常路径（下面 abort 收尾），不算失败。
        println!("[xray-stress] drain timeout, aborting stragglers");
        infra.abort_all();
    }

    let path = sampler.write_final_summary(duration, args.leak_threshold, &label)?;
    let rss = &sampler.samples_rss;
    println!(
        "[xray-stress] done. rss first={:.1}MB last={:.1}MB peak={:.1}MB; samples={}",
        rss.first().map_or(0.0, |s| s.1),
        rss.last().map_or(0.0, |s| s.1),
        rss.iter().map(|s| s.1).fold(f64::MIN, f64::max),
        rss.len(),
    );
    if let Some(v) = xray_stress::report::judge_leak(rss, args.leak_threshold) {
        if v.suspect {
            println!(
                "[xray-stress] WARNING: leak SUSPECT — slope {:.2} MB/h ({:.2} %/h > {:.0} MB/h)",
                v.slope_mb_per_h, v.slope_pct_per_h, args.leak_threshold
            );
        }
    }
    println!("[xray-stress] summary: {}", path.display());
    // 场景内资源断言（s16 半开风暴 fd 趋势 / s17 慢读 RSS）违规即判 run 失败：
    // 「进程活着但资源失控」不能被退出码漏掉（bd 2byyv）。
    let violations: u64 = stats_for_assert.iter().map(|h| h.snapshot().resource_violations).sum();
    if violations > 0 {
        failures.record("resource assertions", &format!("{violations} scenario violation(s)"));
    }
    let failed = failures.count();
    if failed > 0 {
        return Err(StressError::RunFailed { count: failed });
    }
    Ok(())
}

/// 任务失败账本（审计 F-26）：infra / 负载任务的 panic、JoinError、收工超时一律
/// 记数与 log，run 结束返回 Err。禁 `let _ = h.await` 式静默吞掉——
/// 那是 5h 长跑最隐蔽的假绿来源。
#[derive(Clone, Default)]
struct Failures(Arc<AtomicU64>);

impl Failures {
    fn record(&self, what: &str, detail: &dyn std::fmt::Display) {
        self.0.fetch_add(1, Ordering::Relaxed);
        tracing::error!("[xray-stress] {what} failed: {detail}");
    }

    fn count(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// infra 任务入池：panic/JoinError 记进失败账本（不再静默停摆）。
fn spawn_infra(
    set: &mut tokio::task::JoinSet<()>,
    label: &'static str,
    handles: impl IntoIterator<Item = tokio::task::JoinHandle<()>>,
    failures: &Failures,
) {
    for h in handles {
        let failures = failures.clone();
        set.spawn(async move {
            if let Err(e) = h.await {
                failures.record(label, &e);
            }
        });
    }
}

/// 收工一组任务，panic/取消一律记进失败账本（F-26）。
async fn drain_join(set: &mut tokio::task::JoinSet<()>, what: &str, failures: &Failures) {
    while let Some(res) = set.join_next().await {
        if let Err(e) = res {
            failures.record(what, &e);
        }
    }
}

/// 看门狗：tokio 定时器被饿死时的唯一退出保证。
///
/// 全速 loopback 负载（如 `--concurrency 32` = 192 worker）会让 tokio worker
/// 永不 park ⇒ timer wheel 不推进 ⇒ `tick.tick().await` / `sleep` / deadline
/// 检查全部失效，run 永不退出（真机 CI 实证：5 平台在 Run stress 后 2h40m+
/// 不退出）。本线程用 `std::thread::sleep`（不依赖 tokio 运行时）兜底。
///
/// 触发目标可延长但不可提前（负载段 → drain 段 → 收尾段）。
struct Watchdog(Arc<parking_lot::Mutex<Instant>>);

impl Watchdog {
    /// 起线程；`on_fire` 在目标到点且未被延长时调用一次。
    #[allow(
        clippy::disallowed_methods,
        reason = "看门狗必须是 OS 线程 + 真实 sleep：tokio 定时器正是被饿死的那个（全速 loopback 下 worker 不 park），走 tokio 就会一起失效"
    )]
    fn arm(target: Instant, on_fire: impl FnOnce() + Send + 'static) -> Self {
        let shared = Arc::new(parking_lot::Mutex::new(target));
        let slot = shared.clone();
        std::thread::spawn(move || {
            loop {
                let now = Instant::now();
                let target = *slot.lock();
                if now >= target {
                    on_fire();
                    return;
                }
                std::thread::sleep(target - now);
            }
        });
        Self(shared)
    }

    /// 把触发点往后推（只允许延长，避免收尾段被提前砍）。
    fn extend_to(&self, target: Instant) {
        let mut cur = self.0.lock();
        if target > *cur {
            *cur = target;
        }
    }
}

/// 结束态探针：每条已建链路各跑一轮真实 SOCKS roundtrip（审计 F-9：
/// 进程活着 ≠ 功能活着，任务级挂死必须判负）。
async fn probe_links(links: &[(&str, u16)], echo_port: u16) -> Result<()> {
    for (name, port) in links {
        tokio::time::timeout(
            Duration::from_secs(30),
            topology::probe_socks_roundtrip(*port, echo_port),
        )
        .await
        .map_err(|_| StressError::Probe(format!("{name} end-state probe timeout (30s)")))??;
        println!("[xray-stress] end-state probe ok: {name} (socks=127.0.0.1:{port})");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Scenario {
    S1,
    S2,
    S3,
    S4,
    S5,
    S6,
    S7,
    S8,
    S9,
    S10,
    S11,
    S12,
    S13,
    S14,
    S15,
    S16,
    S17,
    S18,
    S19,
}

/// 全场景（`--scenarios all`）；顺序即启动/报告顺序。
const ALL_SCENARIOS: &[Scenario] = &[
    Scenario::S1,
    Scenario::S2,
    Scenario::S3,
    Scenario::S4,
    Scenario::S5,
    Scenario::S6,
    Scenario::S7,
    Scenario::S8,
    Scenario::S9,
    Scenario::S10,
    Scenario::S11,
    Scenario::S12,
    Scenario::S13,
    Scenario::S14,
    Scenario::S15,
    Scenario::S16,
    Scenario::S17,
    Scenario::S18,
    Scenario::S19,
];

/// s5-s15/s18：每个场景一条独立协议链（短连接风暴 worker 复用 s1 语义）。
const PROTOCOL_SCENARIOS: &[(Scenario, &str)] = &[
    (Scenario::S5, "s5-vmess-ws"),
    (Scenario::S6, "s6-trojan-grpc"),
    (Scenario::S7, "s7-ss-tcp"),
    (Scenario::S8, "s8-tuic"),
    (Scenario::S9, "s9-anytls"),
    (Scenario::S10, "s10-vless-xhttp"),
    (Scenario::S11, "s11-http-proxy"),
    (Scenario::S12, "s12-vmess-h3"),
    (Scenario::S13, "s13-vless-ws"),
    (Scenario::S14, "s14-vless-httpupgrade"),
    (Scenario::S15, "s15-mux"),
    (Scenario::S18, "s18-udp"),
];

impl Scenario {
    /// s5-s12 → 对应协议链启动器（start_full 双实例）。
    async fn start_link(self, echo_port: u16) -> Result<topology::LinkHandles> {
        match self {
            Scenario::S5 => topology::start_vmess_ws_link(echo_port).await,
            Scenario::S6 => topology::start_trojan_grpc_link(echo_port).await,
            Scenario::S7 => topology::start_ss_link(echo_port).await,
            Scenario::S8 => topology::start_tuic_link(echo_port).await,
            Scenario::S9 => topology::start_anytls_link(echo_port).await,
            Scenario::S10 => topology::start_splithttp_link(echo_port).await,
            Scenario::S11 => topology::start_http_link(echo_port).await,
            Scenario::S12 => topology::start_vmess_h3_link(echo_port).await,
            Scenario::S13 => topology::start_vless_ws_link(echo_port).await,
            Scenario::S14 => topology::start_vless_httpupgrade_link(echo_port).await,
            Scenario::S15 => topology::start_mux_link(echo_port).await,
            Scenario::S18 => topology::start_udp_link(echo_port).await,
            _ => Err(StressError::Scenario("s1-s4 links are provisioned separately".into())),
        }
    }

    fn stats_name(self) -> &'static str {
        PROTOCOL_SCENARIOS.iter().find(|(s, _)| *s == self).map(|(_, n)| *n).unwrap_or("unknown")
    }
}

fn parse_scenarios(s: &str) -> Result<Vec<Scenario>> {
    let mut out = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if part.eq_ignore_ascii_case("all") {
            return Ok(ALL_SCENARIOS.to_vec());
        }
        // "s13" → ALL_SCENARIOS[12]：编号即矩阵位次，新增场景只改 ALL_SCENARIOS
        let idx = part
            .strip_prefix(['s', 'S'])
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1));
        match idx.and_then(|i| ALL_SCENARIOS.get(i)) {
            Some(sc) => out.push(*sc),
            None => {
                return Err(StressError::Scenario(format!(
                    "unknown scenario: {part} (expect s1..s{}|all)",
                    ALL_SCENARIOS.len()
                )));
            },
        }
    }
    if out.is_empty() {
        return Err(StressError::Scenario("empty --scenarios".into()));
    }
    Ok(out)
}

/// 场景分组（bd fgnd6）：端口预算的实证安全拆分 = 大组 + s16/s18 各自单列。
/// s16 半开风暴 ~500 conn/s/worker 是动态端口预算的最大消耗方（stress-all 双跑
/// 实锤 10048 dial 风暴）；s18 UDP associate 依赖空闲 UDP 端口预算，共租下其
/// 端态探针曾超时。其余场景按 `group_size` 顺序切块；`group_size == 0` 或场景数
/// 不超过它时保持单组（CI 批次形态，metrics.csv 落原位供门禁读取）。
fn group_scenarios(selected: Vec<Scenario>, group_size: usize) -> Vec<Vec<Scenario>> {
    if group_size == 0 || selected.len() <= group_size {
        return vec![selected];
    }
    let mut rest = Vec::new();
    let mut pinned: Vec<Vec<Scenario>> = Vec::new();
    for sc in selected {
        if sc == Scenario::S16 || sc == Scenario::S18 {
            pinned.push(vec![sc]);
        } else {
            rest.push(sc);
        }
    }
    let mut groups: Vec<Vec<Scenario>> =
        rest.chunks(group_size.max(1)).map(|c| c.to_vec()).collect();
    groups.extend(pinned);
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--scenarios` 解析：all = 全 19 个（新增场景只改 ALL_SCENARIOS），编号越界显式失败。
    #[test]
    fn parse_scenarios_covers_all_and_rejects_out_of_range() {
        assert_eq!(parse_scenarios("all").unwrap().len(), ALL_SCENARIOS.len());
        assert_eq!(ALL_SCENARIOS.len(), 19, "19 场景矩阵（s1-s19）");
        assert_eq!(parse_scenarios("s13,s19").unwrap(), vec![Scenario::S13, Scenario::S19]);
        assert_eq!(parse_scenarios(" S7 ").unwrap(), vec![Scenario::S7]);
        assert!(parse_scenarios("s20").is_err(), "越界编号必须拒");
        assert!(parse_scenarios("s0").is_err(), "s0 无对应场景");
        assert!(parse_scenarios("").is_err(), "空场景集必须拒");
    }

    /// bd fgnd6：实证安全拆分 = Group A(17) + s16 单列 + s18 单列，all(19) 必须照此分组。
    #[test]
    fn grouping_splits_all19_like_proven_split() {
        let groups = group_scenarios(parse_scenarios("all").unwrap(), 17);
        assert_eq!(groups.len(), 3, "groups={groups:?}");
        assert_eq!(groups[0].len(), 17);
        assert_eq!(groups[1], vec![Scenario::S16]);
        assert_eq!(groups[2], vec![Scenario::S18]);
        let flat: Vec<Scenario> = groups.concat();
        assert_eq!(flat.len(), 19, "分组不得丢场景");
    }

    /// CI 批次形态（a/b/c 各 ≤7 个场景，含 s16/s18）：必须保持单组不拆，
    /// metrics.csv 落原位——CI 泄漏门禁与功能断言读 stress-out/metrics.csv。
    #[test]
    fn grouping_keeps_ci_batches_single() {
        for batch in ["s1,s2,s3,s4,s5,s6", "s7,s8,s9,s10,s11,s12", "s13,s14,s15,s16,s17,s18,s19"] {
            let groups = group_scenarios(parse_scenarios(batch).unwrap(), 17);
            assert_eq!(groups.len(), 1, "{batch} must stay single, got {groups:?}");
        }
    }

    #[test]
    fn grouping_disabled_with_zero() {
        let groups = group_scenarios(parse_scenarios("all").unwrap(), 0);
        assert_eq!(groups.len(), 1);
    }

    #[test]
    fn grouping_chunks_remainder_and_pins_storm_scenarios() {
        // 显式缩小组大小：余下场景按序切块，s16/s18 仍单列在尾部
        let groups = group_scenarios(parse_scenarios("all").unwrap(), 6);
        assert_eq!(groups.len(), 5, "17 rest → 6/6/5 + s16 + s18, got {groups:?}");
        assert_eq!(groups[3], vec![Scenario::S16]);
        assert_eq!(groups[4], vec![Scenario::S18]);
        let flat: Vec<Scenario> = groups.concat();
        assert_eq!(flat.len(), 19);
    }

    /// bd fgnd6 端口速率预算：换算公式（×3 折算）与分母计数。
    #[test]
    fn effective_delay_matches_workers_to_budget() {
        assert_eq!(
            effective_delay_ms(150, 76, ROUND_TRIP_PORTS, 90),
            2534,
            "ceil(76*3*1000/90)=2534"
        );
        assert_eq!(
            effective_delay_ms(150, 2, ROUND_TRIP_PORTS, 90),
            150,
            "预算内保持 base（2*3*1000/90=67<150）"
        );
        assert_eq!(effective_delay_ms(150, 0, ROUND_TRIP_PORTS, 90), 150, "无 worker 用 base");
        assert_eq!(effective_delay_ms(150, 76, ROUND_TRIP_PORTS, 0), 150, "budget=0 关闭预算");
        assert_eq!(
            effective_delay_ms(2, 4, 1, 90),
            45,
            "s16 独组形态（每轮 1 端口）ceil(4*1000/90)=45"
        );
    }

    #[test]
    fn short_worker_count_covers_budget_denominator() {
        // all @ conc4：S1(4) + S4(max(4/4,2)=2) + 12 协议链×4 + s19 26×1 = 80
        assert_eq!(count_short_workers(&parse_scenarios("all").unwrap(), 4), 80);
        // CI 批次 c（s13-s15,s17,s19 + s16/s18 不入分母？s18 在协议链表内要计）
        // s13,s14,s15,s16,s17,s18,s19 @ conc8：链路 s13/s14/s15/s18 各 8 = 32 + s19 26×1 = 58
        assert_eq!(
            count_short_workers(&parse_scenarios("s13,s14,s15,s16,s17,s18,s19").unwrap(), 8),
            58
        );
        // 单场景 s7 @ conc4：仅协议链 4
        assert_eq!(count_short_workers(&parse_scenarios("s7").unwrap(), 4), 4);
        // 纯长连接/风暴/UDP-QUIC 场景不计
        assert_eq!(count_short_workers(&parse_scenarios("s2,s3,s16,s17").unwrap(), 8), 0);
    }

    /// 新增场景的统计名必须在表里（否则 summary/metrics 出现 "unknown" 行）。
    #[test]
    fn every_protocol_scenario_has_stats_name() {
        for &(sc, name) in PROTOCOL_SCENARIOS {
            assert_eq!(sc.stats_name(), name, "{name} 统计名与表不一致");
        }
    }

    #[tokio::test]
    async fn end_state_probe_fails_on_dead_link() {
        // 已释放端口 = 链路已死（accept 泵停摆 / 进程僵死的最小复现形态）。
        // 死端口探针（bd m5o6o）：同 binary 并发用例（scenarios 的 fake_socks）会绑
        // 临时端口，可能抢到探针端口并应答 SOCKS ⇒ 探针不再失败；换新死端口重试。
        for _ in 0..5 {
            let dead = topology::pick_free_port().await;
            match probe_links(&[("dead-link", dead)], 9).await {
                Ok(()) => continue, // 端口被并发用例抢占并应答 → 换探针重试
                Err(err) => {
                    assert!(matches!(err, StressError::Probe(_)), "unexpected: {err:?}");
                    return;
                },
            }
        }
        panic!("连续 5 个死端口探针都连通（并发用例持续抢占临时端口）");
    }

    #[tokio::test]
    async fn panicked_task_records_failure() {
        // F-26 验收：任务 panic ⇒ JoinError ⇒ 失败账本计数 > 0 ⇒ run 返回 Err(RunFailed)
        let failures = Failures::default();
        let mut set = tokio::task::JoinSet::new();
        set.spawn(async { panic!("boom") });
        drain_join(&mut set, "test task", &failures).await;
        assert_eq!(failures.count(), 1, "panic 必须进失败账本");
    }

    /// 看门狗必须在目标到点后触发（不依赖 tokio 运行时——本测试没有 runtime）。
    #[test]
    #[allow(clippy::disallowed_methods, reason = "测试计时锚点")]
    fn watchdog_fires_after_target() {
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = fired.clone();
        let _wd = Watchdog::arm(Instant::now() + Duration::from_millis(50), move || {
            flag.store(true, Ordering::Relaxed);
        });
        std::thread::sleep(Duration::from_millis(400));
        assert!(fired.load(Ordering::Relaxed), "到点必须触发");
    }

    /// 延长后不得提前触发（drain / 收尾段要靠这条不被砍）。
    #[test]
    #[allow(clippy::disallowed_methods, reason = "测试计时锚点")]
    fn watchdog_extension_defers_fire() {
        // 余量对齐 CI 负载（run 51893651623）：arm→extend_to 之间主线程被调度延迟
        // 超过旧目标（原 50ms）时，看门狗按契约在旧目标合法触发 ⇒ 断言误红。
        // 旧目标放大到 300ms 后，>300ms 的 arm→extend 停顿不再现实。
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = fired.clone();
        let base = Instant::now();
        let wd = Watchdog::arm(base + Duration::from_millis(300), move || {
            flag.store(true, Ordering::Relaxed);
        });
        wd.extend_to(base + Duration::from_millis(1200));
        std::thread::sleep(Duration::from_millis(600));
        assert!(!fired.load(Ordering::Relaxed), "延长后不得在旧目标点触发");
        std::thread::sleep(Duration::from_millis(900));
        assert!(fired.load(Ordering::Relaxed), "新目标点必须触发");
    }

    /// 只允许往后退：传更早的目标不得缩短（否则收尾段可能被负载段的旧目标砍掉）。
    #[test]
    #[allow(clippy::disallowed_methods, reason = "测试计时锚点")]
    fn watchdog_extension_never_shortens() {
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = fired.clone();
        let base = Instant::now();
        let wd = Watchdog::arm(base + Duration::from_millis(300), move || {
            flag.store(true, Ordering::Relaxed);
        });
        wd.extend_to(base + Duration::from_millis(10));
        std::thread::sleep(Duration::from_millis(150));
        assert!(!fired.load(Ordering::Relaxed), "更早的目标不得提前触发");
    }
}
