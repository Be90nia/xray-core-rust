#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr)] // CLI 可执行入口：错误/结果直写 stderr 即产品接口
//! # xray CLI 入口
//!
//! 对应 Go `main/main.go`。clap derive 替代 Go 自定义 `base.Command` 框架。
//!
//! ## v4 兼容
//!
//! Go 端 `getArgsV4Compatible` 处理 v4 兼容：无子命令时默认 `run`。
//! Rust 端 clap `Option<Command>` + `unwrap_or(Command::Run)` 实现等价语义。
//!
//! ## 子命令
//!
//! - `xray run` — 运行（默认）
//! - `xray version` — 版本信息
//! - `xray uuid` — 生成 UUID
//! - `xray api <sub>` — API 命令（23 个子命令，Go main/commands/all/api/api.go）
//! - `xray tls <sub>` — TLS 工具
//! - `xray convert <sub>` — 格式转换
//! - `xray base64 <encode|decode>` — Base64 编解码（Go common/base64 前缀语义）
//! - `xray x25519`（别名 curve25519）/ `wg` / `mldsa65` / `mlkem768` / `vlessenc` — 密钥生成

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use xray_cli::{
    commands::{
        api_args::*,
        api_exec, base64, keys,
        tool::{self, ConvertCommand, TlsCommand},
    },
    error::CliError,
    run::{self, RunArgs},
    version,
};

/// CLI 顶层结构。
#[derive(Parser, Debug)]
#[command(name = "xray", about = "Xray is a platform for building proxies.")]
struct Cli {
    /// 子命令。未指定时默认 `run`（v4 兼容）。
    #[command(subcommand)]
    command: Option<Command>,
}

/// API 子命令组。
#[derive(Subcommand, Debug)]
enum ApiCommand {
    /// Add an inbound.
    #[command(alias = "adi")]
    AddInbound(AddInboundArgs),

    /// Remove an inbound.
    #[command(alias = "rmi")]
    RemoveInbound(RemoveInboundArgs),

    /// Add an outbound.
    #[command(alias = "ado")]
    AddOutbound(AddOutboundArgs),

    /// Remove an outbound.
    #[command(alias = "rmo")]
    RemoveOutbound(RemoveOutboundArgs),

    /// Add a routing rule.
    #[command(alias = "adrules")]
    AddRule(AddRuleArgs),

    /// Remove a routing rule.
    #[command(alias = "rmrules")]
    RemoveRule(RemoveRuleArgs),

    /// List all inbounds.
    #[command(alias = "lsi")]
    ListInbounds(ListInboundsArgs),

    /// List all outbounds.
    #[command(alias = "lso")]
    ListOutbounds(ListOutboundsArgs),

    /// List all routing rules.
    #[command(alias = "lsrules")]
    ListRules(ListRulesArgs),

    /// Get stats by name.
    Stats(StatsArgs),

    /// Query stats by pattern.
    #[command(alias = "statsquery")]
    StatsQuery(StatsQueryArgs),

    /// Get system stats.
    #[command(alias = "statssys")]
    SysStats(SysStatsArgs),

    /// Restart logger.
    #[command(alias = "restartlogger")]
    RestartLogger(RestartLoggerArgs),

    /// Add a user to an inbound.
    #[command(alias = "adu")]
    AddUser(AddUserArgs),

    /// Remove a user from an inbound.
    #[command(alias = "rmu")]
    RemoveUser(RemoveUserArgs),

    /// Get inbound user info.
    #[command(alias = "inbounduser")]
    InboundUser(InboundUserArgs),

    /// Get inbound user count.
    #[command(alias = "inboundusercount")]
    InboundUserCount(InboundUserCountArgs),

    /// Get balancer info.
    #[command(alias = "bi")]
    BalancerInfo(BalancerInfoArgs),

    /// Override balancer target.
    #[command(alias = "bo")]
    BalancerOverride(BalancerOverrideArgs),

    /// Block source IPs.
    #[command(alias = "sib")]
    SourceIpBlock(SourceIpBlockArgs),

    /// Get online stats for a user.
    #[command(alias = "statsonline")]
    StatsOnline(StatsOnlineArgs),

    /// Get online IP list.
    #[command(alias = "statsonlineiplist")]
    OnlineIpList(OnlineIpListArgs),

    /// Get all online users.
    #[command(alias = "statsgetallonlineusers")]
    OnlineUsers(OnlineUsersArgs),
}

/// 子命令枚举。
#[derive(Subcommand, Debug)]
enum Command {
    /// Run Xray with config, the default command.
    Run(RunArgs),

    /// Print version info.
    Version,

    /// Generate UUID.
    Uuid(tool::UuidArgs),

    /// Generate key pair for X25519 key exchange (REALITY, VLESS Encryption).
    #[command(visible_alias = "curve25519")]
    X25519(keys::X25519Args),

    /// Generate key pair for X25519 key exchange (WireGuard).
    Wg(keys::WgArgs),

    /// Generate key pair for ML-DSA-65 post-quantum signature (REALITY).
    Mldsa65(keys::Mldsa65Args),

    /// Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption).
    Mlkem768(keys::Mlkem768Args),

    /// Generate decryption/encryption json pair (VLESS Encryption).
    Vlessenc,

    /// API commands to interact with a running Xray instance.
    Api {
        #[command(subcommand)]
        command: ApiCommand,
    },

    /// TLS tool commands.
    Tls {
        #[command(subcommand)]
        command: TlsCommand,
    },

    /// Convert config format.
    Convert {
        #[command(subcommand)]
        command: ConvertCommand,
    },

    /// Encode and decode Base64.
    // 组 Long 对齐 Go CmdBase64.Long（挂变体 attr：变体 doc 派生的 .long_about(None)
    // 会清掉 Base64Command enum 层的 about，clap_derive-4.6.1 subcommand.rs 同机制）。
    #[command(long_about = "xray base64 provides tools to encode and decode arbitrary bytes.")]
    Base64 {
        #[command(subcommand)]
        command: base64::Base64Command,
    },
}

// bd uf2p: mimalloc 全局分配器（feature 默认开；--no-default-features 回退
// 系统分配器）。proxy 小对象密集分配场景公开基准 +5-15%。
// P0 护栏：包一层计数 wrapper，XRAY_ALLOC_STATS=1 时启用进程级统计，
// 默认零开销直通（alloc_stats 模块文档）。
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL_ALLOC: xray_cli::alloc_stats::StatsAlloc<mimalloc::MiMalloc> =
    xray_cli::alloc_stats::StatsAlloc(mimalloc::MiMalloc);

// bd vjbq: Go `base.Command` 的 flag 风格是单横线长名（`-test`/`-config`/`-format`），
// clap 会把 `-test` 拆成短参聚合 `-t -e -s -t` 而报 unexpected argument——passwall
// 启动预检 `xray run -test -c` 即因此阻塞。归一化：已登记长名（含 `-x=v` 形态）
// 补足双横线；未登记 token（真短参聚合如 `-c`）原样保留。
const GO_STYLE_LONG_FLAGS: &[&str] =
    &["config", "confdir", "format", "test", "dump", "unix", "version", "help", "gzip"];

fn normalize_go_style_args(mut argv: Vec<String>) -> Vec<String> {
    // Go v4 兼容（getArgsV4Compatible）：首个 token 若不是子命令、也非顶层
    // help/version 旗标，则按"默认 run 的参数"处理——插 `run` 到 argv[1]。
    const KNOWN_SUBS: &[&str] = &[
        "run",
        "version",
        "uuid",
        "api",
        "tls",
        "convert",
        "base64",
        "x25519",
        "curve25519",
        "wg",
        "mldsa65",
        "mlkem768",
        "vlessenc",
    ];
    let needs_run_insert = match argv.get(1) {
        None => true, // 裸 `xray` → 默认 run
        Some(a) => {
            !(KNOWN_SUBS.contains(&a.as_str())
                || matches!(a.as_str(), "-h" | "--help" | "-version" | "--version"))
        },
    };
    if needs_run_insert {
        argv.insert(1, "run".into());
    }
    for tok in argv.iter_mut().skip(1) {
        let Some(name) = tok.strip_prefix('-') else { continue };
        if name.starts_with('-') {
            continue; // 已是双横线长名
        }
        let (base, eq_val) = match name.split_once('=') {
            Some((b, v)) => (b, Some(v)),
            None => (name, None),
        };
        if GO_STYLE_LONG_FLAGS.contains(&base) {
            *tok = match eq_val {
                Some(v) => format!("--{base}={v}"),
                None => format!("--{base}"),
            };
        }
    }
    argv
}

// HC-1 路线 B：blocking 池上限显式化——原 `#[tokio::main]` 隐式 max_blocking_threads=512，
// 而每个 mKCP dialer 连接的收包循环（transport-kcp register.rs per-conn spawn_blocking，
// 阻塞 read_packet 直至连接关闭）终身钉死 1 条 blocking 线程：≥512 并发 mKCP 连接即饿死
// 整池，连锁饿死 observatory/metrics 的 spawn_blocking。择路线 B 而非收包 async 化的
// 代码现状依据：PacketInput/UdpHub 均为 dyn trait 跨工厂边界，async 化需 dyn-compatible
// 重构（Pin<Box<dyn Future>>）横跨 udp_hub/dialer/finalmask 链与全部 mock，回归风险与
// P2 不成比例；路线 B 显式抬高上限（线程按需 spawn、闲置回收，上限本身零内存成本）
// + 池水位周期监控，把静默饿死转成有界可观测。
fn main() -> std::process::ExitCode {
    lift_timer_resolution();
    let max_blocking = max_blocking_threads();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(max_blocking)
        .build()
        .expect("tokio runtime must build");
    // bd lh4az B1：mKCP 钉线预算与池上限**同源**（池的一半）——预算写死会与
    // `XRAY_MAX_BLOCKING_THREADS` 脱钩，池被改小时 spawn_blocking 照样排队静默
    // 挂死。`.max(1)` 防池=1 时预算 0 拒掉全部 mKCP 连接。
    xray_transport_kcp::set_pinned_recv_budget((max_blocking / 2).max(1) as u64);
    runtime.block_on(async_main())
}

/// bd vgje1 实验臂（gpw69 方案生产化评估）：清进程节流位 + 抬计时器分辨率。
/// Windows 11 对后台/受限进程静默忽略 timeBeginPeriod——先清
/// PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION 位再抬 1ms；进程独占
/// 生命周期，入口一次性生效，无需恢复面（退出即还原）。
#[cfg(windows)]
fn lift_timer_resolution() {
    use windows_sys::Win32::{
        Media::timeBeginPeriod,
        System::Threading::{
            GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
            ProcessPowerThrottling, SetProcessInformation,
        },
    };
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
        StateMask: 0,
    };
    // SAFETY: GetCurrentProcess 返回伪句柄；state 为合法 PROCESS_POWER_THROTTLING_STATE。
    let ok = unsafe {
        SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            (&raw const state).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    };
    if ok == 0 {
        eprintln!(
            "xray: SetProcessInformation(ProcessPowerThrottling) failed; timeBeginPeriod may be silently ignored"
        );
    }
    // SAFETY: 无指针参数；进程级计时器分辨率请求，寿命=进程。
    unsafe {
        let _ = timeBeginPeriod(1);
    }
}

/// 非 Windows 平台无节流豁免面（timeBeginPeriod 为 Windows API）。
#[cfg(not(windows))]
fn lift_timer_resolution() {}

/// HC-1：blocking 池上限缺省值。tokio 缺省 512 对 ≥512 并发 mKCP 钉线场景无余量；
/// 1024 = 512 mKCP 预算 + observatory/metrics 等其余 spawn_blocking 的余量。
/// 线程按需创建、闲置回收，上限本身零内存成本。XRAY_MAX_BLOCKING_THREADS 可覆盖。
const DEFAULT_MAX_BLOCKING_THREADS: usize = 1024;

/// 解析 XRAY_MAX_BLOCKING_THREADS：缺失/非数字/≤0 回退缺省（tokio 对 0 会 panic）。
fn max_blocking_threads_from(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_BLOCKING_THREADS)
}

fn max_blocking_threads() -> usize {
    max_blocking_threads_from(std::env::var("XRAY_MAX_BLOCKING_THREADS").ok().as_deref())
}

/// HC-1 路线 B 暴露监控：周期采样 mKCP 钉线数与显式 blocking 池上限的对表水位。
/// tokio stable `RuntimeMetrics` 无 blocking 池指标（`num_blocking_threads` 等在
/// `cfg_unstable_metrics` 门内，本仓不用 tokio_unstable），钉线数来自 kcp crate
/// 应用侧计数（`pinned_recv_loops`）。达半预算即 warn（≥512 钉线曾饿死缺省池的
/// 早期信号）；平水位 debug。run 模式订阅者挂载前（≤30s 窗口）的采样静默丢弃
/// 属预期——启动基线由 log_runtime_snapshot 覆盖。
fn spawn_blocking_pool_monitor() {
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：常驻监控任务（HC-1 路线 B blocking 池水位采样）；进程级常驻：任务在进程启动时起、生命周期 = 进程（无宿主组件可挂），随进程退出回收，不迁托管口"
    )]
    tokio::spawn(async {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await; // 首跳立即完成，只看后续周期
        loop {
            interval.tick().await;
            let pinned = xray_transport_kcp::pinned_recv_loops();
            let cap = max_blocking_threads();
            if pool_budget_at_risk(pinned, cap) {
                xray_cli::LOG.warn(format!(
                    "pinned_recv_loops={pinned} max_blocking_threads={cap} mKCP pinned recv loops reached half the blocking pool cap; spawn_blocking budget at risk"
                ));
            } else {
                xray_cli::LOG.debug(format!(
                    "pinned_recv_loops={pinned} max_blocking_threads={cap} blocking pool headroom ok"
                ));
            }
        }
    });
}

/// 钉线数达显式上限一半即视为预算告急（HC-1：≥512 钉线曾饿死缺省 512 池）。
fn pool_budget_at_risk(pinned: u64, cap: usize) -> bool {
    pinned as usize * 2 >= cap
}

async fn async_main() -> std::process::ExitCode {
    // P0 护栏：计数分配器开关解析 + dump 线程（未开 env 时零开销直返）。
    xray_cli::alloc_stats::init();
    // 9tk4：tracing subscriber 不再在此急切初始化（此前固定 EnvFilter "info"
    // 完全绕过 loglevel 配置）。`run` 路径在配置解析后按 `log.loglevel`
    // 推导过滤器（见 run::execute → run::init_tracing）；其余工具子命令
    // 维持原 info 默认。RUST_LOG 仍可覆盖（例:RUST_LOG=xray_tls=debug）。
    // bd xag3③：env 热路径闸门启动期显式解析一次（对齐 Go reloadEnvSettings；
    // LazyLock 首调兜底，此处为显式语义锚点）。
    xray_common::platform::env::reload_env_settings();
    // bd vjbq：版本号单一事实源 = xray-core 版本模块。clap 4.6
    // `Command::version` 按 `IntoResettable<Str>` 收参（Str 仅 From<&'static str>），
    // derive 属性与运行期 String 均不可入——经 LazyLock 静态量 deref 出
    // &'static str 注入 builder 后再解析。语义等价 `Cli::parse_from`
    // （get_matches_from + from_arg_matches，错误同走 clap exit）。
    let matches = <Cli as CommandFactory>::command()
        .version(&**version::VERSION)
        .get_matches_from(normalize_go_style_args(std::env::args().collect()));
    let cli = <Cli as FromArgMatches>::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    // v4 兼容：无子命令时默认 run
    let command = cli.command.unwrap_or(Command::Run(RunArgs::default()));
    if !matches!(command, Command::Run(_)) {
        run::init_tracing("info");
        // 票 037f：同 run 路径——未实现的 Go env flag 被设置时指名 warn。
        xray_common::platform::env::warn_unsupported_env_flags();
        // P3 护栏（tokio #8065/#8120 教训）：启动期一次性抓取 RuntimeMetrics 快照
        // 并以 tracing::info 输出，便于日志归档 worker 行为基线（park/busy/noop/steal）。
        // 失败仅记 warn，不影响主路径。
        // HC-3：快照必须在 tracing 初始化之后——此前 run 生产路径走到这里时
        // subscriber 尚未挂载（run::execute 内才 init_tracing），info 被吞、
        // 日志缺 worker 基线行。run 路径的对应调用在 run::execute 的
        // init_tracing 之后（run.rs，PM 批准临时纳入 owned）。
        xray_common::runtime_guard::log_runtime_snapshot("startup");
        // bd qxqw：工具子命令同样输出内核身份（tracing→stderr，不影响 stdout 接口）。
        xray_cli::identity::log_kernel_identity();
    }
    // HC-1：blocking 池水位周期监控（路线 B 暴露监控，见 spawn_blocking_pool_monitor）。
    spawn_blocking_pool_monitor();
    match execute(command).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            // Go main/run.go:82 配置错误退出码 23（systemd 等 init 不重启）。
            // 其他错误（IO / API / 参数）用 1。
            eprintln!("Error: {e}");
            if matches!(
                e,
                CliError::ConfigNotFound(_)
                    | CliError::ConfigLoadFailed(_)
                    | CliError::InvalidConfig(_)
            ) {
                std::process::ExitCode::from(23)
            } else {
                std::process::ExitCode::FAILURE
            }
        },
    }
}

/// API 子命令 dispatch。
async fn execute_api(cmd: &ApiCommand) -> Result<(), CliError> {
    match cmd {
        ApiCommand::AddInbound(args) => api_exec::execute_add_inbound(args).await,
        ApiCommand::RemoveInbound(args) => api_exec::execute_remove_inbound(args).await,
        ApiCommand::AddOutbound(args) => api_exec::execute_add_outbound(args).await,
        ApiCommand::RemoveOutbound(args) => api_exec::execute_remove_outbound(args).await,
        ApiCommand::AddRule(args) => api_exec::execute_add_rule(args).await,
        ApiCommand::RemoveRule(args) => api_exec::execute_remove_rule(args).await,
        ApiCommand::ListInbounds(args) => api_exec::execute_list_inbounds(args).await,
        ApiCommand::ListOutbounds(args) => api_exec::execute_list_outbounds(args).await,
        ApiCommand::ListRules(args) => api_exec::execute_list_rules(args).await,
        ApiCommand::Stats(args) => api_exec::execute_stats(args).await,
        ApiCommand::StatsQuery(args) => api_exec::execute_stats_query(args).await,
        ApiCommand::SysStats(args) => api_exec::execute_sys_stats(args).await,
        ApiCommand::RestartLogger(args) => api_exec::execute_restart_logger(args).await,
        ApiCommand::AddUser(args) => api_exec::execute_add_user(args).await,
        ApiCommand::RemoveUser(args) => api_exec::execute_remove_user(args).await,
        ApiCommand::InboundUser(args) => api_exec::execute_inbound_user(args).await,
        ApiCommand::InboundUserCount(args) => api_exec::execute_inbound_user_count(args).await,
        ApiCommand::BalancerInfo(args) => api_exec::execute_balancer_info(args).await,
        ApiCommand::BalancerOverride(args) => api_exec::execute_balancer_override(args).await,
        ApiCommand::SourceIpBlock(args) => api_exec::execute_source_ip_block(args).await,
        ApiCommand::StatsOnline(args) => api_exec::execute_stats_online(args).await,
        ApiCommand::OnlineIpList(args) => api_exec::execute_online_ip_list(args).await,
        ApiCommand::OnlineUsers(args) => api_exec::execute_online_users(args).await,
    }
}

/// 子命令 dispatch。
async fn execute(command: Command) -> Result<(), CliError> {
    match command {
        Command::Run(args) => run::execute(args).await,
        Command::Version => {
            version::print_version();
            Ok(())
        },
        Command::Uuid(args) => tool::execute_uuid(&args),
        Command::X25519(args) => keys::execute_x25519(&args),
        Command::Wg(args) => keys::execute_wg(&args),
        Command::Mldsa65(args) => keys::execute_mldsa65(&args),
        Command::Mlkem768(args) => keys::execute_mlkem768(&args),
        Command::Vlessenc => keys::execute_vlessenc(),
        Command::Api { command } => execute_api(&command).await,
        Command::Tls { command } => tool::execute_tls(&command).await,
        Command::Convert { command } => tool::execute_convert(&command),
        Command::Base64 { command } => base64::execute_base64(&command),
    }
}

#[cfg(test)]
mod go_flag_tests {
    use super::normalize_go_style_args;

    fn v(args: &[&str]) -> Vec<String> {
        normalize_go_style_args(
            std::iter::once("xray".to_string()).chain(args.iter().map(|s| s.to_string())).collect(),
        )
    }

    #[test]
    fn passwall_preset_single_dash_test() {
        // bd vjbq 阻塞场景: passwall 预检 `xray run -test -c cfg`
        assert_eq!(
            v(&["run", "-test", "-c", "a.json"]),
            vec!["xray", "run", "--test", "-c", "a.json"]
        );
    }

    #[test]
    fn default_run_insertion() {
        // 裸 xray → run (Go v4)
        assert_eq!(v(&[]), vec!["xray", "run"]);
        // 前导单横线旗标(非子命令) → 插 run (Go main.go 语义)
        assert_eq!(v(&["-test", "-c", "a.json"]), vec!["xray", "run", "--test", "-c", "a.json"]);
        assert_eq!(v(&["-config=a.json"]), vec!["xray", "run", "--config=a.json"]);
    }

    #[test]
    fn known_long_flags_normalized() {
        assert_eq!(
            v(&["run", "-config", "a.json", "-format", "json"]),
            vec!["xray", "run", "--config", "a.json", "--format", "json"]
        );
        assert_eq!(
            v(&["run", "-confdir", "/etc/x", "-dump"]),
            vec!["xray", "run", "--confdir", "/etc/x", "--dump"]
        );
    }

    #[test]
    fn short_flags_and_subcommands_untouched() {
        // 真短参聚合(未登记名)不动
        assert_eq!(v(&["run", "-c", "a.json"]), vec!["xray", "run", "-c", "a.json"]);
        // 双横线不动
        assert_eq!(v(&["run", "--test"]), vec!["xray", "run", "--test"]);
        // 子命令路径不受影响(uuid 是子命令, 不插 run)
        assert_eq!(v(&["uuid"]), vec!["xray", "uuid"]);
        assert_eq!(
            v(&["api", "adi", "-server=127.0.0.1:8080"]),
            vec!["xray", "api", "adi", "-server=127.0.0.1:8080"]
        );
    }

    #[test]
    fn top_level_help_version_skip_run_insert() {
        assert_eq!(v(&["-h"]), vec!["xray", "-h"]);
        assert_eq!(v(&["-version"]), vec!["xray", "--version"]);
    }
}

#[cfg(test)]
mod blocking_pool_tests {
    use super::{DEFAULT_MAX_BLOCKING_THREADS, max_blocking_threads_from, pool_budget_at_risk};

    #[test]
    fn max_blocking_threads_parse_falls_back_on_bad_input() {
        assert_eq!(max_blocking_threads_from(None), DEFAULT_MAX_BLOCKING_THREADS);
        assert_eq!(max_blocking_threads_from(Some("2048")), 2048);
        assert_eq!(
            max_blocking_threads_from(Some("garbage")),
            DEFAULT_MAX_BLOCKING_THREADS,
            "non-numeric must fall back to default"
        );
        assert_eq!(
            max_blocking_threads_from(Some("0")),
            DEFAULT_MAX_BLOCKING_THREADS,
            "0 must not reach tokio Builder (panics)"
        );
    }

    #[test]
    fn pool_budget_at_risk_threshold_is_half_cap() {
        assert!(!pool_budget_at_risk(0, DEFAULT_MAX_BLOCKING_THREADS));
        assert!(!pool_budget_at_risk(511, DEFAULT_MAX_BLOCKING_THREADS));
        assert!(
            pool_budget_at_risk(512, DEFAULT_MAX_BLOCKING_THREADS),
            "half of 1024 must trigger"
        );
        assert!(!pool_budget_at_risk(255, 512));
        assert!(pool_budget_at_risk(256, 512));
    }

    /// 池语义断言（HC-1 验收）：显式 max_blocking_threads=1 被 Builder 真实消费——
    /// 8 个 spawn_blocking 任务在单线程上限下仍全部完成（串行但不死锁不饿死）。
    #[test]
    fn blocking_pool_explicit_cap_keeps_pool_functional() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        rt.block_on(async {
            let mut handles = Vec::new();
            for i in 0..8_u32 {
                handles.push(tokio::task::spawn_blocking(move || i));
            }
            for (i, h) in handles.into_iter().enumerate() {
                assert_eq!(
                    h.await.unwrap(),
                    i as u32,
                    "spawn_blocking must complete under explicit cap"
                );
            }
        });
    }
}

// ===== bd dxecd B-10：CLI 多值参数（Go `api adrules c1.json c2.json` / `api bi b1 b2`）=====
#[cfg(test)]
mod b10_multi_arg_tests {
    use clap::Parser;

    use super::*;

    /// 多配置文件：Go `main/commands/all/api/rules_add.go` 接受 `c1.json [c2.json]...`。
    #[test]
    fn add_rule_accepts_multiple_config_files() {
        let cli = Cli::try_parse_from(["xray", "api", "add-rule", "c1.json", "c2.json", "c3.json"])
            .expect("多配置文件必须可解析");
        let Some(Command::Api { command: ApiCommand::AddRule(a) }) = cli.command else {
            panic!("应是 api add-rule")
        };
        assert_eq!(a.configs, vec!["c1.json", "c2.json", "c3.json"]);
    }

    /// 向后兼容：单配置文件用法（Go `adrules c1.json`）必须仍可用。
    #[test]
    fn add_rule_single_config_file_still_works() {
        let cli = Cli::try_parse_from(["xray", "api", "add-rule", "c1.json"])
            .expect("单配置文件必须可解析");
        let Some(Command::Api { command: ApiCommand::AddRule(a) }) = cli.command else {
            panic!("应是 api add-rule")
        };
        assert_eq!(a.configs, vec!["c1.json"]);
    }

    /// 多 tag：Go `main/commands/all/api/balancer_info.go` 接受 `b1 [b2]...`。
    #[test]
    fn balancer_info_accepts_multiple_tags() {
        let cli = Cli::try_parse_from(["xray", "api", "balancer-info", "b1", "b2"])
            .expect("多 tag 必须可解析");
        let Some(Command::Api { command: ApiCommand::BalancerInfo(a) }) = cli.command else {
            panic!("应是 api balancer-info")
        };
        assert_eq!(a.balancers, vec!["b1", "b2"]);
    }

    /// 向后兼容：单 tag 用法必须仍可用。
    #[test]
    fn balancer_info_single_tag_still_works() {
        let cli =
            Cli::try_parse_from(["xray", "api", "balancer-info", "b1"]).expect("单 tag 必须可解析");
        let Some(Command::Api { command: ApiCommand::BalancerInfo(a) }) = cli.command else {
            panic!("应是 api balancer-info")
        };
        assert_eq!(a.balancers, vec!["b1"]);
    }
}
