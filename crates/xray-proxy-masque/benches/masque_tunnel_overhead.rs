//! GH #205 / bd ncb44：MASQUE 每隧道固定内存 + 5 ms 轮询基准（harness = false）。
//!
//! 测的是**生产客户端路径**：`make_masque_dial_fn` 拨真 MASQUE 服务端
//! （`serve()` + TLS/h2 环回）→ 栈内目标拨号 → `StackTcpRelay` / UDP 泵。
//! 每个场景在独立子进程里跑（客户端进程只含被测隧道，RSS 干净），服务端
//! 另起子进程（不折进客户端 per-tunnel 记账）。
//!
//! 输出（每个场景一行 JSON + 汇总表）：
//! - `rss_per_tunnel_bytes`：空闲/活跃期进程 WorkingSet 增量 / 隧道数
//! - `tasks_per_tunnel`：tokio 存活任务增量 / 隧道数
//! - `wakeups_per_sec`：运行时线程 unpark 次数/秒（空转期定时轮询的调度代价）
//! - `cpu_ms_per_sec`：进程 CPU（user+sys）毫秒/秒；`_per_100_tunnels` 归一
//! - `throughput_mbps` / `p50_us` / `p99_us`：活跃场景的 echo 往返
//!
//! 复跑（release；从 worktree 根）：
//! ```text
//! cargo bench -p xray-proxy-masque --bench masque_tunnel_overhead
//! # 单场景 / 指定并发：
//! cargo bench -p xray-proxy-masque --bench masque_tunnel_overhead -- \
//!     --scenario idle-tcp --tunnels 100 --secs 2
//! # 选项：--scenario idle-tcp|active-tcp|idle-udp|active-udp --tunnels N
//! #       --secs S --payload BYTES（默认 TCP 16384 / UDP 1200）
//! ```
//!
//! 口径：客户端运行在 `current_thread` 运行时（wakeups 可确定性计数，p99 不受
//! 多核调度抖动影响）；A/B 对比用**同一台机器、同一时段**交替运行基线/改后
//! 两个 bench 二进制（CLAUDE.md §5）。

#![allow(clippy::print_stdout, reason = "bench 输出面（harness=false 自报数）")]
#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "bench 测量基建：子进程编排、echo 监听任务、println 自报数"
)]

use std::{
    io::{BufRead as _, BufReader},
    net::Ipv4Addr,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use xray_app_dispatcher::{
    DispatchHandler,
    default::{DialBridge, DialFn, PinFuture},
};
use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_frame::{PluginContext, scope::ComponentScope};
use xray_proxy_freedom::{FreedomDispatchBridge, config::DestinationOverride};
use xray_proxy_masque::{
    client::{make_masque_dial_fn, parse_client_settings},
    server::{parse_server_settings, serve},
};
use xray_transport::{connection::Connection, dialer::StreamSettings, sockopt::SocketOptions};
use xray_xudp::packet::{PacketWriter, ParsedFrame, classify_frame};

const BENCH_USER: &str = "bench@example.com";
const BENCH_PASS: &str = "bench-secret";
/// 测试用公网目的（TEST-NET-3，非环回——栈入口 `not_forwardable` 吞 loopback dst）。
const BENCH_DEST_IP: [u8; 4] = [203, 0, 113, 1];
const BENCH_DEST_PORT: u16 = 9999;
const DEFAULT_TCP_PAYLOAD: usize = 16 * 1024;
const DEFAULT_UDP_PAYLOAD: usize = 1200;
/// 单次 I/O 等待上限（挂死守卫，不是性能断言）：丢包/停滞不再无限等，
/// 超时按错误收尾（`errors` 计数），有界失败替代静默挂死。
const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// UDP ping-pong 一次响应超时后的重发次数（CONNECT-IP 栈与服务端队列按设计可丢包）。
const UDP_RESPONSE_RETRIES: usize = 2;
/// 客户端子进程看门狗余量：超过 `--secs + 该余量` 仍未退出即 kill（有界失败）。
const CLIENT_WATCHDOG_EXTRA_SECS: u64 = 300;

/// 默认场景套件：100/500/1000 并发 × idle/active × TCP/UDP。
/// 1000 能否收敛受服务端共享栈上限影响（#247/#244 范围外），失败会在
/// `errors` 列如实报出。
const DEFAULT_SUITE: &[(&str, usize, u64)] = &[
    ("idle-tcp", 100, 2),
    ("idle-tcp", 500, 2),
    ("idle-tcp", 1000, 2),
    ("active-tcp", 100, 3),
    ("active-tcp", 500, 3),
    ("active-tcp", 1000, 3),
    ("idle-udp", 100, 2),
    ("idle-udp", 500, 2),
    ("idle-udp", 1000, 2),
    ("active-udp", 100, 3),
    ("active-udp", 500, 3),
    ("active-udp", 1000, 3),
];

// ===== 进程/CPU/RSS 观测（零新依赖：Win32 FFI + Linux /proc）=====

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    fn file_time_100ns(t: &FileTime) -> u64 {
        (u64::from(t.high) << 32) | u64::from(t.low)
    }

    /// 当前进程 WorkingSet 字节数；查询失败返回 0。
    pub fn rss_bytes() -> u64 {
        // SAFETY: 输出结构已按 Win32 ABI 初始化，cb 为结构大小；内核只写该缓冲。
        unsafe {
            let mut c = ProcessMemoryCounters {
                cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
                page_fault_count: 0,
                peak_working_set_size: 0,
                working_set_size: 0,
                quota_peak_paged_pool_usage: 0,
                quota_paged_pool_usage: 0,
                quota_peak_non_paged_pool_usage: 0,
                quota_non_paged_pool_usage: 0,
                pagefile_usage: 0,
                peak_pagefile_usage: 0,
            };
            if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) != 0 {
                c.working_set_size as u64
            } else {
                0
            }
        }
    }

    /// 当前进程 user+sys CPU 总纳秒数；查询失败返回 0。
    pub fn cpu_ns() -> u64 {
        // SAFETY: 四个 FILETIME 输出均为合法可写栈对象。
        unsafe {
            let mut creation = FileTime { low: 0, high: 0 };
            let mut exit = FileTime { low: 0, high: 0 };
            let mut kernel = FileTime { low: 0, high: 0 };
            let mut user = FileTime { low: 0, high: 0 };
            if GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            ) != 0
            {
                (file_time_100ns(&kernel) + file_time_100ns(&user)) * 100
            } else {
                0
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod sys {
    /// 当前进程常驻集（/proc/self/statm 第 2 字段，页数 × 页大小）。
    pub fn rss_bytes() -> u64 {
        let Ok(text) = std::fs::read_to_string("/proc/self/statm") else { return 0 };
        let pages: u64 = text.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
        pages * 4096
    }

    /// 当前进程 user+sys CPU 纳秒（/proc/self/stat 第 14/15 字段，单位 tick=100Hz）。
    pub fn cpu_ns() -> u64 {
        let Ok(text) = std::fs::read_to_string("/proc/self/stat") else { return 0 };
        // comm 字段由括号包裹且可含空格：从最后一个 ')' 之后再切字段。
        let Some(tail) = text.rsplit_once(')').map(|(_, t)| t) else { return 0 };
        let fields: Vec<&str> = tail.split_whitespace().collect();
        // tail[0] 是 state（原第 3 字段）→ utime 原第 14 = tail[11]，stime 原第 15 = tail[12]
        let utime: u64 = fields.get(11).and_then(|v| v.parse().ok()).unwrap_or(0);
        let stime: u64 = fields.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
        (utime + stime) * 10_000_000
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod sys {
    pub fn rss_bytes() -> u64 {
        0
    }

    pub fn cpu_ns() -> u64 {
        0
    }
}

// ===== 参数 =====

fn arg(args: &[String], key: &str) -> Option<String> {
    args.iter().position(|a| a == key).and_then(|i| args.get(i + 1)).cloned()
}

fn arg_usize(args: &[String], key: &str, default: usize) -> usize {
    arg(args, key).and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn arg_u64(args: &[String], key: &str, default: u64) -> u64 {
    arg(args, key).and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match arg(&args, "--role").as_deref() {
        Some("server") => run_server(),
        Some("client") => run_client(&args),
        _ => run_driver(&args),
    }
}

// ===== 驱动（父进程：编排服务端/客户端子进程 + 汇总表）=====

fn run_driver(args: &[String]) {
    let suite: Vec<(String, usize, u64)> = match arg(args, "--scenario") {
        Some(name) => vec![(name, arg_usize(args, "--tunnels", 100), arg_u64(args, "--secs", 2))],
        None => DEFAULT_SUITE.iter().map(|(n, t, s)| ((*n).to_string(), *t, *s)).collect(),
    };
    let exe = std::env::current_exe().expect("current_exe");
    let payload = arg_usize(args, "--payload", 0);
    let dial_concurrency = arg_usize(args, "--dial-concurrency", 32);

    println!(
        "{:<11} {:>7} {:>12} {:>9} {:>13} {:>10} {:>14} {:>10} {:>9} {:>9} {:>6}",
        "scenario",
        "tunnels",
        "rss/tun(KiB)",
        "tasks/tun",
        "wakeups/s",
        "cpu_ms/s",
        "cpu/100tun",
        "tput(Mbps)",
        "p50(us)",
        "p99(us)",
        "errors"
    );
    for (scenario, tunnels, secs) in suite {
        let mut server = spawn_server(&exe);
        let (port, pin) = read_server_ready(&mut server);
        let output = match Command::new(&exe)
            .arg("--role")
            .arg("client")
            .arg("--scenario")
            .arg(&scenario)
            .arg("--tunnels")
            .arg(tunnels.to_string())
            .arg("--secs")
            .arg(secs.to_string())
            .arg("--server-port")
            .arg(port.to_string())
            .arg("--server-pin")
            .arg(&pin)
            .arg("--payload")
            .arg(payload.to_string())
            .arg("--dial-concurrency")
            .arg(dial_concurrency.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => wait_client(child, secs),
            Err(e) => Err(format!("spawn: {e}")),
        };
        let _ = server.kill();
        let _ = server.wait();
        match output {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let result = stdout
                    .lines()
                    .find_map(|l| l.strip_prefix("RESULT "))
                    .and_then(|j| serde_json::from_str::<Value>(j).ok());
                match result {
                    Some(r) => {
                        print_row(&r);
                        println!("RESULT_JSON {r}");
                    },
                    None => {
                        println!(
                            "{scenario:<11} {tunnels:>7} FAILED status={} stderr={}",
                            out.status,
                            String::from_utf8_lossy(&out.stderr).trim()
                        );
                    },
                }
            },
            Err(e) => println!("{scenario:<11} {tunnels:>7} FAILED {e}"),
        }
    }
}

/// 等客户端子进程退出并收集 stdout/stderr；超过 `secs + CLIENT_WATCHDOG_EXTRA_SECS`
/// 仍未退出即 kill 并按超时返回 `Err`。修复前 `Command::output()` 会无限等挂死的子进程。
fn wait_client(mut child: Child, secs: u64) -> Result<std::process::Output, String> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut p) = stdout_pipe {
            let _ = std::io::Read::read_to_string(&mut p, &mut s);
        }
        s
    });
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut p) = stderr_pipe {
            let _ = std::io::Read::read_to_string(&mut p, &mut s);
        }
        s
    });
    let limit = Duration::from_secs(secs + CLIENT_WATCHDOG_EXTRA_SECS);
    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {},
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("client try_wait: {e}"));
            },
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break Err(format!("watchdog timeout after {limit:?}: client hung, killed"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    status.map(|status| std::process::Output {
        status,
        stdout: stdout.into_bytes(),
        stderr: stderr.into_bytes(),
    })
}

fn spawn_server(exe: &std::path::Path) -> Child {
    Command::new(exe)
        .arg("--role")
        .arg("server")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn server child")
}

/// 等子进程打印 `SERVER_READY <port> <pin>`。
fn read_server_ready(child: &mut Child) -> (u16, String) {
    let stdout = child.stdout.take().expect("server stdout");
    let mut lines = BufReader::new(stdout).lines();
    loop {
        let Some(line) = lines.next() else { panic!("server child exited before SERVER_READY") };
        let line = line.expect("read server stdout");
        if let Some(rest) = line.strip_prefix("SERVER_READY ") {
            let mut it = rest.split_whitespace();
            let port: u16 = it.next().and_then(|v| v.parse().ok()).expect("ready port");
            let pin = it.next().expect("ready pin").to_string();
            return (port, pin);
        }
    }
}

fn print_row(r: &Value) {
    let f = |k: &str| r.get(k).and_then(Value::as_f64).unwrap_or(0.0);
    println!(
        "{:<11} {:>7} {:>12.1} {:>9.2} {:>13.1} {:>10.2} {:>14.2} {:>10.2} {:>9.1} {:>9.1} {:>6}",
        r.get("scenario").and_then(Value::as_str).unwrap_or("?"),
        r.get("tunnels").and_then(Value::as_u64).unwrap_or(0),
        f("rss_per_tunnel_bytes") / 1024.0,
        f("tasks_per_tunnel"),
        f("wakeups_per_sec"),
        f("cpu_ms_per_sec"),
        f("cpu_ms_per_sec_per_100_tunnels"),
        f("throughput_mbps"),
        f("p50_us"),
        f("p99_us"),
        r.get("errors").and_then(Value::as_u64).unwrap_or(0),
    );
}

// ===== 服务端子进程：真 `serve()`（hub/TLS/地址池/栈桥）+ 环回 echo 目标 =====

fn run_server() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");
    rt.block_on(async {
        // 环回 TCP echo：freedom DialBridge dial_fn 忽略目标直连此监听器。
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind tcp echo");
        let tcp_echo_addr = tcp_listener.local_addr().expect("tcp echo addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                        }
                    }
                });
            }
        });
        // 环回 UDP echo：freedom 的 UDP relay 经 DestinationOverride 拨到此。
        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
        let udp_echo_port = udp_echo.local_addr().expect("udp echo addr").port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await else { break };
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        let tls = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let cert = tls.self_signed(&key_pair).expect("self signed");
        let pin = xray_tls::pin::generate_cert_hash_hex(cert.der());
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();

        // freedom 桥：TCP dial_fn 直连环回 echo；UDP 走 redirect（127.0.0.1:udp_echo）。
        let dial_echo = tcp_echo_addr;
        let dial: DialFn = Arc::new(move |_dest: &Destination| {
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect(dial_echo)
                    .await
                    .map_err(|e| format!("bench echo dial: {e}"))?;
                Ok(Box::new(xray_transport::connection::TcpConnection::new(stream))
                    as Box<dyn Connection>)
            }) as PinFuture<Result<Box<dyn Connection>, String>>
        });
        let ctx = Arc::new(PluginContext::for_plugin("masque-bench-server"));
        let redirect = DestinationOverride::from_redirect(&format!("127.0.0.1:{udp_echo_port}"))
            .expect("udp echo redirect");
        let bridge = FreedomDispatchBridge::from_bridge(ctx, Arc::new(DialBridge::new("freedom-out", dial)))
            .with_destination_override(Some(redirect));
        let dispatch: Arc<dyn DispatchHandler> = Arc::new(bridge);

        let settings = parse_server_settings(&json!({
            "users": [{ "email": BENCH_USER, "pass": BENCH_PASS }],
            "address": ["198.18.0.1/15"],
        }))
        .expect("server settings");
        let stream = StreamSettings {
            protocol: "masque".into(),
            security: "tls".into(),
            security_json: Some(json!({
                "alpn": ["h2"],
                "certificates": [
                    { "certificateFile": write_temp_cert("cert", &cert_pem), "keyFile": write_temp_cert("key", &key_pem) },
                ],
            })),
            ..StreamSettings::tcp()
        };

        const MAX_PORT_ATTEMPTS: u32 = 16;
        let mut attempt = 0;
        let (_listener, _server) = loop {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind probe");
            let addr = probe.local_addr().expect("probe addr");
            drop(probe);
            attempt += 1;
            match serve(
                addr,
                "masque-bench-in",
                settings.clone(),
                Arc::clone(&dispatch),
                ComponentScope::new("masque-bench"),
                stream.clone(),
                SocketOptions::default(),
                None,
            )
            .await
            {
                Ok(pair) => break pair,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempt < MAX_PORT_ATTEMPTS => {
                    continue;
                },
                Err(e) => panic!("serve masque: {e:?}"),
            }
        };
        println!("SERVER_READY {} {pin}", _listener.local_addr().expect("listener addr").port());
        // 父进程 kill 前保持存活（监听任务与 hub 均挂在 runtime 上）。
        std::future::pending::<()>().await;
    });
}

/// TLS 证书/私钥落 cargo 的 `target/tmp/masque-bench-<pid>/`（不写系统 TEMP）。
fn write_temp_cert(kind: &str, body: &str) -> String {
    let base = option_env!("CARGO_TARGET_TMPDIR")
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
    let dir = base.join(format!("masque-bench-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir temp cert dir");
    let path = dir.join(format!("{kind}.pem"));
    std::fs::write(&path, body).expect("write temp cert");
    path.display().to_string()
}

// ===== 客户端子进程：dial N 条真隧道 → idle/active 采样 =====

#[derive(Clone, Copy, Debug)]
struct Scenario {
    name: &'static str,
    udp: bool,
    active: bool,
}

impl Scenario {
    fn parse(name: &str) -> Self {
        match name {
            "idle-tcp" => Self { name: "idle-tcp", udp: false, active: false },
            "active-tcp" => Self { name: "active-tcp", udp: false, active: true },
            "idle-udp" => Self { name: "idle-udp", udp: true, active: false },
            "active-udp" => Self { name: "active-udp", udp: true, active: true },
            other => panic!("unknown scenario {other}"),
        }
    }
}

fn run_client(args: &[String]) {
    let scenario_name = arg(args, "--scenario").unwrap_or_else(|| "idle-tcp".into());
    let scenario = Scenario::parse(&scenario_name);
    let tunnels = arg_usize(args, "--tunnels", 100);
    let secs = arg_u64(args, "--secs", 2);
    let port: u16 = arg(args, "--server-port").and_then(|v| v.parse().ok()).expect("--server-port");
    let pin = arg(args, "--server-pin").expect("--server-pin");
    let payload = match arg_usize(args, "--payload", 0) {
        0 if scenario.udp => DEFAULT_UDP_PAYLOAD,
        0 => DEFAULT_TCP_PAYLOAD,
        p => p,
    };
    let dial_concurrency = arg_usize(args, "--dial-concurrency", 32).max(1);

    let wakeups = Arc::new(AtomicU64::new(0));
    let hook_counter = Arc::clone(&wakeups);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .on_thread_unpark(move || {
            hook_counter.fetch_add(1, Ordering::Relaxed);
        })
        .build()
        .expect("client runtime");
    let result = rt.block_on(run_client_async(
        ClientRun { scenario, tunnels, secs, port, pin: &pin, payload, dial_concurrency },
        &wakeups,
    ));
    println!("RESULT {}", result);
}

struct ClientRun<'a> {
    scenario: Scenario,
    tunnels: usize,
    secs: u64,
    port: u16,
    pin: &'a str,
    payload: usize,
    dial_concurrency: usize,
}

async fn run_client_async(cfg: ClientRun<'_>, wakeups: &Arc<AtomicU64>) -> Value {
    let ClientRun { scenario, tunnels, secs, port, pin, payload, dial_concurrency } = cfg;
    let client = parse_client_settings(&json!({ "address": "127.0.0.1", "port": port }))
        .expect("client settings");
    let transport = StreamSettings {
        protocol: "masque".into(),
        security: "tls".into(),
        security_json: Some(json!({
            "serverName": "localhost",
            "alpn": ["h2"],
            "pinnedPeerCertSha256": pin,
        })),
        transport_json: Some(json!({ "user": BENCH_USER, "pass": BENCH_PASS })),
        ..StreamSettings::tcp()
    };
    let ctx = Arc::new(PluginContext::for_plugin("masque-bench-client"));
    let dial_fn = make_masque_dial_fn(client, transport, SocketOptions::default(), ctx);
    let dest_ip = Ipv4Addr::from(BENCH_DEST_IP);
    let dest = if scenario.udp {
        Destination::udp(Address::ipv4(dest_ip), Port::new(BENCH_DEST_PORT))
    } else {
        Destination::tcp(Address::ipv4(dest_ip), Port::new(BENCH_DEST_PORT))
    };

    // 基线快照（运行时已起、无隧道）。
    tokio::time::sleep(Duration::from_millis(200)).await;
    let rss_before = sys::rss_bytes();
    let tasks_before = tokio::runtime::Handle::current().metrics().num_alive_tasks();

    // 并发拨 N 条隧道（每条 = make_masque_dial_fn 一次调用）。
    // 在飞握手上限 = 服务端每监听 HandshakeGate 64（满即 fail-fast 丢弃，不排队）⇒
    // 拨号并发受 --dial-concurrency 约束（缺省 32），避免把 Hub 的握手闸打满。
    let dial_gate = Arc::new(tokio::sync::Semaphore::new(dial_concurrency));
    let mut dial_handles = Vec::with_capacity(tunnels);
    for _ in 0..tunnels {
        let dial = Arc::clone(&dial_fn);
        let dest = dest.clone();
        let gate = Arc::clone(&dial_gate);
        dial_handles.push(tokio::spawn(async move {
            let _permit = gate.acquire().await.expect("dial gate open");
            let fut = dial(&dest);
            match tokio::time::timeout(Duration::from_secs(60), fut).await {
                Ok(Ok(conn)) => Ok(conn),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("dial timeout 60s".to_string()),
            }
        }));
    }
    let mut conns: Vec<Box<dyn Connection>> = Vec::with_capacity(tunnels);
    let mut errors = 0u64;
    let mut first_error = String::new();
    for handle in dial_handles {
        match handle.await {
            Ok(Ok(conn)) => conns.push(conn),
            Ok(Err(e)) => {
                errors += 1;
                if first_error.is_empty() {
                    first_error = e;
                }
            },
            Err(e) => {
                errors += 1;
                if first_error.is_empty() {
                    first_error = format!("join: {e}");
                }
            },
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let rss_after = sys::rss_bytes();
    let tasks_after = tokio::runtime::Handle::current().metrics().num_alive_tasks();
    let live = conns.len().max(1) as f64;

    let mut result = json!({
        "scenario": scenario.name,
        "tunnels": tunnels,
        "live_tunnels": conns.len(),
        "payload": payload,
        "errors": errors,
        "first_error": first_error,
        "rss_before_bytes": rss_before,
        "rss_after_bytes": rss_after,
        "rss_per_tunnel_bytes": (rss_after.saturating_sub(rss_before)) as f64 / live,
        "tasks_before": tasks_before,
        "tasks_after": tasks_after,
        "tasks_per_tunnel": (tasks_after.saturating_sub(tasks_before)) as f64 / live,
    });

    if scenario.active {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        let mut workers = Vec::with_capacity(conns.len());
        for conn in conns.drain(..) {
            let dest = dest.clone();
            workers.push(tokio::spawn(async move {
                active_worker(conn, scenario.udp, dest, payload, deadline).await
            }));
        }
        // 活跃期中段采样 RSS（缓冲已按流量增长）。
        tokio::time::sleep(Duration::from_millis(secs * 500)).await;
        let rss_active = sys::rss_bytes();
        let mut total_bytes = 0u64;
        let mut latencies: Vec<u64> = Vec::new();
        let mut worker_errors = 0u64;
        for w in workers {
            match w.await {
                Ok((bytes, mut lats, err)) => {
                    total_bytes += bytes;
                    latencies.append(&mut lats);
                    worker_errors += u64::from(err);
                },
                Err(e) => {
                    worker_errors += 1;
                    if first_error.is_empty() {
                        first_error = format!("worker join: {e}");
                    }
                },
            }
        }
        latencies.sort_unstable();
        let pct = |p: f64| -> f64 {
            if latencies.is_empty() {
                0.0
            } else {
                let idx = ((latencies.len() as f64 - 1.0) * p).round() as usize;
                latencies[idx] as f64 / 1000.0
            }
        };
        result["errors"] = json!(errors + worker_errors);
        result["first_error"] = json!(first_error);
        result["rss_active_bytes"] = json!(rss_active);
        result["rss_active_per_tunnel_bytes"] =
            json!(rss_active.saturating_sub(rss_before) as f64 / live);
        result["throughput_mbps"] = json!((total_bytes as f64 * 8.0) / (secs as f64) / 1e6);
        result["ops"] = json!(latencies.len());
        result["p50_us"] = json!(pct(0.50));
        result["p99_us"] = json!(pct(0.99));
    } else {
        // 空转观测窗：wakeups + CPU（定时轮询的固定调度代价）。
        let w0 = wakeups.load(Ordering::Relaxed);
        let c0 = sys::cpu_ns();
        let t0 = Instant::now();
        tokio::time::sleep(Duration::from_secs(secs)).await;
        let w1 = wakeups.load(Ordering::Relaxed);
        let c1 = sys::cpu_ns();
        let wall = t0.elapsed().as_secs_f64();
        let cpu_ms_per_sec = (c1.saturating_sub(c0) as f64 / 1e6) / wall;
        result["wakeups_per_sec"] = json!((w1.saturating_sub(w0)) as f64 / wall);
        result["cpu_ms_per_sec"] = json!(cpu_ms_per_sec);
        result["cpu_ms_per_sec_per_100_tunnels"] = json!(cpu_ms_per_sec / live * 100.0);
        result["throughput_mbps"] = json!(0.0);
        result["p50_us"] = json!(0.0);
        result["p99_us"] = json!(0.0);
    }

    // 显式销毁连接（隧道泵随 TunnelGuard drop 中止）。
    drop(conns);
    tokio::time::sleep(Duration::from_millis(50)).await;
    result
}

/// 单隧道活跃 worker：echo 往返直到 deadline；返回 (总字节, 延迟样本 ns, 错误)。
///
/// 所有 I/O 都有界（`IO_TIMEOUT`）：CONNECT-IP 链路（smoltcp / 服务端有界队列）按
/// 设计可丢包，丢一帧不得变成永久等待——UDP 等响应超时后重发 `UDP_RESPONSE_RETRIES`
/// 次，仍无响应按错误收尾；TCP 写/读超时同样按错误收尾。
async fn active_worker(
    mut conn: Box<dyn Connection>,
    udp: bool,
    dest: Destination,
    payload: usize,
    until: tokio::time::Instant,
) -> (u64, Vec<u64>, bool) {
    let mut lats = Vec::new();
    let mut total = 0u64;
    if udp {
        // XUDP 帧：每次写一整帧（New 形态）→ 从读侧按帧解析回包。
        let data = vec![0x5Au8; payload];
        let mut frame = Vec::new();
        {
            let mut writer = PacketWriter::new(&mut frame, dest, [0u8; 8]);
            if writer.write_packet(&data).is_err() {
                return (0, lats, true);
            }
        }
        let mut acc: Vec<u8> = Vec::new();
        let mut rbuf = vec![0u8; (payload + 256).max(2048)];
        while tokio::time::Instant::now() < until {
            let t = Instant::now();
            let mut got = false;
            for _ in 0..=UDP_RESPONSE_RETRIES {
                if !matches!(
                    tokio::time::timeout(IO_TIMEOUT, conn.write_all(&frame)).await,
                    Ok(Ok(()))
                ) {
                    return (total, lats, true);
                }
                // 等一个完整响应帧；单次读有界，超时即进入下一轮重发。
                while !got {
                    match tokio::time::timeout(IO_TIMEOUT, conn.read(&mut rbuf)).await {
                        Ok(Ok(0)) | Ok(Err(_)) => return (total, lats, true),
                        Ok(Ok(n)) => acc.extend_from_slice(&rbuf[..n]),
                        Err(_) => {
                            acc.clear(); // 半帧随重发作废，避免与新响应错位
                            break;
                        },
                    }
                    loop {
                        let (consumed, matched) = match classify_frame(&acc) {
                            ParsedFrame::Frame(pkt) => (pkt.consumed, pkt.data.len() == payload),
                            ParsedFrame::NeedMore => break,
                            ParsedFrame::Ended | ParsedFrame::Invalid(_, _) => {
                                return (total, lats, true);
                            },
                        };
                        acc.drain(..consumed);
                        if matched {
                            total += payload as u64;
                            lats.push(t.elapsed().as_nanos() as u64);
                            got = true;
                            break;
                        }
                    }
                }
                if got {
                    break;
                }
            }
            if !got {
                // 重发耗尽仍无响应 → 记错误结束该 worker（不无限等）。
                return (total, lats, true);
            }
        }
    } else {
        let data = vec![0x5Au8; payload];
        let mut rbuf = vec![0u8; payload];
        while tokio::time::Instant::now() < until {
            let t = Instant::now();
            let io = tokio::time::timeout(IO_TIMEOUT, async {
                if conn.write_all(&data).await.is_err() {
                    return false;
                }
                conn.read_exact(&mut rbuf).await.is_ok()
            })
            .await;
            if !matches!(io, Ok(true)) {
                return (total, lats, true);
            }
            total += payload as u64;
            lats.push(t.elapsed().as_nanos() as u64);
        }
    }
    (total, lats, false)
}
