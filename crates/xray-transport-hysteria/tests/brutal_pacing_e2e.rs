//! GH #236 / bd Xray-core-rust-asqel 端到端验证：Hysteria Brutal 速率经 quinn Pacer 生效。
//!
//! # 机制（核对自源码）
//!
//! quinn `poll_transmit`（`vendor/quinn-proto/src/connection/mod.rs`）对每个数据报有两道闸：
//! 1. cwnd 闸：`in_flight + bytes_to_send >= window()` 即阻塞；
//! 2. 内建 Pacer（`vendor/quinn-proto/src/connection/pacing.rs`）：token 桶，补充率 `1.25 ×
//!    pacing_window / smoothed_rtt`，容量 `clamp(pacing_window × 2ms / srtt, 10×MTU, 256×MTU)`。
//!
//! bd aghxe 双预算契约：`QuinnCCAdapter::window()` 对 Brutal 报告
//! `congestion_window() + mtu`，`BrutalSender::congestion_window()` = Go 字面
//! `2×bps×srtt/ack_rate`（2×BDP，下限 MTU）——只兜 ACK 时钟抖动的在途余量，不强制速率。
//! 速率闸在 vendor 钩子 `Controller::pacing_window()`（bd aghxe / GH #236）：
//! `BrutalSender::pacing_budget()` = `0.8×1×BDP` ⇒ Pacer 补充率 1.25×预算/srtt =
//! `bps/ack_rate`（恰为目标速率；srtt 在比值中相消）。quinn delay() 的 vendor 补丁等到
//! **下一个数据报预算**而非补满整个桶：宿主定时器 1ms 粒度不再把速率钉在 capacity/周期。
//! 回归由 `quinn-proto` 单测 `pacing::tests::coarse_timer_wake_preserves_target_rate` 钉住。
//! 历史：PR #1029 曾把 cwnd 压到 1×BDP 兼任速率闸，实测欠速 0.83-0.88×（RTT60
//! 0.62-0.83×）；本契约 = 双预算解耦（cwnd 2× 只兜在途，pacing 预算管速率）。
//!
//! Windows 11 会把后台进程的 `timeBeginPeriod(1)` 静默忽略（返回成功、tokio 睡眠 15.6ms）；
//! 夹具的 `TimerGuard` 先 `SetProcessInformation(ProcessPowerThrottling, ControlMask=
//! IGNORE_TIMER_RESOLUTION, StateMask=0)` 清节流位再抬分辨率，否则 50/100Mbps 档被 15.6ms
//! 唤醒压到 ~0.2× 目标（实测）。生产路径的同类守卫已按 Brutal 会话作用域落在
//! `BrutalSender`（bd gpw69，进程 refcount + 保存/恢复原状态）；本夹具的 `TimerGuard`
//! 保留为测试级守卫，额外覆盖 BrutalSender 构造前的握手/热身阶段（与生产守卫可叠加）。
//!
//! # 夹具
//!
//! 真实 quinn loopback + 单任务 UDP 延迟转发（单向固定 delay 注入路径 RTT）。relay 统计
//! client→server **线上字节**（丢包注入前，含重传）与**交付字节**（丢包后，服务端可见），
//! 并由 16B bidi echo 控制流测饱和上传下的 RTT p50/p99。client 装生产同款
//! `install_swappable_cc` + 握手后 `apply_brutal`。
//!
//! # 判据与容差（实测见回执）
//!
//! - 吞吐矩阵：10/50/100 Mbps × 短/长 RTT（注入 10/30ms 单向）。稳态速率（排除前 20% 进度）
//!   必须落在目标 `[0.70, 1.40]`× 内（修复前 2× 预算同一夹具 1.73-2.0× 目标 ⇒ 越上界）。
//! - 窗口比：`cwnd_med / (bps × server_min_rtt)` ∈ `[1.40, 2.60]`（Go 字面 2× 契约； 1×BDP 回归 ≈1
//!   ⇒ 红；下界含 sender/server RTT 估计口径差）。
//! - 突发容量：quinn Pacer 容量公式对矩阵各行断言 ∈ `[10, 256]` 包
//!   （`quinn_bridge::tests::pacer_capacity_bounds_and_ideal_refill_ceiling`）。持续速率与
//!   容量/桶周期解耦（delay() 等下一个数据报预算，batch6 #1064）：本文件打印实测 capacity/1.6ms
//!   对线上速率之比作证据（可 >1，不再是失败判据）。
//! - 丢包补偿：client→server 注入 25% 丢包 ⇒ ack_rate 钳 0.8 ⇒ 预算/线上速率名义 1.25× （实测预算
//!   +10%、线上 +8%：聚合事件桥按批计 ack/loss 的近似；单测钉精确 1.25×）； 交付 goodput 文档化带
//!   [0.60, 1.15]× 目标（名义 0.94×）；数据仍完整交付（quinn RTX）。
//! - 路径迁移：传输 45% 时 `Endpoint::rebind`；迁移前后窗口预算比 ∈ `[0.80, 1.25]`，数据完整。
//! - 停机：100Mbps 传输 40% 时 `conn.close`（writer 仍有积压）；writer/drainer 在 5s 内终止，
//!   `written < payload` 且关闭瞬间 writer 仍活跃。
//! - 未覆盖（如实上报）：与 Go Hysteria Brutal 的对照基准（本机无 Go Hysteria 对端环境）； CPU
//!   为进程级（client+server+relay 同进程）合计，非每端点 CPU。

use std::{
    collections::VecDeque,
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use xray_transport_quic::congestion_swappable::{apply_brutal, install_swappable_cc};

/// 服务端流/连接接收窗：8MB（> 100Mbps×65ms BDP ≈ 0.8MB，消除流控信用成为瓶颈）。
const FLOW_WINDOW: u64 = 8 * 1024 * 1024;
/// client 流发送缓冲（16MB）：允许写泵短暂超前，同时保留背压。
const CLIENT_SEND_WINDOW: u64 = FLOW_WINDOW * 2;
/// relay/socket OS 缓冲（4MB）：吸收 quinn 单次 pacing 整包突发。
const RELAY_OS_BUF: usize = 4 * 1024 * 1024;

/// 单向注入延迟：短 RTT (~20-25ms) / 长 RTT (~60-65ms) / 丢包补偿对照 (~30-35ms)。
const DELAY_SHORT: Duration = Duration::from_millis(10);
const DELAY_LONG: Duration = Duration::from_millis(30);
const DELAY_COMP: Duration = Duration::from_millis(15);

const DEFAULT_MTU: u64 = 1200;
const CASE_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const TASK_REAP_TIMEOUT: Duration = Duration::from_secs(2);

/// 稳态区间取舍：排除传输前 20% 进度（爬坡）。
const STEADY_SKIP_FRACTION: f64 = 0.20;
/// 窗口样本热身：握手后 RTT 估计器/初始突发收敛约 300ms，期间不纳入预算/迁移统计。
const WINDOW_WARMUP: Duration = Duration::from_millis(300);
/// achieved rate 的目标容差（文档化契约；2× 回归会越过上界）。
const RATE_TOLERANCE_LOW: f64 = 0.70;
const RATE_TOLERANCE_HIGH: f64 = 1.40;
/// `cwnd / (bps × min_rtt)` 预算带（Go 字面 2×BDP 契约；1× 回归 ≈1 ⇒ 红）。
/// 下界留 sender smoothed-RTT 与 server 实测 min-RTT 的估计口径差（实测比值 1.58-1.96，
/// cwnd 按 sender 自己的 srtt 计是严格 2×/ack_rate，但分母是 server 侧观测 min）。
const WINDOW_RATIO_LOW: f64 = 1.40;
const WINDOW_RATIO_HIGH: f64 = 2.60;

/// quinn Pacer 常量（`vendor/quinn-proto/src/connection/pacing.rs`）。
const PACER_BURST_INTERVAL_NS: u128 = 2_000_000;
const PACER_REFILL_INTERVAL_NS: u128 = 1_600_000;
const PACER_MIN_BURST_PACKETS: u64 = 10;
const PACER_MAX_BURST_PACKETS: u64 = 256;

/// Windows 计时器分辨率守卫：缺省 15.6ms 合并会把 quinn 1.6ms pacing 突发拉长数倍。
/// 与 `timeEndPeriod(1)` 成对，Drop 兜底（panic 也归还）。
struct TimerGuard;

impl TimerGuard {
    #[allow(
        clippy::disallowed_methods,
        reason = "测试夹具：TimerGuard 初始化（SetProcessInformation/timeBeginPeriod），寿命=测试"
    )]
    fn new() -> Self {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Threading::{
                GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
                ProcessPowerThrottling, SetProcessInformation,
            };

            // Windows 11 对后台/受限进程静默忽略 timeBeginPeriod（返回成功但睡眠仍 15.6ms）。
            // 先清 PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION 位，再抬分辨率。
            let state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
                StateMask: 0,
            };
            // SAFETY: GetCurrentProcess 返回伪句柄；state 为合法 PROCESS_POWER_THROTTLING_STATE。
            let throttle_ok = unsafe {
                SetProcessInformation(
                    GetCurrentProcess(),
                    ProcessPowerThrottling,
                    (&raw const state).cast(),
                    std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
                )
            };
            if throttle_ok == 0 {
                eprintln!(
                    "TIMER: SetProcessInformation(ProcessPowerThrottling) 失败，\n                  timeBeginPeriod 可能被 Windows 11 节流忽略"
                );
            }
            // SAFETY: 无指针参数，进程级计时器分辨率请求；与 Drop 的 timeEndPeriod 成对。
            unsafe {
                let _ = windows_sys::Win32::Media::timeBeginPeriod(1);
            }
        }
        Self
    }
}

impl Drop for TimerGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        // SAFETY: 与 new() 的 timeBeginPeriod(1) 成对。
        unsafe {
            let _ = windows_sys::Win32::Media::timeEndPeriod(1);
        }
    }
}

/// 测试探针计时（真实墙钟；延迟序列无 Clock 端口替身，注入无意义）。
#[allow(
    clippy::disallowed_methods,
    reason = "测试夹具：回环探针实测墙钟（§3.5.6 ②类测试基建），非生产时钟源"
)]
fn probe_now() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

/// 当前进程 CPU（user+kernel）纳秒；Windows 走 GetProcessTimes，Linux 读 /proc/self/stat，
/// 其余平台返回 None。口径 = 同进程 client+server+relay+tokio 合计（非每端点）。
#[cfg(windows)]
fn process_cpu_ns() -> Option<u64> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentProcess, GetProcessTimes},
    };

    let mut creation = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut exit = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut kernel = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut user = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    // SAFETY: GetCurrentProcess 返回伪句柄（无需关闭）；四个 FILETIME 出参均为可写栈变量。
    let ok = unsafe {
        GetProcessTimes(GetCurrentProcess(), &mut creation, &mut exit, &mut kernel, &mut user)
    };
    if ok == 0 {
        return None;
    }
    let to_ns = |ft: FILETIME| -> u64 {
        ((u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)) * 100
    };
    Some(to_ns(kernel) + to_ns(user))
}

#[cfg(target_os = "linux")]
fn process_cpu_ns() -> Option<u64> {
    // /proc/self/stat: comm 后第 14/15 字段为 utime/stime（USER_HZ=100 → 10ms/ticks）。
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let tail = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = tail.split_whitespace().collect();
    let utime = fields.get(11)?.parse::<u64>().ok()?;
    let stime = fields.get(12)?.parse::<u64>().ok()?;
    Some((utime + stime).saturating_mul(10_000_000))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn process_cpu_ns() -> Option<u64> {
    None
}

/// 确保 rustls CryptoProvider 在并行测试中只初始化一次。
fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// 自签证书校验豁免（测试环路）。
#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

/// 建一个 nonblocking IPv4 UDP socket（可选放大 OS 收发缓冲）。
fn bind_udp(rcvbuf: usize, sndbuf: usize) -> UdpSocket {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .expect("socket2 create");
    let _ = sock.set_recv_buffer_size(rcvbuf);
    let _ = sock.set_send_buffer_size(sndbuf);
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    sock.bind(&addr.into()).expect("udp bind");
    sock.set_nonblocking(true).expect("udp nonblocking");
    sock.into()
}

#[derive(Default)]
struct RelayStats {
    /// client→server 已到达 relay 的全部字节（丢包注入前，含重传）。
    wire_client_bytes: AtomicU64,
    /// client→server 已交付到 server socket 的字节（丢包注入后）。
    delivered_client_bytes: AtomicU64,
    /// 注入丢弃的 client→server 数据报数。
    injected_drops: AtomicU64,
    forwarded_packets: AtomicU64,
    error: Mutex<Option<String>>,
}

/// 单任务定时队列 relay：recv 排空 → 入队（固定延迟 ⇒ FIFO 即到期序）→ 到点投递。
/// client 源端口变化时自动跟随（路径迁移）；`drop_ratio` 仅作用于 client→server。
async fn run_relay(
    relay_socket: UdpSocket,
    server_addr: SocketAddr,
    delay: Duration,
    drop_ratio: f64,
    shutdown: Arc<AtomicBool>,
    stats: Arc<RelayStats>,
) {
    let relay = tokio::net::UdpSocket::from_std(relay_socket).expect("relay into tokio");
    let mut client_addr: Option<SocketAddr> = None;
    let mut queue: VecDeque<(tokio::time::Instant, Vec<u8>, SocketAddr)> = VecDeque::new();
    let mut buf = vec![0u8; 65_535];
    // xorshift64 确定性丢包序列（测试专用，不引 rand）。
    let mut rng = 0x2545_F491_4F6C_DD1Du64;

    while !shutdown.load(Ordering::Relaxed) {
        loop {
            match relay.try_recv_from(&mut buf) {
                Ok((n, from)) => {
                    let dest = if from == server_addr {
                        match client_addr {
                            Some(c) => c,
                            None => continue,
                        }
                    } else {
                        client_addr = Some(from);
                        stats.wire_client_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if drop_ratio > 0.0 {
                            rng ^= rng << 13;
                            rng ^= rng >> 7;
                            rng ^= rng << 17;
                            if (rng % 10_000) as f64 / 10_000.0 < drop_ratio {
                                stats.injected_drops.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        }
                        server_addr
                    };
                    queue.push_back((probe_now() + delay, buf[..n].to_vec(), dest));
                },
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    *stats.error.lock().expect("relay err lock") = Some(format!("relay recv: {e}"));
                    return;
                },
            }
        }

        while queue.front().is_some_and(|(due, _, _)| *due <= probe_now()) {
            let (_, payload, dest) = queue.pop_front().expect("front checked due");
            let to_server = dest == server_addr;
            loop {
                match relay.try_send_to(&payload, dest) {
                    Ok(_) => {
                        stats.forwarded_packets.fetch_add(1, Ordering::Relaxed);
                        if to_server {
                            stats
                                .delivered_client_bytes
                                .fetch_add(payload.len() as u64, Ordering::Relaxed);
                        }
                        break;
                    },
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        relay.writable().await.expect("relay writable");
                    },
                    Err(e) => {
                        *stats.error.lock().expect("relay err lock") =
                            Some(format!("relay forward: {e}"));
                        return;
                    },
                }
            }
        }

        let wait = match queue.front() {
            Some((due, _, _)) => {
                due.saturating_duration_since(probe_now()).min(Duration::from_millis(5))
            },
            None => Duration::from_millis(20),
        };
        let _ = tokio::time::timeout(wait, relay.readable()).await;
    }
}

struct CaseSpec {
    label: &'static str,
    target_bps: u64,
    delay: Duration,
    payload: u64,
    drop_ratio: f64,
    rebind_at: Option<f64>,
    close_at: Option<f64>,
}

struct Measurement {
    label: &'static str,
    target_bps: u64,
    payload: u64,
    window_ratio_med: f64,
    window_bytes_med: u64,
    pacing_bytes_med: u64,
    burst_capacity_bytes: u64,
    injected_drops: u64,
    forwarded_rate_med: f64,
    wire_rate_med: f64,
    forwarded_rate_avg: f64,
    srtt_ref: Duration,
    received_bytes: u64,
    written_bytes: u64,
    transfer_elapsed: Duration,
    cpu_used: Option<Duration>,
    latency_n: usize,
    latency_p50_ms: Option<f64>,
    latency_p99_ms: Option<f64>,
    pre_rebind_ratio_med: Option<f64>,
    post_rebind_ratio_med: Option<f64>,
    writer_active_at_close: bool,
    close_teardown: Option<Duration>,
    errors: Vec<String>,
}

fn median(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    Some(values[values.len() / 2])
}

fn percentile_ms(values: &mut [f64], p: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let idx = ((values.len() as f64 * p).ceil() as usize).saturating_sub(1);
    values.get(idx).copied()
}

fn pacer_capacity_bytes(window: u64, srtt: Duration) -> u64 {
    let rtt_ns = srtt.as_nanos().max(1);
    let raw = (u128::from(window) * PACER_BURST_INTERVAL_NS / rtt_ns) as u64;
    raw.clamp(PACER_MIN_BURST_PACKETS * DEFAULT_MTU, PACER_MAX_BURST_PACKETS * DEFAULT_MTU)
}

/// 由 100ms 采样序列算稳态区间速率中位数；`skip_ramp` 时排除前 20% 交付进度。
fn steady_rates(
    samples: &[(tokio::time::Instant, u64, u64)],
    payload: u64,
    skip_ramp: bool,
) -> (f64, f64) {
    let mut goodput: Vec<f64> = Vec::new();
    let mut wire: Vec<f64> = Vec::new();
    for pair in samples.windows(2) {
        let (t0, d0, w0) = pair[0];
        let (t1, d1, w1) = pair[1];
        let dt = (t1 - t0).as_secs_f64();
        if dt <= 0.0 {
            continue;
        }
        if skip_ramp && (d0 as f64) < payload as f64 * STEADY_SKIP_FRACTION {
            continue;
        }
        if d1 >= d0 {
            goodput.push((d1 - d0) as f64 / dt);
        }
        if w1 >= w0 {
            wire.push((w1 - w0) as f64 / dt);
        }
    }
    (median(&mut goodput).unwrap_or(0.0), median(&mut wire).unwrap_or(0.0))
}

fn log_measurement(m: &Measurement) {
    let cpu_ms = m
        .cpu_used
        .map_or_else(|| "n/a".to_string(), |d| format!("{:.0}", d.as_secs_f64() * 1000.0));
    let p50 = m.latency_p50_ms.map_or_else(|| "n/a".to_string(), |v| format!("{v:.2}"));
    let p99 = m.latency_p99_ms.map_or_else(|| "n/a".to_string(), |v| format!("{v:.2}"));
    eprintln!(
        "RESULT [{}] target={} rate_med={:.0} wire_med={:.0} avg={:.0} window_ratio={:.3} \
         window_bytes={} pacing_bytes={} burst_cap_pkts={} srtt_min={:?} received={}/{} \
         written={} elapsed={:.2}s \
         cpu_ms={} lat_p50_ms={} lat_p99_ms={} lat_n={} drops={} pre_post={} teardown_ms={} \
         errors={:?}",
        m.label,
        m.target_bps,
        m.forwarded_rate_med,
        m.wire_rate_med,
        m.forwarded_rate_avg,
        m.window_ratio_med,
        m.window_bytes_med,
        m.pacing_bytes_med,
        m.burst_capacity_bytes / DEFAULT_MTU,
        m.srtt_ref,
        m.received_bytes,
        m.payload,
        m.written_bytes,
        m.transfer_elapsed.as_secs_f64(),
        cpu_ms,
        p50,
        p99,
        m.latency_n,
        m.injected_drops,
        m.pre_rebind_ratio_med
            .zip(m.post_rebind_ratio_med)
            .map_or_else(|| "n/a".to_string(), |(pre, post)| format!("{post:.3}/{pre:.3}")),
        m.close_teardown.map_or(0.0, |d| d.as_secs_f64() * 1000.0),
        m.errors,
    );
}

fn finish_partial(spec: &CaseSpec, errors: Vec<String>, cpu_start: Option<u64>) -> Measurement {
    let cpu_used =
        cpu_start.zip(process_cpu_ns()).map(|(a, b)| Duration::from_nanos(b.saturating_sub(a)));
    let m = Measurement {
        label: spec.label,
        target_bps: spec.target_bps,
        payload: spec.payload,
        window_ratio_med: 0.0,
        pacing_bytes_med: 0,
        window_bytes_med: 0,
        burst_capacity_bytes: 0,
        injected_drops: 0,
        forwarded_rate_med: 0.0,
        wire_rate_med: 0.0,
        forwarded_rate_avg: 0.0,
        srtt_ref: Duration::ZERO,
        received_bytes: 0,
        written_bytes: 0,
        transfer_elapsed: Duration::ZERO,
        cpu_used,
        latency_n: 0,
        latency_p50_ms: None,
        latency_p99_ms: None,
        pre_rebind_ratio_med: None,
        post_rebind_ratio_med: None,
        writer_active_at_close: false,
        close_teardown: None,
        errors,
    };
    log_measurement(&m);
    m
}

async fn reap_task(name: &str, task: &mut tokio::task::JoinHandle<()>, errors: &mut Vec<String>) {
    match tokio::time::timeout(TASK_REAP_TIMEOUT, &mut *task).await {
        Ok(Ok(())) => {},
        Ok(Err(e)) => errors.push(format!("{name} join: {e}")),
        Err(_) => {
            task.abort();
            let _ = (&mut *task).await;
            errors.push(format!("{name} 未在收尾时限内终止"));
        },
    }
}

#[allow(
    clippy::too_many_lines,
    clippy::disallowed_methods,
    reason = "测试夹具：单用例装配直译（回环 endpoint/relay/writer/drainer/echo）；tokio::spawn \
              寿命 = 用例体，非生产组件任务（§3.5.6 ②类测试基建）"
)]
async fn run_case(spec: &CaseSpec) -> Measurement {
    ensure_crypto_provider();
    let mut errors: Vec<String> = Vec::new();
    let cpu_start = process_cpu_ns();

    let server_sock = bind_udp(RELAY_OS_BUF, RELAY_OS_BUF);
    let server_ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        server_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");
    let server_addr = server_ep.local_addr().expect("server local addr");

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .expect("test self-signed cert");
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der())
        .expect("test key der");
    let server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server tls");
    let server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).expect("server quic crypto");
    let mut server_transport = quinn::TransportConfig::default();
    server_transport
        .stream_receive_window(quinn::VarInt::from_u32(FLOW_WINDOW as u32))
        .receive_window(quinn::VarInt::from_u32(FLOW_WINDOW as u32));
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    server_cfg.transport_config(Arc::new(server_transport));
    server_ep.set_server_config(Some(server_cfg));

    let relay_socket = bind_udp(RELAY_OS_BUF, RELAY_OS_BUF);
    let relay_addr = relay_socket.local_addr().expect("relay local addr");
    let shutdown = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(RelayStats::default());
    let mut relay_task = {
        let shutdown_task = Arc::clone(&shutdown);
        let stats_task = Arc::clone(&stats);
        let delay = spec.delay;
        let drop_ratio = spec.drop_ratio;
        tokio::spawn(async move {
            run_relay(relay_socket, server_addr, delay, drop_ratio, shutdown_task, stats_task)
                .await;
        })
    };

    let mut accept_task = tokio::spawn(async move {
        let incoming = server_ep
            .accept()
            .await
            .ok_or_else(|| "server endpoint accept 返回 None".to_string())?;
        incoming.await.map_err(|e| format!("server accept handshake: {e}"))
    });

    let mut transport = quinn::TransportConfig::default();
    transport.send_window(CLIENT_SEND_WINDOW);
    let slot = install_swappable_cc(&mut transport);
    let client_crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto)
            .expect("client quic crypto"),
    ));
    client_cfg.transport_config(Arc::new(transport));
    let client_sock = bind_udp(RELAY_OS_BUF, RELAY_OS_BUF * 2);
    let mut client_ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        client_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    client_ep.set_default_client_config(client_cfg);

    let setup = async {
        let connecting = client_ep
            .connect(relay_addr, "localhost")
            .map_err(|e| format!("client connect: {e}"))?;
        let conn = tokio::time::timeout(Duration::from_secs(10), connecting)
            .await
            .map_err(|_| "client handshake 超时 10s".to_string())?
            .map_err(|e| format!("client handshake: {e}"))?;
        let server_conn = tokio::time::timeout(Duration::from_secs(10), &mut accept_task)
            .await
            .map_err(|_| "server accept 超时 10s".to_string())?
            .map_err(|e| format!("server accept join: {e}"))?
            .map_err(|e| format!("server handshake: {e}"))?;
        Ok::<(quinn::Connection, quinn::Connection), String>((conn, server_conn))
    }
    .await;

    let (conn, server_conn) = match setup {
        Ok(pair) => pair,
        Err(e) => {
            errors.push(e);
            shutdown.store(true, Ordering::Relaxed);
            accept_task.abort();
            let _ = tokio::time::timeout(TASK_REAP_TIMEOUT, &mut relay_task).await;
            return finish_partial(spec, errors, cpu_start);
        },
    };

    // 生产同款切换：auth 协商出 Brutal 目标带宽后装配。
    apply_brutal(&slot, spec.target_bps, false);

    let path_stats = server_conn.stats().path;
    let srtt_ref = if path_stats.min_rtt.is_zero() { path_stats.rtt } else { path_stats.min_rtt };
    if srtt_ref.is_zero() {
        errors.push("server path min_rtt == 0（握手后无 RTT 样本）".into());
    }

    // ---- 服务端：uni 流排空 + bidi 控制流 echo ----
    let received = Arc::new(AtomicU64::new(0));
    let drainer_done = Arc::new(AtomicBool::new(false));
    let drainer_error = Arc::new(Mutex::new(None::<String>));
    let mut drainer_task = {
        let sconn = server_conn.clone();
        let received_task = Arc::clone(&received);
        let done_task = Arc::clone(&drainer_done);
        let err_task = Arc::clone(&drainer_error);
        tokio::spawn(async move {
            let outcome = async {
                let mut stream =
                    sconn.accept_uni().await.map_err(|e| format!("accept_uni: {e}"))?;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(Some(n)) if n > 0 => {
                            received_task.fetch_add(n as u64, Ordering::Relaxed);
                        },
                        Ok(_) => return Ok(()),
                        Err(e) => return Err(format!("read: {e}")),
                    }
                }
            }
            .await;
            if let Err(e) = outcome {
                *err_task.lock().expect("drainer err lock") = Some(e);
            }
            done_task.store(true, Ordering::Relaxed);
        })
    };

    let echo_task = {
        let sconn = server_conn.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut send, mut recv)) = sconn.accept_bi().await else {
                    break;
                };
                let mut buf = [0u8; 64];
                loop {
                    match recv.read(&mut buf).await {
                        Ok(Some(n)) if n > 0 => {
                            if send.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                        Ok(_) | Err(_) => break,
                    }
                }
            }
        })
    };

    // ---- client：uni 发送泵 + bidi echo 延迟探针 ----
    let written = Arc::new(AtomicU64::new(0));
    let writer_done = Arc::new(AtomicBool::new(false));
    let writer_error = Arc::new(Mutex::new(None::<String>));
    let mut writer_task = {
        let cconn = conn.clone();
        let written_task = Arc::clone(&written);
        let done_task = Arc::clone(&writer_done);
        let err_task = Arc::clone(&writer_error);
        let payload = spec.payload;
        tokio::spawn(async move {
            let outcome = async {
                let mut send = cconn.open_uni().await.map_err(|e| format!("open_uni: {e}"))?;
                let chunk = vec![0xABu8; 64 * 1024];
                let mut remaining = payload;
                while remaining > 0 {
                    let n = remaining.min(chunk.len() as u64) as usize;
                    send.write_all(&chunk[..n]).await.map_err(|e| format!("write_all: {e}"))?;
                    written_task.fetch_add(n as u64, Ordering::Relaxed);
                    remaining -= n as u64;
                }
                send.finish().map_err(|e| format!("finish: {e}"))?;
                Ok::<(), String>(())
            }
            .await;
            if let Err(e) = outcome {
                *err_task.lock().expect("writer err lock") = Some(e);
            }
            done_task.store(true, Ordering::Relaxed);
        })
    };

    let probe_stop = Arc::new(AtomicBool::new(false));
    let latencies: Arc<Mutex<Vec<f64>>> = Arc::new(Mutex::new(Vec::new()));
    let probe_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let probe_task = {
        let cconn = conn.clone();
        let stop = Arc::clone(&probe_stop);
        let lats = Arc::clone(&latencies);
        let errs = Arc::clone(&probe_error);
        tokio::spawn(async move {
            let (mut send, mut recv) = match cconn.open_bi().await {
                Ok(v) => v,
                Err(e) => {
                    *errs.lock().expect("probe err lock") = Some(format!("probe open_bi: {e}"));
                    return;
                },
            };
            let mut buf = [0u8; 16];
            loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let t = probe_now();
                let exchange = async {
                    send.write_all(&buf).await.map_err(|e| format!("probe write: {e}"))?;
                    recv.read_exact(&mut buf).await.map_err(|e| format!("probe read: {e}"))?;
                    Ok::<(), String>(())
                };
                match tokio::time::timeout(Duration::from_secs(2), exchange).await {
                    Ok(Ok(())) => {
                        lats.lock().expect("lat lock").push(t.elapsed().as_secs_f64() * 1000.0);
                    },
                    Ok(Err(e)) => {
                        *errs.lock().expect("probe err lock") = Some(e);
                        break;
                    },
                    Err(_) => {
                        *errs.lock().expect("probe err lock") =
                            Some("probe exchange 超时 2s".into());
                        break;
                    },
                }
            }
            let _ = send.finish();
        })
    };

    // ---- 采样循环（100ms）----
    let t0 = probe_now();
    let deadline = t0 + CASE_TIMEOUT;
    let mut samples: Vec<(tokio::time::Instant, u64, u64)> = vec![(
        t0,
        stats.delivered_client_bytes.load(Ordering::Relaxed),
        stats.wire_client_bytes.load(Ordering::Relaxed),
    )];
    let mut window_samples: Vec<u64> = Vec::new();
    let mut pacing_samples: Vec<u64> = Vec::new();
    let mut all_ratios: Vec<f64> = Vec::new();
    let mut pre_rebind_ratios: Vec<f64> = Vec::new();
    let mut post_rebind_ratios: Vec<f64> = Vec::new();
    let mut rebound = false;
    let mut closed = false;
    let mut writer_active_at_close = false;
    let mut close_started: Option<tokio::time::Instant> = None;
    let mut completed = false;
    while probe_now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = probe_now();
        let delivered = stats.delivered_client_bytes.load(Ordering::Relaxed);
        let wire = stats.wire_client_bytes.load(Ordering::Relaxed);

        if !rebound
            && let Some(at) = spec.rebind_at
            && delivered as f64 >= spec.payload as f64 * at
        {
            rebound = true;
            let new_sock = bind_udp(RELAY_OS_BUF, RELAY_OS_BUF);
            if let Err(e) = client_ep.rebind(new_sock) {
                errors.push(format!("rebind: {e}"));
            }
        }

        if !closed
            && let Some(at) = spec.close_at
            && delivered as f64 >= spec.payload as f64 * at
        {
            closed = true;
            writer_active_at_close = !writer_done.load(Ordering::Relaxed);
            close_started = Some(now);
            conn.close(0u32.into(), b"shutdown probe");
        }

        let win = slot.current_window();
        if let Some(budget) = slot.current_pacing_window() {
            pacing_samples.push(budget);
        }
        if win > 0 && now.duration_since(t0) >= WINDOW_WARMUP {
            window_samples.push(win);
            if !srtt_ref.is_zero() {
                let ratio = win as f64 / (spec.target_bps as f64 * srtt_ref.as_secs_f64());
                all_ratios.push(ratio);
                if spec.rebind_at.is_some() {
                    if rebound {
                        post_rebind_ratios.push(ratio);
                    } else {
                        pre_rebind_ratios.push(ratio);
                    }
                }
            }
        }

        samples.push((now, delivered, wire));

        let both_done = writer_done.load(Ordering::Relaxed) && drainer_done.load(Ordering::Relaxed);
        if closed {
            if both_done || close_started.is_some_and(|c| c.elapsed() >= SHUTDOWN_GRACE) {
                completed = true;
                break;
            }
        } else if both_done {
            completed = true;
            break;
        }
    }
    let transfer_elapsed = t0.elapsed();

    if !completed {
        errors.push(format!(
            "{} 内未完成：delivered={} received={} written={} writer_done={} drainer_done={}",
            CASE_TIMEOUT.as_secs(),
            stats.delivered_client_bytes.load(Ordering::Relaxed),
            received.load(Ordering::Relaxed),
            written.load(Ordering::Relaxed),
            writer_done.load(Ordering::Relaxed),
            drainer_done.load(Ordering::Relaxed),
        ));
    }
    if closed && !(writer_done.load(Ordering::Relaxed) && drainer_done.load(Ordering::Relaxed)) {
        errors.push(format!(
            "停机后 writer/drainer 未在 {}s 内终止：writer_done={} drainer_done={}",
            SHUTDOWN_GRACE.as_secs(),
            writer_done.load(Ordering::Relaxed),
            drainer_done.load(Ordering::Relaxed),
        ));
    }
    let close_teardown = close_started.map(|c| c.elapsed());

    if !closed {
        if let Some(e) = writer_error.lock().expect("writer err lock").clone() {
            errors.push(format!("writer: {e}"));
        }
        if let Some(e) = drainer_error.lock().expect("drainer err lock").clone() {
            errors.push(format!("drainer: {e}"));
        }
    }
    if !closed {
        if let Some(e) = probe_error.lock().expect("probe err lock").clone() {
            errors.push(format!("latency probe: {e}"));
        }
    }
    if let Some(e) = stats.error.lock().expect("relay err lock").clone() {
        errors.push(e);
    }

    // ---- 收尾：关连接 → 收 writer/drainer/探针 → 停 relay ----
    if !closed {
        conn.close(0u32.into(), b"case done");
    }
    reap_task("writer", &mut writer_task, &mut errors).await;
    reap_task("drainer", &mut drainer_task, &mut errors).await;
    probe_stop.store(true, Ordering::Relaxed);
    probe_task.abort();
    let _ = probe_task.await;
    echo_task.abort();
    let _ = echo_task.await;
    shutdown.store(true, Ordering::Relaxed);
    match tokio::time::timeout(TASK_REAP_TIMEOUT, &mut relay_task).await {
        Ok(Ok(())) => {},
        Ok(Err(e)) => errors.push(format!("relay join: {e}")),
        Err(_) => {
            relay_task.abort();
            errors.push("relay 未在收尾时限内终止".into());
        },
    }

    // ---- 观测量归约 ----
    let (forwarded_rate_med, wire_rate_med) =
        steady_rates(&samples, spec.payload, spec.close_at.is_none());
    let final_delivered = stats.delivered_client_bytes.load(Ordering::Relaxed);
    let final_received = received.load(Ordering::Relaxed);
    let final_written = written.load(Ordering::Relaxed);
    let forwarded_rate_avg = final_delivered as f64 / transfer_elapsed.as_secs_f64().max(0.001);

    let window_ratio_med = median(&mut all_ratios).unwrap_or(0.0);
    let mut ws = window_samples;
    ws.sort_unstable();
    let window_bytes_med = ws.get(ws.len() / 2).copied().unwrap_or(0);
    // Pacer 容量按**pacing 预算**推导（bd aghxe 双预算契约）——cwnd 不再喂 Pacer。
    pacing_samples.sort_unstable();
    let pacing_bytes_med = pacing_samples.get(pacing_samples.len() / 2).copied().unwrap_or(0);
    let burst_capacity_bytes = pacer_capacity_bytes(pacing_bytes_med, srtt_ref);
    let pre_rebind_ratio_med = median(&mut pre_rebind_ratios);
    let post_rebind_ratio_med = median(&mut post_rebind_ratios);

    let injected_drops = stats.injected_drops.load(Ordering::Relaxed);
    let mut lat = latencies.lock().expect("lat lock").clone();
    let latency_n = lat.len();
    let latency_p50_ms = percentile_ms(&mut lat, 0.50);
    let latency_p99_ms = percentile_ms(&mut lat, 0.99);

    let cpu_used =
        cpu_start.zip(process_cpu_ns()).map(|(a, b)| Duration::from_nanos(b.saturating_sub(a)));

    let m = Measurement {
        label: spec.label,
        target_bps: spec.target_bps,
        payload: spec.payload,
        window_ratio_med,
        window_bytes_med,
        pacing_bytes_med,
        burst_capacity_bytes,
        injected_drops,
        forwarded_rate_med,
        wire_rate_med,
        forwarded_rate_avg,
        srtt_ref,
        received_bytes: final_received,
        written_bytes: final_written,
        transfer_elapsed,
        cpu_used,
        latency_n,
        latency_p50_ms,
        latency_p99_ms,
        pre_rebind_ratio_med,
        post_rebind_ratio_med,
        writer_active_at_close,
        close_teardown,
        errors,
    };
    log_measurement(&m);
    m
}

fn check_rate_case(m: &Measurement, failures: &mut Vec<String>) {
    let label = m.label;
    if !m.errors.is_empty() {
        failures.push(format!("[{label}] 链路异常：{:?}", m.errors));
    }
    if !(WINDOW_RATIO_LOW..=WINDOW_RATIO_HIGH).contains(&m.window_ratio_med) {
        failures.push(format!(
            "[{label}] 窗口预算比 {:.3} 越界 [{WINDOW_RATIO_LOW}, {WINDOW_RATIO_HIGH}]（1×BDP 回归 ≈1）",
            m.window_ratio_med
        ));
    }
    let low = RATE_TOLERANCE_LOW * m.target_bps as f64;
    let high = RATE_TOLERANCE_HIGH * m.target_bps as f64;
    if !(low..=high).contains(&m.forwarded_rate_med) {
        failures.push(format!(
            "[{label}] 稳态交付速率 {:.0} B/s 越界 [{low:.0}, {high:.0}]（目标 {}）",
            m.forwarded_rate_med, m.target_bps
        ));
    }
    if !(low..=high).contains(&m.wire_rate_med) {
        failures.push(format!(
            "[{label}] 稳态线上速率 {:.0} B/s 越界 [{low:.0}, {high:.0}]（目标 {}）",
            m.wire_rate_med, m.target_bps
        ));
    }
    if m.received_bytes != m.payload {
        failures.push(format!(
            "[{label}] 服务端收到 {} B != payload {} B",
            m.received_bytes, m.payload
        ));
    }
    if m.latency_n == 0 {
        failures.push(format!("[{label}] echo 延迟探针无样本"));
    }
    if m.burst_capacity_bytes == 0 {
        failures.push(format!("[{label}] Pacer 突发容量为 0"));
    }
    if !(PACER_MIN_BURST_PACKETS * DEFAULT_MTU..=PACER_MAX_BURST_PACKETS * DEFAULT_MTU)
        .contains(&m.burst_capacity_bytes)
    {
        failures.push(format!(
            "[{label}] Pacer 突发容量 {} B 越界 [{}, {}] 包界",
            m.burst_capacity_bytes,
            PACER_MIN_BURST_PACKETS * DEFAULT_MTU,
            PACER_MAX_BURST_PACKETS * DEFAULT_MTU
        ));
    }
    // 旧「补充上限 = capacity/1.6ms ≥ 1.10× 线上速率」检查已废除：delay() 的 vendor
    // 补丁（batch6 #1064）等到**下一个数据报预算**而非补满整桶，持续速率 = 补充率
    // 1.25×预算/srtt（= bps 恒等式），与 capacity/周期解耦——本矩阵实测线上速率
    // （如 100M-short 11.63 MB/s）确实超过 capacity/1.6ms（11.10 MB/s）而无吞吐损失，
    // 旧检查在新语义下恰好把正常态误判为「Pacer 成为绑定约束」。容量只封顶突发。
    eprintln!(
        "PACER [{}] capacity/1.6ms={:.0} wire_med={:.0} ratio={:.3}（>1 证明持续速率已与桶周期解耦）",
        label,
        m.burst_capacity_bytes as f64 / (PACER_REFILL_INTERVAL_NS as f64 / 1e9),
        m.wire_rate_med,
        m.wire_rate_med / (m.burst_capacity_bytes as f64 / (PACER_REFILL_INTERVAL_NS as f64 / 1e9)),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn brutal_pacing_e2e() {
    let _timer = TimerGuard::new();
    let mbps = |m: u64| m * 1_000_000 / 8; // Mbps → bytes/s
    let mut failures: Vec<String> = Vec::new();

    // ---- 阶段 1：吞吐矩阵 10/50/100 Mbps × 短/长 RTT ----
    let matrix_specs = [
        CaseSpec {
            label: "10Mbps@shortRTT",
            target_bps: mbps(10),
            delay: DELAY_SHORT,
            payload: mbps(10) * 2,
            drop_ratio: 0.0,
            rebind_at: None,
            close_at: None,
        },
        CaseSpec {
            label: "50Mbps@shortRTT",
            target_bps: mbps(50),
            delay: DELAY_SHORT,
            payload: mbps(50) * 2,
            drop_ratio: 0.0,
            rebind_at: None,
            close_at: None,
        },
        CaseSpec {
            label: "100Mbps@shortRTT",
            target_bps: mbps(100),
            delay: DELAY_SHORT,
            payload: mbps(100) * 2,
            drop_ratio: 0.0,
            rebind_at: None,
            close_at: None,
        },
        CaseSpec {
            label: "10Mbps@longRTT",
            target_bps: mbps(10),
            delay: DELAY_LONG,
            payload: mbps(10) * 2,
            drop_ratio: 0.0,
            rebind_at: None,
            close_at: None,
        },
        CaseSpec {
            label: "50Mbps@longRTT",
            target_bps: mbps(50),
            delay: DELAY_LONG,
            payload: mbps(50) * 2,
            drop_ratio: 0.0,
            rebind_at: None,
            close_at: None,
        },
        CaseSpec {
            label: "100Mbps@longRTT",
            target_bps: mbps(100),
            delay: DELAY_LONG,
            payload: mbps(100) * 2,
            drop_ratio: 0.0,
            rebind_at: None,
            close_at: None,
        },
    ];
    let mut matrix: Vec<Measurement> = Vec::new();
    for spec in &matrix_specs {
        let m = run_case(spec).await;
        check_rate_case(&m, &mut failures);
        matrix.push(m);
    }

    let find = |label: &str| -> &Measurement {
        matrix
            .iter()
            .find(|m| m.label == label)
            .unwrap_or_else(|| panic!("matrix case {label} missing"))
    };
    // 跨档比例：同 RTT 组内窗口预算 ∝ bps（名义 5× / 10×，±20%）。
    for (base, scaled, nominal) in [
        ("10Mbps@shortRTT", "50Mbps@shortRTT", 5.0),
        ("10Mbps@shortRTT", "100Mbps@shortRTT", 10.0),
        ("10Mbps@longRTT", "50Mbps@longRTT", 5.0),
        ("10Mbps@longRTT", "100Mbps@longRTT", 10.0),
    ] {
        let a = find(base).window_bytes_med as f64;
        let b = find(scaled).window_bytes_med as f64;
        let ratio = b / a;
        if !(nominal * 0.8..=nominal * 1.2).contains(&ratio) {
            failures.push(format!(
                "跨档窗口比例 {scaled}/{base} = {ratio:.2}，名义 {nominal}（判据 ±20%）"
            ));
        }
    }
    // 跨 RTT 比例：同 bps 窗口预算 ∝ RTT（名义 65/24.5 ≈ 2.65，判据 [2.0, 3.2]）。
    for (short_label, long_label) in [
        ("10Mbps@shortRTT", "10Mbps@longRTT"),
        ("50Mbps@shortRTT", "50Mbps@longRTT"),
        ("100Mbps@shortRTT", "100Mbps@longRTT"),
    ] {
        let a = find(short_label).window_bytes_med as f64;
        let b = find(long_label).window_bytes_med as f64;
        let ratio = b / a;
        if !(2.0..=3.2).contains(&ratio) {
            failures.push(format!(
                "跨 RTT 窗口比例 {long_label}/{short_label} = {ratio:.2}，判据 [2.0, 3.2]"
            ));
        }
    }

    // ---- 阶段 2：丢包补偿（25% client→server 丢包 ⇒ ack_rate 钳 0.8 ⇒ 1.25× 预算）----
    let target_comp = mbps(50);
    let base_spec = CaseSpec {
        label: "50Mbps@compRTT-baseline",
        target_bps: target_comp,
        delay: DELAY_COMP,
        payload: target_comp * 2,
        drop_ratio: 0.0,
        rebind_at: None,
        close_at: None,
    };
    let lossy_spec = CaseSpec {
        label: "50Mbps@compRTT-25pctLoss",
        target_bps: target_comp,
        delay: DELAY_COMP,
        payload: target_comp * 2,
        drop_ratio: 0.25,
        rebind_at: None,
        close_at: None,
    };
    let base = run_case(&base_spec).await;
    check_rate_case(&base, &mut failures);
    let lossy = run_case(&lossy_spec).await;
    if !lossy.errors.is_empty() {
        failures.push(format!("[lossy] 链路异常：{:?}", lossy.errors));
    }
    if lossy.received_bytes != lossy.payload {
        failures.push(format!(
            "[lossy] 服务端收到 {} B != payload {} B（RTX 未交付全量）",
            lossy.received_bytes, lossy.payload
        ));
    }
    let budget_ratio = lossy.window_ratio_med / base.window_ratio_med;
    let wire_ratio = lossy.wire_rate_med / base.wire_rate_med;
    let goodput_ratio = lossy.forwarded_rate_med / base.forwarded_rate_med;
    let lossy_rate_lo = RATE_TOLERANCE_LOW * target_comp as f64;
    let lossy_rate_hi = RATE_TOLERANCE_HIGH * target_comp as f64;
    // 25% 丢包下交付 goodput 名义 = 0.75×线上速率；Windows 实测线上速率受 Pacer
    // 容量/唤醒间隔压到 ~0.92× 目标 ⇒ goodput ~0.69×；文档化带 [0.60, 1.15]×。
    let lossy_goodput_lo = 0.60 * target_comp as f64;
    let lossy_goodput_hi = 1.15 * target_comp as f64;
    eprintln!(
        "COMPENSATION budget_ratio={budget_ratio:.3} wire_ratio={wire_ratio:.3} \
         goodput_ratio={goodput_ratio:.3} lossy_wire={:.0} base_wire={:.0} \
         lossy_goodput={:.0} base_goodput={:.0} injected_drops={}",
        lossy.wire_rate_med,
        base.wire_rate_med,
        lossy.forwarded_rate_med,
        base.forwarded_rate_med,
        lossy.injected_drops,
    );
    // 聚合 ack/loss 事件桥使实际 boost 随丢包分布浮动（Windows +10~12.5%、Linux 实测 1.047×）；
    // 确定性单测 `ack_loss_*` 精确钉 1.25×，e2e 只要求预算相对基线抬升（>1.0）+ wire_ratio 门。
    if !(1.00..=1.50).contains(&budget_ratio) {
        failures.push(format!(
            "丢包补偿窗口预算比 = {budget_ratio:.3}，判据 [1.00, 1.50]（ack_rate 0.8 ⇒ 名义 1.25）"
        ));
    }
    if !(1.03..=1.50).contains(&wire_ratio) {
        failures.push(format!(
            "丢包补偿线上速率比 = {wire_ratio:.3}，判据 [1.03, 1.50]（补偿须抬高速率）"
        ));
    }
    if !(0.60..=1.15).contains(&goodput_ratio) {
        failures.push(format!(
            "丢包补偿 goodput 比 = {goodput_ratio:.3}，判据 [0.60, 1.15]（名义 0.75×1.25=0.94）"
        ));
    }
    if !(lossy_rate_lo..=lossy_rate_hi).contains(&lossy.wire_rate_med) {
        failures.push(format!(
            "[lossy] 线上速率 {:.0} B/s 越界 [{lossy_rate_lo:.0}, {lossy_rate_hi:.0}]（目标 {}）",
            lossy.wire_rate_med, target_comp
        ));
    }
    if !(lossy_goodput_lo..=lossy_goodput_hi).contains(&lossy.forwarded_rate_med) {
        failures.push(format!(
            "[lossy] goodput {:.0} B/s 越界 [{lossy_goodput_lo:.0}, {lossy_goodput_hi:.0}]（目标 {}，\
             含 25% 丢包）",
            lossy.forwarded_rate_med, target_comp
        ));
    }

    // ---- 阶段 3：路径迁移（传输 45% 时 rebind）----
    let migration_spec = CaseSpec {
        label: "50Mbps+rebind@compRTT",
        target_bps: target_comp,
        delay: DELAY_COMP,
        payload: target_comp * 2,
        drop_ratio: 0.0,
        rebind_at: Some(0.45),
        close_at: None,
    };
    let migration = run_case(&migration_spec).await;
    check_rate_case(&migration, &mut failures);
    match (migration.pre_rebind_ratio_med, migration.post_rebind_ratio_med) {
        (Some(pre), Some(post)) if pre > 0.0 => {
            let ratio = post / pre;
            eprintln!(
                "MIGRATION post/pre budget ratio = {ratio:.3} (pre={pre:.3}, post={post:.3})"
            );
            if !(0.80..=1.25).contains(&ratio) {
                failures.push(format!(
                    "迁移前后窗口预算比 = {ratio:.3}，判据 [0.80, 1.25]（Brutal 状态须保持）"
                ));
            }
        },
        _ => failures.push("迁移前后窗口样本缺失".into()),
    }

    // ---- 阶段 4：停机（pacing 积压中 conn.close）----
    let shutdown_target = mbps(100);
    let shutdown_spec = CaseSpec {
        label: "100Mbps+shutdown@shortRTT",
        target_bps: shutdown_target,
        delay: DELAY_SHORT,
        payload: shutdown_target * 6, // 满速 ~6s，40% 处关 ⇒ writer 仍积压
        drop_ratio: 0.0,
        rebind_at: None,
        close_at: Some(0.40),
    };
    let shutdown = run_case(&shutdown_spec).await;
    if !shutdown.errors.is_empty() {
        failures.push(format!("[shutdown] 停机腿异常：{:?}", shutdown.errors));
    }
    if !shutdown.writer_active_at_close {
        failures.push("[shutdown] 关闭瞬间 writer 已结束，未覆盖 pacing 积压".into());
    }
    if shutdown.written_bytes >= shutdown.payload {
        failures.push(format!(
            "[shutdown] 半程关闭时 written={} ≥ payload={}",
            shutdown.written_bytes, shutdown.payload
        ));
    }
    if shutdown.received_bytes >= shutdown.payload {
        failures.push(format!("[shutdown] 半程关闭时服务端已收全量 {} B", shutdown.received_bytes));
    }

    assert!(
        failures.is_empty(),
        "GH #236 e2e 判据失败（{} 项）:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
