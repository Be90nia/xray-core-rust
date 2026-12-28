//! VMess 数据面性能/内存基准（GH #452 / bd nuolo）。
//!
//! 测量**真实生产客户端路径**：`dispatcher::make_vmess_dial_fn` →
//! `VmessConn`（TCP，直接挂 chunk AEAD wire）或 `VmessUdpConn`（UDP，chunk 即
//! packet）。对端是本文件内基于生产 `ServerSession` 的轻量 echo peer（真实
//! loopback TCP socket），负责解请求头/回响应头并按同一份 VMess chunk 帧语义回显。
//!
//! 覆盖：AES-128-GCM / ChaCha20-Poly1305 × TCP / UDP × payload
//! 64B/1KiB/8KiB/64KiB/1MiB × 并发 1/32/128（512 可经 CLI 指定）；
//! 每组合先 warm-up、再重复 `--repeats` 轮，记录吞吐、P50/P95/P99、进程级
//! alloc 次数/字节 per GiB、peak RSS/live heap、生产 `ArmScope` 在途任务数、
//! close 后内存与任务回收。
//!
//! 用法：
//! `cargo bench -p xray-benchmarks --bench vmess_bench -- [--quick] [--out <csv>]`
//! 选项见 `--help`。UDP 单包上限 = `VmessUdpConn` 的 `single_chunk_capacity`
//! （8110B，GH #541 契约），超限 payload 在结果里显式标 `skipped`。

use std::{
    alloc::{GlobalAlloc, Layout, System},
    fs::File,
    io::{BufWriter, Write as _},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
};
use xray_app_dispatcher::{default::DialFn, udp_session::XudpUnframer};
use xray_common::{
    bitmask::Bitmask,
    net::{address::Address, destination::Destination, network::Network, port::Port},
    protocol::{ResponseCommand, ResponseHeader, SecurityType, request_option},
    uuid::UUID,
};
use xray_crypto::aead::{AeadCipher, Aes128Gcm, ChaCha20Poly1305Aead};
use xray_frame::PluginContext;
use xray_proxy_vmess::{
    account::MemoryAccount,
    dispatcher::{VmessOutboundConfig, make_vmess_dial_fn},
    encoding::{
        ChunkNonceGenerator,
        body_chunk::{PlainSizeParser, ShakeSizeParserAdapter, SizeParser},
        generate_chacha20poly1305_key,
        server::{ServerSession, SessionHistory},
    },
    validator::{MemoryUser, TimedUserValidator, Validator},
};
use xray_transport::connection::Connection;

/// `VmessUdpConn::up_chunk_cap` = 8192 − tag16 − size_field2 − max_padding64。
/// 超过它的数据报被生产代码按 GH #541 整帧拒收，bench 标 skipped 而非静默截断。
const UDP_SINGLE_CHUNK_CAP: usize = 8110;
const LATENCY_RING: usize = 4096;
const READ_CHUNK: usize = 16 * 1024;
/// 单次等待上限（挂死守卫，不是性能断言）：dial / warmup / echo round / 就绪屏障 /
/// 收尾 join 任一超过它即转有界失败（FAILED 行 + 非零退出），不再静默挂死。
const WORKER_OP_TIMEOUT: Duration = Duration::from_secs(60);
const SAMPLE_UUID: &str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";

// ============================================================================
// 进程级计数分配器：alloc 次数/字节、live heap 与 peak live heap
// ============================================================================

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
static PEAK_LIVE_BYTES: AtomicU64 = AtomicU64::new(0);

struct CountingAlloc;

#[inline]
fn record_alloc(size: usize) {
    ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
    ALLOC_BYTES.fetch_add(size as u64, Ordering::Relaxed);
    let live = LIVE_BYTES.fetch_add(size as u64, Ordering::Relaxed) + size as u64;
    PEAK_LIVE_BYTES.fetch_max(live, Ordering::Relaxed);
}

#[inline]
fn record_dealloc(size: usize) {
    let _ = LIVE_BYTES.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(size as u64))
    });
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        record_dealloc(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            record_alloc(new_size);
            record_dealloc(layout.size());
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[derive(Clone, Copy)]
struct AllocSnap {
    count: u64,
    bytes: u64,
    live: u64,
}

fn alloc_snap() -> AllocSnap {
    AllocSnap {
        count: ALLOC_COUNT.load(Ordering::Relaxed),
        bytes: ALLOC_BYTES.load(Ordering::Relaxed),
        live: LIVE_BYTES.load(Ordering::Relaxed),
    }
}

fn rss_mb() -> f64 {
    let pid = sysinfo::get_current_pid().unwrap_or_else(|_| sysinfo::Pid::from_u32(0));
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
    sys.process(pid).map_or(f64::NAN, |p| p.memory() as f64 / 1024.0 / 1024.0)
}

// ============================================================================
// 配置 / 矩阵
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn name(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "tcp" => Ok(Transport::Tcp),
            "udp" => Ok(Transport::Udp),
            other => Err(format!("unknown transport '{other}' (expected tcp|udp)")),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Aes128Gcm,
    Chacha20Poly1305,
}

impl Cipher {
    fn name(self) -> &'static str {
        match self {
            Cipher::Aes128Gcm => "aes128gcm",
            Cipher::Chacha20Poly1305 => "chacha20",
        }
    }

    fn security(self) -> SecurityType {
        match self {
            Cipher::Aes128Gcm => SecurityType::Aes128Gcm,
            Cipher::Chacha20Poly1305 => SecurityType::Chacha20Poly1305,
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "aes128gcm" | "aes-128-gcm" => Ok(Cipher::Aes128Gcm),
            "chacha20" | "chacha20-poly1305" => Ok(Cipher::Chacha20Poly1305),
            other => Err(format!("unknown cipher '{other}' (expected aes128gcm|chacha20)")),
        }
    }
}

struct Options {
    transports: Vec<Transport>,
    ciphers: Vec<Cipher>,
    payloads: Vec<usize>,
    concurrency: Vec<usize>,
    duration_ms: u64,
    warmup_ms: u64,
    repeats: usize,
    out: Option<PathBuf>,
    quick: bool,
}

impl Options {
    fn full() -> Self {
        Self {
            transports: vec![Transport::Tcp, Transport::Udp],
            ciphers: vec![Cipher::Aes128Gcm, Cipher::Chacha20Poly1305],
            payloads: vec![64, 1024, 8192, 65_536, 1_048_576],
            concurrency: vec![1, 32, 128],
            duration_ms: 500,
            warmup_ms: 250,
            repeats: 3,
            out: None,
            quick: false,
        }
    }

    fn quick() -> Self {
        Self {
            transports: vec![Transport::Tcp, Transport::Udp],
            ciphers: vec![Cipher::Aes128Gcm, Cipher::Chacha20Poly1305],
            payloads: vec![64, 1024, 8192],
            concurrency: vec![1, 32],
            duration_ms: 100,
            warmup_ms: 50,
            repeats: 1,
            out: None,
            quick: true,
        }
    }
}

fn parse_usize_list(s: &str, what: &str) -> Result<Vec<usize>, String> {
    s.split(',')
        .filter(|part| !part.trim().is_empty())
        .map(|part| {
            part.trim().parse::<usize>().map_err(|_| format!("invalid {what} value '{part}'"))
        })
        .collect()
}

fn parse_args() -> Result<Options, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = Options::full();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            },
            "--quick" => {
                opts = Options::quick();
            },
            // `cargo bench` 注入的 libtest-兼容标志（harness = false 也会收到）。
            "--bench" => {},
            "--transports" => {
                i += 1;
                let v = args.get(i).ok_or("--transports needs a value")?;
                opts.transports = v.split(',').map(Transport::parse).collect::<Result<_, _>>()?;
            },
            "--ciphers" => {
                i += 1;
                let v = args.get(i).ok_or("--ciphers needs a value")?;
                opts.ciphers = v.split(',').map(Cipher::parse).collect::<Result<_, _>>()?;
            },
            "--sizes" => {
                i += 1;
                let v = args.get(i).ok_or("--sizes needs a value")?;
                opts.payloads = parse_usize_list(v, "size")?;
            },
            "--concurrency" => {
                i += 1;
                let v = args.get(i).ok_or("--concurrency needs a value")?;
                opts.concurrency = parse_usize_list(v, "concurrency")?;
            },
            "--duration-ms" => {
                i += 1;
                let v = args.get(i).ok_or("--duration-ms needs a value")?;
                opts.duration_ms = v.parse().map_err(|_| format!("invalid --duration-ms '{v}'"))?;
            },
            "--warmup-ms" => {
                i += 1;
                let v = args.get(i).ok_or("--warmup-ms needs a value")?;
                opts.warmup_ms = v.parse().map_err(|_| format!("invalid --warmup-ms '{v}'"))?;
            },
            "--repeats" => {
                i += 1;
                let v = args.get(i).ok_or("--repeats needs a value")?;
                opts.repeats = v.parse().map_err(|_| format!("invalid --repeats '{v}'"))?;
            },
            "--out" => {
                i += 1;
                opts.out = Some(PathBuf::from(args.get(i).ok_or("--out needs a path")?));
            },
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
        i += 1;
    }
    if opts.concurrency.is_empty() || opts.payloads.is_empty() {
        return Err("concurrency and payload lists must not be empty".into());
    }
    if opts.repeats == 0 {
        return Err("--repeats must be >= 1".into());
    }
    Ok(opts)
}

fn print_help() {
    println!(
        "\
vmess_bench — VMess production client data-path benchmark (GH #452)

USAGE:
  cargo bench -p xray-benchmarks --bench vmess_bench -- [OPTIONS]

OPTIONS:
  --quick                 small smoke matrix (short duration, 1 repeat)
  --transports LIST       tcp,udp (default: tcp,udp)
  --ciphers LIST          aes128gcm,chacha20 (default: both)
  --sizes LIST            payload bytes (default: 64,1024,8192,65536,1048576)
  --concurrency LIST      connections (default: 1,32,128; 512 allowed)
  --duration-ms N         measured window per repeat (default: 500)
  --warmup-ms N           warm-up window per combo (default: 250)
  --repeats N             measured repeats per combo (default: 3)
  --out FILE              write detailed per-repeat CSV rows to FILE
  -h, --help              show this help

NOTES:
  UDP datagrams > {UDP_SINGLE_CHUNK_CAP} B exceed VmessUdpConn's single-chunk capacity
  and are reported as skipped rows (GH #541 invariant)."
    );
}

// ============================================================================
// 轻量 echo peer：复用生产 ServerSession 解请求头/回响应头，按 VMess chunk 帧语义回显
// ============================================================================

struct ConnCountGuard(Arc<AtomicUsize>);

impl Drop for ConnCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    validator: Arc<TimedUserValidator>,
    history: Arc<SessionHistory>,
    live_conns: Arc<AtomicUsize>,
) {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(_) = conns.join_next(), if !conns.is_empty() => {},
            accepted = listener.accept() => {
                match accepted {
                    Ok((sock, _)) => {
                        live_conns.fetch_add(1, Ordering::Relaxed);
                        let guard = ConnCountGuard(Arc::clone(&live_conns));
                        let v = Arc::clone(&validator);
                        let h = Arc::clone(&history);
                        conns.spawn(async move {
                            let _guard = guard;
                            let _ = serve_peer_conn(sock, v, h).await;
                        });
                    },
                    Err(_) => break,
                }
            },
        }
    }
}

fn build_peer_size_parser(
    option: Bitmask,
    iv: [u8; 16],
) -> std::io::Result<Box<dyn SizeParser + Send>> {
    if option.has(request_option::AUTHENTICATED_LENGTH) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bench peer does not cover AUTHENTICATED_LENGTH experiments",
        ));
    }
    if option.has(request_option::CHUNK_MASKING) {
        Ok(Box::new(ShakeSizeParserAdapter::new(&iv)))
    } else {
        Ok(Box::new(PlainSizeParser))
    }
}

fn cipher_err(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
}

async fn serve_peer_conn(
    sock: TcpStream,
    validator: Arc<TimedUserValidator>,
    history: Arc<SessionHistory>,
) -> std::io::Result<()> {
    let (mut rd, mut wr) = tokio::io::split(sock);
    let mut session = ServerSession::new(&validator, &history);
    let (header, _user) = session
        .decode_request_header_async(&mut rd)
        .await
        .map_err(|e| std::io::Error::other(format!("peer decode request header: {e}")))?;
    let resp_header = ResponseHeader {
        command: header.command,
        option: header.option,
        response_command: ResponseCommand::None,
    };
    session
        .encode_response_header_async(&resp_header, &mut wr)
        .await
        .map_err(|e| std::io::Error::other(format!("peer encode response header: {e}")))?;

    let global_padding = header.option.has(request_option::GLOBAL_PADDING);
    let req_key = session.request_body_key;
    let resp_key = session.response_body_key;
    let req_iv = session.request_body_iv;
    let resp_iv = session.response_body_iv;
    let req_sp = build_peer_size_parser(header.option, req_iv)?;
    let resp_sp = build_peer_size_parser(header.option, resp_iv)?;

    match header.security {
        SecurityType::Aes128Gcm => {
            let req_cipher = Aes128Gcm::new(&req_key).map_err(cipher_err)?;
            let resp_cipher = Aes128Gcm::new(&resp_key).map_err(cipher_err)?;
            serve_body_peer(
                rd,
                wr,
                req_cipher,
                resp_cipher,
                req_iv,
                resp_iv,
                req_sp,
                resp_sp,
                global_padding,
            )
            .await
        },
        SecurityType::Chacha20Poly1305 => {
            let req_cipher = ChaCha20Poly1305Aead::new(&generate_chacha20poly1305_key(&req_key))
                .map_err(cipher_err)?;
            let resp_cipher = ChaCha20Poly1305Aead::new(&generate_chacha20poly1305_key(&resp_key))
                .map_err(cipher_err)?;
            serve_body_peer(
                rd,
                wr,
                req_cipher,
                resp_cipher,
                req_iv,
                resp_iv,
                req_sp,
                resp_sp,
                global_padding,
            )
            .await
        },
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("peer unsupported security {other:?}"),
        )),
    }
}

/// 读 chunk size 字段（首字节 0 = chunk 边界干净 EOF）。截断半字段 = 错误。
async fn read_chunk_size<R: AsyncRead + Unpin>(
    rd: &mut R,
    buf: &mut [u8],
) -> std::io::Result<bool> {
    let n = rd.read(&mut buf[..1]).await?;
    if n == 0 {
        return Ok(false);
    }
    if buf.len() > 1 {
        rd.read_exact(&mut buf[1..]).await?;
    }
    Ok(true)
}

/// 生产 wire 语义的 echo peer：逐 chunk 解请求并回一个同明文 chunk。
/// padding 内容取全零（明文字段且不被 AEAD 认证，仅长度影响帧；peer 非被测路径）。
#[allow(clippy::too_many_arguments)] // peer 参数集 = 两个方向的 cipher/key/iv/size_parser 全量
async fn serve_body_peer<R, W, C>(
    mut rd: R,
    mut wr: W,
    req_cipher: C,
    resp_cipher: C,
    req_iv: [u8; 16],
    resp_iv: [u8; 16],
    mut req_sp: Box<dyn SizeParser + Send>,
    mut resp_sp: Box<dyn SizeParser + Send>,
    global_padding: bool,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    C: AeadCipher,
{
    let mut req_nonce = ChunkNonceGenerator::new(&req_iv, 12);
    let mut resp_nonce = ChunkNonceGenerator::new(&resp_iv, 12);
    let mut size_buf = [0u8; 18];
    let mut ciphertext = Vec::new();
    let mut frame = Vec::new();

    loop {
        let sb = req_sp.size_bytes();
        if sb > size_buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "chunk size field exceeds 18 bytes",
            ));
        }
        if !read_chunk_size(&mut rd, &mut size_buf[..sb]).await? {
            break;
        }
        // SHAKE128 消费顺序：next_padding_len 先于 decode。
        let padding = if global_padding { usize::from(req_sp.next_padding_len()) } else { 0 };
        let total = usize::from(req_sp.decode(&size_buf[..sb])?);
        if total == 0 {
            break;
        }
        let ct_len = total.saturating_sub(padding);
        ciphertext.clear();
        ciphertext.resize(total, 0);
        rd.read_exact(&mut ciphertext).await?;

        let nonce = req_nonce.next_ref();
        let plaintext_len = {
            let plaintext = req_cipher
                .open_in_place(nonce, &[], &mut ciphertext[..ct_len])
                .map_err(cipher_err)?;
            plaintext.len()
        };
        if plaintext_len == 0 {
            break; // 终止 chunk
        }

        let rsb = resp_sp.size_bytes();
        let rpad = if global_padding { usize::from(resp_sp.next_padding_len()) } else { 0 };
        frame.clear();
        frame.resize(rsb, 0);
        resp_cipher
            .seal_into(resp_nonce.next_ref(), &[], &ciphertext[..plaintext_len], &mut frame)
            .map_err(cipher_err)?;
        if rpad > 0 {
            frame.resize(frame.len() + rpad, 0);
        }
        let size_value = u16::try_from(frame.len() - rsb).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "vmess chunk size exceeds u16")
        })?;
        resp_sp.encode(size_value, &mut frame[..rsb])?;
        wr.write_all(&frame).await?;
    }
    wr.flush().await?;
    Ok(())
}

// ============================================================================
// 客户端 worker
// ============================================================================

#[derive(Clone)]
struct WorkerCtx {
    dial: DialFn,
    dest: Destination,
    payload: Arc<Vec<u8>>,
    start_rx: watch::Receiver<bool>,
    stop: Arc<AtomicBool>,
    ready_tx: mpsc::Sender<Result<(), String>>,
}

struct WorkerOut {
    latencies: Vec<u64>,
    bytes: u64,
    rounds: u64,
}

async fn wait_start(start_rx: &mut watch::Receiver<bool>) -> Result<(), String> {
    loop {
        if *start_rx.borrow() {
            return Ok(());
        }
        start_rx.changed().await.map_err(|_| "start signal dropped".to_string())?;
    }
}

fn record_latency(ring: &mut Vec<u64>, rounds: u64, ns: u64) {
    if ring.len() < LATENCY_RING {
        ring.push(ns);
    } else {
        ring[(rounds as usize) & (LATENCY_RING - 1)] = ns;
    }
}

async fn tcp_echo_round<R, W>(
    rd: &mut R,
    wr: &mut W,
    payload: &[u8],
    rbuf: &mut [u8],
    full_verify: bool,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let write_fut = wr.write_all(payload);
    let read_fut = async {
        let mut got = 0usize;
        while got < payload.len() {
            let want = (payload.len() - got).min(rbuf.len());
            let n = rd.read(&mut rbuf[..want]).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "vmess echo stream ended early",
                ));
            }
            let expect = &payload[got..got + n];
            let ok = if full_verify {
                &rbuf[..n] == expect
            } else {
                rbuf[0] == expect[0] && rbuf[n - 1] == expect[expect.len() - 1]
            };
            if !ok {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "vmess echo payload mismatch",
                ));
            }
            got += n;
        }
        Ok(())
    };
    let (w, r) = tokio::join!(write_fut, read_fut);
    w?;
    r
}

/// worker 在就绪（ready）之前失败：把失败原因经 ready 通道送给主任务、再把同一
/// 错误交还调用方。不送的话失败原因只躺在 JoinHandle 里，而主任务在等第 N 条 ready
/// 永远等不到——其余 worker 仍持 `ready_tx` 克隆停在 `wait_start`（屏障在 start 之前）
/// ⇒ 静默挂死。
async fn report_pre_ready_failure(ctx: &WorkerCtx, msg: String) -> String {
    let _ = ctx.ready_tx.send(Err(msg.clone())).await;
    msg
}

async fn run_tcp_worker(worker_id: usize, ctx: WorkerCtx) -> Result<WorkerOut, String> {
    let conn = match tokio::time::timeout(WORKER_OP_TIMEOUT, (ctx.dial)(&ctx.dest)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            let msg = format!("worker {worker_id} dial: {e}");
            return Err(report_pre_ready_failure(&ctx, msg).await);
        },
        Err(_) => {
            let msg = format!("worker {worker_id} dial timeout after {WORKER_OP_TIMEOUT:?}");
            return Err(report_pre_ready_failure(&ctx, msg).await);
        },
    };
    let (mut rd, mut wr) = tokio::io::split(conn);
    let payload = ctx.payload.as_slice();
    let mut rbuf = vec![0u8; READ_CHUNK.min(payload.len()).max(1)];
    let mut latencies = Vec::with_capacity(LATENCY_RING);

    // warm-up：覆盖响应头解码 + 首 chunk nonce，全量比对
    match tokio::time::timeout(
        WORKER_OP_TIMEOUT,
        tcp_echo_round(&mut rd, &mut wr, payload, &mut rbuf, true),
    )
    .await
    {
        Ok(Ok(())) => {},
        Ok(Err(e)) => {
            let msg = format!("worker {worker_id} warmup: {e}");
            return Err(report_pre_ready_failure(&ctx, msg).await);
        },
        Err(_) => {
            let msg = format!("worker {worker_id} warmup timeout after {WORKER_OP_TIMEOUT:?}");
            return Err(report_pre_ready_failure(&ctx, msg).await);
        },
    }

    ctx.ready_tx
        .send(Ok(()))
        .await
        .map_err(|_| format!("worker {worker_id} ready channel closed"))?;
    let mut start_rx = ctx.start_rx.clone();
    wait_start(&mut start_rx).await?;

    let mut bytes = 0u64;
    let mut rounds = 0u64;
    while !ctx.stop.load(Ordering::Relaxed) {
        let t0 = Instant::now();
        match tokio::time::timeout(
            WORKER_OP_TIMEOUT,
            tcp_echo_round(&mut rd, &mut wr, payload, &mut rbuf, false),
        )
        .await
        {
            Ok(Ok(())) => {},
            Ok(Err(e)) => return Err(format!("worker {worker_id} round {rounds}: {e}")),
            Err(_) => {
                return Err(format!(
                    "worker {worker_id} round {rounds}: timeout after {WORKER_OP_TIMEOUT:?}"
                ));
            },
        }
        let ns = t0.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        record_latency(&mut latencies, rounds, ns);
        bytes += payload.len() as u64;
        rounds += 1;
    }
    let _ = wr.shutdown().await;
    Ok(WorkerOut { latencies, bytes, rounds })
}

/// 测试同款 XUDP 数据帧（New 带 8B GlobalID / Keep 不带）；wire 布局见
/// `xray-xudp`。`VmessUdpConn` 上行剥帧、下行裹帧都按此格式。
fn xudp_frame(payload: &[u8], first: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_be_bytes()); // session id
    body.push(if first { 1 } else { 2 }); // status: New / Keep
    body.push(1); // opt = Data
    body.push(2); // network = UDP
    body.extend_from_slice(&53u16.to_be_bytes()); // port
    body.push(1); // atyp = IPv4
    body.extend_from_slice(&[8, 8, 8, 8]);
    if first {
        body.extend_from_slice(&[3u8; 8]); // GlobalID（仅 New）
    }
    let mut frame = Vec::new();
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

async fn udp_echo_round(
    conn: &mut Box<dyn Connection>,
    frame: &[u8],
    payload: &[u8],
    rbuf: &mut [u8],
    unframer: &mut XudpUnframer,
    full_verify: bool,
) -> Result<(), String> {
    conn.write_all(frame).await.map_err(|e| format!("udp write: {e}"))?;
    let mut got = false;
    let mut mismatch = false;
    while !got {
        let n = conn.read(rbuf).await.map_err(|e| format!("udp read: {e}"))?;
        if n == 0 {
            return Err("vmess udp echo EOF".into());
        }
        unframer
            .feed(&rbuf[..n], |_meta, pkt| {
                if pkt.len() != payload.len() {
                    mismatch = true;
                } else if full_verify {
                    if pkt != payload {
                        mismatch = true;
                    }
                } else if pkt[0] != payload[0] || pkt[pkt.len() - 1] != payload[payload.len() - 1] {
                    mismatch = true;
                }
                got = true;
            })
            .map_err(|e| format!("xudp response frame: {e}"))?;
    }
    if mismatch {
        return Err("vmess udp echo payload mismatch".into());
    }
    Ok(())
}

async fn run_udp_worker(worker_id: usize, ctx: WorkerCtx) -> Result<WorkerOut, String> {
    let mut conn = match tokio::time::timeout(WORKER_OP_TIMEOUT, (ctx.dial)(&ctx.dest)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            let msg = format!("worker {worker_id} dial: {e}");
            return Err(report_pre_ready_failure(&ctx, msg).await);
        },
        Err(_) => {
            let msg = format!("worker {worker_id} dial timeout after {WORKER_OP_TIMEOUT:?}");
            return Err(report_pre_ready_failure(&ctx, msg).await);
        },
    };
    let payload = ctx.payload.as_slice();
    let new_frame = xudp_frame(payload, true);
    let keep_frame = xudp_frame(payload, false);
    let mut rbuf = vec![0u8; READ_CHUNK];
    let mut unframer = XudpUnframer::new();
    let mut latencies = Vec::with_capacity(LATENCY_RING);

    match tokio::time::timeout(
        WORKER_OP_TIMEOUT,
        udp_echo_round(&mut conn, &new_frame, payload, &mut rbuf, &mut unframer, true),
    )
    .await
    {
        Ok(Ok(())) => {},
        Ok(Err(e)) => {
            let msg = format!("worker {worker_id} warmup: {e}");
            return Err(report_pre_ready_failure(&ctx, msg).await);
        },
        Err(_) => {
            let msg = format!("worker {worker_id} warmup timeout after {WORKER_OP_TIMEOUT:?}");
            return Err(report_pre_ready_failure(&ctx, msg).await);
        },
    }

    ctx.ready_tx
        .send(Ok(()))
        .await
        .map_err(|_| format!("worker {worker_id} ready channel closed"))?;
    let mut start_rx = ctx.start_rx.clone();
    wait_start(&mut start_rx).await?;

    let mut bytes = 0u64;
    let mut rounds = 0u64;
    while !ctx.stop.load(Ordering::Relaxed) {
        let t0 = Instant::now();
        match tokio::time::timeout(
            WORKER_OP_TIMEOUT,
            udp_echo_round(&mut conn, &keep_frame, payload, &mut rbuf, &mut unframer, false),
        )
        .await
        {
            Ok(Ok(())) => {},
            Ok(Err(e)) => return Err(format!("worker {worker_id} round {rounds}: {e}")),
            Err(_) => {
                return Err(format!(
                    "worker {worker_id} round {rounds}: timeout after {WORKER_OP_TIMEOUT:?}"
                ));
            },
        }
        let ns = t0.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        record_latency(&mut latencies, rounds, ns);
        bytes += payload.len() as u64;
        rounds += 1;
    }
    let _ = conn.shutdown().await;
    Ok(WorkerOut { latencies, bytes, rounds })
}

// ============================================================================
// 单轮测量
// ============================================================================

struct RunMetrics {
    elapsed_ms: f64,
    total_bytes: u64,
    total_rounds: u64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    max_us: f64,
    alloc_count: u64,
    alloc_bytes: u64,
    allocs_per_gib: f64,
    alloc_bytes_per_gib: f64,
    live_before_mb: f64,
    live_peak_mb: f64,
    live_after_mb: f64,
    rss_before_mb: f64,
    rss_peak_mb: f64,
    rss_after_mb: f64,
    scope_tasks_ready: usize,
    scope_tasks_peak: usize,
    scope_tasks_after: usize,
}

fn percentile_us(sorted: &[u64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 * p).ceil() as usize).saturating_sub(1).min(sorted.len() - 1);
    sorted[idx] as f64 / 1000.0
}

struct LoadEnv {
    dial: DialFn,
    dest: Destination,
    payload: Arc<Vec<u8>>,
    transport: Transport,
    live_conns: Arc<AtomicUsize>,
    ctx: Arc<PluginContext>,
}

async fn run_load(
    env: &LoadEnv,
    concurrency: usize,
    duration_ms: u64,
) -> Result<RunMetrics, String> {
    let (ready_tx, mut ready_rx) = mpsc::channel::<Result<(), String>>(concurrency);
    let (start_tx, start_rx) = watch::channel(false);
    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(concurrency);

    for worker_id in 0..concurrency {
        let ctx = WorkerCtx {
            dial: Arc::clone(&env.dial),
            dest: env.dest.clone(),
            payload: Arc::clone(&env.payload),
            start_rx: start_rx.clone(),
            stop: Arc::clone(&stop),
            ready_tx: ready_tx.clone(),
        };
        let transport = env.transport;
        handles.push(tokio::spawn(async move {
            match transport {
                Transport::Tcp => run_tcp_worker(worker_id, ctx).await,
                Transport::Udp => run_udp_worker(worker_id, ctx).await,
            }
        }));
    }
    drop(ready_tx);

    // 就绪屏障（有界）：任一 worker 就绪前失败会经 ready 通道送来 `Err`（立即解挂并
    // 保留根因，见 `report_pre_ready_failure`）；全员失联/panic 由超时兜底。修复前
    // 失败 worker 不发消息、其余 worker 持 sender 停在 `wait_start` ⇒ recv 永久阻塞。
    let mut setup_err: Option<String> = None;
    let barrier = tokio::time::timeout(WORKER_OP_TIMEOUT, async {
        for _ in 0..concurrency {
            match ready_rx.recv().await {
                Some(Ok(())) => {},
                Some(Err(e)) => {
                    setup_err.get_or_insert(e);
                    break;
                },
                None => {
                    setup_err.get_or_insert_with(|| "worker exited before ready".into());
                    break;
                },
            }
        }
    })
    .await;
    if barrier.is_err() {
        setup_err.get_or_insert_with(|| {
            format!(
                "setup timeout: not all {concurrency} workers reported ready within {WORKER_OP_TIMEOUT:?} (a worker may have panicked before ready)"
            )
        });
    }
    if let Some(e) = setup_err {
        // 有界失败：abort 全部 worker（不 await 卡住者的自然结束）→ 只剩 abort 收尾。
        stop.store(true, Ordering::Relaxed);
        let _ = start_tx.send(true);
        for h in &handles {
            h.abort();
        }
        for h in handles {
            let _ = h.await;
        }
        return Err(e);
    }

    let snap_before = alloc_snap();
    let scope = env.ctx.arm_scope();
    let scope_ready = scope.in_flight();
    // 新一轮的 live peak 从当前 live 起算。
    PEAK_LIVE_BYTES.store(snap_before.live, Ordering::Relaxed);
    let rss_before = rss_mb();

    let start = Instant::now();
    let _ = start_tx.send(true);
    let deadline = start + Duration::from_millis(duration_ms);
    let mut scope_peak = scope_ready;
    let mut rss_peak = rss_before;
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep((deadline - now).min(Duration::from_millis(25))).await;
        rss_peak = rss_peak.max(rss_mb());
        scope_peak = scope_peak.max(scope.in_flight());
    }
    stop.store(true, Ordering::Relaxed);

    let mut results = Vec::with_capacity(concurrency);
    let mut run_err: Option<String> = None;
    // 有界收割（挂死守卫）：echo round 内已有单 op 超时，这里兜底 join 整体不前进。
    let joined = tokio::time::timeout(WORKER_OP_TIMEOUT, async {
        for h in &mut handles {
            match h.await {
                Ok(Ok(out)) => results.push(out),
                Ok(Err(e)) => {
                    run_err.get_or_insert(e);
                },
                Err(e) => {
                    run_err.get_or_insert(format!("worker join error: {e}"));
                },
            }
        }
    })
    .await;
    if joined.is_err() {
        for h in &handles {
            h.abort();
        }
        for h in handles {
            let _ = h.await;
        }
        return Err(format!(
            "teardown timeout: workers did not finish within {WORKER_OP_TIMEOUT:?}"
        ));
    }
    let elapsed = start.elapsed();
    // 数据面 alloc 快照必须在合批/排序/清理等待之前取。
    let snap_data_after = alloc_snap();
    if let Some(e) = run_err {
        return Err(e);
    }

    let mut total_bytes = 0u64;
    let mut total_rounds = 0u64;
    let mut lat_all: Vec<u64> = Vec::new();
    for out in results {
        total_bytes += out.bytes;
        total_rounds += out.rounds;
        lat_all.extend(out.latencies);
    }
    lat_all.sort_unstable();
    let p50_us = percentile_us(&lat_all, 0.50);
    let p95_us = percentile_us(&lat_all, 0.95);
    let p99_us = percentile_us(&lat_all, 0.99);
    let max_us = lat_all.last().copied().map_or(0.0, |v| v as f64 / 1000.0);
    let live_peak_bytes = PEAK_LIVE_BYTES.load(Ordering::Relaxed).max(snap_before.live);

    // close 后回收：客户端连接已随 worker 返回 drop；再等 peer 连接任务与
    // 生产 ArmScope 在途任务归零，避免把对端残留算成「未回收」。
    let cleanup_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if env.live_conns.load(Ordering::Relaxed) == 0 && scope.in_flight() == 0 {
            break;
        }
        if Instant::now() >= cleanup_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    let live_after = alloc_snap().live;
    let rss_after = rss_mb();
    let scope_after = scope.in_flight();

    let alloc_count = snap_data_after.count - snap_before.count;
    let alloc_bytes = snap_data_after.bytes - snap_before.bytes;
    let gib = (total_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let per_gib = |v: u64| if gib > 0.0 { v as f64 / gib } else { 0.0 };

    Ok(RunMetrics {
        elapsed_ms: elapsed.as_secs_f64() * 1000.0,
        total_bytes,
        total_rounds,
        p50_us,
        p95_us,
        p99_us,
        max_us,
        alloc_count,
        alloc_bytes,
        allocs_per_gib: per_gib(alloc_count),
        alloc_bytes_per_gib: per_gib(alloc_bytes),
        live_before_mb: snap_before.live as f64 / 1024.0 / 1024.0,
        live_peak_mb: live_peak_bytes as f64 / 1024.0 / 1024.0,
        live_after_mb: live_after as f64 / 1024.0 / 1024.0,
        rss_before_mb: rss_before,
        rss_peak_mb: rss_peak,
        rss_after_mb: rss_after,
        scope_tasks_ready: scope_ready,
        scope_tasks_peak: scope_peak,
        scope_tasks_after: scope_after,
    })
}

// ============================================================================
// 组合执行 + CSV 汇总
// ============================================================================

const CSV_HEADER: &str = "status,transport,cipher,payload,concurrency,repeat,payload_mib,elapsed_ms,throughput_mib_s,rounds,p50_us,p95_us,p99_us,max_us,alloc_count,alloc_bytes,allocs_per_gib,alloc_bytes_per_gib,live_before_mb,live_peak_mb,live_after_mb,rss_before_mb,rss_peak_mb,rss_after_mb,scope_tasks_ready,scope_tasks_peak,scope_tasks_after,note";

struct CsvRow {
    line: String,
}

impl CsvRow {
    fn skipped(
        transport: Transport,
        cipher: Cipher,
        payload: usize,
        conc: usize,
        note: &str,
    ) -> Self {
        Self {
            line: format!(
                "skipped,{},{},{},{},0,,,,,,,,,,,,,,,,,,,,,,{note}",
                transport.name(),
                cipher.name(),
                payload,
                conc
            ),
        }
    }

    /// 有界失败行（比 `ok`/`skipped` 少写的列补空）：该 combo/repeat 不再让 bench
    /// 静默挂死，而是落一行 `failed` + 可读原因，主流程继续跑其余组合。
    fn failed(
        transport: Transport,
        cipher: Cipher,
        payload: usize,
        conc: usize,
        repeat: usize,
        reason: &str,
    ) -> Self {
        let note = reason.replace([',', '\n', '\r'], "; ");
        let cols = CSV_HEADER.matches(',').count() + 1;
        let mut fields = vec![
            "failed".to_owned(),
            transport.name().to_owned(),
            cipher.name().to_owned(),
            payload.to_string(),
            conc.to_string(),
            repeat.to_string(),
        ];
        fields.resize(cols - 1, String::new());
        fields.push(note);
        Self { line: fields.join(",") }
    }

    fn ok(
        transport: Transport,
        cipher: Cipher,
        payload: usize,
        conc: usize,
        repeat: usize,
        m: &RunMetrics,
    ) -> Self {
        let throughput = if m.elapsed_ms > 0.0 {
            (m.total_bytes as f64 / (1024.0 * 1024.0)) / (m.elapsed_ms / 1000.0)
        } else {
            0.0
        };
        Self {
            line: format!(
                "ok,{},{},{},{},{},{:.4},{:.2},{:.2},{},{:.1},{:.1},{:.1},{:.1},{},{},{:.1},{:.2},{:.3},{:.3},{:.3},{:.2},{:.2},{:.2},{},{},{},{}",
                transport.name(),
                cipher.name(),
                payload,
                conc,
                repeat,
                m.total_bytes as f64 / (1024.0 * 1024.0),
                m.elapsed_ms,
                throughput,
                m.total_rounds,
                m.p50_us,
                m.p95_us,
                m.p99_us,
                m.max_us,
                m.alloc_count,
                m.alloc_bytes,
                m.allocs_per_gib,
                m.alloc_bytes_per_gib,
                m.live_before_mb,
                m.live_peak_mb,
                m.live_after_mb,
                m.rss_before_mb,
                m.rss_peak_mb,
                m.rss_after_mb,
                m.scope_tasks_ready,
                m.scope_tasks_peak,
                m.scope_tasks_after,
                ""
            ),
        }
    }
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if v.is_empty() { 0.0 } else { v[v.len() / 2] }
}

fn summarize(
    transport: Transport,
    cipher: Cipher,
    payload: usize,
    conc: usize,
    metrics: &[RunMetrics],
    idle_live_mb: f64,
    idle_rss_mb: f64,
) {
    let mut thr: Vec<f64> = metrics
        .iter()
        .map(|m| {
            if m.elapsed_ms > 0.0 {
                (m.total_bytes as f64 / (1024.0 * 1024.0)) / (m.elapsed_ms / 1000.0)
            } else {
                0.0
            }
        })
        .collect();
    let min = thr.iter().copied().fold(f64::INFINITY, f64::min);
    let max = thr.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let med = median(&mut thr);
    let med_p50 = median(&mut metrics.iter().map(|m| m.p50_us).collect::<Vec<_>>());
    let med_p95 = median(&mut metrics.iter().map(|m| m.p95_us).collect::<Vec<_>>());
    let med_p99 = median(&mut metrics.iter().map(|m| m.p99_us).collect::<Vec<_>>());
    let med_allocs = median(&mut metrics.iter().map(|m| m.allocs_per_gib).collect::<Vec<_>>());
    let med_alloc_b =
        median(&mut metrics.iter().map(|m| m.alloc_bytes_per_gib).collect::<Vec<_>>());
    let peak_rss = metrics.iter().map(|m| m.rss_peak_mb).fold(f64::NAN, f64::max);
    let last = metrics.last().expect("at least one measured repeat");
    println!(
        "[{}/{}/{}B/c{}] thr={:.1} MiB/s (n={} min={:.1} max={:.1}) p50/p95/p99={:.1}/{:.1}/{:.1} us | allocs={:.0}/GiB alloc={:.1} MiB/GiB | rss idle={:.1} peak={:.1} after={:.1} MB | live idle={:.1} active={:.1} peak={:.1} after={:.1} MB | tasks ready/peak/after={}/{}/{} | rounds={}",
        cipher.name(),
        transport.name(),
        payload,
        conc,
        med,
        metrics.len(),
        min,
        max,
        med_p50,
        med_p95,
        med_p99,
        med_allocs,
        med_alloc_b / (1024.0 * 1024.0),
        idle_rss_mb,
        peak_rss,
        last.rss_after_mb,
        idle_live_mb,
        last.live_before_mb,
        last.live_peak_mb,
        last.live_after_mb,
        last.scope_tasks_ready,
        last.scope_tasks_peak,
        last.scope_tasks_after,
        last.total_rounds,
    );
}

async fn run_combo(
    opts: &Options,
    transport: Transport,
    cipher: Cipher,
    payload_len: usize,
    conc: usize,
    writer: &mut Option<BufWriter<File>>,
) -> Result<bool, String> {
    let mut push_row = |row: CsvRow| -> Result<(), String> {
        if let Some(w) = writer.as_mut() {
            writeln!(w, "{}", row.line).map_err(|e| format!("write csv: {e}"))?;
        }
        Ok(())
    };
    if transport == Transport::Udp && payload_len > UDP_SINGLE_CHUNK_CAP {
        let note = format!(
            "payload exceeds VmessUdpConn single_chunk_capacity {UDP_SINGLE_CHUNK_CAP}B (GH #541)"
        );
        println!("[skip {}/udp/{}B/c{}] {note}", cipher.name(), payload_len, conc);
        push_row(CsvRow::skipped(transport, cipher, payload_len, conc, &note))?;
        return Ok(false);
    }

    let listener =
        TcpListener::bind("127.0.0.1:0").await.map_err(|e| format!("bind peer listener: {e}"))?;
    let port = listener.local_addr().map_err(|e| format!("listener addr: {e}"))?.port();
    let uuid = UUID::parse(SAMPLE_UUID).expect("sample uuid");
    let validator = Arc::new(TimedUserValidator::new());
    validator
        .add(MemoryUser::new("bench@example.com", MemoryAccount::new(uuid)))
        .expect("add bench user");
    let history = Arc::new(SessionHistory::new());
    let live_conns = Arc::new(AtomicUsize::new(0));
    let server_handle = tokio::spawn(run_accept_loop(
        listener,
        Arc::clone(&validator),
        Arc::clone(&history),
        Arc::clone(&live_conns),
    ));

    let ctx = Arc::new(PluginContext::for_plugin("vmess"));
    let cfg = Arc::new(
        VmessOutboundConfig::new(
            UUID::parse(SAMPLE_UUID).expect("sample uuid"),
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(port),
        )
        .with_security(cipher.security()),
    );
    let dial = make_vmess_dial_fn(cfg, Arc::clone(&ctx));
    let dest = match transport {
        Transport::Tcp => {
            Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(80), Network::TCP)
        },
        Transport::Udp => Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53)),
    };
    let payload: Arc<Vec<u8>> =
        Arc::new((0..payload_len).map(|i| (i % 251) as u8).collect::<Vec<u8>>());

    // 组合级 idle 基线（server/ctx 已建立、尚无连接）。
    tokio::time::sleep(Duration::from_millis(5)).await;
    let idle_live_mb = alloc_snap().live as f64 / 1024.0 / 1024.0;
    let idle_rss_mb = rss_mb();

    let env = LoadEnv {
        dial,
        dest,
        payload,
        transport,
        live_conns: Arc::clone(&live_conns),
        ctx: Arc::clone(&ctx),
    };

    let mut failed_any = false;
    if opts.warmup_ms > 0
        && let Err(e) = run_load(&env, conc, opts.warmup_ms).await
    {
        let reason = format!("warmup {} {}B c{conc}: {e}", transport.name(), payload_len);
        println!("[failed/c{conc} {}/{}B] {reason}", cipher.name(), payload_len);
        push_row(CsvRow::failed(transport, cipher, payload_len, conc, 0, &reason))?;
        failed_any = true;
    }

    let mut measured = Vec::with_capacity(opts.repeats);
    if !failed_any {
        for repeat in 0..opts.repeats {
            match run_load(&env, conc, opts.duration_ms).await {
                Ok(m) => {
                    push_row(CsvRow::ok(transport, cipher, payload_len, conc, repeat, &m))?;
                    measured.push(m);
                },
                Err(e) => {
                    let reason = format!(
                        "run {} {}B c{conc} repeat {repeat}: {e}",
                        transport.name(),
                        payload_len
                    );
                    println!("[failed/c{conc} {}/{}B] {reason}", cipher.name(), payload_len);
                    push_row(CsvRow::failed(
                        transport,
                        cipher,
                        payload_len,
                        conc,
                        repeat,
                        &reason,
                    ))?;
                    failed_any = true;
                    break;
                },
            }
        }
    }
    if !measured.is_empty() {
        summarize(transport, cipher, payload_len, conc, &measured, idle_live_mb, idle_rss_mb);
    }

    server_handle.abort();
    let _ = server_handle.await;
    Ok(failed_any)
}

// ============================================================================
// main
// ============================================================================

fn main() {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("vmess_bench: {e}");
            std::process::exit(2);
        },
    };

    let mut writer = match &opts.out {
        Some(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && let Err(e) = std::fs::create_dir_all(parent)
            {
                eprintln!("vmess_bench: create {}: {e}", parent.display());
                std::process::exit(2);
            }
            let file = File::create(path).unwrap_or_else(|e| {
                eprintln!("vmess_bench: create {}: {e}", path.display());
                std::process::exit(2);
            });
            let mut w = BufWriter::new(file);
            writeln!(w, "{CSV_HEADER}").expect("write csv header");
            Some(w)
        },
        None => None,
    };

    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).max(2);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("build tokio runtime");

    println!(
        "vmess_bench: transports={:?} ciphers={:?} payloads={:?} concurrency={:?} duration_ms={} warmup_ms={} repeats={} workers={} quick={}",
        opts.transports.iter().map(|t| t.name()).collect::<Vec<_>>(),
        opts.ciphers.iter().map(|c| c.name()).collect::<Vec<_>>(),
        opts.payloads,
        opts.concurrency,
        opts.duration_ms,
        opts.warmup_ms,
        opts.repeats,
        workers,
        opts.quick,
    );

    let result = rt.block_on(async {
        let mut any_failed = false;
        for transport in &opts.transports {
            for cipher in &opts.ciphers {
                for &payload in &opts.payloads {
                    for &conc in &opts.concurrency {
                        any_failed |=
                            run_combo(&opts, *transport, *cipher, payload, conc, &mut writer)
                                .await?;
                    }
                }
            }
        }
        Ok::<bool, String>(any_failed)
    });

    if let Some(w) = writer.as_mut()
        && let Err(e) = w.flush()
    {
        eprintln!("vmess_bench: flush csv: {e}");
        std::process::exit(1);
    }
    match result {
        Ok(false) => {},
        Ok(true) => {
            eprintln!(
                "vmess_bench: FAILED: at least one combo failed (see [failed/...] lines / CSV rows)"
            );
            std::process::exit(1);
        },
        Err(e) => {
            eprintln!("vmess_bench: FAILED: {e}");
            std::process::exit(1);
        },
    }
}
