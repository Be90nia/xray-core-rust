//! 系统拨号器——所有客户端代理协议 Handler::Process 的基础依赖。
//!
//! 对应 Go `transport/internet/system_dialer.go` + `dialer.go::DialSystem`。
//!
//! ## 切片边界（P5-Sys 切片1 + 后续批次）
//!
//! 实现 TCP 拨号 + 基础 sockopt + 全局 effective dialer + Controllers 注册 +
//! transport_dialer_cache 注册表 + redirect/DialerProxy（bd enk，
//! [`set_dialer_proxy_hook`]）+ Happy Eyeballs 竞争拨号（bd 0ko，
//! [`crate::happy_eyeballs`]）+ LookupForIP/checkAddressPortStrategy/
//! dns.Client 注入（bd 5y8，[`lookup_for_ip`] /
//! [`check_address_port_strategy`]；GH #712 起 DNS 客户端随 Instance 作用域 /
//! [`DialContext`] 传递，不再写进程级全局槽）。仍留待办：
//!
//! - UDP 拨号（tokio UdpSocket + PacketConnWrapper）
//! - Go dialer.go:253-255 freedom-UDP 动态策略（GetDynamicStrategy，需会话上下文）

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use hickory_resolver::{
    Resolver,
    config::ResolverConfig,
    net::runtime::{
        RuntimeProvider, TokioHandle, TokioRuntimeProvider, TokioTime, iocompat::AsyncIoTokioAsStd,
    },
};
use parking_lot::{Mutex, RwLock};
use socket2::{SockRef, Socket as Socket2};
use tokio::{net::TcpStream, time::Instant};
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_features::dns::{DnsClient, IpOption};
use xray_frame::deadline::Budget;

use crate::{
    connection::Connection,
    sockopt::{
        AddressPortStrategy, DomainStrategy, HappyEyeballsConfig, SocketOptions,
        apply_outbound_socket_options,
    },
};

/// TCP 拨号超时（与 Go DefaultSystemDialer 一致：16 秒）。Go 语义是**整次拨号**
/// 的预算（`net.Dialer.Timeout` → ctx deadline，system_dialer.go:118），多地址时
/// 按 `partial_deadline` 分片，不是每地址各 16s。
pub const DEFAULT_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(16);

/// 双栈拨号里回退族的启动延迟（Go `net.Dialer.FallbackDelay` 默认值，net/dial.go:291-297）。
const FALLBACK_DELAY: std::time::Duration = std::time::Duration::from_millis(300);

/// 单地址分片 deadline 的下限（Go `saneMinimum`，net/dial.go:280）。
const PARTIAL_DIAL_MIN: std::time::Duration = std::time::Duration::from_secs(2);

/// 系统拨号器 trait。对应 Go `SystemDialer` interface。
///
/// 实现者负责平台特定的 TCP/UDP 连接建立。async dial 返回 boxed future，
/// 因为 trait object（`Box<dyn SystemDialer>`）需要 sized 返回类型。
pub trait SystemDialer: Send + Sync {
    /// 向 `destination` 拨号。返回包装后的 [`Connection`]。
    ///
    /// - `src`：可选本地源地址（绑定本地网卡）。
    /// - `destination`：目标地址（IP/Domain + Port + Network）。
    /// - `sockopt`：socket 选项（TCP_NODELAY / SO_KEEPALIVE 等）。
    fn dial<'a>(
        &'a self,
        src: Option<SocketAddr>,
        destination: &'a Destination,
        sockopt: &'a SocketOptions,
    ) -> crate::connection::BoxedConnFuture<'a>;

    /// 返回代理服务器 IP（Android 用例：连接前预解析 IP）。默认返回 `None`。
    fn dest_ip_address(&self) -> Option<IpAddr> {
        None
    }
}

/// 默认系统拨号器。对应 Go `DefaultSystemDialer`。
///
/// 切片1 仅实现 TCP 拨号（tokio + socket2 sockopt）。UDP 拨号留切片2。
#[derive(Debug, Default)]
pub struct DefaultSystemDialer;

impl DefaultSystemDialer {
    /// 构造默认拨号器。
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// 内部 TCP 拨号实现（不含 sockopt 应用），返回原始 `TcpStream`。
    ///
    /// `client_tfo`：Linux 上 connect 前设 `TCP_FASTOPEN_CONNECT`（AI7：transport
    /// 裸拨号路径 [`crate::sockopt::dial_client_tcp`] 复用本函数时置 true；
    /// dial_system 路径的 TFO 走 post-connect sockopt，保持 false 原语义）。
    pub(crate) async fn dial_tcp_raw(
        src: Option<SocketAddr>,
        dest: SocketAddr,
        timeout: std::time::Duration,
        bind_if_index: u32,
        client_tfo: bool,
    ) -> io::Result<TcpStream> {
        // tokio::net::TcpStream::connect 不支持源地址绑定与超时。
        // 用 socket2 构造 socket，绑定本地地址，再 tokio 化。
        let domain = match dest {
            SocketAddr::V4(_) => socket2::Domain::IPV4,
            SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let socket = Socket2::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        // 绑定本地地址（可选）。
        if let Some(local) = src {
            socket.bind(&local.into())?;
        }
        // Go system_dialer.go Control 回调：controllers 先于 sockopt 应用，失败即
        // 拨号失败；sockopt 的接口绑定在后（后写覆盖 = 配置优先，Go 同序）。
        run_dialer_controllers(&socket, &dest)?;
        // Go system_dialer.go:144-148：sockopt 的接口绑定在 controllers 之后应用
        // （后写覆盖 = 配置优先，Go 同序）。IP_UNICAST_IF/SO_BINDTODEVICE 仅对
        // connect 前的 socket 生效，post-connect 设置无法改变出站接口。
        if bind_if_index > 0 {
            crate::sockopt::bind_socket_to_interface(&socket, bind_if_index, dest.is_ipv4())?;
        }
        if client_tfo {
            crate::sockopt::apply_client_tfo_linux(&socket);
        }
        // 设置非阻塞（tokio 要求）。
        socket.set_nonblocking(true)?;
        // Windows：环回目标「端口无人监听」时系统要等一次 SYN 重传才报拒绝（实测
        // 2.03s，见 win_loopback_fast_fail 注释）。Go net.Dial 也只对环回打这个选项。
        #[cfg(windows)]
        if dest.ip().is_loopback() {
            win_loopback_fast_fail::apply(&socket);
        }
        // 发起连接（非阻塞 connect 返回 EINPROGRESS 是正常的）。
        match socket.connect(&dest.into()) {
            Ok(()) => {},
            Err(ref e) if e.raw_os_error() == Some(libc_error_inprogress()) => {
                // EINPROGRESS：非阻塞 connect 正在进行中，由 tokio 等待可写。
            },
            Err(e) => return Err(e),
        }
        // 转 tokio TcpStream。
        // 转 tokio TcpStream。
        let std_stream: std::net::TcpStream = socket.into();
        std_stream.set_nonblocking(true)?;
        let tokio_stream = TcpStream::from_std(std_stream)?;
        // 等待连接完成（带超时）。writable 触发 ≠ 连接成功——连接被拒/失败
        // 同样触发 writable，必须查 SO_ERROR（Go net.Dialer 内建行为）。
        Budget::tokio()
            .deadline(timeout)
            .timeout(tokio_stream.writable())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dial timeout"))??;
        if let Some(e) = SockRef::from(&tokio_stream).take_error()? {
            return Err(e);
        }
        Ok(tokio_stream)
    }
}

impl DefaultSystemDialer {
    async fn dial_inner(
        &self,
        src: Option<SocketAddr>,
        destination: &Destination,
        sockopt: &SocketOptions,
    ) -> io::Result<Box<dyn Connection>> {
        // 整次拨号预算在解析**之前**起算（Go `net.Dialer.Timeout` 含名字解析）：
        // 解析吃掉的墙钟直接压缩后续拨号窗口，解析卡住时报拨号超时而非无限期挂住。
        let deadline = dial_deadline();
        // 域名解析：Domain → IP（resolveOnOwn 激活时走 Xray 自身解析器）。
        let addrs = match destination_to_socket_addr(destination) {
            // IP 字面量不解析：预算只作用于拨号，路径与改动前一致。
            Ok(addr) => vec![addr],
            Err(_) => {
                let port = destination.port().value();
                let host = match destination.address() {
                    xray_common::net::address::Address::Domain(d) => d.as_str(),
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("unsupported address type for dial: {other:?}"),
                        ));
                    },
                };
                let socket_addrs =
                    resolve_within(resolve_system_host(host, port), deadline).await?;
                if socket_addrs.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("DNS resolve failed: {host}"),
                    ));
                }
                socket_addrs
            },
        };
        dial_first_reachable_within(src, &addrs, sockopt, deadline).await
    }
}

impl SystemDialer for DefaultSystemDialer {
    fn dial<'a>(
        &'a self,
        src: Option<SocketAddr>,
        destination: &'a Destination,
        sockopt: &'a SocketOptions,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn Connection>>> + Send + 'a>> {
        Box::pin(with_resolve_on_own_policy(self.dial_inner(src, destination, sockopt)))
    }
}

/// 系统解析器入口：resolveOnOwn 激活时改走 Xray 自己的 DNS 解析器（物理接口
/// controller + TUN-only skip），否则保持 tokio `lookup_host`（Go 默认 resolver）。
async fn resolve_system_host(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if resolve_on_own_active() {
        let ips = resolve_system_own(host).await?;
        return Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect());
    }
    tokio::net::lookup_host((host, port)).await.map(|addrs| addrs.collect())
}

/// 拨号预算截止点：`DEFAULT_DIAL_TIMEOUT` 从现在起算。拨号入口在**解析之前**取
/// 它并传给 [`resolve_within`]，解析耗时因此计入总预算（Go `net.Dialer.Timeout`
/// 含名字解析，r7v5f）。
#[allow(
    clippy::disallowed_methods,
    reason = "整次拨号预算锚点必须是 tokio::time::Instant（下游 dial_serial/dial_parallel 的 timeout 面与 tokio 虚拟钟对齐）；本 crate 无 ctx.clock() 注入面，compat::clock 只出 std Instant 面 → 待 Dialer 接 Clock 端口后迁"
)]
fn dial_deadline() -> Instant {
    Instant::now() + DEFAULT_DIAL_TIMEOUT
}

/// 在 `deadline` 内完成系统解析。Go `net.Dialer.Timeout` 的预算**含名字解析**
/// （r7v5f），解析卡住时不得无限期挂住。
///
/// `resolve` 是解析 future 的接缝：生产传 `tokio::net::lookup_host`，测试传
/// `pending()` 注入悬挂解析。超时错误与拨号超时同型（`TimedOut` + `"dial
/// timeout"`），不新造错误族。
async fn resolve_within<F, T>(resolve: F, deadline: Instant) -> io::Result<Vec<SocketAddr>>
where
    F: Future<Output = io::Result<T>>,
    T: IntoIterator<Item = SocketAddr>,
{
    tokio::time::timeout_at(deadline, resolve)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dial timeout"))?
        .map(|addrs| addrs.into_iter().collect())
}

/// 多地址拨号入口。语义对齐 Go `net.Dialer.DialContext`（net/dial.go:659-694
/// `dialSerial` + :585-655 `dialParallel`）：
///
/// - **整次拨号共享** [`DEFAULT_DIAL_TIMEOUT`] 预算（Go `dialer.Timeout` 是 ctx
///   deadline，不是每地址各一份）——多地址不再出现 `N × 16s`。
/// - 同族地址顺序尝试，每地址分片 deadline = 剩余/剩余数（[`partial_deadline`]）。
/// - 双栈时两族并发，回退族 [`FALLBACK_DELAY`] 后启动；主族先失败则回退族立即 启动（Go
///   `fallbackTimer.Reset(0)`）——某族地址静默丢包不再拖死整次拨号。
/// - 全部失败时错误含每个尝试过的地址（[`all_addresses_failed`]）。
///
/// 本入口的预算**不含**名字解析（调用方传入的地址已解析）；域名拨号请走
/// [`dial_first_reachable_within`] 并把解析前的截止点传进来。
pub(crate) async fn dial_first_reachable(
    src: Option<SocketAddr>,
    addrs: &[SocketAddr],
    sockopt: &SocketOptions,
) -> io::Result<Box<dyn Connection>> {
    dial_first_reachable_within(src, addrs, sockopt, dial_deadline()).await
}

/// 同 [`dial_first_reachable`]，截止点由调用方给定：解析已烧掉的墙钟直接压缩
/// 后续拨号窗口（总预算含解析 = Go `net.Dialer.Timeout` 语义）。
async fn dial_first_reachable_within(
    src: Option<SocketAddr>,
    addrs: &[SocketAddr],
    sockopt: &SocketOptions,
    deadline: Instant,
) -> io::Result<Box<dyn Connection>> {
    let (addr, stream) = dial_addr_list(addrs, deadline, |addr, budget| {
        DefaultSystemDialer::dial_tcp_raw(src, addr, budget, sockopt.bind_if_index, false)
    })
    .await?;
    // 应用 sockopt（TCP_NODELAY + SO_KEEPALIVE）。配置错误不换地址重试。
    let std_stream = stream.into_std()?;
    let socket = Socket2::from(std_stream);
    apply_outbound_socket_options(&socket, sockopt, Some(addr))?;
    let tokio_stream = TcpStream::from_std(socket.into())?;
    Ok(Box::new(crate::connection::TcpConnection::new(tokio_stream)) as Box<dyn Connection>)
}

/// 地址列表拨号：按族分组后走 [`dial_serial`] 或 [`dial_parallel`]。
///
/// `attempt` 是单地址拨号接缝（生产传 [`DefaultSystemDialer::dial_tcp_raw`]，
/// 测试传可控假拨号以钉住超时分布）。成功返回 `(胜出地址, 连接)`。
async fn dial_addr_list<F, Fut>(
    addrs: &[SocketAddr],
    deadline: Instant,
    attempt: F,
) -> io::Result<(SocketAddr, TcpStream)>
where
    F: Fn(SocketAddr, std::time::Duration) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>>,
{
    let Some(&first) = addrs.first() else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no address to dial"));
    };
    // Go `addrList.forResolve`：首地址所属族为主族，另一族为回退族。
    let (primaries, fallbacks): (Vec<SocketAddr>, Vec<SocketAddr>) =
        addrs.iter().copied().partition(|a| a.is_ipv4() == first.is_ipv4());
    if fallbacks.is_empty() {
        return dial_serial(&attempt, &primaries, deadline).await;
    }
    dial_parallel(&attempt, &primaries, &fallbacks, deadline).await
}

/// 单族地址顺序拨号（Go `dialSerial`，net/dial.go:659-694）。
#[allow(
    clippy::disallowed_methods,
    reason = "分片 deadline 与剩余预算取时必须是 tokio::time::Instant（与 dial_first_reachable 传入的 deadline 同面）；本 crate 无 ctx.clock() 注入面，compat::clock 只出 std Instant 面 → 待 Dialer 接 Clock 端口后迁"
)]
async fn dial_serial<F, Fut>(
    attempt: &F,
    addrs: &[SocketAddr],
    deadline: Instant,
) -> io::Result<(SocketAddr, TcpStream)>
where
    F: Fn(SocketAddr, std::time::Duration) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>>,
{
    let mut tried: Vec<(SocketAddr, io::Error)> = Vec::with_capacity(addrs.len());
    for (i, &addr) in addrs.iter().enumerate() {
        let Ok(partial) = partial_deadline(Instant::now(), deadline, addrs.len() - i) else {
            // 预算耗尽：余下地址不再尝试（Go dialSerial 同：errTimeout 即 break），
            // 但要留痕——否则"试过哪些"在日志里不可见。
            crate::LOG.debug(format!(
                "tried={} skipped={} dial budget exhausted, remaining addresses untried",
                i,
                addrs.len() - i
            ));
            break;
        };
        let budget = partial.saturating_duration_since(Instant::now());
        // 外层 timeout：接缝实现自己不守时也保证单地址吃不满整个预算。
        match tokio::time::timeout(budget, attempt(addr, budget)).await {
            Ok(Ok(stream)) => return Ok((addr, stream)),
            Ok(Err(e)) => {
                crate::LOG.debug(format!("addr={addr} error={e} dial attempt failed"));
                tried.push((addr, e));
            },
            Err(_) => tried.push((addr, io::Error::new(io::ErrorKind::TimedOut, "dial timeout"))),
        }
    }
    Err(all_addresses_failed(&tried))
}

/// 双族并发拨号（Go `dialParallel`，net/dial.go:585-655）：首个成功的胜出，
/// 另一族随 future drop 取消（Go `primaryCancel`/`fallbackCancel`）。
async fn dial_parallel<F, Fut>(
    attempt: &F,
    primaries: &[SocketAddr],
    fallbacks: &[SocketAddr],
    deadline: Instant,
) -> io::Result<(SocketAddr, TcpStream)>
where
    F: Fn(SocketAddr, std::time::Duration) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>>,
{
    let primary = dial_serial(attempt, primaries, deadline);
    let fallback = dial_serial(attempt, fallbacks, deadline);
    tokio::pin!(primary, fallback);
    let delay = tokio::time::sleep(FALLBACK_DELAY);
    tokio::pin!(delay);

    let mut primary_err: Option<io::Error> = None;
    let mut fallback_err: Option<io::Error> = None;
    let mut primary_done = false;
    let mut fallback_started = false;
    let mut fallback_done = false;
    loop {
        tokio::select! {
            r = &mut primary, if !primary_done => {
                primary_done = true;
                match r {
                    Ok(conn) => return Ok(conn),
                    // Go net/dial.go:643-648：主族在回退计时器触发前失败 →
                    // 回退族立即启动（对齐 `fallbackTimer.Reset(0)`）。
                    Err(e) => {
                        primary_err = Some(e);
                        fallback_started = true;
                    },
                }
            },
            () = &mut delay, if !fallback_started => fallback_started = true,
            r = &mut fallback, if fallback_started && !fallback_done => {
                fallback_done = true;
                match r {
                    Ok(conn) => return Ok(conn),
                    Err(e) => fallback_err = Some(e),
                }
            },
        }
        if primary_done && fallback_done {
            return Err(match (primary_err.take(), fallback_err.take()) {
                // Go 返回主族错误（dial.go:651）；回退族细节追加保留可观测性。
                (Some(p), Some(f)) => {
                    io::Error::new(p.kind(), format!("{p}; fallback family: {f}"))
                },
                (Some(p), None) => p,
                (None, Some(f)) => f,
                (None, None) => io::Error::other("both address families failed without error"),
            });
        }
    }
}

/// 单地址分片 deadline（Go `partialDeadline`，net/dial.go:269-288）：剩余预算按
/// 剩余地址数均分，不足 [`PARTIAL_DIAL_MIN`] 时取 2s（剩余本身更少则用剩余）。
fn partial_deadline(
    now: Instant,
    deadline: Instant,
    addrs_remaining: usize,
) -> io::Result<Instant> {
    let remaining = deadline.saturating_duration_since(now);
    if remaining.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "dial timeout"));
    }
    let share = remaining / u32::try_from(addrs_remaining).unwrap_or(u32::MAX);
    let share = if share < PARTIAL_DIAL_MIN { remaining.min(PARTIAL_DIAL_MIN) } else { share };
    Ok((now + share).min(deadline))
}

/// 全部地址失败：留首个错误的 kind（Go 用 firstErr，错误类别最相关），消息里列出
/// **每个尝试过的地址**与其错误。
fn all_addresses_failed(tried: &[(SocketAddr, io::Error)]) -> io::Error {
    let Some((_, first)) = tried.first() else {
        return io::Error::new(io::ErrorKind::TimedOut, "dial timeout");
    };
    let detail: Vec<String> = tried.iter().map(|(addr, e)| format!("{addr}: {e}")).collect();
    io::Error::new(
        first.kind(),
        format!("all {} address(es) failed: {}", tried.len(), detail.join("; ")),
    )
}

/// 全局 effective system dialer。对应 Go `effectiveSystemDialer`。
///
/// 用 [`OnceLock`] 延迟初始化（首次访问时构造 [`DefaultSystemDialer`]），
/// [`RwLock`] 允许运行时通过 [`use_alternative_system_dialer`] 替换。
static EFFECTIVE_SYSTEM_DIALER: OnceLock<RwLock<Arc<dyn SystemDialer>>> = OnceLock::new();

fn effective() -> &'static RwLock<Arc<dyn SystemDialer>> {
    EFFECTIVE_SYSTEM_DIALER.get_or_init(|| RwLock::new(Arc::new(DefaultSystemDialer::new())))
}

/// 替换全局系统拨号器。对应 Go `UseAlternativeSystemDialer`。
///
/// `None` 时重置为 [`DefaultSystemDialer`]。
pub fn use_alternative_system_dialer(dialer: Option<Box<dyn SystemDialer>>) {
    let new_dialer: Arc<dyn SystemDialer> = match dialer {
        Some(b) => Arc::from(b),
        None => Arc::new(DefaultSystemDialer::new()),
    };
    *effective().write() = new_dialer;
}

/// DialerController：在 fd 创建后、连接前调用的回调。对应 Go `Controllers`
/// （`func(network, address string, c syscall.RawConn) error`）。
///
/// 用于设置 SO_MARK / SO_BINDTODEVICE / TCP_FASTOPEN 等平台特定选项。
/// 回调接收 [`Socket2`] 引用 + 拨号目标地址（Go 的 `address` 参数；TUN 出站
/// 绑定 controller 据此跳过 loopback——Go proxy/tun/handler.go:145-147）。
pub type DialerController = Arc<dyn Fn(&Socket2, &SocketAddr) -> io::Result<()> + Send + Sync>;

/// 全局 DialerController 列表。对应 Go `Controllers` + `ControllersLock`。
static CONTROLLERS: OnceLock<Mutex<Vec<DialerController>>> = OnceLock::new();

fn controllers() -> &'static Mutex<Vec<DialerController>> {
    CONTROLLERS.get_or_init(|| Mutex::new(Vec::new()))
}

/// 注册 DialerController。对应 Go `RegisterDialerController`。
///
/// 每个 controller 在 TCP/UDP socket 创建后、连接前被调用，可修改 fd 设置。
/// controller 用 `Arc` 共享，调用方可在注册后继续持有引用。
pub fn register_dialer_controller(controller: DialerController) -> io::Result<()> {
    controllers().lock().push(controller);
    Ok(())
}

/// 获取所有已注册 controller 的快照（用于拨号时迭代调用）。
#[must_use]
pub fn registered_controllers() -> Vec<DialerController> {
    controllers().lock().clone()
}

/// 对刚创建、未 connect 的 socket 执行全部已注册 controller。
///
/// 对应 Go `DefaultSystemDialer.Dial` TCP/UDP 两个 Control 回调内的 controllers
/// 循环（main 分支 system_dialer.go TCP `dialer.Control` / UDP `lc.Control`）：
/// 任一错误即拨号失败。常态空列表零开销（一次锁判空，无堆分配）；仅 TUN 等
/// 注册方存在时才克隆快照。Go 语义锚点：controllers 全部执行完才轮到
/// `applyOutboundSocketOptions`（含 `SocketConfig.Interface` 绑定）——后写覆盖，
/// 用户显式 interface 配置优先，controller 无需自行检测。
pub(crate) fn run_dialer_controllers(socket: &Socket2, dest: &SocketAddr) -> io::Result<()> {
    if !controllers().lock().is_empty() {
        for ctl in registered_controllers() {
            ctl(socket, dest)?;
        }
    }
    Ok(())
}

/// 出站拨号的入站会话信息（Go `session.InboundFromContext(ctx)` 的最小投影）。
///
/// 供 Darwin TUN 出站 UDP 源口避让（Go d0a99089 `avoidDarwinTunUDPPort`）消费：
/// `name` / `source_network` / `source_port` 对应 Go `Inbound.Name` /
/// `Inbound.Source.Network` / `Inbound.Source.Port`。未提供 = 不避让。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialInbound {
    /// Go `session.Inbound.Name`（仅 `"tun"` 触发避让）。
    pub name: String,
    /// Go `session.Inbound.Source.Network`（仅 UDP 触发避让）。
    pub source_network: Network,
    /// Go `session.Inbound.Source.Port`（0 = 未提供/不触发）。
    pub source_port: u16,
}

tokio::task_local! {
    /// 当前 dispatch 的入站会话信息（Go `session.InboundFromContext(ctx)` 的最小投影）。
    ///
    /// 设置点 = `xray-app-dispatcher` 的 `dispatch_link`（从 `AccessContext` 取
    /// `inbound_name` / `from` 端口 + dispatch 网络）；消费点 = [`dial_udp_packet_conn`]
    /// 的 macOS 分支（Go d0a99089）。作用域外/未设置 = `None`（不避让）。
    /// 非 macOS 生产构建不读写（编译零开销），测试构建保留以验证传导。
    pub static DIAL_INBOUND: Option<DialInbound>;
}

/// Darwin 出站 UDP 源口避让：Go d0a99089 `avoidDarwinTunUDPPort`。
///
/// 若入站为 `tun`（且源网络 UDP、源端口非 0）、刚绑定的 wildcard socket 恰好落在
/// 该源口，则在**旧 socket 仍打开**时调 `rebind` 重绑一次（内核被迫另选端口），
/// 随后无条件关闭旧 socket；`rebind` 错误原样透传。不命中返回原 socket（零动作）。
#[cfg(any(target_os = "macos", test))]
fn avoid_darwin_tun_udp_port<F>(
    inbound: Option<&DialInbound>,
    packet_conn: tokio::net::UdpSocket,
    rebind: F,
) -> io::Result<tokio::net::UdpSocket>
where
    F: FnOnce() -> io::Result<tokio::net::UdpSocket>,
{
    let Some(inbound) = inbound else { return Ok(packet_conn) };
    if inbound.name != "tun" || inbound.source_network != Network::UDP || inbound.source_port == 0 {
        return Ok(packet_conn);
    }
    let addr = packet_conn.local_addr()?;
    if !addr.ip().is_unspecified() || addr.port() != inbound.source_port {
        return Ok(packet_conn);
    }
    let next = rebind();
    // Go 语义：先 rebind（旧 socket 仍占端口迫使内核换端口），无论成败关旧 socket。
    drop(packet_conn);
    next
}

/// 读取当前 dispatch 作用域下发的入站会话信息（未设置/作用域外 = None）。
#[cfg(any(target_os = "macos", test))]
fn current_dial_inbound() -> Option<DialInbound> {
    DIAL_INBOUND.try_with(Clone::clone).ok().flatten()
}

/// 创建并绑定一个未 connect 的 UDP 出站 socket（bind → controllers → 非阻塞）。
fn bind_udp_packet_conn(
    bind_addr: SocketAddr,
    dest: SocketAddr,
) -> io::Result<tokio::net::UdpSocket> {
    let socket = Socket2::new(
        socket2::Domain::for_address(bind_addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.bind(&socket2::SockAddr::from(bind_addr))?;
    run_dialer_controllers(&socket, &dest)?;
    socket.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = socket.into();
    // Windows：Go DialSystem UDP 分支同样过 netFD.init（关 ICMP-unreachable 上报，
    // bd d597w）；fail-open 同 [`crate::udp::bind_udp_no_connreset`]。
    crate::udp::disable_icmp_unreachable_report(&std_sock);
    tokio::net::UdpSocket::from_std(std_sock)
}

/// UDP 出站 PacketConn：bind `bind_addr` → controllers → 返回**未 connect** 的
/// socket。对应 Go `DefaultSystemDialer.Dial` 的 UDP 分支（system_dialer.go:52-102）：
/// `lc.ListenPacket` 阶段 controllers 收 `destAddr` 而非本地地址（Go 源注释：
/// ListenPacket supplies a local address; dialer controllers need the destination）；
/// 返回 PacketConn 不 connect——per-packet 目标由调用方 `send_to`（Go
/// `PacketConnWrapper` 同）。controller 错误即失败（Go :74-77 同语义）。
///
/// Darwin 追加 `avoidDarwinTunUDPPort` 等价步骤（Go d0a99089）：TUN 入站流源口与
/// 刚绑定的 wildcard 源口相同时保持旧 socket 重绑一次（见 [`DialInbound`] /
/// [`DIAL_INBOUND`]）；其余平台不编译该分支。
///
/// freedom UDP relay 与 [`crate::udp::relay::UdpRelay`] 复用本函数（Go 中两者
/// 均经 `DialSystem` UDP 分支），保证 TUN 出站绑定等注册方对 UDP 同样生效。
///
/// # Errors
/// socket 创建 / bind / controller 失败（含 Darwin 重绑失败）时返回 `io::Error`。
pub async fn dial_udp_packet_conn(
    bind_addr: SocketAddr,
    dest: SocketAddr,
) -> io::Result<tokio::net::UdpSocket> {
    let first = bind_udp_packet_conn(bind_addr, dest)?;
    #[cfg(any(target_os = "macos", test))]
    {
        let inbound = current_dial_inbound();
        avoid_darwin_tun_udp_port(inbound.as_ref(), first, || bind_udp_packet_conn(bind_addr, dest))
    }
    #[cfg(not(any(target_os = "macos", test)))]
    {
        Ok(first)
    }
}

/// LocalNameServer（系统 DNS 客户端）TCP 拨号（GH #90）：对应 Go
/// `features/dns/localdns` 的自定义 `net.Resolver.Dial`——套用全局
/// `DialerController`（等价 Go `internet.Controllers`）并拒绝 skip 集合中的
/// DNS 服务器（Go `internet.IsSkippedDNSServer`）。
///
/// 返回 tokio `TcpStream`（hickory `RuntimeProvider` 需要）。源地址族与目标族
/// 不一致时归一为同族 unspecified（Go 按服务器地址族选 tcp4/tcp6）。
pub async fn dial_tcp_dns_server(
    server_addr: SocketAddr,
    bind_addr: Option<SocketAddr>,
    timeout: std::time::Duration,
) -> io::Result<TcpStream> {
    if crate::dns_skip::is_skipped_dns_server(server_addr) {
        return Err(io::Error::other(format!("skipped DNS server {server_addr}")));
    }
    dial_tcp_controlled(server_addr, bind_addr, timeout).await
}

/// 套用 DialerController（物理接口/出口绑定）的 TCP 拨号；skip 判定由调用方按
/// 自身 DNS 边界（如 `is_skipped_dns_query`）决定。
pub async fn dial_tcp_controlled(
    server_addr: SocketAddr,
    bind_addr: Option<SocketAddr>,
    timeout: std::time::Duration,
) -> io::Result<TcpStream> {
    let src = bind_addr.map(|b| match_family_bind(b, server_addr));
    DefaultSystemDialer::dial_tcp_raw(src, server_addr, timeout, 0, false).await
}

/// 源地址与目标族不一致时换成目标族的 unspecified 同端口地址。
fn match_family_bind(bind: SocketAddr, target: SocketAddr) -> SocketAddr {
    if bind.is_ipv4() == target.is_ipv4() {
        return bind;
    }
    if target.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], bind.port()))
    } else {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, bind.port()))
    }
}
/// resolveOnOwn（Go `proxy/tun/tun_windows.go::resolveOnOwn`）：TUN 启用 WFP
/// system-DNS 防泄漏且绑定物理出口时，Xray 自身的系统解析（localhost nameserver、
/// 域名 nameserver bootstrap、system dialer 域名解析）必须走 Xray 自己的 socket，
/// 经 DialerController 绑物理接口并拒绝 TUN-only DNS。租约带 owner+generation：
/// stale revoke 不得清掉新租约；当前生效策略 = 最近一个活动租约。
#[derive(Debug, Clone)]
struct ResolveOnOwnEntry {
    owner: String,
    generation: u64,
    policy: OutboundInterfacePolicy,
}

/// 一次 resolveOnOwn 激活的归属租约。
#[derive(Debug, Clone)]
pub struct ResolveOnOwnLease {
    owner: String,
    generation: u64,
}

static RESOLVE_ON_OWN: RwLock<Vec<ResolveOnOwnEntry>> = RwLock::new(Vec::new());
static RESOLVE_ON_OWN_NEXT_GEN: AtomicU64 = AtomicU64::new(1);

/// 激活 resolveOnOwn（同一 owner 新代替换旧代）；返回 owner 化租约。
#[must_use]
pub fn enable_resolve_on_own(
    owner: impl Into<String>,
    policy: OutboundInterfacePolicy,
) -> ResolveOnOwnLease {
    let owner = owner.into();
    let generation = RESOLVE_ON_OWN_NEXT_GEN.fetch_add(1, Ordering::Relaxed);
    let mut entries = RESOLVE_ON_OWN.write();
    entries.retain(|entry| entry.owner != owner);
    entries.push(ResolveOnOwnEntry { owner: owner.clone(), generation, policy });
    ResolveOnOwnLease { owner, generation }
}

impl ResolveOnOwnLease {
    /// 本租约的世代号（日志/诊断）。
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 只撤销本owner 世代；stale 租约 no-op 返回 false。
    pub fn revoke(&self) -> bool {
        let mut entries = RESOLVE_ON_OWN.write();
        let before = entries.len();
        entries.retain(|e| !(e.owner == self.owner && e.generation == self.generation));
        entries.len() != before
    }
}

/// 当前生效的 resolveOnOwn 策略（最近激活的租约）；无租约 = 未启用。
#[must_use]
pub fn current_resolve_on_own_policy() -> Option<OutboundInterfacePolicy> {
    RESOLVE_ON_OWN.read().last().map(|entry| entry.policy.clone())
}

/// resolveOnOwn 是否激活。
#[must_use]
pub fn resolve_on_own_active() -> bool {
    !RESOLVE_ON_OWN.read().is_empty()
}

/// 在当前任务没有显式 TUN 出站绑定作用域时，套用 resolveOnOwn 的实例策略
/// （作用域内 Some/None 权威：已有作用域不覆盖）。
pub async fn with_resolve_on_own_policy<F: Future>(fut: F) -> F::Output {
    if TUN_OUTBOUND_IFACE.try_with(|_| ()).is_ok() {
        return fut.await;
    }
    match current_resolve_on_own_policy() {
        Some(policy) => TUN_OUTBOUND_IFACE.scope(Some(policy), fut).await,
        None => fut.await,
    }
}

/// Xray 自己的系统 DNS resolver provider：读写系统 DNS 配置，但 TCP/UDP socket
/// 走 [`dial_tcp_dns_server`]/[`dial_udp_packet_conn`]（controllers 绑物理接口），
/// 且拒绝 TUN-only skip 集合中的服务器。对应 Go resolveOnOwn 的自定义 Dial。
#[derive(Clone, Default)]
pub struct OwnDnsRuntimeProvider {
    inner: TokioRuntimeProvider,
}

impl RuntimeProvider for OwnDnsRuntimeProvider {
    type Handle = TokioHandle;
    type Tcp = AsyncIoTokioAsStd<tokio::net::TcpStream>;
    type Timer = TokioTime;
    type Udp = tokio::net::UdpSocket;

    fn create_handle(&self) -> Self::Handle {
        self.inner.create_handle()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        wait_for: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Tcp, io::Error>>>> {
        Box::pin(async move {
            let stream = with_resolve_on_own_policy(dial_tcp_dns_server(
                server_addr,
                bind_addr,
                wait_for.unwrap_or(Duration::from_secs(5)),
            ))
            .await?;
            Ok(AsyncIoTokioAsStd(stream))
        })
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Udp, io::Error>>>> {
        Box::pin(async move {
            if crate::dns_skip::is_skipped_dns_server(server_addr) {
                return Err(io::Error::other(format!("skipped DNS server {server_addr}")));
            }
            let local = match_family_bind(local_addr, server_addr);
            with_resolve_on_own_policy(dial_udp_packet_conn(local, server_addr)).await
        })
    }
}

/// 用系统 DNS 配置 + [`OwnDnsRuntimeProvider`] 解析主机（resolveOnOwn 路径）。
///
/// # Errors
/// 系统配置读取/构建失败或查询失败。
pub async fn resolve_system_own(host: &str) -> io::Result<Vec<IpAddr>> {
    resolve_system_own_with(host, None).await
}

async fn resolve_system_own_with(
    host: &str,
    config: Option<ResolverConfig>,
) -> io::Result<Vec<IpAddr>> {
    let provider = OwnDnsRuntimeProvider::default();
    let builder = match config {
        Some(config) => Resolver::builder_with_config(config, provider),
        None => Resolver::builder(provider)
            .map_err(|e| io::Error::other(format!("read system DNS config: {e}")))?,
    };
    let resolver = builder.build().map_err(|e| io::Error::other(format!("build resolver: {e}")))?;
    let lookup = with_resolve_on_own_policy(resolver.lookup_ip(host))
        .await
        .map_err(|e| io::Error::other(format!("resolve {host}: {e}")))?;
    let mut ips: Vec<IpAddr> = lookup.iter().collect();
    ips.sort_by_key(|ip| !matches!(ip, IpAddr::V4(_)));
    if ips.is_empty() {
        return Err(io::Error::other(format!("resolve {host}: no address")));
    }
    Ok(ips)
}

/// 测试注入显式 resolver 配置（不读宿主系统 DNS 配置）。
#[cfg(test)]
pub(crate) async fn resolve_system_own_with_config(
    config: ResolverConfig,
    host: &str,
) -> io::Result<Vec<IpAddr>> {
    resolve_system_own_with(host, Some(config)).await
}

/// sendThrough 源地址规格。对应 Go `proxyman.SenderConfig` 的 `Via`/`ViaCidr`
/// （infra/conf/xray.go:287-301 解析）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendThroughSpec {
    /// 固定源 IP（Go `Via` 为 IP 地址）。
    Fixed(IpAddr),
    /// CIDR 内随机源 IP（Go `ViaCidr`，拨号时 `ParseRandomIP` 取址）。
    Cidr { base: IpAddr, prefix: u8 },
    /// "origin"：入站本地 IP。
    ///
    /// ponytail: DialFn 链无 inbound 会话上下文，resolve 恒 None（等价 Go
    /// inbound 无效时不设 Gateway 的分支，handler.go:337-342）；
    /// 接入会话上下文时在此取 inbound.Local.Address。
    Origin,
    /// "srcip"：入站客户端源 IP（同 Origin 的 ponytail 边界）。
    SrcIp,
}

impl SendThroughSpec {
    /// 解析为本次拨号使用的源 IP；`None` 表示不 bind。
    #[must_use]
    pub fn resolve(&self) -> Option<IpAddr> {
        match *self {
            Self::Fixed(ip) => Some(ip),
            Self::Cidr { base, prefix } => random_ip_in_cidr(base, prefix),
            Self::Origin | Self::SrcIp => None,
        }
    }
}

/// CIDR 内随机取一 IP。对齐 Go `ParseRandomIP`（app/proxyman/outbound/handler.go:400-418）：
/// 网络地址 + [0, 2^(bits-ones)) 随机偏移（不排除网络/广播地址，与 Go 一致）。
fn random_ip_in_cidr(base: IpAddr, prefix: u8) -> Option<IpAddr> {
    match base {
        IpAddr::V4(v4) if prefix <= 32 => {
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            let size = 1u64 << (32 - prefix);
            let offset = rand::random::<u32>() as u64 % size;
            let ip = (u32::from(v4) & mask) as u64 + offset;
            Some(IpAddr::V4(std::net::Ipv4Addr::from(ip as u32)))
        },
        IpAddr::V6(v6) if prefix <= 128 => {
            let shift = 128 - prefix;
            let mask = if shift >= 128 { 0 } else { u128::MAX << shift };
            let network = u128::from(v6) & mask;
            let size: u128 = 1u128.checked_shl(u32::from(shift)).unwrap_or(0);
            let offset =
                if size == 0 { rand::random::<u128>() } else { rand::random::<u128>() % size };
            Some(IpAddr::V6(std::net::Ipv6Addr::from(network + offset)))
        },
        _ => None,
    }
}

tokio::task_local! {
    /// 本次拨号的源 IP。对应 Go `session.Outbound.Gateway`（Handler.Dial 由
    /// SenderConfig.Via 设置）经 `DialSystem` 传给 system dialer 的 `src`。
    pub static DIAL_SRC: Option<IpAddr>;
}

/// 出站网卡绑定（GH #713）：`(index, name)`，名字用于日志。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundInterfaceBinding {
    /// OS 接口索引（Windows IP_UNICAST_IF / Linux SO_BINDTODEVICE 用）。
    pub index: u32,
    /// 接口名（日志与诊断）。
    pub name: String,
}

#[derive(Debug)]
struct OutboundInterfaceState {
    binding: Option<LeasedOutboundInterface>,
    next_owner: u64,
    next_generation: u64,
}

#[derive(Debug, Clone)]
struct LeasedOutboundInterface {
    owner: u64,
    generation: u64,
    binding: OutboundInterfaceBinding,
}

/// 实例级出站网卡策略（GH #713）。
///
/// 取代进程级 `OUTBOUND_IFACE` 全局槽：每个 Instance 持一份，TUN 入站经
/// [`OutboundInterfaceLease`] 在本实例槽内发布/更新/撤销绑定；outbound handler
/// dispatch 以 task-local [`TUN_OUTBOUND_IFACE`] 作用域携带本实例策略。租约带
/// owner+generation：旧代/旧实例的 close/rollback 只能撤销自己的绑定，清不掉
/// 新绑定或另一实例的绑定。
#[derive(Debug, Clone)]
pub struct OutboundInterfacePolicy {
    state: Arc<RwLock<OutboundInterfaceState>>,
}

impl Default for OutboundInterfacePolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundInterfacePolicy {
    /// 新建空策略（未绑定）。
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(OutboundInterfaceState {
                binding: None,
                next_owner: 0,
                next_generation: 0,
            })),
        }
    }

    /// 当前生效绑定（未绑定 = None）。
    #[must_use]
    pub fn current(&self) -> Option<OutboundInterfaceBinding> {
        self.state.read().binding.as_ref().map(|b| b.binding.clone())
    }

    /// 发布一次绑定并返回归属租约（覆盖本策略旧绑定；旧租约随之失效）。
    #[must_use]
    pub fn bind(&self, index: u32, name: impl Into<String>) -> OutboundInterfaceLease {
        let mut state = self.state.write();
        state.next_owner += 1;
        state.next_generation += 1;
        let lease = LeasedOutboundInterface {
            owner: state.next_owner,
            generation: state.next_generation,
            binding: OutboundInterfaceBinding { index, name: name.into() },
        };
        state.binding = Some(lease.clone());
        OutboundInterfaceLease {
            policy: self.clone(),
            owner: lease.owner,
            generation: lease.generation,
        }
    }
}

/// 一次 TUN 启动/运行期对 [`OutboundInterfacePolicy`] 的租约（GH #713）。
///
/// revoke/rebind 只在 owner+generation 仍匹配时生效——stale close/rollback 是
/// no-op，不会清掉同实例新一代或另一实例的绑定。
#[derive(Debug, Clone)]
pub struct OutboundInterfaceLease {
    policy: OutboundInterfacePolicy,
    owner: u64,
    generation: u64,
}

impl OutboundInterfaceLease {
    /// 本租约当前是否仍生效（返回其绑定）。
    #[must_use]
    pub fn current(&self) -> Option<OutboundInterfaceBinding> {
        let state = self.policy.state.read();
        state
            .binding
            .as_ref()
            .filter(|b| b.owner == self.owner && b.generation == self.generation)
            .map(|b| b.binding.clone())
    }

    /// 运行期改绑（仅本租约仍生效时）；返回是否更新成功。
    pub fn rebind(&self, index: u32, name: impl Into<String>) -> bool {
        let mut state = self.policy.state.write();
        if state
            .binding
            .as_ref()
            .is_some_and(|b| b.owner == self.owner && b.generation == self.generation)
        {
            state.binding = Some(LeasedOutboundInterface {
                owner: self.owner,
                generation: self.generation,
                binding: OutboundInterfaceBinding { index, name: name.into() },
            });
            true
        } else {
            false
        }
    }

    /// 撤销绑定（仅本租约仍生效时）；返回是否撤销成功。stale 调用 no-op。
    pub fn revoke(&self) -> bool {
        let mut state = self.policy.state.write();
        if state
            .binding
            .as_ref()
            .is_some_and(|b| b.owner == self.owner && b.generation == self.generation)
        {
            state.binding = None;
            true
        } else {
            false
        }
    }
}

tokio::task_local! {
    /// 当前 dispatch 所属 Instance 的出站网卡策略（GH #713）。
    ///
    /// 作用域内 Some/None 均为权威：None = 本实例未启用出站绑定（不回退任何
    /// 进程级槽——全局槽已删除）；不在任何实例作用域内时同样无绑定。
    pub static TUN_OUTBOUND_IFACE: Option<OutboundInterfacePolicy>;
}

tokio::task_local! {
    /// 本次 dispatch 所属 Instance 的 [`DialerProxyHook`]（bd q1p5z）。
    ///
    /// 对应 Go 从 ctx 取 `outbound.ManagerFromContext(ctx)`（dialer.go:270-279）：
    /// dispatcher 在每连接 dispatch future 上 `scope` 本实例钩子，`dial_system`
    /// 优先读它——多 Instance 并存各走各的出站表。
    ///
    /// 作用域内 **Some/None 都是权威**：`None` = 该实例未装钩子，dialerProxy
    /// 拨号 fail-visible，不得退回进程级槽（那会借到别的实例的表）。不在任何
    /// dispatch scope 内（测试 / 非实例调用）才退回 `DIALER_PROXY_HOOK` 兼容槽。
    ///
    /// 环境态只服务**尚未迁移**的调用方（[`dial_system`] 兼容入口）；
    /// [`dial_system_with_context`] 的显式 [`DialContext`] 不读本槽。
    pub static DIALER_PROXY: Option<DialerProxyHook>;
}

tokio::task_local! {
    /// 当前拨号链已转发的 dialerProxy tag（按转发顺序，GH #533 / #555）。
    ///
    /// 归属 transport：环/深度判定只在 [`DialerProxyChain::enter_hop`] 一处实现；
    /// 钩子实现（xray-core）把继承链 `scope` 进嵌套 dispatch future，供尚未
    /// 迁移的嵌套 `dial_system` 兼容入口继承。显式 [`DialContext`] 不读本槽。
    pub static DIALER_PROXY_CHAIN: Vec<String>;
}

tokio::task_local! {
    /// 当前拨号所属 Instance 的系统 DNS 客户端（GH #712）。
    ///
    /// xray-core 在本实例 outbound handler 的 dispatch future 上 `scope` 本值：
    /// 作用域内 **Some/None 都是权威**——`None` = 本实例无客户端（`lookup_for_ip`
    /// 报 "DNS client not initialized"），不得回退进程级兼容槽（那会借到别的
    /// 实例/测试的解析器）。不在任何实例作用域内（直连调用/测试）才退回
    /// 进程级 `DNS_CLIENT` 兼容槽。与 [`DIALER_PROXY`] 同款作用域语义。
    pub static SYSTEM_DNS_CLIENT: Option<Arc<dyn DnsClient>>;
}

/// DialerProxy 单链深度预算：32 跳（#555）。
///
/// 静态配置环已在装配期拒启（`xray-core::outbound::validate_dialer_proxy_chain`），
/// 本预算兜底**绕过图校验**的动态注册路径（gRPC AddOutbound 等）；正常多跳链
/// 远小于 32 跳。
pub const DIALER_PROXY_MAX_DEPTH: usize = 32;

/// 一条逻辑拨号链的 dialerProxy 已访问 tag 路径（不可变、只追加）。
///
/// 对应 Go `session.OutboundsFromContext(ctx)`（dialer.go:113-118）追加的 outbound
/// 链；Go 把链放在 ctx 里，本仓把链作为请求参数显式传递（#555）——不复用
/// task-local / 进程级槽做链状态真源。深度预算 = 路径长度上限。
#[derive(Clone, Debug, Default)]
pub struct DialerProxyChain {
    path: Arc<Vec<String>>,
}

impl DialerProxyChain {
    /// 新链路（空路径）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 从已有路径续链（兼容入口从 [`DIALER_PROXY_CHAIN`] 续传）。
    #[must_use]
    pub fn resume(path: Vec<String>) -> Self {
        Self { path: Arc::new(path) }
    }

    /// 已访问 tag 路径（按转发顺序）。
    #[must_use]
    pub fn path(&self) -> &[String] {
        &self.path
    }

    /// 进入下一跳：环 / 深度预算检查 + 追加 `tag`。
    ///
    /// 返回**子链**（含 `tag`），由调用方经钩子传给嵌套 dispatch。错误在
    /// 分配 duplex / 投递 handler 任务**之前**给出，错误文本带完整路径
    /// （Go 无此检查：静态图校验在装配期，动态注册必须有运行期兜底）。
    pub fn enter_hop(&self, tag: &str) -> io::Result<Self> {
        if let Some(pos) = self.path.iter().position(|t| t == tag) {
            let mut path: Vec<&str> = self.path[pos..].iter().map(String::as_str).collect();
            path.push(tag);
            return Err(io::Error::other(format!(
                "dialerProxy cycle detected: {}",
                path.join(" -> ")
            )));
        }
        if self.path.len() >= DIALER_PROXY_MAX_DEPTH {
            let mut path: Vec<&str> = self.path.iter().map(String::as_str).collect();
            path.push(tag);
            return Err(io::Error::other(format!(
                "dialerProxy chain depth budget exhausted ({DIALER_PROXY_MAX_DEPTH}): {}",
                path.join(" -> ")
            )));
        }
        let mut path = (*self.path).clone();
        path.push(tag.to_string());
        Ok(Self { path: Arc::new(path) })
    }
}

/// 一次逻辑拨号操作的显式上下文（#555）。
///
/// 取代环境态（[`DIALER_PROXY`] task-local 与进程级兼容槽）作为 dialerProxy
/// 决策真源：拥有本操作的实例钩子与已访问链随调用传入，并发拨号互不可见。
///
/// 顶层操作用 [`DialContext::new`] 开新链；DialerProxy 重定向继承同一链
/// （[`DialerProxyChain::enter_hop`]）；显式 [`DialContext::direct`] 表示
/// 「本操作不借任何实例钩子」——dialerProxy 拨号 fail-visible，绝不回退环境槽。
#[derive(Clone)]
pub struct DialContext {
    hook: Option<DialerProxyHook>,
    chain: DialerProxyChain,
    /// 拥有本操作的实例 DNS 客户端；`None` 表示未注入（显式上下文不回退环境槽）。
    dns_client: Option<Arc<dyn DnsClient>>,
    /// 拥有本操作的实例出站网卡策略（GH #713）。
    outbound_iface_policy: Option<OutboundInterfacePolicy>,
}

impl DialContext {
    /// 顶层操作的上下文：`hook` = 拥有本操作的实例钩子（`None` = 未装）。
    #[must_use]
    pub fn new(hook: Option<DialerProxyHook>) -> Self {
        Self { hook, chain: DialerProxyChain::new(), dns_client: None, outbound_iface_policy: None }
    }

    /// 无钩子的直连上下文：dialerProxy 拨号失败，不读进程级兼容槽。
    #[must_use]
    pub fn direct() -> Self {
        Self::new(None)
    }

    /// 拥有本操作的实例钩子。
    #[must_use]
    pub fn hook(&self) -> Option<&DialerProxyHook> {
        self.hook.as_ref()
    }

    /// 本操作的拨号链。
    #[must_use]
    pub fn chain(&self) -> &DialerProxyChain {
        &self.chain
    }

    /// 拥有本操作的实例 DNS 客户端（DomainStrategy 预解析数据源，GH #712）。
    #[must_use]
    pub fn dns_client(&self) -> Option<&Arc<dyn DnsClient>> {
        self.dns_client.as_ref()
    }

    /// 显式绑定拥有本操作的实例 DNS 客户端。
    #[must_use]
    pub fn with_dns_client(mut self, dns_client: Option<Arc<dyn DnsClient>>) -> Self {
        self.dns_client = dns_client;
        self
    }

    /// 拥有本操作的实例出站网卡策略（GH #713）。
    #[must_use]
    pub fn outbound_iface_policy(&self) -> Option<&OutboundInterfacePolicy> {
        self.outbound_iface_policy.as_ref()
    }

    /// 显式绑定拥有本操作的实例出站网卡策略（GH #713）。
    #[must_use]
    pub fn with_outbound_iface_policy(mut self, policy: Option<OutboundInterfacePolicy>) -> Self {
        self.outbound_iface_policy = policy;
        self
    }

    /// 显式续链（上层已校验并追加过上跳 tag 时用）。
    #[must_use]
    pub fn with_chain(mut self, chain: DialerProxyChain) -> Self {
        self.chain = chain;
        self
    }

    /// 兼容入口的环境态视图：实例钩子/系统 DNS 客户端取 dispatch scope（无
    /// scope 才退回进程级兼容槽），链取 [`DIALER_PROXY_CHAIN`] 作用域。
    fn from_ambient() -> Self {
        let hook = match DIALER_PROXY.try_with(Clone::clone) {
            Ok(scoped) => scoped,
            Err(_) => DIALER_PROXY_HOOK.read().clone(),
        };
        let chain = DIALER_PROXY_CHAIN
            .try_with(Clone::clone)
            .map(DialerProxyChain::resume)
            .unwrap_or_default();
        let dns_client = match SYSTEM_DNS_CLIENT.try_with(Clone::clone) {
            Ok(scoped) => scoped,
            Err(_) => DNS_CLIENT.read().clone(),
        };
        let outbound_iface_policy = TUN_OUTBOUND_IFACE.try_with(Clone::clone).ok().flatten();
        Self { hook, chain, dns_client, outbound_iface_policy }
    }
}

impl std::fmt::Debug for DialContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DialContext")
            .field("has_hook", &self.hook.is_some())
            .field("has_dns_client", &self.dns_client.is_some())
            .field("chain", &self.chain.path())
            .finish()
    }
}

/// DialerProxy 拨号钩子：`(tag, dest, 子链) → 经 tag outbound handler 建立的连接`。
///
/// 对应 Go `transport/internet/dialer.go:270-279`——`DialSystem` 遇到
/// `sockopt.DialerProxy` 时经 outbound manager 查 handler 并 `redirect`
/// （pipe + `h.Dispatch`，dialer.go:111-136）。本 crate 不能依赖 dispatcher
/// （依赖反向），故由 xray-core 启动时注入实现（回调注入 trait 模式）。
///
/// 第三个参数是**已含本次 tag** 的子链（[`DialerProxyChain::enter_hop`] 产出）：
/// 钩子把它显式传给嵌套 dispatch，不再从环境态推导链（#555）。
pub type DialerProxyHook = Arc<
    dyn Fn(
            &str,
            &Destination,
            &DialerProxyChain,
        ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn Connection>>> + Send>>
        + Send
        + Sync,
>;

static DIALER_PROXY_HOOK: parking_lot::RwLock<Option<DialerProxyHook>> =
    parking_lot::RwLock::new(None);

/// 注册**进程级** DialerProxy 钩子（兼容槽：仅 dispatch scope 外的调用方，
/// 生产实例的面板见 [`DIALER_PROXY`] task-local）。
pub fn set_dialer_proxy_hook(hook: DialerProxyHook) {
    *DIALER_PROXY_HOOK.write() = Some(hook);
}

/// 清除进程级钩子（`Instance::close` 停机时摘除兼容槽引用；测试隔离同用）。
pub fn clear_dialer_proxy_hook() {
    *DIALER_PROXY_HOOK.write() = None;
}

// ===== LookupForIP（bd 5y8，Go dialer.go:87-109）=====

/// 进程级 DNS 客户端兼容槽（GH #712 起**不在 Instance 装配路径写入**）。
///
/// 只服务无 Instance 作用域（[`SYSTEM_DNS_CLIENT`] 未 scope）的直连调用与测试
/// 隔离；Instance 的解析器由 `Instance::new_from_built` 持有并经实例作用域 /
/// [`DialContext`] 传递——构造/关闭实例不读不写本槽，多实例互不覆盖。
static DNS_CLIENT: parking_lot::RwLock<Option<Arc<dyn DnsClient>>> = parking_lot::RwLock::new(None);

/// 注入进程级兼容槽 DNS 客户端（仅测试隔离/无实例直连用；`None` 清除）。
pub fn set_dns_client(client: Option<Arc<dyn DnsClient>>) {
    *DNS_CLIENT.write() = client;
}

/// 环境态解析客户端：实例作用域内 Some/None 权威，作用域外退回兼容槽。
fn dns_client() -> Option<Arc<dyn DnsClient>> {
    match SYSTEM_DNS_CLIENT.try_with(Clone::clone) {
        Ok(scoped) => scoped,
        Err(_) => DNS_CLIENT.read().clone(),
    }
}

/// DomainStrategy 感知的 DNS 解析（环境态入口）。对应 Go `LookupForIP`
/// （dialer.go:87-109）。解析策略见 [`lookup_for_ip_with`]。
///
/// # Errors
/// - DNS 客户端未注入（Go "DNS client not initialized"）
/// - 底层解析错误 / 空响应
pub async fn lookup_for_ip(
    domain: &str,
    strategy: DomainStrategy,
    local_addr: Option<IpAddr>,
) -> io::Result<Vec<IpAddr>> {
    let client = dns_client();
    lookup_for_ip_with(client.as_deref(), domain, strategy, local_addr).await
}

/// DomainStrategy 感知的 DNS 解析（显式客户端入口）。对应 Go `LookupForIP`
/// （dialer.go:87-109）：
///
/// - IPOption 的 v4/v6 使能按 strategy 的 prefer 列 + `local_addr` 家族共同决定
///   （dialer.go:92-95）；`local_addr == None` 时不受家族约束。
/// - 首查空/错 + 有回退家族 + 无 `local_addr` → 按 fallback 家族重查（dialer.go:96-103）。
/// - 成功但 0 IP → `EmptyResponse` 错误（dialer.go:105-107）。
///
/// # Errors
/// - `client == None`（未注入，Go "DNS client not initialized"）
/// - 底层解析错误 / 空响应
pub async fn lookup_for_ip_with(
    client: Option<&dyn DnsClient>,
    domain: &str,
    strategy: DomainStrategy,
    local_addr: Option<IpAddr>,
) -> io::Result<Vec<IpAddr>> {
    let Some(client) = client else {
        return Err(io::Error::other("DNS client not initialized"));
    };

    let v4_enable = (local_addr.is_none() && strategy.prefer_ipv4())
        || (local_addr.is_some_and(|a| a.is_ipv4())
            && (strategy.prefer_ipv4() || strategy.fallback_ipv4()));
    let v6_enable = (local_addr.is_none() && strategy.prefer_ipv6())
        || (local_addr.is_some_and(|a| a.is_ipv6())
            && (strategy.prefer_ipv6() || strategy.fallback_ipv6()));

    let mut ips: Vec<IpAddr> = Vec::new();
    let mut err: Option<xray_features::dns::DnsError> = None;
    match client
        .lookup_ip(
            domain,
            IpOption { ipv4_enable: v4_enable, ipv6_enable: v6_enable, fake_enable: false },
        )
        .await
    {
        Ok((resolved, _ttl)) => ips = resolved,
        Err(e) => err = Some(e),
    }
    // Resolve fallback（dialer.go:96-103）：首查空/错 + 有回退 + 无 local_addr 约束。
    if (ips.is_empty() || err.is_some()) && strategy.has_fallback() && local_addr.is_none() {
        crate::LOG.debug(format!(
            "domain={domain} err={err:?} lookup_for_ip falling back to fallback family"
        ));
        match client
            .lookup_ip(
                domain,
                IpOption {
                    ipv4_enable: strategy.fallback_ipv4(),
                    ipv6_enable: strategy.fallback_ipv6(),
                    fake_enable: false,
                },
            )
            .await
        {
            Ok((resolved, _ttl)) => {
                ips = resolved;
                err = None;
            },
            Err(e) => err = Some(e),
        }
    }

    if err.is_none() && ips.is_empty() {
        // Go dns.ErrEmptyResponse（dialer.go:105-107）。
        return Err(io::Error::other("empty DNS response"));
    }
    match err {
        Some(e) => Err(io::Error::other(format!("failed to resolve ip for {domain}: {e}"))),
        None => Ok(ips),
    }
}

// ===== checkAddressPortStrategy（bd 5y8，Go dialer.go:138-223）=====

/// SRV/TXT 系统解析 trait。对应 Go 对 `net.DefaultResolver.LookupSRV/LookupTXT`
/// 的调用（dialer.go:184/199）；抽象出 seam 供测试注入假 resolver。
#[async_trait]
pub trait SrvTxtResolver: Send + Sync {
    /// SRV 查询 `_service._proto.name`，返回 (target, port) 列表
    /// （对齐 Go `LookupSRV` 返回的记录切片）。
    ///
    /// # Errors
    /// 系统 resolver 失败（Go：`failed to lookup SRV record`）。
    async fn lookup_srv(
        &self,
        service: &str,
        proto: &str,
        name: &str,
    ) -> io::Result<Vec<(String, u16)>>;
    /// TXT 查询，返回 TXT 字符串列表（一条记录内多段已拼接，对齐 Go `LookupTXT`）。
    ///
    /// # Errors
    /// 系统 resolver 失败。
    async fn lookup_txt(&self, name: &str) -> io::Result<Vec<String>>;
}

/// 默认系统 resolver：hickory 系统 DNS 配置（等价 Go `net.DefaultResolver`）。
pub struct SystemSrvTxtResolver;

impl SystemSrvTxtResolver {
    fn resolver() -> io::Result<&'static hickory_resolver::TokioResolver> {
        static RESOLVER: std::sync::LazyLock<Option<hickory_resolver::TokioResolver>> =
            std::sync::LazyLock::new(|| match hickory_resolver::TokioResolver::builder_tokio() {
                Ok(builder) => match builder.build() {
                    Ok(r) => Some(r),
                    Err(e) => {
                        crate::LOG.warn(format!("error={e} build system DNS resolver failed"));
                        None
                    },
                },
                Err(e) => {
                    crate::LOG.warn(format!("error={e} read system DNS config failed"));
                    None
                },
            });
        RESOLVER.as_ref().ok_or_else(|| io::Error::other("system DNS resolver unavailable"))
    }
}

#[async_trait]
impl SrvTxtResolver for SystemSrvTxtResolver {
    async fn lookup_srv(
        &self,
        service: &str,
        proto: &str,
        name: &str,
    ) -> io::Result<Vec<(String, u16)>> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        // Go net.Resolver.LookupSRV 查询 `_service._proto.name`（lookup.go:628）。
        let fqdn = format!("_{service}._{proto}.{name}");
        let lookup = SystemSrvTxtResolver::resolver()?
            .lookup(&fqdn, RecordType::SRV)
            .await
            .map_err(|e| io::Error::other(format!("failed to lookup SRV record: {e}")))?;
        let mut out = Vec::new();
        for record in lookup.answers() {
            if let RData::SRV(srv) = &record.data {
                // hickory Name 是 FQDN（带尾点）；Go LookupSRV 返回的 target 语义
                // 为可拨号主机名——剥尾点。
                let target = srv.target.to_string();
                let target = target.strip_suffix('.').unwrap_or(&target).to_string();
                out.push((target, srv.port));
            }
        }
        Ok(out)
    }

    async fn lookup_txt(&self, name: &str) -> io::Result<Vec<String>> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let lookup = SystemSrvTxtResolver::resolver()?
            .lookup(name, RecordType::TXT)
            .await
            .map_err(|e| io::Error::other(format!("failed to lookup TXT record: {e}")))?;
        let mut out = Vec::new();
        for record in lookup.answers() {
            if let RData::TXT(txt) = &record.data {
                // Go LookupTXT 把一条记录内的多段 character-strings 拼接为一个字符串。
                let joined = txt
                    .txt_data
                    .iter()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<String>();
                out.push(joined);
            }
        }
        Ok(out)
    }
}

/// SRV/TXT 记录覆盖目标地址/端口。对应 Go `checkAddressPortStrategy`
/// （dialer.go:138-223），用 [`SystemSrvTxtResolver`]。
///
/// # Errors
/// SRV/TXT 查询失败或地址格式非法（Go dialer.go:182/186/201-202）。
pub async fn check_address_port_strategy(
    dest: &Destination,
    sockopt: &SocketOptions,
) -> io::Result<Option<Destination>> {
    check_address_port_strategy_with(&SystemSrvTxtResolver, dest, sockopt).await
}

/// [`check_address_port_strategy`] 的可注入版本（测试 seam）。
pub(crate) async fn check_address_port_strategy_with(
    resolver: &dyn SrvTxtResolver,
    dest: &Destination,
    sockopt: &SocketOptions,
) -> io::Result<Option<Destination>> {
    // Go dialer.go:139-141：None → 不覆盖。
    let strategy = sockopt.address_port_strategy;
    if strategy == AddressPortStrategy::None {
        return Ok(None);
    }
    let (by_srv, override_port, override_address) = strategy.override_flags();

    // Go dialer.go:174-176：非域名目标不覆盖。
    let Address::Domain(domain) = dest.address() else {
        return Ok(None);
    };

    if by_srv {
        // Go dialer.go:180-183：地址须为 `_service._proto.name` 三段式
        // （SplitN "." 3；parts[0][1:]/parts[1][1:] 剥前导下划线）。
        let parts: Vec<&str> = domain.splitn(3, '.').collect();
        if parts.len() != 3 || parts[0].len() < 2 || parts[1].len() < 2 {
            return Err(io::Error::other(format!("invalid address format: {domain}")));
        }
        let service = &parts[0][1..];
        let proto = &parts[1][1..];
        let name = parts[2];
        crate::LOG.debug(format!("domain={domain} querying SRV record for address port strategy"));
        let records = resolver
            .lookup_srv(service, proto, name)
            .await
            .map_err(|e| io::Error::other(format!("failed to lookup SRV record: {e}")))?;
        // Go dialer.go:188-194：取首条 SRV 记录。
        let Some((target, port)) = records.first() else {
            return Err(io::Error::other("failed to lookup SRV record: empty response"));
        };
        let new_dest = Destination::new(
            if override_address { parse_override_address(target) } else { dest.address().clone() },
            if override_port { Port::new(*port) } else { dest.port() },
            dest.network(),
        );
        return Ok(Some(new_dest));
    }

    // TXT（Go dialer.go:197-221）。
    crate::LOG.debug(format!("domain={domain} querying TXT record for address port strategy"));
    let txts = resolver
        .lookup_txt(domain)
        .await
        .map_err(|e| io::Error::other(format!("failed to lookup TXT record: {e}")))?;
    for txt in &txts {
        let Some((host, port_s)) = split_host_port(txt) else {
            continue; // Go dialer.go:206-211：SplitHostPort/Port 失败 → 下一条
        };
        let Ok(port) = port_s.parse::<u16>() else {
            continue; // Go dialer.go:208-210：PortFromString 失败 → 下一条
        };
        let new_dest = Destination::new(
            if override_address { parse_override_address(&host) } else { dest.address().clone() },
            if override_port { Port::new(port) } else { dest.port() },
            dest.network(),
        );
        return Ok(Some(new_dest));
    }
    Ok(None)
}

/// Go `net.ParseAddress`：IP 字符串 → IP 地址，否则原样域名。
fn parse_override_address(s: &str) -> Address {
    match s.parse::<IpAddr>() {
        Ok(ip) => Address::from(ip),
        Err(_) => Address::Domain(s.to_string()),
    }
}

/// Go `net.SplitHostPort` 的子集：`host:port` / `[v6]:port` → (host, port)。
/// 括号剥离仅对 IPv6 字面量形式。
fn split_host_port(s: &str) -> Option<(String, String)> {
    let (host, port) = s.rsplit_once(':')?;
    if host.is_empty() || port.is_empty() {
        return None;
    }
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    Some((host.to_string(), port.to_string()))
}

/// 系统拨号（兼容入口）：`dialerProxy` 决策取环境态（dispatch task-local / 进程级
/// 兼容槽），等价迁移前行为。迁移中的调用方逐步换成
/// [`dial_system_with_context`] 显式传 [`DialContext`]（#555）。
pub async fn dial_system(
    destination: &Destination,
    sockopt: &SocketOptions,
) -> io::Result<Box<dyn Connection>> {
    dial_system_with_context(destination, sockopt, &DialContext::from_ambient()).await
}

/// 系统拨号（显式上下文入口，#555）。对应 Go `dialer.go::DialSystem`（dialer.go:226-282），
/// 按 Go 原顺序：
///
/// 1. sendThrough 源地址（`DIAL_SRC`；`dialer_proxy` 非空时不取，dialer.go:233-235）
/// 2. [`check_address_port_strategy`]：SRV/TXT 记录可能改写目标（bd 5y8）
/// 3. `domain_strategy` 有策略 + 域名目标 → [`lookup_for_ip`] 预解析（bd 5y8）： Happy Eyeballs
///    条件满足时竞争拨号（bd 0ko），否则随机取一 IP 改写目标； 解析失败时 ForceIP
///    报错、否则保留域名走系统 resolver（dialer.go:251-267）
/// 4. `dialer_proxy` 非空 → 环/深度检查后经 `ctx` 的钩子重定向（bd enk，redirect）
/// 5. effective dialer 直连
///
/// `ctx` 的钩子与链**只来自调用参数**：不读 [`DIALER_PROXY`] / 进程级兼容槽，
/// 并发拨号各走各的链。
///
/// # 参数
///
/// - `destination`：目标地址（IP 或 Domain）
/// - `sockopt`：socket 选项（含 `dialer_proxy` / `happy_eyeballs` / 策略字段）。
/// - `ctx`：本次逻辑拨号操作的显式上下文（实例钩子 + 已访问链）。
pub async fn dial_system_with_context(
    destination: &Destination,
    sockopt: &SocketOptions,
    ctx: &DialContext,
) -> io::Result<Box<dyn Connection>> {
    // sendThrough 源地址：对应 Go DialSystem 的 `src = ob.Gateway`
    // （dialer.go:228-235）+ `resolveSrcAddr` 端口 0（system_dialer.go:33-46）。
    // dialer_proxy 非空时不参与（Go dialer.go:233 `len(sockopt.DialerProxy) == 0`）。
    let src = if sockopt.dialer_proxy.is_empty() {
        DIAL_SRC.try_with(|v| *v).ok().flatten().map(|ip| SocketAddr::new(ip, 0))
    } else {
        None
    };
    let iface_policy = ctx.outbound_iface_policy().cloned();

    // 1. checkAddressPortStrategy（bd 5y8，Go dialer.go:246-249）：SRV/TXT 覆盖
    //    目标地址/端口；查询失败仅 warn 不中断（Go：err != nil 时保留原目标）。
    let mut dest = destination.clone();
    match check_address_port_strategy(&dest, sockopt).await {
        Ok(Some(new_dest)) => {
            crate::LOG.info(format!(
                "from={destination} to={new_dest} replace destination with SRV/TXT record"
            ));
            dest = new_dest;
        },
        Ok(None) => {},
        Err(e) => crate::LOG.warn(format!("error={e} address port strategy lookup failed")),
    }

    // ponytail: clone Arc 后 drop guard，避免 RwLockReadGuard 跨 await 点
    // （否则 future 不是 Send，无法用于 async_trait 的 OutboundDialer::dial）。
    let dialer = {
        let guard = effective().read();
        Arc::clone(&*guard)
    };

    // 2. DomainStrategy 预解析（bd 5y8，Go dialer.go:251-267）。 ponytail: Go dialer.go:253-255 的
    //    freedom-UDP 动态策略 （GetDynamicStrategy）需要 session 的 outboundName/OriginalTarget，
    //    dial_system 无会话上下文——留待 freedom 出站层接入。
    if sockopt.domain_strategy.has_strategy() && dest.address().is_domain() {
        let strategy = sockopt.domain_strategy;
        let Address::Domain(domain) = dest.address() else { unreachable!("is_domain 已保证") };
        let domain = domain.clone();
        let dns_client = ctx.dns_client().map(|c| &**c);
        match lookup_for_ip_with(dns_client, &domain, strategy, src.map(|s| s.ip())).await {
            Ok(ips) => {
                let he = sockopt.happy_eyeballs.as_ref();
                let he_eligible = dest.network() == Network::TCP
                    && sockopt.dialer_proxy.is_empty()
                    && he.is_some_and(|c| c.try_delay_ms > 0 && c.max_concurrent_try > 0);
                if he_eligible && ips.len() >= 2 {
                    // Happy Eyeballs（bd 0ko，Go dialer.go:262-266）。
                    return TUN_OUTBOUND_IFACE
                        .scope(
                            iface_policy.clone(),
                            crate::happy_eyeballs::tcp_race_dial(
                                dialer,
                                src,
                                &ips,
                                dest.port(),
                                sockopt,
                                he.unwrap_or(&HappyEyeballsConfig::default()),
                            ),
                        )
                        .await;
                }
                // Go dialer.go:262-264：随机取一 IP 改写目标（dice.Roll）。
                let ip = ips[rand::random_range(0..ips.len())];
                dest = Destination::new(Address::from(ip), dest.port(), dest.network());
                crate::LOG.info(format!("to={dest} replace destination with resolved ip"));
            },
            Err(e) => {
                log_resolve_failure(&domain, strategy.force_ip(), &e);
                if strategy.force_ip() {
                    // Go dialer.go:258-261：ForceIP 解析失败即失败。
                    return Err(e);
                }
                // 非 Force：保留域名，走下方 effective dialer 的系统解析。
            },
        }
    }

    // 3. DialerProxy（bd enk）：对应 Go dialer.go:270-279——非空时不直连，经指定 tag 的 outbound
    //    handler 拨号（redirect）。可能已带上步骤 2 解析的 IP。
    if !sockopt.dialer_proxy.is_empty() {
        // 钩子与链只取显式上下文（#555）：环境态不参与决策。
        let Some(hook) = ctx.hook() else {
            return Err(io::Error::other("there is no outbound manager for dialerProxy"));
        };
        // 环/深度在分配 duplex 与投递 handler 任务之前拦截（错误带完整路径）。
        let chain = ctx.chain().enter_hop(&sockopt.dialer_proxy)?;
        return TUN_OUTBOUND_IFACE
            .scope(iface_policy.clone(), hook(&sockopt.dialer_proxy, &dest, &chain))
            .await;
    }

    TUN_OUTBOUND_IFACE.scope(iface_policy, dialer.dial(src, &dest, sockopt)).await
}

/// Go dialer.go:258-262：ForceIP 解析失败记 Error，非 Force（USEIP*）降 Info 并
/// 说明继续走系统解析。
fn log_resolve_failure(domain: &str, force_ip: bool, err: &io::Error) {
    if force_ip {
        crate::LOG.error(format!("domain={domain} error={err} failed to resolve ip for: {domain}"));
    } else {
        crate::LOG.info(format!(
            "domain={domain} error={err} failed to resolve ip for: {domain}, but continue due to USEIP* strategy"
        ));
    }
}

// ===== dial + 重试共享一份墙钟预算（bd n8abk）=====

/// dial + 重试共享一份墙钟预算。
///
/// 背景（bd n8abk）：调用方用 [`crate::retry::exponential_backoff`] 包住
/// [`dial_system`] 时，[`DEFAULT_DIAL_TIMEOUT`]（16s）每次尝试各自生效，重试链
/// 最坏 `attempts × 16s + Σ退避`（Go `retry.ExponentialBackoff(5,100)` 同款共有
/// 形状，5 次 ≈ 80.6s）。CF 橘云 + IP 优选部署里「优选 IP 不通」= 黑洞超时，
/// 每次连接最坏等 80s。本入口把预算提到重试链外层：整条链（含退避）共享
/// `budget` 一份墙钟——每次尝试只拿**剩余**预算（前序尝试烧掉的墙钟直接压缩
/// 后续窗口），预算耗尽后重试环停止，不再烧空尝试。最坏总墙钟 ≈ `budget` +
/// 一层调度余量（预算只在失败后裁决，见 [`crate::retry::exponential_backoff_if`]）。
///
/// 并发正确性：无共享状态，每次调用持有独立预算；多任务并发拨号互不干扰
/// （测试 `concurrent_dials_have_independent_budgets` 钉住）。
///
/// # Errors
/// 全部尝试失败（次数/预算任一先到）时返回 [`crate::retry::RetryError`]。
pub async fn dial_system_with_retry_budget(
    destination: &Destination,
    sockopt: &SocketOptions,
    attempts: u32,
    base_delay_ms: u64,
    budget: std::time::Duration,
) -> Result<Box<dyn Connection>, crate::retry::RetryError<io::Error>> {
    retry_dial_shared_budget(attempts, base_delay_ms, budget, || dial_system(destination, sockopt))
        .await
}

/// [`dial_system_with_retry_budget`] 的拨号接缝（模式同 [`dial_addr_list`] 的
/// `attempt`：生产传 [`dial_system`]，测试传可控假拨号钉预算分布）。
#[allow(
    clippy::disallowed_methods,
    reason = "共享预算的剩余窗口取时必须是 tokio::time::Instant（与截断尝试的 tokio timeout 面对齐，start_paused 测试才跟随虚拟钟）；本 crate 无 ctx.clock() 注入面 → 待 Dialer 接 Clock 端口后迁"
)]
async fn retry_dial_shared_budget<T, F, Fut>(
    attempts: u32,
    base_delay_ms: u64,
    budget: std::time::Duration,
    mut f: F,
) -> Result<T, crate::retry::RetryError<io::Error>>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let deadline = tokio::time::Instant::now() + budget;
    crate::retry::exponential_backoff_if(
        attempts,
        base_delay_ms,
        budget,
        || {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let attempt = f();
            async move {
                match tokio::time::timeout(remaining, attempt).await {
                    Ok(Ok(v)) => Ok(v),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "shared dial retry budget exhausted",
                    )),
                }
            }
        },
        |_: &io::Error| true,
    )
    .await
}

// ===== 辅助函数 =====

/// 把 `Destination` 转为 `SocketAddr`。切片1 仅处理 IP 地址。
///
/// Domain 类型返回 `InvalidInput` 错误（切片2 接入 LookupForIP 后支持）。
fn destination_to_socket_addr(dest: &Destination) -> io::Result<SocketAddr> {
    use xray_common::net::address::Address;
    let port = dest.port().value();
    match dest.address() {
        Address::IPv4(ip) => Ok(SocketAddr::new(IpAddr::V4(*ip), port)),
        Address::IPv6(ip) => Ok(SocketAddr::new(IpAddr::V6(*ip), port)),
        Address::Domain(domain) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "domain address {:?} not supported in slice-1 (DNS resolution is slice-2)",
                domain
            ),
        )),
    }
}

/// 平台特定的 `EINPROGRESS` 错误码。
///
/// - Unix-like（Linux/macOS/FreeBSD）：`libc::EINPROGRESS`（150 / 36 / 36）
/// - Windows：`WSAEWOULDBLOCK`（10035）
#[cfg(unix)]
fn libc_error_inprogress() -> i32 {
    // libc crate 不在 workspace，用硬编码值。
    // Linux: 115, macOS: 36, FreeBSD: 36
    #[cfg(target_os = "linux")]
    {
        115
    }
    #[cfg(target_os = "macos")]
    {
        36
    }
    #[cfg(target_os = "freebsd")]
    {
        36
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        150
    }
}

#[cfg(windows)]
fn libc_error_inprogress() -> i32 {
    // WSAEWOULDBLOCK
    10035
}

#[cfg(not(any(unix, windows)))]
fn libc_error_inprogress() -> i32 {
    150
}

/// Windows 环回拨号的「快速失败」socket 选项（对齐 Go `net/fd_windows.go:151-167`）。
///
/// Windows 对 `127.0.0.1` / `::1` 上**无人监听**的端口不是立刻返回 `WSAECONNREFUSED`，
/// 而是等一次 SYN 重传才交出失败结果（实测 2.03s：阻塞 `connect()`、非阻塞 connect +
/// `SO_ERROR` 自旋、tokio `writable()`、ConnectEx 四种形态全部 2.03s；同机 Go 裸
/// `syscall.Connect` 亦 2.03s）。Go `net.Dial` 只 0.5ms 的唯一原因就是它先给 socket
/// 打 `SIO_TCP_INITIAL_RTO`（`MaxSynRetransmissions` = 不重传）——与 AFD/tokio 无关。
///
/// 选项失败一律忽略：它只是优化，Go 同样不因它失败而放弃拨号（fd_windows.go:163-166）。
#[cfg(windows)]
mod win_loopback_fast_fail {
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::{SOCKET, WSAIoctl};

    /// `SIO_TCP_INITIAL_RTO = IOC_IN | IOC_VENDOR | 17`
    /// （Go `internal/syscall/windows/net_windows.go:22`）。
    const SIO_TCP_INITIAL_RTO: u32 = 0x9800_0011;
    /// `TCP_INITIAL_RTO_UNSPECIFIED_RTT`：沿用系统默认（或管理员覆盖）的初始 RTO。
    const UNSPECIFIED_RTT: u16 = u16::MAX;
    /// `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS = ^uint8(1)`：不重传 SYN（Win10 16299+）。
    const NO_SYN_RETRANSMISSIONS: u8 = u8::MAX - 1;
    /// Win10 16299 之前该字段是「重传次数」，`0xFE` 在那里等于重传 254 次；用 Go 注释里
    /// 的最小值 1 兜底。
    const MIN_SYN_RETRANSMISSIONS: u8 = 1;

    /// Win10 16299+ 才支持 `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS`
    /// （Go `internal/syscall/windows/version_windows.go:112-115`）。
    ///
    /// 版本源用 `RtlGetVersion`（手写声明）：该符号在 windows-sys 里属
    /// `Wdk::System::SystemServices`，为一行判断多拉两个 feature 不划算；
    /// `GetVersionEx` 会按 manifest 撒谎，不可用。
    static SUPPORTS_NO_SYN_RETRANSMISSIONS: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| {
            let mut info = OsVersionInfoW {
                size: std::mem::size_of::<OsVersionInfoW>() as u32,
                major: 0,
                minor: 0,
                build: 0,
                platform: 0,
                csd: [0; 128],
            };
            // RtlGetVersion 是唯一不受兼容性 shim 影响的版本查询（GetVersionEx 会按
            // manifest 撒谎）。
            // SAFETY: `info` 是已初始化的栈上 OSVERSIONINFOW，size 字段预置为本地结构体
            // 大小（RtlGetVersion 按此写入，绝不超过本结构体）；指针在本块内独占有效，
            // 返回后不再保留。函数无其他前置条件（不取句柄、不关资源）。
            let status = unsafe { RtlGetVersion(&mut info) };
            status == 0 && info.major >= 10 && info.build >= 16299
        });

    #[repr(C)]
    struct InitialRtoParameters {
        rtt: u16,
        max_syn_retransmissions: u8,
    }

    #[repr(C)]
    struct OsVersionInfoW {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform: u32,
        csd: [u16; 128],
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlGetVersion(info: *mut OsVersionInfoW) -> i32;
    }

    /// 关掉 SYN 重传等待。失败不影响拨号（最多退回平台默认的 2s 行为）。
    pub(super) fn apply(socket: &socket2::Socket) {
        let max_syn = if *SUPPORTS_NO_SYN_RETRANSMISSIONS {
            NO_SYN_RETRANSMISSIONS
        } else {
            MIN_SYN_RETRANSMISSIONS
        };
        let params =
            InitialRtoParameters { rtt: UNSPECIFIED_RTT, max_syn_retransmissions: max_syn };
        let mut out = 0u32;
        // SAFETY: socket 由调用方持有的有效 socket2::Socket（本块内不关闭）；输入缓冲
        // `params` 为栈上 POD 且长度按 size_of 精确传入，WSAIoctl 只读该长度；输出缓冲
        // 传空指针 + 长度 0，故 out 仅作 4 字节占位（不出参）；最后一个参数是事件句柄，
        // 传空 = 同步调用，无生命周期要求。
        let _ = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as SOCKET,
                SIO_TCP_INITIAL_RTO,
                (&raw const params).cast(),
                std::mem::size_of::<InitialRtoParameters>() as u32,
                std::ptr::null_mut(),
                0,
                &mut out,
                std::ptr::null_mut(),
                None,
            )
        };
    }
}

#[cfg(test)]
mod tests {
    // 历史布局：正式 item（DnsResolvingDialer/init_system_dialer 等）在测试模块之后，
    // 整体移动是大 diff 重构，保持现状。
    #![allow(clippy::items_after_test_module)]
    // 测试串行锁（HOOK/DNS_TEST_LOCK）guard 跨 await：#[tokio::test] 默认
    // current-thread runtime，测试体内无其他任务竞争该锁，无死锁面。
    #![allow(clippy::await_holding_lock)]

    use std::net::Ipv4Addr;

    use xray_common::net::{address::Address, port::Port};

    use super::*;

    fn localhost_dest(port: u16) -> Destination {
        Destination::tcp(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(port))
    }

    /// 取一个「刚释放」的本机 TCP 端口地址（bind :0 → drop）。
    ///
    /// 死端口探针（bd m5o6o）：同 binary 并发用例仍可能在其被 connect 前绑走该端口
    /// ⇒ 调用方按「意外连通」换新探针重试，断言不放宽。
    fn fresh_dead_local_addr() -> std::net::SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    }

    /// n8abk：重试链共享一份预算（非每次重置）。假拨号前 2 次立即拒绝（消耗退避
    /// 0+100ms），第 3 次挂起吃掉剩余预算。共享形态 = 3 次尝试后预算耗尽停止
    /// （总墙钟 ≈ budget）；每次重置形态 = 后续尝试各拿满 budget（总墙钟
    /// ≥ 3×budget），次数与耗时断言均可证伪。
    #[tokio::test]
    async fn retry_chain_shares_single_budget() {
        use std::{
            sync::atomic::{AtomicUsize, Ordering},
            time::{Duration, Instant},
        };

        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let budget = Duration::from_millis(900);
        let calls_c = std::sync::Arc::clone(&calls);
        let started = Instant::now();
        let err = match retry_dial_shared_budget(5, 100, budget, move || {
            let calls = std::sync::Arc::clone(&calls_c);
            async move {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                } else {
                    // 第 3 次起挂起：吃满剩余预算（真实黑洞拨号的确定性替身，
                    // 不依赖本机路由/防火墙行为）。
                    std::future::pending::<io::Result<Box<dyn Connection>>>().await
                }
            }
        })
        .await
        {
            Err(e) => e,
            Ok(_) => panic!("budget must exhaust while fake dial hangs"),
        };
        let elapsed = started.elapsed();

        // 次数断言是本测试的证伪核心：预算耗尽后环必须停止（退化为「每次重置」
        // 形态会烧满 5 次尝试）。
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "预算耗尽后必须停止重试（每次重置形态会烧满 5 次）"
        );
        assert_eq!(err.errors.len(), 2, "refused 相邻去重一条 + 超时一条");
        assert_eq!(err.errors[0].kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(err.errors[1].kind(), io::ErrorKind::TimedOut);
        // 共享形态 ≈ budget + 调度余量；每次重置形态下界 ≈ budget×3 + 退避 ≥ 2.7s。
        assert!(elapsed >= budget, "预算未生效: {elapsed:?}");
        assert!(elapsed < Duration::from_millis(2500), "预算未共享（每次重置形态）: {elapsed:?}");
    }

    /// n8abk：并发拨号各持独立预算池——一个任务的预算消耗不干扰另一个，两者都在
    /// 各自 budget 附近完成。串行化/共池形态（两任务分摊一份预算 → 各 ~300ms，
    /// 或排队 → ~1.2s）都会落进红区。
    #[tokio::test]
    async fn concurrent_dials_have_independent_budgets() {
        use std::time::{Duration, Instant};

        let budget = Duration::from_millis(600);
        let hang = || std::future::pending::<io::Result<Box<dyn Connection>>>();
        let started = Instant::now();
        let (r1, r2) = tokio::join!(
            retry_dial_shared_budget(3, 10, budget, hang),
            retry_dial_shared_budget(3, 10, budget, hang),
        );
        let elapsed = started.elapsed();

        assert!(r1.is_err() && r2.is_err(), "预算内未完成即须失败");
        // 共池分摊形态会提前于 budget 结束。
        assert!(elapsed >= budget, "预算未生效（被并发任务分摊）: {elapsed:?}");
        // 排队/串行形态会在 budget×2 附近结束。
        assert!(elapsed < Duration::from_millis(1000), "并发互相拖长: {elapsed:?}");
        let (e1, e2) = match (r1, r2) {
            (Err(e1), Err(e2)) => (e1, e2),
            _ => panic!("both dials must fail on budget exhaustion"),
        };
        assert_eq!(e1.errors.len(), 1);
        assert_eq!(e2.errors.len(), 1);
    }

    /// nd006：环回「端口无人监听」必须快速失败，且错误是真实拒绝而非拨号超时。
    ///
    /// Windows 默认要等一次 SYN 重传（实测 2.03s）才交出 `WSAECONNREFUSED`，Go 用
    /// `SIO_TCP_INITIAL_RTO` 关掉重传（见 [`win_loopback_fast_fail`]）。上限取宽松的
    /// 500ms：真回归是 ~2s，机器抖动远到不了。
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "测试：量拒绝拨号耗时")]
    async fn refused_connection_fails_fast_with_refused_error() {
        use std::time::{Duration, Instant};

        // 死端口探针（bd m5o6o）：若并发用例在释放后被抢到监听，dial 会意外 Ok；
        // 换新死端口重试，拒绝语义与耗时断言不变。
        for _ in 0..5 {
            let dead = fresh_dead_local_addr();
            let started = Instant::now();
            match DefaultSystemDialer::dial_tcp_raw(None, dead, Duration::from_secs(2), 0, false)
                .await
            {
                Ok(_conn) => continue, // 端口被并发用例抢到监听 → 换探针重试
                Err(err) => {
                    let elapsed = started.elapsed();
                    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "got: {err}");
                    assert!(
                        elapsed < Duration::from_millis(500),
                        "refused dial took {elapsed:?}（Windows 环回 SYN 重传没关掉？）"
                    );
                    return;
                },
            }
        }
        panic!("连续 5 个死端口探针都建立了连接（并发用例持续抢占临时端口）");
    }

    #[tokio::test]
    async fn default_dialer_connects_to_local_tcp_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let dest = localhost_dest(addr.port());
        let sockopt = SocketOptions::default();
        let dialer = DefaultSystemDialer::new();
        let result = dialer.dial(None, &dest, &sockopt).await;
        assert!(result.is_ok(), "dial failed: {:?}", result.err());
        accept_task.await.unwrap();
    }

    /// xqk4：多地址顺序回退——首地址不可达（closed port）→ 次地址（listener）连通。
    #[tokio::test]
    async fn dial_first_reachable_falls_back_to_second_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let accept_task = tokio::spawn(async move { listener.accept().await });
        // 死端口探针（bd m5o6o）：若并发用例抢到监听，本轮拨号会直接连到 dead 而非
        // good —— 换新死端口重试，仍要求最终连接落在 good。
        for _ in 0..5 {
            let dead = fresh_dead_local_addr();
            let conn = dial_first_reachable(None, &[dead, good], &SocketOptions::default())
                .await
                .expect("second address should connect after first refused");
            if conn.remote_addr().unwrap() == Some(dead) {
                continue; // 死端口被并发用例抢到监听 → 换探针重试
            }
            assert_eq!(conn.remote_addr().unwrap(), Some(good));
            accept_task.await.unwrap().unwrap();
            return;
        }
        panic!("连续 5 个死端口探针都被并发用例抢到监听，未能验证回退到 good");
    }

    /// T1（Go `dialParallel`，net/dial.go:585-655）：首地址静默丢包（connect 永不
    /// 返回）→ 另一族 [`FALLBACK_DELAY`] 后启动并胜出，整次拨号 < 3s。旧实现
    /// 每地址独占 16s，这里要等满 16s 才轮到第二个地址。
    #[tokio::test]
    async fn blackholed_first_addr_falls_through_fast() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let accept_task = tokio::spawn(async move { listener.accept().await });
        // 静默丢包地址（v6 文档网段）：假拨号永不返回，不依赖本机路由/防火墙行为。
        let blackhole: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let started = Instant::now();
        let (addr, stream) = dial_addr_list(
            &[blackhole, good],
            Instant::now() + DEFAULT_DIAL_TIMEOUT,
            |addr, _budget| async move {
                if addr == blackhole {
                    return std::future::pending::<io::Result<TcpStream>>().await;
                }
                DefaultSystemDialer::dial_tcp_raw(None, addr, DEFAULT_DIAL_TIMEOUT, 0, false).await
            },
        )
        .await
        .expect("reachable family should win while blackholed addr hangs");
        let elapsed = started.elapsed();
        assert_eq!(addr, good);
        drop(stream);
        assert!(elapsed < std::time::Duration::from_secs(3), "dial took {elapsed:?}, want < 3s");
        accept_task.await.unwrap().unwrap();
    }

    /// T1b（Go `partialDeadline`，net/dial.go:269-288）：同族多地址共享总预算，
    /// 首地址吃不满整个人 deadline（3s / 2 地址 = 1.5s），超时后立即推进。
    #[tokio::test]
    async fn blackholed_addr_does_not_eat_whole_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let accept_task = tokio::spawn(async move { listener.accept().await });
        let blackhole: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let budget = std::time::Duration::from_secs(3);
        let started = Instant::now();
        let (addr, stream) =
            dial_addr_list(&[blackhole, good], Instant::now() + budget, |addr, _| async move {
                if addr == blackhole {
                    return std::future::pending::<io::Result<TcpStream>>().await;
                }
                DefaultSystemDialer::dial_tcp_raw(None, addr, DEFAULT_DIAL_TIMEOUT, 0, false).await
            })
            .await
            .expect("second same-family address should connect");
        let elapsed = started.elapsed();
        assert_eq!(addr, good);
        drop(stream);
        assert!(
            elapsed >= std::time::Duration::from_millis(1400),
            "首地址未被分片超时截断: {elapsed:?}"
        );
        assert!(elapsed < budget, "整体超出预算: {elapsed:?}");
        accept_task.await.unwrap().unwrap();
    }

    /// T2：全部地址失败时错误串含**每个尝试过的地址**（可观测性）。
    #[tokio::test]
    async fn all_addresses_failed_error_lists_every_addr() {
        // 两个**同时持有**的 socket 端口（先都 bind，拿到互不相同的端口，再一起释放
        // ⇒ 释放后才无人监听）。不能「bind → 取地址 → 立刻 drop → 再 bind」：那样第二次
        // bind 可以直接复用刚释放的同一端口，`assert_ne!` 偶发失败。
        // 死端口探针（bd m5o6o）：释放后被并发用例抢到监听 ⇒ dial 会 Ok，换一对新死端口重试。
        for _ in 0..5 {
            let l0 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addrs = [l0.local_addr().unwrap(), l1.local_addr().unwrap()];
            assert_ne!(addrs[0], addrs[1]);
            drop(l0);
            drop(l1);
            let err = match dial_first_reachable(None, &addrs, &SocketOptions::default()).await {
                Ok(_) => continue, // 其中一个端口被并发用例抢到监听 → 换一对探针重试
                Err(e) => e,
            };
            let msg = err.to_string();
            for addr in addrs {
                assert!(msg.contains(&addr.to_string()), "missing {addr} in: {msg}");
            }
            return;
        }
        panic!("连续 5 对死端口探针都建立了连接（并发用例持续抢占临时端口）");
    }

    /// r7v5f：系统解析纳入整次拨号预算——悬挂解析在 **调用方传入的** deadline 到达时
    /// 报拨号超时（与拨号超时同 kind 同文案），不新造第三套错误。
    ///
    /// elapsed **精确等于**传入的 1s，而非 `DEFAULT_DIAL_TIMEOUT`：把
    /// `timeout_at(deadline, ..)` 改成 `timeout(DEFAULT_DIAL_TIMEOUT, ..)`（解析另起
    /// 一份 16s 预算，正是本票要防的回归）时该断言必红。外层 5s 虚拟超时是兜底：删掉
    /// `timeout_at` 直接 await 时用例在 5s 断言失败，而不是挂到 CI 作业超时
    /// （`timeout-minutes: 240`）。
    #[tokio::test(start_paused = true)]
    async fn resolve_within_bounds_hung_lookup_with_dial_timeout() {
        let started = Instant::now();
        let deadline = started + std::time::Duration::from_secs(1);
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            resolve_within(std::future::pending::<io::Result<Vec<SocketAddr>>>(), deadline),
        )
        .await;
        assert_eq!(
            started.elapsed(),
            std::time::Duration::from_secs(1),
            "悬挂解析未在调用方传入的 deadline 处返回：解析不得另起预算"
        );
        let err = outcome
            .expect("deadline 包装缺失：解析未受预算约束")
            .expect_err("悬挂解析必须在 deadline 处超时");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), "dial timeout");
    }

    /// r7v5f：解析立即完成 → 地址原值透传（超时包装不改语义）。
    #[tokio::test]
    async fn resolve_within_passes_through_resolved_addrs() {
        let want: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let got = resolve_within(async { Ok([want]) }, Instant::now() + DEFAULT_DIAL_TIMEOUT)
            .await
            .expect("立即完成的解析应透传");
        assert_eq!(got, vec![want]);
    }

    #[test]
    fn partial_deadline_shares_remaining_budget() {
        use std::time::Duration;
        let now = Instant::now();
        let deadline = now + Duration::from_secs(16);
        assert_eq!(partial_deadline(now, deadline, 4).unwrap(), now + Duration::from_secs(4));
        // 均分值低于 2s 下限 → 取下限
        assert_eq!(partial_deadline(now, deadline, 16).unwrap(), now + Duration::from_secs(2));
        // 剩余本身不足下限 → 用剩余
        let near = now + Duration::from_secs(1);
        assert_eq!(partial_deadline(now, near, 4).unwrap(), near);
        // 预算已耗尽 → 报超时（不再尝试）
        assert!(partial_deadline(deadline, deadline, 1).is_err());
    }

    #[tokio::test]
    async fn default_dialer_resolves_domain_address() {
        // 域名不再被拒绝——dialer 会尝试 tokio DNS 解析。
        // 在无网环境中解析可能失败（NotFound），但不应该是 InvalidInput "domain not supported"。
        let dest = Destination::tcp(Address::new_domain("nonexistent.invalid"), Port::new(80));
        let sockopt = SocketOptions::default();
        let dialer = DefaultSystemDialer::new();
        let result = dialer.dial(None, &dest, &sockopt).await;
        match result {
            Err(err) => {
                // .invalid 域名 DNS 解析必失败，但错误不应是 InvalidInput（domain rejected）
                assert_ne!(
                    err.kind(),
                    io::ErrorKind::InvalidInput,
                    "domain should not be rejected"
                );
            },
            Ok(conn) => {
                drop(conn);
            },
        }
    }

    #[test]
    fn effective_default_is_default_dialer() {
        let lock = effective().read();
        assert!(lock.dest_ip_address().is_none());
    }

    /// 同进程并行用例（`happy_eyeballs` / `sockopt` 等）不持锁地往同一张进程级表注册，
    /// 「读前长度 → 注册 → 读后长度」窗口内长度可变（bd k3yih R4）。兄弟注册只追加不删除
    /// ⇒ 稳定轮的判据是「读后表 == 读前表 ++ [本条目]」（按 `Arc` 身份逐项比对）；有界重试
    /// 到该式成立，超限显式失败——多推 / 漏推 / 顶掉既有条目在任何一轮都不成立，仍能抓回归。
    #[test]
    fn register_controller_appends_to_list() {
        const ATTEMPTS: usize = 200;
        for attempt in 1..=ATTEMPTS {
            let controller: DialerController =
                Arc::new(|_socket: &Socket2, _dest: &SocketAddr| Ok(()));
            let before = registered_controllers();
            register_dialer_controller(Arc::clone(&controller)).unwrap();
            let after = registered_controllers();
            let appended = after.len() == before.len() + 1
                && after.iter().zip(&before).all(|(a, b)| Arc::ptr_eq(a, b))
                && after.last().is_some_and(|last| Arc::ptr_eq(last, &controller));
            if appended {
                return;
            }
            if attempt == ATTEMPTS {
                panic!(
                    "注册后表不是「读前表 ++ [本条目]」（连续 {ATTEMPTS} 轮都有兄弟用例插队，或注册面回归）：\
                     读前 {} 条 / 读后 {} 条",
                    before.len(),
                    after.len()
                );
            }
        }
    }

    #[tokio::test]
    async fn controllers_run_pre_connect_with_destination() {
        // loopback 目标：controller 在 connect 前被调用且拿到 dest；绑不绑由
        // controller 决策（TUN 侧跳 loopback），dialer 只负责传递（Go handler.go:145）。
        // 端口大概率关闭，connect 失败可接受——断言的是 controller 已先运行。
        static SAW: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        // 端口取 ephemeral 范围之外（Linux 32768-60999 / Windows 49152-65535）：
        // controller 是进程级注册，若用临时端口范围会被别的测试随机撞上。
        const PROBE_PORT: u16 = 1;
        register_dialer_controller(Arc::new(|_socket: &Socket2, dest: &SocketAddr| {
            if dest.port() == PROBE_PORT {
                SAW.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(())
        }))
        .unwrap();
        let dest: SocketAddr = format!("127.0.0.1:{PROBE_PORT}").parse().unwrap();
        let _ = DefaultSystemDialer::dial_tcp_raw(
            None,
            dest,
            std::time::Duration::from_millis(500),
            0,
            false,
        )
        .await;
        assert_eq!(SAW.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn controller_error_aborts_dial() {
        // controller 失败 = 拨号失败（Go system_dialer.go:137-141 同语义）。
        // 只对魔数端口生效，避免污染同进程并行测试的其他拨号；端口取 ephemeral
        // 范围之外（Linux 32768-60999 / Windows 49152-65535），否则会被随机撞上。
        const PROBE_PORT: u16 = 2;
        register_dialer_controller(Arc::new(|_socket: &Socket2, dest: &SocketAddr| {
            if dest.port() == PROBE_PORT {
                return Err(io::Error::other("controller boom"));
            }
            Ok(())
        }))
        .unwrap();
        let dest: SocketAddr = format!("127.0.0.1:{PROBE_PORT}").parse().unwrap();
        let err = DefaultSystemDialer::dial_tcp_raw(
            None,
            dest,
            std::time::Duration::from_millis(500),
            0,
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("controller boom"), "got: {err}");
    }

    #[tokio::test]
    async fn dial_system_uses_effective_dialer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let dest = localhost_dest(addr.port());
        let sockopt = SocketOptions::default();
        let result = dial_system(&dest, &sockopt).await;
        assert!(result.is_ok());
        accept_task.await.unwrap();
    }

    #[test]
    fn default_dial_timeout_is_16_seconds() {
        assert_eq!(DEFAULT_DIAL_TIMEOUT, std::time::Duration::from_secs(16));
    }

    #[test]
    fn destination_to_socket_addr_ipv4() {
        let dest = Destination::tcp(Address::IPv4(Ipv4Addr::new(1, 2, 3, 4)), Port::new(8080));
        let addr = destination_to_socket_addr(&dest).unwrap();
        assert_eq!(addr.port(), 8080);
        assert_eq!(addr.ip().to_string(), "1.2.3.4");
    }

    #[test]
    fn destination_to_socket_addr_rejects_domain() {
        let dest = Destination::tcp(Address::new_domain("test.com"), Port::new(443));
        assert!(destination_to_socket_addr(&dest).is_err());
    }

    #[test]
    fn send_through_spec_resolve_forms() {
        let fixed: IpAddr = "192.168.1.5".parse().unwrap();
        assert_eq!(SendThroughSpec::Fixed(fixed).resolve(), Some(fixed));
        // origin/srcip 无会话上下文 → 不 bind（等价 Go inbound 无效分支）
        assert_eq!(SendThroughSpec::Origin.resolve(), None);
        assert_eq!(SendThroughSpec::SrcIp.resolve(), None);
    }

    #[test]
    fn send_through_spec_cidr_random_within_subnet() {
        let base: IpAddr = "10.0.0.0".parse().unwrap();
        for _ in 0..64 {
            let ip = SendThroughSpec::Cidr { base, prefix: 24 }.resolve().unwrap();
            let o = match ip {
                IpAddr::V4(v4) => v4.octets(),
                _ => panic!("cidr base v4 should resolve v4"),
            };
            assert_eq!(&o[..3], &[10, 0, 0][..], "10.0.0.0/24 内：{ip}");
        }
        let base6: IpAddr = "fd00::".parse().unwrap();
        let ip6 = SendThroughSpec::Cidr { base: base6, prefix: 120 }.resolve().unwrap();
        assert!(ip6.is_ipv6());
        // 非法前缀 → None
        assert_eq!(random_ip_in_cidr(base, 33), None);
        assert_eq!(random_ip_in_cidr(base6, 129), None);
    }

    /// bd 7zc：DIAL_SRC scope 内 dial_system 以指定源 IP bind（对齐 Go
    /// system_dialer.go:103-110 dialer.LocalAddr）。127.0.0.2 是 loopback /8
    /// 内非默认源——未生效时 OS 默认源是 127.0.0.1，断言有区分度。
    #[tokio::test]
    async fn dial_system_binds_dial_src_as_source_ip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer_ip = Arc::new(parking_lot::Mutex::new(None::<IpAddr>));
        let recorder = Arc::clone(&peer_ip);
        #[allow(clippy::disallowed_methods, reason = "测试：accept+peer 记录任务")]
        let accept_task = tokio::spawn(async move {
            let (_sock, peer) = listener.accept().await.unwrap();
            *recorder.lock() = Some(peer.ip());
        });
        let dest = localhost_dest(addr.port());
        let sockopt = SocketOptions::default();
        // macOS/FreeBSD lo0 默认只配 127.0.0.1（127/8 全段仅 Linux 隐式可用，
        // bind 127.0.0.2 AddrNotAvailable）——平台感知退化 127.0.0.1，断言跟随
        // （与 freedom UDP sendThrough 同族修法）；Linux 保留 127.0.0.2 的
        // 区分度（未生效时 OS 默认源是 127.0.0.1）。
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let src: IpAddr = "127.0.0.1".parse().unwrap();
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        let src: IpAddr = "127.0.0.2".parse().unwrap();
        let conn = DIAL_SRC
            .scope(Some(src), dial_system(&dest, &sockopt))
            .await
            .expect("dial with DIAL_SRC should succeed");
        drop(conn);
        accept_task.await.unwrap();
        assert_eq!(*peer_ip.lock(), Some(src));
    }

    /// bd 7zc：源地址族与目标不符 → 拨号错误（对齐 Go net.Dialer 在
    /// LocalAddr bind 失败时直接返回错误，不静默回退）。环境无 IPv6
    /// loopback 时跳过。
    #[tokio::test]
    async fn dial_system_family_mismatch_v4_src_v6_dest_fails() {
        let listener = match tokio::net::TcpListener::bind("[::1]:0").await {
            Ok(l) => l,
            Err(_) => return,
        };
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let _accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let dest = Destination::tcp(
            xray_common::net::address::Address::IPv6(std::net::Ipv6Addr::LOCALHOST),
            Port::new(addr.port()),
        );
        let sockopt = SocketOptions::default();
        let v4_src: IpAddr = "127.0.0.2".parse().unwrap();
        let result = DIAL_SRC.scope(Some(v4_src), dial_system(&dest, &sockopt)).await;
        assert!(result.is_err(), "v4 源 + v6 目标应拨号失败（对齐 Go）");
    }

    // ===== DialerProxy（bd enk）=====

    /// 钩子测试共享锁：全局静态钩子需要串行设置/清除。
    static HOOK_TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    /// dialerProxy 设置但无钩子（无 outbound manager）→ 报错（Go dialer.go:271-272）。
    #[tokio::test]
    async fn dial_system_dialer_proxy_without_hook_errors() {
        let _guard = HOOK_TEST_LOCK.lock();
        clear_dialer_proxy_hook();
        let sockopt =
            SocketOptions { dialer_proxy: "proxy-out".into(), ..SocketOptions::default() };
        let dest = Destination::tcp(
            xray_common::net::address::Address::from_ipv4_bytes([127, 0, 0, 1]),
            xray_common::net::port::Port::new(1),
        );
        let err = match dial_system(&dest, &sockopt).await {
            Err(e) => e,
            Ok(_) => panic!("dialerProxy without hook should fail"),
        };
        assert!(err.to_string().contains("no outbound manager"), "unexpected error: {err}");
    }

    /// dialerProxy 设置 + 钩子 → 连接经钩子建立（tag 透传，Go dialer.go:274-278）。
    #[tokio::test]
    async fn dial_system_dialer_proxy_routes_via_hook() {
        use std::sync::Arc as StdArc;
        let _guard = HOOK_TEST_LOCK.lock();
        let seen: StdArc<parking_lot::Mutex<Vec<(String, u16)>>> =
            StdArc::new(parking_lot::Mutex::new(Vec::new()));
        let seen_hook = Arc::clone(&seen);
        set_dialer_proxy_hook(Arc::new(
            move |tag: &str, dest: &Destination, _chain: &DialerProxyChain| {
                let tag = tag.to_string();
                let port = dest.port().value();
                let seen = Arc::clone(&seen_hook);
                Box::pin(async move {
                    seen.lock().push((tag, port));
                    let (client, _server) = tokio::io::duplex(64);
                    Ok(Box::new(crate::connection::DuplexConnection::new(client))
                        as Box<dyn Connection>)
                })
            },
        ));
        let sockopt =
            SocketOptions { dialer_proxy: "socks-out".into(), ..SocketOptions::default() };
        let dest = Destination::tcp(
            xray_common::net::address::Address::from_ipv4_bytes([127, 0, 0, 1]),
            xray_common::net::port::Port::new(8080),
        );
        let conn = dial_system(&dest, &sockopt).await.expect("hook dial ok");
        drop(conn);
        assert_eq!(
            seen.lock().as_slice(),
            &[("socks-out".to_string(), 8080)],
            "hook should receive tag and dest"
        );
        clear_dialer_proxy_hook();
    }

    /// bd q1p5z：dispatch scope 的实例钩子优先于进程级兼容槽；scope 内 `None`
    /// 为权威（不得回退进程级槽——那会借到别的实例的出站表）。scope 外保持
    /// 迁移前行为（读进程级槽）。
    #[tokio::test]
    async fn dial_system_prefers_scoped_hook_over_process_slot() {
        use std::sync::Arc as StdArc;
        let _guard = HOOK_TEST_LOCK.lock();
        let sockopt =
            SocketOptions { dialer_proxy: "socks-out".into(), ..SocketOptions::default() };
        let dest = Destination::tcp(
            xray_common::net::address::Address::from_ipv4_bytes([127, 0, 0, 1]),
            xray_common::net::port::Port::new(8080),
        );

        let global_calls = StdArc::new(parking_lot::Mutex::new(0usize));
        let g = StdArc::clone(&global_calls);
        set_dialer_proxy_hook(Arc::new(
            move |_tag: &str, _dest: &Destination, _chain: &DialerProxyChain| {
                let g = StdArc::clone(&g);
                Box::pin(async move {
                    *g.lock() += 1;
                    Err::<Box<dyn Connection>, io::Error>(io::Error::other("process fallback hit"))
                })
            },
        ));

        // scope Some：实例钩子生效，进程级槽零触达。
        let scoped: DialerProxyHook =
            Arc::new(|_tag: &str, _dest: &Destination, _chain: &DialerProxyChain| {
                Box::pin(async {
                    let (client, _server) = tokio::io::duplex(64);
                    Ok(Box::new(crate::connection::DuplexConnection::new(client))
                        as Box<dyn Connection>)
                })
            });
        DIALER_PROXY
            .scope(Some(Arc::clone(&scoped)), dial_system(&dest, &sockopt))
            .await
            .expect("scoped hook dial ok");
        assert_eq!(*global_calls.lock(), 0, "scope 内不得触达进程级兼容槽");

        // scope None：权威为空 → fail-visible，不回退进程级槽。
        let err = match DIALER_PROXY.scope(None, dial_system(&dest, &sockopt)).await {
            Err(e) => e,
            Ok(_) => panic!("scoped None must fail instead of borrowing the process slot"),
        };
        assert!(err.to_string().contains("no outbound manager"), "unexpected error: {err}");
        assert_eq!(*global_calls.lock(), 0, "scope 内 None 不得回退进程级兼容槽");

        // scope 外：进程级兼容槽生效（迁移前行为）。
        let err = match dial_system(&dest, &sockopt).await {
            Err(e) => e,
            Ok(_) => panic!("process slot hook must be reached outside any dispatch scope"),
        };
        assert!(err.to_string().contains("process fallback hit"), "unexpected error: {err}");
        assert_eq!(*global_calls.lock(), 1);

        clear_dialer_proxy_hook();
    }

    // ===== 显式拨号上下文（#555）=====

    /// 测试钩子看到的 `(tag, 继承链路径)` 记录。
    type SeenHops = Arc<parking_lot::Mutex<Vec<(String, Vec<String>)>>>;

    /// 记录 `(tag, 继承链路径)` 的拨号钩子。
    fn recording_hook(seen: SeenHops) -> DialerProxyHook {
        Arc::new(move |tag: &str, _dest: &Destination, chain: &DialerProxyChain| {
            let record = (tag.to_string(), chain.path().to_vec());
            let seen = Arc::clone(&seen);
            Box::pin(async move {
                seen.lock().push(record);
                let (client, _server) = tokio::io::duplex(64);
                Ok(Box::new(crate::connection::DuplexConnection::new(client))
                    as Box<dyn Connection>)
            })
        })
    }

    /// 触达计数钩子。
    fn counting_hook(calls: Arc<std::sync::atomic::AtomicUsize>) -> DialerProxyHook {
        Arc::new(move |_tag: &str, _dest: &Destination, _chain: &DialerProxyChain| {
            let calls = Arc::clone(&calls);
            Box::pin(async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (client, _server) = tokio::io::duplex(64);
                Ok(Box::new(crate::connection::DuplexConnection::new(client))
                    as Box<dyn Connection>)
            })
        })
    }

    fn probe_dest() -> Destination {
        Destination::tcp(
            xray_common::net::address::Address::from_ipv4_bytes([127, 0, 0, 1]),
            xray_common::net::port::Port::new(8080),
        )
    }

    /// #555：两条并发拨号各带自己的 DialerProxy 意图（独立钩子 + 独立链），
    /// 互不串扰——显式上下文不共享环境态。
    #[tokio::test]
    async fn concurrent_dials_with_distinct_contexts_do_not_cross_talk() {
        let seen_a = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen_b = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let ctx_a = DialContext::new(Some(recording_hook(Arc::clone(&seen_a))));
        let ctx_b = DialContext::new(Some(recording_hook(Arc::clone(&seen_b))));
        let dest = probe_dest();
        let sockopt_a = SocketOptions { dialer_proxy: "a-hop".into(), ..SocketOptions::default() };
        let sockopt_b = SocketOptions { dialer_proxy: "b-hop".into(), ..SocketOptions::default() };

        let (ra, rb) = tokio::join!(
            dial_system_with_context(&dest, &sockopt_a, &ctx_a),
            dial_system_with_context(&dest, &sockopt_b, &ctx_b),
        );
        ra.expect("dial A ok");
        rb.expect("dial B ok");

        assert_eq!(
            seen_a.lock().as_slice(),
            &[("a-hop".to_string(), vec!["a-hop".to_string()])],
            "A 只能见到自己的 DialerProxy 意图与链"
        );
        assert_eq!(
            seen_b.lock().as_slice(),
            &[("b-hop".to_string(), vec!["b-hop".to_string()])],
            "B 只能见到自己的 DialerProxy 意图与链"
        );
    }

    /// #555 对照：`sockopt.dialerProxy` 为空时不触达钩子，直连真实生效。
    #[tokio::test]
    async fn context_without_dialer_proxy_dials_direct() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ctx = DialContext::new(Some(counting_hook(Arc::clone(&calls))));

        let conn =
            dial_system_with_context(&localhost_dest(addr.port()), &SocketOptions::default(), &ctx)
                .await
                .expect("direct dial ok");
        drop(conn);
        accept_task.await.unwrap();
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "无 dialerProxy 不得触达钩子"
        );
    }

    /// #555：重入已访问 tag 在调用钩子**之前**拒绝，错误带完整路径
    /// （`A -> B -> A` 不多派发一次 handler）。
    #[tokio::test]
    async fn context_rejects_revisited_tag_before_invoking_hook() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ctx = DialContext::new(Some(counting_hook(Arc::clone(&calls))))
            .with_chain(DialerProxyChain::resume(vec!["a".to_string(), "b".to_string()]));
        let sockopt = SocketOptions { dialer_proxy: "a".into(), ..SocketOptions::default() };

        let err = match dial_system_with_context(&probe_dest(), &sockopt, &ctx).await {
            Err(e) => e,
            Ok(_) => panic!("revisited tag on one chain must fail"),
        };
        assert_eq!(err.to_string(), "dialerProxy cycle detected: a -> b -> a");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0, "环必须在钩子/派发之前拦截");
    }

    /// #555：深度预算耗尽显式失败，错误带完整路径。
    #[tokio::test]
    async fn context_exhausted_depth_budget_fails_with_full_path() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let path: Vec<String> = (0..DIALER_PROXY_MAX_DEPTH).map(|i| format!("hop-{i}")).collect();
        let ctx = DialContext::new(Some(counting_hook(Arc::clone(&calls))))
            .with_chain(DialerProxyChain::resume(path));
        let sockopt = SocketOptions { dialer_proxy: "overflow".into(), ..SocketOptions::default() };

        let err = match dial_system_with_context(&probe_dest(), &sockopt, &ctx).await {
            Err(e) => e,
            Ok(_) => panic!("depth budget exhaustion must fail"),
        };
        let msg = err.to_string();
        assert!(msg.contains("depth budget exhausted"), "{msg}");
        let last = format!("hop-{} -> overflow", DIALER_PROXY_MAX_DEPTH - 1);
        assert!(msg.contains(&last), "错误须带完整路径，缺 `{last}`：{msg}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0, "超深度必须在钩子之前拦截");
    }

    /// #555：显式上下文无钩子时 dialerProxy 拨号 fail-visible，**不**回退
    /// 环境态（dispatch scope / 进程级兼容槽）——那会借到别的实例的出站表。
    #[tokio::test]
    async fn context_without_hook_does_not_read_ambient_state() {
        let _guard = HOOK_TEST_LOCK.lock();
        let ambient_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let slot_hook = counting_hook(Arc::clone(&ambient_calls));
        set_dialer_proxy_hook(Arc::clone(&slot_hook));

        let sockopt = SocketOptions { dialer_proxy: "any-hop".into(), ..SocketOptions::default() };
        let ctx = DialContext::direct();
        let dest = probe_dest();
        let err = match DIALER_PROXY
            .scope(Some(slot_hook), dial_system_with_context(&dest, &sockopt, &ctx))
            .await
        {
            Err(e) => e,
            Ok(_) => panic!("explicit context without hook must fail"),
        };
        assert!(err.to_string().contains("no outbound manager"), "unexpected error: {err}");
        assert_eq!(
            ambient_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "显式上下文不得借环境态钩子（scope 内的与进程级的都不许）"
        );

        clear_dialer_proxy_hook();
    }

    // ===== LookupForIP / checkAddressPortStrategy（bd 5y8）=====

    /// 全局 DNS 客户端测试锁（全局静态需串行设置/清除）。
    static DNS_TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    /// 记录查询参数的假 DNS 客户端：按脚本返回结果。
    struct FakeDns {
        /// 每次查询记录 (domain, ipv4_enable, ipv6_enable)。
        seen: parking_lot::Mutex<Vec<(String, bool, bool)>>,
        /// 依次返回的结果。
        script: parking_lot::Mutex<Vec<Result<Vec<IpAddr>, xray_features::dns::DnsError>>>,
    }

    impl FakeDns {
        fn new(script: Vec<Result<Vec<IpAddr>, xray_features::dns::DnsError>>) -> Arc<Self> {
            Arc::new(Self {
                seen: parking_lot::Mutex::new(Vec::new()),
                script: parking_lot::Mutex::new(script),
            })
        }
    }

    #[async_trait::async_trait]
    impl DnsClient for FakeDns {
        async fn lookup_ip(
            &self,
            domain: &str,
            option: IpOption,
        ) -> Result<(Vec<IpAddr>, u32), xray_features::dns::DnsError> {
            self.seen.lock().push((domain.to_string(), option.ipv4_enable, option.ipv6_enable));
            match self.script.lock().remove(0) {
                Ok(ips) => Ok((ips, 60)),
                Err(e) => Err(e),
            }
        }
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    /// 未注入 DNS 客户端 → "DNS client not initialized"（Go dialer.go:88-90）。
    #[tokio::test]
    async fn lookup_for_ip_without_client_errors() {
        let _guard = DNS_TEST_LOCK.lock();
        set_dns_client(None);
        let err = lookup_for_ip("example.com", DomainStrategy::UseIP, None).await.unwrap_err();
        assert!(err.to_string().contains("DNS client not initialized"), "got: {err}");
    }

    /// IPOption 计算：UseIP（prefer both）→ v4+v6；UseIPv4v6 → 仅 v4 首查
    /// （Go dialer.go:92-95）。
    #[tokio::test]
    async fn lookup_for_ip_ip_option_by_strategy() {
        let _guard = DNS_TEST_LOCK.lock();
        let fake = FakeDns::new(vec![Ok(vec![v4(1, 1, 1, 1)])]);
        set_dns_client(Some(fake.clone() as Arc<dyn DnsClient>));

        lookup_for_ip("example.com", DomainStrategy::UseIP, None).await.unwrap();
        assert_eq!(fake.seen.lock().as_slice(), &[("example.com".into(), true, true)]);

        let fake = FakeDns::new(vec![Ok(vec![v4(1, 1, 1, 1)])]);
        set_dns_client(Some(fake.clone() as Arc<dyn DnsClient>));
        lookup_for_ip("example.com", DomainStrategy::UseIPv4, None).await.unwrap();
        assert_eq!(fake.seen.lock().as_slice(), &[("example.com".into(), true, false)]);
        set_dns_client(None);
    }

    /// localAddr 家族约束：v4 源 + UseIPv4v6 → 仅 v4 使能（Go dialer.go:93）。
    #[tokio::test]
    async fn lookup_for_ip_local_addr_constrains_family() {
        let _guard = DNS_TEST_LOCK.lock();
        let fake = FakeDns::new(vec![Ok(vec![v4(1, 1, 1, 1)])]);
        set_dns_client(Some(fake.clone() as Arc<dyn DnsClient>));
        lookup_for_ip("example.com", DomainStrategy::UseIPv4v6, Some(v4(192, 168, 1, 1)))
            .await
            .unwrap();
        // v4 源：v6 使能仅当 prefer_v6||fallback_v6——UseIPv4v6 二者皆否。
        assert_eq!(fake.seen.lock().as_slice(), &[("example.com".into(), true, false)]);
        set_dns_client(None);
    }

    /// 回退解析：首查空 + UseIPv4v6（fallback v6）→ 二查 v6 only（dialer.go:96-103）。
    #[tokio::test]
    async fn lookup_for_ip_falls_back_on_empty() {
        let _guard = DNS_TEST_LOCK.lock();
        let fake = FakeDns::new(vec![
            Ok(Vec::new()), // 首查空
            Ok(vec![IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)]),
        ]);
        set_dns_client(Some(fake.clone() as Arc<dyn DnsClient>));
        let ips = lookup_for_ip("example.com", DomainStrategy::UseIPv4v6, None).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)]);
        assert_eq!(
            fake.seen.lock().as_slice(),
            &[("example.com".into(), true, false), ("example.com".into(), false, true),]
        );
        set_dns_client(None);
    }

    /// 成功但 0 IP 且无回退 → EmptyResponse 错误（dialer.go:105-107）。
    #[tokio::test]
    async fn lookup_for_ip_empty_response_errors() {
        let _guard = DNS_TEST_LOCK.lock();
        let fake = FakeDns::new(vec![Ok(Vec::new())]);
        set_dns_client(Some(fake as Arc<dyn DnsClient>));
        let err = lookup_for_ip("example.com", DomainStrategy::UseIP, None).await.unwrap_err();
        assert!(err.to_string().contains("empty DNS response"), "got: {err}");
        set_dns_client(None);
    }

    /// GH #712：实例作用域内的 DNS 客户端**权威**——Some 覆盖进程级兼容槽，
    /// None 不得回退兼容槽（防跨实例借解析器）；显式 ctx 也不读环境态。
    #[tokio::test]
    async fn scoped_dns_client_overrides_process_slot_and_none_is_authoritative() {
        let _guard = DNS_TEST_LOCK.lock();
        let global = FakeDns::new(vec![Ok(vec![v4(9, 9, 9, 9)])]);
        set_dns_client(Some(global.clone() as Arc<dyn DnsClient>));

        let scoped = FakeDns::new(vec![Ok(vec![v4(1, 2, 3, 4)])]);
        let ips = SYSTEM_DNS_CLIENT
            .scope(
                Some(scoped.clone() as Arc<dyn DnsClient>),
                lookup_for_ip("Scoped.Example.COM", DomainStrategy::UseIPv4, None),
            )
            .await
            .unwrap();
        assert_eq!(ips, vec![v4(1, 2, 3, 4)], "作用域内用实例客户端");
        assert_eq!(
            scoped.seen.lock().as_slice(),
            &[("Scoped.Example.COM".into(), true, false)],
            "域名原样传递 + Go IPOption 策略"
        );
        assert!(global.seen.lock().is_empty(), "作用域内不得触达进程级兼容槽");

        let err = SYSTEM_DNS_CLIENT
            .scope(None, lookup_for_ip("example.com", DomainStrategy::UseIPv4, None))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("DNS client not initialized"), "got: {err}");
        assert!(global.seen.lock().is_empty(), "作用域内 None 不得回退兼容槽");

        // 显式 DialContext：客户端只来自上下文，不读环境态（这里兼容槽有值）。
        let explicit = FakeDns::new(vec![Ok(vec![v4(5, 6, 7, 8)])]);
        let ctx =
            DialContext::direct().with_dns_client(Some(explicit.clone() as Arc<dyn DnsClient>));
        let client = ctx.dns_client().map(|c| &**c);
        let ips =
            lookup_for_ip_with(client, "ctx.example", DomainStrategy::UseIP, None).await.unwrap();
        assert_eq!(ips, vec![v4(5, 6, 7, 8)]);
        assert!(global.seen.lock().is_empty());
        let no_client = DialContext::direct();
        assert!(no_client.dns_client().is_none());
        assert!(global.seen.lock().is_empty());

        set_dns_client(None);
    }

    /// 假 SRV/TXT resolver。
    struct FakeSrvTxt {
        srv: Vec<(String, u16)>,
        txt: Vec<String>,
    }

    #[async_trait::async_trait]
    impl SrvTxtResolver for FakeSrvTxt {
        async fn lookup_srv(&self, _s: &str, _p: &str, _n: &str) -> io::Result<Vec<(String, u16)>> {
            Ok(self.srv.clone())
        }

        async fn lookup_txt(&self, _n: &str) -> io::Result<Vec<String>> {
            Ok(self.txt.clone())
        }
    }

    fn aps_sockopt(s: AddressPortStrategy) -> SocketOptions {
        SocketOptions { address_port_strategy: s, ..Default::default() }
    }

    /// None 策略 / IP 目标 → 不覆盖（Go dialer.go:139-141/174-176）。
    #[tokio::test]
    async fn aps_none_and_ip_dest_no_override() {
        let resolver = FakeSrvTxt { srv: vec![], txt: vec![] };
        let dest = Destination::tcp(Address::new_domain("example.com"), Port::new(80));
        assert!(
            check_address_port_strategy_with(
                &resolver,
                &dest,
                &aps_sockopt(AddressPortStrategy::None)
            )
            .await
            .unwrap()
            .is_none()
        );

        let dest = Destination::tcp(Address::from_ipv4_bytes([1, 2, 3, 4]), Port::new(80));
        assert!(
            check_address_port_strategy_with(
                &resolver,
                &dest,
                &aps_sockopt(AddressPortStrategy::SrvPortAndAddress)
            )
            .await
            .unwrap()
            .is_none()
        );
    }

    /// SrvPortAndAddress：端口+地址均覆盖；下划线前缀剥除后查询（dialer.go:178-195）。
    #[tokio::test]
    async fn aps_srv_port_and_address() {
        let resolver = FakeSrvTxt { srv: vec![("srv.example.com".into(), 8443)], txt: vec![] };
        let dest = Destination::tcp(Address::new_domain("_sip._tcp.example.com"), Port::new(5060));
        let new_dest = check_address_port_strategy_with(
            &resolver,
            &dest,
            &aps_sockopt(AddressPortStrategy::SrvPortAndAddress),
        )
        .await
        .unwrap()
        .expect("should override");
        assert_eq!(new_dest.port().value(), 8443);
        assert_eq!(new_dest.address(), &Address::new_domain("srv.example.com"));
        assert_eq!(new_dest.network(), dest.network());
    }

    /// SrvPortOnly：仅端口覆盖，地址保留域名（dialer.go:146-149）。
    #[tokio::test]
    async fn aps_srv_port_only_keeps_address() {
        let resolver = FakeSrvTxt { srv: vec![("x.y".into(), 993)], txt: vec![] };
        let dest = Destination::tcp(Address::new_domain("_imaps._tcp.example.com"), Port::new(143));
        let new_dest = check_address_port_strategy_with(
            &resolver,
            &dest,
            &aps_sockopt(AddressPortStrategy::SrvPortOnly),
        )
        .await
        .unwrap()
        .expect("should override");
        assert_eq!(new_dest.port().value(), 993);
        assert_eq!(new_dest.address(), &Address::new_domain("_imaps._tcp.example.com"));
    }

    /// SRV 目标是 IP 字符串 → 覆盖为 IP 地址（Go net.ParseAddress）。
    #[tokio::test]
    async fn aps_srv_address_parses_ip() {
        let resolver = FakeSrvTxt { srv: vec![("10.0.0.1".into(), 80)], txt: vec![] };
        let dest = Destination::tcp(Address::new_domain("_a._b.example.com"), Port::new(80));
        let new_dest = check_address_port_strategy_with(
            &resolver,
            &dest,
            &aps_sockopt(AddressPortStrategy::SrvAddressOnly),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(new_dest.address(), &Address::from_ipv4_bytes([10, 0, 0, 1]));
        assert_eq!(new_dest.port().value(), 80);
    }

    /// SRV 域名格式非三段式 → 错误（dialer.go:180-183）。
    #[tokio::test]
    async fn aps_srv_invalid_format_errors() {
        let resolver = FakeSrvTxt { srv: vec![], txt: vec![] };
        let dest = Destination::tcp(Address::new_domain("example.com"), Port::new(80));
        let err = check_address_port_strategy_with(
            &resolver,
            &dest,
            &aps_sockopt(AddressPortStrategy::SrvPortOnly),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("invalid address format"), "got: {err}");
    }

    /// TXT：首条 host:port 有效 → 覆盖；无效端口跳到下一条（dialer.go:197-221）。
    #[tokio::test]
    async fn aps_txt_skips_invalid_records() {
        let resolver = FakeSrvTxt {
            srv: vec![],
            txt: vec![
                "no-port-host".into(),             // 无冒号 → SplitHostPort 失败
                "bad.example.com:notaport".into(), // 端口非数字 → 跳过
                "good.example.com:8443".into(),    // 有效
            ],
        };
        let dest = Destination::tcp(Address::new_domain("example.com"), Port::new(80));
        let new_dest = check_address_port_strategy_with(
            &resolver,
            &dest,
            &aps_sockopt(AddressPortStrategy::TxtPortAndAddress),
        )
        .await
        .unwrap()
        .expect("third record should win");
        assert_eq!(new_dest.port().value(), 8443);
        assert_eq!(new_dest.address(), &Address::new_domain("good.example.com"));
    }

    /// TXT 全部无效 → Ok(None)（dialer.go:220-222 兜底）。
    #[tokio::test]
    async fn aps_txt_all_invalid_returns_none() {
        let resolver = FakeSrvTxt { srv: vec![], txt: vec!["garbage".into()] };
        let dest = Destination::tcp(Address::new_domain("example.com"), Port::new(80));
        assert!(
            check_address_port_strategy_with(
                &resolver,
                &dest,
                &aps_sockopt(AddressPortStrategy::TxtPortOnly)
            )
            .await
            .unwrap()
            .is_none()
        );
    }

    /// dial_system 集成：UseIPv4 + 假 DNS 返回 127.0.0.1 → 拨号成功打到本地
    /// echo listener（证明 dest 被解析出的 IP 改写，Go dialer.go:262-264）。
    #[tokio::test]
    async fn dial_system_domain_strategy_resolves_via_dns_client() {
        let _guard = DNS_TEST_LOCK.lock();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let fake = FakeDns::new(vec![Ok(vec![v4(127, 0, 0, 1)])]);
        set_dns_client(Some(fake as Arc<dyn DnsClient>));

        let dest = Destination::tcp(Address::new_domain("echo.invalid"), Port::new(addr.port()));
        let sockopt =
            SocketOptions { domain_strategy: DomainStrategy::UseIPv4, ..SocketOptions::default() };
        let result = dial_system(&dest, &sockopt).await;
        set_dns_client(None);
        drop(result);
        accept_task.await.unwrap();
    }

    /// dial_system 集成：ForceIP + 解析失败 → 拨号报错（Go dialer.go:258-261）；
    /// UseIP（非 Force）+ 解析失败 → 保留域名走系统 resolver（dialer.go:257+262 前置条件）。
    #[tokio::test]
    async fn dial_system_force_ip_fails_hard_use_ip_falls_back() {
        let _guard = DNS_TEST_LOCK.lock();
        let fake = FakeDns::new(vec![
            Err(xray_features::dns::DnsError::DomainNotFound("x".into())),
            Err(xray_features::dns::DnsError::DomainNotFound("x".into())),
        ]);
        set_dns_client(Some(fake as Arc<dyn DnsClient>));

        let dest = Destination::tcp(Address::new_domain("nonexistent.invalid"), Port::new(80));
        let sockopt = SocketOptions {
            domain_strategy: DomainStrategy::ForceIPv4,
            ..SocketOptions::default()
        };
        let err = match dial_system(&dest, &sockopt).await {
            Err(e) => e,
            Ok(_) => panic!("ForceIPv4 + DNS failure should error"),
        };
        assert!(
            err.to_string().contains("domain not found"),
            "ForceIP should surface DNS error, got: {err}"
        );

        // 非 Force：解析失败不中断——域名交给 effective dialer 的系统解析，
        // .invalid 必失败但错误来自系统 resolver 而非 LookupForIP。
        let sockopt =
            SocketOptions { domain_strategy: DomainStrategy::UseIPv4, ..SocketOptions::default() };
        let result = dial_system(&dest, &sockopt).await;
        let err = match result {
            Err(e) => e.to_string(),
            Ok(_) => panic!("nonexistent.invalid should fail eventually"),
        };
        assert!(
            !err.contains("failed to resolve ip"),
            "non-Force should not surface LookupForIP error, got: {err}"
        );
        set_dns_client(None);
    }

    /// 最小 Subscriber：捕获 `LEVEL message`（同 accept_policy::CaptureLogs）。
    #[derive(Clone)]
    struct LogCapture(Arc<parking_lot::Mutex<Vec<String>>>);

    impl tracing::Subscriber for LogCapture {
        fn enabled(&self, _meta: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _a: &tracing::span::Id, _b: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct MsgVisitor(String);
            impl tracing::field::Visit for MsgVisitor {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0.push_str(&format!("{value:?}"));
                    }
                }
            }
            let mut v = MsgVisitor(String::new());
            event.record(&mut v);
            self.0.lock().push(format!("{} {}", event.metadata().level(), v.0));
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Go dialer.go:258-262：ForceIP 失败 Error，USEIP* 非 Force 降 Info 并注明继续。
    #[test]
    fn resolve_failure_log_level_matches_go_strategy() {
        let logs = Arc::new(Mutex::new(Vec::new()));
        {
            let _guard = tracing::subscriber::set_default(LogCapture(Arc::clone(&logs)));
            let err = io::Error::other("domain not found");
            log_resolve_failure("nonexistent.invalid", true, &err);
            log_resolve_failure("nonexistent.invalid", false, &err);
        }
        let logs = logs.lock();
        assert!(
            logs.iter().any(|m| m.starts_with("ERROR ")
                && m.contains("domain=nonexistent.invalid")
                && m.contains("failed to resolve ip for: nonexistent.invalid")
                && !m.contains("continue due to")),
            "ForceIP 失败必须是 ERROR 且不写 continue: {logs:?}"
        );
        assert!(
            logs.iter().any(|m| m.starts_with("INFO ")
                && m.contains("domain=nonexistent.invalid")
                && m.contains("failed to resolve ip for: nonexistent.invalid")
                && m.contains("continue due to USEIP* strategy")),
            "非 Force 解析失败必须是 INFO 并注明 USEIP* 继续: {logs:?}"
        );
        assert!(!logs.iter().any(|m| m.starts_with("WARN ")), "解析失败不再记 WARN: {logs:?}");
    }

    // ===== GH #190：resolveOnOwn 租约与物理出口解析路径 =====

    static RESOLVE_ON_OWN_TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    struct ResolveOnOwnClear;
    impl Drop for ResolveOnOwnClear {
        fn drop(&mut self) {
            RESOLVE_ON_OWN.write().clear();
        }
    }

    #[test]
    fn resolve_on_own_leases_are_owner_generation_scoped() {
        let _g = RESOLVE_ON_OWN_TEST_LOCK.lock();
        let _clear = ResolveOnOwnClear;
        let p_a = OutboundInterfacePolicy::new();
        let _bind_a = p_a.bind(3, "eth0");
        let lease_a = enable_resolve_on_own("tun-a", p_a);
        assert!(resolve_on_own_active());
        assert_eq!(current_resolve_on_own_policy().unwrap().current().unwrap().index, 3);

        let p_b = OutboundInterfacePolicy::new();
        let _bind_b = p_b.bind(7, "wlan0");
        let lease_b = enable_resolve_on_own("tun-b", p_b);
        assert_eq!(current_resolve_on_own_policy().unwrap().current().unwrap().index, 7);

        // 同 owner 新代替换旧代；旧租约 revoke 不得清掉新代。
        let p_b2 = OutboundInterfacePolicy::new();
        let _bind_b2 = p_b2.bind(9, "wlan1");
        let lease_b2 = enable_resolve_on_own("tun-b", p_b2);
        assert!(!lease_b.revoke(), "stale generation revoke must be a no-op");
        assert_eq!(current_resolve_on_own_policy().unwrap().current().unwrap().index, 9);

        // 移除 B 后回到 A；移除 A 后关闭。
        assert!(lease_b2.revoke());
        assert_eq!(current_resolve_on_own_policy().unwrap().current().unwrap().index, 3);
        assert!(lease_a.revoke());
        assert!(!resolve_on_own_active());
    }

    #[tokio::test]
    async fn own_dns_provider_refuses_skipped_server() {
        let _g = crate::dns_skip::TEST_LOCK.lock();
        let skipped: SocketAddr = "203.0.113.53:53".parse().unwrap();
        crate::dns_skip::skip_dns_servers(&[skipped.ip()]);
        let provider = OwnDnsRuntimeProvider::default();
        let err = provider
            .bind_udp("127.0.0.1:0".parse().unwrap(), skipped)
            .await
            .expect_err("skipped DNS server must be refused before socket query");
        assert!(err.to_string().contains("skipped DNS server"), "{err}");
        let err = provider
            .connect_tcp(skipped, None, Some(Duration::from_millis(200)))
            .await
            .map(|_| ())
            .expect_err("skipped TCP DNS server must be refused");
        assert!(err.to_string().contains("skipped DNS server"), "{err}");
        crate::dns_skip::skip_dns_servers(&[]);
    }

    #[tokio::test]
    async fn resolve_system_own_uses_physical_policy_on_controller() {
        use hickory_resolver::{
            config::{ConnectionConfig, NameServerConfig, ResolverConfig},
            proto::{
                op::{Message, MessageType},
                rr::{RData, Record, RecordType},
            },
        };

        let _g = RESOLVE_ON_OWN_TEST_LOCK.lock();
        let _clear = ResolveOnOwnClear;

        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：mock DNS 应答任务")]
        let mock_task = tokio::spawn(async move {
            loop {
                let mut buf = [0u8; 1024];
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else { break };
                let mut resp = Message::from_vec(&buf[..n]).unwrap();
                resp.metadata.message_type = MessageType::Response;
                resp.metadata.authoritative = true;
                resp.metadata.recursion_available = true;
                resp.metadata.recursion_desired = true;
                if let Some(q) = resp.queries.first().cloned()
                    && q.query_type() == RecordType::A
                {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(hickory_resolver::proto::rr::rdata::A(Ipv4Addr::new(10, 9, 9, 9))),
                    ));
                }
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let observed = Arc::new(Mutex::new(Vec::new()));
        let obs = Arc::clone(&observed);
        let mock_port = addr.port();
        register_dialer_controller(Arc::new(move |_socket: &Socket2, dest: &SocketAddr| {
            if dest.port() == mock_port {
                let index = TUN_OUTBOUND_IFACE
                    .try_with(|policy| policy.as_ref().and_then(OutboundInterfacePolicy::current))
                    .ok()
                    .flatten()
                    .map(|binding| binding.index);
                obs.lock().push(index);
            }
            Ok(())
        }))
        .unwrap();

        let policy = OutboundInterfacePolicy::new();
        let _bound = policy.bind(7, "eth0");
        let lease = enable_resolve_on_own("resolve-own-test", policy);

        let mut conn = ConnectionConfig::udp();
        conn.port = mock_port;
        let ns = NameServerConfig::new(addr.ip(), true, vec![conn]);
        let config = ResolverConfig::from_parts(None, vec![], vec![ns]);
        let ips = resolve_system_own_with_config(config, "example.test.")
            .await
            .expect("own resolver must resolve via mock DNS");
        assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))), "{ips:?}");
        let seen = observed.lock().clone();
        assert!(
            seen.contains(&Some(7)),
            "DNS socket controller must see TUN policy index 7, saw {seen:?}"
        );

        assert!(lease.revoke());
        mock_task.abort();
    }

    // ===== Darwin TUN UDP 源口避让（Go d0a99089 avoidDarwinTunUDPPort）=====

    fn bind_wildcard_udp(v6: bool) -> io::Result<tokio::net::UdpSocket> {
        let std_sock = if v6 {
            std::net::UdpSocket::bind("[::]:0")?
        } else {
            std::net::UdpSocket::bind("0.0.0.0:0")?
        };
        std_sock.set_nonblocking(true)?;
        tokio::net::UdpSocket::from_std(std_sock)
    }

    fn tun_inbound(port: u16) -> DialInbound {
        DialInbound { name: "tun".into(), source_network: Network::UDP, source_port: port }
    }

    #[tokio::test]
    async fn avoid_darwin_tun_udp_port_rebinds_colliding_wildcard_v4_and_v6() {
        for v6 in [false, true] {
            let first = bind_wildcard_udp(v6).expect("bind first");
            let first_addr = first.local_addr().expect("first local addr");
            let inbound = tun_inbound(first_addr.port());
            let got = avoid_darwin_tun_udp_port(Some(&inbound), first, || bind_wildcard_udp(v6))
                .expect("rebind must succeed");
            let got_addr = got.local_addr().expect("rebound local addr");
            assert_ne!(got_addr.port(), first_addr.port(), "must land on a different port");
            // 旧 socket 已关闭：同端口重新绑定可用（旧仍占端口时 bind 会失败）。
            std::net::UdpSocket::bind(first_addr).expect("old socket must be closed");
            drop(got);
        }
    }

    #[tokio::test]
    async fn avoid_darwin_tun_udp_port_skips_non_collision_cases() {
        let mut cases: Vec<(&str, Option<DialInbound>, bool)> = vec![
            ("no inbound", None, false),
            (
                "non-tun name",
                Some(DialInbound {
                    name: "socks".into(),
                    source_network: Network::UDP,
                    source_port: 1,
                }),
                false,
            ),
            (
                "tcp source network",
                Some(DialInbound {
                    name: "tun".into(),
                    source_network: Network::TCP,
                    source_port: 1,
                }),
                false,
            ),
            (
                "zero source port",
                Some(DialInbound {
                    name: "tun".into(),
                    source_network: Network::UDP,
                    source_port: 0,
                }),
                false,
            ),
            ("port mismatch", None, true),
        ];
        for (label, inbound, tie_port) in cases.drain(..) {
            let sock = bind_wildcard_udp(false).expect("bind");
            let local = sock.local_addr().expect("local");
            let inbound = if tie_port {
                let other = if local.port() == u16::MAX { 1 } else { local.port() + 1 };
                Some(tun_inbound(other))
            } else {
                inbound
            };
            let got = avoid_darwin_tun_udp_port(inbound.as_ref(), sock, || {
                panic!("rebind must not run for {label}")
            })
            .expect("non-collision must return original socket");
            assert_eq!(got.local_addr().expect("local"), local, "{label}");
        }
    }

    #[tokio::test]
    async fn avoid_darwin_tun_udp_port_skips_specific_local_ip() {
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind specific");
        std_sock.set_nonblocking(true).expect("nonblocking");
        let sock = tokio::net::UdpSocket::from_std(std_sock).expect("from_std");
        let local = sock.local_addr().expect("local");
        let inbound = tun_inbound(local.port());
        let got = avoid_darwin_tun_udp_port(Some(&inbound), sock, || {
            panic!("specific local IP must not rebind")
        })
        .expect("returns original");
        assert_eq!(got.local_addr().expect("local"), local);
    }

    #[tokio::test]
    async fn avoid_darwin_tun_udp_port_propagates_rebind_error_and_closes_old() {
        let first = bind_wildcard_udp(false).expect("bind");
        let first_addr = first.local_addr().expect("local");
        let inbound = tun_inbound(first_addr.port());
        let err = avoid_darwin_tun_udp_port(Some(&inbound), first, || {
            Err(io::Error::new(io::ErrorKind::AddrInUse, "rebind denied"))
        })
        .expect_err("rebind error must propagate");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(err.to_string().contains("rebind denied"), "{err}");
        std::net::UdpSocket::bind(first_addr).expect("old socket must be closed on rebind error");
    }

    #[tokio::test]
    async fn dial_inbound_task_local_feeds_avoid_decision() {
        let first = bind_wildcard_udp(false).expect("bind");
        let first_addr = first.local_addr().expect("local");
        let inbound = tun_inbound(first_addr.port());
        let got = DIAL_INBOUND
            .scope(Some(inbound), async move {
                let scoped = current_dial_inbound();
                avoid_darwin_tun_udp_port(scoped.as_ref(), first, || bind_wildcard_udp(false))
            })
            .await
            .expect("scoped inbound must trigger rebind");
        assert_ne!(got.local_addr().expect("local").port(), first_addr.port());
    }
}
