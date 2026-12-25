//! DNS outbound——用 hickory-resolver 转发 DNS 查询到上游。
//!
//! 对应 Go `proxy/dns` 中调用 `dns.Client.Query` 的部分。
//! 接收 dispatcher 转发的 DNS 查询字节 → 解析 → 调用上游 resolver → 返回 DNS 响应字节。

use std::{future::Future, net::IpAddr, pin::Pin, time::Duration};

use async_trait::async_trait;
use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::op::{Message, OpCode, ResponseCode},
};
use tokio::io::{AsyncRead, AsyncWrite};
use xray_common::{net::destination::Destination, session::Session};
use xray_features::outbound::{OutboundDialer, OutboundError};
use xray_frame::deadline::{Budget, BudgetDeadline};

use crate::error::{DnsProxyError, Result};

/// DNS outbound——用 hickory-resolver 转发 DNS 查询。
///
/// 持有 [`TokioResolver`]（`Resolver<TokioRuntimeProvider>`）。dispatcher 调
/// [`process`](DnsOutbound::process) 转发 DNS 查询字节，返回上游的 DNS 响应字节。
pub struct DnsOutbound {
    tag: String,
    resolver: TokioResolver,
}

impl DnsOutbound {
    /// 用系统默认配置创建（读取 `/etc/resolv.conf` 或 Windows 注册表）。
    ///
    /// # Errors
    /// - [`DnsProxyError::UpstreamForwardFailed`]：resolver 初始化失败。
    pub fn new_system(tag: impl Into<String>) -> Result<Self> {
        let resolver = TokioResolver::builder_tokio()
            .map_err(|e| DnsProxyError::UpstreamForwardFailed(format!("init: {e}")))?
            .build()
            .map_err(|e| DnsProxyError::UpstreamForwardFailed(format!("build: {e}")))?;
        Ok(Self { tag: tag.into(), resolver })
    }

    /// 用自定义上游 DNS 服务器列表创建（测试 / Hijack 重写场景）。
    ///
    /// 每个元素是 `(IP, 端口)`。走 UDP。
    ///
    /// # Errors
    /// - [`DnsProxyError::UpstreamForwardFailed`]：resolver 构建失败。
    pub fn new_with_servers(tag: impl Into<String>, servers: &[(IpAddr, u16)]) -> Result<Self> {
        let name_servers: Vec<NameServerConfig> = servers
            .iter()
            .map(|(ip, port)| {
                let mut conn = ConnectionConfig::udp();
                conn.port = *port;
                NameServerConfig::new(*ip, false, vec![conn])
            })
            .collect();
        let cfg = ResolverConfig::from_parts(None, Vec::new(), name_servers);
        let resolver = TokioResolver::builder_with_config(cfg, TokioRuntimeProvider::default())
            .build()
            .map_err(|e| DnsProxyError::UpstreamForwardFailed(format!("build: {e}")))?;
        Ok(Self { tag: tag.into(), resolver })
    }

    /// 转发 DNS 查询字节到上游 → 返回 DNS 响应字节。
    ///
    /// 流程：`Message::from_vec` 解析 → 取第一个 query → `resolver.lookup` →
    /// `lookup.message()` 即完整 DNS 响应 → `to_vec` 序列化。
    ///
    /// # Errors
    /// - [`DnsProxyError::QueryParseFailed`]：查询不是合法 DNS 消息。
    /// - [`DnsProxyError::UpstreamForwardFailed`]：上游解析失败。
    /// - [`DnsProxyError::ResponseBuildFailed`]：响应序列化失败。
    pub async fn process(&self, query: &[u8]) -> Result<Vec<u8>> {
        let request = Message::from_vec(query)
            .map_err(|e| DnsProxyError::QueryParseFailed(format!("hickory: {e}")))?;

        // 无 query section → 返回 FORMERR(1) 空响应
        let Some(q) = request.queries.first() else {
            return error_response(request.id, ResponseCode::FormErr);
        };

        let name = q.name().clone();
        let rtype = q.query_type();
        let lookup = self
            .resolver
            .lookup(name, rtype)
            .await
            .map_err(|e| DnsProxyError::UpstreamForwardFailed(e.to_string()))?;
        // lookup.message() 是上游返回的完整 DNS Message（含 answers）。
        let mut response = lookup.message().clone().into_response();
        // 事务 ID 回写客户端原 ID（bd boo73）：lookup 携带的是 hickory 内部生成 ID，
        // 不回写客户端将收到陌生 ID 而无法配对请求（Go dns.go handleIPQuery 以
        // parseQuery 解析出的客户端 id 构建响应头）。
        response.metadata.id = request.id;
        response.to_vec().map_err(|e| DnsProxyError::ResponseBuildFailed(e.to_string()))
    }
}

/// 构造 DNS 错误响应（指定 id + rcode）并序列化为字节。
fn error_response(id: u16, rcode: ResponseCode) -> Result<Vec<u8>> {
    Message::error_msg(id, OpCode::Query, rcode)
        .to_vec()
        .map_err(|e| DnsProxyError::ResponseBuildFailed(e.to_string()))
}

// ── 原样字节转发（Go outboundConn + Direct/ownLink 动作） ─────────────

/// 上游 TCP 流（`AsyncRead + AsyncWrite`，不经本 crate 构造 socket）。
pub trait DnsUpstreamStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DnsUpstreamStream for T {}

/// 拨号 future（trait object 需 sized 返回类型）。
pub type DnsDialFuture<'a, T> = Pin<Box<dyn Future<Output = std::io::Result<T>> + Send + 'a>>;

/// DNS 上游拨号接口（GH #279）。
///
/// 由 xray-core 注入 owning Instance 的拨号上下文（SystemDialer + sockopt +
/// sendThrough + dialer controllers）。本 crate **不**自行创建生产 socket，
/// 也不在拨号前解析域名——`Destination` 原样交给实现方（#284）。
///
/// `deadline` 是**整条查询**的绝对截止点（GH #275）：实现方及本 crate 的
/// 各阶段只准消费剩余预算，不得重置完整超时。
pub trait DnsUpstreamDialer: Send + Sync {
    /// 建 TCP 流（DNS 长度前缀帧由调用方施加）。
    fn dial_tcp<'a>(
        &'a self,
        dest: &'a Destination,
        deadline: &'a BudgetDeadline,
    ) -> DnsDialFuture<'a, Box<dyn DnsUpstreamStream>>;

    /// 建**全部候选地址**的已 connect UDP socket（保留数据报边界与解析顺序，#284）。
    ///
    /// 单个候选建连失败（如本机无该地址族的协议栈）由实现方跳过并继续，
    /// 全部失败才返回错误；调用方在同一 `deadline` 内逐候选收发。
    fn dial_udp<'a>(
        &'a self,
        dest: &'a Destination,
        deadline: &'a BudgetDeadline,
    ) -> DnsDialFuture<'a, Vec<tokio::net::UdpSocket>>;
}

/// 单次查询的绝对截止点；解析/拨号/写/读全部共享它（#275）。
fn deadline_after(timeout: Duration) -> BudgetDeadline {
    Budget::tokio().deadline(timeout)
}

/// 在 `deadline` 内跑一个 IO 阶段；超时即丢 future（socket 随 drop 关闭）。
async fn within<T, F>(deadline: &BudgetDeadline, phase: &str, fut: F) -> Result<T>
where
    F: Future<Output = std::io::Result<T>>,
{
    match deadline.timeout(fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(DnsProxyError::UpstreamForwardFailed(format!("{phase}: {e}"))),
        Err(_) => Err(DnsProxyError::UpstreamForwardFailed(format!("{phase}: timeout"))),
    }
}

/// 原样转发 DNS 查询字节到上游（UDP 往返）。
///
/// 对应 Go `outboundConn` UDP 路径：query 原封不动发给上游（保留 EDNS0 /
/// 任意 qType），响应字节原样返回。拨号经注入的实例 dialer（#279），
/// 拨号/发送/接收共享同一 deadline（#275）。
///
/// #284：解析得到的**全部**候选地址在同一 deadline 内顺序尝试，静默候选只
/// 消耗均分到的时间片——首个地址不可达时后续地址仍有机会应答，总墙钟不因
/// 候选数翻倍。
///
/// # Errors
/// - [`DnsProxyError::UpstreamForwardFailed`]：拨号/转发/超时失败。
pub async fn forward_udp_raw(
    query: &[u8],
    dest: &Destination,
    timeout: Duration,
    dialer: &dyn DnsUpstreamDialer,
) -> Result<Vec<u8>> {
    let deadline = deadline_after(timeout);
    let socks = within(&deadline, "udp upstream dial", dialer.dial_udp(dest, &deadline)).await?;
    if socks.is_empty() {
        return Err(DnsProxyError::UpstreamForwardFailed(
            "udp upstream dial: no candidate address".to_string(),
        ));
    }

    let mut buf = vec![0u8; 4096];
    let mut failures: Vec<String> = Vec::with_capacity(socks.len());
    for (i, sock) in socks.iter().enumerate() {
        let remaining = deadline.remaining();
        if remaining.is_zero() {
            failures.push("deadline exhausted".to_string());
            break;
        }
        // 剩余预算按剩余候选数均分：静默地址不得吃掉整条查询的窗口。
        let share = remaining / u32::try_from(socks.len() - i).unwrap_or(u32::MAX);
        let attempt = async {
            sock.send(query).await?;
            sock.recv(&mut buf).await
        };
        match tokio::time::timeout(share, attempt).await {
            Ok(Ok(n)) => {
                buf.truncate(n);
                return Ok(buf);
            },
            Ok(Err(e)) => failures.push(format!(
                "{}: {e}",
                sock.peer_addr().map_or_else(|_| "?".to_string(), |a| a.to_string())
            )),
            Err(_) => failures.push(format!("timeout after {share:?}")),
        }
    }
    Err(DnsProxyError::UpstreamForwardFailed(format!(
        "udp upstream: all {} candidate address(es) failed: {}",
        socks.len(),
        failures.join("; ")
    )))
}

/// 原样转发 DNS 查询字节到上游（TCP 长度前缀帧往返）。
///
/// 对应 Go `outboundConn` TCP 路径（`dns_proto.TCPWriter`/`NewTCPReader`）。
/// 拨号经注入的实例 dialer（#279）；拨号/写/读长度/读体共享同一 deadline（#275）。
///
/// # Errors
/// - [`DnsProxyError::UpstreamForwardFailed`]：拨号/转发/超时失败。
/// - [`DnsProxyError::ResponseBuildFailed`]：query 超长。
pub async fn forward_tcp_raw(
    query: &[u8],
    dest: &Destination,
    timeout: Duration,
    dialer: &dyn DnsUpstreamDialer,
) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let deadline = deadline_after(timeout);
    let mut stream =
        within(&deadline, "tcp upstream dial", dialer.dial_tcp(dest, &deadline)).await?;
    let framed = crate::handler::encode_tcp_dns_message(query)?;
    within(&deadline, "tcp upstream", async {
        stream.write_all(&framed).await?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; len];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    })
    .await
}

#[async_trait]
impl OutboundDialer for DnsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial(
        &self,
        _destination: &Destination,
        _session: &Session,
    ) -> std::result::Result<(), OutboundError> {
        // ponytail: DNS outbound 不走 dial 路径——dispatcher 直接调 process(query)。
        // trait 要求实现，dial 对 DNS 无实际语义。
        Ok(())
    }

    fn can_handle(&self, destination: &Destination) -> bool {
        // 标准 DNS 端口 53，UDP 与 TCP 都算（GH #288：Go proxy/dns 两种传输皆支持）；
        // 其余网络/端口不属本插件能力面。
        (destination.is_udp() || destination.is_tcp()) && destination.port().value() == 53
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn new_with_servers_builds_resolver() {
        let ob = DnsOutbound::new_with_servers("test", &[(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353)])
            .expect("build resolver");
        assert_eq!(ob.tag(), "test");
    }

    #[test]
    fn outbound_tag_round_trip() {
        let ob = DnsOutbound::new_with_servers("dns-out", &[]).expect("build");
        assert_eq!(ob.tag(), "dns-out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn process_empty_query_returns_formerr() {
        // 空字节不是合法 DNS 消息 → QueryParseFailed
        let ob = DnsOutbound::new_with_servers("t", &[]).expect("build");
        let err = ob.process(&[]).await.unwrap_err();
        assert!(matches!(err, DnsProxyError::QueryParseFailed(_)));
    }

    /// GH #279：raw 转发把**未解析**的 Destination 交给注入 dialer，字节原样往返。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forward_udp_raw_routes_dialer_and_preserves_bytes() {
        use std::sync::Mutex;

        use xray_common::net::{address::Address, port::Port};

        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind mock");
        let target = upstream.local_addr().expect("mock addr");
        let echo = xray_common::testing::spawn("dns-raw-udp-echo", async move {
            let mut buf = [0u8; 512];
            let (n, peer) = upstream.recv_from(&mut buf).await.expect("recv");
            upstream.send_to(&buf[..n], peer).await.expect("send");
        });

        let dialer = FakeDialer { seen: Mutex::new(None), targets: vec![target], tcp_delay: None };
        let dest = Destination::udp(
            Address::Domain("unresolved.invalid".into()),
            Port::new(target.port()),
        );
        let response = forward_udp_raw(b"raw-dns-query", &dest, Duration::from_secs(2), &dialer)
            .await
            .expect("forward");
        assert_eq!(response, b"raw-dns-query");
        let seen = dialer.seen.lock().expect("seen").clone().expect("dialer called");
        assert!(
            matches!(seen.address(), Address::Domain(d) if d == "unresolved.invalid"),
            "DNS crate 不得提前解析域名（#279/#284），实得 {seen:?}"
        );
        echo.await.expect("echo task");
    }

    /// GH #284：首个候选地址静默（收包但不应答）时改试后续候选，且各候选共享
    /// 同一条 deadline（候选数不放大总超时）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(
        clippy::disallowed_methods,
        reason = "测试测墙钟总耗（单一 deadline 证据）；生产取时走 Budget::tokio"
    )]
    async fn forward_udp_raw_falls_through_to_reachable_candidate() {
        use std::sync::Mutex;

        use xray_common::net::{address::Address, port::Port};

        // 候选 1：存活但永不应答（确定性 recv 超时；drop 掉会被 ICMP 不可达打断，
        // 变成立即失败，测不到均分时间片）。
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind silent");
        let silent_addr = silent.local_addr().expect("silent addr");
        // 候选 2：echo。
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind mock");
        let target = upstream.local_addr().expect("mock addr");
        let echo = xray_common::testing::spawn("dns-raw-udp-echo-candidate", async move {
            let mut buf = [0u8; 512];
            let (n, peer) = upstream.recv_from(&mut buf).await.expect("recv");
            upstream.send_to(&buf[..n], peer).await.expect("send");
        });

        let dialer = FakeDialer {
            seen: Mutex::new(None),
            targets: vec![silent_addr, target],
            tcp_delay: None,
        };
        let dest =
            Destination::udp(Address::Domain("multi.example".into()), Port::new(target.port()));
        let timeout = Duration::from_millis(600);
        let start = std::time::Instant::now();
        let response = forward_udp_raw(b"candidate-2", &dest, timeout, &dialer)
            .await
            .expect("第二个候选必须应答");
        assert_eq!(response, b"candidate-2");
        let elapsed = start.elapsed();
        assert!(
            elapsed < timeout + Duration::from_millis(300),
            "候选共享同一 deadline，实得 {elapsed:?}"
        );
        drop(silent);
        echo.await.expect("echo task");
    }

    /// GH #275：拨号消耗的预算压缩后续写/读，不再每段各得一份完整超时。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(
        clippy::disallowed_methods,
        reason = "测试测墙钟总耗（单一 deadline 证据）；生产取时走 Budget::tokio"
    )]
    async fn forward_tcp_raw_shares_one_deadline_across_dial_and_read() {
        use std::sync::Mutex;

        use tokio::io::AsyncReadExt as _;
        use xray_common::net::{address::Address, port::Port};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let target = listener.local_addr().expect("mock addr");
        let server = xray_common::testing::spawn("dns-raw-tcp-blackhole", async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            // 读掉请求后永不应答。
            let mut buf = [0u8; 16];
            let _ = sock.read(&mut buf).await;
            std::future::pending::<()>().await;
        });

        let dialer = FakeDialer {
            seen: Mutex::new(None),
            targets: vec![target],
            tcp_delay: Some(Duration::from_millis(250)),
        };
        let dest = Destination::tcp(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(target.port()));
        let timeout = Duration::from_millis(400);
        let start = std::time::Instant::now();
        let err = forward_tcp_raw(b"q", &dest, timeout, &dialer).await.expect_err("超时");
        let elapsed = start.elapsed();
        assert!(
            matches!(&err, DnsProxyError::UpstreamForwardFailed(m) if m.contains("timeout")),
            "实得 {err:?}"
        );
        // 分段重置制：250（拨号）+ 400（读长度）+ 400（读体）≈ 1050ms。
        assert!(
            elapsed < timeout + Duration::from_millis(300),
            "总耗时应受单一 deadline 约束，实得 {elapsed:?}"
        );
        server.abort();
    }

    /// 假 dialer：记录收到的 Destination；TCP 可先睡掉一部分预算。
    struct FakeDialer {
        seen: std::sync::Mutex<Option<Destination>>,
        targets: Vec<std::net::SocketAddr>,
        tcp_delay: Option<Duration>,
    }

    impl DnsUpstreamDialer for FakeDialer {
        fn dial_tcp<'a>(
            &'a self,
            dest: &'a Destination,
            _deadline: &'a BudgetDeadline,
        ) -> DnsDialFuture<'a, Box<dyn DnsUpstreamStream>> {
            *self.seen.lock().expect("seen") = Some(dest.clone());
            let delay = self.tcp_delay;
            let target = self.targets.first().copied();
            Box::pin(async move {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                let addr = target.ok_or_else(|| std::io::Error::other("no target"))?;
                let conn = tokio::net::TcpStream::connect(addr).await?;
                Ok(Box::new(conn) as Box<dyn DnsUpstreamStream>)
            })
        }

        fn dial_udp<'a>(
            &'a self,
            dest: &'a Destination,
            _deadline: &'a BudgetDeadline,
        ) -> DnsDialFuture<'a, Vec<tokio::net::UdpSocket>> {
            *self.seen.lock().expect("seen") = Some(dest.clone());
            let targets = self.targets.clone();
            Box::pin(async move {
                let mut socks = Vec::with_capacity(targets.len());
                for addr in targets {
                    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                    let sock = tokio::net::UdpSocket::bind(bind).await?;
                    sock.connect(addr).await?;
                    socks.push(sock);
                }
                if socks.is_empty() {
                    return Err(std::io::Error::other("no target"));
                }
                Ok(socks)
            })
        }
    }

    /// GH #288：能力矩阵——UDP:53 与 TCP:53 接受；非 DNS 端口与 Unix 网络拒绝。
    #[test]
    fn can_handle_dns_port_53_on_udp_and_tcp_only() {
        use xray_common::net::{address::Address, network::Network, port::Port};

        let ob = DnsOutbound::new_with_servers("cap", &[]).expect("build");
        let dest = |network: Network, port: u16| {
            Destination::new(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(port), network)
        };

        // 接受面：两种传输的标准 DNS 端口
        assert!(ob.can_handle(&dest(Network::UDP, 53)), "UDP:53 必须可处理");
        assert!(ob.can_handle(&dest(Network::TCP, 53)), "TCP:53 必须可处理（GH #288）");
        // 非 DNS 端口一律拒绝
        assert!(!ob.can_handle(&dest(Network::UDP, 54)), "UDP:54 必须拒绝");
        assert!(!ob.can_handle(&dest(Network::TCP, 54)), "TCP:54 必须拒绝");
        // 不支持的网络：Unix 即使端口 53 也拒绝
        assert!(!ob.can_handle(&dest(Network::Unix, 53)), "Unix:53 必须拒绝");
        // 判据只看网络+端口，不按地址形态误判
        assert!(
            ob.can_handle(&Destination::tcp(Address::Domain("dns.example".into()), Port::new(53))),
            "域名目的地的 TCP:53 同样接受"
        );
    }
}
