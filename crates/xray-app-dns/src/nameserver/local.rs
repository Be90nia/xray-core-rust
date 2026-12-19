//! 本地系统 DNS nameserver。对应 Go `app/dns/nameserver_local.go`。
//!
//! 用 `hickory_resolver::TokioResolver` 读取系统 DNS 配置
//! （`/etc/resolv.conf` 或 Windows 注册表），实现 `Server` trait。

use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    time::Duration,
};

use hickory_resolver::{
    Resolver,
    net::runtime::{
        RuntimeProvider, TokioHandle, TokioRuntimeProvider, TokioTime, iocompat::AsyncIoTokioAsStd,
    },
};
use skeleton::clock::{Clock as _, SystemClock};
/// 默认 TTL（Go `dns.DefaultTTL` = 300，features/dns/client.go:37）。
pub use xray_features::dns::DEFAULT_TTL;

use crate::{config::IpOption, error::DnsError, nameserver::Server};

/// LocalNameServer 专用运行时提供者（GH #90）：对应 Go `localdns/client.go` 的
/// 自定义 `net.Resolver.Dial`——TCP/UDP 拨号过 Xray `DialerController`
/// （`internet.Controllers`）并拒绝 skip 集合里的 DNS 服务器。
#[derive(Clone, Default)]
struct LocalDnsRuntimeProvider {
    /// 持有 TokioRuntimeProvider 自身：其 `TokioHandle` 内含 JoinSet，必须与
    /// resolver 同寿命（每次 create_handle 新建会随临时句柄 drop 取消后台任务）。
    inner: TokioRuntimeProvider,
}

impl RuntimeProvider for LocalDnsRuntimeProvider {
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
            let stream = xray_transport::system_dialer::dial_tcp_dns_server(
                server_addr,
                bind_addr,
                wait_for.unwrap_or(Duration::from_secs(5)),
            )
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
            // Go localdns client.go:99-103：skip 集合中的 DNS 服务器拒拨。
            if xray_transport::dns_skip::is_skipped_dns_server(server_addr) {
                return Err(io::Error::other(format!("skipped DNS server {server_addr}")));
            }
            let local = match_family_bind(local_addr, server_addr);
            xray_transport::system_dialer::dial_udp_packet_conn(local, server_addr).await
        })
    }
}

/// 源地址族与 DNS 服务器族不一致时归一（Go 按服务器地址族选 udp4/udp6）。
fn match_family_bind(bind: SocketAddr, target: SocketAddr) -> SocketAddr {
    if bind.is_ipv4() == target.is_ipv4() {
        return bind;
    }
    if target.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], bind.port()))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, bind.port()))
    }
}

/// 本地系统 DNS nameserver。对应 Go `LocalNameServer`。
///
/// 持有 `Resolver<LocalDnsRuntimeProvider>`（系统 DNS 配置 + Xray 控制器/skip 策略拨号）。
pub struct LocalNameServer {
    resolver: Resolver<LocalDnsRuntimeProvider>,
}

impl LocalNameServer {
    /// 构造。读取系统 DNS 配置（`/etc/resolv.conf` / Windows 注册表）。
    ///
    /// 对应 Go `NewLocalNameServer`。
    ///
    /// # Errors
    /// - [`DnsError::SystemResolve`]：系统 DNS 配置读取或 resolver 构建失败。
    pub fn new() -> Result<Self, DnsError> {
        let resolver = Resolver::builder(LocalDnsRuntimeProvider::default())
            .map_err(|e| DnsError::SystemResolve(format!("read system config: {e}")))?
            .build()
            .map_err(|e| DnsError::SystemResolve(format!("build resolver: {e}")))?;
        Ok(Self { resolver })
    }

    /// 测试/嵌入缝：以显式配置与同一策略提供者构造（不读宿主 resolv.conf）。
    #[cfg(test)]
    fn with_config(config: hickory_resolver::config::ResolverConfig) -> Result<Self, DnsError> {
        let resolver = Resolver::builder_with_config(config, LocalDnsRuntimeProvider::default())
            .build()
            .map_err(|e| DnsError::SystemResolve(format!("build resolver: {e}")))?;
        Ok(Self { resolver })
    }
}

impl Server for LocalNameServer {
    fn name(&self) -> &str {
        "localhost"
    }

    fn is_disable_cache(&self) -> bool {
        true
    }

    fn query_ip<'a>(
        &'a self,
        domain: &'a str,
        option: IpOption,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>> {
        Box::pin(async move {
            // 713x6：计时走时钟契约（生产 = SystemClock，Go `time.Since` 同语义）。
            let started = SystemClock.now_instant();
            let lookup = self
                .resolver
                .lookup_ip(domain)
                .await
                .map_err(|e| DnsError::SystemResolve(format!("lookup_ip: {e}")))?;

            // 按 IpOption 过滤。
            let ips: Vec<IpAddr> = lookup
                .iter()
                .filter(|ip| match ip {
                    IpAddr::V4(_) => option.ipv4_enable,
                    IpAddr::V6(_) => option.ipv6_enable,
                })
                .collect();

            // Go nameserver_local.go:26：解析完成记一条 dns log。
            xray_app_log::record_dns(xray_app_log::DnsLog {
                query: String::new(),
                domain: domain.to_string(),
                result: ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
                server: "localhost".to_string(),
                elapsed: started.elapsed(),
                status: xray_app_log::DnsStatus::Queried,
                error: ips.is_empty().then(|| DnsError::EmptyResponse.to_string()),
            });

            if ips.is_empty() { Err(DnsError::EmptyResponse) } else { Ok((ips, DEFAULT_TTL)) }
        })
    }
}

/// 构造本地 nameserver。对应 Go `NewLocalNameServer`。
///
/// # Errors
/// - [`DnsError::SystemResolve`]：系统 DNS 配置读取失败。
pub fn new_local_name_server() -> Result<Box<dyn Server>, DnsError> {
    Ok(Box::new(LocalNameServer::new()?))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn factory_returns_local_name_server() {
        let server = new_local_name_server();
        // CI 环境可能无系统 DNS 配置，仅验证类型正确。
        if let Ok(s) = server {
            assert_eq!(s.name(), "localhost");
            assert!(s.is_disable_cache());
        }
    }

    #[test]
    fn local_name_server_name_and_cache_flag() {
        if let Ok(s) = LocalNameServer::new() {
            assert_eq!(s.name(), "localhost");
            assert!(s.is_disable_cache());
        }
    }

    #[tokio::test]
    async fn query_ip_resolves_localhost() {
        if let Ok(s) = LocalNameServer::new() {
            // localhost 应在所有系统可解析。
            let result = s.query_ip("localhost.", IpOption::all()).await;
            match result {
                Ok((ips, ttl)) => {
                    assert!(!ips.is_empty());
                    assert_eq!(ttl, DEFAULT_TTL);
                },
                Err(DnsError::EmptyResponse) => {
                    // 极端环境：localhost 被过滤或无记录。
                },
                Err(DnsError::SystemResolve(_)) => {
                    // 网络/DNS 不可用。
                },
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
    }

    #[tokio::test]
    async fn query_ip_filters_by_ip_option() {
        if let Ok(s) = LocalNameServer::new() {
            let v4_only = IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false };
            if let Ok((ips, _)) = s.query_ip("localhost.", v4_only).await {
                assert!(ips.iter().all(|ip| matches!(ip, IpAddr::V4(_))));
            }
        }
    }

    // ===== GH #90：LocalNameServer 走 Xray controller + skip 策略 =====

    static SEEN_DESTS: std::sync::LazyLock<parking_lot::Mutex<Vec<SocketAddr>>> =
        std::sync::LazyLock::new(|| parking_lot::Mutex::new(Vec::new()));

    fn seen_dests() -> &'static parking_lot::Mutex<Vec<SocketAddr>> {
        &SEEN_DESTS
    }

    fn register_recording_controller() {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let ctl: xray_transport::system_dialer::DialerController = Arc::new(|_socket, dest| {
                seen_dests().lock().push(*dest);
                Ok(())
            });
            xray_transport::system_dialer::register_dialer_controller(ctl)
                .expect("register recording controller");
        });
    }

    /// mock UDP DNS 服务器：按查询族回 A / AAAA 记录，原样回显问题区。
    async fn spawn_mock_udp_dns(
        ip: std::net::Ipv4Addr,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use hickory_proto::{
            op::{Message, MessageType},
            rr::{RData, Record, RecordType},
        };
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = xray_common::testing::spawn("mock-local-udp-dns", async move {
            for _ in 0..3 {
                let mut buf = [0u8; 512];
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else { return };
                let mut resp = Message::from_vec(&buf[..n]).unwrap();
                resp.metadata.message_type = MessageType::Response;
                resp.metadata.authoritative = true;
                resp.metadata.recursion_available = true;
                resp.metadata.recursion_desired = true;
                let Some(q) = resp.queries.first().cloned() else { continue };
                let rdata = match q.query_type() {
                    RecordType::AAAA => {
                        RData::AAAA(hickory_proto::rr::rdata::AAAA(std::net::Ipv6Addr::LOCALHOST))
                    },
                    RecordType::A => RData::A(hickory_proto::rr::rdata::A(ip)),
                    _ => continue,
                };
                resp.add_answer(Record::from_rdata(q.name().clone(), 60, rdata));
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        (addr, handle)
    }

    /// GH #90：LocalNameServer 的 resolver 拨号经过 Xray DialerController，
    /// 且真实 DNS 查询经该路径拿到记录。
    #[tokio::test]
    async fn local_resolver_query_passes_through_dialer_controller() {
        register_recording_controller();
        let (dns_addr, _srv) = spawn_mock_udp_dns(std::net::Ipv4Addr::new(10, 9, 9, 9)).await;
        let mut conn = hickory_resolver::config::ConnectionConfig::udp();
        conn.port = dns_addr.port();
        let ns = hickory_resolver::config::NameServerConfig::new(dns_addr.ip(), true, vec![conn]);
        let config = hickory_resolver::config::ResolverConfig::from_parts(None, vec![], vec![ns]);
        let server = LocalNameServer::with_config(config).expect("resolver with policy provider");
        let (ips, ttl) = server
            .query_ip(
                "example.test.",
                IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false },
            )
            .await
            .expect("mock DNS must answer via LocalNameServer");
        assert_eq!(ips, vec![IpAddr::V4(std::net::Ipv4Addr::new(10, 9, 9, 9))]);
        assert_eq!(ttl, DEFAULT_TTL);
        assert!(
            seen_dests().lock().contains(&dns_addr),
            "controller must observe the local DNS dial target {dns_addr}; seen={:?}",
            *seen_dests().lock()
        );
    }

    /// GH #90：skip 集合中的 DNS 服务器，UDP/TCP 拨号都必须拒绝。
    #[tokio::test]
    async fn local_runtime_provider_refuses_skipped_dns_server() {
        let skipped: SocketAddr = "203.0.113.53:53".parse().unwrap();
        xray_transport::dns_skip::skip_dns_servers(&[skipped.ip()]);
        let provider = LocalDnsRuntimeProvider::default();
        let udp_err = provider
            .bind_udp("127.0.0.1:0".parse().unwrap(), skipped)
            .await
            .expect_err("skipped UDP DNS server must be refused");
        assert!(udp_err.to_string().contains("skipped DNS server"), "{udp_err}");
        let tcp_err =
            match provider.connect_tcp(skipped, None, Some(Duration::from_millis(500))).await {
                Err(e) => e,
                Ok(_) => panic!("skipped TCP DNS server must be refused"),
            };
        assert!(tcp_err.to_string().contains("skipped DNS server"), "{tcp_err}");
        xray_transport::dns_skip::skip_dns_servers(&[]);
    }

    /// GH #90：源地址族与 DNS 服务器族不一致时按服务器族归一（v4 服务器 +
    /// v6 源地址仍可连，控制器看到 v4 目标）。
    #[tokio::test]
    async fn local_tcp_dial_normalizes_bind_family_to_server_family() {
        register_recording_controller();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = xray_common::testing::spawn("local-tcp-accept", async move {
            let _ = listener.accept().await;
        });
        let provider = LocalDnsRuntimeProvider::default();
        let stream = provider
            .connect_tcp(addr, Some("[::]:0".parse().unwrap()), Some(Duration::from_secs(2)))
            .await
            .expect("v4 DNS server must connect with family-normalized bind");
        drop(stream);
        accept.await.unwrap();
        assert!(seen_dests().lock().contains(&addr), "controller must see v4 DNS target {addr}");
    }
}
