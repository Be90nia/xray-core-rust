//! DNS-over-QUIC (DoQ) nameserver。对应 Go `app/dns/nameserver_quic.go`。
//!
//! ## 实现
//!
//! - quinn QUIC endpoint → connect → open_bi → 2B len prefix + DNS wire format（与 DoT 一致）。
//! - ALPN: `doq`（RFC 9250）。
//! - 默认端口 853。
//! - 自动接入 cache（实现 `CachedNameserver`）。
//! - 域名上游：配置期保留原样，查询期经 [`crate::dial`] 的 resolver 现解析
//!   （多候选顺序回退）；SNI/证书校验始终用配置的原始 hostname（Go `nameserver_quic.go`
//!   `openConnection`：`tlsConfig.ServerName = s.destination.Address.String()`，`quic.DialAddr`
//!   自行解析）。
//!
//! ## 连接复用（GH #13）
//!
//! - 同一 nameserver 缓存一条 QUIC 连接（`CachedDoqConnection`），各查询/A+AAAA
//!   并发各开独立双向流；连接失效时经 `connect_gate` 串行重建一次（防踩踏）。
//! - 建连/开流/读写都受入口绝对 `deadline` 约束，重试不延长调用方预算。
//! - 连接级失败丢弃并重试一次；停机 `close()` 关闭连接且拒新查询。
//!
//! ## 跳过范围
//!
//! - 走 Xray routing/dispatcher 出口（直接用 quinn；Go DoQ 无 dispatcher 接线）

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use hickory_proto::rr::RecordType;
use quinn::{ClientConfig as QuinnClientConfig, Endpoint, crypto::rustls::QuicClientConfig};
use tokio_rustls::rustls::ClientConfig;
use xray_common::net::{destination::Destination, port::Port};
use xray_frame::{
    deadline::{Budget, BudgetDeadline},
    scope::ComponentScope,
};

use crate::{
    cache_controller::CacheController,
    config::IpOption,
    dial::{HostResolver, resolve_dest_addrs},
    dnscommon::{
        AtomicReqIdGen, IpRecord, ReqIdGen, build_dns_query, parse_dns_response,
        parsed_to_ip_record,
    },
    error::DnsError,
    nameserver::{
        NameServerConfig, Server,
        cached::{CachedNameserver, QueryOutcome, query_ip},
    },
};

/// DoQ ALPN 协议标识（RFC 9250）。
const DOQ_ALPN: &[u8] = b"doq";

/// 缓存的 QUIC 连接（GH #13）：同一 nameserver 复用一条连接，各查询开独立流。
struct CachedDoqConnection {
    endpoint: Endpoint,
    conn: quinn::Connection,
    generation: u64,
}

/// 单次流尝试的失败分类：连接级（可丢弃连接并重试一次）vs 终局（超时/解析错）。
enum DoqAttemptError {
    Connection(DnsError),
    Fatal(DnsError),
}

fn close_cached_connection(c: CachedDoqConnection) {
    c.conn.close(0u32.into(), b"doq connection closed");
    c.endpoint.close(0u32.into(), b"doq connection closed");
}

/// 建连尝试的端点 RAII 守卫：失败/超时/future 被取消时显式 close，
/// 避免 quinn endpoint driver 与未完成握手悬挂到空闲超时。
struct CloseEndpointOnDrop<'a> {
    endpoint: &'a Endpoint,
    armed: bool,
}

impl Drop for CloseEndpointOnDrop<'_> {
    fn drop(&mut self) {
        if !self.armed {
            self.endpoint.close(0u32.into(), b"doq connect attempt aborted");
        }
    }
}

/// 读错误是否属于连接级失败（可丢弃连接并重试一次）而非协议/流终局错误。
fn read_error_is_connection_level(conn: &quinn::Connection, err: &quinn::ReadExactError) -> bool {
    conn.close_reason().is_some()
        || matches!(err, quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(_)))
}

/// 停机后的统一拒绝错误（Go 无停机态；本仓 `Server::close` 为终局闸）。
fn closed_error() -> DnsError {
    DnsError::WireFormat("doq nameserver closed".to_string())
}

/// DoQ DNS nameserver。
///
/// 结构与 `DotNameServer` 对称，区别：QUIC transport（quinn）替代 TCP+TLS。
pub struct DoqNameServer {
    name: String,
    /// 远端 DNS 服务器（IP 直连；域名查询期现解析——与 DoT/TCP 同语义）。
    /// 保留 `Destination` 而非 `SocketAddr`：hostname 必须活到拨号期做 SNI。
    dest: Destination,
    server_name: String,
    tls_config: Arc<ClientConfig>,
    cache: Arc<CacheController>,
    client_ip: Vec<u8>,
    query_timeout: Duration,
    id_gen: AtomicReqIdGen,
    /// 域名解析器（直连兜底路径）。
    resolver: Arc<dyn HostResolver>,
    /// 复用连接槽（GH #13）：`parking_lot` 短临界（同步 close 可立即取锁）。
    connection: Arc<parking_lot::Mutex<Option<CachedDoqConnection>>>,
    /// 重连串行闸：同一时刻只有一个建连者，避免并发查询踩踏式握手。
    connect_gate: tokio::sync::Mutex<()>,
    /// 连接代号（丢弃/关闭时按代号校验，防误清新连接）。
    next_generation: AtomicU64,
    /// 停机闸：`close_connection` 置位后拒绝新建/复用连接（防关闭竞态漏网重建）。
    closed: AtomicBool,
}

impl DoqNameServer {
    #[must_use]
    #[allow(clippy::too_many_arguments)] // 装配面直译（Go NewServerClient + resolver 注入），打包结构属 API 变更
    pub fn new(
        dest: Destination,
        server_name: String,
        tls_config: Arc<ClientConfig>,
        cache: Arc<CacheController>,
        client_ip: Vec<u8>,
        query_timeout: Duration,
        resolver: Arc<dyn HostResolver>,
    ) -> Self {
        let name = format!("DoQ:{}:{}", dest.address(), dest.port());
        Self {
            name,
            dest,
            server_name,
            tls_config,
            cache,
            client_ip,
            query_timeout,
            id_gen: AtomicReqIdGen::new(),
            resolver,
            connection: Arc::new(parking_lot::Mutex::new(None)),
            connect_gate: tokio::sync::Mutex::new(()),
            next_generation: AtomicU64::new(1),
            closed: AtomicBool::new(false),
        }
    }

    pub fn from_config(
        ns: &NameServerConfig,
        server_name: String,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Box<dyn Server>, DnsError> {
        // 地址接受 IP 或域名（Go `NewQUICNameServer` 只做 `net.ParseAddress`，
        // 不解析；域名留到拨号期，与 DoT/TCP 同语义）。
        let dest = Destination::udp(ns.address.clone(), Port::new(ns.port));
        let timeout_dur = if ns.timeout_ms > 0 {
            Duration::from_millis(ns.timeout_ms)
        } else {
            Duration::from_millis(4000)
        };
        let cache = Arc::new(CacheController::new(
            format!("DoQ:{}:{}", dest.address(), dest.port()),
            ns.disable_cache.unwrap_or(false),
            ns.serve_stale.unwrap_or(false),
            ns.serve_expired_ttl.unwrap_or(0),
            ns.negative_ttl_secs.unwrap_or(0),
        ));
        // P1-11：cleanup 不在配置期 spawn——启动期经 Server::start_managed_tasks 注册。
        Ok(Box::new(Arc::new(Self::new(
            dest,
            server_name,
            tls_config,
            cache,
            ns.client_ip.clone(),
            timeout_dur,
            Arc::new(crate::dial::SystemHostResolver),
        ))))
    }

    /// 从 rustls ClientConfig 构造 quinn ClientConfig（加 ALPN doq）。
    fn make_quinn_client_config(&self) -> Result<QuinnClientConfig, DnsError> {
        let mut tls = (*self.tls_config).clone();
        tls.alpn_protocols = vec![DOQ_ALPN.to_vec()];
        let quic = QuicClientConfig::try_from(Arc::new(tls))
            .map_err(|e| DnsError::WireFormat(format!("quinn QuicClientConfig: {e}")))?;
        Ok(QuinnClientConfig::new(Arc::new(quic)))
    }

    /// 创建 quinn client endpoint，socket 经系统拨号 UDP 路径创建（controllers 绑
    /// 物理接口；resolveOnOwn 激活时无显式作用域也套用实例策略）。
    async fn make_client_endpoint(&self, target: SocketAddr) -> Result<Endpoint, DnsError> {
        let bind_addr = SocketAddr::new(
            if target.is_ipv4() {
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            },
            0,
        );
        let tokio_sock = xray_transport::system_dialer::with_resolve_on_own_policy(
            xray_transport::system_dialer::dial_udp_packet_conn(bind_addr, target),
        )
        .await
        .map_err(|e| DnsError::WireFormat(format!("doq udp bind: {e}")))?;
        let std_sock = tokio_sock
            .into_std()
            .map_err(|e| DnsError::WireFormat(format!("doq udp socket: {e}")))?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| DnsError::WireFormat("doq: no tokio runtime".to_string()))?;
        let mut endpoint = Endpoint::new(quinn::EndpointConfig::default(), None, std_sock, runtime)
            .map_err(|e| DnsError::WireFormat(format!("quinn endpoint: {e}")))?;
        endpoint.set_default_client_config(self.make_quinn_client_config()?);
        Ok(endpoint)
    }

    /// 单族查询（族未启用返回 `None`，不拨号）。
    async fn query_once_if_enabled(
        &self,
        enabled: bool,
        fqdn: &str,
        record_type: RecordType,
        deadline: BudgetDeadline,
    ) -> Option<Result<IpRecord, DnsError>> {
        if !enabled {
            return None;
        }
        Some(self.query_once(fqdn, record_type, deadline).await)
    }

    /// 新建一条连接（域名现解析 + 多候选回退；SNI 用配置的原始 hostname）。
    async fn connect_new(
        &self,
        deadline: &BudgetDeadline,
    ) -> Result<(Endpoint, quinn::Connection), DnsError> {
        // 域名现解析（IP 直连 = 单候选），解析与后续各阶段共享整条查询的绝对
        // deadline。多候选按序回退（与 DoT/TCP 同一 dial 语义）：Go `quic.DialAddr`
        // 只取 `net.ResolveUDPAddr` 的首地址，本仓沿用多地址回退，v6 优先不可达时
        // 不致整体失败。
        let addrs = deadline
            .timeout(resolve_dest_addrs(&self.dest, self.resolver.as_ref()))
            .await
            .map_err(|_| DnsError::WireFormat(format!("doq resolve {} timeout", self.dest)))?
            .map_err(|e| DnsError::WireFormat(format!("doq resolve {}: {e}", self.dest)))?;

        let mut failures: Vec<String> = Vec::new();
        let mut skipped = 0usize;
        let mut connected = None;
        for target in addrs {
            // TUN 接管的 DNS 服务器：Xray 自身上游查询拒拨（Go localdns
            // client.go:99-103 同语义），跳过该候选试后续地址。
            if xray_transport::dns_skip::is_skipped_dns_query(target) {
                skipped += 1;
                continue;
            }
            let endpoint = self.make_client_endpoint(target).await?;
            let mut guard = CloseEndpointOnDrop { endpoint: &endpoint, armed: false };
            // QUIC connect：SNI/证书校验用配置的原始 hostname（`server_name`），
            // 解析出的 IP 只作 socket 目标（Go `openConnection` 同语义）。
            let connect_fut = endpoint
                .connect(target, &self.server_name)
                .map_err(|e| DnsError::WireFormat(format!("doq connect initiate: {e}")))?;
            match deadline.timeout(connect_fut).await {
                Ok(Ok(conn)) => {
                    guard.armed = true;
                    drop(guard);
                    connected = Some((endpoint, conn));
                    break;
                },
                Ok(Err(e)) => failures.push(format!("{target}: {e}")),
                Err(_) => failures
                    .push(format!("{target}: connect timeout after {:?}", self.query_timeout)),
            }
        }
        match connected {
            Some(pair) => Ok(pair),
            // 全部候选都是 TUN 接管的 DNS 服务器：保持跳过语义（不被路由系统当成
            // 普通失败重试）。
            None if failures.is_empty() && skipped > 0 => {
                Err(DnsError::SkipDnsServer(self.dest.to_string()))
            },
            None => Err(DnsError::WireFormat(format!(
                "doq connect {} failed on all candidate(s): {}",
                self.dest,
                failures.join("; ")
            ))),
        }
    }

    /// 取可复用的活动连接；没有/已死则经 `connect_gate` 串行新建（防并发踩踏）。
    async fn get_connection(
        &self,
        deadline: &BudgetDeadline,
    ) -> Result<(quinn::Connection, u64), DnsError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_error());
        }
        {
            let guard = self.connection.lock();
            if let Some(c) = guard.as_ref() {
                if c.conn.close_reason().is_none() {
                    return Ok((c.conn.clone(), c.generation));
                }
            }
        }
        // 慢路径：串行重连（同刻只一个握手；其余查询持各自绝对 deadline 等闸）。
        let _gate = deadline
            .timeout(self.connect_gate.lock())
            .await
            .map_err(|_| DnsError::WireFormat("doq connect gate timeout".to_string()))?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_error());
        }
        {
            let mut guard = self.connection.lock();
            if let Some(c) = guard.as_ref() {
                if c.conn.close_reason().is_none() {
                    return Ok((c.conn.clone(), c.generation));
                }
                if let Some(dead) = guard.take() {
                    close_cached_connection(dead);
                }
            }
        }
        let (endpoint, conn) = self.connect_new(deadline).await?;
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let entry = CachedDoqConnection { endpoint, conn: conn.clone(), generation };
        {
            let mut guard = self.connection.lock();
            // 关闭与本建连并发：close_connection 先置 closed 再取槽，这里持锁复核，
            // 命中即关掉刚建的连接（不留关闭后仍存活的缓存连接）。
            if self.closed.load(Ordering::SeqCst) {
                drop(guard);
                close_cached_connection(entry);
                return Err(closed_error());
            }
            *guard = Some(entry);
        }
        Ok((conn, generation))
    }

    /// 丢弃指定代号的死连接（不误清已换上的新连接）。
    fn discard_connection(&self, generation: u64) {
        let mut guard = self.connection.lock();
        if guard.as_ref().is_some_and(|c| c.generation == generation) {
            if let Some(dead) = guard.take() {
                close_cached_connection(dead);
            }
        }
    }

    /// 关闭当前连接/端点（停机路径；幂等、终局——之后再查询直接拒绝）。
    pub fn close_connection(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let taken = self.connection.lock().take();
        if let Some(c) = taken {
            close_cached_connection(c);
        }
    }

    /// 在共享连接上开一条独立双向流完成一次查询。
    async fn query_on_connection(
        &self,
        conn: &quinn::Connection,
        req_id: u16,
        record_type: RecordType,
        len_be: [u8; 2],
        payload: &[u8],
        deadline: &BudgetDeadline,
    ) -> Result<IpRecord, DoqAttemptError> {
        // open bidirectional stream。
        let (mut send, mut recv) = deadline
            .timeout(conn.open_bi())
            .await
            .map_err(|_| {
                DoqAttemptError::Fatal(DnsError::WireFormat("doq open_bi timeout".to_string()))
            })?
            .map_err(|e| {
                DoqAttemptError::Connection(DnsError::WireFormat(format!("doq open_bi: {e}")))
            })?;

        // 写 2B 长度前缀 + payload。
        deadline
            .timeout(send.write_all(&len_be))
            .await
            .map_err(|_| {
                DoqAttemptError::Fatal(DnsError::WireFormat("doq write len timeout".to_string()))
            })?
            .map_err(|e| {
                DoqAttemptError::Connection(DnsError::WireFormat(format!("doq write len: {e}")))
            })?;
        deadline
            .timeout(send.write_all(payload))
            .await
            .map_err(|_| {
                DoqAttemptError::Fatal(DnsError::WireFormat(
                    "doq write payload timeout".to_string(),
                ))
            })?
            .map_err(|e| {
                DoqAttemptError::Connection(DnsError::WireFormat(format!("doq write payload: {e}")))
            })?;
        // finish() 是同步调用（不等待网络），无需套 deadline。
        send.finish().map_err(|e| {
            DoqAttemptError::Connection(DnsError::WireFormat(format!("doq finish send: {e}")))
        })?;

        // 读 2 字节长度前缀。
        let mut len_buf = [0u8; 2];
        deadline
            .timeout(recv.read_exact(&mut len_buf))
            .await
            .map_err(|_| {
                DoqAttemptError::Fatal(DnsError::WireFormat("doq read len timeout".to_string()))
            })?
            .map_err(|e| {
                let msg = format!("doq read len: {e:?}");
                if read_error_is_connection_level(conn, &e) {
                    DoqAttemptError::Connection(DnsError::WireFormat(msg))
                } else {
                    DoqAttemptError::Fatal(DnsError::WireFormat(msg))
                }
            })?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        // 帧长由 2B 地址空间天然封顶 65535；0 长度非法（RFC 9250 响应必须是 DNS 消息）。
        if resp_len == 0 {
            return Err(DoqAttemptError::Fatal(DnsError::WireFormat(format!(
                "invalid doq response length: {resp_len}"
            ))));
        }

        // 读响应 payload。
        let mut buf = vec![0u8; resp_len];
        deadline
            .timeout(recv.read_exact(&mut buf))
            .await
            .map_err(|_| {
                DoqAttemptError::Fatal(DnsError::WireFormat("doq read payload timeout".to_string()))
            })?
            .map_err(|e| {
                let err = DnsError::WireFormat(format!("doq read payload: {e}"));
                if read_error_is_connection_level(conn, &e) {
                    DoqAttemptError::Connection(err)
                } else {
                    DoqAttemptError::Fatal(err)
                }
            })?;

        // 713x6：解析时刻取自注入时钟（CacheController P1-12 单钟语义）。
        let now = self.cache.clock().now_instant();
        let parsed =
            parse_dns_response(&buf, req_id, record_type, now).map_err(DoqAttemptError::Fatal)?;
        Ok(parsed_to_ip_record(&parsed, now))
    }

    /// 发送单次 DNS 查询（DoQ），等待响应。
    ///
    /// bd 2iauj：连接/开流/写/读全部按调用方传入的整条查询绝对 `deadline` 收场
    /// （Go nameserver_quic.go:93-98 入口算一次、:119 每个 req 复用同一时刻）。
    ///
    /// GH #13：复用 nameserver 级 QUIC 连接，各查询开独立流；建连失败或连接级
    /// 流失败丢弃连接并有界重试一次（不延长调用方 deadline）。
    async fn query_once(
        &self,
        fqdn: &str,
        record_type: RecordType,
        deadline: BudgetDeadline,
    ) -> Result<IpRecord, DnsError> {
        let req_id = self.id_gen.next_id();
        let payload = build_dns_query(fqdn, record_type, req_id, &self.client_ip)?;

        let len_be = u16::try_from(payload.len())
            .map_err(|_| DnsError::WireFormat("query too large for DoQ".to_string()))?
            .to_be_bytes();

        let mut last_err = None;
        for attempt in 0..2 {
            let (conn, generation) = match self.get_connection(&deadline).await {
                Ok(v) => v,
                Err(e) => {
                    if attempt == 0 {
                        // Go getConnection 建连失败重试一次（受同一绝对 deadline 约束）。
                        last_err = Some(e);
                        continue;
                    }
                    return Err(e);
                },
            };
            match self
                .query_on_connection(&conn, req_id, record_type, len_be, &payload, &deadline)
                .await
            {
                Ok(rec) => return Ok(rec),
                Err(DoqAttemptError::Connection(e)) => {
                    self.discard_connection(generation);
                    if attempt == 0 {
                        last_err = Some(e);
                        continue;
                    }
                    return Err(e);
                },
                Err(DoqAttemptError::Fatal(e)) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| DnsError::WireFormat("doq query failed".to_string())))
    }
}

impl Drop for DoqNameServer {
    fn drop(&mut self) {
        self.close_connection();
    }
}

impl CachedNameserver for DoqNameServer {
    fn cache_controller(&self) -> &CacheController {
        &self.cache
    }

    fn query_timeout(&self) -> Duration {
        self.query_timeout
    }

    async fn send_query(&self, fqdn: &str, option: IpOption) -> QueryOutcome {
        let mut outcome = QueryOutcome::default();

        // bd 2iauj：整条查询只算一次绝对 deadline（Go nameserver_quic.go:93-98
        // 在 sendQuery 入口算 `deadline`，:119 每个 req 用同一时刻）。
        // W4 面 3：取时统一走 Budget::tokio()（Tokio 源内部 = tokio Instant，
        // pause/advance 语义不变）。
        let deadline = Budget::tokio().deadline(self.query_timeout);

        // A/AAAA 并发（Go `nameserver_quic.go` 每个 req 独立 goroutine 拨号）：
        // 串行 = 2×RTT，并发 = 1×RTT。
        let (v4, v6) = tokio::join!(
            self.query_once_if_enabled(option.ipv4_enable, fqdn, RecordType::A, deadline.clone()),
            self.query_once_if_enabled(
                option.ipv6_enable,
                fqdn,
                RecordType::AAAA,
                deadline.clone()
            ),
        );
        match v4 {
            Some(Ok(rec)) => outcome.rec_v4 = Some(rec),
            Some(Err(e)) => outcome.errors.push(e),
            None => {},
        }
        match v6 {
            Some(Ok(rec)) => outcome.rec_v6 = Some(rec),
            Some(Err(e)) => outcome.errors.push(e),
            None => {},
        }

        outcome
    }
}

impl Server for Arc<DoqNameServer> {
    fn name(&self) -> &str {
        self.name.as_str()
    }

    fn is_disable_cache(&self) -> bool {
        self.cache.disable_cache
    }

    fn is_serve_stale(&self) -> bool {
        self.cache.serve_stale
    }

    fn start_managed_tasks(&self, fx: &ComponentScope) {
        self.cache.start_managed(fx, crate::cache_controller::CLEANUP_INTERVAL);
    }

    fn close(&self) {
        self.close_connection();
    }

    fn query_ip<'a>(
        &'a self,
        domain: &'a str,
        option: IpOption,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>> {
        Box::pin(query_ip(self.clone(), domain, option))
    }
}

/// 构造 DoQ nameserver。
pub fn new_quic_name_server(
    ns: &NameServerConfig,
    server_name: String,
    tls_config: Arc<ClientConfig>,
) -> Result<Box<dyn Server>, DnsError> {
    DoqNameServer::from_config(ns, server_name, tls_config)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "713x6：测试计时不得改语义（契约）——测试取时/等待窗口保持原语义，时钟禁令只约束生产路径"
    )]
    use std::{net::Ipv4Addr, sync::atomic::AtomicUsize, time::Instant};

    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{Name, RData, Record, RecordType},
    };
    use quinn::{ServerConfig as QuinnServerConfig, crypto::rustls::QuicServerConfig};
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use xray_common::net::address::Address;

    use super::*;
    use crate::config::IpOption;

    /// IP 目标的 UDP `Destination`（测试构造用）。
    fn udp_dest(addr: SocketAddr) -> Destination {
        Destination::udp(Address::from(addr.ip()), Port::new(addr.port()))
    }

    /// 固定候选列表的解析器：不碰系统解析栈，域名候选可控。
    struct StaticResolver(Vec<IpAddr>);

    impl HostResolver for StaticResolver {
        fn resolve(
            &self,
            _host: String,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>> {
            let addrs = self.0.clone();
            Box::pin(async move { Ok(addrs) })
        }
    }

    /// 恒失败的解析器（解析失败路径，不 panic）。
    struct FailingResolver;

    impl HostResolver for FailingResolver {
        fn resolve(
            &self,
            _host: String,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>> {
            Box::pin(async move { Err(std::io::Error::other("getaddrinfo: name not found")) })
        }
    }

    /// 确保 rustls CryptoProvider 在并行测试中只初始化一次
    fn ensure_crypto_provider() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        });
    }

    fn make_a_response(req_id: u16, fqdn: &str, ips: Vec<Ipv4Addr>, ttl: u32) -> Vec<u8> {
        let name = Name::parse(fqdn, None).unwrap();
        let mut msg = Message::new(req_id, MessageType::Response, OpCode::Query);
        msg.add_query(Query::query(name.clone(), RecordType::A));
        for ip in ips {
            let rec =
                Record::from_rdata(name.clone(), ttl, RData::A(hickory_proto::rr::rdata::A(ip)));
            msg.add_answer(rec);
        }
        msg.to_vec().unwrap()
    }

    fn make_aaaa_response(req_id: u16, fqdn: &str, ip: std::net::Ipv6Addr, ttl: u32) -> Vec<u8> {
        let name = Name::parse(fqdn, None).unwrap();
        let mut msg = Message::new(req_id, MessageType::Response, OpCode::Query);
        msg.add_query(Query::query(name.clone(), RecordType::AAAA));
        let rec =
            Record::from_rdata(name.clone(), ttl, RData::AAAA(hickory_proto::rr::rdata::AAAA(ip)));
        msg.add_answer(rec);
        msg.to_vec().unwrap()
    }

    /// 计数型 mock DoQ 服务器（GH #13）：记录接受连接数 + 接受的流数，可在
    /// 首连接首流应答后关闭连接（测重连）。
    #[allow(clippy::type_complexity)]
    async fn spawn_counting_doq_server(
        a_ip: Ipv4Addr,
        aaaa_ip: std::net::Ipv6Addr,
        close_first_conn: bool,
    ) -> (
        SocketAddr,
        Arc<ClientConfig>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        ensure_crypto_provider();
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();

        let key = PrivateKeyDer::try_from(key_der).unwrap();
        let mut server_config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        server_config.alpn_protocols = vec![DOQ_ALPN.to_vec()];
        let quic_server_config = QuicServerConfig::try_from(Arc::new(server_config)).unwrap();
        let quinn_server_config = QuinnServerConfig::with_crypto(Arc::new(quic_server_config));

        let endpoint =
            Endpoint::server(quinn_server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let conns_srv = Arc::clone(&conns);
        let streams_srv = Arc::clone(&streams);

        let handle = xray_common::testing::spawn("counting-doq-server", async move {
            while let Some(incoming) = endpoint.accept().await {
                let Ok(conn) = incoming.await else { continue };
                let idx = conns_srv.fetch_add(1, Ordering::SeqCst);
                let close_after = close_first_conn && idx == 0;
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    streams_srv.fetch_add(1, Ordering::SeqCst);
                    let mut len_buf = [0u8; 2];
                    if recv.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let plen = usize::from(u16::from_be_bytes(len_buf));
                    let mut buf = vec![0u8; plen];
                    if recv.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    let Ok(query_msg) = Message::from_vec(&buf) else { break };
                    let (qtype, qname) = query_msg
                        .queries
                        .first()
                        .map(|q| (q.query_type(), q.name().to_string()))
                        .unwrap_or((RecordType::A, "example.com.".to_string()));
                    let resp = match qtype {
                        RecordType::AAAA => {
                            make_aaaa_response(query_msg.metadata.id, &qname, aaaa_ip, 60)
                        },
                        _ => make_a_response(query_msg.metadata.id, &qname, vec![a_ip], 60),
                    };
                    let resp_len = u16::try_from(resp.len()).unwrap().to_be_bytes();
                    let _ = send.write_all(&resp_len).await;
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                    if close_after {
                        // 让客户端读完本流响应后再关连接（否则 CONNECTION_CLOSE
                        // 可能先于/并发于响应数据到达，首个查询就失败）。
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        conn.close(0u32.into(), b"first-conn-done");
                        break;
                    }
                }
            }
        });

        let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der)).unwrap();
        let client_config = Arc::new(
            ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
        );
        (addr, client_config, conns, streams, handle)
    }

    /// GH #13：并发查询共享同一条 QUIC 连接、各开独立流（连接数=1，流数=查询数）。
    #[tokio::test]
    async fn doq_reuses_connection_across_concurrent_streams() {
        use std::sync::atomic::Ordering;

        let (addr, tls_config, conns, streams, _h) = spawn_counting_doq_server(
            Ipv4Addr::new(10, 0, 0, 7),
            "2001:db8::7".parse().unwrap(),
            false,
        )
        .await;
        let ns = Arc::new(DoqNameServer::new(
            udp_dest(addr),
            "localhost".to_string(),
            tls_config,
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_secs(5),
            Arc::new(crate::dial::SystemHostResolver),
        ));
        let dl = || Budget::tokio().deadline(Duration::from_secs(5));

        let (r1, r2, r3, r4) = tokio::join!(
            ns.query_once("q1.example.", RecordType::A, dl()),
            ns.query_once("q2.example.", RecordType::A, dl()),
            ns.query_once("q3.example.", RecordType::A, dl()),
            ns.query_once("q4.example.", RecordType::A, dl()),
        );
        for r in [r1, r2, r3, r4] {
            assert_eq!(r.unwrap().ips, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))]);
        }
        assert_eq!(conns.load(Ordering::SeqCst), 1, "concurrent queries must share one connection");
        assert_eq!(streams.load(Ordering::SeqCst), 4, "each query opens its own stream");

        // A/AAAA 并发也复用同一连接（两条独立流）。
        let outcome = ns
            .send_query(
                "dual.example.",
                IpOption { ipv4_enable: true, ipv6_enable: true, fake_enable: false },
            )
            .await;
        assert!(outcome.errors.is_empty(), "dual query errors: {:?}", outcome.errors);
        assert!(outcome.rec_v4.is_some() && outcome.rec_v6.is_some());
        assert_eq!(conns.load(Ordering::SeqCst), 1, "A/AAAA must not create a second endpoint");
        assert_eq!(streams.load(Ordering::SeqCst), 6);
    }

    /// GH #13：远端关闭连接后，后续并发查询只触发一次重连且共享新连接。
    #[tokio::test]
    async fn doq_reconnects_once_after_connection_closed() {
        use std::sync::atomic::Ordering;

        let (addr, tls_config, conns, streams, _h) = spawn_counting_doq_server(
            Ipv4Addr::new(10, 0, 0, 8),
            "2001:db8::8".parse().unwrap(),
            true,
        )
        .await;
        let ns = Arc::new(DoqNameServer::new(
            udp_dest(addr),
            "localhost".to_string(),
            tls_config,
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_secs(5),
            Arc::new(crate::dial::SystemHostResolver),
        ));
        let dl = || Budget::tokio().deadline(Duration::from_secs(5));
        let first = ns.query_once("first.example.", RecordType::A, dl()).await.unwrap();
        assert_eq!(first.ips, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8))]);
        assert_eq!(conns.load(Ordering::SeqCst), 1);

        // 等客户端观察到服务端 CONNECTION_CLOSE（确定性轮询连接槽）。
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let closed = {
                let guard = ns.connection.lock();
                guard.as_ref().is_none_or(|c| c.conn.close_reason().is_some())
            };
            if closed {
                break;
            }
            assert!(Instant::now() < deadline, "client never observed server connection close");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let (a, b) = tokio::join!(
            ns.query_once("a.example.", RecordType::A, dl()),
            ns.query_once("b.example.", RecordType::A, dl()),
        );
        assert!(a.is_ok() && b.is_ok(), "reconnect must succeed: {a:?} {b:?}");
        assert_eq!(
            conns.load(Ordering::SeqCst),
            2,
            "concurrent reconnect must create one connection"
        );
        assert_eq!(
            streams.load(Ordering::SeqCst),
            3,
            "two queries on new connection use two streams"
        );

        ns.close_connection();
        assert!(
            ns.connection.lock().is_none(),
            "close_connection must release endpoint/connection"
        );
    }

    /// 启动 mock DoQ server：自签 TLS + ALPN doq + accept 一次连接 + 回一个预设 DNS 响应。
    async fn spawn_mock_doq_server(
        fqdn: &str,
        ips: Vec<Ipv4Addr>,
        ttl: u32,
    ) -> (SocketAddr, Arc<ClientConfig>, tokio::task::JoinHandle<()>) {
        spawn_mock_doq_server_delayed(fqdn, ips, ttl, Duration::ZERO, Duration::ZERO).await
    }

    /// 同上，但响应拆两段回：先睡 `len_delay` 回 2B 长度前缀，再睡 `payload_delay`
    /// 回响应体（bd 2iauj：分段预算制下两段读各起一份满额预算）。
    async fn spawn_mock_doq_server_delayed(
        fqdn: &str,
        ips: Vec<Ipv4Addr>,
        ttl: u32,
        len_delay: Duration,
        payload_delay: Duration,
    ) -> (SocketAddr, Arc<ClientConfig>, tokio::task::JoinHandle<()>) {
        ensure_crypto_provider();
        // rcgen 自签证书（SAN: localhost）。
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();

        // rustls server config + ALPN doq。
        let key = PrivateKeyDer::try_from(key_der).unwrap();
        let mut server_config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        server_config.alpn_protocols = vec![DOQ_ALPN.to_vec()];

        let quic_server_config = QuicServerConfig::try_from(Arc::new(server_config)).unwrap();
        let quinn_server_config = QuinnServerConfig::with_crypto(Arc::new(quic_server_config));

        let endpoint =
            Endpoint::server(quinn_server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let fqdn_owned = fqdn.to_string();

        let handle = xray_common::testing::spawn("spawn-mock-doq-server-accept", async move {
            if let Some(incoming) = endpoint.accept().await {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                let mut len_buf = [0u8; 2];
                if recv.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let plen = usize::from(u16::from_be_bytes(len_buf));
                let mut buf = vec![0u8; plen];
                if recv.read_exact(&mut buf).await.is_err() {
                    return;
                }

                let query_msg = Message::from_vec(&buf).unwrap();
                let resp = make_a_response(query_msg.metadata.id, &fqdn_owned, ips.clone(), ttl);
                let resp_len = u16::try_from(resp.len()).unwrap().to_be_bytes();
                tokio::time::sleep(len_delay).await;
                let _ = send.write_all(&resp_len).await;
                tokio::time::sleep(payload_delay).await;
                let _ = send.write_all(&resp).await;
                let _ = send.finish();

                // 保持连接活着等 client 读完响应，再让 endpoint 自然结束
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            // endpoint drop 后关闭所有连接，但此时 client 已读完
        });

        // 信任自签证书的 client config。
        let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der)).unwrap();
        let client_config = Arc::new(
            ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
        );

        (addr, client_config, handle)
    }

    #[tokio::test]
    async fn doq_query_once_returns_a_record() {
        let (addr, tls_config, _h) =
            spawn_mock_doq_server("example.com.", vec![Ipv4Addr::new(10, 0, 0, 1)], 120).await;

        let ns = DoqNameServer::new(
            udp_dest(addr),
            "localhost".to_string(),
            tls_config,
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_secs(5),
            Arc::new(crate::dial::SystemHostResolver),
        );
        let rec = ns
            .query_once(
                "example.com.",
                RecordType::A,
                Budget::tokio().deadline(Duration::from_secs(5)),
            )
            .await
            .unwrap();
        assert_eq!(rec.ips.len(), 1);
        assert_eq!(rec.ips[0], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(rec.ttl_seconds(Instant::now()) <= 120);
    }

    #[tokio::test]
    async fn doq_send_query_v4_only() {
        let (addr, tls_config, _h) =
            spawn_mock_doq_server("z.com.", vec![Ipv4Addr::new(8, 8, 8, 8)], 60).await;

        let ns = DoqNameServer::new(
            udp_dest(addr),
            "localhost".to_string(),
            tls_config,
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_secs(5),
            Arc::new(crate::dial::SystemHostResolver),
        );
        let outcome = ns
            .send_query(
                "z.com.",
                IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false },
            )
            .await;
        assert!(outcome.rec_v4.is_some());
        assert!(outcome.rec_v6.is_none());
        assert!(outcome.errors.is_empty());
    }

    #[tokio::test]
    async fn doq_connect_failure_returns_error() {
        // 裸 `ClientConfig::builder()` 依赖进程级 provider；本用例不经 mock server 夹具，
        // 须自装（否则 `--exact` 单跑 panic，全量只是碰巧被别的用例先装好）。
        ensure_crypto_provider();
        // 连一个不存在的端口，连接应超时或失败。
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der)).unwrap();
        let tls_config = Arc::new(
            ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
        );

        let ns = DoqNameServer::new(
            udp_dest(addr),
            "localhost".to_string(),
            tls_config,
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_millis(500),
            Arc::new(crate::dial::SystemHostResolver),
        );
        let outcome = ns
            .send_query(
                "bad.com.",
                IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false },
            )
            .await;
        assert!(outcome.rec_v4.is_none());
        assert_eq!(outcome.errors.len(), 1);
    }

    /// 实时跑 `send_query`，返回（墙钟耗时, 结果）。
    ///
    /// 不用 tokio 暂停时钟：暂停下真实 socket/QUIC IO 不随 advance 推进（本机实测
    /// 拨号在 1s mock 预算内始终未完成），只能靠墙钟测「整条查询多久收场」。
    async fn timed_query(
        ns: Arc<DoqNameServer>,
        fqdn: &'static str,
        option: IpOption,
    ) -> (Duration, QueryOutcome) {
        let started = Instant::now();
        let outcome = ns.send_query(fqdn, option).await;
        (started.elapsed(), outcome)
    }

    /// bd 2iauj 回归钉：整条查询 deadline 覆盖**所有阶段**——mock 上游拆两段回
    /// （长度前缀 700ms、正文再 700ms），1s 预算下第二段必须按入口绝对时刻失败。
    /// 分段预算制下两段各起 1s（700+700 都在各段预算内），查询 ~1.4s 成功返回，
    /// 本测试必红。
    #[tokio::test]
    async fn doq_total_deadline_covers_slow_response() {
        let (addr, tls_config, _h) = spawn_mock_doq_server_delayed(
            "slow.com.",
            vec![Ipv4Addr::new(10, 0, 0, 5)],
            60,
            Duration::from_millis(700),
            Duration::from_millis(700),
        )
        .await;
        let ns = Arc::new(DoqNameServer::new(
            udp_dest(addr),
            "localhost".to_string(),
            tls_config,
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_secs(1),
            Arc::new(crate::dial::SystemHostResolver),
        ));

        let (elapsed, outcome) = timed_query(
            ns,
            "slow.com.",
            IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false },
        )
        .await;

        // 判别证据：必须死在**第二段读**上（握手/首段失败 = 前提没成立，测试无效）。
        assert_eq!(outcome.errors.len(), 1);
        assert!(
            outcome.errors[0].to_string().contains("doq read payload timeout"),
            "必须在第二段读上按绝对 deadline 失败，got: {:?}",
            outcome.errors
        );
        assert!(
            elapsed >= Duration::from_millis(900) && elapsed <= Duration::from_millis(1350),
            "total query deadline must be 1s, elapsed={elapsed:?}"
        );
    }

    /// GH #83：域名形式 DoQ 上游在**配置期**必须被接受（改前 `from_config`
    /// 直接 `Err("doq nameserver requires IP address")`），且 hostname 保留在
    /// 名字里——TLS SNI/证书校验取的是它，不能提前降成 IP。
    #[test]
    fn doq_domain_config_is_accepted() {
        ensure_crypto_provider();
        let ns = NameServerConfig {
            address: Address::Domain("dns.example.com".to_string()),
            port: 853,
            ..Default::default()
        };
        let server = new_quic_name_server(
            &ns,
            "dns.example.com".to_string(),
            xray_tls::utls::default_client_config(),
        )
        .expect("域名 DoQ 上游必须在配置期被接受");
        assert_eq!(server.name(), "DoQ:dns.example.com:853");
    }

    /// GH #83：域名上游查询期现解析并连上 mock 上游。
    ///
    /// SNI 钉点：`server_name` = mock 证书 SAN（`localhost`），配置的域名只作
    /// 解析目标。实现若拿解析结果当 SNI，证书校验会失败、本测试必红。
    #[tokio::test]
    async fn doq_domain_query_resolves_and_connects() {
        let (addr, tls_config, _h) =
            spawn_mock_doq_server("example.com.", vec![Ipv4Addr::new(10, 0, 0, 9)], 60).await;

        let ns = DoqNameServer::new(
            Destination::udp(
                Address::Domain("dns.example.test".to_string()),
                Port::new(addr.port()),
            ),
            "localhost".to_string(),
            tls_config,
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_secs(5),
            Arc::new(StaticResolver(vec![addr.ip()])),
        );
        let rec = ns
            .query_once(
                "example.com.",
                RecordType::A,
                Budget::tokio().deadline(Duration::from_secs(5)),
            )
            .await
            .expect("域名上游应解析并连上 mock");
        assert_eq!(rec.ips, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))]);
    }

    /// GH #83：域名解析失败 → 可读错误（点名 host + resolve 阶段），不 panic。
    #[tokio::test]
    async fn doq_domain_resolve_failure_is_readable() {
        ensure_crypto_provider();
        let ns = DoqNameServer::new(
            Destination::udp(Address::Domain("no-such-host.invalid".to_string()), Port::new(853)),
            "no-such-host.invalid".to_string(),
            xray_tls::utls::default_client_config(),
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_secs(1),
            Arc::new(FailingResolver),
        );
        let err = ns
            .query_once(
                "example.com.",
                RecordType::A,
                Budget::tokio().deadline(Duration::from_secs(1)),
            )
            .await
            .expect_err("解析失败必须报错");
        let msg = err.to_string();
        assert!(msg.contains("doq resolve"), "错误须点名解析阶段: {msg}");
        assert!(msg.contains("no-such-host.invalid"), "错误须点名 host: {msg}");
        assert!(msg.contains("name not found"), "错误须带底层原因: {msg}");
    }

    /// GH #13：停机关闭缓存连接/端点（endpoint driver 排空）且后续查询拒连。
    #[tokio::test]
    async fn doq_close_connection_drains_endpoint_and_rejects_new_queries() {
        use std::sync::atomic::Ordering;

        let (addr, tls_config, conns, _streams, _h) = spawn_counting_doq_server(
            Ipv4Addr::new(10, 0, 0, 10),
            "2001:db8::10".parse().unwrap(),
            false,
        )
        .await;
        let ns = Arc::new(DoqNameServer::new(
            udp_dest(addr),
            "localhost".to_string(),
            tls_config,
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_secs(5),
            Arc::new(crate::dial::SystemHostResolver),
        ));
        let dl = || Budget::tokio().deadline(Duration::from_secs(5));
        let rec = ns.query_once("close.example.", RecordType::A, dl()).await.unwrap();
        assert_eq!(rec.ips, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))]);
        assert_eq!(conns.load(Ordering::SeqCst), 1);

        let (conn, endpoint) = {
            let guard = ns.connection.lock();
            let c = guard.as_ref().expect("query must cache connection");
            (c.conn.clone(), c.endpoint.clone())
        };
        ns.close_connection();
        assert!(ns.connection.lock().is_none(), "close must release cached connection");
        tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle())
            .await
            .expect("endpoint connections/driver must drain after close");
        assert!(conn.close_reason().is_some(), "close must close the cached connection");

        let err = ns.query_once("after-close.example.", RecordType::A, dl()).await.unwrap_err();
        assert!(
            err.to_string().contains("doq nameserver closed"),
            "post-shutdown query must fail closed, got: {err}"
        );
        assert_eq!(conns.load(Ordering::SeqCst), 1, "closed nameserver must not reconnect");
    }
}
