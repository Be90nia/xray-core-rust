//! DNS 名称服务器：Server trait + Client + 工厂占位。
//!
//! 对应 Go `app/dns/nameserver.go`。
//!
//! ## 范围
//!
//! - `Server` trait：保持 dyn-compatible，手写 `Pin<Box<dyn Future>>`（与项目风格一致）。
//! - `Client` 结构体 + `new_client` 构造逻辑：完整翻译。
//! - `new_server` 工厂：占位（依赖 transport / routing / DoH/QUIC 客户端等 IO 边界）。

use std::{future::Future, net::IpAddr, pin::Pin, sync::Arc, time::Duration};

use xray_common::net::address::Address;
use xray_frame::scope::ComponentScope;
use xray_tls::utls;

use crate::{
    config::{IpOption, QueryStrategy, resolve_ip_option_override},
    error::DnsError,
};

pub mod cached;
pub mod doh;
pub mod dot;
pub mod fakedns;
pub mod local;
pub mod quic;
pub mod tcp;
pub mod udp;

/// DNS 名称服务器接口。对应 Go `Server` interface。
///
/// 实现：`ClassicNameServer` (UDP)、`TCPNameServer`、`DoHNameServer`、`QUICNameServer`、
/// `LocalNameServer`、`FakeDNSServer`。当前仅 `FakeDNSServer` 实现；其他等 transport
/// / hickory 等依赖就位后接入。
pub trait Server: Send + Sync {
    /// 服务名（用于日志/诊断）。
    fn name(&self) -> &str;

    /// 是否禁用缓存。
    fn is_disable_cache(&self) -> bool;

    /// 是否提供过期缓存数据（serveStale）。
    fn is_serve_stale(&self) -> bool {
        false
    }

    /// 启动期注册托管后台任务（P1-11）：唯一合法 spawn 时机 = 实例 start；
    /// 配置期零 spawn。默认无后台任务；缓存型 nameserver 覆写（cleanup →
    /// `CacheController::start_managed` → 实例 `FxScope` 托管）。
    fn start_managed_tasks(&self, _fx: &ComponentScope) {}

    /// GH #267：FakeDNS 引擎槽（仅 fakedns nameserver 返回 Some）。装配层据此
    /// 发现「本 DNS 服务需要实例级 FakeDNSEngine」并做依赖校验 + 绑定。
    fn fake_dns_slot(&self) -> Option<Arc<fakedns::FakeDnsEngineSlot>> {
        None
    }

    /// 停机收尾（GH #13）：关闭长活连接/端点（如 DoQ 复用连接）。默认无资源。
    fn close(&self) {}

    /// 查询域名对应的 IP。
    ///
    /// 返回 `(ips, ttl_seconds)`。
    #[allow(clippy::type_complexity)] // 签名类型即业务语义，抽 type alias 反而更晦涩
    fn query_ip<'a>(
        &'a self,
        domain: &'a str,
        option: IpOption,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>;
}

/// DNS 客户端：包装单个 Server，附加期望 IP / 超时 / 标签等。对应 Go `Client`。
pub struct Client {
    /// Go `Client.id`（infra/conf `servers[].id`，仅 Lua 脚本桥
    /// `xray.dns.Servers[i].ID` 消费；不参与 tag 匹配/tag 随机生成）。
    pub id: String,
    /// 内部 Server 实现。
    pub server: Box<dyn Server>,
    /// 是否跳过 fallback。
    pub skip_fallback: bool,
    /// 期望 IP 匹配器（Go `expectedIPs geodata.IPMatcher`）。
    /// Arc 形态：匹配器由 `IP_REG` 登记持有弱引用，client 持强引用到重装为止。
    pub expected_ips: Option<Arc<dyn xray_geodata::matcher::ip::IPMatcher>>,
    /// 不期望 IP 匹配器。
    pub unexpected_ips: Option<Arc<dyn xray_geodata::matcher::ip::IPMatcher>>,
    /// 标签（用于日志）。
    pub tag: String,
    /// 超时时长。
    pub timeout: Duration,
    /// 是否作为最终查询。
    pub final_query: bool,
    /// IP 选项。
    pub ip_option: IpOption,

    /// 策略 ID（用于多策略路由）。
    pub policy_id: u32,
    /// ActPrior 标记。
    pub act_prior: bool,
    /// ActUnprior 标记。
    pub act_unprior: bool,
    /// per-client `queryStrategy=USE_SYS`（Go `Client.checkSystem`）——查询时
    /// 按系统路由可达性钳制族选项，而非 AND 静态 `ip_option`（bd rofg③）。
    pub check_system: bool,

    /// 所属 `DnsService` 绑定的查询 dialer（GH #286/#198）。外层 `None` = 未绑定
    /// （直连调用/测试，退回进程级兼容槽）；`Some(v)` = 权威值（`v=None` 表示
    /// 所属实例未注入 → 直连兜底，不得回退进程级槽借到别的实例的 dispatcher）。
    query_dialer: parking_lot::RwLock<Option<Option<Arc<dyn crate::dial::QueryDialer>>>>,
}

/// 单个 NameServer 的 proto 配置（手写等价 Go `NameServer` proto message）。
///
/// proto 文件未生成，本结构作为上层构造 Client 的入参。
#[derive(Debug, Clone)]
pub struct NameServerConfig {
    /// 服务地址（域名或 IP）。
    pub address: Address,
    /// 客户端 IP（EDNS0 subnet）。
    pub client_ip: Vec<u8>,
    /// 端口（默认 53）。
    pub port: u16,
    /// 是否跳过 fallback。
    pub skip_fallback: bool,
    /// 是否优先解析。
    pub act_prior: bool,
    /// 是否降级解析。
    pub act_unprior: bool,
    /// 自定义 tag。
    pub tag: String,
    /// 自定义超时（毫秒）。0 表示默认 4000ms。Go `TimeoutMs` 为 uint64（GH #716）。
    pub timeout_ms: u64,
    /// 是否最终查询。
    pub final_query: bool,
    /// 是否禁用缓存。
    pub disable_cache: Option<bool>,
    /// 是否提供过期数据。
    pub serve_stale: Option<bool>,
    /// 过期 TTL。
    pub serve_expired_ttl: Option<u32>,
    /// 负缓存 TTL（秒）。None = 禁用。
    pub negative_ttl_secs: Option<u32>,
    /// 查询策略覆写（None 表示跟随全局）。
    pub query_strategy: Option<QueryStrategy>,
    /// DoH 请求路径缺省（构造函数 Default 覆盖面见 impl Default）。
    /// `+local` 后缀标记：强制直连拨号（绕过共享 dialer）。对应 Go
    /// nameserver.go:51-61 传 nil dispatcher 的 Local mode——防 DNS 查询经
    /// 路由进 proxy（防回环/防污染）。修复前后缀被剥后与 remote 共用
    /// dialer，语义丢失（bd wmdn②）。
    pub force_local: bool,
    /// 策略 ID。
    pub policy_id: u32,
    /// DoH 请求路径（GH #258：Go 保留完整 URL path，缺省 `/dns-query`）。
    /// 仅 DoH（https/h2c）消费；其余 scheme 忽略。
    pub doh_path: String,
    /// 期望 IP 规则（CIDR / geoip）。对应 Go `ExpectedIp`。
    pub expected_ip_rules: Vec<xray_geodata::pb::IpRule>,
    /// 不期望 IP 规则。对应 Go `UnexpectedIp`。
    pub unexpected_ip_rules: Vec<xray_geodata::pb::IpRule>,
}

impl Default for NameServerConfig {
    fn default() -> Self {
        Self {
            address: Address::IPv4(std::net::Ipv4Addr::UNSPECIFIED),
            client_ip: Vec::new(),
            port: 53,
            skip_fallback: false,
            act_prior: false,
            act_unprior: false,
            tag: String::new(),
            timeout_ms: 0,
            final_query: false,
            disable_cache: None,
            serve_stale: None,
            serve_expired_ttl: None,
            negative_ttl_secs: None,
            query_strategy: None,
            force_local: false,
            policy_id: 0,
            expected_ip_rules: Vec::new(),
            unexpected_ip_rules: Vec::new(),
            doh_path: String::new(),
        }
    }
}

impl Client {
    /// 从配置构造 Client。对应 Go `NewClient`。
    ///
    /// 入参：nameserver 配置 + 基线 IP 选项 + 可选 server 实现。
    /// ponytail: Go 用 `core.RequireFeatures` 从容器拿 Dispatcher，Rust 端要求调用方传入
    /// `Box<dyn Server>`，避免依赖全局容器。
    pub fn new(
        ns: NameServerConfig,
        base_ip_option: IpOption,
        server: Box<dyn Server>,
    ) -> Result<Self, DnsError> {
        let ip_option = resolve_ip_option_override(base_ip_option, ns.query_strategy);
        if !ip_option.ipv4_enable && !ip_option.ipv6_enable {
            return Err(DnsError::NoQueryStrategy(format!("{:?}", ns.address)));
        }

        let timeout = if ns.timeout_ms > 0 {
            Duration::from_millis(ns.timeout_ms)
        } else {
            Duration::from_millis(4000)
        };

        Ok(Self {
            id: String::new(),
            server,
            skip_fallback: ns.skip_fallback,
            // Go dns.go:89-92/142-145：tag 空 → `xray.system.<uuid>`（全局唯一，
            // 防用户配置碰撞后 IsOwnLink 误判环）；此前恒 "default"。
            tag: if ns.tag.is_empty() { crate::config::generate_random_tag() } else { ns.tag },
            timeout,
            final_query: ns.final_query,
            ip_option,
            policy_id: ns.policy_id,
            act_prior: ns.act_prior,
            act_unprior: ns.act_unprior,
            // Go nameserver.go:145 `checkSystem := ns.QueryStrategy == QueryStrategy_USE_SYS`。
            check_system: matches!(ns.query_strategy, Some(QueryStrategy::UseSys)),
            // matcher 构建失败 → 启动报错（Go BuildIPMatcher 错误上抛，
            // 此前静默 None 使 expectedIPs 过滤整体失效）。
            expected_ips: build_ip_matcher(&ns.expected_ip_rules)?,
            unexpected_ips: build_ip_matcher(&ns.unexpected_ip_rules)?,
            query_dialer: parking_lot::RwLock::new(None),
        })
    }

    /// 绑定所属 `DnsService` 的查询 dialer（`None` 同样权威：不回退进程级槽）。
    pub(crate) fn bind_query_dialer(&self, dialer: Option<Arc<dyn crate::dial::QueryDialer>>) {
        *self.query_dialer.write() = Some(dialer);
    }

    /// 委托查询给内部 Server：per-query option 先与 client 静态策略取 AND
    /// （对应 Go nameserver.go:173-180，双双禁用即 ErrEmptyResponse），再应用
    /// expected/unexpected IP 四分支过滤（nameserver.go 195-225）：
    /// 非 prior 的 expected 过滤空即 Err；非 unprior 的 unexpected 剥离空即 Err；
    /// actPrior/actUnprior 命中非空时替换结果集。
    #[allow(clippy::type_complexity)] // Box<dyn Future> 返回即 Server trait 签名形态
    pub fn query_ip<'a>(
        &'a self,
        domain: &'a str,
        option: IpOption,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>> {
        // Go nameserver.go:168-176：per-client UseSys → 按系统路由可达性钳制；
        // 其余策略 → 与 client 静态 ip_option AND。
        let option = if self.check_system {
            let (support_v4, support_v6) = crate::server::check_routes();
            IpOption {
                ipv4_enable: option.ipv4_enable && support_v4,
                ipv6_enable: option.ipv6_enable && support_v6,
                ..option
            }
        } else {
            IpOption {
                ipv4_enable: option.ipv4_enable && self.ip_option.ipv4_enable,
                ipv6_enable: option.ipv6_enable && self.ip_option.ipv6_enable,
                ..option
            }
        };
        if !option.ipv4_enable && !option.ipv6_enable {
            return Box::pin(async { Err(DnsError::EmptyResponse) });
        }
        let fut = self.server.query_ip(domain, option);
        // Go nameserver.go:184：查询 ctx 带本 client 的 tag 作为 `session.Inbound`
        // ——dns 出站据此判 ownLink 防环（proxy/dns/dns.go:242）。缺此标记时
        // 本服务自己的上游查询会被当用户流量再劫持一次，形成查询回环（D1）。
        let client_tag = self.tag.clone();
        // DNS 上游查询打标（xray_transport::dns_skip 设置点）：消费点（上游直连
        // 拨号）据此把 skip 拒拨限定在 Xray 自身查询，不影响用户流量（TUN 接管
        // 场景，Go dns_skip.go 语义）。
        let fut = Box::pin(crate::dial::scope_client_tag(
            client_tag,
            xray_transport::dns_skip::scope_dns_upstream_query(async move {
                // GH #88：Go `Client.QueryIP` 用 `context.WithTimeout(ctx, c.timeoutMs)`
                // 包住整个 server 调用——不依赖各 server 自身超时（如 LocalNameServer
                // 的 hickory resolver 无 deadline）。一处绝对期限，禁各段重置。
                let (ips, ttl) = match tokio::time::timeout(self.timeout, fut).await {
                    Ok(r) => r?,
                    Err(_elapsed) => {
                        return Err(DnsError::Features(xray_features::dns::DnsError::Timeout));
                    },
                };
                if ips.is_empty() {
                    return Err(DnsError::EmptyResponse);
                }
                let mut ips = ips;
                if let Some(m) = self.expected_ips.as_ref() {
                    if !self.act_prior {
                        ips = m.filter_ips(&ips);
                        if ips.is_empty() {
                            return Err(DnsError::EmptyResponse);
                        }
                    }
                }
                if let Some(m) = self.unexpected_ips.as_ref() {
                    if !self.act_unprior {
                        ips.retain(|ip| !m.match_ip(*ip));
                        if ips.is_empty() {
                            return Err(DnsError::EmptyResponse);
                        }
                    }
                }
                if let Some(m) = self.expected_ips.as_ref() {
                    if self.act_prior {
                        let matched = m.filter_ips(&ips);
                        if !matched.is_empty() {
                            ips = matched;
                        }
                    }
                }
                if let Some(m) = self.unexpected_ips.as_ref() {
                    if self.act_unprior {
                        let matched = m.filter_ips(&ips);
                        if !matched.is_empty() {
                            ips = matched;
                        }
                    }
                }
                Ok((ips, ttl))
            }),
        ));
        match self.query_dialer.read().clone() {
            Some(dialer) => Box::pin(crate::dial::scope_query_dialer(dialer, fut)),
            None => fut,
        }
    }
}

/// 从 IP 规则列表构建匹配器。对应 Go `geodata.IPReg.BuildIPMatcher`：
/// 规则列表为空 → None（无过滤）；构建失败 → 传播错误（启动报错）。
///
/// 走全局 `IP_REG`（Go 同）：`geoip:`/`ext:`/`ext-ip:` 在构造期从资产解析，
/// 读资产失败即 `Err`，不静默退化成空集（空集会让 expected/unexpected 过滤整体
/// 失效）；登记形态让 `IP_REG.reload()` 热更后同一 client 换结果。
fn build_ip_matcher(
    rules: &[xray_geodata::pb::IpRule],
) -> Result<Option<Arc<dyn xray_geodata::matcher::ip::IPMatcher>>, DnsError> {
    if rules.is_empty() {
        return Ok(None);
    }
    let matcher = xray_geodata::matcher::ip::IP_REG
        .build_ip_matcher(rules)
        .map_err(|e| DnsError::WireFormat(format!("build ip matcher: {e}")))?;
    Ok(Some(matcher))
}
/// - `tls://IP[:port]` → DoT (默认 853)
/// - `https://IP[:port][/path]` → DoH (默认 443, path 默认 /dns-query)
/// - `quic://IP[:port]` → DoQ (默认 853，Go nameserver_quic.go:41)
///
/// 接受 IP 或域名：IP 直连；域名运行期解析（bd mcpo——经路由出站时由
/// 路由系统解析，直连兜底每查询经 [`crate::dial::HostResolver`] 现解析）。
/// server_name (TLS SNI) 取自 IP 字符串或域名本身。
pub fn new_server(url: &str) -> Result<Box<dyn Server>, DnsError> {
    new_server_with_config(url, NameServerConfig::default()).map(|(server, _)| server)
}

/// 从 URL + 完整配置构造 Server。对应 Go `nameserver.go NewServer` 收全量
/// `dns.NameServer` proto——`TimeoutMs`/`ClientIp`/`DisableCache`/`ServeStale`/
/// `ServeExpiredTTL`/`NegativeTtl` 逐字段流入具体 nameserver 构造（cache +
/// query_timeout + EDNS0）。默认字段路径见 [`new_server`]。
///
/// 返回补好 `address`/`port`（URL 解析结果）的完整 config，供 `Client::new` 复用。
pub fn new_server_with_config(
    url: &str,
    mut cfg: NameServerConfig,
) -> Result<(Box<dyn Server>, NameServerConfig), DnsError> {
    // Go nameserver.go NewServer：整串 localhost/fakedns 特判
    let lower = url.trim().to_ascii_lowercase();
    if lower == "localhost" {
        return Ok((local::new_local_name_server()?, cfg));
    }
    if lower == "fakedns" {
        // GH #267：生产构造只给实例级空槽（由 Instance 依赖校验绑定 fakeDns
        // 引擎）；不再创建私有 `new_default` 兜底（其 fake IP 不在 dispatcher
        // 反查表内）。未绑定查询 fail-closed。
        let slot = fakedns::FakeDnsEngineSlot::new();
        return Ok((Box::new(fakedns::FakeDnsServer::from_slot(slot)), cfg));
    }

    let (scheme_raw, rest) = url.split_once("://").unwrap_or(("", url));
    // "+local" 后缀：Go 传 nil dispatcher 强制直连（nameserver.go:51-61）。
    // 标记进 cfg 流入各 server，拨号时绕过共享 dialer——修复前后缀被剥后
    // 与 remote 共用 dialer，可经路由进 proxy（bd wmdn②）。
    let force_local = scheme_raw.ends_with("+local");
    let scheme = scheme_raw.strip_suffix("+local").unwrap_or(scheme_raw);
    cfg.force_local = force_local;

    // GH #257：Go NewServer 的 URL scheme switch 不认识 `udp`，落入 generic
    // classic-UDP 兜底（Network_Unknown → UDP）；显式 `udp://` 是合法别名。
    let scheme = if scheme == "udp" { "" } else { scheme };
    let default_port = match scheme {
        "" | "tcp" => 53u16,
        "tls" => 853,
        "https" | "h2c" => 443,
        // Go nameserver_quic.go:41：DoQ 缺省端口 853。
        "quic" => 853,
        other => return Err(DnsError::WireFormat(format!("unknown DNS scheme: {other}"))),
    };

    // GH #258：DoH 保留完整 URL path（Go NewDoHNameServer 存 `url.String()`）；
    // 其余 scheme 仍只取 host:port。`/` 后的 path+query 原样进 cfg（无 path 时
    // 由 DohNameServer 落缺省 /dns-query）。
    let (host_port, path) = match rest.split_once('/') {
        Some((h, p)) if !h.is_empty() => (h, Some(format!("/{p}"))),
        _ => (rest, None),
    };
    if let Some(p) = path {
        cfg.doh_path = p;
    }

    let (address, port, server_name) = parse_dns_url_host(host_port, default_port)?;
    cfg.address = address;
    cfg.port = port;

    let server = match scheme {
        "" => udp::new_classic_name_server(&cfg)?,
        "tcp" => tcp::new_tcp_name_server(&cfg)?,
        "tls" => dot::new_dot_name_server(&cfg, server_name, utls::default_client_config())?,
        // ypsl：DoH 强制 ALPN h2——default_client_config 无 ALPN，真实 DoH server
        // （cloudflare/alidns 实测）按 HTTP/1.1 处理 h2 preface → GOAWAY
        // FRAME_SIZE_ERROR，每次查询 4s 超时回落系统 DNS。范式同 xray-tls
        // ech_doh DEFAULT_DOH_TLS_CONFIG；DoQ 在 quic.rs 自行覆写 alpn=doq。
        "https" => {
            let mut tls_cfg = (*utls::default_client_config()).clone();
            tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
            doh::new_doh_name_server(&cfg, server_name, std::sync::Arc::new(tls_cfg))?
        },
        "h2c" => doh::new_doh_h2c_name_server(&cfg)?,
        "quic" => quic::new_quic_name_server(&cfg, server_name, utls::default_client_config())?,
        _ => unreachable!(),
    };
    Ok((server, cfg))
}

/// 解析 DNS URL 的 host:port 部分（bd mcpo：域名返回 [`Address::Domain`]，
/// 运行期解析——经路由出站时由路由系统/outbound 解析，直连兜底时每查询
/// 经 [`crate::dial::HostResolver`] 现解析；弃启动期钉死 IP）。
///
/// server_name（TLS SNI）取 IP 字符串或域名本身。
fn parse_dns_url_host(input: &str, default_port: u16) -> Result<(Address, u16, String), DnsError> {
    if let Ok(sa) = input.parse::<std::net::SocketAddr>() {
        let addr = match sa.ip() {
            IpAddr::V4(v4) => Address::IPv4(v4),
            IpAddr::V6(v6) => Address::IPv6(v6),
        };
        return Ok((addr, sa.port(), sa.ip().to_string()));
    }
    if let Ok(v4) = input.parse::<std::net::Ipv4Addr>() {
        return Ok((Address::IPv4(v4), default_port, v4.to_string()));
    }
    if let Ok(v6) = input.parse::<std::net::Ipv6Addr>() {
        return Ok((Address::IPv6(v6), default_port, v6.to_string()));
    }
    // 域名 + 显式端口（`dns.google:853` / `[dns.example.com]:853`）。
    if let Some((host, port_str)) = input.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                let host = host.trim_start_matches('[').trim_end_matches(']');
                return Ok((Address::Domain(host.to_string()), port, host.to_string()));
            }
        }
    }
    // 裸域名（默认端口）。
    let host = input.trim();
    if host.is_empty() {
        return Err(DnsError::WireFormat("empty nameserver host".to_string()));
    }
    Ok((Address::Domain(host.to_string()), default_port, host.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 确保 rustls CryptoProvider 在并行测试中只初始化一次
    fn ensure_crypto_provider() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        });
    }

    /// 测试用 Server：固定返回指定 IP + TTL。
    struct StaticServer {
        name: String,
        ips: Vec<IpAddr>,
        ttl: u32,
    }

    impl Server for StaticServer {
        fn name(&self) -> &str {
            &self.name
        }

        fn is_disable_cache(&self) -> bool {
            false
        }

        fn query_ip<'a>(
            &'a self,
            _domain: &'a str,
            _option: IpOption,
        ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
        {
            let ips = self.ips.clone();
            let ttl = self.ttl;
            Box::pin(async move { Ok((ips, ttl)) })
        }
    }

    fn sample_ns() -> NameServerConfig {
        NameServerConfig {
            address: Address::Domain("8.8.8.8".to_string()),
            timeout_ms: 1000,
            tag: "gcp".to_string(),
            ..Default::default()
        }
    }

    /// GH #257：显式 `udp://` 与裸地址等价（Go classic-UDP 兜底）；未知 scheme 仍拒。
    #[test]
    fn explicit_udp_scheme_builds_classic_udp() {
        for url in ["udp://8.8.8.8", "udp://8.8.8.8:5353", "8.8.8.8"] {
            new_server_with_config(url, NameServerConfig::default())
                .unwrap_or_else(|e| panic!("{url} must build: {e}"));
        }
        assert!(new_server_with_config("xyz://8.8.8.8", NameServerConfig::default()).is_err());
    }

    /// GH #258：DoH 保留完整 URL path（无 path 落缺省 /dns-query，cfg 不覆写）。
    #[test]
    fn doh_config_path_preserved() {
        let (_, cfg) =
            new_server_with_config("https://8.8.8.8/resolve", NameServerConfig::default())
                .expect("custom path");
        assert_eq!(cfg.doh_path, "/resolve");
        let (_, cfg) = new_server_with_config(
            "https://8.8.8.8/dns-query/tenant-a",
            NameServerConfig::default(),
        )
        .expect("deep path");
        assert_eq!(cfg.doh_path, "/dns-query/tenant-a");
        let (_, cfg) = new_server_with_config("https://8.8.8.8", NameServerConfig::default())
            .expect("default path");
        assert_eq!(cfg.doh_path, "", "no path in URL must not override default");
    }

    /// GH #88：Client 级 timeout 必须包住整个委托 future（LocalNameServer 等
    /// 无自身 deadline 的 server 不能挂穿配置的超时）。
    #[tokio::test(start_paused = true)]
    async fn client_timeout_bounds_delegated_query() {
        struct HangingServer;
        impl Server for HangingServer {
            fn name(&self) -> &str {
                "hanging"
            }

            fn is_disable_cache(&self) -> bool {
                true
            }

            fn query_ip<'a>(
                &'a self,
                _domain: &'a str,
                _option: IpOption,
            ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
            {
                Box::pin(async {
                    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                    Ok((vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)], 1))
                })
            }
        }
        let ns = NameServerConfig { timeout_ms: 50, ..NameServerConfig::default() };
        let client = Client::new(ns, IpOption::all(), Box::new(HangingServer)).unwrap();
        let r = client.query_ip("slow.example", IpOption::all()).await;
        match r {
            Err(DnsError::Features(xray_features::dns::DnsError::Timeout)) => {},
            other => panic!("expected Features(Timeout), got {other:?}"),
        }
    }

    #[test]
    fn client_new_with_default_timeout_when_zero() {
        let mut ns = sample_ns();
        ns.timeout_ms = 0;
        let server: Box<dyn Server> =
            Box::new(StaticServer { name: "test".to_string(), ips: Vec::new(), ttl: 0 });
        let client = Client::new(ns, IpOption::all(), server).unwrap();
        assert_eq!(client.timeout, Duration::from_millis(4000));
    }

    #[test]
    fn client_new_uses_configured_timeout() {
        let ns = sample_ns();
        let server: Box<dyn Server> =
            Box::new(StaticServer { name: "test".to_string(), ips: Vec::new(), ttl: 0 });
        let client = Client::new(ns, IpOption::all(), server).unwrap();
        assert_eq!(client.timeout, Duration::from_millis(1000));
        assert_eq!(client.tag, "gcp");
    }

    /// GH #716：timeoutMs 全 u64 边界精确保留（0 → 缺省 4s），deadline 构造
    /// 不溢出/不 panic。
    #[test]
    fn client_new_preserves_u64_timeout_boundaries() {
        let over_u32 = u64::from(u32::MAX) + 1;
        for (ms, expected) in [
            (0u64, Duration::from_millis(4000)),
            (1, Duration::from_millis(1)),
            (u64::from(u32::MAX), Duration::from_millis(u64::from(u32::MAX))),
            (over_u32, Duration::from_millis(over_u32)),
            (u64::MAX, Duration::from_millis(u64::MAX)),
        ] {
            let mut ns = sample_ns();
            ns.timeout_ms = ms;
            let server: Box<dyn Server> =
                Box::new(StaticServer { name: "test".to_string(), ips: Vec::new(), ttl: 0 });
            let client = Client::new(ns, IpOption::all(), server).unwrap();
            assert_eq!(client.timeout, expected, "timeout_ms {ms}");
        }
        let deadline =
            xray_frame::deadline::Budget::tokio().deadline(Duration::from_millis(u64::MAX));
        let _ = deadline.is_expired();
    }

    /// S4（bd snr4r）：`geoip` 类规则由全局 `IP_REG` 在构造期解析——资产读不到即
    /// `Err`（Go `nameserver.go:115` 把 `BuildIPMatcher` 的 err 直接上抛），
    /// 不退化成空集（空集会让 expected/unexpected 过滤整体失效且无日志）。
    #[test]
    fn build_ip_matcher_geoip_missing_asset_is_error_not_empty_set() {
        let rule = xray_geodata::pb::IpRule {
            value: Some(xray_geodata::pb::ip_rule::Value::Geoip(xray_geodata::pb::GeoIpRule {
                file: "s4-dns-missing-geoip-never-exists.dat".into(),
                code: "CN".into(),
                reverse_match: false,
            })),
        };
        let err = build_ip_matcher(&[rule]).err().expect("缺资产必须 Err，不得退化成空集");
        assert!(err.to_string().contains("build ip matcher"), "got: {err}");

        // 空规则 → None（无过滤），不是错误。
        assert!(build_ip_matcher(&[]).unwrap().is_none());
    }

    #[test]
    fn new_server_recognizes_localhost_and_fakedns() {
        let local = new_server("localhost").unwrap();
        assert_eq!(local.name(), "localhost");
        let local_ci = new_server("LocalHost").unwrap();
        assert_eq!(local_ci.name(), "localhost");
        let fake = new_server("fakedns").unwrap();
        assert!(fake.name().contains("FakeDNS"), "got: {}", fake.name());
    }

    #[test]
    fn new_server_strips_local_suffix() {
        // Go：https+local / tcp+local / quic+local 与无后缀版本等价（Rust 均直连）。
        let a = new_server("tcp+local://8.8.8.8").unwrap();
        assert!(a.name().contains("TCP") || a.name().contains("tcp"), "got: {}", a.name());
        let b = new_server("https+local://8.8.8.8").unwrap();
        assert!(b.name().starts_with("DoH:"), "got: {}", b.name());
    }

    #[test]
    fn new_server_h2c_scheme_builds_plain_doh() {
        let ns = new_server("h2c://8.8.8.8").unwrap();
        assert!(ns.name().starts_with("DoH-h2c:"), "got: {}", ns.name());
    }

    #[test]
    fn client_new_rejects_when_both_v4_v6_disabled_by_override() {
        let mut ns = sample_ns();
        // 强制子 ns 仅查 IPv6，但基线 IP 选项禁用 IPv6。
        ns.query_strategy = Some(QueryStrategy::UseIp6);
        let server: Box<dyn Server> =
            Box::new(StaticServer { name: "test".to_string(), ips: Vec::new(), ttl: 0 });
        let base = IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false };
        match Client::new(ns, base, server) {
            Err(DnsError::NoQueryStrategy(_)) => {},
            Err(e) => panic!("expected NoQueryStrategy, got error: {e:?}"),
            Ok(_) => panic!("expected error, got Ok"),
        }
    }

    #[tokio::test]
    async fn client_query_ip_delegates_to_server() {
        let ns = sample_ns();
        let server: Box<dyn Server> = Box::new(StaticServer {
            name: "test".to_string(),
            ips: vec![IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))],
            ttl: 60,
        });
        let client = Client::new(ns, IpOption::all(), server).unwrap();
        let (ips, ttl) = client.query_ip("example.com", IpOption::all()).await.unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ttl, 60);
    }

    /// 7qxjj①：查询期间 client tag 必须对 dialer 可见（Go nameserver.go:184
    /// `session.ContextWithInbound`）——dns 出站 ownLink 判定靠它认领本服务
    /// 自己的上游查询，缺失即回环零应答。
    #[tokio::test]
    async fn client_query_ip_exposes_client_tag_to_dialer() {
        struct TagCapturingServer(Arc<parking_lot::Mutex<Option<String>>>);

        impl Server for TagCapturingServer {
            fn name(&self) -> &str {
                "capture"
            }

            fn is_disable_cache(&self) -> bool {
                false
            }

            fn query_ip<'a>(
                &'a self,
                _domain: &'a str,
                _option: IpOption,
            ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
            {
                let seen = Arc::clone(&self.0);
                Box::pin(async move {
                    *seen.lock() = crate::dial::current_client_tag();
                    Ok((vec![IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9))], 60))
                })
            }
        }

        let seen: Arc<parking_lot::Mutex<Option<String>>> = Arc::default();
        let client = Client::new(
            sample_ns(),
            IpOption::all(),
            Box::new(TagCapturingServer(Arc::clone(&seen))),
        )
        .unwrap();
        client.query_ip("example.com", IpOption::all()).await.unwrap();
        assert_eq!(
            seen.lock().as_deref(),
            Some("gcp"),
            "查询期间必须暴露本 client 的 tag（dialer 侧据此判 ownLink）"
        );
        // scope 退出后不得残留（跨查询串味 = 别的 client 被误判 ownLink）。
        assert_eq!(crate::dial::current_client_tag(), None);
    }

    #[test]
    fn new_server_udp_for_plain_ip() {
        let server = new_server("8.8.8.8").unwrap();
        assert!(server.name().starts_with("UDP"));
    }

    #[test]
    fn new_server_tcp_for_tcp_scheme() {
        let server = new_server("tcp://8.8.8.8").unwrap();
        assert!(server.name().starts_with("TCP"));
    }

    #[test]
    fn new_server_dot_for_tls_scheme() {
        ensure_crypto_provider();
        let server = new_server("tls://8.8.8.8").unwrap();
        assert!(server.name().starts_with("DoT"));
    }

    #[test]
    fn new_server_doh_for_https_scheme() {
        ensure_crypto_provider();
        let server = new_server("https://8.8.8.8").unwrap();
        assert!(server.name().starts_with("DoH"));
    }

    #[test]
    fn new_server_quic_for_quic_scheme() {
        ensure_crypto_provider();
        let server = new_server("quic://8.8.8.8").unwrap();
        assert!(server.name().starts_with("DoQ"));
    }

    #[test]
    fn new_server_rejects_unknown_scheme() {
        assert!(new_server("foo://8.8.8.8").is_err());
    }

    /// bd mcpo：域名 NS 接受（运行期解析，弃启动期钉死）。
    #[test]
    fn new_server_accepts_domain_name() {
        let (server, cfg) =
            new_server_with_config("tls://dns.example.com", NameServerConfig::default())
                .expect("domain nameserver should build");
        assert!(cfg.address.as_domain().is_some());
        assert_eq!(cfg.port, 853);
        assert_eq!(server.name(), "DoT:dns.example.com:853");
    }

    /// 域名 + 显式端口形态。
    #[test]
    fn parse_domain_url_with_explicit_port() {
        let (_, cfg) = new_server_with_config(
            "https://dns.example.com:8443/dns-query",
            NameServerConfig::default(),
        )
        .expect("domain nameserver with port should build");
        assert_eq!(cfg.address.as_domain(), Some("dns.example.com"));
        assert_eq!(cfg.port, 8443);
    }

    #[test]
    fn new_server_parses_custom_port() {
        let server = new_server("tcp://8.8.8.8:5353").unwrap();
        assert!(server.name().contains("5353"));
    }

    #[test]
    fn server_trait_is_dyn_compatible() {
        // 验证 trait 可作 trait object。
        let s: Box<dyn Server> =
            Box::new(StaticServer { name: "x".to_string(), ips: Vec::new(), ttl: 0 });
        assert_eq!(s.name(), "x");
        assert!(!s.is_disable_cache());
    }
}
