//! FakeDNS server：实现 `Server` trait，委托给 `FakeDnsEngine`。
//!
//! 对应 Go `app/dns/nameserver_fakedns.go`。

use std::{future::Future, net::IpAddr, pin::Pin, sync::Arc};

use xray_common::net::address::Address;

use crate::{
    config::{IpOption, to_net_ip},
    error::DnsError,
    fakedns::{Holder, HolderMulti},
    nameserver::Server,
};

/// FakeDNS 引擎抽象。对应 Go `features/dns.FakeDNSEngine` 接口。
///
/// `Holder` 与 `HolderMulti` 都实现此 trait（对应 Go `FakeDNSEngineRev0` 子接口）。
pub trait FakeDnsEngine: Send + Sync {
    /// 为域名生成 Fake IP（不带 v4/v6 过滤）。
    fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<IpAddr>;

    /// 为域名生成 Fake IP，按 v4/v6 过滤。
    fn get_fake_ip_for_domain_3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr>;

    /// 反查域名。
    fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<String>;

    /// IP 是否在池中。
    fn is_ip_in_pool(&self, ip: IpAddr) -> bool;
}

impl FakeDnsEngine for Holder {
    fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<IpAddr> {
        Holder::get_fake_ip_for_domain(self, domain)
    }

    fn get_fake_ip_for_domain_3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr> {
        Holder::get_fake_ip_for_domain_3(self, domain, ipv4, ipv6)
    }

    fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<String> {
        Holder::get_domain_from_fake_dns(self, ip)
    }

    fn is_ip_in_pool(&self, ip: IpAddr) -> bool {
        Holder::is_ip_in_pool(self, ip)
    }
}

impl FakeDnsEngine for HolderMulti {
    fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<IpAddr> {
        HolderMulti::get_fake_ip_for_domain(self, domain)
    }

    fn get_fake_ip_for_domain_3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr> {
        HolderMulti::get_fake_ip_for_domain_3(self, domain, ipv4, ipv6)
    }

    fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<String> {
        HolderMulti::get_domain_from_fake_dns(self, ip)
    }

    fn is_ip_in_pool(&self, ip: IpAddr) -> bool {
        HolderMulti::is_ip_in_pool(self, ip)
    }
}

/// 实例级 FakeDNS 引擎槽（GH #267）。对应 Go `nameserver.go:70-79` 经
/// `RequireFeatures` 从所属 Instance 取到的唯一 `FakeDNSEngine`。
///
/// 生产装配：`new_server_with_config("fakedns")` 创建槽并随 `FakeDnsServer`
/// 持有；`Instance::new_from_built` 在 feature 创建后校验 provider 并把
/// `FakeDnsFeature` 的同一 `Arc<HolderMulti>` 绑进槽（与 dispatcher 桥同实例）。
///
/// 未绑定查询 fail-closed（空结果，不分配任何未登记 fake IP）；不再有私有
/// `Holder` 兜底（那会让反查/嗅探丢失原始域名）。
#[derive(Default)]
pub struct FakeDnsEngineSlot {
    engine: std::sync::OnceLock<Arc<dyn FakeDnsEngine>>,
}

impl FakeDnsEngineSlot {
    /// 空槽（装配期绑定前）。
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 绑定引擎（只允许一次；二次绑定返回错误值不覆盖）。同一槽内引擎不可替换，
    /// 实例间槽互不相干（GH #267：另一实例绑定不改本实例引擎）。
    pub fn bind(&self, engine: Arc<dyn FakeDnsEngine>) -> Result<(), Arc<dyn FakeDnsEngine>> {
        self.engine.set(engine)
    }

    /// 已绑定引擎（测试/诊断用）。
    #[must_use]
    pub fn get(&self) -> Option<Arc<dyn FakeDnsEngine>> {
        self.engine.get().cloned()
    }
}

impl FakeDnsEngine for FakeDnsEngineSlot {
    fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<IpAddr> {
        match self.engine.get() {
            Some(e) => e.get_fake_ip_for_domain(domain),
            None => Vec::new(),
        }
    }

    fn get_fake_ip_for_domain_3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr> {
        match self.engine.get() {
            Some(e) => e.get_fake_ip_for_domain_3(domain, ipv4, ipv6),
            None => Vec::new(),
        }
    }

    fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<String> {
        self.engine.get()?.get_domain_from_fake_dns(ip)
    }

    fn is_ip_in_pool(&self, ip: IpAddr) -> bool {
        self.engine.get().is_some_and(|e| e.is_ip_in_pool(ip))
    }
}

enum FakeDnsEngineRef {
    Engine(Arc<dyn FakeDnsEngine>),
    Slot(Arc<FakeDnsEngineSlot>),
}

impl FakeDnsEngineRef {
    fn get_fake_ip_for_domain_3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr> {
        match self {
            Self::Engine(e) => e.get_fake_ip_for_domain_3(domain, ipv4, ipv6),
            Self::Slot(s) => s.get_fake_ip_for_domain_3(domain, ipv4, ipv6),
        }
    }
}

/// FakeDNS 名称服务器。对应 Go `FakeDNSServer`。
pub struct FakeDnsServer {
    engine: FakeDnsEngineRef,
}

impl FakeDnsServer {
    /// 构造（直接持有引擎；测试/程序化装配）。对应 Go `NewFakeDNSServer`。
    #[must_use]
    pub fn new<E: FakeDnsEngine + 'static>(engine: E) -> Self {
        Self { engine: FakeDnsEngineRef::Engine(Arc::new(engine)) }
    }

    /// 以实例级槽构造（生产装配路径，引擎由 Instance 依赖校验后绑定）。
    #[must_use]
    pub fn from_slot(slot: Arc<FakeDnsEngineSlot>) -> Self {
        Self { engine: FakeDnsEngineRef::Slot(slot) }
    }
}

impl Server for FakeDnsServer {
    fn name(&self) -> &str {
        "FakeDNS"
    }

    fn is_disable_cache(&self) -> bool {
        true
    }

    fn fake_dns_slot(&self) -> Option<Arc<FakeDnsEngineSlot>> {
        match &self.engine {
            FakeDnsEngineRef::Slot(slot) => Some(Arc::clone(slot)),
            FakeDnsEngineRef::Engine(_) => None,
        }
    }

    fn query_ip<'a>(
        &'a self,
        domain: &'a str,
        option: IpOption,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>> {
        let engine = &self.engine;
        Box::pin(async move {
            // 优先用 _3 方法（支持 v4/v6 过滤，对应 Go FakeDNSEngineRev0 探测）。
            let raw =
                engine.get_fake_ip_for_domain_3(domain, option.ipv4_enable, option.ipv6_enable);
            let addresses: Vec<Address> = raw
                .into_iter()
                .map(|ip| match ip {
                    IpAddr::V4(v) => Address::IPv4(v),
                    IpAddr::V6(v) => Address::IPv6(v),
                })
                .collect();
            let ips = to_net_ip(&addresses)?;
            if !ips.is_empty() {
                Ok((ips, 1)) // fakeIP ttl 是 1（与 Go 一致）
            } else {
                Err(DnsError::EmptyResponse)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::fakedns::FakeDnsPool;

    #[test]
    fn name_and_cache_flag_match_go() {
        let holder = Holder::new_default().unwrap();
        let s = FakeDnsServer::new(holder);
        assert_eq!(s.name(), "FakeDNS");
        assert!(s.is_disable_cache());
    }

    #[tokio::test]
    async fn query_ip_returns_fake_ip_with_ttl_one() {
        let holder = Holder::new_default().unwrap();
        let s = FakeDnsServer::new(holder);
        let (ips, ttl) = s.query_ip("example.com", IpOption::all()).await.unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ttl, 1);
    }

    #[tokio::test]
    async fn query_ip_filters_by_ip_option() {
        let holder = Holder::new_default().unwrap();
        let s = FakeDnsServer::new(holder);
        let v6_only = IpOption { ipv4_enable: false, ipv6_enable: true, fake_enable: false };
        // holder 是 v4 池，v6 查询应返回空响应。
        match s.query_ip("example.com", v6_only).await {
            Err(DnsError::EmptyResponse) => {},
            other => panic!("expected EmptyResponse, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn holder_multi_also_serves() {
        let multi = HolderMulti::new(vec![FakeDnsPool::default_v4()]).unwrap();
        let s = FakeDnsServer::new(multi);
        let (ips, _) = s.query_ip("x.com", IpOption::all()).await.unwrap();
        assert_eq!(ips.len(), 1);
        assert!(matches!(ips[0], IpAddr::V4(_)));
    }

    #[test]
    #[allow(clippy::neg_cmp_op_on_partial_ord)] // 存量清零批次：neg_cmp_op_on_partial_ord
    fn fake_dns_engine_trait_implemented_for_holder_variants() {
        // 验证 trait object 可创建（编译期检查）。
        let h: Box<dyn FakeDnsEngine> = Box::new(Holder::new_default().unwrap());
        assert!(!h.is_ip_in_pool(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    /// GH #267：DNS 侧 fakedns server 的引擎由实例绑定的槽提供（198.18.0.0/15
    /// 而非私有 240/4 兜底），且与 dispatcher 同引擎可反查。
    #[tokio::test]
    async fn factory_serves_bound_engine_and_reverse_resolves() {
        let multi = std::sync::Arc::new(
            HolderMulti::new(vec![FakeDnsPool {
                ip_pool: "198.18.0.0/15".to_string(),
                lru_size: 65535,
            }])
            .unwrap(),
        );
        let (server, _) =
            crate::nameserver::new_server_with_config("fakedns", Default::default()).unwrap();
        let slot = server.fake_dns_slot().expect("production fakedns server must expose a slot");
        let engine: std::sync::Arc<dyn FakeDnsEngine> = multi.clone();
        assert!(slot.bind(std::sync::Arc::clone(&engine)).is_ok(), "first bind must succeed");

        let (ips, ttl) = server.query_ip("example.com", IpOption::all()).await.unwrap();
        assert_eq!(ttl, 1);
        assert!(
            multi.is_ip_in_pool(ips[0]),
            "must come from the bound 198.18.0.0/15 pool, got {ips:?}"
        );
        assert_eq!(
            multi.get_domain_from_fake_dns(ips[0]).as_deref(),
            Some("example.com"),
            "same engine must reverse-resolve the DNS-side fake IP"
        );
        // 槽绑定后不可被替换（另一引擎绑定失败，原引擎不变）。
        let other = std::sync::Arc::new(Holder::new_default().unwrap());
        assert!(slot.bind(other).is_err(), "second bind must fail, not replace the engine");
        let (ips_after, _) = server.query_ip("example.com", IpOption::all()).await.unwrap();
        assert!(multi.is_ip_in_pool(ips_after[0]), "bound engine must remain unchanged");
    }

    /// GH #267：未绑定槽 fail-closed（不分配任何未登记 fake IP），不再有私有
    /// `new_default` 兜底。
    #[tokio::test]
    async fn unbound_slot_does_not_allocate_untracked_fake_ips() {
        let (server, _) =
            crate::nameserver::new_server_with_config("fakedns", Default::default()).unwrap();
        match server.query_ip("example.com", IpOption::all()).await {
            Err(DnsError::EmptyResponse) => {},
            other => panic!("unbound fakedns must fail closed, got {other:?}"),
        }
    }
}
