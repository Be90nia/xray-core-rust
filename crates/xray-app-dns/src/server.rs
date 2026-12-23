//! 顶层 DNS 服务。对应 Go `app/dns/dns.go`。
//!
//! ## 范围
//!
//! - `DnsService` 顶层结构 + 配置构造：完整翻译。
//! - `sort_clients`：业务核心，独立可测。
//! - `lookup_ip`：完整翻译（hosts 查询部分），nameservers 查询部分依赖 `Server` trait
//!   实际执行，由调用方在 trait 实现后接入。
//! - `check_routes`：系统路由探测（IPv4/IPv6 可达性），对应 Go `utils.CheckRoutes`。
//!
//! ## 跳过范围
//!
//! - `parallelQuery` / `serialQuery`：多 nameserver 并行/串行查询编排，留 trait
//!   方法占位，调用方提供具体实现（实现时需要持有 `tokio::task::JoinSet`）。
//! - Go `init()` 全局注册：Rust 无副作用全局。

use std::{
    borrow::Cow,
    net::IpAddr,
    sync::{Arc, OnceLock},
};

use parking_lot::{Mutex, RwLock};
use xray_features::{Feature, dns::DnsError as FeaturesDnsError};
use xray_frame::scope::ComponentScope;

use crate::{
    config::{IpOption, QueryStrategy, to_net_ip},
    error::DnsError,
    hosts::StaticHosts,
    nameserver::Client,
};

/// 域名匹配信息（与 Go `DomainMatcherInfo` 对齐）。
#[derive(Debug, Clone)]
pub struct DomainMatcherInfo {
    /// 对应 `clients` 向量中的索引。
    pub client_idx: u16,
    /// 调试用的规则字符串。
    pub domain_rule: String,
}

/// 顶层 DNS 服务配置。对应 Go `app/dns/config.go::Config`（手写）。
pub struct DnsServiceConfig {
    /// 全局客户端 IP（EDNS0 subnet）。
    pub client_ip: Vec<u8>,
    /// 查询策略。
    pub query_strategy: crate::config::QueryStrategy,
    /// tag（用于日志）。
    pub tag: String,
    /// 静态 hosts 表。
    pub hosts: StaticHosts,
    /// 已构造的 clients（每个绑定一个 nameserver）。
    pub clients: Vec<Arc<Client>>,
    /// 是否禁用 fallback。
    pub disable_fallback: bool,
    /// 命中后禁用 fallback。
    pub disable_fallback_if_match: bool,
    /// 启用并行查询。
    pub enable_parallel_query: bool,
    /// 禁用 DNS 缓存。对应 Go `disableCache`。
    pub disable_cache: bool,
    /// 缓存过期后继续提供过期数据。对应 Go `serveStale`。
    pub serve_stale: bool,
    /// 过期数据的 TTL（秒）。对应 Go `serveExpiredTTL`。
    pub serve_expired_ttl: u32,
    /// 使用系统 hosts 文件。对应 Go `useSystemHosts`。
    pub use_system_hosts: bool,
    /// 聚合域名匹配器（per-nameserver domains 路由）。对应 Go `DNS.domainMatcher`。
    pub domain_matcher: Option<Box<dyn xray_geodata::matcher::domain::DomainMatcher>>,
    /// 匹配信息（rule_id → client 索引）。对应 Go `DNS.matcherInfos`。
    pub matcher_infos: Vec<DomainMatcherInfo>,
    /// Lua 调度脚本配置路径/源码标识（空/None = 未启用）。对应 Go
    /// `Config.Script`：非空时 `DnsService::new` 准备脚本快照，`start` 初始化
    /// 运行时，查询经脚本而非 nameserver 编排。
    pub script: Option<String>,
}

/// 域名匹配器 + 伴生索引 `(matcher, matcher_infos)`。
type MatcherSlot =
    (Option<Box<dyn xray_geodata::matcher::domain::DomainMatcher>>, Vec<DomainMatcherInfo>);

/// 顶层 DNS 服务。对应 Go `DNS` struct。
pub struct DnsService {
    cfg: DnsServiceConfig,
    /// 实例所属 DNS 脚本运行时（脚本配置非空时由 `DnsService::new` 准备；
    /// 生命周期随 feature start/close，无进程全局状态）。
    script: Option<Arc<crate::script::ScriptRuntime>>,
    /// 实例托管 scope（P1-11）：构造即建（零 spawn）；`Feature::start` 经
    /// `Server::start_managed_tasks` 逐 NS 注单并 spawn cleanup 托管任务。
    /// component 域 `ComponentScope`（bd 34nb2 残余）：停机闸 = `Feature::close`
    /// （`close_gate`）；`Instance::close` / `close_async` 负责 `drain` 排空在途
    /// （GH #709），不再依赖调用方记着手动 `scope().drain()`。
    fx: ComponentScope,
    /// 域名匹配器 + 伴生索引 `(matcher, matcher_infos)`。
    ///
    /// ponytail: 当前 `StaticHosts` 内部已持有 matcher，此处保留独立 matcher
    /// 仅为 `sort_clients` 用，等 xray-geodata 暴露 `build_many` API 后接入。
    ///
    /// 两者必须同步生效（`set_matcher` 同一次写入），故同锁保护：此前是两把独立
    /// `Mutex`，每查询两次全局加锁且锁序隐式（O23）。
    matcher: Mutex<MatcherSlot>,
    /// 本实例的 DNS 上游查询 dialer（GH #286/#198）：装配层在 dispatcher 就绪后
    /// 注入，随本服务绑定到各 client 的查询作用域，多实例互不覆盖。
    query_dialer: RwLock<Option<Arc<dyn crate::dial::QueryDialer>>>,
}

impl DnsService {
    /// 构造服务。对应 Go `New(ctx, config)`（ctx 未使用故省略）。
    #[must_use]
    pub fn new(mut cfg: DnsServiceConfig) -> Self {
        let domain_matcher = cfg.domain_matcher.take();
        let matcher_infos = std::mem::take(&mut cfg.matcher_infos);
        let script = cfg
            .script
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| Arc::new(crate::script::ScriptRuntime::new(s)));
        Self {
            cfg,
            script,
            fx: ComponentScope::new("xray_app_dns::service"),
            matcher: Mutex::new((domain_matcher, matcher_infos)),
            query_dialer: RwLock::new(None),
        }
    }

    /// 绑定本实例的 DNS 上游查询 dialer（装配层 dispatcher 就绪后调用）。
    ///
    /// 随本服务各 client 的查询作用域生效（`Some/None` 均权威），多实例各走
    /// 自己的 dispatcher；不触碰进程级兼容槽（GH #286/#198）。
    pub fn set_query_dialer(&self, dialer: Option<Arc<dyn crate::dial::QueryDialer>>) {
        *self.query_dialer.write() = dialer.clone();
        for client in &self.cfg.clients {
            client.bind_query_dialer(dialer.clone());
        }
    }

    /// 本实例绑定的查询 dialer（测试/诊断观测面）。
    #[must_use]
    pub fn query_dialer(&self) -> Option<Arc<dyn crate::dial::QueryDialer>> {
        self.query_dialer.read().clone()
    }

    /// 实例托管 scope 观察面（宿主/测试用）：`Instance::close` 路径会自动排空；
    /// 测试收尾仍可显式 `scope().drain(timeout).await` 后断言 `in_flight() == 0`。
    /// close 语义留在 `Feature::close`。形态对齐 xray-frame 装配根 `Framework::scope()`。
    #[must_use]
    pub fn scope(&self) -> &ComponentScope {
        &self.fx
    }

    /// GH #267：本 DNS 服务是否包含需要实例级 FakeDNSEngine 的 nameserver
    /// （配置了 `servers: ["fakedns"]`）。装配层据此做依赖校验（缺 fakeDns
    /// feature 即拒启）并绑定同一 `Arc`。
    #[must_use]
    pub fn requires_fake_dns(&self) -> bool {
        self.cfg.clients.iter().any(|c| c.server.fake_dns_slot().is_some())
    }

    /// GH #267：当前 fakedns nameserver 槽已绑定的引擎（装配测试校验与
    /// dispatcher 桥为同一 `Arc` 用）。
    #[must_use]
    pub fn bound_fake_dns_engine(
        &self,
    ) -> Option<Arc<dyn crate::nameserver::fakedns::FakeDnsEngine>> {
        self.cfg.clients.iter().find_map(|c| c.server.fake_dns_slot()).and_then(|s| s.get())
    }

    /// GH #267：把实例 `FakeDnsFeature` 的引擎绑定进本服务所有 fakedns nameserver
    /// 槽（与 dispatcher 桥同一 `Arc`）。槽已绑定则报错不覆盖（防第二实例/二次
    /// 绑定改掉本实例引擎）。
    pub fn bind_fake_dns_engine(
        &self,
        engine: Arc<dyn crate::nameserver::fakedns::FakeDnsEngine>,
    ) -> Result<(), DnsError> {
        for client in &self.cfg.clients {
            if let Some(slot) = client.server.fake_dns_slot() {
                slot.bind(Arc::clone(&engine)).map_err(|_| {
                    DnsError::Features(FeaturesDnsError::Other(
                        "fake dns engine already bound for this DNS service".to_string(),
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// 注入域名匹配器（用于 `sort_clients`）。
    ///
    /// ponytail: 等上层 router/dispatcher 就位后调用，将 `DomainMatcher` 与
    /// `DomainMatcherInfo` 列表绑定。未调用时 `sort_clients` 退化为按 clients 顺序遍历。
    pub fn set_matcher(
        &self,
        matcher: Box<dyn xray_geodata::matcher::domain::DomainMatcher>,
        infos: Vec<DomainMatcherInfo>,
    ) {
        *self.matcher.lock() = (Some(matcher), infos);
    }

    /// 客户端数量。
    #[must_use]
    pub fn clients_count(&self) -> usize {
        self.cfg.clients.len()
    }

    /// 是否启用并行查询。
    #[must_use]
    pub fn enable_parallel_query(&self) -> bool {
        self.cfg.enable_parallel_query
    }

    /// 判断连接是否源自本 DNS 服务自身。对应 Go `(*DNS).IsOwnLink`
    /// （app/dns/dns.go:202——proxy/dns ownLink 防环用）。
    ///
    /// inbound tag 与任一 nameserver client tag 相同即视为自身流量
    /// （本服务发出的上游查询经 dispatcher 回环到 dns outbound 的场景）。
    #[must_use]
    pub fn is_own_link(&self, inbound_tag: &str) -> bool {
        if inbound_tag.is_empty() {
            return false; // Go: inbound == nil → false
        }
        self.cfg.clients.iter().any(|c| c.tag == inbound_tag)
    }

    /// 排序客户端列表（按域名匹配优先 + fallback）。对应 Go `sortClients`。
    ///
    /// 输入：域名（大小写不敏感匹配）。
    /// 输出：按优先级排序的 `Arc<Client>` 引用列表。
    #[must_use]
    pub fn sort_clients(&self, domain: &str) -> Vec<Arc<Client>> {
        // helper: 把当前 ordered 转成 names 列表并调 log_decision（Go dns.go:330-337）。
        // 只在非空时调（log_decision 内部已 short-circuit 空列表，但提早返回路径
        // 直接构造 names 一次更省一次 Vec 分配）。
        let emit_decision = |ordered: &[Arc<Client>]| {
            let names: Vec<&str> = ordered.iter().map(|c| c.server.name()).collect();
            log_decision(domain, &names);
        };

        let mut ordered: Vec<Arc<Client>> = Vec::with_capacity(self.cfg.clients.len());
        let mut used = vec![false; self.cfg.clients.len()];
        let mut has_match = false;
        // finalQuery 提前返回：命中标记先记下，日志在**锁外**发（O23）。
        let mut matched_final = false;

        // 优先：matcher 命中（matcher + infos 同锁，单次加锁）。
        {
            let guard = self.matcher.lock();
            let (matcher, infos) = &*guard;
            if let Some(matcher) = matcher {
                // DNS 名通常已是小写 → 免构造规范化副本（O23：省 1 次 String）。
                let lowered = if domain.chars().any(char::is_uppercase) {
                    Cow::Owned(domain.to_lowercase())
                } else {
                    Cow::Borrowed(domain)
                };
                let mut matches = matcher.match_domain(&lowered);
                matches.sort_unstable();
                for rule_id in matches {
                    let id = rule_id as usize;
                    if id >= infos.len() {
                        continue;
                    }
                    let info = &infos[id];
                    let idx = usize::from(info.client_idx);
                    if idx >= self.cfg.clients.len() || used[idx] {
                        continue;
                    }
                    used[idx] = true;
                    ordered.push(Arc::clone(&self.cfg.clients[idx]));
                    has_match = true;
                    if self.cfg.clients[idx].final_query {
                        // Go dns.go:293 — finalQuery 提前返回前输出 logDecision。
                        matched_final = true;
                        break;
                    }
                }
            }
        }

        if matched_final {
            emit_decision(&ordered);
            return ordered;
        }

        // Fallback：按顺序遍历。
        if !(self.cfg.disable_fallback || (self.cfg.disable_fallback_if_match && has_match)) {
            for (idx, client) in self.cfg.clients.iter().enumerate() {
                if used[idx] || client.skip_fallback {
                    continue;
                }
                used[idx] = true;
                ordered.push(Arc::clone(client));
                if client.final_query {
                    // Go dns.go:309 — finalQuery 提前返回前输出 logDecision。
                    emit_decision(&ordered);
                    return ordered;
                }
            }
        }

        // Go dns.go:315 — 常规末尾输出 logDecision。
        emit_decision(&ordered);

        // 兜底：无任何 client 命中且有 clients → 取第一个。
        if ordered.is_empty() && !self.cfg.clients.is_empty() {
            ordered.push(Arc::clone(&self.cfg.clients[0]));
        }
        ordered
    }

    /// 顶层查询入口。对应 Go `(*DNS).LookupIP`（dns.go:216-265）。
    ///
    /// 流程：域名规范化 → 服务级 `query_strategy` 钳制 → hosts 查询 → nameservers 查询。
    /// nameservers 查询支持串行/并行（由 `enable_parallel_query` 配置决定）。
    pub async fn lookup_ip(
        &self,
        domain: &str,
        option: IpOption,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        // Go dns.go:216 TrimSuffix(domain, ".")——只剥一个尾点（"a.." 保留内层点）。
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.is_empty() {
            return Err(DnsError::Features(FeaturesDnsError::Other(
                "empty domain name".to_string(),
            )));
        }

        // 服务级 query_strategy 钳制（Go dns.go:223-230 双分支）：
        // UseSys → 按 OS 路由可达性钳制；其余策略 → per-query option AND 服务级族
        // （`fake_enable` 不参与钳制，逐字透传 per-query option）。
        let effective = if matches!(self.cfg.query_strategy, QueryStrategy::UseSys) {
            let (support_v4, support_v6) = check_routes();
            IpOption {
                ipv4_enable: option.ipv4_enable && support_v4,
                ipv6_enable: option.ipv6_enable && support_v6,
                ..option
            }
        } else {
            let (svc_v4, svc_v6) = self.cfg.query_strategy.ip_enables();
            IpOption {
                ipv4_enable: option.ipv4_enable && svc_v4,
                ipv6_enable: option.ipv6_enable && svc_v6,
                ..option
            }
        };

        if !effective.ipv4_enable && !effective.ipv6_enable {
            return Err(DnsError::EmptyResponse);
        }

        // 静态 hosts 查询（Go dns.go:246-268）。`None` = 未记录；
        // `Some(vec![])` = 记录存在但按 option 过滤后无有效 IP。
        let mut ns_domain = domain.to_string();
        match self.cfg.hosts.lookup(domain, effective)? {
            None => {},
            Some(addrs) => {
                if let [xray_common::net::address::Address::Domain(d)] = addrs.as_slice() {
                    // 域名替换：以尾域名走 nameservers，不再进 hosts
                    // （Go dns.go:250-252；多级替换由 hosts 内部 max_depth 解开，
                    // 旧实现递归整条 lookup_ip 会在 a.com↔b.com 环上无限展开）。
                    tracing::info!(target: "xray.dns", from = %domain, to = %d, "domain replaced");
                    ns_domain = d.clone();
                } else if addrs.is_empty() {
                    return Err(DnsError::EmptyResponse);
                } else {
                    let ips = to_net_ip(&addrs)?;
                    return Ok((ips, 10));
                }
            },
        }

        // Go dns.go:274-278：脚本引擎接管 nameserver 查询（先于 sortClients /
        // parallel/serial 编排；hosts 命中与域名替换仍走上面）。
        if let Some(script) = &self.script {
            return self.script_lookup(script, &ns_domain, effective).await;
        }

        // Nameservers 查询（hosts 域名替换后的尾域名也走这里）。
        let clients = self.sort_clients(&ns_domain);
        if clients.is_empty() {
            return Err(DnsError::EmptyResponse);
        }

        if self.cfg.enable_parallel_query {
            parallel_query(&clients, &ns_domain, effective, &self.fx).await
        } else {
            serial_query(&clients, &ns_domain, effective).await
        }
    }
}

/// `DnsService` 即 Go 的 `DNS` struct，本身即为 Feature（Go 中以 `dns.ClientType()` 注册）。
///
/// 直接实现 [`Feature`]（不另建 wrapper），与 LogFeature 的分层相反——此处服务本身
/// 就是 Feature 的唯一承载者，wrapper 是多余的一层。
impl Feature for DnsService {
    fn feature_name(&self) -> &'static str {
        "dns"
    }

    /// 启动期注册（P1-11）：cleanup 托管任务统一在此 spawn——配置期
    /// （`DnsAppConfig::build`/`DnsService::new`）零 spawn。脚本运行时先初始化
    /// （执行顶层 + 校验 `HandleDNSQuery`，Go `DNS.Start` 顺序），再逐 NS 经
    /// `Server::start_managed_tasks` 注单实例 scope。
    fn start(&self) -> xray_features::Result<()> {
        if let Some(script) = &self.script {
            script.start(&self.cfg.clients).map_err(|e| {
                xray_features::FeatureError::StartFailed { name: "dns", message: e.to_string() }
            })?;
        }
        for client in &self.cfg.clients {
            client.server.start_managed_tasks(&self.fx);
        }
        Ok(())
    }

    /// 停机闸（P1-11）：关闭 spawn——cleanup 不再新增、serveStale pull 与
    /// DoH h2 conn 拒新（调用方留痕/错误归类）。在途排空由所属 Instance 关闭路径
    /// 统一执行（`Instance::close` / `close_async` 排空 [`DnsService::scope`] 至归零）。
    fn close(&self) -> xray_features::Result<()> {
        if let Some(script) = &self.script {
            script.close();
        }
        for client in &self.cfg.clients {
            client.server.close();
        }
        self.fx.close_gate();
        Ok(())
    }
}

impl DnsService {
    /// 脚本查询路径：在实例 scope 内托管执行（close/drain 可观测并可排空）。
    /// 对应 Go `DNS.LookupIP` 的 `return s.script.query(domain, option)` 分支。
    async fn script_lookup(
        &self,
        script: &Arc<crate::script::ScriptRuntime>,
        domain: &str,
        option: IpOption,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let script = Arc::clone(script);
        let domain_owned = domain.to_string();
        let fut = async move {
            let result = script.query(&domain_owned, option).await;
            let _ = tx.send(result);
        };
        self.fx.spawn(fut).map_err(|e| {
            DnsError::Features(xray_features::dns::DnsError::Other(format!(
                "DNS script runtime is unavailable: {e}"
            )))
        })?;
        rx.await.map_err(|_| {
            DnsError::Features(xray_features::dns::DnsError::Other(
                "DNS script task was cancelled".into(),
            ))
        })?
    }
}

/// Go：`*DNS` 实现 `dns.Client` 接口（`LookupIP(domain, option) -> ([]IP, ttl, err)`，
/// app/dns/dns.go:215-265）。路由 domainStrategy 经此解析。
///
/// 方法名与固有 [`DnsService::lookup_ip`] 同名——固有方法在具体类型上优先，
/// `dyn DnsClient` 上调用走本实现（与 Go `(*DNS).LookupIP` 同名实现接口一致）。
#[async_trait::async_trait]
impl xray_features::dns::DnsClient for DnsService {
    async fn lookup_ip(
        &self,
        domain: &str,
        option: IpOption,
    ) -> Result<(Vec<IpAddr>, u32), xray_features::dns::DnsError> {
        self.lookup_ip(domain, option).await.map_err(Into::into)
    }
}

// ── Nameserver 查询编排 ──────────────────────────────────────────
/// 串行查询：按优先级顺序遍历 clients，返回第一个成功结果。
///
/// 对应 Go `(*DNS).queryIP` 串行路径（dns.go:365-369：`!option.FakeEnable`
/// 且 client 为 FakeDNS 时跳过）。
async fn serial_query(
    clients: &[Arc<Client>],
    domain: &str,
    option: IpOption,
) -> Result<(Vec<IpAddr>, u32), DnsError> {
    let mut outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> = Vec::with_capacity(clients.len());
    for client in clients {
        if !option.fake_enable && client.server.name().eq_ignore_ascii_case("FakeDNS") {
            continue;
        }
        match client.query_ip(domain, option).await {
            Ok(result) => return Ok(result),
            Err(e) => {
                // Go dns.go:377 — per-server LogInfoInner "in serial query mode"。
                tracing::info!(
                    target: "xray.dns",
                    server = %client.server.name(),
                    domain = %domain,
                    error = %e,
                    "failed to lookup ip in serial query mode",
                );
                // Go dns.go serialQuery（363-384）无 finalQuery 短路：finalQuery
                // 只作用于 sortClients 的序列截断；查询失败仍记日志继续问下一
                // 个（fallback）server，最后 mergeQueryErrors。
                outcomes.push(Err(e));
            },
        }
    }
    Err(merge_query_errors(&outcomes).expect_err("serial_query outcomes are all Err"))
}

/// 名称服务器组（按相邻 `policy_id` 合并）。对应 Go `type group struct{ start, end int }`。
#[derive(Debug, Clone, Copy)]
struct Group {
    start: usize,
    end: usize, // inclusive
}

/// 把相邻且 `policy_id` 相同的 client 合并为一个 group。
/// 对应 Go `(*DNS).makeGroups`（app/dns/dns.go:479-533）。
///
/// 返回 `(groups, group_of)`：`groups[i].start..=groups[i].end` 是第 i 组的下标范围；
/// `group_of[j]` 是下标 j 所属的组下标。
#[allow(clippy::needless_range_loop)] // 存量清零批次：needless_range_loop
fn make_groups(clients: &[Arc<Client>]) -> (Vec<Group>, Vec<usize>) {
    let n = clients.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let mut groups: Vec<Group> = Vec::with_capacity(n);
    let mut group_of: Vec<usize> = vec![0; n];
    let (mut s, mut e) = (0usize, 0usize);
    for i in 1..n {
        if clients[i - 1].policy_id == clients[i].policy_id {
            e = i;
        } else {
            for k in s..=e {
                group_of[k] = groups.len();
            }
            groups.push(Group { start: s, end: e });
            (s, e) = (i, i);
        }
    }
    for k in s..=e {
        group_of[k] = groups.len();
    }
    groups.push(Group { start: s, end: e });
    (groups, group_of)
}

/// 并行查询：按 `policy_id` 相邻合并分组，组内 race minimum rtt，组间串行。
///
/// 对应 Go `(*DNS).parallelQuery`（app/dns/dns.go:386-438）：
/// - `makeGroups` 合并相邻同 `policy_id` 的 client；
/// - `asyncQueryAll` 同时向所有 client 发起查询；
/// - 收集结果时按 group 序遍历：当前组内已收到任一成功即返回（组内 race）；
///   当前组全部失败再进入下一组。
///
/// 单个 client 的查询结果分类（避免 clone DnsError）。
#[derive(Debug, Clone)]
enum ClientOutcome {
    Success(Vec<IpAddr>, u32),
    Failure,
    Pending,
}

/// `parallel_query` 返回/被丢弃时取消非缓存任务（Go 语义：无 cache 客户端的
/// 查询 ctx 随调用方取消；cache-enabled 客户端走 WithoutCancel，不监听本信号）。
struct CancelOnDrop(tokio::sync::watch::Sender<bool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

#[allow(clippy::type_complexity)] // 签名类型即业务语义，抽 type alias 反而更晦涩
async fn parallel_query(
    clients: &[Arc<Client>],
    domain: &str,
    option: IpOption,
    fx: &ComponentScope,
) -> Result<(Vec<IpAddr>, u32), DnsError> {
    use tokio::sync::{mpsc, watch};

    let (groups, _group_of) = make_groups(clients);
    if groups.is_empty() {
        return Err(DnsError::EmptyResponse);
    }

    let domain_owned = domain.to_string();
    let (tx, mut rx) =
        mpsc::channel::<(usize, Result<(Vec<IpAddr>, u32), DnsError>)>(clients.len());
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let _cancel_guard = CancelOnDrop(cancel_tx);

    // 每个 client 的结果（Pending=未到，Success/Failure=已到）；raw_errs 与
    // outcomes 索引对齐，尾部 merge_query_errors 走 errRNF 优先级
    // （Go dns.go:339-361 mergeQueryErrors）。初始化前移：FakeDNS 同步写
    // 结果需要在 spawn 循环内落到 outcomes 上。
    let mut outcomes: Vec<ClientOutcome> =
        (0..clients.len()).map(|_| ClientOutcome::Pending).collect();
    let mut raw_errs: Vec<Result<(Vec<IpAddr>, u32), DnsError>> =
        (0..clients.len()).map(|_| Err(DnsError::EmptyResponse)).collect();

    for (i, client) in clients.iter().enumerate() {
        if !option.fake_enable && client.server.name().eq_ignore_ascii_case("FakeDNS") {
            // Go dns.go:456-459 asyncQueryAll：FakeDNS 不发查询，但同步写入
            // ErrEmptyResponse 结果（pending 归零）。跳过不写会让该下标永久
            // Pending，组内成功结果永不消费（bd 5vfd）。
            outcomes[i] = ClientOutcome::Failure;
            continue;
        }
        let c = Arc::clone(client);
        let d = domain_owned.clone();
        let tx_task = tx.clone();
        let cache_enabled = !client.server.is_disable_cache();
        let mut cancel_rx = cancel_rx.clone();
        // Go dns.go:489-512 asyncQueryAll：每 client 一条独立查询；cache-enabled
        // 客户端用 `WithoutCancel + timeoutMs*2` 作为预算（胜出后继续暖缓存），
        // 无 cache 客户端跟随调用方取消。任务入实例托管 scope（禁裸 untracked spawn）。
        let spawned = fx.spawn(async move {
            let result = if cache_enabled {
                match tokio::time::timeout(c.timeout.saturating_mul(2), c.query_ip(&d, option))
                    .await
                {
                    Ok(r) => r,
                    Err(_) => Err(DnsError::Features(xray_features::dns::DnsError::Timeout)),
                }
            } else {
                tokio::select! {
                    biased;
                    _ = cancel_rx.wait_for(|cancel| *cancel) => return,
                    r = c.query_ip(&d, option) => r,
                }
            };
            let _ = tx_task.send((i, result)).await;
        });
        if spawned.is_err() {
            // 实例 scope 已关（停机中）：拒绝新查询，按失败完成该下标，
            // 由组推进/错误聚合走既有 fail-visible 路径（不挂起等待）。
            outcomes[i] = ClientOutcome::Failure;
        }
    }
    drop(tx);

    let mut next_group = 0usize;
    while let Some((idx, outcome)) = rx.recv().await {
        match &outcome {
            Ok((ips, ttl)) if !ips.is_empty() => {
                outcomes[idx] = ClientOutcome::Success(ips.clone(), *ttl);
            },
            Ok(_) => {
                // Ok 但空 IP → 视为 Failure（Go 同步 dns.ErrEmptyResponse）。
                outcomes[idx] = ClientOutcome::Failure;
                raw_errs[idx] = Err(DnsError::EmptyResponse);
            },
            Err(e) => {
                outcomes[idx] = ClientOutcome::Failure;
                raw_errs[idx] = Err(clone_dns_err(e));
            },
        }

        // 对齐 Go dns.go:412-437：每收到一个结果立即连续推进组检查。
        if let Some(r) =
            advance_groups(&outcomes, &raw_errs, &groups, clients, &domain_owned, &mut next_group)
        {
            return Ok(r);
        }
    }

    // 通道关闭后仍 Pending 的下标 = 任务 panic（无结果发送）/被 scope 拒发。
    // 视为完成（失败）：Go asyncQueryAll 保证每 client 至少一条结果，
    // 否则组内 pending 永真、组内成功永不消费（bd 5vfd）。
    for o in outcomes.iter_mut() {
        if matches!(o, ClientOutcome::Pending) {
            *o = ClientOutcome::Failure;
        }
    }
    if let Some(r) =
        advance_groups(&outcomes, &raw_errs, &groups, clients, &domain_owned, &mut next_group)
    {
        return Ok(r);
    }

    Err(merge_query_errors(&raw_errs).expect_err("parallel_query raw_errs are all Err"))
}

/// 组推进检查（Go dns.go:418-437 的 `for nextGroup < len(groups)`）：从
/// `next_group` 起连续判断——组内任一已收结果成功即返回（组内 race minimum
/// rtt）；组内仍有未返回查询则停；组内全部到齐且全失败则记 per-server 日志
/// 后推进下一组。
fn advance_groups(
    outcomes: &[ClientOutcome],
    raw_errs: &[Result<(Vec<IpAddr>, u32), DnsError>],
    groups: &[Group],
    clients: &[Arc<Client>],
    domain: &str,
    next_group: &mut usize,
) -> Option<(Vec<IpAddr>, u32)> {
    while *next_group < groups.len() {
        let g = groups[*next_group];
        if let Some((ips, ttl)) = group_success(outcomes, g) {
            return Some((ips, ttl));
        }
        if group_pending(outcomes, g) {
            break;
        }
        for j in g.start..=g.end {
            if let (ClientOutcome::Failure, Err(e)) = (&outcomes[j], &raw_errs[j]) {
                tracing::info!(
                    target: "xray.dns",
                    server = %clients[j].server.name(),
                    domain = %domain,
                    error = %e,
                    "failed to lookup ip in parallel query mode",
                );
            }
        }
        *next_group += 1;
    }
    None
}

/// 组内任一已收结果成功 → 返回 (ips, ttl)（Go dns.go:419-426 组内 race）。
fn group_success(outcomes: &[ClientOutcome], g: Group) -> Option<(Vec<IpAddr>, u32)> {
    outcomes[g.start..=g.end].iter().find_map(|o| match o {
        ClientOutcome::Success(ips, ttl) => Some((ips.clone(), *ttl)),
        _ => None,
    })
}

/// 组内是否还有未返回的查询（Go dns.go:428 pending 计数 > 0）。
fn group_pending(outcomes: &[ClientOutcome], g: Group) -> bool {
    outcomes[g.start..=g.end].iter().any(|o| matches!(o, ClientOutcome::Pending))
}
// ── 错误聚合 + 决策日志（Go dns.go:339-361 mergeQueryErrors + dns.go:330-337 logDecision）──

/// 浅克隆 `DnsError`（`parallel_query` 收集 N 个独立 client 错误时需要复制所有权）。
/// GH #264：`pub(crate)` —— singleflight 共享结果同样需要复制错误面。
pub(crate) fn clone_dns_err(e: &DnsError) -> DnsError {
    match e {
        DnsError::RecordNotFound => DnsError::RecordNotFound,
        DnsError::EmptyResponse => DnsError::EmptyResponse,
        DnsError::RCodeError(c) => DnsError::RCodeError(*c),
        DnsError::InvalidQueryStrategy(i) => DnsError::InvalidQueryStrategy(*i),
        DnsError::NoQueryStrategy(s) => DnsError::NoQueryStrategy(s.clone()),
        DnsError::InvalidClientIpLength(n) => DnsError::InvalidClientIpLength(*n),
        DnsError::InvalidStaticHostsIP(s) => DnsError::InvalidStaticHostsIP(s.clone()),
        DnsError::InvalidFakeDnsSetting => DnsError::InvalidFakeDnsSetting,
        DnsError::InvalidFakeDnsCidr(s) => DnsError::InvalidFakeDnsCidr(s.clone()),
        DnsError::LruBiggerThanSubnet { lru, rooms } => {
            DnsError::LruBiggerThanSubnet { lru: *lru, rooms: *rooms }
        },
        DnsError::NoFakeDnsEngine => DnsError::NoFakeDnsEngine,
        DnsError::Features(f) => DnsError::Features(f.clone()),
        DnsError::WireFormat(s) => DnsError::WireFormat(s.clone()),
        DnsError::SkipDnsServer(s) => DnsError::SkipDnsServer(s.clone()),
        DnsError::SystemResolve(s) => DnsError::SystemResolve(s.clone()),
        DnsError::HostsLoad(e) => DnsError::HostsLoad(e.clone()),
    }
}

/// 把 N 个 client 的查询结果聚合成单一错误。对应 Go `mergeQueryErrors`
/// （v26.12.22 / commit ca37c21c，app/dns/dns.go）：
///
/// - 空输入 → `EmptyResponse`；
/// - 忽略 `RecordNotFound`；
/// - 非 `EmptyResponse` 且不是非 0 `RCodeError`（未知/transport 错误或 rcode 0）→
///   `SERVFAIL`（RCodeError(2)）；
/// - 两个不同的非 RNF 错误（含不同 RCode / RCode 与 `EmptyResponse` 混合）→ `SERVFAIL`；
/// - 全 RNF / 全未知 → `SERVFAIL`；一致的非 RNF → 该错误。
fn merge_query_errors(
    outcomes: &[Result<(Vec<IpAddr>, u32), DnsError>],
) -> Result<(Vec<IpAddr>, u32), DnsError> {
    const SERVFAIL: u16 = 2;
    let errs: Vec<&DnsError> = outcomes.iter().filter_map(|r| r.as_ref().err()).collect();

    if errs.is_empty() {
        return Err(DnsError::EmptyResponse);
    }

    let mut result: Option<&DnsError> = None;
    for err in errs {
        if matches!(err, DnsError::RecordNotFound) {
            continue;
        }
        if !matches!(err, DnsError::EmptyResponse)
            && !matches!(err, DnsError::RCodeError(code) if *code != 0)
        {
            return Err(DnsError::RCodeError(SERVFAIL));
        }
        match result {
            Some(prev) if !same_query_error(prev, err) => {
                return Err(DnsError::RCodeError(SERVFAIL));
            },
            _ => result = Some(err),
        }
    }

    match result {
        Some(err) => Err(clone_dns_err(err)),
        None => Err(DnsError::RCodeError(SERVFAIL)),
    }
}

/// Go 接口值 `==` 语义：`EmptyResponse` 哨兵或同值 `RCodeError` 才算相同。
fn same_query_error(a: &DnsError, b: &DnsError) -> bool {
    match (a, b) {
        (DnsError::EmptyResponse, DnsError::EmptyResponse) => true,
        (DnsError::RCodeError(x), DnsError::RCodeError(y)) => x == y,
        _ => false,
    }
}

/// 输出 DNS 决策日志。对应 Go `logDecision` (dns.go:330-337)：
/// `domain -> clientNames` 的 debug 信息；调用方已确定 client 列表时调用。
pub fn log_decision(domain: &str, client_names: &[&str]) {
    if client_names.is_empty() {
        return;
    }
    tracing::debug!(
        target: "xray.dns",
        domain = %domain,
        client_names = ?client_names,
        "DNS resolution decision",
    );
}

// ── 系统路由探测 ──────────────────────────────────────────────────

/// ponytail: Go 区分 GUI/非 GUI 平台用不同缓存策略（Once vs 100ms TTL），
/// 如需动态刷新，改用 `parking_lot::Mutex` + 时间戳。
static ROUTE_CACHE: OnceLock<(bool, bool)> = OnceLock::new();

/// 探测系统 IPv4/IPv6 路由可达性。对应 Go `utils.CheckRoutes()`。
///
/// 通过 UDP connect 到已知根服务器地址（192.33.4.12:53 / `2001:500:2::c`:53）
/// 判断对应协议栈是否可用。`connect` 不发送数据，仅检查路由。
///
/// 结果缓存到进程生命周期（`OnceLock`），首次调用后不再重复探测。
#[must_use]
pub fn check_routes() -> (bool, bool) {
    *ROUTE_CACHE.get_or_init(probe_routes)
}

/// 实际探测逻辑。对应 Go `probeRoutes()`。
fn probe_routes() -> (bool, bool) {
    // Go: net.Dial("udp4", "192.33.4.12:53") —— 创建 UDP socket 并 connect。
    // Rust std: UdpSocket::bind → connect。connect 不发送数据，仅检查路由可达性。
    let ipv4 = xray_transport::udp::bind_std_udp_no_connreset("0.0.0.0:0")
        .and_then(|s| s.connect("192.33.4.12:53"))
        .is_ok();
    let ipv6 = xray_transport::udp::bind_std_udp_no_connreset("[::]:0")
        .and_then(|s| s.connect("[2001:500:2::c]:53"))
        .is_ok();
    (ipv4, ipv6)
}

#[cfg(test)]
mod tests {
    use std::{future::Future, net::Ipv4Addr, pin::Pin, time::Duration};

    use xray_common::net::destination::Destination;

    use super::*;
    use crate::{
        config::{IpOption, QueryStrategy},
        hosts::HostMapping,
        nameserver::{NameServerConfig, Server},
    };

    /// 测试用 Server：固定返回指定 IP + TTL。
    struct StaticServer {
        name: String,
        ips: Vec<IpAddr>,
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
            Box::pin(async move { Ok((ips, 60)) })
        }
    }

    fn make_client(tag: &str, skip_fallback: bool, final_query: bool) -> Arc<Client> {
        make_client_with_ips(tag, skip_fallback, final_query, Vec::new())
    }

    fn make_client_with_ips(
        tag: &str,
        skip_fallback: bool,
        final_query: bool,
        ips: Vec<IpAddr>,
    ) -> Arc<Client> {
        make_client_with_policy(tag, skip_fallback, final_query, ips, 0)
    }

    fn make_client_with_policy(
        tag: &str,
        skip_fallback: bool,
        final_query: bool,
        ips: Vec<IpAddr>,
        policy_id: u32,
    ) -> Arc<Client> {
        let ns = NameServerConfig {
            tag: tag.to_string(),
            skip_fallback,
            final_query,
            policy_id,
            ..Default::default()
        };
        let server: Box<dyn Server> = Box::new(StaticServer { name: tag.to_string(), ips });
        Arc::new(Client::new(ns, IpOption::all(), server).unwrap())
    }

    /// 测试用 Server：先 sleep `delay`，再返回固定 IP+TTL。
    /// 用于构造 rtt 差异以验证 race minimum rtt 语义。
    struct DelayedServer {
        name: String,
        ips: Vec<IpAddr>,
        delay: Duration,
    }

    impl Server for DelayedServer {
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
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                Ok((ips, 60))
            })
        }
    }

    fn make_delayed_client(
        tag: &str,
        policy_id: u32,
        ips: Vec<IpAddr>,
        delay: Duration,
    ) -> Arc<Client> {
        let ns = NameServerConfig { tag: tag.to_string(), policy_id, ..Default::default() };
        let server: Box<dyn Server> = Box::new(DelayedServer { name: tag.to_string(), ips, delay });
        Arc::new(Client::new(ns, IpOption::all(), server).unwrap())
    }
    fn make_service_cfg(
        clients: Vec<Arc<Client>>,
        hosts: Vec<HostMapping>,
        enable_parallel_query: bool,
    ) -> DnsService {
        make_service_strategy(clients, hosts, QueryStrategy::UseIp, enable_parallel_query)
    }

    fn make_service_strategy(
        clients: Vec<Arc<Client>>,
        hosts: Vec<HostMapping>,
        query_strategy: QueryStrategy,
        enable_parallel_query: bool,
    ) -> DnsService {
        DnsService::new(DnsServiceConfig {
            client_ip: Vec::new(),
            query_strategy,
            tag: "test".to_string(),
            hosts: StaticHosts::new(hosts).unwrap(),
            clients,
            disable_fallback: false,
            disable_fallback_if_match: false,
            enable_parallel_query,
            disable_cache: false,
            serve_stale: false,
            serve_expired_ttl: 0,
            use_system_hosts: false,
            domain_matcher: None,
            matcher_infos: Vec::new(),
            script: None,
        })
    }

    fn make_service(clients: Vec<Arc<Client>>, hosts: Vec<HostMapping>) -> DnsService {
        make_service_cfg(clients, hosts, false)
    }

    /// 记录拨号目标的假查询 dialer：全部立即失败（测试只关心命中归属）。
    #[derive(Default)]
    struct RecordingQueryDialer {
        dests: parking_lot::Mutex<Vec<Destination>>,
    }

    impl crate::dial::QueryDialer for RecordingQueryDialer {
        fn dial_tcp(
            &self,
            dest: &Destination,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<crate::dial::DnsStream>> + Send + '_>>
        {
            self.dests.lock().push(dest.clone());
            Box::pin(async { Err(std::io::Error::other("recording dialer (tcp)")) })
        }

        fn dial_udp(
            &self,
            dest: &Destination,
        ) -> Pin<
            Box<
                dyn Future<Output = std::io::Result<Box<dyn crate::dial::UdpPacketSession>>>
                    + Send
                    + '_,
            >,
        > {
            self.dests.lock().push(dest.clone());
            Box::pin(async { Err(std::io::Error::other("recording dialer (udp)")) })
        }
    }

    fn service_with_udp_ns(parallel: bool) -> DnsService {
        let (server, ns_cfg) = crate::nameserver::new_server_with_config(
            "udp://127.0.0.1:9",
            NameServerConfig { timeout_ms: 300, ..NameServerConfig::default() },
        )
        .expect("udp nameserver config");
        let client = Arc::new(Client::new(ns_cfg, IpOption::all(), server).expect("client"));
        make_service_cfg(vec![client], Vec::new(), parallel)
    }

    /// GH #286/#198：查询 dialer 归 DnsService 实例所有——两实例并发查询各走
    /// 自己的 dialer；销毁 A 后 B 仍走自己的（若走进程级槽会退化成直连）。
    /// 并行查询路径（JoinSet::spawn）同样不丢作用域。
    #[tokio::test]
    async fn dns_query_dialer_is_per_service_instance() {
        let svc_a = service_with_udp_ns(true);
        let svc_b = service_with_udp_ns(true);
        let a = Arc::new(RecordingQueryDialer::default());
        let b = Arc::new(RecordingQueryDialer::default());
        svc_a.set_query_dialer(Some(Arc::clone(&a) as Arc<dyn crate::dial::QueryDialer>));
        svc_b.set_query_dialer(Some(Arc::clone(&b) as Arc<dyn crate::dial::QueryDialer>));

        let (_ra, _rb) = tokio::join!(
            svc_a.lookup_ip("a.example", IpOption::all()),
            svc_b.lookup_ip("b.example", IpOption::all()),
        );
        let a_calls = a.dests.lock().len();
        let b_calls = b.dests.lock().len();
        assert!(a_calls >= 1, "A 的查询必须经 A 自己的 dialer");
        assert!(b_calls >= 1, "B 的查询必须经 B 自己的 dialer");
        assert!(a.dests.lock().iter().all(|d| d.port().value() == 9));
        assert!(b.dests.lock().iter().all(|d| d.port().value() == 9));

        // 交错再查一次：增量仍各归各家。
        let _ = svc_a.lookup_ip("a2.example", IpOption::all()).await;
        let b_before = b.dests.lock().len();
        let _ = svc_b.lookup_ip("b2.example", IpOption::all()).await;
        assert!(b.dests.lock().len() > b_before, "B 仍走 B 的 dialer");

        // 关闭/销毁 A（关停其 scope 并释放服务）后 B 的查询路由不受影响。
        let _ = <DnsService as Feature>::close(&svc_a);
        drop(svc_a);
        let b_before = b.dests.lock().len();
        let _ = svc_b.lookup_ip("b3.example", IpOption::all()).await;
        assert!(
            b.dests.lock().len() > b_before,
            "A 销毁后 B 的查询仍必须经 B 自己的 dialer（不得被清槽打回直连）"
        );
    }

    #[test]
    fn sort_clients_returns_all_when_no_matcher() {
        let c1 = make_client("a", false, false);
        let c2 = make_client("b", false, false);
        let svc = make_service(vec![c1, c2], Vec::new());
        let sorted = svc.sort_clients("example.com");
        assert_eq!(sorted.len(), 2);
    }

    #[test]
    fn sort_clients_skips_skip_fallback() {
        let c1 = make_client("a", false, false);
        let c2 = make_client("b", true, false); // skip_fallback
        let svc = make_service(vec![c1, c2], Vec::new());
        let sorted = svc.sort_clients("example.com");
        assert_eq!(sorted.len(), 1); // 仅 a
    }

    /// 6r0：expectedIPs 过滤——仅保留匹配 IP；全不匹配 → ErrEmptyResponse。
    #[tokio::test]
    async fn client_query_ip_filters_by_expected_ips() {
        use xray_geodata::pb::Cidr;
        let ns = NameServerConfig {
            tag: "exp".to_string(),
            expected_ip_rules: vec![xray_geodata::pb::IpRule {
                value: Some(xray_geodata::pb::ip_rule::Value::Custom(xray_geodata::pb::CidrRule {
                    cidr: Some(Cidr { ip: vec![10, 0, 0, 0], prefix: 8 }),
                    reverse_match: false,
                })),
            }],
            ..Default::default()
        };
        let server: Box<dyn Server> = Box::new(StaticServer {
            name: "exp".to_string(),
            ips: vec![
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            ],
        });
        let client = Client::new(ns, IpOption::all(), server).unwrap();

        let (ips, _) = client.query_ip("x.com", IpOption::all()).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1))]);

        // 返回 IP 全部不在期望范围 → ErrEmptyResponse。
        let server2: Box<dyn Server> = Box::new(StaticServer {
            name: "exp".to_string(),
            ips: vec![IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 0, 1))],
        });
        let client2 = Client::new(
            NameServerConfig {
                tag: "exp2".to_string(),
                expected_ip_rules: vec![xray_geodata::pb::IpRule {
                    value: Some(xray_geodata::pb::ip_rule::Value::Custom(
                        xray_geodata::pb::CidrRule {
                            cidr: Some(Cidr { ip: vec![10, 0, 0, 0], prefix: 8 }),
                            reverse_match: false,
                        },
                    )),
                }],
                ..Default::default()
            },
            IpOption::all(),
            server2,
        )
        .unwrap();
        assert!(matches!(
            client2.query_ip("x.com", IpOption::all()).await,
            Err(DnsError::EmptyResponse)
        ));
    }

    /// kvl：set_matcher 注入的 matcher + infos 必须都被 sort_clients 使用。
    #[test]
    fn set_matcher_binds_matcher_and_infos() {
        use xray_geodata::matcher::domain::{DomainRule as MR, DomainType, MphDomainMatcher};

        let c1 = make_client("a", false, false);
        let c2 = make_client("b", false, false);
        let svc = make_service(vec![c2, c1], Vec::new());

        let matcher = Box::new(
            MphDomainMatcher::build(&[MR::new(DomainType::Domain, "priority.test", 0)]).unwrap(),
        );
        svc.set_matcher(
            matcher,
            vec![DomainMatcherInfo {
                client_idx: 1, // → client "a"（配置顺序第二个）
                domain_rule: "domain:priority.test".to_string(),
            }],
        );

        let sorted = svc.sort_clients("www.priority.test");
        assert_eq!(sorted.len(), 2);
        assert_eq!(sorted[0].tag, "a", "matcher+infos 注入后命中 client a");
        // 未命中域名按 fallback 顺序。
        assert_eq!(svc.sort_clients("other.com")[0].tag, "b");
    }

    #[test]
    fn sort_clients_stops_at_final_query() {
        let c1 = make_client("a", false, true); // final_query
        let c2 = make_client("b", false, false);
        let svc = make_service(vec![c1, c2], Vec::new());
        let sorted = svc.sort_clients("example.com");
        assert_eq!(sorted.len(), 1); // 仅 a（finalQuery 提前返回）
    }

    #[test]
    fn sort_clients_fallback_to_first_when_empty() {
        // 所有 client 都 skip_fallback → ordered 为空 → 兜底取第一个。
        let c1 = make_client("a", true, false);
        let svc = make_service(vec![c1], Vec::new());
        let sorted = svc.sort_clients("example.com");
        assert_eq!(sorted.len(), 1);
    }

    #[tokio::test]
    async fn lookup_ip_returns_error_for_empty_domain() {
        let svc = make_service(Vec::new(), Vec::new());
        assert!(svc.lookup_ip("", IpOption::all()).await.is_err());
    }

    #[tokio::test]
    async fn lookup_ip_strips_trailing_dot_before_hosts_lookup() {
        use std::net::Ipv4Addr;
        let svc = make_service(
            Vec::new(),
            vec![HostMapping {
                domain: "example.com".to_string(),
                ips: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
                proxied_domain: String::new(),
                matcher_rules: Vec::new(),
            }],
        );
        let (ips, ttl) = svc.lookup_ip("example.com.", IpOption::all()).await.unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ttl, 10);
    }

    #[tokio::test]
    async fn lookup_ip_returns_hosts_ip_with_ttl_ten() {
        use std::net::Ipv4Addr;
        let svc = make_service(
            Vec::new(),
            vec![HostMapping {
                domain: "x.com".to_string(),
                ips: vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))],
                proxied_domain: String::new(),
                matcher_rules: Vec::new(),
            }],
        );
        let (ips, ttl) = svc.lookup_ip("x.com", IpOption::all()).await.unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ttl, 10);
    }

    #[tokio::test]
    async fn lookup_ip_returns_empty_response_when_option_filters_all() {
        let svc = make_service(
            Vec::new(),
            vec![HostMapping {
                domain: "x.com".to_string(),
                ips: vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                proxied_domain: String::new(),
                matcher_rules: Vec::new(),
            }],
        );
        let v6_only = IpOption { ipv4_enable: false, ipv6_enable: true, fake_enable: false };
        match svc.lookup_ip("x.com", v6_only).await {
            Err(DnsError::EmptyResponse) => {},
            other => panic!("expected EmptyResponse, got {other:?}"),
        }
    }

    /// GH #256：命中空静态 hosts（ips/proxied_domain 均空）→ EmptyResponse，
    /// 且**不得**调用任何 nameserver 上游。
    #[tokio::test]
    async fn lookup_ip_matched_empty_hosts_skips_nameservers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingServer(Arc<AtomicUsize>);
        impl Server for CountingServer {
            fn name(&self) -> &str {
                "counting"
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
                let calls = Arc::clone(&self.0);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok((vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))], 60))
                })
            }
        }
        let shared = Arc::new(AtomicUsize::new(0));
        let ns = NameServerConfig { tag: "counting".to_string(), ..Default::default() };
        let client = Arc::new(
            Client::new(ns, IpOption::all(), Box::new(CountingServer(Arc::clone(&shared))))
                .unwrap(),
        );
        let svc = make_service(
            vec![client],
            vec![HostMapping {
                domain: "blocked.test".to_string(),
                ips: Vec::new(),
                proxied_domain: String::new(),
                matcher_rules: Vec::new(),
            }],
        );
        match svc.lookup_ip("blocked.test", IpOption::all()).await {
            Err(DnsError::EmptyResponse) => {},
            other => panic!("expected EmptyResponse, got {other:?}"),
        }
        assert_eq!(shared.load(Ordering::SeqCst), 0, "empty hosts must not query upstream");
        // 未命中域名仍走 nameserver。
        let (ips, _) = svc.lookup_ip("other.test", IpOption::all()).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);
        assert_eq!(shared.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn lookup_ip_queries_nameservers_when_not_in_hosts() {
        use std::net::Ipv4Addr;
        let client =
            make_client_with_ips("a", false, false, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
        let svc = make_service(vec![client], Vec::new());
        let (ips, ttl) = svc.lookup_ip("unknown.com", IpOption::all()).await.unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0], IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(ttl, 60);
    }

    #[test]
    fn dns_service_construction_does_not_panic() {
        let svc = make_service(Vec::new(), Vec::new());
        assert_eq!(svc.clients_count(), 0);
        assert!(!svc.enable_parallel_query());
    }

    /// Go app/dns/dns.go:202 IsOwnLink——inbound tag 命中任一 client tag。
    #[test]
    fn is_own_link_matches_client_tags() {
        let c1 = make_client("dns-remote", false, false);
        let c2 = make_client("dns-local", false, false);
        let svc = make_service(vec![c1, c2], Vec::new());
        assert!(svc.is_own_link("dns-remote"));
        assert!(svc.is_own_link("dns-local"));
        assert!(!svc.is_own_link("other-inbound"));
        // Go: inbound == nil → false；空 tag 等价无 inbound。
        assert!(!svc.is_own_link(""));
    }

    /// Go dns.go:365-369——!FakeEnable 时 FakeDNS client 不参与查询。
    #[tokio::test]
    async fn lookup_ip_skips_fakedns_when_fake_disabled() {
        use crate::{fakedns::Holder, nameserver::fakedns::FakeDnsServer};

        // FakeDNS client（tag 无关，server name 决定跳过）。
        let ns = NameServerConfig { tag: "fake".into(), ..Default::default() };
        let fake: Box<dyn Server> = Box::new(FakeDnsServer::new(Holder::new_default().unwrap()));
        let fake_client = Arc::new(Client::new(ns, IpOption::all(), fake).unwrap());
        // 真实 client 兜底。
        let real =
            make_client_with_ips("real", false, false, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);
        let svc = make_service(vec![fake_client, real], Vec::new());

        // fake_enable=false：跳过 FakeDNS，拿到 real 的 9.9.9.9。
        let no_fake = IpOption { ipv4_enable: true, ipv6_enable: true, fake_enable: false };
        let (ips, _) = svc.lookup_ip("x.com", no_fake).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);

        // fake_enable=true：FakeDNS 优先，返回池内地址（240.0.0.0/4）。
        let with_fake = IpOption { ipv4_enable: true, ipv6_enable: true, fake_enable: true };
        let (ips, ttl) = svc.lookup_ip("x.com", with_fake).await.unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ttl, 1);
        assert!(matches!(ips[0], IpAddr::V4(v4) if v4.octets()[0] >= 240));
    }

    #[test]
    fn skip_duration_constant_imports_ok() {
        // 仅验证 `Duration` 在 test mod 中可用（避免 unused import warning）。
        let _ = Duration::from_secs(0);
    }

    #[test]
    fn check_routes_returns_bool_pair() {
        let (v4, v6) = check_routes();
        // 至少 IPv4 在大多数测试环境可用。
        // 不做硬断言——CI 可能无网络。
        let _ = (v4, v6);
    }

    #[test]
    fn check_routes_is_cached() {
        // 两次调用应返回相同值（OnceLock 缓存）。
        let first = check_routes();
        let second = check_routes();
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn parallel_query_returns_when_later_group_results_arrive_early() {
        // Go dns.go:418-437 内层 for：组 0 结果收齐推进到组 1 时，组 1 的成功
        // 结果可能早已收齐——必须立即返回，而不是回头 join_next（JoinSet 已空，
        // 旧实现在此自旋挂死）。
        let g0a = make_delayed_client("g0a", 1, Vec::new(), Duration::from_millis(300));
        let g0b = make_delayed_client("g0b", 1, Vec::new(), Duration::from_millis(300));
        let g1 = make_delayed_client(
            "g1",
            2,
            vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))],
            Duration::from_millis(10),
        );
        let svc = make_service_cfg(vec![g0a, g0b, g1], Vec::new(), true);
        let fut = svc.lookup_ip("slow-first.com", IpOption::all());
        let (ips, _) = tokio::time::timeout(Duration::from_secs(2), fut)
            .await
            .expect("must not spin after JoinSet drains")
            .expect("group 1 success must win");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);
    }

    #[tokio::test]
    async fn hosts_redirect_cycle_terminates_at_nameservers() {
        // Go dns.go:250-253：hosts 域名替换后不再进 hosts，直接走 nameservers。
        // a.com↔b.com 环配置下旧实现无限递归；新实现替换一次后查 nameservers，
        // 无可用 nameserver → EmptyResponse，有限时间返回。
        let svc = make_service(
            Vec::new(),
            vec![
                HostMapping {
                    domain: "a.com".to_string(),
                    ips: Vec::new(),
                    proxied_domain: "b.com".to_string(),
                    matcher_rules: Vec::new(),
                },
                HostMapping {
                    domain: "b.com".to_string(),
                    ips: Vec::new(),
                    proxied_domain: "a.com".to_string(),
                    matcher_rules: Vec::new(),
                },
            ],
        );
        let fut = svc.lookup_ip("a.com", IpOption::all());
        match tokio::time::timeout(Duration::from_secs(2), fut).await {
            Ok(Err(DnsError::EmptyResponse)) => {},
            Ok(other) => panic!("expected EmptyResponse, got {other:?}"),
            Err(_) => panic!("hosts redirect cycle must terminate"),
        }
    }

    // ---- features::dns::DnsClient trait 边界（drj：单方法 + IPOption + TTL）----

    fn make_trait_service(
        hosts: Vec<HostMapping>,
    ) -> std::sync::Arc<dyn xray_features::dns::DnsClient> {
        std::sync::Arc::new(make_service(Vec::new(), hosts))
    }

    #[tokio::test]
    async fn trait_lookup_ip_returns_ips_and_ttl() {
        // Go：*DNS 实现 dns.Client（dns.go:215），hosts 命中 → (ips, ttl=10)。
        let svc = make_trait_service(vec![HostMapping {
            domain: "example.com".to_string(),
            ips: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            proxied_domain: String::new(),
            matcher_rules: Vec::new(),
        }]);
        let (ips, ttl) =
            svc.lookup_ip("example.com", IpOption::all()).await.expect("hosts hit must resolve");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
        assert_eq!(ttl, 10);
    }

    #[tokio::test]
    async fn trait_lookup_ip_propagates_rcode_error() {
        // hosts `#<rcode>` 映射 → Err(Rcode)（Go hosts.go:84 经 dns.RCodeError 上抛）。
        let svc = make_trait_service(vec![HostMapping {
            domain: "blocked.com".to_string(),
            ips: Vec::new(),
            proxied_domain: "#3".to_string(),
            matcher_rules: Vec::new(),
        }]);
        let err = svc
            .lookup_ip("blocked.com", IpOption::all())
            .await
            .expect_err("rcode mapping must error");
        assert!(matches!(err, xray_features::dns::DnsError::Rcode(3)));
        assert_eq!(xray_features::dns::rcode_from_error(&err), 3);
    }

    #[tokio::test]
    async fn trait_lookup_ip_propagates_empty_response_when_option_filters_all() {
        // IPOption 双禁 → EmptyResponse 跨 trait 边界保真（Go dns.ErrEmptyResponse）。
        let svc = make_trait_service(Vec::new());
        let err = svc
            .lookup_ip(
                "example.com",
                IpOption { ipv4_enable: false, ipv6_enable: false, fake_enable: false },
            )
            .await
            .expect_err("no family enabled must error");
        assert!(matches!(err, xray_features::dns::DnsError::EmptyResponse));
    }

    /// hmot：3 clients 同 policyID → 1 group race。
    /// 验证 `make_groups` 相邻合并 + 组内 race minimum rtt（最快返回者胜出）。
    #[tokio::test]
    #[allow(clippy::needless_range_loop)] // 存量清零批次：needless_range_loop
    async fn parallel_query_same_policy_groups_into_one_race() {
        let ip_a = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));
        let ip_c = IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3));
        // 同一 policy_id=7，3 个 client，rtt 差异：b 最快、a 次之、c 最慢。
        let c_a = make_delayed_client("a", 7, vec![ip_a], Duration::from_millis(50));
        let c_b = make_delayed_client("b", 7, vec![ip_b], Duration::from_millis(10));
        let c_c = make_delayed_client("c", 7, vec![ip_c], Duration::from_millis(100));
        let clients = vec![c_a, c_b, c_c];
        // 先单独验证 make_groups：3 个同 policy → 1 group。
        let (groups, group_of) = make_groups(&clients);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].start, 0);
        assert_eq!(groups[0].end, 2);
        for j in 0..3 {
            assert_eq!(group_of[j], 0);
        }
        // 跑并行查询：应返回最快者（b，10ms）。
        let fx = ComponentScope::new("dns-parallel-test");
        let (ips, _ttl) = parallel_query(&clients, "x.com", IpOption::all(), &fx).await.unwrap();
        assert_eq!(ips, vec![ip_b], "组内 race 应返回最快完成的 client (b)");
    }

    /// hmot：3 clients 异 policyID → 3 groups 串行。
    /// 验证组间 fallback：前组全失败 → 推进到后组；后组成功 → 返回。
    #[tokio::test]
    async fn parallel_query_diff_policy_serial_groups() {
        // group0 (policy=1): 全失败（空响应）。
        let g0_a = make_client_with_policy("g0a", false, false, Vec::new(), 1);
        let g0_b = make_client_with_policy("g0b", false, false, Vec::new(), 1);
        // group1 (policy=2): 也全失败。
        let g1_a = make_client_with_policy("g1a", false, false, Vec::new(), 2);
        let g1_b = make_client_with_policy("g1b", false, false, Vec::new(), 2);
        // group2 (policy=3): 成功。
        let success_ip = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        let g2_a = make_delayed_client("g2a", 3, vec![success_ip], Duration::from_millis(20));
        let clients = vec![g0_a, g0_b, g1_a, g1_b, g2_a];
        // make_groups：3 个不同 policy → 3 个 group，邻接合并按 [0..1][2..3][4..4]。
        let (groups, group_of) = make_groups(&clients);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].start, 0);
        assert_eq!(groups[0].end, 1);
        assert_eq!(groups[1].start, 2);
        assert_eq!(groups[1].end, 3);
        assert_eq!(groups[2].start, 4);
        assert_eq!(groups[2].end, 4);
        assert_eq!(group_of, vec![0, 0, 1, 1, 2]);
        // 跑并行查询：group0+1 全失败 → 推进到 group2 → 返回成功 IP。
        let fx = ComponentScope::new("dns-parallel-test");
        let (ips, _ttl) = parallel_query(&clients, "x.com", IpOption::all(), &fx).await.unwrap();
        assert_eq!(ips, vec![success_ip], "组间串行：前组全败 → 后组成功");
    }

    /// bd 5vfd 回归：enableParallelQuery 下 [FakeDNS, 真 server] 同组。
    /// Go asyncQueryAll（dns.go:456-459）对 FakeDNS 同步写入 err 结果——
    /// 组内 pending 归零，真 server 的成功可被消费。修复前 FakeDNS 被
    /// continue 跳过、对应下标永久 Pending → 组内成功永不吞不出，整次解析
    /// 返回 Err（Go 同配置返回成功）。
    #[tokio::test]
    async fn parallel_query_fakedns_same_group_does_not_swallow_success() {
        use crate::{fakedns::Holder, nameserver::fakedns::FakeDnsServer};

        let ns = NameServerConfig { tag: "fake".into(), ..Default::default() };
        let fake: Box<dyn Server> = Box::new(FakeDnsServer::new(Holder::new_default().unwrap()));
        let fake_client = Arc::new(Client::new(ns, IpOption::all(), fake).unwrap());
        let real = make_client_with_ips(
            "real",
            false,
            false,
            vec![IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9))],
        );
        // 同 policy_id（默认 0）→ 同组。
        let no_fake = IpOption { ipv4_enable: true, ipv6_enable: true, fake_enable: false };
        let fx = ComponentScope::new("dns-parallel-test");
        let (ips, _ttl) = parallel_query(&[fake_client, real], "x.com", no_fake, &fx)
            .await
            .expect("FakeDNS 同步写 err 后，组内真 server 的成功应可消费");
        assert_eq!(ips, vec![IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9))]);
    }

    /// bd 5vfd 回归：查询任务 panic（JoinError 下标不可得）后，JoinSet 排空
    /// 兜底把仍 Pending 的下标视为失败完成——组内其它成功不被吞、不挂死。
    #[tokio::test]
    async fn parallel_query_panicked_task_treated_as_failure() {
        struct PanicServer;
        impl Server for PanicServer {
            fn name(&self) -> &str {
                "panic"
            }

            fn is_disable_cache(&self) -> bool {
                false
            }

            fn query_ip<'a>(
                &'a self,
                _d: &'a str,
                _o: IpOption,
            ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
            {
                Box::pin(async { panic!("query task panicked") })
            }
        }
        let ns = NameServerConfig { tag: "p".into(), ..Default::default() };
        let panic_client =
            Arc::new(Client::new(ns, IpOption::all(), Box::new(PanicServer)).unwrap());
        let real = make_client_with_ips(
            "real",
            false,
            false,
            vec![IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4))],
        );
        let fx = ComponentScope::new("dns-parallel-test");
        let (ips, _ttl) = parallel_query(&[panic_client, real], "x.com", IpOption::all(), &fx)
            .await
            .expect("panic 任务视为失败完成后，组内成功应返回");
        assert_eq!(ips, vec![IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4))]);
    }

    /// GH #82 / cvln8：parallel_query 胜出后不得取消 cache-enabled 输家——
    /// 按 Go asyncQueryAll（dns.go:506-509）语义，慢者在托管 scope 里以
    /// `timeoutMs*2` 有界跑完并填充自己的缓存；随后从其缓存命中同结果、不再打上游。
    #[tokio::test]
    async fn parallel_query_cache_enabled_loser_finishes_and_warms_cache() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::{
            cache_controller::CacheController,
            dnscommon::{IpRecord, rcode},
            nameserver::cached::{CachedNameserver, QueryOutcome},
        };

        struct SlowCachedServer {
            name: String,
            cache: Arc<CacheController>,
            delay: Duration,
            ips: Vec<IpAddr>,
            queries: Arc<AtomicUsize>,
        }

        impl CachedNameserver for SlowCachedServer {
            fn cache_controller(&self) -> &CacheController {
                &self.cache
            }

            async fn send_query(&self, _fqdn: &str, _option: IpOption) -> QueryOutcome {
                self.queries.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(self.delay).await;
                let expire = self.cache.clock().now_instant() + Duration::from_secs(60);
                QueryOutcome {
                    rec_v4: Some(IpRecord {
                        req_id: 0,
                        ips: self.ips.clone(),
                        expire,
                        rcode: rcode::NO_ERROR,
                    }),
                    rec_v6: None,
                    errors: Vec::new(),
                }
            }
        }

        impl Server for Arc<SlowCachedServer> {
            fn name(&self) -> &str {
                &self.name
            }

            fn is_disable_cache(&self) -> bool {
                self.cache.disable_cache
            }

            fn query_ip<'a>(
                &'a self,
                domain: &'a str,
                option: IpOption,
            ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
            {
                Box::pin(crate::nameserver::cached::query_ip(self.clone(), domain, option))
            }
        }

        let fast_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let slow_ip = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));
        let cache = Arc::new(CacheController::new("slow", false, false, 0, 0));
        let slow_queries = Arc::new(AtomicUsize::new(0));
        let slow = Arc::new(SlowCachedServer {
            name: "slow".to_string(),
            cache: Arc::clone(&cache),
            delay: Duration::from_millis(150),
            ips: vec![slow_ip],
            queries: Arc::clone(&slow_queries),
        });
        let slow_ns =
            NameServerConfig { tag: "slow".into(), timeout_ms: 500, ..Default::default() };
        let slow_client =
            Arc::new(Client::new(slow_ns, IpOption::all(), Box::new(slow.clone())).unwrap());
        let fast = make_delayed_client("fast", 0, vec![fast_ip], Duration::from_millis(5));
        let svc = make_service_cfg(vec![fast, slow_client], Vec::new(), true);
        let v4_only = IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false };

        // 快者先胜出：结果正确，且此时慢者尚未完成（150ms）。
        let (ips, _) = tokio::time::timeout(
            Duration::from_millis(100),
            svc.lookup_ip("warm.example", v4_only),
        )
        .await
        .expect("fast winner must return before slow loser finishes")
        .expect("lookup must succeed");
        assert_eq!(ips, vec![fast_ip]);

        // 胜出后慢者继续在托管 scope 跑完，并把自己的正确结果写进缓存。
        let rec = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(rec) = cache.find_records("warm.example.") {
                    break rec;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cache-enabled loser must warm its cache after winner returns");
        let a = rec.a.as_ref().expect("IPv4 record must be cached");
        assert_eq!(a.ips, vec![slow_ip], "slow cache must hold the slow server's correct answer");
        assert_eq!(slow_queries.load(Ordering::SeqCst), 1);

        // 再次查询直接命中慢者缓存（结果正确、不重复打上游）。
        let (from_cache, _) = slow.query_ip("warm.example", v4_only).await.unwrap();
        assert_eq!(from_cache, vec![slow_ip]);
        assert_eq!(slow_queries.load(Ordering::SeqCst), 1, "second query must be a cache hit");
    }

    /// GH #82 / cvln8：无 cache 的输家仍随胜出取消（不跑完、不暖缓存）。
    #[tokio::test]
    async fn parallel_query_cache_disabled_loser_is_cancelled_on_winner() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct CancelledProbe(Arc<AtomicBool>);
        impl Drop for CancelledProbe {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        struct DisabledCacheSlow {
            cancelled: Arc<AtomicBool>,
        }
        impl Server for DisabledCacheSlow {
            fn name(&self) -> &str {
                "slow-nocache"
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
                let cancelled = Arc::clone(&self.cancelled);
                Box::pin(async move {
                    let _probe = CancelledProbe(cancelled);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    Ok((vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))], 60))
                })
            }
        }

        let cancelled = Arc::new(AtomicBool::new(false));
        let ns = NameServerConfig { tag: "slow-nocache".into(), ..Default::default() };
        let slow_client = Arc::new(
            Client::new(
                ns,
                IpOption::all(),
                Box::new(DisabledCacheSlow { cancelled: Arc::clone(&cancelled) }),
            )
            .unwrap(),
        );
        let fast = make_delayed_client(
            "fast",
            0,
            vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            Duration::from_millis(5),
        );
        let svc = make_service_cfg(vec![fast, slow_client], Vec::new(), true);
        let (ips, _) = svc.lookup_ip("cancel.example", IpOption::all()).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);

        // 取消信号经 watch 传到任务；给调度一轮让 select 丢弃慢查询 future。
        tokio::time::timeout(Duration::from_secs(1), async {
            while !cancelled.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("cache-disabled loser must be cancelled on winner");
    }

    // ---- merge_query_errors / log_decision 单元测试 ----

    #[test]
    fn merge_query_errors_all_rnf_returns_servfail() {
        // Go ca37c21c：result 保持 nil → RCodeServerFailure。
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> = vec![
            Err(DnsError::RecordNotFound),
            Err(DnsError::RecordNotFound),
            Err(DnsError::RecordNotFound),
        ];
        let err = merge_query_errors(&outcomes).unwrap_err();
        assert!(matches!(err, DnsError::RCodeError(2)), "全 RNF → SERVFAIL");
    }

    #[test]
    fn merge_query_errors_all_empty_returns_empty() {
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> =
            vec![Err(DnsError::EmptyResponse), Err(DnsError::EmptyResponse)];
        let err = merge_query_errors(&outcomes).unwrap_err();
        assert!(matches!(err, DnsError::EmptyResponse), "全 EmptyResponse → EmptyResponse");
    }

    #[test]
    fn merge_query_errors_rnf_plus_nxdomain_returns_nxdomain() {
        // RNF 忽略，单值 NXDOMAIN(3) 原样返回。
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> = vec![
            Err(DnsError::RecordNotFound),
            Err(DnsError::RCodeError(3)),
            Err(DnsError::RecordNotFound),
        ];
        let err = merge_query_errors(&outcomes).unwrap_err();
        assert!(matches!(err, DnsError::RCodeError(3)), "RNF 忽略 + NXDOMAIN 取回");
    }

    #[test]
    fn merge_query_errors_same_rcode_returns_rcode() {
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> =
            vec![Err(DnsError::RCodeError(3)), Err(DnsError::RCodeError(3))];
        let err = merge_query_errors(&outcomes).unwrap_err();
        assert!(matches!(err, DnsError::RCodeError(3)), "同值 RCode 一致 → 该 RCode");
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> =
            vec![Err(DnsError::RCodeError(2)), Err(DnsError::RCodeError(2))];
        assert!(matches!(merge_query_errors(&outcomes).unwrap_err(), DnsError::RCodeError(2)));
    }

    #[test]
    fn merge_query_errors_distinct_rcodes_returns_servfail() {
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> =
            vec![Err(DnsError::RCodeError(3)), Err(DnsError::RCodeError(5))];
        let err = merge_query_errors(&outcomes).unwrap_err();
        assert!(matches!(err, DnsError::RCodeError(2)), "不同 RCode → SERVFAIL");
    }

    #[test]
    fn merge_query_errors_transport_or_unknown_returns_servfail() {
        // 未知非 RCode 错误（transport/WireFormat）→ SERVFAIL。
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> =
            vec![Err(DnsError::WireFormat("bad packet".into()))];
        assert!(matches!(merge_query_errors(&outcomes).unwrap_err(), DnsError::RCodeError(2)));
        // NXDOMAIN 与非 RCode transport 混合 → SERVFAIL。
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> = vec![
            Err(DnsError::RCodeError(3)),
            Err(DnsError::WireFormat("connection reset".into())),
        ];
        assert!(matches!(merge_query_errors(&outcomes).unwrap_err(), DnsError::RCodeError(2)));
        // rcode 0 不是合法错误 → SERVFAIL。
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> =
            vec![Err(DnsError::RCodeError(0))];
        assert!(matches!(merge_query_errors(&outcomes).unwrap_err(), DnsError::RCodeError(2)));
    }

    #[test]
    fn merge_query_errors_nxdomain_plus_empty_returns_servfail() {
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> =
            vec![Err(DnsError::RCodeError(3)), Err(DnsError::EmptyResponse)];
        assert!(matches!(merge_query_errors(&outcomes).unwrap_err(), DnsError::RCodeError(2)));
    }

    #[test]
    fn merge_query_errors_empty_inputs_returns_empty() {
        let outcomes: Vec<Result<(Vec<IpAddr>, u32), DnsError>> = vec![];
        let err = merge_query_errors(&outcomes).unwrap_err();
        assert!(matches!(err, DnsError::EmptyResponse));
    }

    // ---- serial_query 行为覆盖（Go dns.go:363-384 serialQuery）----

    /// Go dns.go:365-369：!FakeEnable 时 FakeDNS client 不参与 serial query。
    /// 通过 lookup_ip 间接覆盖 serial_query 的 FakeDNS 跳过路径（先前仅在
    /// parallel_query 中显式覆盖）。
    #[tokio::test]
    async fn serial_query_skips_fakedns_when_fake_disabled() {
        use crate::{fakedns::Holder, nameserver::fakedns::FakeDnsServer};

        // FakeDNS server（name="FakeDNS" 是跳过判定依据）。
        let ns = NameServerConfig { tag: "fake".into(), ..Default::default() };
        let fake: Box<dyn Server> = Box::new(FakeDnsServer::new(Holder::new_default().unwrap()));
        let fake_client = Arc::new(Client::new(ns, IpOption::all(), fake).unwrap());
        let real =
            make_client_with_ips("real", false, false, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
        // enable_parallel_query=false 走 serial_query；fake_enable=false 跳过 FakeDNS。
        let svc = make_service(vec![fake_client, real], Vec::new());
        let opt = IpOption { ipv4_enable: true, ipv6_enable: true, fake_enable: false };
        let (ips, _) = svc.lookup_ip("x.com", opt).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
    }

    /// Go dns.go:373-374：串行查询首个返回非空 IP 的 client 即胜出。
    #[tokio::test]
    async fn serial_query_returns_first_non_empty() {
        let a =
            make_client_with_ips("a", false, false, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
        let b =
            make_client_with_ips("b", false, false, vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))]);
        // serial_query 顺序按 clients 切片序：a 先胜。
        let (ips, _ttl) = serial_query(&[a, b], "x.com", IpOption::all()).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    }

    /// Go dns.go serialQuery（363-384）：finalQuery 只截断候选序列
    /// （sortClients），查询失败**不**短路——记日志继续问下一个 server，
    /// 最后 mergeQueryErrors。
    #[tokio::test]
    async fn serial_query_final_query_failure_continues_to_fallback() {
        // final_query client 失败 → 继续问后续 client；后续命中则成功返回。
        struct FailServer;
        impl Server for FailServer {
            fn name(&self) -> &str {
                "fail"
            }

            fn is_disable_cache(&self) -> bool {
                false
            }

            fn query_ip<'a>(
                &'a self,
                _d: &'a str,
                _o: IpOption,
            ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
            {
                Box::pin(async { Err(DnsError::RecordNotFound) })
            }
        }
        struct HitServer;
        impl Server for HitServer {
            fn name(&self) -> &str {
                "fallback"
            }

            fn is_disable_cache(&self) -> bool {
                false
            }

            fn query_ip<'a>(
                &'a self,
                _d: &'a str,
                _o: IpOption,
            ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
            {
                Box::pin(async { Ok((vec![IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))], 60)) })
            }
        }
        let ns = NameServerConfig { tag: "final".into(), final_query: true, ..Default::default() };
        let server: Box<dyn Server> = Box::new(FailServer);
        let final_client = Arc::new(Client::new(ns, IpOption::all(), server).unwrap());
        let ns2 = NameServerConfig { tag: "fallback".into(), ..Default::default() };
        let server2: Box<dyn Server> = Box::new(HitServer);
        let fallback_client = Arc::new(Client::new(ns2, IpOption::all(), server2).unwrap());
        let (ips, _) = serial_query(&[final_client, fallback_client], "x.com", IpOption::all())
            .await
            .expect("finalQuery 失败后应继续问 fallback server");
        assert_eq!(ips, vec![IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))]);
    }

    // ---- WgTimeoutFix 族过滤回归：option 必须贯穿 service→client→nameserver ----

    /// 尊重 IpOption 的 mock nameserver：模拟真实 nameserver（udp.rs 等）按族过滤。
    struct FamilyFilterServer {
        name: String,
        ips: Vec<IpAddr>,
    }

    impl Server for FamilyFilterServer {
        fn name(&self) -> &str {
            &self.name
        }

        fn is_disable_cache(&self) -> bool {
            false
        }

        fn query_ip<'a>(
            &'a self,
            _domain: &'a str,
            option: IpOption,
        ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
        {
            let ips: Vec<IpAddr> = self
                .ips
                .iter()
                .copied()
                .filter(|ip| match ip {
                    IpAddr::V4(_) => option.ipv4_enable,
                    IpAddr::V6(_) => option.ipv6_enable,
                })
                .collect();
            Box::pin(async move { Ok((ips, 60)) })
        }
    }

    fn make_filter_client(
        tag: &str,
        query_strategy: Option<QueryStrategy>,
        ips: Vec<IpAddr>,
    ) -> Arc<Client> {
        let ns = NameServerConfig { tag: tag.to_string(), query_strategy, ..Default::default() };
        let server: Box<dyn Server> = Box::new(FamilyFilterServer { name: tag.to_string(), ips });
        Arc::new(Client::new(ns, IpOption::all(), server).unwrap())
    }

    fn mixed_family_ips() -> Vec<IpAddr> {
        vec![
            IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6("2606:2800::6810:84e5".parse().unwrap()),
        ]
    }

    fn v4_only() -> IpOption {
        IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false }
    }

    /// 回归（WgTimeoutFix 定位）：ipv6_enable=false 时 serial_query 须把 option
    /// 传递到 client/nameserver，返回纯 v4。修复前 client 用构造时静态
    /// IpOption::all() 查询，AAAA 记录混入结果。
    #[tokio::test]
    async fn lookup_ip_v4_only_returns_pure_v4_serial() {
        let c = make_filter_client("mix", None, mixed_family_ips());
        let svc = make_service(vec![c], Vec::new());
        let (ips, _) = svc.lookup_ip("mixed.example", v4_only()).await.unwrap();
        assert!(
            ips.iter().all(|ip| matches!(ip, IpAddr::V4(_))),
            "ipv6_enable=false 应返回纯 v4，实际 {ips:?}"
        );
    }

    /// 同上，并行路径：parallel_query 同样须传递 option。
    #[tokio::test]
    async fn lookup_ip_v4_only_returns_pure_v4_parallel() {
        let c = make_filter_client("mix", None, mixed_family_ips());
        let svc = make_service_cfg(vec![c], Vec::new(), true);
        let (ips, _) = svc.lookup_ip("mixed.example", v4_only()).await.unwrap();
        assert!(
            ips.iter().all(|ip| matches!(ip, IpAddr::V4(_))),
            "ipv6_enable=false 应返回纯 v4，实际 {ips:?}"
        );
    }

    /// client 级 AND 语义（Go nameserver.go:174-175）：nameserver 自身
    /// query_strategy=USE_IP4 时，请求 option=all 也只允许 v4 透传；
    /// 请求与策略双双禁用同一族 → ErrEmptyResponse。
    #[tokio::test]
    async fn client_query_ip_ands_request_option_with_client_strategy() {
        let client = make_filter_client("v4only", Some(QueryStrategy::UseIp4), mixed_family_ips());
        let (ips, _) = client.query_ip("mixed.example", IpOption::all()).await.unwrap();
        assert!(
            ips.iter().all(|ip| matches!(ip, IpAddr::V4(_))),
            "client 策略 USE_IP4 应钳制请求 option，实际 {ips:?}"
        );
        let v6_only = IpOption { ipv4_enable: false, ipv6_enable: true, fake_enable: false };
        let res = client.query_ip("mixed.example", v6_only).await;
        assert!(matches!(res, Err(DnsError::EmptyResponse)));
    }

    /// bd rofg③ 回归：per-client `queryStrategy=USE_SYS` → `check_system=true`，
    /// 查询走 check_routes 系统可达性钳制分支（Go nameserver.go:145,168-176），
    /// 不再与静态 ip_option AND。环境 v4 可达时请求透传给 nameserver。
    #[tokio::test]
    async fn client_use_sys_uses_check_routes_branch() {
        let (v4_ok, _) = check_routes();
        let client = make_filter_client("sys", Some(QueryStrategy::UseSys), mixed_family_ips());
        assert!(client.check_system, "UseSys 覆写必须置 check_system=true");
        if !v4_ok {
            return; // 无 v4 路由环境无法断言透传
        }
        let (ips, _) = client.query_ip("mixed.example", v4_only()).await.unwrap();
        assert_eq!(ips.len(), 1, "v4 路由可达时 UseSys client 透传 v4 查询");
    }

    /// bd rofg④ 回归：尾点只剥一个（Go dns.go:216 TrimSuffix(domain, ".")），
    /// `"x.com.."` → 查询域名 `"x.com."`（Fqdn 规范化形态）。修复前
    /// trim_end_matches 全剥 → 查询 `"x.com"`，与 Go 域名形态偏离。
    #[tokio::test]
    async fn lookup_ip_strips_single_trailing_dot_only() {
        struct CaptureServer {
            seen: Arc<parking_lot::Mutex<Vec<String>>>,
        }
        impl Server for CaptureServer {
            fn name(&self) -> &str {
                "capture"
            }

            fn is_disable_cache(&self) -> bool {
                false
            }

            fn query_ip<'a>(
                &'a self,
                d: &'a str,
                _o: IpOption,
            ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
            {
                self.seen.lock().push(d.to_string());
                Box::pin(async { Ok((vec![IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))], 60)) })
            }
        }
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let ns = NameServerConfig { tag: "cap".into(), ..Default::default() };
        let server: Box<dyn Server> = Box::new(CaptureServer { seen: Arc::clone(&seen) });
        let svc = make_service(
            vec![Arc::new(Client::new(ns, IpOption::all(), server).unwrap())],
            Vec::new(),
        );

        svc.lookup_ip("x.com..", IpOption::all()).await.unwrap();
        assert_eq!(&*seen.lock(), &["x.com.".to_string()], "应只剥一个尾点");
    }

    // ---- 服务级 query_strategy 钳制（Go dns.go:228-229，LookupIP 入口层）----

    /// 服务级 USE_IP4 钳制 per-query 默认族：请求 all() 也只透传 v4。
    /// 与 Client 层 AND（nameserver.go:174-175）不等价——本钳制还作用于
    /// 静态 hosts 查询（hosts.lookup 用钳制后的 effective option）。
    #[tokio::test]
    async fn lookup_ip_service_strategy_clamps_per_query_option() {
        let c = make_filter_client("mix", None, mixed_family_ips());
        let svc = make_service_strategy(vec![c], Vec::new(), QueryStrategy::UseIp4, false);
        let (ips, _) = svc.lookup_ip("mixed.example", IpOption::all()).await.unwrap();
        assert!(
            ips.iter().all(|ip| matches!(ip, IpAddr::V4(_))),
            "服务级 USE_IP4 应钳制请求 option=all，实际 {ips:?}"
        );
    }

    /// 服务级 USE_IP4 + 请求仅 v6 → 双禁用 → ErrEmptyResponse（Go dns.go:232-234）。
    #[tokio::test]
    async fn lookup_ip_service_strategy_double_disabled_yields_empty_response() {
        let c = make_filter_client("mix", None, mixed_family_ips());
        let svc = make_service_strategy(vec![c], Vec::new(), QueryStrategy::UseIp4, false);
        let v6_only = IpOption { ipv4_enable: false, ipv6_enable: true, fake_enable: false };
        let res = svc.lookup_ip("mixed.example", v6_only).await;
        assert!(matches!(res, Err(DnsError::EmptyResponse)));
    }
    /// 服务级钳制同样作用于静态 hosts：v6-only hosts 记录在服务级 USE_IP4 下
    /// 被过滤 → EmptyResponse（Go hosts.Lookup 用钳制后的 option）。
    #[tokio::test]
    async fn lookup_ip_service_strategy_clamps_static_hosts() {
        let svc = make_service_strategy(
            Vec::new(),
            vec![HostMapping {
                domain: "v6host.example".to_string(),
                ips: vec!["2606:2800::6810:84e5".parse::<IpAddr>().unwrap()],
                proxied_domain: String::new(),
                matcher_rules: Vec::new(),
            }],
            QueryStrategy::UseIp4,
            false,
        );
        let res = svc.lookup_ip("v6host.example", IpOption::all()).await;
        assert!(matches!(res, Err(DnsError::EmptyResponse)));
    }

    // ---- sort_clients 集成 logDecision（Go dns.go:293/309/315）----
    // 验证 sort_clients 在 final_query 提前返回 + 常规末尾两条路径上
    // 调用了 log_decision（行为侧：通过 sort_clients 返回的 Vec 与 names 序列
    // 对齐断言；log_decision 副作用 debug! 不可断言）。
    #[test]
    fn log_decision_skips_when_no_clients() {
        // 空 client_names 不应 panic、不应输出（业务保证无观察者时调用安全）。
        log_decision("x.com", &[]);
    }

    #[test]
    fn log_decision_emits_with_clients() {
        // 实际 debug! 输出由 tracing subscriber 决定；这里只验证不 panic 且
        // 函数签名可被外部 crate 调用（pub fn）。
        log_decision("example.com", &["google", "cloudflare"]);
    }

    /// P1-11 生命周期验收：③配置期零 spawn → 启动期逐 NS 注册 cleanup 托管
    /// 任务 → ②停机排空 in_flight 归零（expect_body_idle）→ ①scope 关闭后再
    /// start：spawn 拒新（留痕不 panic 不新增）。
    #[tokio::test]
    async fn managed_lifecycle_config_no_spawn_then_start_then_drain() {
        let json = r#"{"servers":[{"address":"8.8.8.8","port":53}]}"#;
        let cfg: crate::jsonconf::DnsAppConfig = serde_json::from_str(json).unwrap();
        let svc = DnsService::new(cfg.build().unwrap());

        // ③ 配置期（DnsAppConfig::build / DnsService::new）零 spawn。
        assert_eq!(svc.scope().in_flight(), 0, "config phase must not spawn cleanup");

        // 启动期注册：每 NS 一条 cleanup 托管任务入实例 scope。
        svc.start().unwrap();
        assert!(
            svc.scope().in_flight() >= 1,
            "instance start must register cleanup tasks into fx scope"
        );

        // ② 停机排空：abort + join 至在途归零。
        let _ = svc.scope().drain(std::time::Duration::from_secs(5)).await;
        assert_eq!(svc.scope().in_flight(), 0, "drain must zero in-flight tasks");

        // ① scope 已关：再 start 拒新，留痕不 panic、不新增。
        assert!(svc.scope().fx_scope().is_closed());
        svc.start().unwrap();
        assert_eq!(svc.scope().in_flight(), 0, "closed scope must not gain new tasks");
    }
}
