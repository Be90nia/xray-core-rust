//! 路由器主体（Router + Route）。
//!
//! 翻译自 `app/router/router.go`。
//!
//! # 设计
//!
//! - `Router` 持有规则列表 + 平衡器映射，提供 `pick_route` 同步接口。
//! - 域名策略（`DomainStrategy`）经 `set_dns_client` 注入的 DNS client 执行解析
//!   （`pick_route_resolved`；生产注入见 `xray-core/src/wiring.rs`）。
//! - IO 边界（出站选择、观测器、dispatcher）通过 trait + Arc 注入。
//!
//! # IO 边界
//!
//! - `OutboundHandlerSelector` 必须提供（生产实现见 `xray-core::wiring::OhmOutboundSelector`）。
//! - `ObservationProvider` 仅 LeastPing/LeastLoad 策略需要（生产实现见
//!   `xray-core::wiring::ObservatoryProviderBridge`）。
//! - DNS 解析路径：经 `set_dns_client` 注入后由 `pick_route_resolved` 执行。

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use parking_lot::RwLock;
use xray_common::net::{network::Network, port::Port};
use xray_geodata::loader::GeoDataLoader;
use xray_proto::xray::app::router::{BalancingRule, Config, RoutingRule, StrategyLeastLoadConfig};

use crate::{
    balancing::{
        Balancer, BalancingStrategy, ObservationProvider, OutboundHandlerSelector,
        SharedObserverSlot,
    },
    condition::RouterBuildPool,
    config::DomainStrategy,
    context::{RoutingContext, RoutingData},
    error::RouterError,
    rule::{Rule, build_rule_with_pool},
    webhook::WebhookNotifier,
};

/// 路由结果。对应 Go `router.Route`。
///
/// GH #663：Go `Route` 暴露 `GetOutboundGroupTags()` / `GetOutboundTag()` /
/// `GetRuleTag()` 三面。`outbound_group_tags` = 命中 balancer 规则时的 detour
/// 组（balancer 的 selectors，配置序）——pinned Go 的 PickRoute 不填该字段
/// （恒空），这里按 issue 意图刻意补齐：直连规则为空向量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// 出站 tag。
    pub outbound_tag: String,
    /// 命中的 ruleTag。
    pub rule_tag: String,
    /// 命中 balancer 规则时的出站组（detour group，配置序）；直连规则为空。
    pub outbound_group_tags: Vec<String>,
}

/// 解析结果覆盖视图：仅 `target_ips` 换成解析结果，其余字段借用透传 `base`。
///
/// [`Router::pick_route_resolved`] 的解析注入点——matcher 只经 getter 读，
/// 注入一份 IP 向量即足，无需整份 owned 上下文。
struct ResolvedCtx<'a> {
    base: &'a dyn RoutingContext,
    ips: Vec<IpAddr>,
}

impl RoutingContext for ResolvedCtx<'_> {
    fn get_target_ips(&self) -> &[IpAddr] {
        &self.ips
    }

    fn get_target_domain(&self) -> &str {
        self.base.get_target_domain()
    }

    fn get_target_port(&self) -> Port {
        self.base.get_target_port()
    }

    fn get_source_ips(&self) -> &[IpAddr] {
        self.base.get_source_ips()
    }

    fn get_source_port(&self) -> Port {
        self.base.get_source_port()
    }

    fn get_local_ips(&self) -> &[IpAddr] {
        self.base.get_local_ips()
    }

    fn get_local_port(&self) -> Port {
        self.base.get_local_port()
    }

    fn get_vless_route(&self) -> Port {
        self.base.get_vless_route()
    }

    fn get_network(&self) -> Network {
        self.base.get_network()
    }

    fn get_user(&self) -> &str {
        self.base.get_user()
    }

    fn get_attributes(&self) -> &HashMap<String, String> {
        self.base.get_attributes()
    }

    fn get_inbound_tag(&self) -> &str {
        self.base.get_inbound_tag()
    }

    fn get_protocol(&self) -> &str {
        self.base.get_protocol()
    }

    fn get_skip_dns_resolve(&self) -> bool {
        self.base.get_skip_dns_resolve()
    }

    // GH #300：会话元数据经 base 透传——IpOnDemand 第二轮规则求值（webhook
    // fire 点）拿到的 ctx 是本覆盖视图，元数据不得在此丢失。
    fn get_user_level(&self) -> Option<u32> {
        self.base.get_user_level()
    }

    fn get_inbound_name(&self) -> Option<&str> {
        self.base.get_inbound_name()
    }

    fn get_original_target(&self) -> Option<&str> {
        self.base.get_original_target()
    }

    fn get_route_target(&self) -> Option<&str> {
        self.base.get_route_target()
    }
}

/// 一份不可变路由代（GH #112 / #424 设计 3）：rules + balancers 同生共死，
/// 以 `Arc` 整体发布/读取——读者要么看到完整一代，要么看到完整下一代，
/// 永不出现「新 balancers + 旧 rules」的混合态。
struct RouterSnapshot {
    rules: Vec<Arc<Rule>>,
    balancers: HashMap<String, Arc<Balancer>>,
}

impl RouterSnapshot {
    fn empty() -> Self {
        Self { rules: Vec::new(), balancers: HashMap::new() }
    }
}

/// 路由器。对应 Go `router.Router`。
pub struct Router {
    domain_strategy: DomainStrategy,
    /// Lua 路由脚本引擎（bd cp9gh，Go `r.script`；`config.script` 非空时构建）。
    /// 非空时 `pick_route`/`pick_route_resolved` **整体短路**到脚本（Go `PickRoute`
    /// 开头同位），规则与 domainStrategy 均不参与。
    script: Option<Arc<crate::script::RouterScriptEngine>>,
    /// 自身弱引用（脚本模块闭包 upgrade 后读 live balancers/dns；避免
    /// Router→engine→state→闭包→Router 强引用环）。`init`/`empty` 在 `Arc`
    /// 建立后写入。
    self_weak: std::sync::OnceLock<std::sync::Weak<Router>>,
    /// 当前代快照（GH #112）：单一锁、单指针发布。读者 `read().clone()`（一次
    /// Arc 计数）即离开临界区，持代遍历——pick 热路径锁持有时间 O(1)。
    snapshot: RwLock<Arc<RouterSnapshot>>,
    ohm: Arc<dyn OutboundHandlerSelector>,
    /// 可选观测器（仅 LeastPing/LeastLoad 策略需要）。
    ///
    /// 对应 Go `extension.Observatory`，由 core 装配时通过 `Router::init` 或
    /// `Router::set_observer` 注入。无观测器时 LeastPing/LeastLoad 策略在 `pick_outbound`
    /// 返回空 → Balancer 走 fallback_tag，匹配 Go 行为。
    ///
    /// GH #113：这是与全部策略**共享**的观测槽（[`balancing::SharedObserverSlot`]），
    /// 策略每次 pick 动态解析——`set_observer` 覆写后已构建 balancer 下一拍即生效。
    observer: SharedObserverSlot,
    geo_loader: Option<Arc<GeoDataLoader>>,
    /// DNS 解析能力（domainStrategy IpOnDemand/IpIfNonMatch 用）。
    dns: RwLock<Option<Arc<dyn xray_features::dns::DnsClient>>>,
    /// P3-5 互喂池（启动期/热更期 matcher 构建；热更复用同一池，拍板清单
    /// §4 P3-5.1）。`Router` 释放时随 [`skeleton_infra::pool::ThreadPool`]
    /// 的 Drop 走优雅关闭（线程排空后自退役，无泄漏）。`empty()`（测试面）
    /// 为 `None` → 构建走原串行路径。
    build_pool: Option<RouterBuildPool>,
}

impl Router {
    /// 从 proto `Config` 初始化路由器。
    ///
    /// 对应 Go `router.Init`。
    ///
    /// `observer` 传入 `LeastPing` / `LeastLoad` 策略使用，传 `None` 时
    /// 这两个策略构建仍会成功，但 `pick_outbound` 调用时返回空 → `Balancer`
    /// 走 `fallback_tag` 分支（与 Go 无 observatory 时的行为一致）。
    pub fn init(
        config: &Config,
        ohm: Arc<dyn OutboundHandlerSelector>,
        observer: Option<Arc<dyn ObservationProvider>>,
        geo_loader: Option<Arc<GeoDataLoader>>,
    ) -> Result<Arc<Self>, RouterError> {
        // GH #113：观测器进共享槽；策略构造与 set_observer 后续覆写共用同一槽。
        let observer_slot = crate::balancing::observer_slot(observer);
        // 1. 构建平衡器映射
        let mut balancers: HashMap<String, Arc<Balancer>> = HashMap::new();
        for br in &config.balancing_rule {
            let b = build_balancer(br, &ohm, &observer_slot)?;
            if balancers.insert(br.tag.clone(), Arc::new(b)).is_some() {
                return Err(RouterError::DuplicateBalancerTag);
            }
        }

        // 2. 构建规则（P3-5：domain matcher 构建走互喂池；池随 Router 存活，
        // 热更 add_rule/reload_rules 复用同一池——拍板清单 §4 P3-5.1）
        let build_pool = RouterBuildPool::from_env();
        let mut rules: Vec<Arc<Rule>> = Vec::with_capacity(config.rule.len());
        let mut seen_rule_tags = std::collections::HashSet::new();
        for rr in &config.rule {
            let r = build_rule_with_pool(rr, &balancers, geo_loader.as_deref(), Some(&build_pool))?;
            if !r.rule_tag.is_empty() && !seen_rule_tags.insert(r.rule_tag.clone()) {
                return Err(RouterError::DuplicateRuleTag(r.rule_tag.clone()));
            }
            rules.push(Arc::new(r));
        }

        let script = if config.script.is_empty() {
            None
        } else {
            // Go Init：`newScriptEngine(config.Script)`（读文件 + 语法编译检查），
            // 失败即 `failed to prepare routing script` 拒启。
            Some(Arc::new(crate::script::RouterScriptEngine::prepare(&config.script)?))
        };
        let router = Arc::new(Self {
            domain_strategy: DomainStrategy::from_proto_i32(config.domain_strategy),
            snapshot: RwLock::new(Arc::new(RouterSnapshot { rules, balancers })),
            ohm,
            observer: observer_slot,
            geo_loader,
            dns: RwLock::new(None),
            build_pool: Some(build_pool),
            script,
            self_weak: std::sync::OnceLock::new(),
        });
        // Go Start：`script.start(r)`（建池 + 顶层执行 + HandleRoute 校验），失败
        // 即 `failed to initialize routing script` 拒启。Rust Router 无独立 Start
        // 钩子，合并进 init（同为启动期失败）。
        if let Some(engine) = &router.script {
            let _ = router.self_weak.set(Arc::downgrade(&router));
            let owner = router.self_weak.get().cloned().expect("self_weak just set");
            engine.start(owner)?;
        }
        Ok(router)
    }

    /// 创建空 Router（仅测试用）。
    #[must_use]
    pub fn empty(
        ohm: Arc<dyn OutboundHandlerSelector>,
        observer: Option<Arc<dyn ObservationProvider>>,
    ) -> Arc<Self> {
        let router = Arc::new(Self {
            domain_strategy: DomainStrategy::default(),
            snapshot: RwLock::new(Arc::new(RouterSnapshot::empty())),
            ohm,
            observer: crate::balancing::observer_slot(observer),
            geo_loader: None,
            dns: RwLock::new(None),
            build_pool: None,
            script: None,
            self_weak: std::sync::OnceLock::new(),
        });
        let _ = router.self_weak.set(Arc::downgrade(&router));
        router
    }

    /// 注入观测器（对应 Go `extension.Observatory`）。
    ///
    /// GH #113：观测器住在与全部策略共享的槽里——本 setter 覆写槽值后，
    /// **已构建的** LeastPing/LeastLoad balancer 在下一次 pick 即解析到新观测器，
    /// 再次调用即替换（无须重建 Router）。观测依赖策略的「缺观测器拒建」
    /// 仍由 `build_balancer` 的 `require_observer` 在构建期把关（Go
    /// `RequireFeatures` 启动期炸的等价物）。
    pub fn set_observer(&self, observer: Arc<dyn ObservationProvider>) {
        *self.observer.write() = Some(observer);
    }

    /// 返回观测器引用（仅查信息用）。
    #[must_use]
    pub fn observer(&self) -> Option<Arc<dyn ObservationProvider>> {
        self.observer.read().clone()
    }

    /// 注入 DNS 解析能力（对应 Go `r.dns`，由 core 装配时设置）。
    pub fn set_dns_client(&self, dns: Arc<dyn xray_features::dns::DnsClient>) {
        *self.dns.write() = Some(dns);
    }

    /// 返回域名策略。
    #[must_use]
    pub fn domain_strategy(&self) -> DomainStrategy {
        self.domain_strategy
    }

    /// 当前 DNS client（脚本面 Lua `xray.dns.Query` 背书用；crate 内只读）。
    pub(crate) fn dns_client(&self) -> Option<Arc<dyn xray_features::dns::DnsClient>> {
        self.dns.read().clone()
    }

    /// 返回 ohm 引用（构建 BalancingRule 时使用）。
    #[must_use]
    pub fn ohm(&self) -> &Arc<dyn OutboundHandlerSelector> {
        &self.ohm
    }

    /// 路由匹配。返回第一条命中规则的 tag。
    ///
    /// 对应 Go `Router.PickRoute`：**配置了路由脚本时整体短路到脚本**（Go
    /// `if r.script != nil { return r.script.pickRoute(ctx) }`），规则与
    /// domainStrategy 均不参与、不触发 DNS 解析。同步入口在专用线程 +
    /// 独立 current-thread runtime 上执行（Go `Pool.WithState` 本就阻塞；
    /// 生产异步路径走 [`Router::pick_route_resolved`] 的 spawn_blocking 版本）。
    /// 其余情况：规则命中后 `GetTag()` 的失败（balancer 无可用节点且未配
    /// fallbackTag 等）**上抛**，不当作「不命中」继续试下一条。
    pub fn pick_route(&self, ctx: &dyn RoutingContext) -> Result<Route, RouterError> {
        if let Some(engine) = &self.script {
            let owner = self
                .self_weak
                .get()
                .cloned()
                .ok_or_else(|| RouterError::Other("router script owner unavailable".into()))?;
            let snapshot = crate::script::RouteSnapshot::from_ctx(ctx);
            return crate::script::pick_route_blocking(engine, snapshot, owner);
        }
        // GH #112：读 = 一次 Arc 计数（锁内 O(1)），随后持**不可变代**遍历——
        // 规则与 balancer 同代，无混合态。
        let snap = Arc::clone(&*self.snapshot.read());
        self.match_rules(&snap.rules, ctx)?.ok_or(RouterError::NoClue)
    }

    /// 按序求值规则，返回首条命中（`None` = 全不中）。
    ///
    /// 对应 Go `pickRouteInternal` 的规则循环：命中即中止；`GetTag` 失败上抛
    /// （Go router.go:73-78）。`IpOnDemand` 的惰性解析也要按同一循环求值，
    /// 故循环体独立出来共用一份。
    fn match_rules(
        &self,
        rules: &[Arc<Rule>],
        ctx: &dyn RoutingContext,
    ) -> Result<Option<Route>, RouterError> {
        for rule in rules {
            if let Some(tag) = rule.apply(ctx)? {
                // Go router.go:77-79：tag 拿到之后才 Fire（fire-and-forget）。
                if let Some(webhook) = &rule.webhook {
                    webhook.fire(ctx, &tag);
                }
                // qrog：Go 行为——命中即中止，空 tag 即"交由上层走默认出站"。
                // 此前 skip-and-continue 导致后续规则静默覆盖此意图。
                // GH #663：balancer 命中带 detour 组（selectors，配置序）。
                let outbound_group_tags =
                    rule.balancer.as_ref().map(|b| b.selectors().to_vec()).unwrap_or_default();
                return Ok(Some(Route {
                    outbound_tag: tag,
                    rule_tag: rule.rule_tag.clone(),
                    outbound_group_tags,
                }));
            }
        }
        Ok(None)
    }

    /// 带 DNS 解析的路由匹配。对应 Go `pickRouteInternal` 的 domainStrategy 分支。
    ///
    /// - `IpOnDemand`：**惰性**解析（Go `ResolvableContext` 只在 IP 条件求值时
    ///   `LookupIP`，`features/routing/dns/context.go:24-48`）：前缀不含 target IP
    ///   条件的规则同步求值、命中即返回（不解析）；求值到首条要读 target IP 的
    ///   规则时才解析一次，其后各规则见解析结果——同一 `PickRoute` 至多一次查询。
    /// - `IpIfNonMatch`：第一轮全不中且目标为域名时，解析后重跑一轮。
    /// - `AsIs` / 无 dns / skip_dns_resolve：退化为 [`Router::pick_route`]。
    ///
    /// `ctx` 只读借用；解析结果经私有 `ResolvedCtx` 覆盖视图注入（旧签名
    /// `&mut RoutingData` 要求调用方整份深拷贝成 owned 数据，是为一次 IP 注入
    /// 付出的无谓拷贝），且不再写回调用方数据——生产调用点（wiring.rs）本就
    /// 不复用调用后的 ctx。
    pub async fn pick_route_resolved(
        &self,
        ctx: &dyn RoutingContext,
    ) -> Result<Route, RouterError> {
        // 路由脚本优先于 domainStrategy 分支（Go `PickRoute` 开头短路同位；
        // Go script_test 断言脚本选路不触发 DNS——此处不进任何解析分支）。
        if let Some(engine) = &self.script {
            let owner = self
                .self_weak
                .get()
                .cloned()
                .ok_or_else(|| RouterError::Other("router script owner unavailable".into()))?;
            let snapshot = crate::script::RouteSnapshot::from_ctx(ctx);
            return Arc::clone(engine).pick_route(snapshot, owner).await;
        }
        let can_resolve = !ctx.get_skip_dns_resolve()
            && self.domain_strategy != DomainStrategy::AsIs
            && !ctx.get_target_domain().is_empty()
            && ctx.get_target_ips().is_empty();
        match self.domain_strategy {
            DomainStrategy::IpOnDemand if can_resolve => {
                // 解析要跨 await ⇒ 先取一代快照、求值**不读 IP 的前缀**（Go 同序、
                // 不解析）；需要 IP 的那段持快照在锁外求值（规则体随代共享）。
                let Some(rest) = ({
                    let snap = Arc::clone(&*self.snapshot.read());
                    let rules = &snap.rules;
                    let first_ip_rule =
                        rules.iter().position(|r| r.needs_target_ips()).unwrap_or(rules.len());
                    match self.match_rules(&rules[..first_ip_rule], ctx)? {
                        Some(route) => return Ok(route),
                        None => {
                            (first_ip_rule < rules.len()).then(|| rules[first_ip_rule..].to_vec())
                        },
                    }
                }) else {
                    return Err(RouterError::NoClue);
                };
                // 解析失败 = 无 IP 可用：与改前一致，按域名规则照旧求值（不静默改判）。
                let hit = match self.resolve_domain(ctx).await {
                    Some(ips) => self.match_rules(&rest, &ResolvedCtx { base: ctx, ips })?,
                    None => self.match_rules(&rest, ctx)?,
                };
                hit.ok_or(RouterError::NoClue)
            },
            DomainStrategy::IpIfNonMatch => {
                // 只有「没有规则命中」（NoClue）才值得解析域名重跑一轮；balancer
                // 选路失败是硬错误，必须原样上抛（Go PickRoute 中 GetTag err 直返）。
                match self.pick_route(ctx) {
                    Ok(r) => return Ok(r),
                    Err(RouterError::NoClue) => {},
                    Err(e) => return Err(e),
                }
                if can_resolve {
                    if let Some(ips) = self.resolve_domain(ctx).await {
                        return self.pick_route(&ResolvedCtx { base: ctx, ips });
                    }
                }
                Err(RouterError::NoClue)
            },
            _ => self.pick_route(ctx),
        }
    }

    /// 解析 `ctx` 的目标域名；失败 / 无 dns / 空结果返回 `None`
    /// （保持原状，规则照域名匹配——旧 `resolve_into` 的等价返回化）。
    async fn resolve_domain(&self, ctx: &dyn RoutingContext) -> Option<Vec<IpAddr>> {
        use xray_features::dns::IpOption;
        let dns = self.dns.read().clone()?;
        // Go ResolvableContext：IPOption{IPv4+IPv6, FakeDisable}
        // （app/router/router_test.go:176-179 同参数）。
        let option = IpOption { ipv4_enable: true, ipv6_enable: true, fake_enable: false };
        match dns.lookup_ip(ctx.get_target_domain(), option).await {
            Ok((ips, _ttl)) if !ips.is_empty() => Some(ips),
            Ok(_) => None,
            Err(e) => {
                tracing::debug!(error = %e, "router dns resolve failed, rules match by domain only");
                None
            },
        }
    }

    /// 增加一条规则（运行时）。
    ///
    /// 对应 Go `Router.AddRule`。
    pub fn add_rule(&self, rule_tag: String, proto: RoutingRule) -> Result<(), RouterError> {
        if rule_tag.is_empty() {
            return Err(RouterError::EmptyTagName);
        }
        // GH #112/#424-#116：写者单一串行口 = snapshot 写锁（add/remove/reload
        // 同序竞争，无锁序倒挂；旧实现 rules.write()→balancers.read() 与
        // reload 的 balancers.write() 交叉是潜在死锁面）。构建在锁内完成，
        // 整代一次性发布——并发读者只见旧代或新代。
        let mut snap = self.snapshot.write();
        let mut next: RouterSnapshot =
            RouterSnapshot { rules: snap.rules.clone(), balancers: snap.balancers.clone() };
        if next.rules.iter().any(|r| r.rule_tag == rule_tag) {
            return Err(RouterError::DuplicateRuleTag(rule_tag));
        }
        let mut proto = proto;
        proto.rule_tag = rule_tag.clone();
        let r = build_rule_with_pool(
            &proto,
            &next.balancers,
            self.geo_loader.as_deref(),
            self.build_pool.as_ref(),
        )?;
        next.rules.push(Arc::new(r));
        *snap = Arc::new(next);
        Ok(())
    }

    /// 移除一条规则。
    ///
    /// 对应 Go `Router.RemoveRule`。
    pub fn remove_rule(&self, rule_tag: &str) -> Result<(), RouterError> {
        if rule_tag.is_empty() {
            return Err(RouterError::EmptyTagName);
        }
        let removed: Vec<Arc<Rule>> = {
            let mut snap = self.snapshot.write();
            let mut next: RouterSnapshot =
                RouterSnapshot { rules: snap.rules.clone(), balancers: snap.balancers.clone() };
            let before = next.rules.len();
            let mut removed = Vec::new();
            next.rules.retain(|r| {
                if r.rule_tag == rule_tag {
                    removed.push(Arc::clone(r));
                    false
                } else {
                    true
                }
            });
            if next.rules.len() == before {
                return Err(RouterError::TagNotFound);
            }
            // GH #112：整代原子发布后再关旧 notifier（Go RemoveRule: rules.Store
            // 后 closeWebhooks）。
            *snap = Arc::new(next);
            removed
        };
        close_webhooks(&removed);
        Ok(())
    }

    /// 运行时规则重载，对应 Go `Router.ReloadRules(config, shouldAppend)`
    /// （`app/router/router.go`）：
    ///
    /// - `should_append = true`：旧规则与旧 balancer **保留**，新规则追加在尾部； 新规则 ruleTag
    ///   与"已有 + 本批"重复即 Err（Go `duplicate ruleTag`）。
    /// - `should_append = false`：规则集**整体替换**为本 config 的规则，balancer 映射同样只留本
    ///   config 的（Go 非 append 分支不拷贝旧 balancer）。
    ///
    /// 规则引用未在本映射中出现的 balancerTag ⇒ 走 `build_rule_with_pool` 的
    /// "balancer not found" 错误（Go 同语义）。构建全部成功才落库（Go 先在
    /// 临时集合里建，任一失败即返回、旧规则不动）。
    ///
    /// **全程持 snapshot 写锁**（yul07）：旧实现「读快照 → 锁外构建 → 整份写回」会把
    /// 构建期间并发 `add_rule` 已落库并返回 Ok 的规则静默覆盖掉。Go `ReloadRules`
    /// 用 `r.mu` 串行化全部写者（`AddRule` 也经此路径），本仓由 snapshot 写锁承担同一
    /// 角色——`add_rule`/`remove_rule`/`reload_rules` 同一串行口（#424-#116 锁序面消失）。
    pub fn reload_rules(&self, config: &Config, should_append: bool) -> Result<(), RouterError> {
        // GH #112：rules + balancers 装进**同一份**不可变代，单指针发布——并发
        // 读者（pick_route/get_balancer/list_rules）永不观察「新 balancers + 旧
        // rules」的中间态（旧实现两条独立 RwLock 写，混合态可观测）。写者仍由
        // snapshot 写锁串行（yul07 语义保留：构建期并发 add_rule 不被覆盖），
        // add/remove/reload 同锁序 ⇒ #424-#116 的锁序倒挂面随单锁消失。
        let mut snap = self.snapshot.write();
        // 替换（非 append）时记住旧规则：新快照发布后关闭其 webhook notifier
        // （Go ReloadRules: rules.Store 后 if !shouldAppend { closeWebhooks(oldRules) }）。
        let old_rules: Vec<Arc<Rule>> = if should_append { Vec::new() } else { snap.rules.clone() };
        let mut new_balancers: HashMap<String, Arc<Balancer>> =
            if should_append { snap.balancers.clone() } else { HashMap::new() };
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut new_rules: Vec<Arc<Rule>> =
            if should_append { snap.rules.clone() } else { Vec::with_capacity(config.rule.len()) };
        if should_append {
            for r in snap.rules.iter() {
                if !r.rule_tag.is_empty() {
                    seen.insert(r.rule_tag.clone());
                }
            }
        }

        for br in &config.balancing_rule {
            let b = build_balancer(br, &self.ohm, &self.observer)?;
            if new_balancers.insert(br.tag.clone(), Arc::new(b)).is_some() {
                return Err(RouterError::DuplicateBalancerTag);
            }
        }

        for p in &config.rule {
            let r = build_rule_with_pool(
                p,
                &new_balancers,
                self.geo_loader.as_deref(),
                self.build_pool.as_ref(),
            )?;
            if !r.rule_tag.is_empty() && !seen.insert(r.rule_tag.clone()) {
                return Err(RouterError::DuplicateRuleTag(r.rule_tag.clone()));
            }
            new_rules.push(Arc::new(r));
        }

        *snap = Arc::new(RouterSnapshot { rules: new_rules, balancers: new_balancers });
        drop(snap);
        close_webhooks(&old_rules);
        Ok(())
    }

    /// 关闭路由：关闭所有生效规则的 webhook 通知器并等待在途 POST 完成。
    ///
    /// 对应 Go `Router.Close` → `closeWebhooks(*r.rules.Load())`。规则仍可匹配，
    /// 但已关闭的 notifier 拒绝新的 `fire`（Go closed channel 同款）。
    pub fn close(&self) {
        // 路由脚本引擎先关（Go Router.Close → script.close()）：置取消 + 关闸，
        // 在途 pick 由调用方 await 到期。
        if let Some(script) = &self.script {
            script.close();
        }
        let webhooks: Vec<Arc<WebhookNotifier>> = {
            let snap = self.snapshot.read();
            snap.rules.iter().filter_map(|r| r.webhook.clone()).collect()
        };
        for webhook in webhooks {
            webhook.close();
        }
    }

    /// 列出当前规则的 `(出站 tag, 规则 tag)`。
    ///
    /// 对应 Go `Router.ListRule`（router.go:193-201，`Route{outboundTag: rule.Tag,
    /// ruleTag: rule.RuleTag}`）：balancer 规则的出站 tag 为**空串**（Go 同款——
    /// Go `RoutingRule.TargetTag` 是 `Tag | BalancingTag` oneof，balancer 分支的
    /// `Tag` 就是空）。
    pub fn list_rules(&self) -> Vec<(String, String)> {
        let snap = self.snapshot.read();
        snap.rules.iter().map(|r| (r.tag.clone(), r.rule_tag.clone())).collect()
    }

    /// 覆盖平衡器目标。
    ///
    /// 对应 Go `Router.OverrideBalancer`。
    pub fn override_balancer(&self, balancer_tag: &str, target: &str) -> Result<(), RouterError> {
        let snap = self.snapshot.read();
        let b = snap
            .balancers
            .get(balancer_tag)
            .ok_or_else(|| RouterError::BalancerNotFound(balancer_tag.to_string()))?;
        b.set_override_target(target);
        Ok(())
    }

    /// 返回平衡器句柄（仅查信息用）。
    pub fn get_balancer(&self, tag: &str) -> Option<Arc<Balancer>> {
        self.snapshot.read().balancers.get(tag).cloned()
    }

    /// 测试面：直装一手构造的规则（条件链为空的永真规则无法经 proto 构建面
    /// 产出——`build_condition` 对空链返回 `EmptyRule`）。
    #[cfg(test)]
    fn test_install_rules(&self, rules: Vec<Arc<Rule>>) {
        let mut snap = self.snapshot.write();
        *snap = Arc::new(RouterSnapshot { rules, balancers: snap.balancers.clone() });
    }

    /// 测试面：**同一次**快照读出的 (ruleTags, balancerTags)——GH #112 原子代
    /// 的直接观测口（生产 API 的 list_rules/get_balancer 各自独立读，跨调用
    /// 不构成「单代混合」判据）。
    #[cfg(test)]
    fn test_coherent_lists(&self) -> (Vec<String>, Vec<String>) {
        let snap = self.snapshot.read();
        (
            snap.rules.iter().map(|r| r.rule_tag.clone()).collect(),
            snap.balancers.keys().cloned().collect(),
        )
    }
}

/// proto `xray.app.router.Config` 的 TypedMessage 类型名（GH #663：Go
/// `serial.GetMessageType` = protoreflect.FullName）。
const ROUTER_CONFIG_TYPE_URL: &str = "xray.app.router.Config";

/// GH #663：生产 Router 实现 Go-parity `xray_features::routing::Router` 契约。
///
/// - `pick_route(destination, session)`：`(dest, session) → RoutingData` 适配 （目标取自
///   destination；源/入站 tag/用户取自 `session.inbound`——Go `routing_session.Context`
///   同源），选路结果带出站组/规则 tag。
/// - `add_rule`：`config.type_url == "xray.app.router.Config"` 才解码 （Go `AddRule: config type
///   error`），解码后走 [`Router::reload_rules`]。
/// - `remove_rule` / `list_rule`：直接委托既有实现（list_rule 面向 Go： balancer 规则 outbound tag
///   = 空串、组为空）。
#[async_trait::async_trait]
impl xray_features::routing::Router for Router {
    async fn pick_route(
        &self,
        destination: &xray_common::net::destination::Destination,
        session: &xray_common::session::Session,
    ) -> Result<xray_features::routing::Route, xray_features::routing::RoutingError> {
        use xray_common::net::address::Address;
        let mut data = RoutingData::new()
            .with_target_port(destination.port())
            .with_network(destination.network());
        match destination.address() {
            Address::IPv4(ip) => data = data.with_target_ip(IpAddr::V4(*ip)),
            Address::IPv6(ip) => data = data.with_target_ip(IpAddr::V6(*ip)),
            Address::Domain(d) => data = data.with_target_domain(d.clone()),
        }
        if let Some(src) = &session.inbound.source {
            if let Some(ip) = src.address().ip() {
                data.source_ips.push(ip);
            }
            data.source_port = src.port();
        }
        if let Some(tag) = &session.inbound.tag {
            data.inbound_tag = tag.clone();
        }
        if let Some(user) = &session.inbound.user {
            data.user = user.email().to_string();
        }
        // pick_route_resolved 而非 pick_route：domainStrategy 解析分支与路由脚本
        // 短路（Go PickRoute 同位）在此入口也生效；AsIs 缺省退化为同一规则循环。
        match self.pick_route_resolved(&data).await {
            Ok(route) => Ok(xray_features::routing::Route {
                outbound_group_tags: route.outbound_group_tags,
                outbound_tag: route.outbound_tag,
                rule_tag: route.rule_tag,
            }),
            Err(RouterError::NoClue) => {
                Err(xray_features::routing::RoutingError::NoRoute(destination.to_string()))
            },
            Err(e) => Err(xray_features::routing::RoutingError::NoRoute(format!(
                "route decision failed: {e}"
            ))),
        }
    }

    fn add_rule(
        &self,
        config: &xray_common::serial::TypedMessage,
        should_append: bool,
    ) -> Result<(), xray_features::routing::RoutingError> {
        if config.type_url() != ROUTER_CONFIG_TYPE_URL {
            return Err(xray_features::routing::RoutingError::NoRoute(format!(
                "AddRule: config type error: {}",
                config.type_url()
            )));
        }
        let cfg: Config = prost::Message::decode(config.value.as_slice()).map_err(|e| {
            xray_features::routing::RoutingError::NoRoute(format!("AddRule decode: {e}"))
        })?;
        self.reload_rules(&cfg, should_append)
            .map_err(|e| xray_features::routing::RoutingError::NoRoute(format!("AddRule: {e}")))
    }

    fn remove_rule(&self, tag: &str) -> Result<(), xray_features::routing::RoutingError> {
        self.remove_rule(tag)
            .map_err(|e| xray_features::routing::RoutingError::NoRoute(format!("RemoveRule: {e}")))
    }

    fn list_rule(&self) -> Vec<xray_features::routing::Route> {
        // Go `ListRule`：`Route{outboundTag: rule.Tag, ruleTag: rule.RuleTag}`，
        // 不填出站组。
        self.list_rules()
            .into_iter()
            .map(|(outbound_tag, rule_tag)| xray_features::routing::Route {
                outbound_group_tags: Vec::new(),
                outbound_tag,
                rule_tag,
            })
            .collect()
    }
}

/// 关闭一组规则的 webhook notifier（对应 Go `closeWebhooks`，含等待在途任务）。
fn close_webhooks(rules: &[Arc<Rule>]) {
    for rule in rules {
        if let Some(webhook) = &rule.webhook {
            webhook.close();
        }
    }
}

/// 从 RoutingContext 派生 stable hash key（用于 ConsistentHashing 等 affinity 策略）。
///
/// 优先级：target_ip → target_domain → source_ip → inbound_tag。
/// 同一 ctx 在进程内始终返回同一 key（确定性），跨进程可能因 SipHash seed 不同
/// 出现差异——对于 ConsistentHashing 同进程内 session-affinity 够用。
pub(crate) fn ctx_hash_key(ctx: &dyn RoutingContext) -> u64 {
    use std::{
        collections::hash_map::DefaultHasher,
        hash::{Hash, Hasher},
    };
    let mut h = DefaultHasher::new();
    if let Some(ip) = ctx.get_target_ips().first() {
        ip.hash(&mut h);
    } else if !ctx.get_target_domain().is_empty() {
        ctx.get_target_domain().hash(&mut h);
    } else if let Some(ip) = ctx.get_source_ips().first() {
        ip.hash(&mut h);
    } else {
        ctx.get_inbound_tag().hash(&mut h);
    }
    h.finish()
}

/// 构建 Balancer。
///
/// 对应 Go `BalancingRule.Build`（`app/router/config.go:121-165`）：
/// - 策略名 `ToLower` 归一（Go config.go:122）
/// - `""` 与 `random` 同走 RandomStrategy（Go config.go:153-161 fallthrough）
/// - `roundrobin` 不依赖 observer
/// - `leastping` / `leastload` 依赖 observer：**无 observer 即拒建**（bd 2bmns G-7）。Go 在
///   `Router.Init` 里对这两个策略调 `InjectContext` →
///   `common.Must(core.RequireFeatures(observatory))`，缺 observatory 直接 panic
///   （`strategy_leastping.go:22-28` / `strategy_leastload.go:62-67`）= 启动失败。 此前本仓填 Stub
///   策略恒返回空 → Balancer 静默走 `fallback_tag`，用户配了 leastping
///   却在直连一个固定出站，属静默降级。
/// - 其余策略名报错（Go config.go:162-163 "unrecognized balancer type"）
///
/// `strategy_settings`（TypedMessage）在 `leastload` 分支必须存在、类型名等于
/// [`crate::strategy_leastload::LEASTLOAD_CONFIG_TYPE_URL`] 且能解码为
/// `StrategyLeastLoadConfig`：任一不满足即**硬错拒启**，对齐 Go
/// `app/router/config.go:141-149`（`StrategySettings.GetInstance()` 失败即 Err；
/// 实例非 `*StrategyLeastLoadConfig` 返回 "not a StrategyLeastLoadConfig"；
/// `common/serial/typed_message.go:37-46` 按 Type 取注册类型并 Unmarshal Value）。
/// JSON 装配面（`xray-core::{wiring}`）负责给省略 `settings` 的合法配置补默认
/// `StrategyLeastLoadConfig` TypedMessage（Go `infra/conf/router.go:43-51` 的
/// `{}` 语义），不在这里静默 default。
fn build_balancer(
    br: &BalancingRule,
    ohm: &Arc<dyn OutboundHandlerSelector>,
    observer: &crate::balancing::SharedObserverSlot,
) -> Result<Balancer, RouterError> {
    /// 观测型策略缺 observatory 的统一错误（对应 Go `common.Must` 的启动期炸）。
    fn require_observer(strategy: &str) -> RouterError {
        RouterError::Other(format!(
            "balancer strategy '{strategy}' requires the observatory app; configure an \
             \"observatory\" section or switch to 'random'/'roundrobin'"
        ))
    }

    let strategy: Arc<dyn BalancingStrategy> = match br.strategy.to_ascii_lowercase().as_str() {
        // fallback 语义在 Balancer（Go balancing.go），策略不掺 fallback。
        "random" => Arc::new(crate::strategy_random::RandomStrategy::new(
            br.outbound_selector.clone(),
            ohm.clone(),
        )),
        "leastping" => {
            // GH #113：构建期把关（Go RequireFeatures 启动炸等价），策略持共享槽
            // 动态解析——set_observer 后续覆写即时生效。
            if observer.read().is_none() {
                return Err(require_observer("leastping"));
            }
            // ga1k/GH #98：selector 由策略每次 pick 经 ohm 现场展开。
            Arc::new(crate::strategy_leastping::LeastPingStrategy::new(
                Arc::clone(observer),
                br.outbound_selector.clone(),
                ohm.clone(),
            ))
        },
        "leastload" => {
            // Go config.go:141-149 顺序：先取/校验策略配置，再构造策略。
            let ss = br.strategy_settings.as_ref().ok_or_else(|| {
                RouterError::Other(format!(
                    "leastload strategy_settings missing: expected TypedMessage type \"{}\"",
                    crate::strategy_leastload::LEASTLOAD_CONFIG_TYPE_URL
                ))
            })?;
            if ss.r#type != crate::strategy_leastload::LEASTLOAD_CONFIG_TYPE_URL {
                return Err(RouterError::InvalidLeastLoadConfig);
            }
            let cfg: StrategyLeastLoadConfig = prost::Message::decode(ss.value.as_slice())
                .map_err(|e| {
                    RouterError::Other(format!("leastload strategy_settings decode: {e}"))
                })?;
            if observer.read().is_none() {
                return Err(require_observer("leastload"));
            }
            Arc::new(
                crate::strategy_leastload::LeastLoadStrategy::new(
                    &cfg,
                    br.outbound_selector.clone(),
                    ohm.clone(),
                    Arc::clone(observer),
                )
                .map_err(|e| RouterError::Other(format!("leastload config: {e}")))?,
            )
        },
        "" => Arc::new(crate::strategy_random::RandomStrategy::new(
            br.outbound_selector.clone(),
            ohm.clone(),
        )),
        "roundrobin" => {
            // GH #348：Go `RoundRobinStrategy.InjectContext` **只在
            // FallbackTag 非空时**注入 Observatory（balancing.go:29-37）——
            // 无 fallbackTag 的 RoundRobin 不做健康过滤，候选全量轮询（含观测
            // 报 dead 的）。旧实现只要有进程级观测器就过滤 ⇒ 全 dead 时误报
            // EmptyBalancerResult，而 Go 仍返回候选。
            let rr_observer =
                if br.fallback_tag.is_empty() { None } else { Some(Arc::clone(observer)) };
            Arc::new(crate::balancing::RoundRobinStrategy::new(
                br.outbound_selector.clone(),
                ohm.clone(),
                rr_observer,
            ))
        },
        _other => {
            // 对齐 Go config.go:162-163：未知策略拒绝启动（此前 warn 降级
            // roundrobin 会把拼错的 "LeastLoad"/"Random" 静默变成轮询）。
            return Err(RouterError::UnknownBalancerType);
        },
    };

    Ok(Balancer::new(br.outbound_selector.clone(), strategy, ohm.clone(), br.fallback_tag.clone()))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "713x6：测试计时不得改语义（契约）——unique_dir 取时保持原语义，时钟禁令只约束生产路径"
    )]
    use std::{
        future::Future,
        net::{IpAddr, Ipv4Addr},
        pin::Pin,
        time::Duration,
    };

    use super::*;
    use crate::{balancing::SimpleSelector, context::RoutingData};

    fn simple_tag_rule(tag: &str, domain: &str) -> RoutingRule {
        use xray_proto::xray::{
            app::router::routing_rule::TargetTag,
            common::geodata::{Domain, DomainRule, domain::Type as DT},
        };
        RoutingRule {
            target_tag: Some(TargetTag::Tag(tag.into())),
            rule_tag: String::new(),
            domain: vec![DomainRule {
                value: Some(xray_proto::xray::common::geodata::domain_rule::Value::Custom(
                    Domain { r#type: DT::Full as i32, value: domain.into(), attribute: vec![] },
                )),
            }],
            ip: vec![],
            port_list: None,
            source_ip: vec![],
            source_port_list: None,
            networks: vec![],
            user_email: vec![],
            inbound_tag: vec![],
            protocol: vec![],
            attributes: HashMap::new(),
            local_ip: vec![],
            local_port_list: None,
            vless_route_list: None,
            process: vec![],
            webhook: None,
            local_os: vec![],
        }
    }

    /// trssj 回归：balancer 选路失败（无可用节点且未配 fallbackTag）必须**上抛**，
    /// 不得被当成「本条规则不命中」而继续试后续规则（最坏静默落到 `direct`）。
    #[test]
    fn test_balancer_error_propagates_instead_of_falling_through() {
        let cfg = Config {
            // 空 fallbackTag ⇒ 策略无候选时 Balancer 硬失败（Go balancing.go:112-118）。
            balancing_rule: vec![leastload_rule_with_default_settings("bl", "")],
            rule: vec![
                simple_balance_rule("bl"),
                // 兜底规则也匹配同一域名：若错误被吞成「不命中」，就会落到这里。
                simple_tag_rule("direct", "x.test"),
            ],
            ..Config::default()
        };

        let obs = Arc::new(MemoryObservationProvider::new());
        obs.update(ObservationResult {
            status: vec![
                obs_with_alive("a", false, 100),
                obs_with_alive("b", false, 50),
                obs_with_alive("c", false, 200),
            ],
        });
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let r = Router::init(&cfg, ohm, Some(obs), None).unwrap();

        let ctx = RoutingData::new().with_target_domain("x.test");
        let err = r.pick_route(&ctx).expect_err("balancer 失败必须上抛，不得静默落到 direct");
        assert!(matches!(err, RouterError::EmptyBalancerResult), "unexpected: {err}");
    }

    #[test]
    fn test_empty_router_returns_no_clue() {
        let r = Router::empty(Arc::new(SimpleSelector::default()), None);
        let ctx = RoutingData::new().with_target_domain("any");
        assert!(matches!(r.pick_route(&ctx), Err(RouterError::NoClue)));
    }

    #[test]
    fn test_simple_router_picks_matching_rule() {
        let cfg =
            Config { rule: vec![simple_tag_rule("direct", "example.com")], ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None).unwrap();
        let hit = RoutingData::new().with_target_domain("example.com");
        let miss = RoutingData::new().with_target_domain("other.io");
        assert_eq!(
            r.pick_route(&hit).unwrap(),
            Route {
                outbound_tag: "direct".into(),
                rule_tag: String::new(),
                outbound_group_tags: Vec::new(),
            }
        );
        assert!(matches!(r.pick_route(&miss), Err(RouterError::NoClue)));
    }

    #[test]
    fn test_add_and_remove_rule() {
        let r = Router::empty(Arc::new(SimpleSelector::default()), None);
        r.add_rule("rule1".into(), simple_tag_rule("tag1", "a.com")).unwrap();
        assert!(r.list_rules().iter().any(|(_, rt)| rt == "rule1"));

        // duplicate add
        assert!(matches!(
            r.add_rule("rule1".into(), simple_tag_rule("t2", "b.com")),
            Err(RouterError::DuplicateRuleTag(_))
        ));

        // remove
        r.remove_rule("rule1").unwrap();
        assert!(r.list_rules().iter().all(|(_, rt)| rt != "rule1"));

        // remove non-existent
        assert!(matches!(r.remove_rule("nope"), Err(RouterError::TagNotFound)));
    }

    #[test]
    fn test_reload_rules_replaces_all() {
        let r = Router::empty(Arc::new(SimpleSelector::default()), None);
        r.add_rule("r1".into(), simple_tag_rule("t1", "a.com")).unwrap();
        let cfg = Config {
            rule: vec![RoutingRule { rule_tag: "r2".into(), ..simple_tag_rule("t2", "b.com") }],
            ..Config::default()
        };
        r.reload_rules(&cfg, false).expect("replace reload");
        // shouldAppend=false = 整体替换（Go ReloadRules 非 append 分支）
        assert_eq!(r.list_rules(), vec![("t2".to_string(), "r2".to_string())]);
    }

    /// bd 9c8k6 ①：shouldAppend=true 保留旧规则并追加（Go 语义）。
    #[test]
    fn test_reload_rules_append_keeps_old_and_rejects_dup_tag() {
        let r = Router::empty(Arc::new(SimpleSelector::default()), None);
        r.add_rule("r1".into(), simple_tag_rule("t1", "a.com")).unwrap();
        let cfg = Config {
            rule: vec![RoutingRule { rule_tag: "r2".into(), ..simple_tag_rule("t2", "b.com") }],
            ..Config::default()
        };
        r.reload_rules(&cfg, true).expect("append reload");
        assert_eq!(
            r.list_rules(),
            vec![("t1".to_string(), "r1".to_string()), ("t2".to_string(), "r2".to_string())]
        );

        // 追加批里与已有 ruleTag 重复 ⇒ Err（Go `duplicate ruleTag`），且规则集不变。
        let dup = Config {
            rule: vec![RoutingRule { rule_tag: "r2".into(), ..simple_tag_rule("t3", "c.com") }],
            ..Config::default()
        };
        assert!(matches!(r.reload_rules(&dup, true), Err(RouterError::DuplicateRuleTag(_))));
        assert_eq!(
            r.list_rules(),
            vec![("t1".to_string(), "r1".to_string()), ("t2".to_string(), "r2".to_string())]
        );
    }

    /// yul07（GH #93）：`reload_rules` 旧实现「读快照 → 锁外构建 → 整份写回」会把
    /// 构建期间并发 `add_rule` **已返回 Ok** 的规则静默覆盖（陈旧 last-writer-wins）。
    /// 修复后 reload 全程持规则写锁（Go `r.mu` 串行化写者的同位物），已 ack 的
    /// add 必然留在最终规则集里。
    #[test]
    fn test_reload_append_keeps_concurrent_add_rule() {
        let r = Router::empty(Arc::new(SimpleSelector::default()), None);
        // 大规则集把 reload 的构建窗口拉到远大于单次 add_rule 的量级，交错的 add
        // 才能稳定落进窗口。旧实现下窗口内的 add 全被末尾整份写回吞掉；修复后
        // add 阻塞到 reload 落库，随后追加在尾部。
        let heavy = Config {
            rule: (0..4000)
                .map(|i| simple_tag_rule("direct", &format!("reload-{i}.test")))
                .collect(),
            ..Config::default()
        };
        let start = Arc::new(std::sync::Barrier::new(2));
        let adder = {
            let (r, start) = (Arc::clone(&r), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                let mut acked = Vec::new();
                for i in 0..50 {
                    let tag = format!("ack-{i}");
                    r.add_rule(tag.clone(), simple_tag_rule("direct", &format!("{tag}.test")))
                        .expect("并发 add_rule 不得失败");
                    acked.push(tag);
                }
                acked
            })
        };
        start.wait();
        r.reload_rules(&heavy, true).expect("append reload");
        let acked = adder.join().unwrap();

        let tags: Vec<String> = r.list_rules().into_iter().map(|(_, rt)| rt).collect();
        let lost: Vec<&String> = acked.iter().filter(|t| !tags.contains(*t)).collect();
        assert!(lost.is_empty(), "已 ack 的规则被 reload 覆盖: {lost:?}");
        assert_eq!(tags.len(), 4000 + acked.len(), "规则数 = reload 批 + 已 ack 的 add");
    }

    /// #424-#116：add/remove/reload 三写者 barrier 并发。写者单一串行口（snapshot
    /// 写锁）下：不死锁（30s 超时内全部完成）、已 ack 的 add 不丢、已 ack 的 remove
    /// 不复活。旧实现 rules/balancers 双锁相反序（add: rules.write→balancers.read；
    /// reload: balancers.write→rules 读）是死锁面；现单锁结构不可能倒挂，本测试锁
    /// 该行为回归。
    #[test]
    fn test_concurrent_add_remove_reload_never_deadlocks_or_loses() {
        use std::sync::mpsc;
        let r = Router::empty(Arc::new(SimpleSelector::default()), None);
        const SEEDS: usize = 20;
        const ADDS: usize = 100;
        const RELOADS: usize = 50;
        for i in 0..SEEDS {
            r.add_rule(format!("seed-{i}"), simple_tag_rule("direct", &format!("seed-{i}.test")))
                .expect("种子规则应构建成功");
        }
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let (tx, rx) = mpsc::channel();
        let adder = {
            let (r, barrier, tx) = (Arc::clone(&r), Arc::clone(&barrier), tx.clone());
            std::thread::spawn(move || {
                barrier.wait();
                for i in 0..ADDS {
                    let tag = format!("ack-{i}");
                    r.add_rule(tag.clone(), simple_tag_rule("direct", &format!("{tag}.test")))
                        .expect("并发 add_rule 不得失败");
                }
                tx.send("add").ok();
            })
        };
        let remover = {
            let (r, barrier, tx) = (Arc::clone(&r), Arc::clone(&barrier), tx.clone());
            std::thread::spawn(move || {
                barrier.wait();
                for i in 0..SEEDS {
                    r.remove_rule(&format!("seed-{i}")).expect("种子规则存在 ⇒ remove 应成功");
                }
                tx.send("remove").ok();
            })
        };
        let reloader = {
            let (r, barrier, tx) = (Arc::clone(&r), Arc::clone(&barrier), tx);
            std::thread::spawn(move || {
                barrier.wait();
                let cfg = Config {
                    rule: (0..RELOADS)
                        .map(|i| {
                            let mut rule = simple_tag_rule("direct", &format!("rel-{i}.test"));
                            rule.rule_tag = format!("rel-{i}");
                            rule
                        })
                        .collect(),
                    ..Config::default()
                };
                r.reload_rules(&cfg, true).expect("append reload 不得失败");
                tx.send("reload").ok();
            })
        };
        // 死锁守卫：任一写者 30s 未完成即失败（旧实现锁序倒挂可挂死）。
        for _ in 0..3 {
            rx.recv_timeout(Duration::from_secs(30)).expect("并发写者未在 30s 内完成 ⇒ 死锁");
        }
        adder.join().unwrap();
        remover.join().unwrap();
        reloader.join().unwrap();

        let mut tags: Vec<String> = r.list_rules().into_iter().map(|(_, t)| t).collect();
        tags.sort();
        // 种子全被移除 ⇒ 终态 = add 批 + reload 批。
        assert_eq!(tags.len(), ADDS + RELOADS, "规则数 = add 批 + reload 批（种子全移除）");
        for i in 0..ADDS {
            let tag = format!("ack-{i}");
            assert!(tags.contains(&tag), "已 ack 的 add 被丢失: {tag}");
        }
        for i in 0..SEEDS {
            let tag = format!("seed-{i}");
            assert!(!tags.contains(&tag), "已移除的规则被复活: {tag}");
        }
        for i in 0..RELOADS {
            let tag = format!("rel-{i}");
            assert!(tags.contains(&tag), "reload 批规则被丢失: {tag}");
        }
    }

    // ── #424-#94：append 保留旧 notifier；失败 reload 不关旧 notifier ──

    /// #424-#94：append reload 保留旧规则 ⇒ 旧 notifier 不得被关闭（Go append 分支
    /// 不 closeWebhooks）。fire 返回 true = notifier 仍存活（close 后必 false）。
    #[test]
    fn reload_append_retains_existing_webhook_notifier() {
        let mut rule = webhook_rule("http://127.0.0.1:1/hook");
        rule.rule_tag = "keep".into();
        let cfg = Config { rule: vec![rule], ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None).unwrap();
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(r.pick_route(&ctx).is_ok(), "首次 fire 应入队");

        let mut added = simple_tag_rule("direct", "added.example");
        added.rule_tag = "added".into();
        let append = Config { rule: vec![added], ..Config::default() };
        r.reload_rules(&append, true).expect("append reload");

        assert!(r.pick_route(&ctx).is_ok(), "append reload 后旧规则 notifier 不得被关闭");
        let tags: Vec<String> = r.list_rules().into_iter().map(|(_, t)| t).collect();
        assert!(tags.contains(&"keep".to_string()), "append 保留旧规则");
    }

    /// #424-#94：失败的 reload（任一规则构建失败）不动旧代 ⇒ 旧 notifier 存活
    /// （Go：build 失败先 return，closeWebhooks 不执行）。
    #[test]
    fn failed_reload_leaves_existing_webhook_notifier_alive() {
        let mut rule = webhook_rule("http://127.0.0.1:1/hook");
        rule.rule_tag = "keep".into();
        let cfg = Config { rule: vec![rule], ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None).unwrap();
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(r.pick_route(&ctx).is_ok(), "首次 fire 应入队");

        // 引用未注册 balancer 的规则 ⇒ 构建期失败（Go "balancer not found"）。
        let bad_rule = RoutingRule {
            target_tag: Some(xray_proto::xray::app::router::routing_rule::TargetTag::BalancingTag(
                "nope".into(),
            )),
            rule_tag: "bad".into(),
            ..Default::default()
        };
        let bad = Config { rule: vec![bad_rule], ..Config::default() };
        assert!(r.reload_rules(&bad, false).is_err(), "坏配置必须失败");

        assert!(r.pick_route(&ctx).is_ok(), "失败 reload 后旧 notifier 不得被关闭");
        assert_eq!(
            r.list_rules().into_iter().map(|(_, t)| t).collect::<Vec<_>>(),
            vec!["keep".to_string()],
            "失败 reload 不动旧代"
        );
    }

    #[test]
    fn test_override_balancer_not_found() {
        let r = Router::empty(Arc::new(SimpleSelector::default()), None);
        let err = r.override_balancer("nope", "target").unwrap_err();
        assert!(matches!(err, RouterError::BalancerNotFound(_)));
    }

    #[test]
    fn test_domain_strategy_from_config() {
        let cfg = Config { domain_strategy: 3, ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None).unwrap();
        assert_eq!(r.domain_strategy(), DomainStrategy::IpOnDemand);
    }

    // ── GeoIP / GeoSite rule E2E ──
    //
    // 构造临时 dat 文件 → GeoDataLoader → Router 路由命中。
    // 验收要求：复杂规则集能正确路由（domain suffix、IP CIDR、geoip 等）。
    fn unique_dir(label: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "xray-router-e2e-{}-{label}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_geoip_dat() -> Vec<u8> {
        use prost::Message;
        use xray_proto::xray::common::geodata::{Cidr, GeoIp, GeoIpList};
        let cn = GeoIp {
            code: "CN".into(),
            cidr: vec![
                Cidr { ip: vec![192, 168, 0, 0], prefix: 16 },
                Cidr { ip: vec![10, 0, 0, 0], prefix: 8 },
            ],
            reverse_match: false,
        };
        let list = GeoIpList { entry: vec![cn] };
        list.encode_to_vec()
    }

    fn make_geosite_dat() -> Vec<u8> {
        use prost::Message;
        use xray_proto::xray::common::geodata::{Domain, GeoSite, GeoSiteList};
        let cn = GeoSite {
            code: "CN".into(),
            domain: vec![
                Domain {
                    r#type: 3_i32, // Full
                    value: "baidu.com".into(),
                    attribute: vec![],
                },
                Domain {
                    r#type: 2_i32, // Domain
                    value: "qq.com".into(),
                    attribute: vec![],
                },
            ],
        };
        let list = GeoSiteList { entry: vec![cn] };
        list.encode_to_vec()
    }

    fn geoip_rule(file: &str) -> RoutingRule {
        use xray_proto::xray::{
            app::router::routing_rule::TargetTag,
            common::geodata::{GeoIpRule, IpRule, ip_rule::Value as IV},
        };
        RoutingRule {
            target_tag: Some(TargetTag::Tag("cn_direct".into())),
            rule_tag: String::new(),
            ip: vec![IpRule {
                value: Some(IV::Geoip(GeoIpRule {
                    file: file.into(),
                    // dat 条目按大写存（解析层 `rule_parser` 负责大写化）
                    code: "CN".into(),
                    reverse_match: false,
                })),
            }],
            ..Default::default()
        }
    }

    fn geosite_rule() -> RoutingRule {
        use xray_proto::xray::{
            app::router::routing_rule::TargetTag,
            common::geodata::{DomainRule, GeoSiteRule, domain_rule::Value as DV},
        };
        RoutingRule {
            target_tag: Some(TargetTag::Tag("cn_site".into())),
            rule_tag: String::new(),
            domain: vec![DomainRule {
                value: Some(DV::Geosite(GeoSiteRule {
                    file: "geosite.dat".into(),
                    code: "cn".into(),
                    attrs: String::new(),
                })),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn test_e2e_geoip_rule_routes_by_cidr() {
        // geoip 资产由全局 `IP_REG` 在构造期解析（Go `condition.go:87`
        // `IPReg.BuildIPMatcher`），datadir = `get_asset_dir()`，与 `geo_loader`
        // 无关 ⇒ 资产写进资产目录，文件名带 pid 唯一化避免与其它用例的
        // `geoip.dat`（xray-core e2e 会写 PRIVATE 条目）互踩。
        let asset_dir = xray_common::platform::get_asset_dir();
        std::fs::create_dir_all(&asset_dir).unwrap();
        let file = format!("s4-router-geoip-{}.dat", std::process::id());
        std::fs::write(asset_dir.join(&file), make_geoip_dat()).unwrap();

        let cfg = Config { rule: vec![geoip_rule(&file)], ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None).unwrap();

        // 命中 CN CIDR 192.168.0.0/16
        let hit = RoutingData::new().with_target_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        let route = r.pick_route(&hit).unwrap();
        assert_eq!(route.outbound_tag, "cn_direct");

        // 不命中
        let miss = RoutingData::new().with_target_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(matches!(r.pick_route(&miss), Err(RouterError::NoClue)));

        let _ = std::fs::remove_file(asset_dir.join(&file));
    }

    #[test]
    fn test_e2e_geosite_rule_routes_by_domain() {
        use xray_geodata::loader::GeoDataLoader;
        let dir = unique_dir("geosite");
        std::fs::write(dir.join("geosite.dat"), make_geosite_dat()).unwrap();
        let loader = Arc::new(GeoDataLoader::new(dir.clone()));

        let cfg = Config { rule: vec![geosite_rule()], ..Config::default() };
        let r =
            Router::init(&cfg, Arc::new(SimpleSelector::default()), None, Some(loader)).unwrap();

        // baidu.com 是 Full 类型，应命中
        let hit_full = RoutingData::new().with_target_domain("baidu.com");
        assert_eq!(r.pick_route(&hit_full).unwrap().outbound_tag, "cn_site");

        // qq.com 是 Domain 类型，应命中本身与子域名
        let hit_sub = RoutingData::new().with_target_domain("www.qq.com");
        assert_eq!(r.pick_route(&hit_sub).unwrap().outbound_tag, "cn_site");

        // 不在 CN geosite
        let miss = RoutingData::new().with_target_domain("google.com");
        assert!(matches!(r.pick_route(&miss), Err(RouterError::NoClue)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_geo_rule_with_missing_dat_fails_closed() {
        // bd il49 / Go `BuildIPMatcher`：资产读不到 ⇒ 构造期 `GeodataBuild`
        // （fail-closed），上游 wiring 据此拒启而非回退降级路由。
        // 旧实现把 geoip 展开成 CIDR 且无 loader 时静默 skip，本用例即红。
        let cfg = Config {
            rule: vec![geoip_rule("s4-router-missing-geoip-never-exists.dat")],
            ..Config::default()
        };
        let err = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None)
            .err()
            .expect("missing geoip asset must fail the build, not fall back to empty set");
        assert!(matches!(err, RouterError::GeodataBuild(_)), "got: {err}");
    }

    // ── Balancer strategy 装配 ──
    //
    // 验证 build_balancer 不再拒绝 leastping/leastload（h81 修复点）：
    // - 有 observer：构建 + pick_outbound 返回正确 tag
    // - 无 observer：构建成功 + pick_outbound → fallback_tag

    use xray_proto::xray::core::app::observatory::{ObservationResult, OutboundStatus};

    use crate::balancing::MemoryObservationProvider;
    /// 简单 tag 规则（domain="x.test" → tag）；用于挂上 BalancingRule。
    fn simple_balance_rule(balancer_tag: &str) -> RoutingRule {
        use xray_proto::xray::{
            app::router::routing_rule::TargetTag,
            common::geodata::{Domain, DomainRule, domain::Type as DT},
        };
        RoutingRule {
            target_tag: Some(TargetTag::BalancingTag(balancer_tag.into())),
            rule_tag: String::new(),
            domain: vec![DomainRule {
                value: Some(xray_proto::xray::common::geodata::domain_rule::Value::Custom(
                    Domain { r#type: DT::Full as i32, value: "x.test".into(), attribute: vec![] },
                )),
            }],
            ..Default::default()
        }
    }

    fn balance_rule_with_settings(
        strategy: &str,
        tag: &str,
        fallback: &str,
        strategy_settings: Option<xray_proto::xray::common::serial::TypedMessage>,
    ) -> BalancingRule {
        BalancingRule {
            tag: tag.into(),
            outbound_selector: vec!["a".into(), "b".into(), "c".into()],
            strategy: strategy.into(),
            strategy_settings,
            fallback_tag: fallback.into(),
        }
    }

    fn balancing_rule_with(strategy: &str, tag: &str, fallback: &str) -> BalancingRule {
        balance_rule_with_settings(strategy, tag, fallback, None)
    }

    /// 正确 TypedMessage 类型名 + prost 编码字节（Go `serial.ToTypedMessage` 形态）。
    fn leastload_typed_message(
        cfg: &StrategyLeastLoadConfig,
    ) -> xray_proto::xray::common::serial::TypedMessage {
        use prost::Message;
        xray_proto::xray::common::serial::TypedMessage {
            r#type: crate::strategy_leastload::LEASTLOAD_CONFIG_TYPE_URL.to_string(),
            value: cfg.encode_to_vec(),
        }
    }

    fn leastload_rule_with_default_settings(tag: &str, fallback: &str) -> BalancingRule {
        balance_rule_with_settings(
            "leastload",
            tag,
            fallback,
            Some(leastload_typed_message(&StrategyLeastLoadConfig::default())),
        )
    }

    fn obs_with_alive(tag: &str, alive: bool, delay: i64) -> OutboundStatus {
        OutboundStatus {
            alive,
            delay,
            last_error_reason: String::new(),
            outbound_tag: tag.into(),
            last_seen_time: 0,
            last_try_time: 0,
            health_ping: None,
        }
    }

    #[test]
    fn test_build_balancer_leastping_with_observer_succeeds() {
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("leastping", "bl", "fb")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };

        let obs = Arc::new(MemoryObservationProvider::new());
        obs.update(ObservationResult {
            status: vec![
                obs_with_alive("a", true, 100),
                obs_with_alive("b", true, 50),
                obs_with_alive("c", true, 200),
            ],
        });

        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let r = Router::init(&cfg, ohm, Some(obs), None).unwrap();

        let ctx = RoutingData::new().with_target_domain("x.test");
        // leastping 选最低延迟 → b
        assert_eq!(r.pick_route(&ctx).unwrap().outbound_tag, "b");
    }

    /// bd 2bmns G-7：`leastping` 无 observatory → **拒建**（Go `Router.Init` →
    /// `LeastPingStrategy.InjectContext` → `common.Must(RequireFeatures)` panic）。
    /// 此前填 Stub 恒返回空 → Balancer 静默走 `fallback_tag`，用户以为在建负载均衡。
    #[test]
    fn test_build_balancer_leastping_without_observer_errors() {
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("leastping", "bl", "fallback")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };

        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let err = Router::init(&cfg, ohm, None, None).map(|_| ()).expect_err("leastping 必须拒建");
        assert!(err.to_string().contains("requires the observatory app"), "unexpected: {err}");
    }

    #[test]
    fn test_build_balancer_leastload_with_observer_succeeds() {
        let cfg = Config {
            balancing_rule: vec![leastload_rule_with_default_settings("bl", "fb")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };

        let obs = Arc::new(MemoryObservationProvider::new());
        obs.update(ObservationResult {
            status: vec![
                obs_with_alive("a", true, 100),
                obs_with_alive("b", true, 50),
                obs_with_alive("c", true, 200),
            ],
        });
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let r = Router::init(&cfg, ohm, Some(obs), None).unwrap();

        let ctx = RoutingData::new().with_target_domain("x.test");
        // leastload 默认 expected=1 选最低延迟 → b
        assert_eq!(r.pick_route(&ctx).unwrap().outbound_tag, "b");
    }

    /// bd lffvu / GH #703：缺失 TypedMessage 拒绝构建（Go config.go:141-149
    /// `StrategySettings.GetInstance()` 即配置错误，不静默 default）。
    #[test]
    fn test_build_balancer_leastload_missing_settings_errors() {
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("leastload", "bl", "fb")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        let obs = Arc::new(MemoryObservationProvider::new());
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let err = Router::init(&cfg, ohm, Some(obs), None)
            .map(|_| ())
            .expect_err("missing settings must fail");
        let msg = err.to_string();
        assert!(msg.contains("strategy_settings"), "error must name field: {msg}");
        assert!(
            msg.contains(crate::strategy_leastload::LEASTLOAD_CONFIG_TYPE_URL),
            "error must name expected type: {msg}"
        );
    }

    /// bd lffvu / GH #703：类型名不匹配（即使 value 能解码）拒绝构建
    /// （Go config.go:146-148 "not a StrategyLeastLoadConfig"）。
    #[test]
    fn test_build_balancer_leastload_wrong_type_url_errors() {
        use prost::Message;
        let bad = xray_proto::xray::common::serial::TypedMessage {
            r#type: "xray.app.router.StrategyLeastLoadConfigTypo".to_string(),
            value: StrategyLeastLoadConfig::default().encode_to_vec(),
        };
        let cfg = Config {
            balancing_rule: vec![balance_rule_with_settings("leastload", "bl", "fb", Some(bad))],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        let obs = Arc::new(MemoryObservationProvider::new());
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let err = Router::init(&cfg, ohm, Some(obs), None)
            .map(|_| ())
            .expect_err("wrong type URL must fail");
        assert!(
            matches!(err, RouterError::InvalidLeastLoadConfig),
            "expected InvalidLeastLoadConfig, got: {err}"
        );
        assert!(err.to_string().contains("StrategyLeastLoadConfig"));
    }

    /// bd lffvu / GH #703：类型名正确但 payload 损坏拒绝构建
    /// （Go typed_message.go:43 `proto.Unmarshal` 失败即 Err）。
    #[test]
    fn test_build_balancer_leastload_malformed_payload_errors() {
        let bad = xray_proto::xray::common::serial::TypedMessage {
            r#type: crate::strategy_leastload::LEASTLOAD_CONFIG_TYPE_URL.to_string(),
            // 截断的 varint key：prost 解码必失败
            value: vec![0xFF, 0xFF, 0xFF],
        };
        let cfg = Config {
            balancing_rule: vec![balance_rule_with_settings("leastload", "bl", "fb", Some(bad))],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        let obs = Arc::new(MemoryObservationProvider::new());
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let err = Router::init(&cfg, ohm, Some(obs), None)
            .map(|_| ())
            .expect_err("malformed payload must fail");
        let msg = err.to_string();
        assert!(msg.contains("strategy_settings"), "error must name field: {msg}");
        assert!(msg.contains("decode"), "error must mention decode: {msg}");
    }

    /// bd 2bmns G-7：`leastload` 无 observatory → 拒建（同 leastping，
    /// Go `LeastLoadStrategy.InjectContext` 的 `common.Must`）。
    #[test]
    fn test_build_balancer_leastload_without_observer_errors() {
        let cfg = Config {
            balancing_rule: vec![leastload_rule_with_default_settings("bl", "fb-tag")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };

        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let err = Router::init(&cfg, ohm, None, None).map(|_| ()).expect_err("leastload 必须拒建");
        assert!(err.to_string().contains("requires the observatory app"), "unexpected: {err}");
    }

    #[test]
    fn test_build_balancer_roundrobin_with_observer_filters_dead() {
        // 验证 roundrobin 在有 observer 时只轮询 alive（与 Go 一致）。
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("roundrobin", "bl", "fb")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };

        let obs = Arc::new(MemoryObservationProvider::new());
        // a 是死的，b/c alive
        obs.update(ObservationResult {
            status: vec![
                obs_with_alive("a", false, 9999),
                obs_with_alive("b", true, 50),
                obs_with_alive("c", true, 100),
            ],
        });
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let r = Router::init(&cfg, ohm, Some(obs), None).unwrap();

        let ctx = RoutingData::new().with_target_domain("x.test");
        // 第一轮：b 或 c（不会 a）。连点 4 次应只见 b/c
        let mut picks = std::collections::HashSet::new();
        for _ in 0..4 {
            picks.insert(r.pick_route(&ctx).unwrap().outbound_tag);
        }
        assert!(!picks.contains("a"), "dead outbound a should not be picked");
        assert!(picks.iter().all(|t| t == "b" || t == "c"));
    }

    /// GH #95：roundrobin 候选集收缩后的下一次选择（经真实装配入口
    /// `Router::init` → `Rule::pick_outbound` → `Balancer` → `RoundRobinStrategy`）。
    ///
    /// Go 存归一化索引 `(index+1)%n`：3 候选整轮后 index=0，收缩到 2 时选 `a`；
    /// 旧实现裸 `fetch_add` 计数为 3，3%2=1 会选 `b`。
    #[test]
    fn test_roundrobin_pick_after_candidate_shrink_matches_go() {
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("roundrobin", "bl", "fb")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let r = Router::init(&cfg, ohm.clone(), None, None).unwrap();
        let ctx = RoutingData::new().with_target_domain("x.test");

        let round: Vec<String> = (0..3).map(|_| r.pick_route(&ctx).unwrap().outbound_tag).collect();
        assert_eq!(round, ["a", "b", "c"], "一轮 3 候选按选择器顺序轮询");

        ohm.remove_tag("c"); // 候选 3 → 2
        let after: Vec<String> = (0..3).map(|_| r.pick_route(&ctx).unwrap().outbound_tag).collect();
        assert_eq!(after, ["a", "b", "a"], "收缩后 Go 从归一化索引 0 起选（GH #95）");
    }

    #[test]
    fn test_build_balancer_empty_strategy_uses_random() {
        // 对齐 Go config.go:153-161：策略空串 fallthrough 到 RandomStrategy。
        // Random 单候选恒返回该候选，可确定性断言。
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("", "bl", "fb")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        // SimpleSelector 注册 "a"（与 balancing_rule_with 的 selector[0] 对齐），
        // Random 从唯一存活候选恒取 "a"，可确定性断言。
        let ohm = Arc::new(SimpleSelector::from_tags(["a"]));
        let r = Router::init(&cfg, ohm, None, None).unwrap();
        let ctx = RoutingData::new().with_target_domain("x.test");
        for _ in 0..5 {
            assert_eq!(r.pick_route(&ctx).unwrap().outbound_tag, "a");
        }
    }

    #[test]
    fn test_build_balancer_strategy_case_insensitive() {
        // 对齐 Go config.go:122 strings.ToLower："LeastLoad" 不再落入 unknown。
        let cfg = Config {
            balancing_rule: vec![balance_rule_with_settings(
                "LeastLoad",
                "bl",
                "fb",
                Some(leastload_typed_message(&StrategyLeastLoadConfig::default())),
            )],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        let obs = Arc::new(MemoryObservationProvider::new());
        obs.update(ObservationResult {
            status: vec![
                obs_with_alive("a", true, 100),
                obs_with_alive("b", true, 50),
                obs_with_alive("c", true, 200),
            ],
        });
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        // bd 2bmns G-7 后 leastload 必须有 observer 才能建；这里同时证明大小写
        // 归一（未归一 → UnknownBalancerType，unwrap 立刻炸）。
        let r = Router::init(&cfg, ohm, Some(obs), None).unwrap();
        let ctx = RoutingData::new().with_target_domain("x.test");
        assert_eq!(r.pick_route(&ctx).unwrap().outbound_tag, "b");
    }

    #[test]
    fn test_build_balancer_unknown_strategy_errors() {
        // 对齐 Go config.go:162-163：未知策略拒绝启动（此前 warn 降级 roundrobin）。
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("noSuchStrategy", "bl", "fb")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        let ohm = Arc::new(SimpleSelector::from_tags(["a"]));
        let r = Router::init(&cfg, ohm, None, None);
        assert!(matches!(r, Err(RouterError::UnknownBalancerType)));
    }

    /// 验证 `Router::pick_route(ctx)` 传递 ctx 到 ConsistentHashing 策略：
    /// 同一 ctx（同 target_ip）→ 同一 outbound（session-affinity）。
    /// 构造方式直接接 LeastLoadStrategy（proto StrategyLeastLoadConfig 不含 mode 字段，
    /// `build_balancer` 只能造 Availability 模式；mode=Rust-only 扩展，此处手装验证
    /// ctx → balancer.pick_outbound_with_key(ctx_hash_key(ctx)) 链通）。
    #[test]
    fn test_router_consistent_hashing_same_ctx_picks_same_outbound() {
        use crate::{balancing::MemoryObservationProvider, strategy_leastload::LeastLoadStrategy};

        let obs = Arc::new(MemoryObservationProvider::new());
        obs.update(ObservationResult {
            status: vec![
                obs_with_alive("a", true, 50),
                obs_with_alive("b", true, 50),
                obs_with_alive("c", true, 50),
            ],
        });
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));

        // 手装 ConsistentHashing 策略 balancer。
        let cfg = xray_proto::xray::app::router::StrategyLeastLoadConfig::default();
        let strategy = Arc::new(
            LeastLoadStrategy::consistent_hashing(
                &cfg,
                vec!["a".into(), "b".into(), "c".into()],
                ohm.clone(),
                crate::balancing::observer_slot(Some(obs)),
                64,
            )
            .unwrap(),
        );
        let balancer =
            Arc::new(Balancer::new(vec!["a".into(), "b".into(), "c".into()], strategy, ohm, "fb"));

        // 直接构造 Rule 挂上该 balancer，绕过 build_balancer（其默认 Availability 模式）。
        let rule = Rule {
            tag: String::new(),
            rule_tag: String::new(),
            balancer: Some(balancer),
            condition: None,
            webhook: None,
        };
        let r = Router::empty(Arc::new(SimpleSelector::from_tags(["a", "b", "c"])), None);
        r.test_install_rules(vec![Arc::new(rule)]);

        // 同一 ctx（target_ip）两次 pick_route → 同 outbound
        let ctx1 = RoutingData::new().with_target_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let p1a = r.pick_route(&ctx1).unwrap().outbound_tag;
        let p1b = r.pick_route(&ctx1).unwrap().outbound_tag;
        assert_eq!(p1a, p1b, "same ctx must return same tag (session affinity)");
        assert!(["a", "b", "c"].contains(&p1a.as_str()));

        // 不同 ctx（不同 target_ip）→ 可能不同 outbound（ConsistentHashing 分布）
        let ctx2 = RoutingData::new().with_target_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        let ctx3 = RoutingData::new().with_target_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)));
        let p2 = r.pick_route(&ctx2).unwrap().outbound_tag;
        let p3 = r.pick_route(&ctx3).unwrap().outbound_tag;
        assert!(["a", "b", "c"].contains(&p2.as_str()));
        assert!(["a", "b", "c"].contains(&p3.as_str()));
        // 跨 3 段不同 IP 命中分布应至少 2 个不同 tag（hash 散开）
        let mut uniq = std::collections::HashSet::new();
        uniq.insert(p1a);
        uniq.insert(p2);
        uniq.insert(p3);
        assert!(
            uniq.len() >= 2,
            "consistent hashing should distribute across tags, got {:?}",
            uniq
        );
    }

    // ── GH #115（f07l4）：IpOnDemand 惰性解析 ──────────────────────────

    /// 解析计数 DNS 桩。trait 由 `#[async_trait]` 声明，此处按脱糖形态实现：
    /// 本 crate 没有 async-trait 依赖，不为一个测试桩加依赖。
    struct CountingDns {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl CountingDns {
        fn new() -> Self {
            Self { calls: std::sync::atomic::AtomicUsize::new(0) }
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl xray_features::dns::DnsClient for CountingDns {
        fn lookup_ip<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _domain: &'life1 str,
            _option: xray_features::dns::IpOption,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<(Vec<IpAddr>, u32), xray_features::dns::DnsError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Box::pin(async { Ok((vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], 60)) })
        }
    }

    fn ip_cidr_rule(tag: &str, cidr: [u8; 4], prefix: u32) -> RoutingRule {
        use xray_proto::xray::{
            app::router::routing_rule::TargetTag,
            common::geodata::{Cidr, CidrRule, IpRule, ip_rule::Value as IV},
        };
        RoutingRule {
            target_tag: Some(TargetTag::Tag(tag.into())),
            ip: vec![IpRule {
                value: Some(IV::Custom(CidrRule {
                    cidr: Some(Cidr { ip: cidr.to_vec(), prefix }),
                    reverse_match: false,
                })),
            }],
            ..Default::default()
        }
    }

    fn strategy_router(
        strategy: i32,
        rules: Vec<RoutingRule>,
        dns: &Arc<CountingDns>,
    ) -> Arc<Router> {
        let cfg = Config { domain_strategy: strategy, rule: rules, ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None)
            .expect("router build");
        r.set_dns_client(Arc::clone(dns) as Arc<dyn xray_features::dns::DnsClient>);
        r
    }

    /// 纯域名规则命中时不得解析（Go `ResolvableContext` 只在 IP 条件求值时 LookupIP）。
    #[tokio::test]
    async fn ip_on_demand_domain_only_rules_skip_resolver() {
        let dns = Arc::new(CountingDns::new());
        let r = strategy_router(
            DomainStrategy::IpOnDemand as i32,
            vec![simple_tag_rule("direct", "x.test")],
            &dns,
        );
        let ctx = RoutingData::new().with_target_domain("x.test");
        let route = r.pick_route_resolved(&ctx).await.expect("domain rule must hit");
        assert_eq!(route.outbound_tag, "direct");
        assert_eq!(dns.calls(), 0, "纯域名规则命中不得触发 DNS 解析");
    }

    /// 域名规则先命中、IP 规则在其后：仍不得解析（Go 同序，未求值到 IP 条件）。
    #[tokio::test]
    async fn ip_on_demand_domain_hit_before_ip_rule_skips_resolver() {
        let dns = Arc::new(CountingDns::new());
        let r = strategy_router(
            DomainStrategy::IpOnDemand as i32,
            vec![simple_tag_rule("direct", "x.test"), ip_cidr_rule("blocked", [1, 2, 3, 0], 24)],
            &dns,
        );
        let ctx = RoutingData::new().with_target_domain("x.test");
        let route = r.pick_route_resolved(&ctx).await.expect("domain rule must hit");
        assert_eq!(route.outbound_tag, "direct");
        assert_eq!(dns.calls(), 0, "未求值到 IP 条件时不得解析");
    }

    /// IP 条件需要 target IP 时才解析，且整个 PickRoute 只解析一次。
    #[tokio::test]
    async fn ip_on_demand_resolves_once_when_ip_rule_needs_it() {
        let dns = Arc::new(CountingDns::new());
        let r = strategy_router(
            DomainStrategy::IpOnDemand as i32,
            vec![
                ip_cidr_rule("blocked", [1, 2, 3, 0], 24),
                ip_cidr_rule("blocked2", [8, 8, 8, 0], 24),
            ],
            &dns,
        );
        let ctx = RoutingData::new().with_target_domain("probe.example");
        let route = r.pick_route_resolved(&ctx).await.expect("resolved IP must hit ip rule");
        assert_eq!(route.outbound_tag, "blocked");
        assert_eq!(dns.calls(), 1, "解析结果在同一 PickRoute 内复用，至多一次查询");
    }

    /// GH #342 e2e：路由命中「webhook 空 URL」的规则时既不发起 POST、也不打 warn。
    ///
    /// webhook POST 在旁路任务/线程里跑 ⇒ `with_default` 的线程局部订阅抓不到，
    /// 必须装全局订阅者。latch 先自证（直连空 URL notifier 的 POST 必须被捕获），
    /// 否则「没有 warn」可能只是订阅者没生效的假绿。
    #[test]
    fn empty_url_webhook_rule_neither_posts_nor_warns() {
        use std::{sync::LazyLock, thread::sleep, time::Duration};

        use parking_lot::Mutex;
        use xray_proto::xray::app::router::WebhookConfig;

        use crate::webhook::WebhookNotifier;

        #[derive(Clone, Default)]
        struct WarnLatch(Arc<Mutex<Vec<String>>>);

        impl tracing::Subscriber for WarnLatch {
            fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
                meta.level() <= &tracing::Level::WARN
            }

            fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }

            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }

            fn event(&self, event: &tracing::Event<'_>) {
                struct Fmt(String);
                impl tracing::field::Visit for Fmt {
                    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                        self.0.push_str(&format!("{}={value} ", field.name()));
                    }

                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        value: &dyn std::fmt::Debug,
                    ) {
                        self.0.push_str(&format!("{}={value:?} ", field.name()));
                    }
                }
                let mut v = Fmt(String::new());
                event.record(&mut v);
                self.0.lock().push(v.0);
            }

            fn enter(&self, _span: &tracing::span::Id) {}

            fn exit(&self, _span: &tracing::span::Id) {}
        }

        static LATCH: LazyLock<WarnLatch> = LazyLock::new(|| {
            let latch = WarnLatch::default();
            let _ = tracing::subscriber::set_global_default(latch.clone());
            latch
        });
        let latch = LATCH.clone();
        let empty_url_warns = || -> Vec<String> {
            latch.0.lock().iter().filter(|w| w.contains("empty webhook url")).cloned().collect()
        };

        fn empty_url_cfg() -> WebhookConfig {
            WebhookConfig { url: String::new(), deduplication: 0, headers: HashMap::new() }
        }

        // latch 自证：修复前的构建行为（空 URL 也建 notifier）会让 fire 打
        // "empty webhook url" warn；旁路任务在别的线程 ⇒ 顺带证明全局订阅可见。
        WebhookNotifier::new(&empty_url_cfg()).fire(&RoutingData::new(), "direct");
        let deadline = Duration::from_secs(5);
        let mut waited = Duration::ZERO;
        while empty_url_warns().is_empty() && waited < deadline {
            sleep(Duration::from_millis(10));
            waited += Duration::from_millis(10);
        }
        assert!(
            !empty_url_warns().is_empty(),
            "latch 未捕获空 URL POST 的 warn（订阅者未生效 = 后续断言恒真）"
        );
        latch.0.lock().clear();

        // 真实入口：wiring/xray-core 走 Router::init 装配规则，pick_route 命中即 fire。
        let mut rule = simple_tag_rule("direct", "x.test");
        rule.webhook = Some(empty_url_cfg());
        let cfg = Config { rule: vec![rule], ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None).unwrap();
        assert!(
            r.pick_route(&RoutingData::new().with_target_domain("x.test")).is_ok(),
            "规则本身必须照旧命中（只是不带 notifier）"
        );

        // 修复前的旁路 POST 会在这段窗口内失败并 warn（RED 实测 < 50ms）；
        // 窗口过后仍无 warn ⇒ 空 URL 完全不 fire。
        sleep(Duration::from_millis(500));
        let leaked = empty_url_warns();
        assert!(leaked.is_empty(), "空 URL webhook 不得发起 POST/warn：{leaked:?}");
    }

    /// IpIfNonMatch 行为不回归：第一轮全不中才解析，解析后重跑命中 IP 规则。
    #[tokio::test]
    async fn ip_if_non_match_resolves_after_full_miss() {
        let dns = Arc::new(CountingDns::new());
        let r = strategy_router(
            DomainStrategy::IpIfNonMatch as i32,
            vec![simple_tag_rule("direct", "nope.test"), ip_cidr_rule("blocked", [1, 2, 3, 0], 24)],
            &dns,
        );
        let ctx = RoutingData::new().with_target_domain("probe.example");
        let route = r.pick_route_resolved(&ctx).await.expect("resolved IP must hit ip rule");
        assert_eq!(route.outbound_tag, "blocked");
        assert_eq!(dns.calls(), 1, "IpIfNonMatch 只重跑一轮，解析一次");
    }

    // ── GH #94：规则删除 / 替换 / Router 停机关闭并等待 webhook 任务 ──

    fn webhook_rule(url: &str) -> RoutingRule {
        let mut rule = simple_tag_rule("direct", "example.com");
        rule.webhook = Some(xray_proto::xray::app::router::WebhookConfig {
            url: url.into(),
            deduplication: 0,
            headers: HashMap::new(),
        });
        rule
    }

    async fn start_blocking_webhook() -> (
        std::net::SocketAddr,
        Arc<tokio::sync::Notify>,
        Arc<tokio::sync::Notify>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let server = {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 || buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                started.notify_one();
                release.notified().await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            })
        };
        (addr, started, release, server)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn remove_rule_closes_and_awaits_in_flight_webhook() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let (addr, started, release, server) = start_blocking_webhook().await;
        let mut rule = webhook_rule(&format!("http://{addr}/hook"));
        rule.rule_tag = "rule1".into();
        let cfg = Config { rule: vec![rule], ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None).unwrap();
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(r.pick_route(&ctx).is_ok(), "规则命中应触发 webhook");
        started.notified().await;

        let done = Arc::new(AtomicBool::new(false));
        let remover = {
            let r = Arc::clone(&r);
            let done = Arc::clone(&done);
            tokio::spawn(async move {
                let res = r.remove_rule("rule1");
                done.store(true, Ordering::SeqCst);
                res
            })
        };
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !done.load(Ordering::SeqCst),
            "remove_rule 在在途 webhook 未完成前返回了（旧实现直接丢弃规则）"
        );
        release.notify_one();
        let res = tokio::time::timeout(Duration::from_secs(2), remover)
            .await
            .expect("remove_rule 应等待 webhook 收口后返回")
            .unwrap();
        assert!(res.is_ok());
        server.await.unwrap();
        assert!(r.list_rules().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_replace_closes_and_awaits_in_flight_webhook() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let (addr, started, release, server) = start_blocking_webhook().await;
        let mut rule = webhook_rule(&format!("http://{addr}/hook"));
        rule.rule_tag = "rule1".into();
        let cfg = Config { rule: vec![rule], ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None).unwrap();
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(r.pick_route(&ctx).is_ok());
        started.notified().await;

        let mut new_rule = simple_tag_rule("direct", "other.example");
        new_rule.rule_tag = "rule2".into();
        let new_cfg = Config { rule: vec![new_rule], ..Config::default() };
        let done = Arc::new(AtomicBool::new(false));
        let reloader = {
            let r = Arc::clone(&r);
            let done = Arc::clone(&done);
            tokio::spawn(async move {
                let res = r.reload_rules(&new_cfg, false);
                done.store(true, Ordering::SeqCst);
                res
            })
        };
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !done.load(Ordering::SeqCst),
            "reload_rules(should_append=false) 未等待旧规则 webhook 收口"
        );
        release.notify_one();
        let res = tokio::time::timeout(Duration::from_secs(2), reloader)
            .await
            .expect("reload_rules 应等待旧 webhook 收口后返回")
            .unwrap();
        assert!(res.is_ok());
        server.await.unwrap();
        assert_eq!(r.list_rules(), vec![("direct".to_string(), "rule2".to_string())]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn router_close_awaits_in_flight_webhook() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let (addr, started, release, server) = start_blocking_webhook().await;
        let mut rule = webhook_rule(&format!("http://{addr}/hook"));
        rule.rule_tag = "rule1".into();
        let cfg = Config { rule: vec![rule], ..Config::default() };
        let r = Router::init(&cfg, Arc::new(SimpleSelector::default()), None, None).unwrap();
        let ctx = RoutingData::new().with_target_domain("example.com");
        assert!(r.pick_route(&ctx).is_ok());
        started.notified().await;

        let done = Arc::new(AtomicBool::new(false));
        let closer = {
            let r = Arc::clone(&r);
            let done = Arc::clone(&done);
            tokio::spawn(async move {
                r.close();
                done.store(true, Ordering::SeqCst);
            })
        };
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!done.load(Ordering::SeqCst), "Router::close 在在途 webhook 未完成前返回了");
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), closer)
            .await
            .expect("Router::close 应等待 webhook 收口后返回")
            .unwrap();
        server.await.unwrap();
        assert!(r.pick_route(&ctx).is_ok(), "Go Router.Close 不删除规则（仅关 webhook）");
    }

    // ── GH #348：RoundRobin 仅在配 fallbackTag 时做健康过滤 ──

    fn all_dead_obs() -> Arc<MemoryObservationProvider> {
        let obs = Arc::new(MemoryObservationProvider::new());
        obs.update(ObservationResult {
            status: vec![
                obs_with_alive("a", false, 100),
                obs_with_alive("b", false, 50),
                obs_with_alive("c", false, 200),
            ],
        });
        obs
    }

    /// GH #348 回归：RoundRobin + observer + 空 fallbackTag ⇒ dead 候选留在轮询
    /// 里（Go InjectContext 无 fallbackTag 不注入 Observatory）。旧实现会全过滤
    /// ⇒ EmptyBalancerResult（balancer 报错）。
    #[test]
    fn test_roundrobin_no_fallback_tag_keeps_dead_candidates() {
        let obs = all_dead_obs();
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("roundrobin", "bl", "")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let r = Router::init(&cfg, ohm, Some(Arc::clone(&obs) as Arc<_>), None).unwrap();
        let route = r
            .pick_route(&RoutingData::new().with_target_domain("x.test"))
            .expect("all-dead candidates must stay in rotation (Go parity)");
        assert!(["a", "b", "c"].contains(&route.outbound_tag.as_str()), "got {route:?}");
    }

    /// GH #348 回归：非空 fallbackTag ⇒ 观测 dead 候选被过滤（Go 有 fallback
    /// 才注入 Observatory）——全 dead 时降级 fallback。
    #[test]
    fn test_roundrobin_with_fallback_tag_filters_dead() {
        let obs = all_dead_obs();
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("roundrobin", "bl", "fb")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let r = Router::init(&cfg, ohm, Some(Arc::clone(&obs) as Arc<_>), None).unwrap();
        let route = r.pick_route(&RoutingData::new().with_target_domain("x.test")).unwrap();
        assert_eq!(route.outbound_tag, "fb", "all-dead with fallback → fallback tag");
    }

    // ── GH #113：set_observer 对已构建 LeastPing 生效 ──

    /// 替换观测器：init 建好 leastping（观测器 obs1）→ set_observer(obs2) →
    /// 已构建 balancer 下一拍即咨询新观测器，无须重建 Router（GH #113 主场景：
    /// setter 是功能性注入点，不是只写 Router 自身字段的摆设）。
    #[test]
    fn test_replace_observer_without_rebuilding_router() {
        let obs1 = Arc::new(MemoryObservationProvider::new());
        obs1.update(ObservationResult {
            status: vec![obs_with_alive("a", true, 100), obs_with_alive("b", true, 50)],
        });
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("leastping", "bl", "")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let r = Router::init(&cfg, ohm, Some(Arc::clone(&obs1) as Arc<_>), None).unwrap();
        let ctx = RoutingData::new().with_target_domain("x.test");
        assert_eq!(r.pick_route(&ctx).unwrap().outbound_tag, "b");

        let obs2 = Arc::new(MemoryObservationProvider::new());
        obs2.update(ObservationResult {
            status: vec![obs_with_alive("a", true, 10), obs_with_alive("b", true, 50)],
        });
        r.set_observer(obs2);
        assert_eq!(
            r.pick_route(&ctx).unwrap().outbound_tag,
            "a",
            "replaced observer consulted on next pick"
        );
    }

    /// post-construction 注入：Router 无观测器构建（roundrobin 起步）→
    /// set_observer(mock) → reload_rules 追加 leastping balancer（构建时槽已有
    /// mock，require_observer 通过）→ pick 咨询 mock（GH #113 验收项 1-4）。
    #[test]
    fn test_set_observer_feeds_already_usable_balancer() {
        let obs = Arc::new(MemoryObservationProvider::new());
        obs.update(ObservationResult {
            status: vec![obs_with_alive("a", true, 100), obs_with_alive("b", true, 50)],
        });
        let cfg = Config {
            balancing_rule: vec![balancing_rule_with("roundrobin", "seed", "")],
            rule: vec![],
            ..Config::default()
        };
        let ohm = Arc::new(SimpleSelector::from_tags(["a", "b", "c"]));
        let r = Router::init(&cfg, ohm, None, None).unwrap();
        r.set_observer(Arc::clone(&obs) as Arc<_>);
        // 追加 reload：leastping balancer 在观测器已注入后构建。
        let reload = Config {
            balancing_rule: vec![balancing_rule_with("leastping", "bl", "")],
            rule: vec![simple_balance_rule("bl")],
            ..Config::default()
        };
        r.reload_rules(&reload, true).unwrap();
        let route = r
            .pick_route(&RoutingData::new().with_target_domain("x.test"))
            .expect("leastping must consult the injected observer");
        assert_eq!(route.outbound_tag, "b", "least delay from injected observer");
    }

    // ── GH #112：reload 原子代（读者永不观察混合代）──

    /// 压力：写者 reload（每代新增 rule-i + balancer-i），读者反复读快照断言
    /// 「balancers 含 bl-i ⇒ rules 含 rule-i」。单锁代发布下恒成立；旧双锁实现
    /// （balancers 先写、rules 后写）该断言在窗口内可观测到假。
    #[test]
    fn test_reload_publishes_coherent_generation() {
        let r = Router::empty(Arc::new(SimpleSelector::default()), None);
        let writer_r = Arc::clone(&r);
        let writer = std::thread::spawn(move || {
            for g in 0..300u32 {
                let cfg = Config {
                    balancing_rule: vec![balancing_rule_with(
                        "roundrobin",
                        &format!("bl-{g}"),
                        "fb",
                    )],
                    rule: vec![RoutingRule {
                        target_tag: Some(
                            xray_proto::xray::app::router::routing_rule::TargetTag::BalancingTag(
                                format!("bl-{g}"),
                            ),
                        ),
                        rule_tag: format!("rule-{g}"),
                        domain: vec![xray_proto::xray::common::geodata::DomainRule {
                            value: Some(
                                xray_proto::xray::common::geodata::domain_rule::Value::Custom(
                                    xray_proto::xray::common::geodata::Domain {
                                        r#type:
                                            xray_proto::xray::common::geodata::domain::Type::Full
                                                as i32,
                                        value: format!("gen{g}.test"),
                                        attribute: vec![],
                                    },
                                ),
                            ),
                        }],
                        ip: vec![],
                        port_list: None,
                        source_ip: vec![],
                        source_port_list: None,
                        networks: vec![],
                        user_email: vec![],
                        inbound_tag: vec![],
                        protocol: vec![],
                        attributes: HashMap::new(),
                        local_ip: vec![],
                        local_port_list: None,
                        vless_route_list: None,
                        process: vec![],
                        webhook: None,
                        local_os: vec![],
                    }],
                    ..Config::default()
                };
                writer_r.reload_rules(&cfg, true).expect("append reload must succeed");
            }
        });
        let reader_r = Arc::clone(&r);
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let r = Arc::clone(&reader_r);
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        // 单次快照读：同一代里 rule-i 与 bl-i 必须同生共死
                        // （GH #112：读者永不观察「N 代 rules + N+1 代 balancers」）。
                        let (rule_tags, balancer_tags) = r.test_coherent_lists();
                        let rule_tags: std::collections::HashSet<_> = rule_tags.into_iter().collect();
                        let balancer_tags: std::collections::HashSet<_> =
                            balancer_tags.into_iter().collect();
                        for g in 0..300u32 {
                            if rule_tags.contains(&format!("rule-{g}")) {
                                assert!(
                                    balancer_tags.contains(&format!("bl-{g}")),
                                    "mixed generation observed: rule rule-{g} without balancer bl-{g}"
                                );
                            }
                        }
                    }
                })
            })
            .collect();
        writer.join().unwrap();
        for reader in readers {
            reader.join().unwrap();
        }
    }

    // ── GH #344：Balancer::pick_outbound 走默认 key 计数器 ──

    /// 无 key pick 必须与 with_key(1) 同结果（默认 key 从 1 起自增），且不得
    /// 退化为 with_key(0)（旧 bug：恒哈希 key=0 钉死单节点）。
    #[test]
    fn test_balancer_default_pick_uses_advancing_key() {
        use crate::strategy_leastload::{BaselineMode, LeastLoadStrategy};
        let obs = ObservationResult {
            status: vec![
                obs_with_alive("a", true, 50),
                obs_with_alive("b", true, 50),
                obs_with_alive("c", true, 50),
            ],
        };
        let cfg = xray_proto::xray::app::router::StrategyLeastLoadConfig::default();
        let obs_provider = Arc::new(MemoryObservationProvider::new());
        obs_provider.update(obs.clone());
        let mk = || {
            LeastLoadStrategy::with_mode(
                &cfg,
                vec!["a".into(), "b".into(), "c".into()],
                Arc::new(SimpleSelector::from_tags(["a", "b", "c"])),
                crate::balancing::observer_slot(Some(
                    Arc::clone(&obs_provider) as Arc<dyn ObservationProvider>
                )),
                BaselineMode::ConsistentHashing,
                0.3,
                None,
                64,
            )
            .unwrap()
        };
        // 参照系：显式 key 1 的落点。
        let expected_first = mk().pick_outbound_with_key(1).unwrap();
        // Balancer 包装：第一次无 key pick == with_key(1)（计数器 1 起步），
        // 第二次 == with_key(2)。
        let balancer = Balancer::new(
            vec!["a".into(), "b".into(), "c".into()],
            Arc::new(mk()),
            Arc::new(SimpleSelector::from_tags(["a", "b", "c"])),
            "",
        );
        let first = balancer.pick_outbound().unwrap();
        let second = balancer.pick_outbound().unwrap();
        assert_eq!(first, expected_first, "default pick must hash key 1, not key 0");
        // 计数器前进：第二拍结果 = 显式 key 2 的落点（同成员确定性）。
        let expected_second = mk().pick_outbound_with_key(2).unwrap();
        assert_eq!(second, expected_second, "default counter must advance per pick");
    }
}
