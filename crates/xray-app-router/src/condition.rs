//! 路由条件（Condition）与 9 种匹配器。
//!
//! 翻译自 `app/router/condition.go`。
//!
//! # 设计
//!
//! - `Condition` trait：对象安全，`apply(ctx) -> bool`
//! - `ConditionChan`：多个 Condition 的 AND（任一不匹配则全不匹配）
//! - 各 matcher 独立可测（不依赖 proto 也不依赖网络）
//!
//! # IO 边界
//!
//! - ProcessNameMatcher 的 `find_process`：跨平台进程反查（Linux /proc、Windows iphelper、 macOS
//!   Darwin、Android 宿主注入 provider；iOS/其余平台显式不支持）
//! - GeoSite 文件加载（domain rule 的 GeoSiteRule 变体）走 rule.rs 调用 geodata loader

use std::{
    borrow::Cow,
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
};

use regex::Regex;
use skeleton_infra::{
    objpool::ObjectPool,
    pool::{RejectedTask, ThreadPool, ThreadPoolTuning},
    pooled_thread_pool::PooledThreadPool,
};
use xray_common::net::{
    network::Network,
    port::{MemoryPortList, Port},
};
use xray_geodata::{
    matcher::{
        domain::{DOMAIN_REG, DomainMatcher as GeoDomainMatcher, DynamicDomainMatcher},
        ip::{IP_REG, IPMatcher as GeoIPMatcher},
    },
    pb::IpRule,
};

use crate::{context::RoutingContext, error::RouterError};

/// 路由条件 trait：对上下文返回是否匹配。
///
/// 对应 Go `router.Condition`。
pub trait Condition: Send + Sync {
    /// 返回是否匹配。
    fn apply(&self, ctx: &dyn RoutingContext) -> bool;

    /// 求值本条件是否要读 `ctx.get_target_ips()`。
    ///
    /// 只服务于 `IpOnDemand` 的惰性解析（Go `ResolvableContext` 在
    /// `GetTargetIPs` 里才 `LookupIP`）：本仓 matcher 同步、DNS 异步，无法在
    /// getter 内 await，故按规则粒度提前判定「这条规则会不会要 IP」。默认
    /// `false`（不读 IP 的条件）。
    fn needs_target_ips(&self) -> bool {
        false
    }
}

impl Condition for Box<dyn Condition> {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        (**self).apply(ctx)
    }

    fn needs_target_ips(&self) -> bool {
        (**self).needs_target_ips()
    }
}

/// 多个 Condition 的 AND。
///
/// 对应 Go `ConditionChan`。空 chan 视为永真（Go 行为一致）。
#[derive(Default)]
pub struct ConditionChan {
    conds: Vec<Box<dyn Condition>>,
}

impl ConditionChan {
    /// 创建空 chan。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 追加一个条件。
    pub fn add(&mut self, c: Box<dyn Condition>) {
        self.conds.push(c);
    }

    /// 是否为空（无任何条件）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.conds.is_empty()
    }

    /// 内部条件数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.conds.len()
    }
}

impl Condition for ConditionChan {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        self.conds.iter().all(|c| c.apply(ctx))
    }

    fn needs_target_ips(&self) -> bool {
        self.conds.iter().any(|c| c.needs_target_ips())
    }
}

impl Condition for &ConditionChan {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        (*self).apply(ctx)
    }

    fn needs_target_ips(&self) -> bool {
        (*self).needs_target_ips()
    }
}

// ── DomainMatcher ────────────────────────────────────────────

/// 域名匹配器。
///
/// 对应 Go `DomainMatcher`：包装 xray-geodata 的 `DomainMatcher` trait，
/// `apply` 返回 `matcher.match_any(ctx.get_target_domain())`。
///
/// matcher 本体来自 [`DOMAIN_REG`]（Go `DomainReg.BuildDomainMatcher`）：`geosite:`
/// 的资产读取与展开只在注册表一处发生，热更由 `DomainRegistry::reload` 换快照。
pub struct DomainMatcherCondition {
    matcher: Arc<DynamicDomainMatcher>,
}

impl DomainMatcherCondition {
    /// 串行构建：pb 规则原样交给注册表并登记（Go `condition.go:51-56`）。
    ///
    /// `datadir`：消费方自持 loader 的资产目录（测试注入 / 自定义目录）；
    /// `None` 用注册表默认目录（`get_asset_dir()`）。资产或代号缺失 ⇒ `Err`
    /// （配置期拒启，禁静默空集）。
    pub fn new(
        rules: &[xray_proto::xray::common::geodata::DomainRule],
        datadir: Option<&Path>,
    ) -> Result<Self, RouterError> {
        Ok(Self { matcher: build_in_registry(rules, datadir)? })
    }

    /// 互喂版构建（xray-frame 任务书 P3-5）：注册表构建在 [`RouterBuildPool`]
    /// worker 内执行（geosite 展开 + 编译是 CPU 密集面），调用线程只等结果。
    /// 与 [`Self::new`] 调同一构建路径，同输入匹配行为逐位等价。
    ///
    /// 提交侧拒绝（队列满/shutdown）时任务原样退还，本线程内联补位
    /// （CallerRuns 等价，不 panic）。worker 内 panic 的任务不回传结果 →
    /// `recv` 报错上抛 = fail-visible（同 P1-2 geodata loader 收集面语义）。
    pub fn new_pooled(
        pool: &RouterBuildPool,
        rules: Vec<xray_proto::xray::common::geodata::DomainRule>,
        datadir: Option<PathBuf>,
    ) -> Result<Self, RouterError> {
        let shared = Arc::new((rules, datadir));
        let (tx, rx) = mpsc::channel();
        let submitted = pool.submit({
            let shared = Arc::clone(&shared);
            let tx = tx.clone();
            move |_buf: &mut Vec<u8>| {
                let _ = tx.send(build_in_registry(&shared.0, shared.1.as_deref()));
            }
        });
        drop(tx);
        let matcher = match submitted {
            Ok(()) => rx.recv().map_err(|_| {
                RouterError::GeodataBuild("matcher build task lost: pool worker died".into())
            })??,
            Err(_) => build_in_registry(&shared.0, shared.1.as_deref())?,
        };
        Ok(Self { matcher })
    }
}

/// 经全局域名注册表构建并登记（Go `DomainReg.BuildDomainMatcher`）。
fn build_in_registry(
    rules: &[xray_proto::xray::common::geodata::DomainRule],
    datadir: Option<&Path>,
) -> Result<Arc<DynamicDomainMatcher>, RouterError> {
    let converted: Vec<xray_geodata::pb::DomainRule> =
        rules.iter().filter_map(to_geodata_domain_rule).collect();
    let built = match datadir {
        Some(dir) => DOMAIN_REG.build_domain_matcher_in(&converted, dir),
        None => DOMAIN_REG.build_domain_matcher(&converted),
    };
    built.map_err(|e| RouterError::GeodataBuild(e.to_string()))
}

/// proto `DomainRule`（`xray.common.geodata`）→ `xray_geodata::pb::DomainRule`。
///
/// 两个 crate 各自构建 proto，生成同名不同类型，故只做变体复制（与
/// `rule.rs` 里 proto `IpRule` 的转换同理由）。资产解析不在这里做：`geosite:`
/// 保持 tag 形态交给注册表，热更才能就地重建。
fn to_geodata_domain_rule(
    rule: &xray_proto::xray::common::geodata::DomainRule,
) -> Option<xray_geodata::pb::DomainRule> {
    use xray_proto::xray::common::geodata::domain_rule::Value as Proto;
    Some(xray_geodata::pb::DomainRule {
        value: Some(match rule.value.as_ref()? {
            // attribute 不参与匹配（属性过滤走 `GeoSiteRule.attrs`），不搬运。
            Proto::Custom(d) => {
                xray_geodata::pb::domain_rule::Value::Custom(xray_geodata::pb::Domain {
                    r#type: d.r#type,
                    value: d.value.clone(),
                    attribute: Vec::new(),
                })
            },
            Proto::Geosite(g) => {
                xray_geodata::pb::domain_rule::Value::Geosite(xray_geodata::pb::GeoSiteRule {
                    file: g.file.clone(),
                    code: g.code.clone(),
                    attrs: g.attrs.clone(),
                })
            },
        }),
    })
}

impl Condition for DomainMatcherCondition {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        let d = ctx.get_target_domain();
        if d.is_empty() {
            return false;
        }
        // hloi：Go `domainMatcher` 内部对输入统一 ToLower（router.go:165）。
        // Rust geodata MphDomainMatcher 假设输入已规范化；混合大小写域名会漏匹配。
        // 性能（GH #12）：`str::to_lowercase` 恒返回 owned String，每条规则评估
        // 一次堆分配；线上域名绝对多数为纯小写 ASCII——此时借用直传（语义等价，
        // ToLower 对纯小写 ASCII 是恒等），含大写/非 ASCII 才走归一化分配路径，
        // Unicode 折叠语义不变。
        if d.is_ascii() && !d.bytes().any(|b| b.is_ascii_uppercase()) {
            self.matcher.match_any(d)
        } else {
            let lower = d.to_lowercase();
            self.matcher.match_any(&lower)
        }
    }
}

// ── IPMatcher + MatcherAsType ──────────────────────────────

/// IP 匹配的上下文维度（对应 Go `MatcherAsType`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpMatchAsType {
    /// `ctx.get_target_ips()`
    Target,
    /// `ctx.get_source_ips()`
    Source,
    /// `ctx.get_local_ips()`
    Local,
    /// `ctx.get_vless_route()` — VLESS 路由用的端口不是 IP，仅保留枚举位
    VlessRoute,
}

/// IP 匹配器。
///
/// 对应 Go `IPMatcher`：包装 xray-geodata 的 `IPMatcher`，
/// `apply` 返回任一对应类型 IP 命中任一 CIDR。
pub struct IPMatcherCondition {
    matcher: Arc<dyn GeoIPMatcher>,
    as_type: IpMatchAsType,
}

impl IPMatcherCondition {
    /// 从 proto `IpRule` 列表构造。
    ///
    /// 对应 Go `IPMatcher`（`app/router/condition.go:86-90`）：规则经全局
    /// `IP_REG` 登记后构造——`geoip:`/`ext:`/`ext-ip:` 在**构造期**从资产解析，
    /// 读资产失败即 `Err`（Go `BuildIPMatcher` 返 err ⇒ 规则构建失败拒启，
    /// 不退化成空集/全放行）。登记形态让 `IP_REG.reload()` 能就地换结果。
    ///
    /// `datadir` 与 domain 侧同口径：调用方注入的资产目录（`GeoDataLoader::datadir`）
    /// 优先于全局 `get_asset_dir()`（bd fgh81，GH #196）。
    pub fn new(
        rules: Vec<IpRule>,
        as_type: IpMatchAsType,
        datadir: Option<&Path>,
    ) -> Result<Self, RouterError> {
        let built = match datadir {
            Some(dir) => IP_REG.build_ip_matcher_in(&rules, dir),
            None => IP_REG.build_ip_matcher(&rules),
        };
        let matcher =
            built.map_err(|e| RouterError::GeodataBuild(format!("build ip matcher: {e}")))?;
        Ok(Self { matcher, as_type })
    }

    fn ips_for<'a>(&self, ctx: &'a dyn RoutingContext) -> &'a [IpAddr] {
        match self.as_type {
            IpMatchAsType::Target => ctx.get_target_ips(),
            IpMatchAsType::Source => ctx.get_source_ips(),
            IpMatchAsType::Local => ctx.get_local_ips(),
            IpMatchAsType::VlessRoute => &[], // VLESS 路由不使用 IP
        }
    }
}

impl Condition for IPMatcherCondition {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        let ips = self.ips_for(ctx);
        ips.iter().any(|ip| self.matcher.match_ip(*ip))
    }

    fn needs_target_ips(&self) -> bool {
        self.as_type == IpMatchAsType::Target
    }
}

// ── PortMatcher ──────────────────────────────────────────────

/// 端口匹配的上下文维度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortMatchAsType {
    /// `ctx.get_target_port()`
    Target,
    /// `ctx.get_source_port()`
    Source,
    /// `ctx.get_local_port()`
    Local,
    /// `ctx.get_vless_route()`
    VlessRoute,
}

/// 端口匹配器。
///
/// 对应 Go `PortMatcher`：包装 `MemoryPortList`，
/// `apply` 返回对应类型的端口在列表中。
pub struct PortMatcherCondition {
    list: MemoryPortList,
    as_type: PortMatchAsType,
}

impl PortMatcherCondition {
    /// 从端口列表构造。
    #[must_use]
    pub fn new(list: MemoryPortList, as_type: PortMatchAsType) -> Self {
        Self { list, as_type }
    }

    fn port_for(&self, ctx: &dyn RoutingContext) -> Port {
        match self.as_type {
            PortMatchAsType::Target => ctx.get_target_port(),
            PortMatchAsType::Source => ctx.get_source_port(),
            PortMatchAsType::Local => ctx.get_local_port(),
            PortMatchAsType::VlessRoute => ctx.get_vless_route(),
        }
    }
}

impl Condition for PortMatcherCondition {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        self.list.contains(self.port_for(ctx))
    }
}

// ── NetworkMatcher ────────────────────────────────────────────

/// 网络类型匹配器。
///
/// 对应 Go `NetworkMatcher`：以 `[8]bool` 位集合表示允许的网络。
/// Network 枚举值（0..=2）作为索引。
pub struct NetworkMatcherCondition {
    /// 位集合（索引为 Network 的 discriminant）。
    allowed: [bool; 8],
}

impl NetworkMatcherCondition {
    /// 从允许的网络列表构造。
    #[must_use]
    pub fn new(networks: &[Network]) -> Self {
        let mut allowed = [false; 8];
        for n in networks {
            let idx = match n {
                Network::TCP => 0,
                Network::UDP => 1,
                Network::Unix => 2,
            };
            allowed[idx] = true;
        }
        Self { allowed }
    }
}

impl Condition for NetworkMatcherCondition {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        let idx = match ctx.get_network() {
            Network::TCP => 0,
            Network::UDP => 1,
            Network::Unix => 2,
        };
        self.allowed[idx]
    }
}

// ── UserMatcher ──────────────────────────────────────────────

/// 用户匹配器（邮箱/标识，严格等值）。
///
/// 对应 Go `UserMatcher`：ctx user 与任一 pattern 全等匹配即命中。
/// pattern 以 `regexp:` 开头时按正则匹配；否则字面 **严格等值**（Go `u == user`），
/// 不做子串/前缀/包含——子串匹配历史上易误命中，官方亦不推荐。
pub struct UserMatcherCondition {
    patterns: Vec<UserPattern>,
}

#[derive(Debug)]
enum UserPattern {
    /// 字面严格等值（`u == s`，对应 Go `u == user`）。
    Literal(String),
    /// 正则匹配（去掉 `regexp:` 前缀后编译）。
    Regex(Regex),
}

impl UserMatcherCondition {
    /// 从 proto `user_email` 列表构造。
    ///
    /// 对齐 Go `NewUserMatcher`（condition.go:162-181）：空项跳过；`regexp:` 前缀
    /// 仅在整串长度 > 7（前缀外至少 1 字符）时生效，编译失败的项**忽略**并保留
    /// 其余项（Go "Items of users slice with an invalid regexp syntax are
    /// ignored"）；`regexp:` 恰好无正文时按字面量处理。
    #[must_use]
    pub fn new(patterns: Vec<String>) -> Self {
        let mut parsed = Vec::with_capacity(patterns.len());
        for p in patterns {
            if p.is_empty() {
                continue;
            }
            if p.len() > 7 {
                if let Some(rest) = p.strip_prefix("regexp:") {
                    // 坏正则项忽略（fail-open per item），不阻断启动。
                    if let Ok(re) = Regex::new(rest) {
                        parsed.push(UserPattern::Regex(re));
                    }
                    continue;
                }
            }
            parsed.push(UserPattern::Literal(p));
        }
        Self { patterns: parsed }
    }
}

impl Condition for UserMatcherCondition {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        let u = ctx.get_user();
        if u.is_empty() {
            return false;
        }
        self.patterns.iter().any(|p| match p {
            UserPattern::Literal(s) => u == s,
            UserPattern::Regex(r) => r.is_match(u),
        })
    }
}

// ── LocalOSMatcher ───────────────────────────────────────────

/// 本机平台名 → Go `runtime.GOOS` 名。
///
/// Go `NewLocalOSMatcher` 比的是 GOOS，而 Rust `std::env::consts::OS` 并不处处与之一致：
/// macOS 在 Rust 是 `macos`、在 Go 是 `darwin`（`local_os:["darwin"]` 曾因此永不命中）。
/// windows/linux/freebsd/android/ios 等名字两边相同，原样返回。
pub(crate) fn go_os_name(os: &str) -> &str {
    match os {
        "macos" => "darwin",
        other => other,
    }
}

/// 本机 OS 匹配器（Go a12801c1 `LocalOSMatcher`，condition.go:397-415）。
///
/// 运行期间 OS 不变，构造时即解析结果（`matched` 缓存），`apply` 恒返缓存值。
/// 候选名与 Go `runtime.GOOS`（由 [`std::env::consts::OS`] 经 `go_os_name` 映射）
/// 大小写不敏感比较：Windows=`windows` / Linux=`linux` / macOS=`darwin`。
pub struct LocalOsMatcherCondition {
    matched: bool,
}

impl LocalOsMatcherCondition {
    /// 从 proto `local_os` 列表构造。对齐 Go `NewLocalOSMatcher`：
    /// `slices.ContainsFunc(names, EqualFold(runtime.GOOS))`。
    #[must_use]
    pub fn new(names: &[String]) -> Self {
        let goos = go_os_name(std::env::consts::OS);
        Self { matched: names.iter().any(|n| n.eq_ignore_ascii_case(goos)) }
    }
}

impl Condition for LocalOsMatcherCondition {
    fn apply(&self, _ctx: &dyn RoutingContext) -> bool {
        self.matched
    }
}

// ── InboundTagMatcher ────────────────────────────────────────

/// 入站 tag 匹配器（任一相等）。
pub struct InboundTagMatcherCondition {
    tags: Vec<String>,
}

impl InboundTagMatcherCondition {
    /// 从 proto `inbound_tag` 列表构造。
    ///
    /// Go `NewInboundTagMatcher`（condition.go:212-220）构造期**剔除空串**——
    /// 否则 gRPC `AddRule` 推 `[""]` 会绕过 JSON 侧校验，得到一条恒真规则。
    #[must_use]
    pub fn new(tags: Vec<String>) -> Self {
        Self { tags: tags.into_iter().filter(|t| !t.is_empty()).collect() }
    }
}

impl Condition for InboundTagMatcherCondition {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        let tag = ctx.get_inbound_tag();
        // Go condition.go:226-228：ctx 无 inbound tag ⇒ 不命中（空 == 空不算命中）。
        if tag.is_empty() {
            return false;
        }
        self.tags.iter().any(|t| t == tag)
    }
}

// ── ProtocolMatcher ─────────────────────────────────────────

/// 协议匹配器（前缀任一命中）。
///
/// 对应 Go `ProtocolMatcher`：`protocols` 中任一为 ctx protocol 的前缀。
pub struct ProtocolMatcherCondition {
    prefixes: Vec<String>,
}

impl ProtocolMatcherCondition {
    /// 构造。Go `NewProtocolMatcher`（condition.go:237-245）构造期**剔除空串**——
    /// 空串前缀 `starts_with("")` 恒真，会让一条空条件规则命中全部流量。
    #[must_use]
    pub fn new(prefixes: Vec<String>) -> Self {
        Self { prefixes: prefixes.into_iter().filter(|p| !p.is_empty()).collect() }
    }
}

impl Condition for ProtocolMatcherCondition {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        let p = ctx.get_protocol();
        // Go condition.go:249-251：ctx 无 protocol ⇒ 不命中。
        if p.is_empty() {
            return false;
        }
        self.prefixes.iter().any(|x| p.starts_with(x.as_str()))
    }
}

// ── AttributeMatcher ────────────────────────────────────────

/// 属性匹配器（大小写不敏感）。
///
/// 对应 Go `AttributeMatcher`：每个 key 对应一个正则；
/// key 两侧（配置与 ctx attribute）`strings.ToLower` 折叠以匹配 HTTP header
/// 大小写不敏感惯例；value 用原值跑正则。
pub struct AttributeMatcherCondition {
    /// 已折叠到小写的 (lowercase key → compiled regex) 映射。
    patterns: HashMap<String, Regex>,
}

impl AttributeMatcherCondition {
    /// 从 proto `attributes` map 构造。所有 value 作为正则；key 预先 ToLower 折叠。
    pub fn new(attrs: HashMap<String, String>) -> Result<Self, regex::Error> {
        let mut patterns = HashMap::with_capacity(attrs.len());
        for (k, v) in attrs {
            patterns.insert(k.to_lowercase(), Regex::new(&v)?);
        }
        Ok(Self { patterns })
    }

    /// 对 (key → value) 视图逐 pattern 直查（key 均已折叠到小写）。
    fn match_all<V: AsRef<str>>(&self, attrs: &HashMap<String, V>) -> bool {
        for (k, re) in &self.patterns {
            match attrs.get(k) {
                Some(v) => {
                    if !re.is_match(v.as_ref()) {
                        return false;
                    }
                },
                None => return false,
            }
        }
        true
    }
}

impl Condition for AttributeMatcherCondition {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        let attrs = ctx.get_attributes();
        // 性能（GH #12）：原先 pattern×key 嵌套扫描对每个组合各 to_lowercase 一次。
        // 现在：ctx key 全为小写 ASCII（HTTP header 常态）时零分配直查；
        // 否则走 Go AttributeMatcher.Match（condition.go）同形的临时折叠 map
        // ——每个 key 只折叠一次，再逐 pattern 直查。
        let needs_fold =
            attrs.keys().any(|k| !k.is_ascii() || k.bytes().any(|b| b.is_ascii_uppercase()));
        if needs_fold {
            let folded: HashMap<String, &String> =
                attrs.iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
            self.match_all(&folded)
        } else {
            self.match_all(attrs)
        }
    }
}

// ── ProcessNameMatcher ────────────────────────────────────────

/// 进程名匹配器（接入 sysinfo 查询进程）。
///
/// 对应 Go `ProcessNameMatcher`：4 类配置项分别匹配：
/// - `process_names`：进程名字面集合
/// - `abs_paths`：进程 exe 绝对路径集合
/// - `folders`：进程 exe 所在目录前缀
/// - `match_xray_self`：是否匹配当前进程自身
pub struct ProcessNameMatcherCondition {
    process_names: Vec<String>,
    abs_paths: Vec<String>,
    folders: Vec<String>,
    match_xray_self: bool,
}

/// 进程查询结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// 进程名。
    pub name: String,
    /// exe 绝对路径（可能为空）。
    pub exe_path: String,
    /// 进程 PID。
    pub pid: u32,
}

// ── Android 进程反查 provider（Go `common/net/find_process_android.go`）───────

/// 进程反查查询参数（平台中立，对应 Go
/// `FindProcess(network, srcIP, srcPort, dstIP, destPort)`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessQuery {
    /// 协议（TCP/UDP）。
    pub network: Network,
    /// 源 IP（xray 看到的连接对端本地地址；经 GH #350 v4-mapped 归一）。
    pub source_ip: IpAddr,
    /// 源端口。
    pub source_port: u16,
    /// 目标端点（原始目标 IP + 端口；`None` = Go 空 `dstIP`/`dstPort`）。
    pub dest: Option<(IpAddr, u16)>,
}

/// Android 进程查找 provider 失败原因。
///
/// `Err` 与 `Ok(None)` 语义不同：`Ok(None)` = 查表无匹配（普通 no-match），
/// `Err` = 查找失败（权限不足等），调用方诊断留痕后按不命中 fail-closed。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessFinderError {
    /// 宿主拒绝访问平台信息（Android 权限不足等）。
    PermissionDenied(String),
    /// 其它查找失败。
    Other(String),
}

impl std::fmt::Display for ProcessFinderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ProcessFinderError {}

/// 平台中立进程查找 provider（Android 宿主注入；对齐 Go
/// `RegisterAndroidProcessFinder`）。
///
/// 契约：
/// - 线程安全：`Send + Sync`；可被并发调用，查找在注册表锁外执行。
/// - 生命周期：以 `Arc` 存入全局注册表，直到被替换或 [`clear_android_process_finder`]
///   摘除；在途调用持有自身 `Arc` 直到返回。
/// - 失败语义：`Ok(Some)` = 命中、`Ok(None)` = 无匹配、`Err` = 查找失败（权限 不足等）。`Err`
///   与无匹配在内部分开诊断，路由一律按不命中 fail-closed。
/// - 取消/阻塞：同步调用、无取消令牌（Go 同）；provider 必须自行限制阻塞时长， Router 路由 apply
///   无超时。
pub trait ProcessFinder: Send + Sync {
    /// 按连接端点反查进程。
    fn find_process(&self, query: &ProcessQuery)
    -> Result<Option<ProcessInfo>, ProcessFinderError>;
}

impl<F> ProcessFinder for F
where
    F: Fn(&ProcessQuery) -> Result<Option<ProcessInfo>, ProcessFinderError> + Send + Sync,
{
    fn find_process(
        &self,
        query: &ProcessQuery,
    ) -> Result<Option<ProcessInfo>, ProcessFinderError> {
        self(query)
    }
}

/// Android 进程查找全局注册表（Go `androidProcessFinder`）。
static ANDROID_PROCESS_FINDER: std::sync::LazyLock<
    parking_lot::RwLock<Option<Arc<dyn ProcessFinder>>>,
> = std::sync::LazyLock::new(|| parking_lot::RwLock::new(None));

/// 注册 Android 进程查找 provider（宿主 bootstrap 期调用；对齐 Go
/// `RegisterAndroidProcessFinder`）。
///
/// 重复注册 = **替换**旧 provider（last-writer-wins，与 Go 直接赋值一致）。
/// 非 Android 平台可编译但不参与 `find_process` 分发（Linux/Windows/macOS
/// 原生实现行为不变）。
pub fn register_android_process_finder(finder: Arc<dyn ProcessFinder>) {
    *ANDROID_PROCESS_FINDER.write() = Some(finder);
}

/// 摘除已注册的 Android provider（宿主停机 / 测试隔离用；Go 无对应 API）。
pub fn clear_android_process_finder() {
    *ANDROID_PROCESS_FINDER.write() = None;
}

/// 经 Android provider 查进程（[`find_process`] 的 android 分支入口；host
/// fixture 测试直接调用）。
///
/// provider 查找在注册表锁外执行。未安装 provider / provider 返回 `Err` 时给出
/// 明确诊断并返回 `None`（路由 fail-closed）；`Ok(None)` 为普通无匹配。
#[cfg_attr(
    not(any(target_os = "android", test)),
    allow(
        dead_code,
        reason = "android 分发与 host fixture 共用入口；非 android 生产构建不经此函数"
    )
)]
fn find_process_with_provider(query: &ProcessQuery) -> Option<ProcessInfo> {
    let finder = ANDROID_PROCESS_FINDER.read().clone();
    let Some(finder) = finder else {
        tracing::error!(
            target: "xray_router",
            "android process finder is not installed; process rules cannot match \
             (register via register_android_process_finder)"
        );
        return None;
    };
    match finder.find_process(query) {
        Ok(Some(info)) => Some(info),
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(
                target: "xray_router",
                error = %err,
                "android process finder failed; process rule treated as non-match"
            );
            None
        },
    }
}

/// 根据网络类型、源地址与目标端点查找对应进程。
///
/// 对应 Go `net.FindProcess(network, srcIP, srcPort, dstIP, dstPort)`。
/// 通过 OS-specific 连接表/系统接口反查 PID：
/// - Linux：`/proc/net/{tcp,tcp6}`（TCP）或 `/proc/net/{udp,udp6}`（UDP）取 socket inode， 再扫描
///   `/proc/*/fd/*` 匹配 inode → PID
/// - Windows：`GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`（TCP）/
///   `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)`（UDP）直接取 owning PID
/// - macOS：`sysctl(kern.proc.all)` 枚举进程 + `proc_pidfdinfo(SOCKETINFO)` 按 socket
///   端点匹配强度排位、歧义最强者拒答（GH #301，Go `find_process_darwin.go`）； `dest`
///   参与远端排序匹配
/// - Android：委托宿主注入的 [`ProcessFinder`]（[`register_android_process_finder`]， Go
///   `find_process_android.go`）；未安装/失败给显式诊断并返回 `None`（fail-closed）， 不依赖 Linux
///   `/proc`
/// - iOS：显式不支持（Go `find_process_ios.go`）
/// - 其他平台（FreeBSD 等）：返回 `None`（进程匹配不生效，不影响路由）
///
/// `dest` = 目标端点（Go `destIP/destPort`）：darwin 消费远端排序、Android 原样
/// 透传 provider；Linux/Windows 忽略（Go 两实现只按源匹配）。
///
/// 匹配语义：`(source_ip, source_port)` 对应连接表中的 **local** endpoint
/// （发起方 socket 的本地端，即 xray 看到的对端地址）。任一步失败返回 `None`
/// （权限不足/不可达），仅令进程匹配不生效，不阻断路由决策。
///
/// **前置门（TCP/UDP 同）**：源地址必须是本机地址（Go `net.IsLocal`），否则 `None`
/// 不查表——远端目标按端口查表会命中本机恰好同端口的 socket（假命中）。
///
/// **UDP 能力 = Linux + Windows + macOS**（Go 同）：Linux/Windows 表中无对应行
/// ⇒ `None`，不静默退化成 TCP 表查询——否则 UDP 命中的是同端口的 TCP socket，
/// 语义错误。其余平台（Go `find_process_others.go` 口径）两协议均 `None`。
///
/// `pub(crate)`：脚本面（`script.rs`）的 Lua `FindProcess` 桥与进程规则条件共用
/// 同一平台实现（Go `net.FindProcess` 单口）。
pub(crate) fn find_process(
    network: Network,
    source_ip: std::net::IpAddr,
    source_port: u16,
    dest: Option<(std::net::IpAddr, u16)>,
) -> Option<ProcessInfo> {
    // GH #350：IPv4-mapped IPv6 源（`::ffff:192.0.2.10`）先归一化为 IPv4 再做
    // 本机地址校验与表族选择（Go Linux `net.IP.To4()` / Windows
    // `netip.Addr.Unmap()`）——否则该形态源会走 tcp6/udp6 表或 AF_INET6，
    // 同一 socket 在 Go 经 v4 表可解、Rust 静默失配。原生 v4/v6 原样透传。
    let source_ip = unmap_ipv4_mapped(source_ip);
    #[cfg(target_os = "linux")]
    {
        let _ = dest;
        proc_linux::find_process(network, source_ip, source_port)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = dest;
        proc_windows::find_process(network, source_ip, source_port)
    }
    // macOS：Darwin socket/process finder（GH #301，Go find_process_darwin.go）。
    #[cfg(target_os = "macos")]
    {
        proc_darwin::find_process(network, source_ip, source_port, dest)
    }
    // Android：宿主注入 provider（Go find_process_android.go）；未安装给显式诊断并
    // fail-closed，不依赖 Linux /proc 假设。
    #[cfg(target_os = "android")]
    {
        find_process_with_provider(&ProcessQuery { network, source_ip, source_port, dest })
    }
    // iOS：显式不支持（Go find_process_ios.go）。
    #[cfg(target_os = "ios")]
    {
        let _ = (network, source_ip, source_port, dest);
        tracing::error!(target: "xray_router", "process lookup is not supported on ios");
        None
    }
    // 其余平台（FreeBSD 等）：对齐 Go find_process_others.go——明确不支持进程反查。
    #[cfg(not(any(
        target_os = "linux",
        target_os = "windows",
        target_os = "macos",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        let _ = (network, source_ip, source_port, dest);
        None
    }
}

/// GH #350：IPv4-mapped IPv6（`::ffff:a.b.c.d`）→ IPv4；其余原样返回。
///
/// 对齐 Go 语义：Linux `net.IP.To4()`（v4-mapped/兼容地址都折 v4）与 Windows
/// `netip.Addr.Unmap()`（仅 `::ffff:0:0/96` 段折 v4）。这里取 `to_ipv4_mapped()`
/// = Unmap 口径（严格 v4-mapped 段；v4 兼容段 `::a.b.c.d` 不是现代内核的
/// `bind` 形态，不参与折算）。
fn unmap_ipv4_mapped(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

// ── GH #301：Darwin 进程反查（Go `common/net/find_process_darwin.go`）─────────

/// Darwin socket fdinfo 匹配的**纯判定层**（cfg 含 `test` ⇒ 跨平台编译，匹配/排位
/// 逻辑在任意平台单测，Go find_process_darwin_test.go 的 fixture 同形）。平台系统
/// 调用面（sysctl / proc_pidinfo 族）在 [`proc_darwin`]（macOS-only）。
#[cfg(any(target_os = "macos", test))]
mod darwin_parse {
    use std::net::IpAddr;

    use xray_common::net::network::Network;

    // 协议族 / socket 类型常量（Go 引 unix 包，数值 darwin 稳定）。
    pub(super) const AF_INET: u32 = 2;
    pub(super) const AF_INET6: u32 = 30;
    pub(super) const IPPROTO_TCP: u32 = 6;
    pub(super) const IPPROTO_UDP: u32 = 17;
    /// `ini_vflag` 位：端点为 IPv4（Go `darwinInSockInfoIPv4`）。
    pub(super) const VFLAG_IPV4: u8 = 0x1;
    /// `ini_vflag` 位：端点为 IPv6（Go `darwinInSockInfoIPv6`）。
    pub(super) const VFLAG_IPV6: u8 = 0x2;
    /// socket_info `kind`：IN（UDP 判据，Go `darwinSockInfoIN`）。
    pub(super) const KIND_IN: u32 = 1;
    /// socket_info `kind`：TCP（Go `darwinSockInfoTCP`）。
    pub(super) const KIND_TCP: u32 = 2;

    // `socket_fdinfo` 内字段偏移（Go darwinSocketInfo*Off 常量族；`psi` 起始 24）。
    pub(super) const PROTO_OFF: usize = 24 + 156;
    pub(super) const FAMILY_OFF: usize = 24 + 160;
    pub(super) const KIND_OFF: usize = 24 + 232;
    pub(super) const FPORT_OFF: usize = 24 + 240;
    pub(super) const LPORT_OFF: usize = 24 + 240 + 4;
    pub(super) const VFLAG_OFF: usize = 24 + 240 + 24;
    pub(super) const FADDR_OFF: usize = 24 + 240 + 32;
    pub(super) const LADDR_OFF: usize = 24 + 240 + 48;
    /// `proc_pidfdinfo(SOCKETINFO)` 参与判定的最小字节数
    /// （Go `n < darwinSocketInfoInSockOff + darwinInSockInfoSize`）。
    pub(super) const MIN_SOCKET_INFO: usize = 24 + 240 + 80;

    /// 匹配强度（Go `darwinSocketMatchLevel`）：序即强度，`Exact` 一票定音。
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub(super) enum MatchLevel {
        NoMatch,
        Port,
        Remote,
        Local,
        Exact,
    }

    /// 排位候选（Go FindProcess 主循环的 bestPID/bestLevel/ambiguousBest 三元组）。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Candidate {
        pub(super) pid: i32,
        pub(super) level: MatchLevel,
        pub(super) ambiguous: bool,
    }

    /// `proc_pidfdinfo(SOCKETINFO)` 参与判定的解码字段（native u32 直读，Go 同）。
    #[derive(Debug, Clone, Copy)]
    pub(super) struct SocketInfo {
        pub(super) proto: u32,
        pub(super) family: u32,
        pub(super) kind: u32,
        pub(super) vflag: u8,
        /// 本端地址 raw（16 字节；v4 存末 4 字节，Go `darwinAddrMatches`）。
        pub(super) laddr: [u8; 16],
        /// 远端地址 raw（16 字节）。
        pub(super) faddr: [u8; 16],
        /// 本端端口 raw（低 16 位参与比对，Go `darwinPortMatches`）。
        pub(super) lport: u32,
        /// 远端端口 raw。
        pub(super) fport: u32,
    }

    /// 从 fdinfo 缓冲解码（Go `darwinSocketInfoMatchLevel` 开头的字段读取）。
    /// 缓冲不足 [`MIN_SOCKET_INFO`] ⇒ `None`（调用方跳过该 fd，Go 同）。
    pub(super) fn decode_socket_info(info: &[u8]) -> Option<SocketInfo> {
        if info.len() < MIN_SOCKET_INFO {
            return None;
        }
        let read_u32 =
            |off: usize| u32::from_ne_bytes(info[off..off + 4].try_into().expect("长度已检查"));
        let mut laddr = [0u8; 16];
        laddr.copy_from_slice(&info[LADDR_OFF..LADDR_OFF + 16]);
        let mut faddr = [0u8; 16];
        faddr.copy_from_slice(&info[FADDR_OFF..FADDR_OFF + 16]);
        Some(SocketInfo {
            proto: read_u32(PROTO_OFF),
            family: read_u32(FAMILY_OFF),
            kind: read_u32(KIND_OFF),
            vflag: info[VFLAG_OFF],
            lport: read_u32(LPORT_OFF),
            fport: read_u32(FPORT_OFF),
            laddr,
            faddr,
        })
    }

    /// 端口 raw 与目标端口比对：raw 或字节反序任一相等（Go `darwinPortMatches`
    /// ——内核按网络序存端口，Go 同时容两种形态）。
    pub(super) fn port_matches(value: u32, port: u16) -> bool {
        let raw = value as u16;
        raw == port || raw.swap_bytes() == port
    }

    /// 地址 raw 与目标地址比对：v4 比末 4 字节，v6 比全 16 字节（Go 同名函数）。
    pub(super) fn addr_matches(raw: &[u8; 16], addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(v4) => raw[12..] == v4.octets()[..],
            IpAddr::V6(v6) => raw[..] == v6.octets()[..],
        }
    }

    /// 地址 raw 与目标相等**或** raw 为全零通配（Go `darwinAddrMatchesOrUnspecified`
    /// ——绑 `0.0.0.0`/`::` 的 socket 按本端通配命中）。
    pub(super) fn addr_matches_or_unspecified(raw: &[u8; 16], addr: IpAddr) -> bool {
        if addr_matches(raw, addr) {
            return true;
        }
        let tail: &[u8] = match addr {
            IpAddr::V4(_) => &raw[12..16],
            IpAddr::V6(_) => &raw[..],
        };
        tail.iter().all(|&b| b == 0)
    }

    /// 远端是否零端点（Go `darwinEndpointIsZero`：UDP 未连接 socket 的远端形态）。
    pub(super) fn endpoint_is_zero(fport: u32, faddr: &[u8; 16]) -> bool {
        fport == 0 && faddr.iter().all(|&b| b == 0)
    }

    /// 单 fd 匹配强度判定（Go `darwinSocketInfoMatchLevel`）。
    ///
    /// `dst` = 路由目标 `(IP, port)`；Go `destIP != "" && destPort != 0` 才算有目标
    /// ——端口 0 视为无目标（Go 同判）。src/dst 内部做 v4-mapped 归一（Go 在
    /// `FindProcess` 入口 `Unmap`，这里下沉 ⇒ 调用方忘记归一也不失配）。
    pub(super) fn socket_match_level(
        network: Network,
        src: IpAddr,
        src_port: u16,
        dst: Option<(IpAddr, u16)>,
        si: &SocketInfo,
    ) -> MatchLevel {
        match network {
            Network::TCP if si.proto == IPPROTO_TCP && si.kind == KIND_TCP => {},
            Network::UDP if si.proto == IPPROTO_UDP && si.kind == KIND_IN => {},
            _ => return MatchLevel::NoMatch,
        }
        let src = unmap(src);
        // 双栈 socket 把 v4-mapped 连接记作 AF_INET6 + v4 端点（Go 同判）。
        let family_ok = match src {
            IpAddr::V4(_) => si.family == AF_INET || si.family == AF_INET6,
            IpAddr::V6(_) => si.family == AF_INET6,
        };
        let want_vflag = match src {
            IpAddr::V4(_) => VFLAG_IPV4,
            IpAddr::V6(_) => VFLAG_IPV6,
        };
        if !family_ok || si.vflag & want_vflag == 0 || !port_matches(si.lport, src_port) {
            return MatchLevel::NoMatch;
        }
        let local_addr_matches = addr_matches_or_unspecified(&si.laddr, src);
        let Some((dst_ip, dst_port)) = dst.filter(|(_, port)| *port != 0) else {
            // 无目标：本端匹配即精确命中（Go `!hasDstAddr` 分支）。
            return if local_addr_matches { MatchLevel::Exact } else { MatchLevel::NoMatch };
        };
        let dst_ip = unmap(dst_ip);
        let remote_matches = port_matches(si.fport, dst_port) && addr_matches(&si.faddr, dst_ip);
        // UDP 未连接 socket：零远端 + 本端匹配 ⇒ 精确（Go 同，先于分级 switch）。
        if matches!(network, Network::UDP)
            && endpoint_is_zero(si.fport, &si.faddr)
            && local_addr_matches
        {
            return MatchLevel::Exact;
        }
        if local_addr_matches && remote_matches {
            MatchLevel::Exact
        } else if local_addr_matches {
            MatchLevel::Local
        } else if remote_matches {
            MatchLevel::Remote
        } else {
            MatchLevel::Port
        }
    }

    /// 候选排位（Go `FindProcess` 主循环 best/ambiguous 语义）。返回 `true` =
    /// 精确命中可提前终止（Go `break`）。
    pub(super) fn rank_candidate(
        best: &mut Option<Candidate>,
        pid: i32,
        level: MatchLevel,
    ) -> bool {
        if level == MatchLevel::Exact {
            *best = Some(Candidate { pid, level, ambiguous: false });
            return true;
        }
        match best {
            Some(c) if level > c.level => *c = Candidate { pid, level, ambiguous: false },
            Some(c) if level == c.level => c.ambiguous = true,
            None => *best = Some(Candidate { pid, level, ambiguous: false }),
            _ => {},
        }
        false
    }

    /// IPv4-mapped IPv6 → IPv4（Go `netip.Addr.Unmap()`）。
    fn unmap(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        }
    }
}

/// Darwin（macOS）进程反查（GH #301；Go `common/net/find_process_darwin.go`）。
///
/// 链路：`sysctl(kern.proc.all)` 枚举 PID → `proc_pidinfo(PROC_PIDLISTFDS)` 列
/// fd → `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` 逐 socket fd 判匹配强度
/// （[`darwin_parse`]）→ 最强候选（同强度平手 ⇒ 拒答）→ `proc_pidpath` 取 exe
/// 路径。任何失败（枚举失败/无候选/歧义/路径不可得）都 `None` = 进程匹配不生效、
/// 不影响路由——Go 侧报错，Rust `FindProcess` 失败即不匹配。
#[cfg(target_os = "macos")]
mod proc_darwin {
    use std::{net::IpAddr, ptr};

    use xray_common::net::{interface::is_local_ip, network::Network};

    use super::{
        ProcessInfo,
        darwin_parse::{self, Candidate, MatchLevel},
    };

    /// `proc_pidinfo` flavor：列进程 fd（Go `darwinProcPIDListFDs`）。
    const PROC_PIDLISTFDS: i32 = 1;
    /// `proc_pidfdinfo` flavor：socket fdinfo（Go `darwinProcPIDFDSocketInfo`）。
    const PROC_PIDFDSOCKETINFO: i32 = 3;
    /// fdinfo 条目类型 = socket（Go `darwinProcFDTypeSocket`）。
    const PROC_FDTYPE_SOCKET: u32 = 2;
    /// LISTFDS 条目宽：fd + fdtype 各 4 字节（Go `darwinProcFDInfoSize`）。
    const FD_ENTRY_SIZE: usize = 8;
    /// `proc_pidfdinfo(SOCKETINFO)` 缓冲宽（Go `darwinSocketFDInfoSize`）。
    const SOCKET_FDINFO_SIZE: usize = 792;
    /// proc_pidpath 缓冲宽（Go `unix.PathMax`）。
    const PATH_MAX: usize = 1024;
    /// `struct kinfo_proc` 的 macOS 64-bit 布局（Go `x/sys/unix`
    /// `SizeofKinfoProc = 0x288` = 648）。libc crate 的 Apple 目标未导出
    /// `kinfo_proc`，此处只取 `kp_proc.p_pid`：`ExternProc` 前缀到 `P_pid` 为
    /// 40 字节（Timeval 16 + vmspace 8 + sigacts 8 + flag 4 + stat 1 + pad 3），
    /// 其余按原始字节补齐到 648，用于 `sysctl(kern.proc.all)` 的条宽切分。
    /// 布局由下方 `const` 断言钉死（size=648 / offset=40），错位即编译失败。
    #[repr(C)]
    struct KinfoProc {
        /// `extern_proc` 起点到 `p_pid` 之前（含 8 字节对齐前缀）。
        _prefix: [u64; 5],
        /// `kp_proc.p_pid`（pid_t）。
        kp_proc_pid: i32,
        /// `kp_proc.p_pid` 之后到 `sizeof(kinfo_proc)` 的剩余字节。
        _rest: [u8; KINFO_PROC_SIZE - 44],
    }
    /// `sizeof(struct kinfo_proc)`（Go `x/sys/unix.SizeofKinfoProc`）。
    const KINFO_PROC_SIZE: usize = 0x288;
    const _: () = {
        assert!(std::mem::size_of::<KinfoProc>() == KINFO_PROC_SIZE);
        assert!(std::mem::offset_of!(KinfoProc, kp_proc_pid) == 40);
    };

    // libproc 三件套（libSystem 直出、无需 link 配置；libc crate 未声明这几个符号）。
    unsafe extern "C" {
        /// 进程 fd 表：`PROC_PIDLISTFDS`。返回字节数，失败负数。
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut core::ffi::c_void,
            buffersize: i32,
        ) -> i32;
        /// 按 fd 取 socket fdinfo：`PROC_PIDFDSOCKETINFO`。返回字节数。
        fn proc_pidfdinfo(
            pid: i32,
            fd: i32,
            flavor: i32,
            buffer: *mut core::ffi::c_void,
            buffersize: i32,
        ) -> i32;
        /// 进程 exe 路径。返回写入字节数（不含 NUL）。
        fn proc_pidpath(pid: i32, buffer: *mut core::ffi::c_void, buffersize: u32) -> i32;
    }

    pub(super) fn find_process(
        network: Network,
        source_ip: IpAddr,
        source_port: u16,
        dest: Option<(IpAddr, u16)>,
    ) -> Option<ProcessInfo> {
        // Go：IsLocal 门（ErrNotLocal）——远端目标不反查（防假命中）。
        if !is_local_ip(source_ip) {
            return None;
        }
        // Go：network 只收 tcp/udp（其余 panic）；本仓按「条件不命中」处理。
        if !matches!(network, Network::TCP | Network::UDP) {
            return None;
        }
        let mut best: Option<Candidate> = None;
        for pid in list_pids()? {
            if pid <= 0 {
                continue;
            }
            let Some(level) =
                process_socket_match_level(pid, network, source_ip, source_port, dest)
            else {
                continue;
            };
            if darwin_parse::rank_candidate(&mut best, pid, level) {
                break;
            }
        }
        let cand = best?;
        if cand.ambiguous {
            // Go ambiguous process match：最强候选平手 ⇒ 明确拒答，不猜。
            return None;
        }
        let exe_path = process_path(cand.pid)?;
        // Go：name = filepath.Base(absPath)（proc_pidpath 无尾分隔符）。
        let name = exe_path.rsplit('/').next().unwrap_or(&exe_path).to_string();
        Some(ProcessInfo { name, exe_path, pid: cand.pid as u32 })
    }

    /// 枚举全系统 PID（Go `unix.SysctlKinfoProcSlice("kern.proc.all")` 两段式）。
    fn list_pids() -> Option<Vec<i32>> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL];
        let mut size: libc::size_t = 0;
        // SAFETY：第一段 = 尺寸探测（oldp 为 null），libc::sysctl 标准两段式。
        let rc = unsafe {
            libc::sysctl(mib.as_mut_ptr(), 3, ptr::null_mut(), &mut size, ptr::null_mut(), 0)
        };
        if rc != 0 || size == 0 {
            return None;
        }
        // Go：预留 size/8 + 16 条 kinfo_proc 增长余量（探测与取数间隙有进程生灭）。
        let unit = std::mem::size_of::<KinfoProc>();
        let bytes = size + size / 8 + 16 * unit;
        // u64 步进保证 ≥ kinfo_proc 的 8 字节对齐（裸 u8 vec 对齐 1，from_raw_parts 会 UB）。
        let mut buf = vec![0u64; bytes.div_ceil(std::mem::size_of::<u64>())];
        let cap = buf.len() * std::mem::size_of::<u64>();
        let mut filled = cap;
        // SAFETY：buf 对齐 8、filled 即缓冲上限；内核回填实际写入量。
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &mut filled,
                ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || filled < unit {
            return None;
        }
        let n = filled / unit;
        // SAFETY：sysctl 成功 ⇒ 前 filled 字节是 n 个完整 kinfo_proc，对齐 ≥ 8。
        let procs = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<KinfoProc>(), n) };
        Some(procs.iter().map(|p| p.kp_proc_pid).collect())
    }

    /// 列进程 fd（Go `darwinProcessFDs` 两段式）。
    fn process_fds(pid: i32) -> Option<Vec<u8>> {
        // SAFETY：第一段 = 尺寸探测（buffer 为 null）。
        let n = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, ptr::null_mut(), 0) };
        if n <= 0 {
            return None;
        }
        let mut buf = vec![0u8; n as usize];
        // SAFETY：buf 长度即 buffersize。
        let got = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf.as_mut_ptr().cast(), n) };
        if got <= 0 {
            return None;
        }
        buf.truncate(got as usize);
        Some(buf)
    }

    /// 单 PID 的最强 socket 匹配强度（Go `darwinProcessSocketMatchLevel`）。
    /// 任一 fd 精确命中即提前返回；无任何匹配 ⇒ `None`（Go err/NoMatch 同流）。
    fn process_socket_match_level(
        pid: i32,
        network: Network,
        src: IpAddr,
        src_port: u16,
        dest: Option<(IpAddr, u16)>,
    ) -> Option<MatchLevel> {
        let fds = process_fds(pid)?;
        let mut best = MatchLevel::NoMatch;
        for entry in fds.chunks_exact(FD_ENTRY_SIZE) {
            let fd_type = u32::from_ne_bytes(entry[4..8].try_into().expect("条目 8 字节"));
            if fd_type != PROC_FDTYPE_SOCKET {
                continue;
            }
            let fd = i32::from_ne_bytes(entry[0..4].try_into().expect("条目 8 字节"));
            let mut info = [0u8; SOCKET_FDINFO_SIZE];
            // SAFETY：info 长度即 buffersize（Go 同款 792 字节缓冲）。
            let n = unsafe {
                proc_pidfdinfo(
                    pid,
                    fd,
                    PROC_PIDFDSOCKETINFO,
                    info.as_mut_ptr().cast(),
                    SOCKET_FDINFO_SIZE as i32,
                )
            };
            if (n as usize) < darwin_parse::MIN_SOCKET_INFO {
                continue;
            }
            let Some(si) = darwin_parse::decode_socket_info(&info) else {
                continue;
            };
            let level = darwin_parse::socket_match_level(network, src, src_port, dest, &si);
            if level == MatchLevel::Exact {
                return Some(level);
            }
            if level > best {
                best = level;
            }
        }
        (best != MatchLevel::NoMatch).then_some(best)
    }

    /// exe 路径（Go `darwinProcessPath`）：proc_pidpath + 去尾部 NUL。
    fn process_path(pid: i32) -> Option<String> {
        let mut buf = vec![0u8; PATH_MAX];
        // SAFETY：buf 长度即 buffersize（Go 同款 PathMax）。
        let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), PATH_MAX as u32) };
        if n <= 0 {
            return None;
        }
        let s = String::from_utf8_lossy(&buf[..n as usize]);
        let s = s.trim_end_matches('\0');
        if s.is_empty() {
            return None;
        }
        Some(s.to_string())
    }
}

/// `/proc/net/tcp`(+`tcp6`) 行格式纯解析与 `/proc` 扫描序（无 cfg 依赖，便于跨平台单测）。
#[cfg(any(target_os = "linux", test))]
mod proc_parse {
    use std::{
        ffi::OsString,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
    };

    /// 解析 hex 编码的 IP 地址（按本机字节序）。
    ///
    /// - IPv4：8 个 hex 字符，单个 `u32`。
    /// - IPv6：32 个 hex 字符，4 个 `u32` 字。
    pub(super) fn parse_hex_ip(hex: &str) -> Option<IpAddr> {
        parse_hex_ip_in_byte_order(hex, cfg!(target_endian = "big"))
    }

    /// `parse_hex_ip` 的字节序显式版：`big_endian` = `/proc/net/*` 所在主机是否大端。
    ///
    /// `/proc/net/*` 的地址由内核按**本机字节序** `u32` 逐字打印，Go
    /// `formatProcNetAddress` 同用 `binary.NativeEndian` 取字 ⇒ 还原也必须按本机序：
    /// 小端机（x86 / ARM LE）`127.0.0.1` = `0100007F`，大端机（s390x 等）= `7F000001`。
    pub(super) fn parse_hex_ip_in_byte_order(hex: &str, big_endian: bool) -> Option<IpAddr> {
        // 按 `big_endian` 选 to_be/to_le ≡ 本机平台的 `to_ne_bytes`
        let word_octets = |hex_word: &str| {
            let word = u32::from_str_radix(hex_word, 16).ok()?;
            Some(if big_endian { word.to_be_bytes() } else { word.to_le_bytes() })
        };
        if hex.len() == 8 {
            let b = word_octets(hex)?;
            Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
        } else if hex.len() == 32 {
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i * 4..i * 4 + 4].copy_from_slice(&word_octets(&hex[i * 8..i * 8 + 8])?);
            }
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        } else {
            None
        }
    }

    /// Go `os.ReadDir("/proc")` 的扫描序：目录项**按文件名升序**（逐字节比较，不是 PID
    /// 数值序——`"100" < "12" < "7"`）后取数值目录名 ⇒ PID。共享 socket（fork 出的子进程、
    /// `SCM_RIGHTS` 传过来的 fd）有多个属主时，属主由该序确定。
    pub(super) fn pids_in_name_order(mut names: Vec<OsString>) -> impl Iterator<Item = u32> {
        names.sort_unstable();
        names.into_iter().filter_map(|name| name.to_str().and_then(|s| s.parse().ok()))
    }

    /// 进程名 = exe 路径的 basename（Go `FindProcess` 语义：
    /// `nameSplit := strings.Split(absPath, "/"); procName := nameSplit[len-1]`）。
    /// 不用 `/proc/<pid>/comm`——comm 可被进程改写且截断到 15 字节（GH #19 / o6mit）。
    pub(super) fn proc_name_from_exe(exe_path: &str) -> String {
        exe_path.rsplit('/').next().unwrap_or(exe_path).to_string()
    }

    /// 解析 `/proc/net/{tcp,tcp6,udp,udp6}` 的单行 → (local_ip, local_port, inode)。
    ///
    /// 行格式（跳过表头）：`sl local:port remote:port st tx:rx tr retr uid timeout inode ...`
    /// 四张表列序一致（Go `find_process_linux.go` 对 tcp/udp 共用 `fields[1]`/`fields[9]`）。
    /// `inode == 0` 表示该 socket 无属主（TIME_WAIT 等），跳过。
    pub(super) fn parse_socket_line(line: &str) -> Option<(IpAddr, u16, u64)> {
        let mut f = line.split_whitespace();
        let _sl = f.next()?;
        let local = f.next()?;
        let _remote = f.next()?;
        let _st = f.next()?;
        let _tx_rx = f.next()?;
        let _tr = f.next()?;
        let _retr = f.next()?;
        let _uid = f.next()?;
        let _timeout = f.next()?;
        let inode: u64 = f.next()?.parse().ok()?;
        if inode == 0 {
            return None;
        }
        let (ip_hex, port_hex) = local.split_once(':')?;
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        let ip = parse_hex_ip(ip_hex)?;
        Some((ip, port, inode))
    }

    /// 在若干张 `/proc/net/*` 表文本中查找匹配 `(target_ip, target_port)` 的 socket inode。
    ///
    /// 语义对齐 Go `findInodeInFiles`（`common/net/find_process_linux.go`，v26.11.9 /
    /// commit 12b7f85d「Routing: Fix Linux UDP `process`」）：
    /// - **精确匹配**（socket 的 local endpoint == 目标 ip:port）：命中即返回，跨表按序
    ///   先命中先返回；
    /// - **端口回落**（`allow_port_fallback`，仅 UDP 开启）：无精确匹配时，回落到 「local
    ///   地址为通配地址（`0.0.0.0` / `::`）且端口相同」的 socket——UDP socket
    ///   常绑通配地址，精确地址对不上（Go `portFallback`）。
    ///
    /// 回落候选按 Go 语义**后者覆盖前者**（Go 每次命中即覆写 `onlyMatchedPort`）。
    ///
    /// 纯函数（表文本由调用方注入）⇒ 跨平台可单测，不依赖真 `/proc`。
    #[cfg(test)]
    pub(super) fn find_inode_in_tables(
        tables: &[&str],
        target_ip: IpAddr,
        target_port: u16,
        allow_port_fallback: bool,
    ) -> Option<u64> {
        find_inode_in_tables_any(tables, &[target_ip], target_port, allow_port_fallback)
    }

    /// 同 [`find_inode_in_tables`]，但接受多个候选 local IP（Go commit 36112cd8：
    /// v4 源同时匹配 tcp 的 8-hex v4 与 tcp6 的 32-hex v4-mapped 形态）。
    pub(super) fn find_inode_in_tables_any(
        tables: &[&str],
        target_ips: &[IpAddr],
        target_port: u16,
        allow_port_fallback: bool,
    ) -> Option<u64> {
        let mut fallback: Option<u64> = None;
        for table in tables {
            for line in table.lines() {
                let Some((ip, port, inode)) = parse_socket_line(line) else {
                    continue;
                };
                if target_ips.contains(&ip) && port == target_port {
                    return Some(inode);
                }
                if allow_port_fallback && port == target_port && ip.is_unspecified() {
                    fallback = Some(inode);
                }
            }
        }
        fallback
    }

    /// Go `FindProcess` 的 local endpoint 候选（v26.12.22 / commit 36112cd8，
    /// tcp/udp 共用）：v4 源查 `/proc/net/{tcp,udp}` + `/proc/net/{tcp6,udp6}`，
    /// 目标地址取 `To16` 的 v4-mapped 形态与 `To4` 的 v4 形态；原生 v6 只查 v6 表。
    pub(super) fn proc_lookup_targets(source_ip: IpAddr) -> (&'static [&'static str], Vec<IpAddr>) {
        match source_ip {
            IpAddr::V4(v4) => (
                &["/proc/net/tcp", "/proc/net/tcp6"],
                vec![IpAddr::V6(v4.to_ipv6_mapped()), IpAddr::V4(v4)],
            ),
            IpAddr::V6(v6) => (&["/proc/net/tcp6"], vec![IpAddr::V6(v6)]),
        }
    }
}

/// Linux `/proc` 实现。
#[cfg(target_os = "linux")]
mod proc_linux {
    use std::{fs, net::IpAddr};

    use xray_common::net::{interface::is_local_ip, network::Network};

    use super::{ProcessInfo, proc_parse::pids_in_name_order};

    pub(super) fn find_process(
        network: Network,
        source_ip: IpAddr,
        source_port: u16,
    ) -> Option<ProcessInfo> {
        // Go `FindProcess`（find_process_linux.go）在协议分支之前先做 `IsLocal`：
        // 源地址非本机 ⇒ `ErrNotLocal`，TCP/UDP 同一门。否则远端目标会按端口命中
        // 本机恰好同端口的 socket（假命中）。
        if !is_local_ip(source_ip) {
            return None;
        }
        let inode = find_socket_inode(network, source_ip, source_port)?;
        let pid = find_pid_by_inode(inode)?;
        read_process_info(pid)
    }

    /// 按协议族查 `/proc/net/*` 表，取 local endpoint 匹配的 socket inode。
    fn find_socket_inode(network: Network, source_ip: IpAddr, source_port: u16) -> Option<u64> {
        match network {
            Network::TCP => {
                // Go: v4 源查 tcp + tcp6（Java/.NET 的 IPv6 socket 以 v4-mapped
                // 形态出现在 tcp6）；第二张表缺失按 not-exist 跳过。
                let (files, targets) = super::proc_parse::proc_lookup_targets(source_ip);
                let mut contents = Vec::with_capacity(files.len());
                for (i, file) in files.iter().enumerate() {
                    match fs::read_to_string(file) {
                        Ok(content) => contents.push(content),
                        Err(_) if i > 0 => {}, // Go: i>0 && os.IsNotExist → continue
                        Err(_) => return None,
                    }
                }
                let tables: Vec<&str> = contents.iter().map(String::as_str).collect();
                super::proc_parse::find_inode_in_tables_any(&tables, &targets, source_port, false)
            },
            Network::UDP => find_udp_socket_inode(source_ip, source_port),
            // Go `FindProcess` 只接受 tcp/udp，其余 panic；本仓按「条件不命中」处理。
            Network::Unix => None,
        }
    }

    /// UDP 进程反查（Go v26.11.9 / commit 12b7f85d + v26.12.22 / commit 36112cd8 语义）。
    ///
    /// 与 TCP 的差异（均为上游修复点；本机地址门在 `find_process` 入口，两协议共用）：
    /// 1. **两张表都查**：`/proc/net/udp` + `/proc/net/udp6`（Go `procFiles` 列表）；
    /// 2. **端口回落**：精确 local endpoint 对不上时，回落到「通配地址（`0.0.0.0`/`::`）
    ///    + 同端口」的 socket——UDP socket 常绑通配地址（Go `portFallback`）。
    /// 3. **双 hex 候选**：v4 源同时匹配 8-hex v4 与 32-hex v4-mapped（Go 36112cd8， tcp/udp
    ///    共用候选路径，Java/.NET 的 v6 UDP socket 以 mapped 形态记在 udp6）。
    fn find_udp_socket_inode(source_ip: IpAddr, source_port: u16) -> Option<u64> {
        // Go：v4 源先 udp 后 udp6；v6 源先 udp6 后 udp。
        let (first, second) = match source_ip {
            IpAddr::V4(_) => ("/proc/net/udp", "/proc/net/udp6"),
            IpAddr::V6(_) => ("/proc/net/udp6", "/proc/net/udp"),
        };
        let first_content = fs::read_to_string(first).ok()?;
        let second_content = fs::read_to_string(second).ok();
        let tables = [first_content.as_str(), second_content.as_deref().unwrap_or_default()];
        let targets = super::proc_parse::proc_lookup_targets(source_ip).1;
        super::proc_parse::find_inode_in_tables_any(&tables, &targets, source_port, true)
    }

    /// 扫描 `/proc/*/fd/*`，找到拥有该 socket inode 的 PID。
    ///
    /// 目录项先按文件名排序再扫（Go `os.ReadDir` 语义，见 `pids_in_name_order`）：
    /// `fs::read_dir` 不保证返回序（Linux procfs 实测为 PID 数值升序），Go 按文件名逐字节序
    /// （`"103" < "63" < "7"`）⇒ 共享 socket 的属主 PID 位数不同时，两边选中的进程不同。
    fn find_pid_by_inode(inode: u64) -> Option<u32> {
        let target = format!("socket:[{inode}]");
        let names = fs::read_dir("/proc").ok()?.flatten().map(|e| e.file_name()).collect();
        for pid in pids_in_name_order(names) {
            let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(link) = fs::read_link(fd.path()) {
                    if link.to_string_lossy() == target {
                        return Some(pid);
                    }
                }
            }
        }
        None
    }

    /// 读 `/proc/<pid>/exe`（exe 路径）；进程名 = exe basename（Go 同语义）。
    /// exe 链接不可读（权限/退出竞态）时才回退 comm——维持既有可用性，
    /// 可读时不再拿可变的 comm 名（GH #19 / o6mit）。
    pub(super) fn read_process_info(pid: u32) -> Option<ProcessInfo> {
        let exe_path = fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = if exe_path.is_empty() {
            fs::read_to_string(format!("/proc/{pid}/comm"))
                .ok()
                .map(|s| s.trim_end_matches('\n').to_string())
                .unwrap_or_default()
        } else {
            super::proc_parse::proc_name_from_exe(&exe_path)
        };
        if name.is_empty() && exe_path.is_empty() {
            return None;
        }
        Some(ProcessInfo { name, exe_path, pid })
    }
}

/// Windows iphelper 实现。
#[cfg(target_os = "windows")]
mod proc_windows {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        os::windows::ffi::OsStringExt,
    };

    use windows_sys::Win32::{
        Foundation::CloseHandle,
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID,
            MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
            MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
            MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
        },
        System::Threading::{
            OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        },
    };
    use xray_common::net::{interface::is_local_ip, network::Network};

    use super::ProcessInfo;

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    pub(super) const NO_ERROR: u32 = 0;
    /// `MIB_TCP_STATE_ESTAB`（Go `find_process_windows.go` 只认 state==5 的 TCP 行）。
    const MIB_TCP_STATE_ESTAB: u32 = 5;
    /// `ERROR_INSUFFICIENT_BUFFER`（Win32 系统错误码 122）。
    pub(super) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    /// GH #340：size/query 重试上限（Go 无界重试；本仓取有界 3 次——表连续暴涨
    /// 2 次以上属异常环境，耗尽后 warn 留痕并按「查找失败」处理）。
    const MAX_TABLE_ATTEMPTS: usize = 3;

    pub(super) fn find_process(
        network: Network,
        source_ip: IpAddr,
        source_port: u16,
    ) -> Option<ProcessInfo> {
        // Go `FindProcess`（find_process_windows.go）在协议分支之前先做 `IsLocal`：
        // 源地址非本机 ⇒ `ErrNotLocal`，TCP/UDP 同一门。否则远端目标会按端口命中
        // 本机恰好同端口的 socket（假命中）。
        if !is_local_ip(source_ip) {
            return None;
        }
        let pid = match network {
            Network::TCP => match source_ip {
                IpAddr::V4(ip) => find_pid_v4(ip, source_port),
                IpAddr::V6(ip) => find_pid_v6(ip, source_port),
            },
            Network::UDP => match source_ip {
                IpAddr::V4(ip) => find_udp_pid_v4(ip, source_port),
                IpAddr::V6(ip) => find_udp_pid_v6(ip, source_port),
            },
            // Go `FindProcess` 只接受 tcp/udp（其余 panic）；本仓按「条件不命中」处理。
            Network::Unix => None,
        }?;
        read_process_info(pid)
    }

    /// GH #339 纯行选（IPv4）：只接受 `dwState == MIB_TCP_STATE_ESTAB` 且 local
    /// endpoint 匹配的**首行**。Go `searcher.Search`：`row.State != 5 → continue`——
    /// 同 local endpoint 上的 LISTEN/TIME_WAIT 等行先出现也不得误归属 PID。
    pub(super) fn pick_estab_v4(
        rows: &[MIB_TCPROW_OWNER_PID],
        want_addr: u32,
        port: u16,
    ) -> Option<u32> {
        for row in rows {
            if row.dwState != MIB_TCP_STATE_ESTAB {
                continue;
            }
            // dwLocalAddr 为网络字节序；from_be 还原后与 octets 比较。
            if u32::from_be(row.dwLocalAddr) == want_addr && ntohs(row.dwLocalPort) == port {
                return Some(row.dwOwningPid);
            }
        }
        None
    }

    /// GH #339 纯行选（IPv6）：同上，`ucLocalAddr` 已是网络序原始 16 字节。
    pub(super) fn pick_estab_v6(
        rows: &[MIB_TCP6ROW_OWNER_PID],
        octets: [u8; 16],
        port: u16,
    ) -> Option<u32> {
        for row in rows {
            if row.dwState != MIB_TCP_STATE_ESTAB {
                continue;
            }
            if row.ucLocalAddr == octets && ntohs(row.dwLocalPort) == port {
                return Some(row.dwOwningPid);
            }
        }
        None
    }

    pub(super) fn find_pid_v4(ip: Ipv4Addr, port: u16) -> Option<u32> {
        let buf = transport_table(TableKind::Tcp, AF_INET)?;
        // SAFETY: buf 为 Vec<u32>（align=4 ≥ 表结构对齐），由 transport_table 按
        // GetExtendedTcpTable 所需 size 分配并刚填充，布局即 MIB_TCPTABLE_OWNER_PID；
        // 行数按缓冲容量夹取（dwNumEntries 为内核回填，越界声明不得越缓冲读）。
        unsafe {
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let max_rows = (buf.len() * std::mem::size_of::<u32>() - std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr(),
                (table.dwNumEntries as usize).min(max_rows),
            );
            pick_estab_v4(rows, u32::from_be_bytes(ip.octets()), port)
        }
    }

    fn find_pid_v6(ip: Ipv6Addr, port: u16) -> Option<u32> {
        let buf = transport_table(TableKind::Tcp, AF_INET6)?;
        // SAFETY: 同 v4 路径：Vec<u32>（align=4）按所需 size 分配且刚填充，布局即
        // MIB_TCP6TABLE_OWNER_PID；行数按缓冲容量夹取（越界声明不越缓冲读）。
        unsafe {
            let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
            let max_rows = (buf.len() * std::mem::size_of::<u32>() - std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr(),
                (table.dwNumEntries as usize).min(max_rows),
            );
            pick_estab_v6(rows, ip.octets(), port)
        }
    }

    /// UDP 归属查询 v4（`GetExtendedUdpTable(UDP_TABLE_OWNER_PID)`，对齐 Go
    /// `find_process_windows.go` 的 `Network_UDP` 分支）。
    ///
    /// 两条与 TCP 不同的语义（Go 同款）：
    /// - UDP 无连接状态 ⇒ 不校验 TCP 状态（Go `tcpState == -1`）；
    /// - **Windows 在首个 `sendto` 前把未绑定地址的 socket 绑成 `0.0.0.0`**（Go 源码注释 "windows
    ///   binds an unbound udp socket to 0.0.0.0/[::] while first sendto"）⇒ local
    ///   地址为通配地址的行也算命中，否则首包前的 UDP socket 永远查不到。
    ///
    /// 命中序 = 表内行序首个命中（Go 一致；Linux 版是「精确优先、通配兜底」）。
    pub(super) fn find_udp_pid_v4(ip: Ipv4Addr, port: u16) -> Option<u32> {
        let buf = transport_table(TableKind::Udp, AF_INET)?;
        // SAFETY: 同 TCP 路径：Vec<u32>（align=4）按所需 size 分配且刚填充，布局即
        // MIB_UDPTABLE_OWNER_PID；行数按缓冲容量夹取（越界声明不越缓冲读）。
        unsafe {
            let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
            let max_rows = (buf.len() * std::mem::size_of::<u32>() - std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr(),
                (table.dwNumEntries as usize).min(max_rows),
            );
            let want_addr = u32::from_be_bytes(ip.octets());
            for row in rows {
                let local = u32::from_be(row.dwLocalAddr);
                // `local == 0` 即 0.0.0.0（首包前未绑定的通配地址）。
                if ntohs(row.dwLocalPort) == port && (local == want_addr || local == 0) {
                    return Some(row.dwOwningPid);
                }
            }
        }
        None
    }

    /// UDP 归属查询 v6（`MIB_UDP6ROW_OWNER_PID` 布局；通配兜底 = 全零 `::`）。
    fn find_udp_pid_v6(ip: Ipv6Addr, port: u16) -> Option<u32> {
        let buf = transport_table(TableKind::Udp, AF_INET6)?;
        // SAFETY: 同 v6 TCP 路径：Vec<u32>（align=4）刚填充，布局即
        // MIB_UDP6TABLE_OWNER_PID；行数按缓冲容量夹取。
        unsafe {
            let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
            let max_rows = (buf.len() * std::mem::size_of::<u32>() - std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr(),
                (table.dwNumEntries as usize).min(max_rows),
            );
            let octets = ip.octets();
            // 全零 = `::`（首包前的通配绑定），也算命中。
            let wildcard = [0u8; 16];
            for row in rows {
                if ntohs(row.dwLocalPort) == port
                    && (row.ucLocalAddr == octets || row.ucLocalAddr == wildcard)
                {
                    return Some(row.dwOwningPid);
                }
            }
        }
        None
    }

    /// 取低 16 位端口（网络字节序）转主机序。
    #[inline]
    fn ntohs(port_field: u32) -> u16 {
        u16::from_be((port_field & 0xFFFF) as u16)
    }

    /// 归属表种类：两族 FFI 只差函数、行大小与表 class（`*_OWNER_PID`）。
    #[derive(Clone, Copy)]
    enum TableKind {
        Tcp,
        Udp,
    }

    /// 调 `GetExtended{Tcp,Udp}Table(…, OWNER_PID)` 取整张表。
    ///
    /// 返回 `Vec<u32>`（align=4）：表结构含 `u32` 字段，`Vec<u8>`（align=1）
    /// cast 结构体指针是形式对齐 UB（兄弟实现 portmap 同款修法）。
    fn transport_table(kind: TableKind, af: u32) -> Option<Vec<u32>> {
        let row_u32s = match (kind, af) {
            (TableKind::Tcp, AF_INET) => std::mem::size_of::<MIB_TCPROW_OWNER_PID>(),
            (TableKind::Tcp, _) => std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>(),
            (TableKind::Udp, AF_INET) => std::mem::size_of::<MIB_UDPROW_OWNER_PID>(),
            (TableKind::Udp, _) => std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>(),
        } / std::mem::size_of::<u32>();
        // SAFETY: 两段式 Win32 契约由 [`with_table_retries`] 承担：首调 null buf
        // 填 size；二调起以（可能更新的）size 分配的缓冲接收整表（Vec<u32> 保证
        // 对齐；尾部多留一行的 u32 余量）。size 指针始终指向合法 `&mut u32`。
        with_table_retries(row_u32s, |buf, size| unsafe {
            match kind {
                TableKind::Tcp => {
                    GetExtendedTcpTable(buf as *mut _, size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0)
                },
                TableKind::Udp => {
                    GetExtendedUdpTable(buf as *mut _, size, 0, af, UDP_TABLE_OWNER_PID, 0)
                },
            }
        })
    }

    /// GH #340：Go `getTransportTable` 的 size/query 重试环。表在「取 size」与
    /// 「取数据」两次调用之间增长时，第二调报 `ERROR_INSUFFICIENT_BUFFER` 且
    /// `*size` 被内核刷新——旧实现一次失败即 `None`（负载下进程查找随机失配，
    /// 规则静默 fallthrough）。这里以新 size 重分配重试；非可重试错误照旧
    /// 返回 `None`（查找失败 = 进程规则不命中，不阻断路由）。
    pub(super) fn with_table_retries(
        row_u32s: usize,
        mut query: impl FnMut(*mut u32, &mut u32) -> u32,
    ) -> Option<Vec<u32>> {
        let mut size: u32 = 0;
        // 第一次取所需大小（null buf：ERROR_INSUFFICIENT_BUFFER，size 被填入；
        // 空表时也可返回 NO_ERROR 且 size=0）。
        query(std::ptr::null_mut(), &mut size);
        if size == 0 {
            return None;
        }
        for _ in 0..MAX_TABLE_ATTEMPTS {
            let mut buf = vec![0u32; size as usize / std::mem::size_of::<u32>() + row_u32s];
            match query(buf.as_mut_ptr(), &mut size) {
                NO_ERROR => return Some(buf),
                ERROR_INSUFFICIENT_BUFFER => continue,
                _ => return None,
            }
        }
        tracing::warn!(
            target: "xray_router::process",
            attempts = MAX_TABLE_ATTEMPTS,
            "socket table kept growing between size and data queries; process lookup failed"
        );
        None
    }

    fn read_process_info(pid: u32) -> Option<ProcessInfo> {
        let exe_path = query_image_name(pid)?;
        let name = exe_path.rsplit(['\\', '/']).next().unwrap_or(&exe_path).to_string();
        Some(ProcessInfo { name, exe_path, pid })
    }

    /// `QueryFullProcessImageNameW` → 完整 exe 路径。权限不足/系统进程返回 None。
    fn query_image_name(pid: u32) -> Option<String> {
        // SAFETY: OpenProcess 句柄非 null 已检查；QueryFullProcessImageNameW 写入本函数 1024×u16
        // 缓冲
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok == 0 {
                return None;
            }
            Some(std::ffi::OsString::from_wide(&buf[..len as usize]).to_string_lossy().into_owned())
        }
    }
}

/// 解析 `Destination::to_string()`（`tcp:ip:port` / `udp:[v6]:port`）为 IP+端口；
/// 域名目标或畸形串返回 None。
fn parse_original_target_dest(target: Option<&str>) -> Option<(IpAddr, u16)> {
    let rest = target?.strip_prefix("tcp:").or_else(|| target?.strip_prefix("udp:"))?;
    rest.parse::<std::net::SocketAddr>().ok().map(|a| (a.ip(), a.port()))
}

/// 获取当前进程信息。
fn current_process_info() -> Option<ProcessInfo> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let current_pid = sysinfo::get_current_pid().ok()?.as_u32();
    let proc = sys.process(sysinfo::Pid::from_u32(current_pid))?;
    Some(ProcessInfo {
        name: proc.name().to_string_lossy().into_owned(),
        exe_path: proc.exe().map_or(String::new(), |p| p.to_string_lossy().into_owned()),
        pid: current_pid,
    })
}

/// Go `filepath.ToSlash` 的纯函数形态：Windows 把 `\` 换成 `/`；Unix 上 `\` 是合法文件名字符，
/// 原样保留。`windows` = 进程所在平台（生产传 `cfg!(windows)`）。
fn to_slash(s: &str, windows: bool) -> Cow<'_, str> {
    if windows { Cow::Owned(s.replace('\\', "/")) } else { Cow::Borrowed(s) }
}

impl ProcessNameMatcherCondition {
    /// 从 proto `process` 列表构造。对齐 Go `NewProcessNameMatcher`
    /// （condition.go:299-338）：
    /// - 精确 `"self/"`：`match_xray_self = true`
    /// - 精确 `"xray/"`：替换为当前可执行文件全路径（获取失败记日志并跳过该项）
    /// - 其余项经 `to_slash`（Go `filepath.ToSlash`，仅 Windows 换分隔符）后三分： `/` 结尾 →
    ///   目录前缀集；含 `/` → 绝对路径集；否则进程名且裁掉 `.exe` 后缀（Windows `curl.exe` 与 配置
    ///   `curl` 互通）
    #[must_use]
    pub fn new(process: Vec<String>) -> Self {
        let mut process_names = Vec::new();
        let mut abs_paths = Vec::new();
        let mut folders = Vec::new();
        let mut match_xray_self = false;
        for p in process {
            if p == "self/" {
                match_xray_self = true;
                continue;
            }
            let mut name = p;
            if name == "xray/" {
                match std::env::current_exe() {
                    Ok(path) => name = path.to_string_lossy().into_owned(),
                    Err(e) => {
                        // Go condition.go:311-315 获取失败记日志跳过该项。
                        tracing::warn!(target: "xray_router", error = %e, "failed to get xray executable path");
                        continue;
                    },
                }
            }
            let name = to_slash(&name, cfg!(windows));
            if name.ends_with('/') {
                folders.push(name.into_owned());
            } else if name.contains('/') {
                abs_paths.push(name.into_owned());
            } else {
                process_names.push(name.strip_suffix(".exe").unwrap_or(&name).to_string());
            }
        }
        Self { process_names, abs_paths, folders, match_xray_self }
    }

    /// 判断进程信息是否匹配配置。
    ///
    /// info 侧对齐 Go `FindProcess` 返回语义：进程名裁 `.exe` 后缀；exe 路径的分隔符处理与
    /// 配置侧同规（`to_slash`）——Windows 归一为 `/`（find_process_windows.go），Linux 原样
    /// （`getAbsPath` 直接 `Readlink`，反斜杠是合法文件名字符）。
    fn matches_info(&self, info: &ProcessInfo) -> bool {
        let name = info.name.strip_suffix(".exe").unwrap_or(&info.name);
        let exe_path = to_slash(&info.exe_path, cfg!(windows));
        // 匹配当前进程自身
        if self.match_xray_self {
            let current = current_process_info();
            if let Some(cur) = current {
                if cur.pid == info.pid {
                    return true;
                }
            }
        }
        // 进程名字面匹配
        if self.process_names.iter().any(|n| n == name) {
            return true;
        }
        // exe 绝对路径匹配
        if self.abs_paths.iter().any(|p| *p == *exe_path) {
            return true;
        }
        // 目录前缀匹配
        if self.folders.iter().any(|f| exe_path.starts_with(f.as_str())) {
            return true;
        }
        false
    }

    /// `apply`：查询源进程并匹配配置。
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        self.apply_with(ctx, find_process)
    }

    /// `apply` 的可注入查找版本（测试用）：`lookup` 代替平台进程反查。
    ///
    /// 网络维度取 `ctx.get_network()`（Go `routing.Context.GetNetwork` = 出站目标
    /// 网络，condition.go:349-357）：TCP 查 TCP 连接表，UDP 查 UDP 连接表，
    /// 其余（Unix 等）直接不匹配（Go `default: return false`）。
    fn apply_with(
        &self,
        ctx: &dyn RoutingContext,
        lookup: impl Fn(Network, IpAddr, u16, Option<(IpAddr, u16)>) -> Option<ProcessInfo>,
    ) -> bool {
        let network = match ctx.get_network() {
            Network::TCP => Network::TCP,
            Network::UDP => Network::UDP,
            Network::Unix => return false,
        };
        let source_ips = ctx.get_source_ips();
        let source_port = ctx.get_source_port().value();
        // Go commit 43b357a1：process 查找用 dispatch 入口的原始目标
        // （OriginalTarget，嗅探改写域名前），无 IP 形态再回落已解析目标首项。
        let dest = parse_original_target_dest(ctx.get_original_target()).or_else(|| {
            ctx.get_target_ips().first().map(|ip| (*ip, ctx.get_target_port().value()))
        });
        // 尝试按源地址查找进程
        let source_ip = source_ips.first().copied();
        if let Some(ip) = source_ip {
            if let Some(info) = lookup(network, ip, source_port, dest) {
                return self.matches_info(&info);
            }
        }
        // find_process 无法按网络连接反查时，退化为 match_xray_self 检查
        if self.match_xray_self {
            // 无源进程信息时，不匹配（Go 行为一致：FindProcess 失败则不匹配）
            return false;
        }
        false
    }
}

impl Condition for ProcessNameMatcherCondition {
    fn apply(&self, ctx: &dyn RoutingContext) -> bool {
        ProcessNameMatcherCondition::apply(self, ctx)
    }
}

// ── RouterBuildPool（P3-5 互喂池壳）───────────────────────────

// PM 拍板（拍板清单 §4 P3-5.1）：热更（add_rule/reload_rules）复用 Router 持有
// 的同一池，不每次新建线程池。池参数固定默认 + env 覆盖（同 P1-2 拍板形态）。
// 默认 core=1：构建触发频率远低于 geodata 加载，保活成本压到最低。
const DEFAULT_CORE: usize = 1;
const DEFAULT_MAX: usize = 2;
const DEFAULT_QUEUE_CAP: usize = 8;

/// 池参数 env 覆盖项：worker 保活数。
pub const ENV_CORE: &str = "XRAY_ROUTER_POOL_CORE";
/// 池参数 env 覆盖项：worker 上限（同时决定缓冲池上限）。
pub const ENV_MAX: &str = "XRAY_ROUTER_POOL_MAX";
/// 池参数 env 覆盖项：中央队列容量（溢出 = 提交侧 `RejectedTask` 退还 → 调用
/// 线程内联补位，不 panic）。
pub const ENV_QUEUE_CAP: &str = "XRAY_ROUTER_POOL_QUEUE_CAP";

// 留主仓（方向件：内容域绑定）——壳编排的输入是路由 matcher 构建（路由规则内容域），
// 属内容方向件（CLAUDE.md §3.5.3），不进 udf；池件本体仍白拿 udf。
/// 路由 matcher 构建互喂池：[`PooledThreadPool`] 薄壳（P1-2 `GeodataLoadPool`
/// 同款形态；壳是内容域方向件，留消费 crate，不上浮 udf）。
///
/// 硬边界：只接启动期/热更期 matcher 构建（CPU 密集、纯内存、不持 IO）；
/// 数据面 `apply` 与持 socket 任务禁入（契约坑约束 12）。
pub struct RouterBuildPool {
    pool: PooledThreadPool<Vec<u8>>,
}

impl RouterBuildPool {
    /// 显式参数组装。非法组合（0 值 / `core > max`）由 udf 构造期 fail-fast
    /// panic（恒不合法 = 调用方 bug，同 udf 纪律）。缓冲池上限 = `max`：每
    /// worker 至多持 1 块缓冲，恒不降级。
    pub fn new(core: usize, max: usize, queue_cap: usize) -> Self {
        let buffers = Arc::new(ObjectPool::<Vec<u8>>::new(max, max, Vec::new));
        let threads = ThreadPool::new(ThreadPoolTuning::new(core, max, queue_cap));
        Self { pool: PooledThreadPool::new(buffers, threads) }
    }

    /// 固定默认 + env 覆盖装配。非法 env 值 `tracing::warn` 后回落默认/修正，
    /// 不 panic（启动配置打错字不炸进程，也不静默吞掉）。
    pub fn from_env() -> Self {
        let num = |name: &str, default: usize| -> usize {
            match std::env::var(name) {
                Err(_) => default,
                Ok(raw) => match raw.trim().parse::<usize>() {
                    Ok(v) if v > 0 => v,
                    _ => {
                        tracing::warn!("invalid {name}={raw:?}; falling back to default {default}");
                        default
                    },
                },
            }
        };
        let (core, max) = (num(ENV_CORE, DEFAULT_CORE), num(ENV_MAX, DEFAULT_MAX));
        let (core, max) = if core > max {
            tracing::warn!("{ENV_CORE}={core} > {ENV_MAX}={max}; clamping core to max");
            (max, max)
        } else {
            (core, max)
        };
        Self::new(core, max, num(ENV_QUEUE_CAP, DEFAULT_QUEUE_CAP))
    }

    /// 提交一个构建任务（worker 内借缓冲 → 跑 → RAII 还）。
    /// `Err(RejectedTask)` = 提交侧拒绝（队列满/shutdown），任务原样退还，
    /// 不 panic；调用方应内联补位（CallerRuns 等价）。
    pub fn submit(
        &self,
        f: impl FnOnce(&mut Vec<u8>) + Send + 'static,
    ) -> Result<(), RejectedTask> {
        self.pool.submit(f)
    }

    /// 停机面：停止接收新任务 → 排空已入队任务 → 等 worker 退役。幂等。
    pub fn shutdown_join(&self) {
        self.pool.threads().shutdown();
        self.pool.threads().join();
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use xray_common::net::port::PortRange;

    use super::*;
    use crate::context::RoutingData;

    fn ctx_target_domain(d: &str) -> RoutingData {
        RoutingData::new().with_target_domain(d)
    }

    // ── ConditionChan ──

    #[test]
    fn test_condition_chan_empty_is_true() {
        let chan = ConditionChan::new();
        let ctx = ctx_target_domain("any");
        assert!(chan.apply(&ctx));
    }

    #[test]
    fn test_condition_chan_all_must_match() {
        let mut chan = ConditionChan::new();
        chan.add(Box::new(ProtocolMatcherCondition::new(vec!["http".into()])));
        chan.add(Box::new(InboundTagMatcherCondition::new(vec!["in".into()])));
        let hit = RoutingData::new().with_protocol("http/1.1").with_inbound_tag("in");
        let miss = RoutingData::new().with_protocol("http/1.1").with_inbound_tag("other");
        assert!(chan.apply(&hit));
        assert!(!chan.apply(&miss));
    }

    // ── DomainMatcher ──

    /// 合成一条 `Custom` pb 规则（`xray.common.geodata.DomainRule`）。
    fn proto_domain(
        domain_type: xray_proto::xray::common::geodata::domain::Type,
        value: &str,
    ) -> xray_proto::xray::common::geodata::DomainRule {
        use xray_proto::xray::common::geodata::{Domain, DomainRule, domain_rule};
        DomainRule {
            value: Some(domain_rule::Value::Custom(Domain {
                r#type: domain_type as i32,
                value: value.into(),
                attribute: vec![],
            })),
        }
    }

    #[test]
    fn test_domain_matcher_full() {
        use xray_proto::xray::common::geodata::domain::Type as ProtoType;
        let rules = [proto_domain(ProtoType::Full, "example.com")];
        let m = DomainMatcherCondition::new(&rules, None).unwrap();
        assert!(m.apply(&ctx_target_domain("example.com")));
        assert!(!m.apply(&ctx_target_domain("not.match")));
    }

    #[test]
    fn test_domain_matcher_substr() {
        use xray_proto::xray::common::geodata::domain::Type as ProtoType;
        let rules = [proto_domain(ProtoType::Substr, "example")];
        let m = DomainMatcherCondition::new(&rules, None).unwrap();
        assert!(m.apply(&ctx_target_domain("my.example.io")));
    }

    /// GH #12：混合大小写输入走归一化路径，与纯小写输入结果一致
    /// （快路径只是跳过恒等分配，不改变折叠语义）。
    #[test]
    fn test_domain_matcher_mixed_case_parity() {
        use xray_proto::xray::common::geodata::domain::Type as ProtoType;
        let rules = [proto_domain(ProtoType::Full, "example.com")];
        let m = DomainMatcherCondition::new(&rules, None).unwrap();
        assert!(m.apply(&ctx_target_domain("Example.COM")), "混合大小写仍须命中");
        assert!(m.apply(&ctx_target_domain("EXAMPLE.COM")));
        assert!(!m.apply(&ctx_target_domain("Example.ORG")), "大小写折叠不得放宽匹配面");
    }

    #[test]
    fn test_domain_matcher_empty_domain_returns_false() {
        use xray_proto::xray::common::geodata::domain::Type as ProtoType;
        let rules = [proto_domain(ProtoType::Full, "x")];
        let m = DomainMatcherCondition::new(&rules, None).unwrap();
        assert!(!m.apply(&ctx_target_domain("")));
    }

    /// `geosite:` 由注册表在构造期读资产展开（Go `DomainReg.BuildDomainMatcher`）：
    /// 命中资产内域名；资产/代号缺失 ⇒ 构造期 Err（拒启，不是静默空集）。
    ///
    /// 热更换快照的断言在 `xray_geodata/tests/registry_reload.rs`
    /// （注册表级，避免本用例触碰全局注册表）。
    #[test]
    fn test_domain_matcher_geosite_resolves_registry_asset() {
        use prost::Message;
        use xray_geodata::pb::{Domain, GeoSite, GeoSiteList};
        use xray_proto::xray::common::geodata::{DomainRule, GeoSiteRule, domain_rule};

        fn write_dat(dir: &Path, code: &str, domains: &[&str]) {
            let list = GeoSiteList {
                entry: vec![GeoSite {
                    code: code.into(),
                    domain: domains.iter().map(|d| Domain::full(d)).collect(),
                }],
            };
            std::fs::write(dir.join("geosite.dat"), list.encode_to_vec()).unwrap();
        }

        fn geosite_rules(code: &str) -> Vec<DomainRule> {
            vec![DomainRule {
                value: Some(domain_rule::Value::Geosite(GeoSiteRule {
                    // 小写：注册表自己归一成大写（dat 内存全大写）
                    file: "geosite.dat".into(),
                    code: code.to_lowercase(),
                    attrs: String::new(),
                })),
            }]
        }

        let dir = std::env::temp_dir().join(format!("xray_router_geosite_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write_dat(&dir, "HOT", &["hot.example"]);

        let m = DomainMatcherCondition::new(&geosite_rules("hot"), Some(&dir)).unwrap();
        assert!(m.apply(&ctx_target_domain("hot.example")));
        assert!(!m.apply(&ctx_target_domain("cold.example")));

        fn expect_err(rules: &[DomainRule], dir: &Path) -> String {
            DomainMatcherCondition::new(rules, Some(dir))
                .map(|_| ())
                .expect_err("geosite 资产/代号缺失必须在配置期报错")
                .to_string()
        }

        // 代号不存在 ⇒ 构造期 Err（fail-visible）
        let err = expect_err(&geosite_rules("nope"), &dir);
        assert!(err.contains("load geosite"), "实际: {err}");

        // 资产缺失 ⇒ 构造期 Err
        std::fs::remove_file(dir.join("geosite.dat")).unwrap();
        let err = expect_err(&geosite_rules("hot"), &dir);
        assert!(err.contains("load geosite"), "实际: {err}");
    }

    // ── IPMatcher ──

    #[test]
    fn test_ip_matcher_target() {
        use xray_geodata::pb::{Cidr, CidrRule, IpRule};
        let rule = IpRule {
            value: Some(xray_geodata::pb::ip_rule::Value::Custom(CidrRule {
                cidr: Some(Cidr { ip: vec![192, 168, 0, 0], prefix: 16 }),
                reverse_match: false,
            })),
        };
        let m = IPMatcherCondition::new(vec![rule], IpMatchAsType::Target, None).unwrap();
        let hit = RoutingData::new().with_target_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        let miss = RoutingData::new().with_target_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(m.apply(&hit));
        assert!(!m.apply(&miss));
    }

    /// geoip 规则由 `IpRegistry` 在**构造期**解析（Go `IPReg.BuildIPMatcher`）：
    /// 资产内 IP 命中、资产外不命中；换 .dat 后 `reload()` 就地换结果（= `IP_REG.reload()`
    /// 能改路由结果，matcher 句柄与规则都不用重建）。
    ///
    /// 用独立注册表注入 datadir（生产走全局 `IP_REG`，datadir 由资产目录固定）。
    #[test]
    fn test_ip_matcher_geoip_resolves_registry_and_reload() {
        use xray_geodata::{
            matcher::ip::IpRegistry,
            pb::{Cidr, GeoIp, GeoIpList},
            rule_parser::{DEFAULT_GEOIP_DAT, parse_ip_rules},
        };

        fn write_dat(dir: &std::path::Path, cidr: Cidr) {
            let list = GeoIpList {
                entry: vec![GeoIp { code: "CN".into(), cidr: vec![cidr], reverse_match: false }],
            };
            std::fs::write(dir.join(DEFAULT_GEOIP_DAT), prost::Message::encode_to_vec(&list))
                .unwrap();
        }

        let dir = std::env::temp_dir().join(format!("xray-router-geoip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write_dat(&dir, Cidr { ip: vec![103, 0, 0, 0], prefix: 8 });

        let rules = parse_ip_rules(&["geoip:CN".to_string()], &dir).unwrap();
        let registry = IpRegistry::with_datadir(dir.clone());
        let m = IPMatcherCondition {
            matcher: registry.build_ip_matcher(&rules).unwrap(),
            as_type: IpMatchAsType::Target,
        };

        let in_cn = RoutingData::new().with_target_ip(IpAddr::V4(Ipv4Addr::new(103, 1, 2, 3)));
        let out_cn = RoutingData::new().with_target_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(m.apply(&in_cn), "资产内 IP 必须命中（旧实现空集 stub 即红）");
        assert!(!m.apply(&out_cn), "资产外 IP 不得命中");

        // 换资产：CN 段改成 8.8.8.0/24 → reload 后同一 matcher 结果随之变。
        write_dat(&dir, Cidr { ip: vec![8, 8, 8, 0], prefix: 24 });
        registry.reload().unwrap();
        assert!(!m.apply(&in_cn), "reload 后旧段不再命中");
        assert!(m.apply(&out_cn), "reload 后新段命中");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── PortMatcher ──

    #[test]
    fn test_port_matcher_target() {
        let list = MemoryPortList::new(vec![
            PortRange::new(Port::new(80), Port::new(80)),
            PortRange::new(Port::new(443), Port::new(445)),
        ]);
        let m = PortMatcherCondition::new(list, PortMatchAsType::Target);
        let hit = RoutingData::new().with_target_port(Port::new(444));
        let miss = RoutingData::new().with_target_port(Port::new(81));
        assert!(m.apply(&hit));
        assert!(!m.apply(&miss));
    }

    // ── NetworkMatcher ──

    #[test]
    fn test_network_matcher() {
        let m = NetworkMatcherCondition::new(&[Network::TCP]);
        let tcp = RoutingData::new().with_network(Network::TCP);
        let udp = RoutingData::new().with_network(Network::UDP);
        assert!(m.apply(&tcp));
        assert!(!m.apply(&udp));
    }

    // ── UserMatcher（严格等值语义，对齐 Go UserMatcher）──

    #[test]
    fn test_user_matcher_strict_equality() {
        // 与 Go `if u == user` (condition.go:190) 一致：ctx user 与 pattern 全等才命中。
        let m =
            UserMatcherCondition::new(vec!["admin@example.com".into(), "root@example.com".into()]);
        let hit = RoutingData::new().with_user("admin@example.com");
        let hit2 = RoutingData::new().with_user("root@example.com");
        let miss = RoutingData::new().with_user("user@example.com");
        let miss_empty = RoutingData::new();
        assert!(m.apply(&hit));
        assert!(m.apply(&hit2));
        assert!(!m.apply(&miss));
        assert!(!m.apply(&miss_empty));
    }

    #[test]
    fn test_user_matcher_substring_must_miss() {
        // 子串不再命中：修复前的 bug 是 `u.contains(s)`，会把 "admin" 误匹配
        // "admin@example.com"。修复后严格等值，子串必须 miss。
        let m = UserMatcherCondition::new(vec!["admin".into()]);
        let ctx = RoutingData::new().with_user("admin@example.com");
        assert!(!m.apply(&ctx), "严格等值下 'admin' 子串不应命中 'admin@example.com'");
        let full = RoutingData::new().with_user("admin");
        assert!(m.apply(&full), "全等仍是命中");
    }

    #[test]
    fn test_user_matcher_regex() {
        let m = UserMatcherCondition::new(vec!["regexp:^admin@".into()]);
        let hit = RoutingData::new().with_user("admin@x.com");
        let miss = RoutingData::new().with_user("user@x.com");
        assert!(m.apply(&hit));
        assert!(!m.apply(&miss));
    }

    #[test]
    fn test_user_matcher_empty_user() {
        let m = UserMatcherCondition::new(vec!["x".into()]);
        let empty = RoutingData::new();
        assert!(!m.apply(&empty));
    }

    #[test]
    fn test_user_matcher_bad_regexp_item_ignored() {
        // 对齐 Go condition.go:171 "Items of users slice with an invalid regexp
        // syntax are ignored"：坏正则项跳过，同列表其余项保留。
        let m = UserMatcherCondition::new(vec![
            "regexp:([bad".into(), // 编译失败 → 忽略
            "admin".into(),        // 字面项保留
        ]);
        let hit = RoutingData::new().with_user("admin");
        assert!(m.apply(&hit), "坏正则项不应阻断其余项匹配");
        let miss = RoutingData::new().with_user("anything");
        assert!(!m.apply(&miss));
    }

    #[test]
    fn test_user_matcher_regexp_prefix_needs_nonempty_body() {
        // Go len(user) > 7 门槛：恰好 "regexp:"（7 字符）按字面量处理，不空正则。
        let m = UserMatcherCondition::new(vec!["regexp:".into()]);
        let ctx = RoutingData::new().with_user("regexp:");
        assert!(m.apply(&ctx), "'regexp:' 本体按字面量等值匹配");
        let other = RoutingData::new().with_user("x");
        assert!(!m.apply(&other), "字面量 'regexp:' 不应匹配任意串（空正则会全匹配）");
    }

    // ── InboundTagMatcher ──

    #[test]
    fn test_inbound_tag_matcher() {
        let m = InboundTagMatcherCondition::new(vec!["tag1".into(), "tag2".into()]);
        let hit = RoutingData::new().with_inbound_tag("tag1");
        let miss = RoutingData::new().with_inbound_tag("other");
        assert!(m.apply(&hit));
        assert!(!m.apply(&miss));
    }

    /// yh01f-c 回归：空串条目 + 空 ctx tag 都不得命中（Go `NewInboundTagMatcher`
    /// / `Apply` 的双重防线）。旧实现 `[""]` 恒真 ⇒ gRPC `AddRule` 推 `[""]`
    /// 可绕过 JSON 侧校验，一条空条件规则命中全部流量。
    #[test]
    fn test_inbound_tag_matcher_ignores_empty_strings() {
        let m = InboundTagMatcherCondition::new(vec![String::new()]);
        assert!(!m.apply(&RoutingData::new()), "空 ctx tag 不得与空串条目相等命中");
        assert!(!m.apply(&RoutingData::new().with_inbound_tag("in0")));
        // 空串与真实 tag 混排：只保留真实 tag 的语义。
        let m2 = InboundTagMatcherCondition::new(vec![String::new(), "in0".into()]);
        assert!(m2.apply(&RoutingData::new().with_inbound_tag("in0")));
        assert!(!m2.apply(&RoutingData::new().with_inbound_tag("in1")));
    }

    // ── ProtocolMatcher ──

    #[test]
    fn test_protocol_matcher_prefix() {
        let m = ProtocolMatcherCondition::new(vec!["http".into(), "tls".into()]);
        let hit1 = RoutingData::new().with_protocol("http/1.1");
        let hit2 = RoutingData::new().with_protocol("tls/1.3");
        let miss = RoutingData::new().with_protocol("tcp");
        assert!(m.apply(&hit1));
        assert!(m.apply(&hit2));
        assert!(!m.apply(&miss));
    }

    /// yh01f-c 回归：空串前缀恒真（`starts_with("")`）必须被构造期剔除，
    /// 且 ctx 无 protocol 时不命中（Go `NewProtocolMatcher` / `Apply`）。
    #[test]
    fn test_protocol_matcher_ignores_empty_prefix() {
        let m = ProtocolMatcherCondition::new(vec![String::new()]);
        assert!(!m.apply(&RoutingData::new().with_protocol("http/1.1")));
        assert!(!m.apply(&RoutingData::new()), "空 ctx protocol 不得命中");
    }

    // ── AttributeMatcher ──

    #[test]
    fn test_attribute_matcher_match() {
        let mut attrs = HashMap::new();
        attrs.insert(":path".into(), "/api/.*".into());
        let m = AttributeMatcherCondition::new(attrs).unwrap();
        let mut ctx_attrs = HashMap::new();
        ctx_attrs.insert(":path".into(), "/api/v1".into());
        let hit = RoutingData::new().with_attributes(ctx_attrs);
        assert!(m.apply(&hit));
    }

    #[test]
    fn test_attribute_matcher_missing_key() {
        let mut attrs = HashMap::new();
        attrs.insert(":path".into(), ".*".into());
        let m = AttributeMatcherCondition::new(attrs).unwrap();
        let ctx = RoutingData::new();
        assert!(!m.apply(&ctx));
    }

    #[test]
    fn test_attribute_matcher_case_insensitive_keys() {
        // 对齐 Go `AttributeMatcher.Match` (condition.go:269-280)：
        // 配置 key 与 ctx attribute key 两侧 ToLower 后比对。
        let mut attrs = HashMap::new();
        // 配置写成大写，ctx 用小写；两侧仍能匹配。
        attrs.insert(":PATH".into(), "/api/.*".into());
        let m = AttributeMatcherCondition::new(attrs).unwrap();
        let mut ctx_attrs = HashMap::new();
        ctx_attrs.insert(":path".into(), "/api/v1".into());
        let hit = RoutingData::new().with_attributes(ctx_attrs);
        assert!(m.apply(&hit), "key 大小写差异下应仍命中（两侧 ToLower 等价）");

        // 反向：配置小写，ctx 大写，也匹配。
        let mut attrs2 = HashMap::new();
        attrs2.insert(":path".into(), "/api/.*".into());
        let m2 = AttributeMatcherCondition::new(attrs2).unwrap();
        let mut ctx_attrs2 = HashMap::new();
        ctx_attrs2.insert(":PATH".into(), "/api/v1".into());
        let hit2 = RoutingData::new().with_attributes(ctx_attrs2);
        assert!(m2.apply(&hit2));

        // value 不匹配正则时即便 key 命中也应 fail。
        let mut attrs3 = HashMap::new();
        attrs3.insert(":Path".into(), "/api/.*".into());
        let m3 = AttributeMatcherCondition::new(attrs3).unwrap();
        let mut ctx_attrs3 = HashMap::new();
        ctx_attrs3.insert(":path".into(), "/static/file".into());
        let miss = RoutingData::new().with_attributes(ctx_attrs3);
        assert!(!m3.apply(&miss));
    }

    /// GH #12：非 ASCII ctx key 走折叠路径时同样命中（与 Go ToLower 临时 map 同形）。
    #[test]
    fn test_attribute_matcher_non_ascii_key_folds() {
        let mut attrs = HashMap::new();
        attrs.insert("x-tag".into(), "v[0-9]+".into());
        let m = AttributeMatcherCondition::new(attrs).unwrap();
        // 含大写（触发折叠路径）但折叠后 == pattern key。
        let mut ctx_attrs = HashMap::new();
        ctx_attrs.insert("X-Tag".into(), "v42".into());
        assert!(m.apply(&RoutingData::new().with_attributes(ctx_attrs)));
        // 折叠路径下 value 不匹配 ⇒ 不命中。
        let mut ctx_attrs2 = HashMap::new();
        ctx_attrs2.insert("X-Tag".into(), "nope".into());
        assert!(!m.apply(&RoutingData::new().with_attributes(ctx_attrs2)));
    }

    // ── ProcessNameMatcher ──

    /// o6mit：进程名 = `/proc/<pid>/exe` 的 basename（Go `FindProcess` 语义），
    /// 不取可变的 comm 名。
    #[test]
    fn test_proc_name_from_exe_basename() {
        assert_eq!(proc_parse::proc_name_from_exe("/usr/bin/nginx"), "nginx");
        assert_eq!(proc_parse::proc_name_from_exe("/x"), "x");
        assert_eq!(proc_parse::proc_name_from_exe("relative"), "relative");
        assert_eq!(proc_parse::proc_name_from_exe(""), "");
        // 空串时 Go 侧 nameSplit 取最后一段也为空；read_process_info 的
        // comm 回退由 read_process_info 自己处理（Linux-only，不在本测试面）。
    }

    /// GH #19：Linux 进程名与路由匹配取 `/proc/<pid>/exe` 的 basename，而非可被
    /// 改写/15 字节截断的 `/proc/<pid>/comm`。子进程把 comm 改到 15 字节上限后，
    /// 以 exe basename 的规则必须命中、以 comm 的规则不得命中。
    #[cfg(target_os = "linux")]
    #[test]
    fn test_linux_process_name_uses_exe_basename_not_mutable_comm() {
        use std::{io::BufRead, process::Stdio};

        const CHILD_ENV: &str = "XRAY_ROUTER_LINUX_COMM_E2E_CHILD";
        // 子进程 libtest 过滤器用短名（不带 --exact：--exact 需完整模块路径）。
        const TEST_NAME: &str = "test_linux_process_name_uses_exe_basename_not_mutable_comm";
        if std::env::var_os(CHILD_ENV).is_some() {
            // 15 字节 = TASK_COMM_LEN-1 上限，与测试二进制 exe basename 不同。
            std::fs::write("/proc/self/comm", b"worker-comm-123").expect("write /proc/self/comm");
            let comm = std::fs::read_to_string("/proc/self/comm").expect("read comm");
            let ready = format!("COMM_READY={}\n", comm.trim_end());
            std::io::Write::write_all(&mut std::io::stdout(), ready.as_bytes())
                .expect("write ready line");
            std::thread::sleep(std::time::Duration::from_secs(30));
            return;
        }

        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let mut child = ChildGuard(
            std::process::Command::new(std::env::current_exe().expect("current_exe"))
                .args([TEST_NAME, "--nocapture"])
                .env(CHILD_ENV, "1")
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn child test process"),
        );
        let mut lines =
            std::io::BufReader::new(child.0.stdout.take().expect("child stdout")).lines();
        let comm = loop {
            let line = lines.next().expect("child ready line").expect("read line");
            if let Some(rest) = line.strip_prefix("COMM_READY=") {
                break rest.to_string();
            }
        };
        let pid = child.0.id();
        let exe_path = std::fs::read_link(format!("/proc/{pid}/exe"))
            .expect("readlink child exe")
            .to_string_lossy()
            .into_owned();
        let expected = proc_parse::proc_name_from_exe(&exe_path);
        let info = proc_linux::read_process_info(pid).expect("read child process info");
        assert_eq!(info.pid, pid);
        assert_eq!(info.name, expected, "进程名必须取 exe basename（GH #19）");
        assert_ne!(info.name, comm, "不得使用可变的 comm 作为匹配名");
        assert_eq!(info.exe_path, exe_path);
        assert_eq!(comm.len(), 15, "comm 应处于 15 字节截断上限: {comm:?}");

        let by_exe = ProcessNameMatcherCondition::new(vec![expected.clone()]);
        assert!(by_exe.matches_info(&info), "exe basename rule must match");
        let by_comm = ProcessNameMatcherCondition::new(vec![comm.clone()]);
        assert!(!by_comm.matches_info(&info), "comm must not satisfy process name rule");
    }

    #[test]
    fn test_process_name_matcher_config_parsing() {
        // 对齐 Go condition.go:304-331 合法形态：精确 "xray/"（→当前 exe 全路径）、
        // 精确 "self/"（仅置 match_xray_self）、"/" 结尾 → 目录、裸名 → 裁 ".exe"。
        let m = ProcessNameMatcherCondition::new(vec![
            "plain".into(),
            "xray/".into(),
            "self/".into(),
            "folder/".into(),
            "curl.exe".into(),
        ]);
        assert_eq!(m.process_names, vec!["plain".to_string(), "curl".to_string()]);
        assert_eq!(m.folders, vec!["folder/".to_string()]);
        assert!(m.match_xray_self, "self/ 必须只置 match_xray_self，不产生进程名");
        assert_eq!(m.abs_paths.len(), 1, "xray/ 替换为当前可执行文件全路径");
        assert!(m.abs_paths[0].contains('/'), "xray/ 产生的路径必须已 ToSlash 归一");
    }

    /// `parse_original_target_dest`：tcp/udp 前缀 + SocketAddr 才有 IP 形态；
    /// 域名、无前缀、畸形端口、None 均无。
    #[test]
    fn test_parse_original_target_dest() {
        assert_eq!(
            parse_original_target_dest(Some("tcp:203.0.113.9:443")),
            Some((IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 443))
        );
        assert_eq!(
            parse_original_target_dest(Some("udp:[2001:db8::1]:53")),
            Some((IpAddr::V6("2001:db8::1".parse().unwrap()), 53))
        );
        assert_eq!(parse_original_target_dest(Some("tcp:example.com:443")), None);
        assert_eq!(parse_original_target_dest(Some("203.0.113.9:443")), None);
        assert_eq!(parse_original_target_dest(Some("tcp:203.0.113.9:99999")), None);
        assert_eq!(parse_original_target_dest(None), None);
    }

    /// Go 43b357a1：process 查找的目标端点**优先取 OriginalTarget**（嗅探改写
    /// 域名前的原始 dst），而非已解析 target_ips；原始目标缺失/为域名时回落
    /// 已解析首项（桌面平台 FindProcess 不消费 dest，回落只为 Android 形态
    /// finder 兜底）。
    #[test]
    fn test_process_matcher_prefers_original_target_dest() {
        let m = ProcessNameMatcherCondition::new(vec!["app".into()]);
        let base = || {
            RoutingData::new()
                .with_network(Network::TCP)
                .with_source_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
                .with_source_port(Port::new(5000))
                .with_target_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
                .with_target_port(Port::new(8443))
        };

        // 原始目标 203.0.113.9:443 ≠ 已解析 192.0.2.1:8443 ⇒ 必须用前者。
        let ctx = base().with_original_target("tcp:203.0.113.9:443");
        let seen = std::cell::RefCell::new(Vec::new());
        let hit = m.apply_with(&ctx, |_, _, _, dest| {
            seen.borrow_mut().push(dest);
            Some(ProcessInfo { name: "app".into(), exe_path: String::new(), pid: 1 })
        });
        assert!(hit);
        assert_eq!(
            seen.into_inner(),
            vec![Some((IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 443))],
            "必须用 OriginalTarget 而非已解析目标"
        );

        // 无 OriginalTarget ⇒ 回落已解析目标首项。
        let ctx = base();
        let seen = std::cell::RefCell::new(Vec::new());
        m.apply_with(&ctx, |_, _, _, dest| {
            seen.borrow_mut().push(dest);
            Some(ProcessInfo { name: "app".into(), exe_path: String::new(), pid: 2 })
        });
        assert_eq!(seen.into_inner(), vec![Some((IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8443))],);

        // 原始目标是域名（无 IP 形态）⇒ 回落已解析目标首项。
        let ctx = base().with_original_target("tcp:example.com:443");
        let seen = std::cell::RefCell::new(Vec::new());
        m.apply_with(&ctx, |_, _, _, dest| {
            seen.borrow_mut().push(dest);
            Some(ProcessInfo { name: "app".into(), exe_path: String::new(), pid: 3 })
        });
        assert_eq!(seen.into_inner(), vec![Some((IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8443))],);
    }
    #[test]
    fn test_process_name_matcher_apply_no_source_returns_false() {
        // 无源 IP 时 find_process 无法查找，apply 返回 false
        let m = ProcessNameMatcherCondition::new(vec!["x".into()]);
        let ctx = RoutingData::new();
        assert!(!m.apply(&ctx));
    }

    // ── Android process finder provider（GH #17）──

    /// 全局注册表测试隔离：串行化 + 前后清空（registry 是进程级 static）。
    static FINDER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct FinderTestGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl FinderTestGuard {
        fn acquire() -> Self {
            let lock = FINDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            clear_android_process_finder();
            Self { _lock: lock }
        }
    }

    impl Drop for FinderTestGuard {
        fn drop(&mut self) {
            clear_android_process_finder();
        }
    }

    fn sample_process_query() -> ProcessQuery {
        ProcessQuery {
            network: Network::TCP,
            source_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            source_port: 8080,
            dest: Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 443)),
        }
    }

    #[test]
    fn test_android_process_finder_registered_and_lookup() {
        let _guard = FinderTestGuard::acquire();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<ProcessQuery>::new()));
        let seen_in = Arc::clone(&seen);
        register_android_process_finder(Arc::new(
            move |query: &ProcessQuery| -> Result<Option<ProcessInfo>, ProcessFinderError> {
                seen_in.lock().unwrap().push(*query);
                Ok(Some(ProcessInfo {
                    name: "com.example.app".into(),
                    exe_path: "/data/app/com.example.app/base.apk".into(),
                    pid: 4242,
                }))
            },
        ));
        let query = sample_process_query();
        let info = find_process_with_provider(&query).expect("registered provider should hit");
        assert_eq!(info.pid, 4242);
        assert_eq!(info.name, "com.example.app");
        // Go parity: provider 收到完整端点元组（含原始 dest）。
        assert_eq!(seen.lock().unwrap().as_slice(), &[query]);
    }

    #[test]
    fn test_android_process_finder_replacement_replaces_previous() {
        let _guard = FinderTestGuard::acquire();
        register_android_process_finder(Arc::new(
            |_q: &ProcessQuery| -> Result<Option<ProcessInfo>, ProcessFinderError> {
                Ok(Some(ProcessInfo { name: "old".into(), exe_path: String::new(), pid: 1 }))
            },
        ));
        register_android_process_finder(Arc::new(
            |_q: &ProcessQuery| -> Result<Option<ProcessInfo>, ProcessFinderError> {
                Ok(Some(ProcessInfo { name: "new".into(), exe_path: String::new(), pid: 2 }))
            },
        ));
        let query = sample_process_query();
        let info = find_process_with_provider(&query).expect("replacement provider should hit");
        assert_eq!(info.name, "new", "last registration wins（Go RegisterAndroidProcessFinder）");
    }

    #[test]
    fn test_android_process_finder_unregistered_returns_none() {
        let _guard = FinderTestGuard::acquire();
        let query = sample_process_query();
        assert!(
            find_process_with_provider(&query).is_none(),
            "未安装 provider ⇒ fail-closed 返回 None（诊断另走 tracing::error）"
        );
    }

    #[test]
    fn test_android_process_finder_no_match_returns_none() {
        let _guard = FinderTestGuard::acquire();
        register_android_process_finder(Arc::new(
            |_q: &ProcessQuery| -> Result<Option<ProcessInfo>, ProcessFinderError> { Ok(None) },
        ));
        let query = sample_process_query();
        assert!(find_process_with_provider(&query).is_none(), "Ok(None) = 普通无匹配");
    }

    #[test]
    fn test_android_process_finder_error_fails_closed() {
        let _guard = FinderTestGuard::acquire();
        register_android_process_finder(Arc::new(
            |_q: &ProcessQuery| -> Result<Option<ProcessInfo>, ProcessFinderError> {
                Err(ProcessFinderError::PermissionDenied("no app lookup permission".into()))
            },
        ));
        let query = sample_process_query();
        assert!(find_process_with_provider(&query).is_none(), "provider Err ⇒ fail-closed");
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "并发查找 host fixture：测试内短生命周期线程，全部 join 后无残留"
    )]
    fn test_android_process_finder_concurrent_lookup() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let _guard = FinderTestGuard::acquire();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_in = Arc::clone(&hits);
        register_android_process_finder(Arc::new(
            move |q: &ProcessQuery| -> Result<Option<ProcessInfo>, ProcessFinderError> {
                hits_in.fetch_add(1, Ordering::Relaxed);
                Ok(Some(ProcessInfo {
                    name: "concurrent".into(),
                    exe_path: String::new(),
                    pid: u32::from(q.source_port),
                }))
            },
        ));
        let query = sample_process_query();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(move || {
                    for _ in 0..64 {
                        let info = find_process_with_provider(&query)
                            .expect("concurrent lookup should hit");
                        assert_eq!(info.pid, u32::from(query.source_port));
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("lookup thread panicked");
        }
        assert_eq!(hits.load(Ordering::Relaxed), 8 * 64);
    }

    /// Host fixture：注册 provider 后 process 规则按 provider 返回值命中；
    /// 未注册时同一条件 fail-closed 不命中（不回落 Linux `/proc` 假设）。
    #[test]
    fn test_android_process_finder_registered_selects_process_rule() {
        let _guard = FinderTestGuard::acquire();
        let matcher = ProcessNameMatcherCondition::new(vec!["com.example.app".into()]);
        let ctx = RoutingData::new()
            .with_network(Network::TCP)
            .with_source_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
            .with_source_port(Port::new(8080));
        let lookup =
            |network: Network, source_ip: IpAddr, source_port: u16, dest: Option<(IpAddr, u16)>| {
                find_process_with_provider(&ProcessQuery { network, source_ip, source_port, dest })
            };
        assert!(!matcher.apply_with(&ctx, lookup), "未注册 provider ⇒ 条件不命中");

        register_android_process_finder(Arc::new(
            |_q: &ProcessQuery| -> Result<Option<ProcessInfo>, ProcessFinderError> {
                Ok(Some(ProcessInfo {
                    name: "com.example.app".into(),
                    exe_path: String::new(),
                    pid: 4242,
                }))
            },
        ));
        assert!(matcher.apply_with(&ctx, lookup), "注册 provider 后 process 规则应命中");
    }

    #[test]
    fn test_go_os_name_maps_to_go_goos() {
        // Go runtime.GOOS 名：macOS 是 darwin（Rust 的 "macos" 在 Go 侧不存在）
        assert_eq!(go_os_name("macos"), "darwin");
        // 两边同名的平台原样保留
        for same in ["windows", "linux", "freebsd", "android", "ios", "openbsd", "netbsd"] {
            assert_eq!(go_os_name(same), same);
        }
    }

    #[test]
    fn test_local_os_matcher_matches_runtime_goos() {
        // Go a12801c1 condition_test.go TestLocalOSMatcher：候选含 runtime.GOOS → true
        let goos = go_os_name(std::env::consts::OS);
        let m = LocalOsMatcherCondition::new(&[goos.to_string(), "other".into()]);
        let ctx = RoutingData::new();
        assert!(m.apply(&ctx), "候选 {goos} 须命中本机 GOOS");
    }

    #[test]
    fn test_local_os_matcher_darwin_name_only_matches_on_macos() {
        let ctx = RoutingData::new();
        // 规则里写 Go 侧名字 "darwin"：只在 macOS 命中，其他平台不得误命中
        let darwin = LocalOsMatcherCondition::new(&["darwin".to_string()]);
        assert_eq!(darwin.apply(&ctx), cfg!(target_os = "macos"));
        // Go GOOS 表里没有 "macos"（那是 Rust 的名字）⇒ 任何平台都不得命中，与 Go 一致
        let rust_name = LocalOsMatcherCondition::new(&["macos".to_string()]);
        assert!(!rust_name.apply(&ctx), "Go GOOS 无 \"macos\"，不得命中");
    }

    #[test]
    fn test_local_os_rule_darwin_at_config_entry() {
        // 真实配置 `local_os: ["darwin"]` 经 proto 规则构建入口求值（GH #18）：
        // 修复前 macOS 上这里恒 false，修复后与 Go 一致 = 在 macOS 命中。
        let proto = xray_proto::xray::app::router::RoutingRule {
            local_os: vec!["darwin".into()],
            ..Default::default()
        };
        let cond = crate::rule::build_condition(&proto, None).expect("local_os 规则应构建成功");
        assert_eq!(cond.apply(&RoutingData::new()), cfg!(target_os = "macos"));
    }

    #[test]
    fn test_local_os_matcher_case_insensitive() {
        // Go strings.EqualFold：大小写不敏感（"Windows"/"LINUX" 等文档写法均可）
        let upper = go_os_name(std::env::consts::OS).to_uppercase();
        let m = LocalOsMatcherCondition::new(std::slice::from_ref(&upper));
        let ctx = RoutingData::new();
        assert!(m.apply(&ctx), "候选 {upper} 须命中本机 GOOS");
    }

    #[test]
    fn test_local_os_matcher_other_os_misses() {
        // 其余 OS 名不命中（缓存于构造期，apply 恒 false）
        let wrong = if std::env::consts::OS == "windows" { "darwin" } else { "windows" };
        let m = LocalOsMatcherCondition::new(&[wrong.to_string()]);
        let ctx = RoutingData::new();
        assert!(!m.apply(&ctx));
    }

    #[test]
    fn test_process_name_matcher_matches_info_by_name() {
        let m = ProcessNameMatcherCondition::new(vec!["test_proc".into()]);
        let info =
            ProcessInfo { name: "test_proc".to_string(), exe_path: String::new(), pid: 1234 };
        assert!(m.matches_info(&info));
    }

    #[test]
    fn test_process_name_matcher_matches_info_by_abs_path() {
        // Go 语义：无前缀且含分隔符 → 绝对路径集；info 侧 exe_path 反斜杠仅 Windows
        // 归一为 slash（Go `filepath.ToSlash`；Unix 上 `\` 是合法文件名字符，不转换）。
        let m = ProcessNameMatcherCondition::new(vec!["C:/xray.exe".into()]);
        let info = ProcessInfo {
            name: "xray".to_string(),
            exe_path: "C:/xray.exe".to_string(),
            pid: 5678,
        };
        assert!(m.matches_info(&info));
        let win_info = ProcessInfo {
            name: "xray.exe".to_string(),
            exe_path: "C:\\xray.exe".to_string(),
            pid: 5679,
        };
        assert_eq!(
            m.matches_info(&win_info),
            cfg!(windows),
            "Windows 原生路径 + .exe 进程名只在 Windows 上归一后命中"
        );
    }

    #[test]
    fn test_process_name_matcher_matches_info_by_folder() {
        let m = ProcessNameMatcherCondition::new(vec!["C:/bin/".into()]);
        let info = ProcessInfo {
            name: "app".to_string(),
            exe_path: "C:/bin/app.exe".to_string(),
            pid: 9999,
        };
        assert!(m.matches_info(&info));
    }

    #[test]
    fn test_process_name_matcher_no_match() {
        let m = ProcessNameMatcherCondition::new(vec!["other".into()]);
        let info = ProcessInfo {
            name: "myapp".to_string(),
            exe_path: "/usr/bin/myapp".to_string(),
            pid: 100,
        };
        assert!(!m.matches_info(&info));
    }

    /// Go `filepath.ToSlash` 双平台语义：Windows 把 `\` 换成 `/`；Unix 上 `\` 是合法文件名字符，
    /// 原样保留。
    #[test]
    fn test_to_slash_converts_separators_only_on_windows() {
        assert_eq!(to_slash("C:\\Windows\\curl.exe", true), "C:/Windows/curl.exe");
        assert_eq!(to_slash("C:\\Windows\\curl.exe", false), "C:\\Windows\\curl.exe");
        assert_eq!(to_slash("/usr/bin/curl", true), "/usr/bin/curl");
    }

    /// Unix 上配置项的反斜杠是文件名的一部分：`my\app` 仍是**进程名**（不含 `/`），不得被
    /// 换成 `my/app` 而落进绝对路径集；目录前缀同理；info 侧 exe 路径里的反斜杠也原样参与比较。
    #[cfg(not(windows))]
    #[test]
    fn test_process_name_matcher_keeps_backslashes_on_unix() {
        let m = ProcessNameMatcherCondition::new(vec!["my\\app".into(), "/opt/my\\app/".into()]);
        assert_eq!(m.process_names, vec!["my\\app".to_string()]);
        assert_eq!(m.folders, vec!["/opt/my\\app/".to_string()]);
        assert!(m.abs_paths.is_empty(), "反斜杠不得被换成 / 而归入绝对路径集");
        let info = ProcessInfo {
            name: "my\\app".to_string(),
            exe_path: "/opt/my\\app/my\\app".to_string(),
            pid: 1,
        };
        assert!(m.matches_info(&info));
    }

    /// Unix 真实场景差异：规则目录 `/opt/a\b/`（名字里带反斜杠的一级目录）不得误命中
    /// `/opt/a/b/x`（真实的多级目录）。修复前两侧都被无条件换成 `/`，会跨目录误匹配。
    #[cfg(not(windows))]
    #[test]
    fn test_process_name_matcher_backslash_folder_does_not_match_slash_dirs_on_unix() {
        let m = ProcessNameMatcherCondition::new(vec!["/opt/a\\b/".into()]);
        let info =
            ProcessInfo { name: "x".to_string(), exe_path: "/opt/a/b/x".to_string(), pid: 1 };
        assert!(!m.matches_info(&info), "字面反斜杠目录 ≠ 多级 slash 目录");
    }

    // ── find_process / proc_parse ──

    #[test]
    fn test_parse_hex_ip_v4_loopback() {
        // /proc/net/tcp 中 127.0.0.1 的 hex（小端 u32）= "0100007F"
        assert_eq!(
            proc_parse::parse_hex_ip("0100007F"),
            Some(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
    }

    #[test]
    fn test_parse_hex_ip_v4_any() {
        // 192.168.1.100 → 小端 u32 hex
        assert_eq!(
            proc_parse::parse_hex_ip("6401A8C0"),
            Some(std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)))
        );
    }

    #[test]
    fn test_parse_hex_ip_v6_loopback() {
        // ::1 在 /proc/net/tcp6 = 4 个小端 u32 字，末字 = htonl(1) = "01000000"
        assert_eq!(
            proc_parse::parse_hex_ip("00000000000000000000000001000000"),
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        );
    }

    #[test]
    fn test_parse_hex_ip_invalid() {
        assert_eq!(proc_parse::parse_hex_ip("XYZ"), None);
        assert_eq!(proc_parse::parse_hex_ip("123"), None); // 长度非 8/32
    }

    /// 大端主机（s390x 等）上内核把 `127.0.0.1` 打成 `7F000001`——每个 u32 字按**本机序**
    /// 打印（Go `formatProcNetAddress` 用 `binary.NativeEndian`）。硬编码小端会把它解成
    /// `1.0.0.127`，进程反查永远对不上源地址。
    #[test]
    fn test_parse_hex_ip_big_endian_host_vector() {
        assert_eq!(
            proc_parse::parse_hex_ip_in_byte_order("7F000001", true),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            proc_parse::parse_hex_ip_in_byte_order("C0A80164", true),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)))
        );
        // ::1：前三个字为 0，末字按大端序 = 00000001
        assert_eq!(
            proc_parse::parse_hex_ip_in_byte_order("00000000000000000000000000000001", true),
            Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        );
    }

    /// 与 Go `formatProcNetAddress` 互逆：IP 字节每 4 字节按本机序读成 u32 再 `%08X`。
    #[test]
    fn test_parse_hex_ip_inverts_go_format_proc_net_address() {
        fn go_format_proc_net_address(octets: &[u8]) -> String {
            use std::fmt::Write as _;

            let mut hex = String::new();
            for chunk in octets.chunks_exact(4) {
                write!(hex, "{:08X}", u32::from_ne_bytes(chunk.try_into().unwrap())).unwrap();
            }
            hex
        }
        for ip in [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(192, 168, 1, 100),
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::BROADCAST,
        ] {
            assert_eq!(
                proc_parse::parse_hex_ip(&go_format_proc_net_address(&ip.octets())),
                Some(IpAddr::V4(ip))
            );
        }
        for ip in [
            std::net::Ipv6Addr::LOCALHOST,
            "2001:db8::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "ff02::1:ff00:1".parse().unwrap(),
        ] {
            assert_eq!(
                proc_parse::parse_hex_ip(&go_format_proc_net_address(&ip.octets())),
                Some(IpAddr::V6(ip))
            );
        }
    }

    /// Go `os.ReadDir("/proc")` 语义：目录项按文件名**逐字节升序**扫描——不是 readdir 返回的
    /// PID 数值序（`"100" < "12" < "7"`）；非数值目录名跳过。
    #[test]
    fn test_pids_in_name_order_sorts_by_name_bytes() {
        let names = vec!["7".into(), "self".into(), "12".into(), "100".into(), "net".into()];
        assert_eq!(proc_parse::pids_in_name_order(names).collect::<Vec<_>>(), [100, 12, 7]);
    }

    #[test]
    fn test_parse_socket_line_established() {
        // local=127.0.0.1:8080(0x1F90)，inode=12345
        let line = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 \
                    00:00000000 00000000     0        0 12345 1 0000000000000000";
        let (ip, port, inode) = proc_parse::parse_socket_line(line).expect("应解析成功");
        assert_eq!(ip, std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(port, 8080);
        assert_eq!(inode, 12345);
    }

    #[test]
    fn test_parse_socket_line_zero_inode_skipped() {
        // inode=0（TIME_WAIT 等无属主 socket）应返回 None
        let line = "   1: 0100007F:0050 00000000:0000 06 00000000:00000000 \
                    00:00000000 00000000     0        0 0 1 0000000000000000";
        assert!(proc_parse::parse_socket_line(line).is_none());
    }

    #[test]
    fn test_find_process_resolves_self_connection() {
        // 建立一条本进程的 loopback 连接，验证 find_process 能反查到本进程 PID。
        // 仅在已实现平台（linux/windows）强校验；其他平台恒返回 None。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let local = client.local_addr().unwrap();
        // accept 完成 3 次握手，确保连接进入 ESTABLISHED
        let server = listener.accept().ok();

        // 连接表更新可能有微小延迟，重试若干次。
        let mut info = None;
        for _ in 0..20 {
            info = find_process(Network::TCP, local.ip(), local.port(), None);
            if info.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // 进程反查已实现平台（linux/windows/macos）强校验；其余平台恒 None。
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        {
            let info = info.expect("find_process 应能解析本进程 loopback 连接");
            assert_eq!(info.pid, std::process::id(), "应解析到本测试进程");
            assert!(!info.name.is_empty(), "进程名不应为空");
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            assert!(info.is_none(), "未支持平台应返回 None（对齐 Go）");
        }

        drop(server);
        drop(client);
    }

    /// 端到端：**另一个进程**持有真实 UDP socket ⇒ UDP 反查到该进程的 PID 与名字。
    ///
    /// 子进程 = 本测试二进制自身（同一测试函数按环境变量分流），不依赖 python/lsof，
    /// 覆盖完整链路：Linux（`/proc/net/udp` 取 inode → `/proc/*/fd` 跨进程反查 PID，
    /// Go `find_process_linux.go:104-176`）/ Windows（`GetExtendedUdpTable` 由表直出
    /// PID，Go `find_process_windows.go`）。子进程绑**通配地址** `0.0.0.0:0`——
    /// UDP socket 常态，精确地址必然对不上，只能靠端口回落命中（Linux：
    /// Go 12b7f85d 的 `portFallback`；Windows：首包前绑 `0.0.0.0` 的兜底）。
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn test_find_process_resolves_udp_socket_in_other_process() {
        use std::{io::BufRead, process::Stdio};

        const CHILD_ENV: &str = "XRAY_ROUTER_UDP_E2E_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            // 子进程：绑真实 UDP socket（通配地址），输出端口后存活等父进程杀掉。
            // 直写 stdout 而非 println!（crate 级 deny(clippy::print_stdout)）。
            let sock = std::net::UdpSocket::bind("0.0.0.0:0").expect("子进程绑定 UDP");
            let port = sock.local_addr().expect("取端口").port();
            std::io::Write::write_all(
                &mut std::io::stdout(),
                format!("UDP_E2E_PORT={port}\n").as_bytes(),
            )
            .expect("输出端口");
            std::thread::sleep(std::time::Duration::from_secs(60));
            return;
        }

        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--nocapture", "test_find_process_resolves_udp_socket_in_other_process"])
            .env(CHILD_ENV, "1")
            .stdout(Stdio::piped())
            .spawn()
            .expect("应能启动子进程");
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let port: u16 = loop {
            let line = lines.next().expect("子进程应打印端口").expect("读子进程输出");
            if let Some(rest) = line.strip_prefix("UDP_E2E_PORT=") {
                break rest.trim().parse().expect("端口应为十进制数字");
            }
        };

        let ip = std::net::IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut info = None;
        for _ in 0..50 {
            info = find_process(Network::UDP, ip, port, None);
            if info.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let child_pid = child.id();
        let _ = child.kill();
        let _ = child.wait();

        let info = info.expect("应反查到持有该 UDP socket 的子进程");
        assert_eq!(info.pid, child_pid, "应解析到子进程 PID");
        assert!(!info.name.is_empty(), "子进程名不应为空");

        // 子进程已退出 ⇒ 该端口无属主，必须明确返回 None（不静默取别的 socket）。
        let mut released = false;
        for _ in 0..50 {
            if find_process(Network::UDP, ip, port, None).is_none() {
                released = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(released, "子进程退出后同端口应无属主 ⇒ None");
    }

    // ── Linux UDP process 条件（Go 12b7f85d「Routing: Fix Linux UDP `process`」）──

    /// `/proc/net/udp` 表样例（表头 + 两行 socket）。
    ///
    /// 行格式与 `/proc/net/tcp` 同序（Go 对 tcp/udp 共用 `fields[1]`/`fields[9]`）。
    /// 第 1 行 local = `0100007F:1F90`（127.0.0.1:8080）；第 2 行 local =
    /// `00000000:0050`（通配地址 0.0.0.0:80）——UDP socket 常绑通配地址，
    /// 精确 local 地址对不上，只能按端口回落（Go `portFallback`）。
    const UDP_TABLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
         0: 0100007F:1F90 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000\n\
         1: 00000000:0050 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000\n";

    /// `/proc/net/udp6` 表样例（local = `::1`）。
    const UDP6_TABLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
         0: 00000000000000000000000001000000:1F91 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 33333 1 0000000000000000\n";

    /// UDP 精确命中：local 地址 == (源 IP, 源端口)。
    #[test]
    fn test_find_inode_in_tables_udp_exact_match() {
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let inode = proc_parse::find_inode_in_tables(&[UDP_TABLE], ip, 8080, true)
            .expect("应精确命中 127.0.0.1:8080");
        assert_eq!(inode, 11111);
    }

    /// UDP 端口回落命中：local 地址为通配地址（0.0.0.0）+ 同端口。
    /// Go 12b7f85d 的核心修复点（UDP socket 绑通配地址时精确匹配必然失败）。
    #[test]
    fn test_find_inode_in_tables_udp_wildcard_port_fallback() {
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        // 源端口 80 ⇒ local 0.0.0.0:80 通配行命中（inode 22222）。
        let inode = proc_parse::find_inode_in_tables(&[UDP_TABLE], ip, 80, true)
            .expect("应按通配地址 + 端口回落命中");
        assert_eq!(inode, 22222);
    }

    /// 回落**仅在允许时**生效（TCP 路径不允许回落，Go 只给 udp 设 portFallback）。
    #[test]
    fn test_find_inode_in_tables_no_fallback_when_disallowed() {
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(
            proc_parse::find_inode_in_tables(&[UDP_TABLE], ip, 80, false).is_none(),
            "不允许回落时不得命中通配行"
        );
    }

    /// 未命中：表中无对应 local endpoint ⇒ None（不静默取错 socket）。
    #[test]
    fn test_find_inode_in_tables_no_match_returns_none() {
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(proc_parse::find_inode_in_tables(&[UDP_TABLE], ip, 9999, true).is_none());
    }

    /// 两张表都查（Go `procFiles` 列表：udp + udp6）。
    #[test]
    fn test_find_inode_in_tables_scans_both_udp_tables() {
        let ip = std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let inode = proc_parse::find_inode_in_tables(&[UDP_TABLE, UDP6_TABLE], ip, 8081, true)
            .expect("udp6 表中的 ::1:8081 应命中");
        assert_eq!(inode, 33333);
    }

    /// 精确命中优先于端口回落（Go：精确命中先 return，回落只作兜底）。
    #[test]
    fn test_find_inode_in_tables_exact_match_beats_fallback() {
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        // 同一端口既出现在通配行也出现在精确行 ⇒ 取精确行。
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: 00000000:1F90 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000\n\
             1: 0100007F:1F90 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 44444 1 0000000000000000\n";
        let inode =
            proc_parse::find_inode_in_tables(&[table], ip, 8080, true).expect("精确行应命中");
        assert_eq!(inode, 44444, "精确匹配优先于端口回落");
    }

    /// Go 36112cd8：local endpoint 候选形态——v4 源 = v4-mapped(32hex, v6 表) +
    /// v4(8hex, v4 表) 双候选；v6 源只有原样 v6。
    #[test]
    fn test_proc_lookup_targets_dual_hex_for_v4_source() {
        let v4 = Ipv4Addr::new(127, 0, 0, 1);
        let (files, targets) = proc_parse::proc_lookup_targets(IpAddr::V4(v4));
        assert_eq!(files, &["/proc/net/tcp", "/proc/net/tcp6"]);
        assert_eq!(targets, vec![IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()), IpAddr::V4(v4)]);
        let v6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
        let (files, targets) = proc_parse::proc_lookup_targets(IpAddr::V6(v6));
        assert_eq!(files, &["/proc/net/tcp6"]);
        assert_eq!(targets, vec![IpAddr::V6(v6)]);
    }

    /// Go 36112cd8 核心场景：Java/.NET 的 IPv6 socket 以 v4-mapped 形态（32-hex）
    /// 记录在 tcp6 表，tcp 表（8-hex）查不到——v4 源必须双 hex 候选同扫两张表。
    #[test]
    fn test_find_inode_in_tables_any_matches_mapped_v4_in_tcp6() {
        // tcp 表：127.0.0.1:8080（8-hex）；tcp6 表：::ffff:127.0.0.1:8443（32-hex，
        // 4 个小端 u32 字 = 00000000 00000000 FFFF0000 0100007F）。
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0000000000000000\n";
        let tcp6 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: 0000000000000000FFFF00000100007F:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 66666 1 0000000000000000\n";
        let (_, targets) = proc_parse::proc_lookup_targets(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let inode = proc_parse::find_inode_in_tables_any(&[tcp, tcp6], &targets, 8443, false)
            .expect("tcp6 表的 v4-mapped 形态应命中");
        assert_eq!(inode, 66666);
        // 对照：8080 端口按 8-hex 行命中 tcp 表（双表各按自己的 hex 形态命中）。
        assert_eq!(
            proc_parse::find_inode_in_tables_any(&[tcp, tcp6], &targets, 8080, false),
            Some(55555),
            "tcp 表的 8-hex v4 行应按 v4 候选命中"
        );
        // 两表都无该端口 ⇒ None（不静默取错 socket）。
        assert!(
            proc_parse::find_inode_in_tables_any(&[tcp, tcp6], &targets, 1234, false).is_none()
        );
    }

    /// 条件层：UDP 上下文 ⇒ 走 UDP 查找（命中用例）。
    ///
    /// 注入查找函数验证「网络维度被正确传给查找层」，不依赖真 /proc。
    #[test]
    fn test_process_matcher_udp_context_hits() {
        let m = ProcessNameMatcherCondition::new(vec!["myapp".into()]);
        let ctx = RoutingData::new()
            .with_network(Network::UDP)
            .with_source_ip(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
            .with_source_port(Port::new(8080));
        // 闭包是 `Fn`（非 FnMut）⇒ 用内部可变性记录被传入的网络维度。
        let seen_network = std::cell::RefCell::new(None);
        let hit = m.apply_with(&ctx, |network, _ip, _port, _dest| {
            *seen_network.borrow_mut() = Some(network);
            Some(ProcessInfo {
                name: "myapp".to_string(),
                exe_path: "/usr/bin/myapp".to_string(),
                pid: 4242,
            })
        });
        assert!(hit, "UDP 上下文应命中进程名");
        assert_eq!(*seen_network.borrow(), Some(Network::UDP), "查找层应收到 UDP 网络维度");
    }

    /// 条件层：不命中用例（查找层返回 None ⇒ 条件不匹配）。
    #[test]
    fn test_process_matcher_udp_context_miss() {
        let m = ProcessNameMatcherCondition::new(vec!["myapp".into()]);
        let ctx = RoutingData::new()
            .with_network(Network::UDP)
            .with_source_ip(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
            .with_source_port(Port::new(8080));
        let hit = m.apply_with(&ctx, |_network, _ip, _port, _dest| None);
        assert!(!hit, "查找层未命中 ⇒ 条件不匹配（Go：FindProcess 失败即不匹配）");
    }

    /// 条件层：Unix 网络 ⇒ 直接不匹配（Go condition.go:355-356 `default: return false`）。
    #[test]
    fn test_process_matcher_unix_network_never_matches() {
        let m = ProcessNameMatcherCondition::new(vec!["myapp".into()]);
        let ctx = RoutingData::new()
            .with_network(Network::Unix)
            .with_source_ip(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
            .with_source_port(Port::new(8080));
        let called = std::cell::Cell::new(false);
        let hit = m.apply_with(&ctx, |_network, _ip, _port, _dest| {
            called.set(true);
            Some(ProcessInfo {
                name: "myapp".to_string(),
                exe_path: "/usr/bin/myapp".to_string(),
                pid: 4242,
            })
        });
        assert!(!hit, "Unix 网络应直接不匹配");
        assert!(!called.get(), "Unix 网络不应触发进程反查");
    }

    /// 未实现平台（FreeBSD 等）：UDP 进程反查**显式不可用**（返回 None）。
    ///
    /// Go 侧进程反查 = linux/windows/darwin（`find_process_others.go` 收窄后的
    /// 其余平台）；macOS 的正例见 darwin 真机用例。
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    #[test]
    fn test_udp_process_lookup_unavailable_off_linux() {
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(
            find_process(Network::UDP, ip, 8080, None).is_none(),
            "未支持平台的 UDP 进程反查应显式不可用（不得回落 TCP 表）"
        );
    }

    /// `process` 条件本机门（Go `net.IsLocal`，TCP/UDP 同门）：远端源地址 ⇒ 不查表、返回
    /// `None`。`203.0.113.7` 属 TEST-NET-3 保留段，任何主机都不会拥有它。
    ///
    /// 「本机目标 ⇒ 反查」由真机用例覆盖：TCP 见 `test_find_process_resolves_self_connection`，
    /// UDP 见 `test_find_process_resolves_udp_socket_in_other_process`（若门误拒本机地址，
    /// 那两个用例必挂）。
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    #[test]
    fn test_process_lookup_non_local_source_returns_none() {
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert!(find_process(Network::TCP, ip, 53, None).is_none(), "远端目标 ⇒ TCP 不得反查");
        assert!(find_process(Network::UDP, ip, 53, None).is_none(), "远端目标 ⇒ UDP 不得反查");
    }

    // ── GH #301：Darwin 进程反查 ──

    /// 合成 `socket_fdinfo` 缓冲（Go `newDarwinSocketInfo` 同款 fixture：native u32
    /// 直写；v4 地址写 16 字节字段的末 4 字节）。
    fn darwin_socket_info_buf(
        network: Network,
        family: u32,
        vflag: u8,
        local: IpAddr,
        local_port: u16,
        remote: IpAddr,
        remote_port: u16,
    ) -> Vec<u8> {
        let mut info = vec![0u8; 792];
        let mut put = |off: usize, v: u32| info[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        match network {
            Network::TCP => {
                put(darwin_parse::PROTO_OFF, darwin_parse::IPPROTO_TCP);
                put(darwin_parse::KIND_OFF, darwin_parse::KIND_TCP);
            },
            Network::UDP => {
                put(darwin_parse::PROTO_OFF, darwin_parse::IPPROTO_UDP);
                put(darwin_parse::KIND_OFF, darwin_parse::KIND_IN);
            },
            Network::Unix => {},
        }
        put(darwin_parse::FAMILY_OFF, family);
        put(darwin_parse::LPORT_OFF, u32::from(local_port));
        put(darwin_parse::FPORT_OFF, u32::from(remote_port));
        info[darwin_parse::VFLAG_OFF] = vflag;
        let mut put_addr = |off: usize, addr: IpAddr| match addr {
            IpAddr::V4(v4) => info[off + 12..off + 16].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => info[off..off + 16].copy_from_slice(&v6.octets()),
        };
        put_addr(darwin_parse::LADDR_OFF, local);
        put_addr(darwin_parse::FADDR_OFF, remote);
        info
    }

    /// 解码 + 判级一步（测试便捷入口）。
    fn darwin_level(
        network: Network,
        src: IpAddr,
        src_port: u16,
        dst: Option<(IpAddr, u16)>,
        buf: &[u8],
    ) -> darwin_parse::MatchLevel {
        let si = darwin_parse::decode_socket_info(buf).expect("合成缓冲应可解码");
        darwin_parse::socket_match_level(network, src, src_port, dst, &si)
    }

    /// GH #301（Go `TestDarwinSocketInfoMatchLevelFallbacks`）：七态分级——精确 /
    /// 通配本端+匹配远端 / 通配本端无目标 / 仅本端 / 仅远端 / 仅端口 / 无目标且不本端。
    #[test]
    fn test_darwin_socket_match_level_fallbacks() {
        use darwin_parse::MatchLevel as L;
        let src = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
        let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let other_local = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let other_remote = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let cases = [
            ("exact", src, dst, true, L::Exact),
            ("unspecified local with matching remote", unspecified, dst, true, L::Exact),
            ("unspecified local without destination", unspecified, other_remote, false, L::Exact),
            ("local match with different remote", src, other_remote, true, L::Local),
            ("remote match with different local", other_local, dst, true, L::Remote),
            ("port only with destination", other_local, other_remote, true, L::Port),
            ("different local without destination", other_local, other_remote, false, L::NoMatch),
        ];
        for (name, local, remote, has_dst, want) in cases {
            let buf = darwin_socket_info_buf(
                Network::TCP,
                darwin_parse::AF_INET,
                darwin_parse::VFLAG_IPV4,
                local,
                12345,
                remote,
                443,
            );
            let dst_opt = has_dst.then_some((dst, 443u16));
            assert_eq!(darwin_level(Network::TCP, src, 12345, dst_opt, &buf), want, "case {name}");
        }
    }

    /// GH #301（Go `TestDarwinSocketInfoMatchLevelIPv4Mapped`）：双栈 socket 报
    /// AF_INET6 + v4 端点 ⇒ 仍精确命中。
    #[test]
    fn test_darwin_socket_match_level_ipv4_mapped_family() {
        let src = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let buf = darwin_socket_info_buf(
            Network::TCP,
            darwin_parse::AF_INET6,
            darwin_parse::VFLAG_IPV4,
            src,
            12345,
            dst,
            443,
        );
        assert_eq!(
            darwin_level(Network::TCP, src, 12345, Some((dst, 443)), &buf),
            darwin_parse::MatchLevel::Exact
        );
    }

    /// 协议/kind 不匹配 ⇒ NoMatch：TCP 查询不吃 UDP socket（kind=TCP），UDP 查询
    /// 不吃 TCP socket（Go `darwinSockInfoTCP`/`darwinSockInfoIN` 判据）。
    #[test]
    fn test_darwin_socket_match_level_protocol_kind_mismatch() {
        let src = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let tcp_buf = darwin_socket_info_buf(
            Network::TCP,
            darwin_parse::AF_INET,
            darwin_parse::VFLAG_IPV4,
            src,
            12345,
            src,
            443,
        );
        assert_eq!(
            darwin_level(Network::UDP, src, 12345, Some((src, 443)), &tcp_buf),
            darwin_parse::MatchLevel::NoMatch,
            "UDP 查询不得命中 TCP socket"
        );
        let udp_buf = darwin_socket_info_buf(
            Network::UDP,
            darwin_parse::AF_INET,
            darwin_parse::VFLAG_IPV4,
            src,
            12345,
            src,
            443,
        );
        assert_eq!(
            darwin_level(Network::TCP, src, 12345, Some((src, 443)), &udp_buf),
            darwin_parse::MatchLevel::NoMatch,
            "TCP 查询不得命中 UDP socket"
        );
    }

    /// UDP 未连接 socket（零远端端点）+ 本端匹配 ⇒ 精确命中（Go：先于分级 switch）；
    /// 远端非零且不匹配 ⇒ 降级 Local。
    #[test]
    fn test_darwin_socket_match_level_udp_zero_remote_exact() {
        let src = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let zero = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let buf = darwin_socket_info_buf(
            Network::UDP,
            darwin_parse::AF_INET,
            darwin_parse::VFLAG_IPV4,
            src,
            12345,
            zero,
            0,
        );
        assert_eq!(
            darwin_level(Network::UDP, src, 12345, Some((dst, 443)), &buf),
            darwin_parse::MatchLevel::Exact,
            "UDP 零远端 + 本端匹配 ⇒ Exact"
        );
        let other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let buf2 = darwin_socket_info_buf(
            Network::UDP,
            darwin_parse::AF_INET,
            darwin_parse::VFLAG_IPV4,
            src,
            12345,
            other,
            443,
        );
        assert_eq!(
            darwin_level(Network::UDP, src, 12345, Some((dst, 443)), &buf2),
            darwin_parse::MatchLevel::Local,
            "远端非零且不匹配 ⇒ 仅本端"
        );
    }

    /// 端口 raw 两种字节序都容（Go `darwinPortMatches`：raw 或 ntohs 任一相等）。
    #[test]
    fn test_darwin_port_matches_both_byte_orders() {
        assert!(darwin_parse::port_matches(443, 443));
        assert!(darwin_parse::port_matches(u32::from(443u16.swap_bytes()), 443));
        assert!(!darwin_parse::port_matches(8443, 443));
    }

    /// fdinfo 字段解码偏移逐一对上（Go 测试经合成缓冲间接覆盖，这里直验）；
    /// 截断缓冲 ⇒ None（Go `n < inSockOff+inSockInfoSize` 跳过该 fd）。
    #[test]
    fn test_darwin_decode_socket_info_offsets() {
        let buf = darwin_socket_info_buf(
            Network::TCP,
            darwin_parse::AF_INET,
            darwin_parse::VFLAG_IPV4,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            12345,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            443,
        );
        let si = darwin_parse::decode_socket_info(&buf).unwrap();
        assert_eq!(si.proto, darwin_parse::IPPROTO_TCP);
        assert_eq!(si.family, darwin_parse::AF_INET);
        assert_eq!(si.kind, darwin_parse::KIND_TCP);
        assert_eq!(si.vflag, darwin_parse::VFLAG_IPV4);
        assert_eq!(si.lport, 12345);
        assert_eq!(si.fport, 443);
        assert_eq!(&si.laddr[12..], &[10, 0, 0, 1]);
        assert_eq!(&si.faddr[12..], &[10, 0, 0, 2]);
        assert!(
            darwin_parse::decode_socket_info(&buf[..darwin_parse::MIN_SOCKET_INFO - 1]).is_none(),
            "不足 in_sockinfo 尾的缓冲必须拒绝解码"
        );
    }

    /// 排位语义（Go FindProcess 主循环）：精确一票定音；同强平手 ⇒ ambiguous；
    /// 更强者替换并清除 ambiguous。
    #[test]
    fn test_darwin_rank_candidate_ambiguity_and_upgrade() {
        use darwin_parse::{Candidate, MatchLevel as L};
        let mut best = None;
        assert!(!darwin_parse::rank_candidate(&mut best, 1, L::Port));
        assert_eq!(best, Some(Candidate { pid: 1, level: L::Port, ambiguous: false }));
        assert!(!darwin_parse::rank_candidate(&mut best, 2, L::Port));
        assert!(best.unwrap().ambiguous, "同强第二候选 ⇒ 歧义");
        assert!(!darwin_parse::rank_candidate(&mut best, 3, L::Remote));
        assert_eq!(
            best,
            Some(Candidate { pid: 3, level: L::Remote, ambiguous: false }),
            "更强候选替换并清除歧义"
        );
        assert!(darwin_parse::rank_candidate(&mut best, 4, L::Exact));
        assert_eq!(
            best,
            Some(Candidate { pid: 4, level: L::Exact, ambiguous: false }),
            "精确一票定音"
        );
    }

    /// GH #301：目标端点自 ctx 传入查找层（Go condition.go 取原始目标 IP[0] +
    /// 目标端口；无目标 IP ⇒ None）。
    #[test]
    fn test_process_matcher_passes_target_as_dest() {
        let m = ProcessNameMatcherCondition::new(vec!["myapp".into()]);
        let ctx = RoutingData::new()
            .with_network(Network::TCP)
            .with_source_ip(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
            .with_source_port(Port::new(8080))
            .with_target_ip(std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
            .with_target_port(Port::new(443));
        let seen = std::cell::RefCell::new(None);
        m.apply_with(&ctx, |_network, _ip, _port, dest| {
            *seen.borrow_mut() = dest;
            None
        });
        assert_eq!(
            seen.borrow().as_ref(),
            Some(&(std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 443u16)),
            "目标端点应传给查找层"
        );
        // 无目标 IP ⇒ dest = None（Go dstIP = ""）。
        let ctx2 = RoutingData::new()
            .with_network(Network::TCP)
            .with_source_ip(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
            .with_source_port(Port::new(8080))
            .with_target_domain("example.com");
        let seen2 = std::cell::RefCell::new(None);
        m.apply_with(&ctx2, |_network, _ip, _port, dest| {
            *seen2.borrow_mut() = dest;
            None
        });
        assert!(seen2.borrow().is_none(), "无目标 IP ⇒ dest=None");
    }

    /// GH #301 真机链路（macOS）：本进程 loopback TCP 连接 + 目标端点 ⇒ 反查本
    /// PID（Go TestFindProcessDarwinTCP/TCPWithDifferentDestination 同形）。
    #[cfg(target_os = "macos")]
    #[test]
    fn test_find_process_darwin_resolves_self_tcp_with_dest() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().ok();
        let local = client.local_addr().unwrap();
        let remote = server.as_ref().map(|s| s.0.local_addr().unwrap());
        let mut info = None;
        for _ in 0..20 {
            info = find_process(
                Network::TCP,
                local.ip(),
                local.port(),
                remote.map(|r| (r.ip(), r.port())),
            );
            if info.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let info = info.expect("darwin 反查应命中本进程 loopback 连接");
        assert_eq!(info.pid, std::process::id(), "应解析到本测试进程");
        assert!(!info.name.is_empty(), "进程名不应为空");
        assert!(!info.exe_path.is_empty(), "exe 路径不应为空");
        drop(server);
        drop(client);
    }

    /// GH #301 真机链路（macOS）：无目标端点 ⇒ 仅按本端精确匹配（Go
    /// TestFindProcessDarwinTCPWithoutDestination 同形）。
    #[cfg(target_os = "macos")]
    #[test]
    fn test_find_process_darwin_resolves_self_tcp_without_dest() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().ok();
        let local = client.local_addr().unwrap();
        let mut info = None;
        for _ in 0..20 {
            info = find_process(Network::TCP, local.ip(), local.port(), None);
            if info.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let info = info.expect("darwin 无目标反查应精确命中");
        assert_eq!(info.pid, std::process::id());
        drop(server);
        drop(client);
    }

    /// GH #301 真机链路（macOS）：UDP socket 无目标 ⇒ 反查本进程（Go
    /// TestFindProcessDarwinUDP 同形；UDP 未连接 socket 走零远端精确分支）。
    #[cfg(target_os = "macos")]
    #[test]
    fn test_find_process_darwin_resolves_self_udp_without_dest() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = sock.local_addr().unwrap();
        let mut info = None;
        for _ in 0..20 {
            info = find_process(Network::UDP, local.ip(), local.port(), None);
            if info.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let info = info.expect("darwin UDP 反查应命中本进程 socket");
        assert_eq!(info.pid, std::process::id());
    }

    /// 端到端：真实配置规则 `process` 经 `build_condition` 入口构建，对一条本进程持有的真实
    /// loopback TCP 连接做 OS 级进程反查（Linux `/proc` / Windows iphelper）并命中——`xray/`
    /// 解析为当前可执行文件全路径，配置侧与 info 侧的 exe 路径按同一平台规则归一（Windows
    /// 两侧都 ToSlash；Linux 两侧都原样）。
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn test_process_rule_at_config_entry_matches_own_process() {
        let proto = xray_proto::xray::app::router::RoutingRule {
            process: vec!["xray/".into()],
            ..Default::default()
        };
        let cond = crate::rule::build_condition(&proto, None).expect("process 规则应构建成功");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().ok();
        let local = client.local_addr().unwrap();
        let ctx = RoutingData::new()
            .with_network(Network::TCP)
            .with_source_ip(local.ip())
            .with_source_port(Port::new(local.port()));

        // 连接表更新可能有微小延迟，重试若干次。
        let mut hit = false;
        for _ in 0..20 {
            hit = cond.apply(&ctx);
            if hit {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(hit, "`xray/` 规则应命中本进程持有的 loopback 连接");

        drop(server);
        drop(client);
    }

    /// GH #350 回归：IPv4-mapped IPv6 源归一化为 IPv4（Go `To4()`/`Unmap()`），
    /// 原生 v4/v6 原样透传。
    #[test]
    fn test_unmap_ipv4_mapped_source() {
        use std::net::{IpAddr, Ipv6Addr};
        let mapped = IpAddr::V6("::ffff:192.0.2.10".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            unmap_ipv4_mapped(mapped),
            IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)),
            "::ffff:192.0.2.10 must normalize to 192.0.2.10 (table family selection)"
        );
        // 原生 v6 不折算。
        let native = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(unmap_ipv4_mapped(native), native);
        // 原生 v4 原样。
        let v4 = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(unmap_ipv4_mapped(v4), v4);
    }

    #[cfg(target_os = "windows")]
    use proc_windows::{
        ERROR_INSUFFICIENT_BUFFER, NO_ERROR, find_pid_v4, find_udp_pid_v4, pick_estab_v4,
        pick_estab_v6, with_table_retries,
    };

    /// GH #339 纯行选（Windows，无 OS 依赖）：LISTEN 行先出现也不得命中；
    /// 各种非 ESTAB 状态全部跳过；ESTAB 行照常命中。
    #[cfg(target_os = "windows")]
    #[test]
    fn test_pick_estab_v4_skips_non_established_rows() {
        use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID;
        let row = |state: u32, addr_be: u32, port: u16, pid: u32| MIB_TCPROW_OWNER_PID {
            dwState: state,
            dwLocalAddr: addr_be,
            // 表行端口 = 低 16 位按网络序字节（ntohs 还原）；fixture 用 `to_be` 合成。
            dwLocalPort: u32::from(port.to_be()),
            dwRemoteAddr: 0,
            dwRemotePort: 0,
            dwOwningPid: pid,
        };
        let want_addr = u32::from_be_bytes([127, 0, 0, 1]);
        // 表行原始字节（网络序）：host 值再字节反转。
        let raw_addr = want_addr.swap_bytes();
        let want_port = 8443u16;
        let rows = [
            row(2, raw_addr, want_port, 1111), // MIB_TCP_STATE_LISTEN：先出现也不得命中
            row(3, raw_addr, want_port, 2222), // SYN_SENT
            row(4, raw_addr, want_port, 3333), // SYN_RCVD
            row(6, raw_addr, want_port, 4444), // FIN_WAIT
            row(8, raw_addr, want_port, 5555), // CLOSE_WAIT
            row(6, raw_addr, want_port, 6666), // TIME_WAIT（dwState 同 6 族）
            row(5, raw_addr, want_port, 9999), // ESTAB：命中
            row(5, raw_addr, want_port, 8888), // 第二条 ESTAB 不覆盖首条
        ];
        assert_eq!(pick_estab_v4(&rows, want_addr, want_port), Some(9999));
        // 端口不匹配 ⇒ None。
        assert_eq!(pick_estab_v4(&rows, want_addr, 9999), None);
        // 全非 ESTAB ⇒ None。
        let dead: [MIB_TCPROW_OWNER_PID; 1] = [row(2, raw_addr, want_port, 1)];
        assert_eq!(pick_estab_v4(&dead, want_addr, want_port), None);
    }

    /// GH #339 纯行选（IPv6 形态）：ESTAB 才命中，非 ESTAB 跳过。
    #[cfg(target_os = "windows")]
    #[test]
    fn test_pick_estab_v6_skips_non_established_rows() {
        use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW_OWNER_PID;
        let octets = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
        let mkrow = |state: u32, pid: u32| MIB_TCP6ROW_OWNER_PID {
            ucLocalAddr: octets,
            dwLocalPort: u32::from(8443u16.to_be()),
            ucRemoteAddr: [0u8; 16],
            dwRemotePort: 0,
            dwLocalScopeId: 0,
            dwRemoteScopeId: 0,
            dwState: state,
            dwOwningPid: pid,
        };
        let rows = [mkrow(2, 1111), mkrow(5, 4242)];
        assert_eq!(pick_estab_v6(&rows, octets, 8443), Some(4242));
        let listening = [mkrow(2, 1111)];
        assert_eq!(pick_estab_v6(&listening, octets, 8443), None);
    }

    /// GH #340 纯重试环（mock size/data 两段调用）：二调 INSUFFICIENT_BUFFER
    /// 且 size 增长 ⇒ 以新 size 三调成功；连续增长耗尽上限 ⇒ None。
    #[cfg(target_os = "windows")]
    #[test]
    fn test_with_table_retries_grows_then_succeeds() {
        let calls = std::cell::Cell::new(0u32);
        let query = |_buf: *mut u32, size: &mut u32| -> u32 {
            let n = calls.get() + 1;
            calls.set(n);
            match n {
                1 => {
                    *size = 4; // 首调填 size
                    ERROR_INSUFFICIENT_BUFFER
                },
                2 => {
                    *size = 8; // 表增长：内核刷新 size
                    ERROR_INSUFFICIENT_BUFFER
                },
                _ => {
                    assert_eq!(*size, 8, "retry must use the refreshed size");
                    NO_ERROR
                },
            }
        };
        let buf = with_table_retries(1, query);
        assert!(buf.is_some(), "third attempt must succeed");
        assert_eq!(calls.get(), 3);
    }

    /// GH #340：连续增长耗尽有界重试 ⇒ None（warn 留痕）。
    #[cfg(target_os = "windows")]
    #[test]
    fn test_with_table_retries_bounded() {
        let query = |_buf: *mut u32, size: &mut u32| -> u32 {
            *size += 4;
            ERROR_INSUFFICIENT_BUFFER
        };
        assert!(with_table_retries(1, query).is_none());
    }

    /// GH #340：非可重试错误立即返回 None（size 正常、数据调用硬错——不重试）。
    #[cfg(target_os = "windows")]
    #[test]
    fn test_with_table_retries_non_retryable_error() {
        let calls = std::cell::Cell::new(0u32);
        let query = |_buf: *mut u32, size: &mut u32| -> u32 {
            let n = calls.get() + 1;
            calls.set(n);
            match n {
                1 => {
                    *size = 4;
                    ERROR_INSUFFICIENT_BUFFER
                },
                _ => 87, // ERROR_INVALID_PARAMETER
            }
        };
        assert!(with_table_retries(1, query).is_none());
        assert_eq!(calls.get(), 2, "size query + one data attempt, no retry");
    }

    /// GH #339 Windows API 集成：listener 的 LISTEN 行不得被归属为本进程连接
    /// （find_pid_v4 对 listener endpoint 必须 None）；同一进程建立的 ESTAB
    /// loopback 连接照常解析出本 PID；UDP 归属不受状态过滤影响。
    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_tcp_state_filter_real_table() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let lport = listener.local_addr().unwrap().port();
        // 仅 LISTEN：状态过滤后必须查不到 PID（旧实现会命中 LISTEN 行）。
        assert!(
            find_pid_v4(std::net::Ipv4Addr::LOCALHOST, lport).is_none(),
            "LISTEN row must not satisfy the ESTAB-only lookup (GH #339)"
        );
        // 建立真实 ESTAB 连接：客户端 socket local endpoint = 127.0.0.1:<ephemeral>。
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let cport = client.local_addr().unwrap().port();
        let mut pid = None;
        for _ in 0..20 {
            if let Some(p) = find_pid_v4(std::net::Ipv4Addr::LOCALHOST, cport) {
                pid = Some(p);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(pid, Some(std::process::id()), "ESTAB loopback row resolves own pid");
        // UDP 行为不受 TCP 状态过滤影响：绑定 socket 可归属本进程。
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let uport = udp.local_addr().unwrap().port();
        let mut upid = None;
        for _ in 0..20 {
            if let Some(p) = find_udp_pid_v4(std::net::Ipv4Addr::LOCALHOST, uport) {
                upid = Some(p);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(upid, Some(std::process::id()), "UDP owner lookup unchanged (GH #339)");
        drop(client);
        drop(listener);
    }
}
