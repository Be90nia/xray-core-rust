//! Outbound handler 注册：从 BuiltConfig 构建 DialBridge 注册到 SimpleOhm。
//!
//! 对应 Go `core.addOutboundHandlers`：遍历配置中的 outbound 列表，
//! 按协议创建 handler（DialBridge 包装 dial_fn），注册到 Ohm（OutboundHandlerManager）。
//!
//! ## 当前支持
//!
//! - **freedom**：完整支持（无 settings）
//! - **vless**：JSON 解析扁平 settings → [`VlessOutboundConfig`] → `make_dial_fn`（raw TCP，不含
//!   streamSettings）
//! - **trojan**：JSON 解析扁平 settings → [`TrojanOutboundConfig`] → `make_dial_fn`（raw TCP，不含
//!   streamSettings）
//! - **blackhole**：JSON 解析 `response.type` → `BlackholeHandler`（DispatchHandler，不拨号）
//! - **socks**：JSON 解析扁平 settings → `SocksClient` + `make_socks_dial_fn`（SOCKS5 outbound）
//! - **vmess**：JSON 解析扁平 settings → `VmessOutboundConfig` → `make_vmess_dial_fn`
//! - **shadowsocks**：JSON 解析扁平 settings → `SsOutboundConfig` → `make_ss_dial_fn`
//! - **shadowsocks**：JSON 解析扁平 settings → SsOutbound → OutboundHandlerBridge（stub dial）
//! - **hysteria**：JSON 解析 → HysteriaOutboundHandler → OutboundHandlerBridge（stub dial）
//! - **anytls**：JSON 解析 → `AnytlsClient` → `make_anytls_dial_fn`
//! - **tuic**：JSON 解析 → TuicClient → `make_tuic_dial_fn`
//! - **wireguard**：JSON 解析 → `make_wireguard_dial_fn`（DialBridge；隧道内 TCP/UDP）
//! - **dns**：JSON 解析 → `DnsDispatchBridge`（拦截 DNS 查询并转发）
//! - **loopback**：JSON 解析 → LoopbackHandler（直接 impl DispatchHandler）
//! - **http**：JSON 解析扁平 settings → `HttpOutboundConfig` → `make_http_dial_fn`
//! - **dokodemo**：JSON 解析 → `DokodemoOutboundConfig` → `make_dokodemo_dial_fn`（拨号到配置的
//!   rewrite_address:rewrite_port）
//! - **tun**：`make_tun_dial_fn`（系统拨号，TUN 路由由 OS 处理）
//! ## streamSettings
//!
//! 当前不处理 streamSettings（TLS/WS/Reality）—— vless/trojan 走裸 TCP `dial_system`。
//! transport 层补全后，`try_build_handler` 将在此注入 TLS-wrapped 拨号闭包。

use std::{
    str::FromStr,
    sync::{Arc, Weak},
};

use xray_app_dispatcher::{
    DispatchHandler, OutboundHandlerManager,
    default::{DefaultDispatcher, DialBridge, PinFuture, SimpleOhm, SniffingRequest},
};
use xray_common::{
    net::{address::Address, destination::Destination, port::Port},
    uuid::UUID,
};
use xray_conf::{BuiltConfig, BuiltOutbound};
// mux outbound：client 数据路径
use xray_mux::client::{
    DialingWorkerFactory, IncrementalWorkerPicker, MAX_DISPATCH_RETRY, UnderlyingSlot,
};
use xray_mux::session::ClientStrategy;
use xray_proto::xray::core::OutboundHandlerConfig as OutboundHandlerConfigProto;
use xray_proxy_freedom::{Config as FreedomConfig, DomainStrategy, Fragment, Noise};
// 补全协议注册
use xray_proxy_loopback::{LoopbackError, LoopbackFuture, LoopbackSink};
use xray_proxy_trojan::{MemoryAccount, TrojanOutboundConfig};
use xray_proxy_vless::VlessOutboundConfig;
use xray_proxy_wireguard::DeviceConfig;
use xray_transport::{dialer::StreamSettings, link::Link, system_dialer::DialerProxyChain};

/// Dispatcher → LoopbackSink 桥接。
///
/// `DefaultDispatcher` 定义在 `xray-app-dispatcher`，`LoopbackSink` trait 在
/// `xray-proxy-loopback`， 两者有循环依赖不能直接 impl。此 wrapper 在 `xray-core` 层桥接。
/// 由生产装配（functions.rs register_outbounds 调用点）构造注入（票 rdcc）。
#[derive(Debug)]
pub(crate) struct DispatcherLoopbackSink {
    inner: Arc<DefaultDispatcher>,
}

impl DispatcherLoopbackSink {
    /// `inner`：生产 DefaultDispatcher（init 完成后 Arc 化）。
    pub(crate) fn new(inner: Arc<DefaultDispatcher>) -> Self {
        Self { inner }
    }
}

impl LoopbackSink for DispatcherLoopbackSink {
    fn dispatch_loopback(
        &self,
        destination: xray_common::net::destination::Destination,
        sniffing: SniffingRequest,
        link: xray_transport::link::Link,
        access: xray_app_dispatcher::AccessContext,
    ) -> LoopbackFuture<std::result::Result<(), LoopbackError>> {
        // Go loopback.go:26-44（inbound 浅拷贝只换 Tag + content.SkipDNSResolve=
        // true + SniffingRequest 注入）已由 LoopbackHandler::process 整形完毕，
        // 这里原样下传 dispatch_link——不再自造 `{inbound_tag, ..Default}` 丢源
        // 上下文（GH #435：source-IP/user 路由、per-user policy、access log
        // 身份、raw/splice 资格全靠它）。
        match self.inner.dispatch_link(&destination, link, &sniffing, Some(access), None) {
            Ok(()) => Box::pin(async { Ok(()) }),
            Err(e) => Box::pin(async move { Err(LoopbackError::DispatchFailed(e.to_string())) }),
        }
    }
}

/// 出站表句柄：把「谁持有 `SimpleOhm`」这件事收敛成一个能力trait。
///
/// - 生产（`xray-core::functions`）传 `&Arc<SimpleOhm>` ⇒ [`live`](Self::live) 给出
///   强引用，实例出站表的 dialerProxy 槽（`SimpleOhm::install_dialer_proxy_hook`）持 `Weak`
///   跟随实例生命周期（实例 drop ⇒ hook 侧自然失效，不再有悬垂指针）。
/// - 测试/借用面传 `&SimpleOhm`（无所有权）⇒ [`live`](Self::live) 返回 `None`，
///   调用方改为持有**安装期快照**（[`SimpleOhm::snapshot`]，handler 全是 `Arc` 共享），
///   于是也不需要裸指针。
pub trait OutboundTable {
    /// 可弱化的强引用（生产路径有，借用路径无）。
    fn live(&self) -> Option<Arc<SimpleOhm>>;

    /// 借用面本体。
    fn as_ohm(&self) -> &SimpleOhm;
}

impl OutboundTable for SimpleOhm {
    fn live(&self) -> Option<Arc<SimpleOhm>> {
        None
    }

    fn as_ohm(&self) -> &SimpleOhm {
        self
    }
}

impl OutboundTable for Arc<SimpleOhm> {
    fn live(&self) -> Option<Arc<SimpleOhm>> {
        Some(Arc::clone(self))
    }

    fn as_ohm(&self) -> &SimpleOhm {
        self
    }
}

/// 包装 `SimpleOhm` 为 `Arc<dyn OutboundHandlerManager>`（弱引用形态）。
///
/// 历史：本件曾是 `*const SimpleOhm` 的裸指针包装 + 手写 `unsafe impl Send/Sync`，
/// 安全前提只在 `register_outbounds` 的单函数作用域成立；而钩子曾挂在**进程级**
/// 全局槽，`start_full` 返回 `Arc` 后实例可能先 drop 再被拨号 ⇒ 悬垂
/// 指针 / UAF（bd j7xic）。
///
/// 现在只持 [`Weak`]：实例已销毁时 lookup 失败并留痕（fail-visible，不 UB）。
struct OhmRef {
    inner: Weak<SimpleOhm>,
}

impl OhmRef {
    /// 从强引用派生（不延长生命周期）。
    fn new(ohm: &Arc<SimpleOhm>) -> Self {
        Self { inner: Arc::downgrade(ohm) }
    }

    /// 本实例已安装的 dialerProxy 钩子（嵌套转发任务继承用，GH #533）。
    ///
    /// 实例已销毁 ⇒ `None`（嵌套拨号 fail-visible 报「no outbound manager」）。
    /// 借用 `&SimpleOhm` 的安装期快照不复制钩子槽（防快照↔钩子成环）⇒ 该路径
    /// 嵌套转发同样 fail-visible；生产装配走 `Arc<SimpleOhm>`（弱引用），不受影响。
    fn dialer_proxy_hook(&self) -> Option<xray_transport::system_dialer::DialerProxyHook> {
        self.inner.upgrade()?.dialer_proxy_hook()
    }

    /// 升强引用；实例已销毁 ⇒ `None` + 一次 warn（hook 是进程级，晚到拨号会撞到）。
    fn upgrade(&self, what: &str) -> Option<Arc<SimpleOhm>> {
        let ohm = self.inner.upgrade();
        if ohm.is_none() {
            tracing::warn!(
                call = what,
                "dialerProxy hook: outbound table already dropped (instance closed); \
                 failing the lookup instead of dereferencing"
            );
        }
        ohm
    }
}

impl std::fmt::Debug for OhmRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OhmRef").field("alive", &self.inner.strong_count()).finish_non_exhaustive()
    }
}

impl xray_app_dispatcher::OutboundHandlerManager for OhmRef {
    fn get_handler(&self, tag: &str) -> Option<Arc<dyn DispatchHandler>> {
        self.upgrade("get_handler")?.get_handler(tag)
    }

    fn get_default_handler(&self) -> Option<Arc<dyn DispatchHandler>> {
        self.upgrade("get_default_handler")?.get_default_handler()
    }
}

/// 取一个可以装进进程级 hook 的 `OhmRef`：优先用强引用（Weak 跟随实例），
/// 无所有权时退化为安装期快照（由调用方持有存活句柄）。
///
/// 返回 `(manager, keepalive)`——`keepalive` 必须与 hook 一起存活（快照路径下它
/// 是唯一持有者；生产路径为 `None`，靠调用方自己的 `Arc`）。
fn ohm_ref_for_hook<T: OutboundTable>(table: &T) -> (Arc<OhmRef>, Option<Arc<SimpleOhm>>) {
    match table.live() {
        Some(live) => (Arc::new(OhmRef::new(&live)), None),
        None => {
            let snapshot = Arc::new(table.as_ohm().snapshot());
            (Arc::new(OhmRef::new(&snapshot)), Some(snapshot))
        },
    }
}

/// GH #533：装配期校验 `sockopt.dialerProxy` 依赖图。
///
/// `dial_system` 经本实例钩子把拨号重定向到另一出站 handler，而该 handler 的
/// 拨号又会读它自己的 `dialerProxy` ⇒ 自指/环会无终止地层层转发（每层一条
/// duplex + 一个任务），最终耗尽栈/任务/内存/socket。每个出站至多一条出边，
/// 故环 = 单链回边：逐起点走链，首个重访点即环起点。
fn validate_dialer_proxy_chain(
    outbounds: &[BuiltOutbound],
    ohm: &SimpleOhm,
) -> std::result::Result<(), BuildError> {
    // tag → dialerProxy tag（同布局重复 tag 已在 register_outbounds 入口拒启，表内唯一）。
    let mut edges: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for ob in outbounds {
        let target = ob
            .stream_settings_json
            .as_ref()
            .and_then(|v| v.get("sockopt"))
            .and_then(|v| v.get("dialerProxy"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !target.is_empty() {
            edges.insert(ob.tag.as_str(), target);
        }
    }

    // 引用必须落在已注册出站上（旧行为是拨号期才报「no outbound handler」）。
    for (tag, target) in &edges {
        if ohm.get_handler(target).is_none() {
            return Err(BuildError::Parse(format!(
                "outbound `{tag}`: sockopt.dialerProxy `{target}` is not a registered outbound"
            )));
        }
    }

    for &start in edges.keys() {
        let mut seen: Vec<&str> = Vec::new();
        let mut cur = start;
        loop {
            if let Some(pos) = seen.iter().position(|&t| t == cur) {
                let mut path = seen[pos..].to_vec();
                path.push(cur);
                return Err(BuildError::Parse(format!(
                    "dialerProxy cycle detected: {}",
                    path.join(" -> ")
                )));
            }
            seen.push(cur);
            match edges.get(cur) {
                Some(&next) => cur = next,
                None => break,
            }
        }
    }
    Ok(())
}

/// freedom 默认 final rule 的入站选择表：inbound tag → 协议名 → [`DefaultRuleType`]。
///
/// 对应 Go `getDefaultFinalRule(inbound.Name)`（freedom.go:154-174）；无匹配协议
/// 的入站不入表（= 无默认规则）。生产注册与 `framework-assembly` 装配共用本表
/// （两条路径各自的副本会漂移——v787x：框架路径曾漏注入）。
///
/// [`DefaultRuleType`]: xray_proxy_freedom::DefaultRuleType
#[must_use]
pub fn inbound_default_rules(
    built: &BuiltConfig,
) -> std::collections::HashMap<String, xray_proxy_freedom::DefaultRuleType> {
    built
        .inbounds
        .iter()
        .filter_map(|ib| {
            xray_proxy_freedom::get_default_rule_type(&ib.entry.kind)
                .map(|rule| (ib.tag.clone(), rule))
        })
        .collect()
}

/// 从 BuiltConfig 注册 outbound handlers 到 SimpleOhm。
///
/// 遍历 `built.outbounds`，按协议名创建 DialBridge 注册到 `ohm`。
/// 第一个注册成功的 outbound 设为 default（Go `proxyman/outbound:109-111` 语义）。
///
/// # 失败语义（bd o91s4）
///
/// 任一条目构造失败（未支持协议 / 配置非法）**整配置拒启**（返回 `Err`）。Go
/// 在 `infra/conf` 解码期即硬错（未知协议名、settings 类型错、非法 uuid 等
/// 132 条 C 系列差异，bd 0bzcd），warn+skip 的旧行为会让默认出站前移——用户
/// 以为在走代理，实际明文直连（E1 实证：vless id 非法 → WARN skip → 兜底出站
/// 成为默认 → sink ACCEPT）。
///
/// 同布局重复非空 tag 同样**整配置拒启**（bd 2k2yd，Go
/// `app/proxyman/outbound/outbound.go:113-117` `existing tag found: <tag>`）：
/// 注册前先校验（零构建、不污染已注册表），落表处仍以
/// [`SimpleOhm::add_if_absent`] 为权威判定（与入站登记 / gRPC AddOutbound 同口径）。
///
/// ## 代理链（Proxy Chain）
///
/// 对应 Go `senderSettings.ProxySettings.Tag`。如果 outbound 配置了 `proxySettings.tag`，
/// 注册完成后会二次扫描，为 DialBridge 设置 `proxy_chain_tag` + `outbound_manager`，
/// 使其 dispatch 时通过 chained handler 拨号而非直接 dial。
///
/// ## targetStrategy（bd bqm）
///
/// `dns` 提供域名解析服务（对应 Go 全局 `internet.dnsClient`，由 `app/dns`
/// 初始化后 `internet.InitDNSCache` 注入）。配置了 `targetStrategy`（非 AsIs）
/// 的出站在拨号前经 `wrap_dial_with_target_strategy` 解析改写目标。
///
/// `system_dns_client` 是本实例 system dialer 的 DNS 客户端（GH #712）：
/// 注入每个 outbound handler 的 dispatch 作用域，协议层 `dial_system` /
/// `lookup_for_ip` 据此解析到本实例解析器（不经进程级全局槽）。
pub fn register_outbounds<T: OutboundTable>(
    built: &BuiltConfig,
    ohm: &T,
    loopback_sink: Option<Arc<dyn LoopbackSink>>,
    dns: Option<Arc<xray_app_dns::DnsService>>,
    // sm80③/czwu：出站 DialBridge 的 session policy（connIdle/uplinkOnly/downlinkOnly）。
    // 非 freedom 出站查 level 0；freedom 按 settings.userLevel 查档位
    // （Go freedom.go:222-225 h.policy()）。None = SessionDefault。
    policy_manager: Option<&dyn xray_features::policy::PolicyManager>,
    // §3.5.6 ①类托管：宿主 arm scope 登记表（None = 测试装配，scope 走 Drop 兜底）。
    // dialerProxy 钩子的 spawn ctx 经此登记进 Instance，停机逆序显式关停。
    arm_scopes: Option<&Arc<xray_frame::ArmScopeRegistry>>,
    // GH #712：实例级 system dialer DNS 客户端（dispatch 作用域注入）。
    system_dns_client: Option<Arc<dyn xray_features::dns::DnsClient>>,
) -> std::result::Result<(), BuildError> {
    register_outbounds_with_iface(
        built,
        ohm,
        loopback_sink,
        dns,
        policy_manager,
        arm_scopes,
        system_dns_client,
        None,
    )
}

/// [`register_outbounds`] + 所属 Instance 的出站网卡策略（GH #713）。
#[allow(clippy::too_many_arguments)]
pub fn register_outbounds_with_iface<T: OutboundTable>(
    built: &BuiltConfig,
    ohm: &T,
    loopback_sink: Option<Arc<dyn LoopbackSink>>,
    dns: Option<Arc<xray_app_dns::DnsService>>,
    policy_manager: Option<&dyn xray_features::policy::PolicyManager>,
    arm_scopes: Option<&Arc<xray_frame::ArmScopeRegistry>>,
    system_dns_client: Option<Arc<dyn xray_features::dns::DnsClient>>,
    outbound_iface_policy: Option<xray_transport::system_dialer::OutboundInterfacePolicy>,
) -> std::result::Result<(), BuildError> {
    let table = ohm;
    let ohm: &SimpleOhm = table.as_ohm();
    // Go outbound.go:113-117：同布局重复非空 tag ⇒ `existing tag found: <tag>`
    // 启动即拒。先行校验 ⇒ 零构建、零落表（拒启不污染已注册表 / 默认出站）。
    // 空 tag 追加 untagged 表无唯一性（Go 同款），跳过。
    let mut seen_tags: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for ob in &built.outbounds {
        if ob.tag.is_empty() {
            continue;
        }
        if ohm.get_handler(&ob.tag).is_some() || !seen_tags.insert(ob.tag.as_str()) {
            return Err(BuildError::Parse(format!("existing tag found: {}", ob.tag))
                .with_tag(&ob.tag, &ob.entry.kind));
        }
    }
    // Phase 1: 注册所有 handler，收集需要代理链的 DialBridge 引用
    let mut chain_bridges: Vec<(Arc<DialBridge>, String)> = Vec::new(); // (bridge, chain_tag)
    let mut mux_bridges: Vec<(Arc<MuxBridge>, Option<String>)> = Vec::new();
    // freedom 默认 final rule 的入站选择（Go getDefaultFinalRule(inbound.Name) :154-169）。
    let inbound_default_rules = inbound_default_rules(built);
    #[allow(unused_variables)] // 存量清零批次
    for (i, ob) in built.outbounds.iter().enumerate() {
        match try_build_handler_scoped(
            ob,
            loopback_sink.clone(),
            &mut mux_bridges,
            dns.as_ref(),
            &inbound_default_rules,
            policy_manager,
            system_dns_client.as_ref(),
            outbound_iface_policy.as_ref(),
        ) {
            Ok((handler, bridge_ref, proxy_chain_tag)) => {
                // 权威落表：add_if_absent（查重 + 插入同一临界区，同 gRPC
                // AddOutbound 口径）；前置校验后仍失败 = 并发写表，同样整配置拒启。
                ohm.add_if_absent(&ob.tag, Arc::clone(&handler))
                    .map_err(|e| BuildError::Parse(e).with_tag(&ob.tag, &ob.entry.kind))?;
                // Go proxyman/outbound/outbound.go:109-111：首个注册成功者即默认
                // 出站（if defaultHandler == nil），后注册者绝不覆盖、无 tag 特判。
                // 旧实现 `i == 0 || ob.tag == "direct"` 使 [proxy, direct] 配置的
                // default 被 direct 覆盖，无路由流量全部直连（32 节点 YouTube
                // 实测全挂、旧 204 测试假阳性的根因）。
                if ohm.get_default_handler().is_none() {
                    ohm.set_default(handler);
                }
                if let (Some(bridge), Some(chain_tag)) = (bridge_ref, proxy_chain_tag) {
                    chain_bridges.push((bridge, chain_tag));
                }
                tracing::debug!(
                    tag = %ob.tag,
                    protocol = %ob.entry.kind,
                    default = ohm.get_default_handler().as_ref().map(|h| h.tag() == ob.tag).unwrap_or(false),
                    "outbound registered"
                );
            },
            // bd o91s4：任一条目失败即整配置拒启（Go 解码期硬错）。warn+skip
            // 会让默认出站前移 → 用户以为在代理实际明文直连。
            Err(e) => return Err(e.with_tag(&ob.tag, &ob.entry.kind)),
        }
    }

    // GH #533：安装钩子前校验 dialerProxy 依赖图（自指/环/悬空 tag 拒启）。
    validate_dialer_proxy_chain(&built.outbounds, ohm)?;

    // Phase 2: 设置代理链——为有 proxy_chain_tag 的 DialBridge 注入 outbound_manager
    if !chain_bridges.is_empty() {
        let (ohm_arc, _keepalive) = ohm_ref_for_hook(table);
        for (bridge, chain_tag) in chain_bridges {
            let manager =
                Arc::clone(&ohm_arc) as Arc<dyn xray_app_dispatcher::OutboundHandlerManager>;
            bridge.set_proxy_chain(chain_tag, manager);
            tracing::debug!(
                tag = %bridge.tag(),
                chain_tag = %bridge.tag(),
                "proxy chain configured"
            );
        }
    }

    // DialerProxy（bd enk）：注册本实例 transport 层代理拨号钩子。
    // 对应 Go dialer.go:270-279 `obm := outbound.ManagerFromContext(ctx)`——
    // sockopt.dialerProxy 非空时 dial_system 经此重定向到 tag 对应 handler
    // （redirect：pipe + h.Dispatch，dialer.go:111-136）。
    // bd q1p5z：钩子落本实例出站表（dispatcher 按 dispatch task 作用域消费），
    // 不再写进程级单槽——多 Instance 并存各走各的出站表。
    // bd j7xic：hook 持 **Weak**（生产路径）或安装期快照（借用路径），不再有裸指针逃逸。
    let (dialer_proxy_ohm, hook_keepalive) = ohm_ref_for_hook(table);
    // §3.5.6 ①类托管：钩子 ctx 的 arm scope 登记进宿主注册表，Instance::close
    // 逆序关停（停机期拨号 fail-visible：spawn Err → 返回 Err 拒连接）。
    let dialer_proxy_ctx = Arc::new(xray_frame::PluginContext::for_plugin("dialerproxy"));
    if let Some(reg) = arm_scopes {
        // 登记凭据（GH #363）：dialerProxy 的钩子 arm **进程级长活** ⇒ 凭据随
        // scope 存活 ⇒ 登记表条目只在宿主 close 关停该 arm 时才摘除（宿主 close
        // 仍须经本表 cancel 它 ⇒ 钩子臂的停机编排不丢）。
        let _dialerproxy_registration =
            reg.register("dialerproxy", Arc::clone(dialer_proxy_ctx.arm_scope()));
    }
    let dialer_proxy_hook: xray_transport::system_dialer::DialerProxyHook =
        Arc::new(move |tag: &str, dest: &Destination, chain: &DialerProxyChain| {
            // 借用路径：安装期快照的唯一持有者就是本闭包（闭包全局存活 ⇒ 快照跟着活）；
            // 生产路径为 `None`（Weak 跟随调用方自己的 `Arc<SimpleOhm>`）。本句只捕获。
            let _snapshot_alive = &hook_keepalive;
            let tag = tag.to_string();
            let dest = dest.clone();
            let ohm = Arc::clone(&dialer_proxy_ohm);
            let dialer_proxy_ctx = Arc::clone(&dialer_proxy_ctx);
            // GH #555：继承链由拨号层显式传入（已含本次 tag，环/深度已校验），
            // 不再从 task-local 推导——链状态跨 dispatch 边界是数据不是环境。
            let inherited: Vec<String> = chain.path().to_vec();
            Box::pin(async move {
                let Some(handler) = ohm.get_handler(&tag) else {
                    #[allow(clippy::io_other_error)] // 存量清零批次
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "there is no outbound handler for dialerProxy",
                    ));
                };
                tracing::debug!(tag = %tag, "redirecting request to dialerProxy {tag}");
                // Go redirect（dialer.go:120-135）：两对 pipe，一端 dispatch 给
                // chained handler，另一端包装为 Connection 返回。
                // ponytail: 512KiB duplex 缓冲近似 Go 无界 pipe，超出走背压。
                let (client, server) = tokio::io::duplex(512 * 1024);
                let (server_r, server_w) = tokio::io::split(server);
                let link = xray_transport::link::Link::new(
                    xray_buf::io::new_reader(server_r),
                    xray_buf::io::new_writer(server_w),
                );
                let fut = handler.dispatch(&dest, link);
                // 本链与实例钩子随 dispatch 任务继承（task-local 不跨 spawn）：
                // 多跳链的下一跳仍在同一拨号链上，运行期环在里层显式报错。
                let nested_hook = ohm.dialer_proxy_hook();
                // 实例 DNS 作用域同样跨 spawn 边界继承（Some/None 权威）。
                let dns_scope =
                    xray_transport::system_dialer::SYSTEM_DNS_CLIENT.try_with(Clone::clone).ok();
                // GH #713：实例出站网卡作用域同样跨 spawn 边界继承。
                let iface_scope =
                    xray_transport::system_dialer::TUN_OUTBOUND_IFACE.try_with(Clone::clone).ok();
                let dispatch = xray_transport::system_dialer::DIALER_PROXY.scope(
                    nested_hook,
                    xray_transport::system_dialer::DIALER_PROXY_CHAIN.scope(
                        inherited,
                        async move {
                            let inner = async move {
                                match dns_scope {
                                    Some(client) => {
                                        xray_transport::system_dialer::SYSTEM_DNS_CLIENT
                                            .scope(client, fut)
                                            .await;
                                    },
                                    None => {
                                        let _ = fut.await;
                                    },
                                }
                            };
                            match iface_scope {
                                Some(policy) => {
                                    xray_transport::system_dialer::TUN_OUTBOUND_IFACE
                                        .scope(policy, inner)
                                        .await;
                                },
                                None => inner.await,
                            }
                        },
                    ),
                );
                // §3.5.6 ①类：投递任务归 dialerProxy arm scope（装配期登记进
                // Instance），停机随 scope 取消；闸关即拒（禁静默掉链路）。
                if dialer_proxy_ctx.spawn(dispatch).is_err() {
                    return Err(std::io::Error::other("dialerProxy: shutting down"));
                }
                Ok(Box::new(xray_transport::connection::DuplexConnection::new(client))
                    as Box<dyn xray_transport::connection::Connection>)
            })
        });
    ohm.install_dialer_proxy_hook(Some(dialer_proxy_hook));

    for (bridge, via_tag) in mux_bridges {
        use xray_app_dispatcher::OutboundHandlerManager;
        // bd 16uis：`via` 指向未注册的 tag 不得回落 default——default 若为
        // freedom 则用户以为在走代理、实际明文直连（o91s4 同型事故）。
        let underlying = match via_tag.as_deref() {
            Some(t) => ohm.get_handler(t).ok_or_else(|| {
                BuildError::Parse(format!(
                    "outbound `{}` (mux): settings.via `{t}` is not a registered outbound",
                    bridge.tag()
                ))
            })?,
            None => ohm.get_default_handler().ok_or_else(|| {
                BuildError::Parse(format!(
                    "outbound `{}` (mux): no underlying outbound to carry mux sessions",
                    bridge.tag()
                ))
            })?,
        };
        bridge.set_underlying(underlying);
        tracing::debug!(tag = %bridge.tag(), "mux underlying configured");
    }

    Ok(())
}

/// 解析 sendThrough 为源地址规格。对齐 Go `infra/conf/xray.go:287-301`：
/// - 含 `/` → CIDR（前缀存 spec，拨号时随机取址，等价 Go `ViaCidr`+`ParseRandomIP`）
/// - 域名只允许 `origin` / `srcip`（其余域名为配置错误，同 Go `"unable to send through"`）
/// - IP → 固定源地址（Go `Via = address.Build()`）
fn parse_send_through(
    raw: &Option<String>,
) -> std::result::Result<Option<xray_transport::system_dialer::SendThroughSpec>, BuildError> {
    use xray_transport::system_dialer::SendThroughSpec;

    let Some(raw) = raw else { return Ok(None) };
    // Go ParseSendThough（xray.go:654）：取 "/" 前的地址部分
    let addr_part = raw.split('/').next().unwrap_or_default();
    let prefix_part = raw.split('/').nth(1);

    if let Some(prefix) = prefix_part {
        // CIDR 形态：地址必须可解析为 IP（Go ParseRandomIP 组 `ip+"/"+prefix`）
        let base: std::net::IpAddr = addr_part
            .parse()
            .map_err(|_| BuildError::Parse(format!("unable to send through: {raw}")))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| BuildError::Parse(format!("invalid sendThrough CIDR prefix: {raw}")))?;
        let max = if base.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(BuildError::Parse(format!("invalid sendThrough CIDR prefix: {raw}")));
        }
        return Ok(Some(SendThroughSpec::Cidr { base, prefix }));
    }

    // std IpAddr 解析覆盖 Go net.ParseAddress 的 IP family 判定；
    // 解析失败 = Go 的 Domain 分支（只允许 origin/srcip，xray.go:293-298）
    match addr_part.parse::<std::net::IpAddr>() {
        Ok(ip) => Ok(Some(SendThroughSpec::Fixed(ip))),
        Err(_) if addr_part == "origin" => Ok(Some(SendThroughSpec::Origin)),
        Err(_) if addr_part == "srcip" => Ok(Some(SendThroughSpec::SrcIp)),
        Err(_) => Err(BuildError::Parse(format!("unable to send through: {raw}"))),
    }
}

/// 用 sendThrough 包装 dial_fn：每次拨号 resolve 源 IP 并设 [`DIAL_SRC`] scope。
///
/// 对应 Go `handler.go:303-307`（Handler.Dial 把 `Via` 写入 `ob.Gateway`）+
/// `dialer.go:228-235`（DialSystem 读 `ob.Gateway` 传 src）。代理链 dispatch
/// 不经 dial_fn（DialBridge::dispatch_via_chain），天然等价 Go
/// `SetOutboundGateway` 的 `!ProxySettings.HasTag()` 门控。
pub(crate) fn wrap_dial_with_send_through(
    dial: xray_app_dispatcher::default::DialFn,
    spec: xray_transport::system_dialer::SendThroughSpec,
) -> xray_app_dispatcher::default::DialFn {
    Arc::new(move |dest: &Destination| {
        let dial = Arc::clone(&dial);
        let spec = spec.clone();
        let dest = dest.clone();
        Box::pin(async move {
            match spec.resolve() {
                Some(ip) => {
                    xray_transport::system_dialer::DIAL_SRC.scope(Some(ip), dial(&dest)).await
                },
                None => dial(&dest).await,
            }
        })
    })
}

/// 包装 DialBridge 为 `(handler, Some(dial_bridge_arc), proxy_chain_tag)` 三元组。
///
/// `proxy_chain_tag` 存在时保留 `Arc<DialBridge>` 引用，以便 Phase 2 设置代理链。
/// `target_strategy` 有效（非 AsIs）时先经 [`wrap_dial_with_target_strategy`]
/// 包装 dial_fn（bd bqm）。
#[allow(clippy::type_complexity)] // 返回类型即三组件装配形态
#[allow(
    clippy::too_many_arguments,
    reason = "装配期一次性参数搬运：tag/dial/proxy_chain/target_strategy/dns/send_through/level/policy 各自来自不同配置面，聚成 struct 只是把参数搬到字段，不减少耦合"
)]
pub(crate) fn wrap_bridge(
    tag: String,
    dial_fn: xray_app_dispatcher::default::DialFn,
    proxy_chain_tag: &Option<String>,
    target_strategy: Option<DomainStrategy>,
    dns: Option<&Arc<xray_app_dns::DnsService>>,
    send_through: Option<&xray_transport::system_dialer::SendThroughSpec>,
    // 出站腿的 user level：Go vless/vmess outbound 用 `request.User.Level` 查档
    // （vless/outbound.go:291、vmess/outbound.go:136），其余协议无该面 → 0。
    level: u32,
    // sm80③/czwu：session policy（Go freedom.go:393）。freedom 走
    // settings.userLevel（`build_freedom_outbound` 自算），此处是 vless/vmess
    // 之外的固定档位（0）。
    policy_manager: Option<&dyn xray_features::policy::PolicyManager>,
) -> std::result::Result<
    (Arc<dyn DispatchHandler>, Option<Arc<DialBridge>>, Option<String>),
    BuildError,
> {
    let dial_fn = match target_strategy {
        Some(s) => wrap_dial_with_target_strategy(dial_fn, s, dns.cloned()),
        None => dial_fn,
    };
    // sendThrough（bd 7zc）包装在最外层：targetStrategy 改写目标后再定源地址族
    let dial_fn = match send_through {
        Some(spec) => wrap_dial_with_send_through(dial_fn, spec.clone()),
        None => dial_fn,
    };
    let bridge = Arc::new(DialBridge::new(tag, dial_fn));
    if let Some(pm) = policy_manager {
        bridge
            .with_policy(xray_features::policy::PolicyManager::policy_for_level(pm, level).timeout);
    }
    let handler = Arc::clone(&bridge) as Arc<dyn DispatchHandler>;
    let bridge_ref = if proxy_chain_tag.is_some() { Some(bridge) } else { None };
    Ok((handler, bridge_ref, proxy_chain_tag.clone()))
}

#[allow(private_interfaces)] // 存量清零批次
/// 构建单个 outbound handler（动态 AddOutbound 用，bd bg7）。
///
/// 与 `try_build_handler` 同一构建路径（协议全覆盖），mux outbound 返回
/// `Unsupported`（动态 mux 依赖 register_outbounds 的 Phase 2 二次扫描，
/// API 场景不适用）。DNS 服务未注入（API 路径暂无 DnsService 传递链），
/// targetStrategy=Force* 在该路径下解析域名会失败断链。
pub fn build_single_outbound(
    ob: &BuiltOutbound,
) -> std::result::Result<Arc<dyn DispatchHandler>, BuildError> {
    build_single_outbound_with_dns(ob, None, None, None)
}

/// [`build_single_outbound`] 的实例 DNS 客户端 + loopback sink 版本（GH #712 / #534）。
///
/// 动态 AddOutbound 路径装配层已知所属 Instance 时传入：DNS 客户端使 handler（含
/// mux 底层）解析到本实例；loopback sink 使动态 loopback 出站能真正回注重分发。
/// 无 sink 的 loopback 在此显式拒绝——不得注册「黑洞式」可用出站（GH #534）。
pub(crate) fn build_single_outbound_with_dns(
    ob: &BuiltOutbound,
    system_dns_client: Option<&Arc<dyn xray_features::dns::DnsClient>>,
    loopback_sink: Option<&Arc<dyn LoopbackSink>>,
    outbound_iface_policy: Option<&xray_transport::system_dialer::OutboundInterfacePolicy>,
) -> std::result::Result<Arc<dyn DispatchHandler>, BuildError> {
    build_single_outbound_scoped(ob, system_dns_client, loopback_sink, outbound_iface_policy)
}

fn build_single_outbound_scoped(
    ob: &BuiltOutbound,
    system_dns_client: Option<&Arc<dyn xray_features::dns::DnsClient>>,
    loopback_sink: Option<&Arc<dyn LoopbackSink>>,
    outbound_iface_policy: Option<&xray_transport::system_dialer::OutboundInterfacePolicy>,
) -> std::result::Result<Arc<dyn DispatchHandler>, BuildError> {
    if ob.entry.kind == "loopback" && loopback_sink.is_none() {
        return Err(BuildError::Unsupported(
            "loopback outbound requires the instance dispatcher loopback sink; \
             this construction path has none"
                .to_string(),
        ));
    }
    let mut mux_bridges = Vec::new();
    let (handler, _, _) = try_build_handler_scoped(
        ob,
        loopback_sink.cloned(),
        &mut mux_bridges,
        None,
        &std::collections::HashMap::new(),
        None, // sm80③：API 单构建路径无 policy manager，SessionDefault 兜底
        system_dns_client,
        outbound_iface_policy,
    )?;
    Ok(handler)
}

#[allow(private_interfaces)] // 存量清零批次
/// proto `OutboundHandlerConfig`（gRPC AddOutbound）→ `BuiltOutbound`。
///
/// 解码协议与类型校验由共享解码器（`proto_config::built_outbound_from_proto`）
/// 统一承担（GH #396 / bd inv04）：标准 `xray.*` TypedMessage 按 protobuf wire
/// 严格解码（`SenderConfig` / 选中 proxy Config 类型名必须精确匹配）；仅
/// `xray.rust.json.` 显式前缀走 Rust CLI 旧 JSON 便利方言。
pub fn built_outbound_from_proto(
    cfg: &OutboundHandlerConfigProto,
) -> std::result::Result<BuiltOutbound, BuildError> {
    crate::proto_config::built_outbound_from_proto(cfg)
        .map_err(|e| BuildError::Parse(e.to_string()))
}

/// commander HandlerService 的生产 outbound 运行时（bd ze3/bg7）。
///
/// 把 gRPC AddOutbound 的 proto config 经 [`built_outbound_from_proto`] →
/// [`build_single_outbound`] 构建真实 handler 注册进 [`SimpleOhm`]——对应 Go
/// `app/proxyman/command/handlers.go` 的 `addOutbound`（CreateObject + ohm.AddHandler）。
pub struct ApiOutboundRuntime {
    ohm: Arc<SimpleOhm>,
    /// 所属实例的 system dialer DNS 客户端（GH #712，动态出站同走实例作用域）。
    system_dns_client: Option<Arc<dyn xray_features::dns::DnsClient>>,
    /// 所属实例的出站网卡策略（GH #713）。
    outbound_iface_policy: Option<xray_transport::system_dialer::OutboundInterfacePolicy>,
    /// 所属实例 dispatcher 的 loopback 回注 sink（GH #534，动态 loopback 出站用）。
    loopback_sink: Option<Arc<dyn LoopbackSink>>,
}

impl ApiOutboundRuntime {
    #[must_use]
    pub fn new(ohm: Arc<SimpleOhm>) -> Self {
        Self { ohm, system_dns_client: None, outbound_iface_policy: None, loopback_sink: None }
    }

    /// 绑定所属实例的出站网卡策略（GH #713）。
    #[must_use]
    pub fn with_outbound_iface_policy(
        mut self,
        policy: Option<xray_transport::system_dialer::OutboundInterfacePolicy>,
    ) -> Self {
        self.outbound_iface_policy = policy;
        self
    }

    /// 绑定所属实例的 system dialer DNS 客户端（GH #712）。
    #[must_use]
    pub fn with_system_dns_client(
        mut self,
        client: Option<Arc<dyn xray_features::dns::DnsClient>>,
    ) -> Self {
        self.system_dns_client = client;
        self
    }

    /// 绑定所属实例 dispatcher 的 loopback 回注 sink（GH #534）。
    ///
    /// 未绑定 ⇒ 动态 AddOutbound 的 loopback 在构建期显式 `Unsupported` 拒绝，
    /// 不注册一个无法回注的黑洞 handler。
    #[must_use]
    pub fn with_loopback_sink(mut self, sink: Arc<dyn LoopbackSink>) -> Self {
        self.loopback_sink = Some(sink);
        self
    }
}

impl xray_app_commander::OutboundRuntime for ApiOutboundRuntime {
    fn add_outbound(&self, cfg: &OutboundHandlerConfigProto) -> std::result::Result<(), String> {
        let ob = built_outbound_from_proto(cfg).map_err(|e| e.to_string())?;
        // Go `app/proxyman/command/handlers.go` AddHandler：tag 已存在即
        // "existing tag found"（快路径，先于构建）。
        if self.ohm.get_handler(&cfg.tag).is_some() {
            return Err(format!("existing tag found: {}", cfg.tag));
        }
        let handler = build_single_outbound_scoped(
            &ob,
            self.system_dns_client.as_ref(),
            self.loopback_sink.as_ref(),
            self.outbound_iface_policy.as_ref(),
        )
        .map_err(|e| e.to_string())?;
        // bd 9c8k6 ③：**权威**判定在 `add_if_absent` 内（查重 + 插入同一临界区）。
        // 旧实现此处直接 `ohm.add`（upsert 覆盖）：并发同 tag 两个请求都能通过上面的
        // 快路径查重，后者静默覆盖前者的 handler ⇒ 输家拿到"成功"但 handler 被换掉。
        self.ohm.add_if_absent(&cfg.tag, handler)
    }

    fn remove_outbound(&self, tag: &str) -> std::result::Result<(), String> {
        // Go `outbound.Manager.RemoveHandler`（proxyman/outbound/outbound.go:130-145）：
        // 空 tag 才报错（`common.ErrNoClue`），非空 tag 直接 `delete` ⇒ 不存在也返
        // nil（幂等，GH #385）。
        if tag.is_empty() {
            return Err("not enough information for making a decision".to_string());
        }
        self.ohm.remove(tag);
        Ok(())
    }

    fn list_outbound_tags(&self) -> Vec<String> {
        // Go `ListHandlers` 口径：untagged + tagged 全列（GH #381）。
        self.ohm.list_handler_tags()
    }
}

/// 默认 `maxReuseTimes`（Go `NormalizeConfig` 缺省 1024；legacy 顶层 mux 同值）。
const DEFAULT_MAX_REUSE_TIMES: u32 = 1024;

/// `mux_json` 整数字段读取：缺省/null → `None`，非整数或越界 → `Err`。
fn mux_json_int<T: TryFrom<i64>>(v: &serde_json::Value, key: &str) -> Result<Option<T>, ()> {
    match v.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(raw) => raw.as_i64().and_then(|n| T::try_from(n).ok()).map(Some).ok_or(()),
    }
}

/// 出站 mux 运行期解析结果（覆盖 legacy 顶层 `mux` 与 `settings.multiplex` 新形态）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedMux {
    /// TCP 最大内层连接数；`None` = 仅 xudp 池启用（TCP 直通底层出站）。
    tcp_max_inner_conns: Option<u32>,
    xudp_mode: XudpMode,
    udp443_policy: Option<xray_app_dispatcher::default::Udp443Policy>,
    max_reuse_times: u32,
    xudp_max_reuse_times: u32,
}

fn parse_mux_runtime(ob: &BuiltOutbound) -> Result<Option<ResolvedMux>, ()> {
    let Some(v) = ob.mux_json.as_ref() else { return Ok(None) };
    if !v.is_object() {
        return Err(());
    }
    let enabled = match v.get("enabled") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(_) => return Err(()),
    };
    let xudp_proxy_udp_443 = match v.get("xudpProxyUDP443") {
        None | Some(serde_json::Value::Null) => "",
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => return Err(()),
    };
    let max_inner = mux_json_int::<i16>(v, "maxInnerConns")?;
    let xudp_max_inner = mux_json_int::<i16>(v, "xudpMaxInnerConns")?;
    if max_inner.is_some() || xudp_max_inner.is_some() {
        // 新形态（`settings.multiplex` 规范化 JSON，Go 7a229698 语义）
        let tcp = max_inner.unwrap_or(0);
        let udp = xudp_max_inner.unwrap_or(0);
        if tcp <= 0 && udp <= 0 {
            return Ok(None);
        }
        let reuse = |key: &str| -> Result<u32, ()> {
            Ok(mux_json_int::<i32>(v, key)?
                .filter(|n| *n > 0)
                .map_or(DEFAULT_MAX_REUSE_TIMES, |n| (n as u32).min(u32::from(u16::MAX))))
        };
        return Ok(Some(ResolvedMux {
            tcp_max_inner_conns: (tcp > 0).then_some(tcp as u32),
            xudp_mode: if udp > 0 { XudpMode::Manager(udp as u32) } else { XudpMode::Carrier },
            udp443_policy: xray_app_dispatcher::default::Udp443Policy::from_mux(
                true,
                xudp_proxy_udp_443,
            ),
            max_reuse_times: reuse("maxReuseTimes")?,
            xudp_max_reuse_times: reuse("xudpMaxReuseTimes")?,
        }));
    }
    // legacy 顶层 mux（Go 26.11.9 前形态；本仓 D1=b 保留兼容）
    if !enabled {
        return Ok(None);
    }
    let concurrency = mux_json_int::<i16>(v, "concurrency")?.unwrap_or(0);
    if concurrency < 0 {
        return Ok(None);
    }
    let tcp = if concurrency == 0 { 8 } else { concurrency as u32 };
    let xudp = mux_json_int::<i16>(v, "xudpConcurrency")?.unwrap_or(0);
    let xudp_mode = match xudp {
        n if n < 0 => XudpMode::Direct,
        0 => XudpMode::Carrier,
        n => XudpMode::Manager(n as u32),
    };
    Ok(Some(ResolvedMux {
        tcp_max_inner_conns: Some(tcp),
        xudp_mode,
        udp443_policy: xray_app_dispatcher::default::Udp443Policy::from_mux(
            true,
            xudp_proxy_udp_443,
        ),
        max_reuse_times: DEFAULT_MAX_REUSE_TIMES,
        xudp_max_reuse_times: DEFAULT_MAX_REUSE_TIMES,
    }))
}

/// 解析 `BuiltOutbound.mux_json`（legacy 顶层 `mux` 或 `settings.multiplex`）；
/// 解析失败告警并视作未启用（配置期硬校验在 xray-conf Build）。
fn resolve_outbound_mux(ob: &BuiltOutbound) -> Option<ResolvedMux> {
    match parse_mux_runtime(ob) {
        Ok(m) => m,
        Err(()) => {
            tracing::warn!(tag = %ob.tag, "invalid mux config, ignoring");
            None
        },
    }
}

/// 从 `BuiltOutbound.mux_json` 解析该出站自身的 UDP/443（QUIC over XUDP）策略。
///
/// 对应 Go `NewHandler` 中 `senderSettings.MultiplexSettings` → `Handler.udp443`
/// 的构建链（`app/proxyman/outbound/handler.go:122-168`）：仅 mux enabled 的
/// 出站有 Some。策略归属 handler 本体（GH #386：初始装配与动态 Add 同一构造
/// 路径；dispatch 按取到的 handler 裁决，无跨注册表错配）。
pub(crate) fn outbound_udp443_policy(
    ob: &BuiltOutbound,
) -> Option<xray_app_dispatcher::default::Udp443Policy> {
    resolve_outbound_mux(ob).and_then(|m| m.udp443_policy)
}
/// 本实例 system DNS 作用域的 outbound handler 包装（GH #712）。
///
/// 协议层拨号经兼容入口 `dial_system` / `lookup_for_ip` 读取环境态；本包装在
/// 本实例 handler 的 dispatch future 上 `scope` 本实例 DNS 客户端（作用域内
/// Some/None 权威），多实例交错拨号各命中自己的解析器。外层已 scope 时沿用
/// 外层值（双包幂等，不覆盖实例作用域）。
struct SystemDnsScopeHandler {
    inner: Arc<dyn DispatchHandler>,
    dns_client: Option<Arc<dyn xray_features::dns::DnsClient>>,
    outbound_iface_policy: Option<xray_transport::system_dialer::OutboundInterfacePolicy>,
}

impl SystemDnsScopeHandler {
    fn effective_iface_policy(
        &self,
    ) -> Option<xray_transport::system_dialer::OutboundInterfacePolicy> {
        match xray_transport::system_dialer::TUN_OUTBOUND_IFACE.try_with(Clone::clone) {
            Ok(scoped) => scoped,
            Err(_) => self.outbound_iface_policy.clone(),
        }
    }

    fn scope_dial(&self, fut: PinFuture<()>) -> PinFuture<()> {
        let client = self.effective_client();
        let policy = self.effective_iface_policy();
        Box::pin(xray_transport::system_dialer::TUN_OUTBOUND_IFACE.scope(policy, async move {
            xray_transport::system_dialer::SYSTEM_DNS_CLIENT.scope(client, fut).await
        }))
    }

    fn effective_client(&self) -> Option<Arc<dyn xray_features::dns::DnsClient>> {
        match xray_transport::system_dialer::SYSTEM_DNS_CLIENT.try_with(Clone::clone) {
            Ok(scoped) => scoped,
            Err(_) => self.dns_client.clone(),
        }
    }
}

impl std::fmt::Debug for SystemDnsScopeHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemDnsScopeHandler")
            .field("inner", &self.inner)
            .field("has_dns_client", &self.dns_client.is_some())
            .field("has_outbound_iface_policy", &self.outbound_iface_policy.is_some())
            .finish()
    }
}

impl DispatchHandler for SystemDnsScopeHandler {
    fn tag(&self) -> &str {
        self.inner.tag()
    }

    fn handler_kind(&self) -> &'static str {
        self.inner.handler_kind()
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        let inner = Arc::clone(&self.inner);
        let dest = dest.clone();
        self.scope_dial(Box::pin(async move { inner.dispatch(&dest, link).await }))
    }

    fn dispatch_with_access(
        &self,
        dest: &Destination,
        link: Link,
        access: xray_app_dispatcher::AccessContext,
    ) -> PinFuture<()> {
        let inner = Arc::clone(&self.inner);
        let dest = dest.clone();
        self.scope_dial(Box::pin(
            async move { inner.dispatch_with_access(&dest, link, access).await },
        ))
    }

    /// A1 直派（bd 5nzi5）：转发到内层 dial 型出站，拨号与本 wrapper 的 dispatch
    /// future 同权威语义（实例 SYSTEM_DNS_CLIENT / TUN_OUTBOUND_IFACE 作用域内；
    /// 外层已 scope 时沿用外层值，双包幂等）。
    fn dispatch_direct_raw(
        &self,
        dest: &Destination,
        inbound_tag: &str,
    ) -> Option<PinFuture<Option<Link>>> {
        let fut = self.inner.dispatch_direct_raw(dest, inbound_tag)?;
        let client = self.effective_client();
        let policy = self.effective_iface_policy();
        Some(Box::pin(async move {
            xray_transport::system_dialer::TUN_OUTBOUND_IFACE
                .scope(policy, async move {
                    xray_transport::system_dialer::SYSTEM_DNS_CLIENT.scope(client, fut).await
                })
                .await
        }))
    }
}

/// 给 outbound handler 包上本实例 system DNS + 出站网卡作用域（GH #712/#713）。
pub(crate) fn scope_handler_dial(
    handler: Arc<dyn DispatchHandler>,
    dns_client: Option<Arc<dyn xray_features::dns::DnsClient>>,
    outbound_iface_policy: Option<xray_transport::system_dialer::OutboundInterfacePolicy>,
) -> Arc<dyn DispatchHandler> {
    Arc::new(SystemDnsScopeHandler { inner: handler, dns_client, outbound_iface_policy })
}

/// 给 outbound handler 包上本实例 system DNS 作用域（GH #712；无网卡策略）。
#[cfg(test)]
pub(crate) fn scope_handler_system_dns(
    handler: Arc<dyn DispatchHandler>,
    dns_client: Option<Arc<dyn xray_features::dns::DnsClient>>,
) -> Arc<dyn DispatchHandler> {
    scope_handler_dial(handler, dns_client, None)
}

/// 出站级 mux.enabled 包装（w1l8，Go `senderSettings.MultiplexSettings`，
/// `app/proxyman/outbound/handler.go:123-145`）：任意协议出站带
/// `"mux": {"enabled": true}` 时 dispatch 包一层 [`MuxBridge`]——concurrency
/// 0→8（Go "same as before"）、<0 完全禁用不包装。底层 handler 为出站自身，
/// worker carrier 经该出站协议拨向 v1.mux.cool:9527，多连接复用同一 carrier。
/// protocol=="mux" 出站本身已是 MuxBridge，不叠包。UDP443 策略仍由 dispatcher
/// 按 tag 检查、UDP GlobalID 走 [`MuxBridge::dispatch_with_access`]，均不受影响。
#[cfg(test)]
#[allow(clippy::type_complexity)] // 返回三组件装配形态
fn try_build_handler(
    ob: &BuiltOutbound,
    loopback_sink: Option<Arc<dyn LoopbackSink>>,
    mux_bridges: &mut Vec<(Arc<MuxBridge>, Option<String>)>,
    dns: Option<&Arc<xray_app_dns::DnsService>>,
    inbound_default_rules: &std::collections::HashMap<String, xray_proxy_freedom::DefaultRuleType>,
    policy_manager: Option<&dyn xray_features::policy::PolicyManager>,
    system_dns_client: Option<&Arc<dyn xray_features::dns::DnsClient>>,
) -> std::result::Result<
    (Arc<dyn DispatchHandler>, Option<Arc<DialBridge>>, Option<String>),
    BuildError,
> {
    try_build_handler_scoped(
        ob,
        loopback_sink,
        mux_bridges,
        dns,
        inbound_default_rules,
        policy_manager,
        system_dns_client,
        None,
    )
}

#[allow(clippy::type_complexity)] // 返回三组件装配形态
#[allow(clippy::too_many_arguments)]
fn try_build_handler_scoped(
    ob: &BuiltOutbound,
    loopback_sink: Option<Arc<dyn LoopbackSink>>,
    mux_bridges: &mut Vec<(Arc<MuxBridge>, Option<String>)>,
    dns: Option<&Arc<xray_app_dns::DnsService>>,
    inbound_default_rules: &std::collections::HashMap<String, xray_proxy_freedom::DefaultRuleType>,
    policy_manager: Option<&dyn xray_features::policy::PolicyManager>,
    system_dns_client: Option<&Arc<dyn xray_features::dns::DnsClient>>,
    outbound_iface_policy: Option<&xray_transport::system_dialer::OutboundInterfacePolicy>,
) -> std::result::Result<
    (Arc<dyn DispatchHandler>, Option<Arc<DialBridge>>, Option<String>),
    BuildError,
> {
    let (handler, bridge_ref, proxy_chain_tag) = build_protocol_handler(
        ob,
        loopback_sink,
        mux_bridges,
        dns,
        system_dns_client,
        inbound_default_rules,
        policy_manager,
    )?;
    // GH #712：协议 handler 先入实例 DNS 作用域再交给 MuxBridge 当底层——
    // mux worker 在独立 spawned 任务里拨 carrier 时仍持本实例解析器。
    let handler: Arc<dyn DispatchHandler> =
        scope_handler_dial(handler, system_dns_client.cloned(), outbound_iface_policy.cloned());
    if ob.entry.kind != "mux" {
        if let Some(mux) = resolve_outbound_mux(ob) {
            let (mut mux_bridge, _slot) = MuxBridge::new_with_limits(
                ob.tag.clone(),
                mux.tcp_max_inner_conns,
                mux.max_reuse_times,
            );
            mux_bridge = mux_bridge.with_udp443_policy(mux.udp443_policy);
            if mux.udp443_policy == Some(xray_app_dispatcher::default::Udp443Policy::Skip) {
                mux_bridge = mux_bridge.with_udp443_skip();
            }
            match mux.xudp_mode {
                XudpMode::Direct => mux_bridge.udp_direct = true,
                XudpMode::Manager(n) => {
                    mux_bridge.attach_xudp_manager(n, mux.xudp_max_reuse_times);
                },
                XudpMode::Carrier => {},
            }
            mux_bridge.set_underlying(Arc::clone(&handler));
            return Ok((
                Arc::new(mux_bridge) as Arc<dyn DispatchHandler>,
                bridge_ref,
                proxy_chain_tag,
            ));
        }
    }
    Ok((handler, bridge_ref, proxy_chain_tag))
}

/// xudp 模式（Go `NewHandler` :143-164 + 7a229698 `settings.multiplex`）：
/// - `Direct`：legacy `xudpConcurrency < 0`——UDP 直发底层出站
/// - `Carrier`：UDP 并入常规 mux 载体（新形态 `xudpMaxInnerConns == 0`）
/// - `Manager(n)`：UDP 走独立并发=n 的 worker 管理器
///
/// mux 未启用（不包装 MuxBridge）时无消费点，等同 Carrier。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XudpMode {
    Carrier,
    Direct,
    Manager(u32),
}

/// 按协议构建单个 outbound 的 DispatchHandler（DialBridge）。
///
/// 返回 `(handler, dial_bridge_ref, proxy_chain_tag)`。
/// - `handler`: 注册到 Ohm 的 DispatchHandler
/// - `dial_bridge_ref`: 如果是 DialBridge 类型，保留 Arc 引用以便 Phase 2 设置代理链
#[allow(clippy::type_complexity)] // 返回三组件装配形态
pub(crate) fn build_protocol_handler(
    ob: &BuiltOutbound,
    loopback_sink: Option<Arc<dyn LoopbackSink>>,
    mux_bridges: &mut Vec<(Arc<MuxBridge>, Option<String>)>,
    dns: Option<&Arc<xray_app_dns::DnsService>>,
    // GH #277：无 dns app 时 DNS 出站 Hijack 走默认 localdns 客户端。
    dns_client: Option<&Arc<dyn xray_features::dns::DnsClient>>,
    // 入站 tag → 默认 final rule 类型（freedom 默认规则按入站协议名推导，
    // Go getDefaultFinalRule；API 单构建路径传空表 = 无默认规则）
    inbound_default_rules: &std::collections::HashMap<String, xray_proxy_freedom::DefaultRuleType>,
    // sm80③/czwu：session policy manager（Go freedom.go:393/222-225）。
    // freedom 按 settings.userLevel 查档位，其余协议固定 level 0。
    policy_manager: Option<&dyn xray_features::policy::PolicyManager>,
) -> std::result::Result<
    (Arc<dyn DispatchHandler>, Option<Arc<DialBridge>>, Option<String>),
    BuildError,
> {
    // bd jwg8y：`outbound.proxySettings`（应用层代理链）在 Go 26.10.17 已移除
    // （infra/conf/xray.go:322-324 `PrintRemovedFeatureError` → 拒启）。
    // `transportLayer: true` 形态在 xray-conf 装配期已折算成
    // `sockopt.dialerProxy` 并清空本键，能走到这里 = 用户仍在使用已删功能。
    // Rust 继续消费即"复活已删功能"：同份配置一跑一拒，且链式语义与
    // dialerProxy 并存会出现两套代理链账本。
    if ob.proxy_settings_json.is_some() {
        return Err(BuildError::Parse(
            "outbound \"proxySettings\" has been removed; use \"streamSettings.sockopt.dialerProxy\""
                .to_string(),
        ));
    }
    // 应用层代理链 tag 恒 None：`proxySettings` 已被上面的门拒启（bd jwg8y），
    // 唯一幸存的链形态是 `sockopt.dialerProxy`（transport 层，走实例 DialerProxy 钩子）。
    let proxy_chain_tag: Option<String> = None;
    // targetStrategy（bd bqm）：字符串 → 枚举；AsIs（无策略）不包装
    // （Go handler.go:184 `HasStrategy()` 门控）
    let target_strategy =
        ob.target_strategy.as_deref().and_then(parse_target_strategy).filter(|s| s.has_strategy());
    // sendThrough（bd 7zc）：outbound 顶层字段 → 源地址规格（Go xray.go:287-301）
    let send_through = parse_send_through(&ob.send_through)?;
    // sockopt 数值/类型启动期硬错（Go 解码期语义；参数须是 `streamSettings.sockopt`
    // 子对象，传整个 streamSettings 会让本门恒空转，bd fop51 顺带修）。
    xray_transport::dialer::StreamSettings::validate_sockopt_json(
        ob.stream_settings_json.as_ref().and_then(|v| v.get("sockopt")),
    )
    .map_err(|e| BuildError::Parse(e.to_string()))?;

    // T4.2 phase 4 / W1-1a：构造走 xray-frame PluginRegistry（唯一路径，旧 match
    // 已删）。注册表值转发 phase 1 同一构造函数；未命中 = 未支持协议，显式
    // Unsupported（不静默构造）。
    if let Some(builder) = crate::arm_registry::lookup_outbound_builder(ob.entry.kind.as_str()) {
        return builder(crate::arm_builders::OutboundCtx {
            ob,
            loopback_sink,
            mux_bridges,
            dns,
            dns_client,
            inbound_default_rules,
            policy_manager,
            proxy_chain_tag,
            target_strategy,
            send_through: send_through.as_ref(),
            plugin_ctx: crate::arm_builders::arm_plugin_ctx(ob.entry.kind.as_str()),
        });
    }
    Err(BuildError::Unsupported(ob.entry.kind.clone()))
}

/// Mux outbound handler（mbc/nww）。
///
/// 持有 mux `ClientManager`。dispatch 时 pick worker → `ClientWorker::dispatch`
/// 把 link 桥接成 mux session（首帧 New，后续 Keep 帧，carrier 经底层 outbound
/// 拨向 v1.mux.cool:9527）。底层 handler 经 [`UnderlyingSlot`] 延迟注入。
pub struct MuxBridge {
    tag: String,
    /// worker 选择器（直接持 Arc：`pick_internal` 才能按需 bootstrap 首个
    /// worker——`ClientManager::dispatch` 的 `pick_available` 只选已建 worker，
    /// 无法创建，见 xray-mux handler.rs:138 注脚）。
    picker: Arc<IncrementalWorkerPicker>,
    /// TCP 是否走 mux：`settings.multiplex` 仅启 `xudpMaxInnerConns`
    /// （`maxInnerConns == 0`）时为 false ⇒ TCP 直通底层出站（Go `c.tcp == nil`）。
    tcp_mux_enabled: bool,
    slot: UnderlyingSlot,
    /// UDP/443 skip 旁路（Go handler.go:226-228 `case "skip": goto out`）。
    udp443_skip: bool,
    /// 本出站自持的 UDP/443 策略（GH #386；Go `Handler.udp443`）。
    udp443_policy: Option<xray_app_dispatcher::default::Udp443Policy>,
    /// xudpConcurrency < 0：UDP 全量直发底层出站（Go `ClientManager{Enabled:false}`）。
    udp_direct: bool,
    /// xudpConcurrency > 0：UDP 独立 worker 管理器（Go `h.xudp` 独立
    /// ClientManager，并发账本独立于 TCP 载体）。None = UDP 并入常规载体
    /// （Go `h.xudp = nil`）。
    xudp_picker: Option<Arc<IncrementalWorkerPicker>>,
}

/// mux `ClientStrategy`（Go `ClientStrategy{MaxInnerConns, MaxReuseTimes}`）。
///
/// `max_reuse_times` = Go `maxReuseTimes`/`xudpMaxReuseTimes`（缺省 1024，
/// 见 `NormalizeConfig`）；0 用缺省，>65535 夹到 u16::MAX（Go worker 的
/// `count == 65535` 封顶，Rust 侧 `allocate` 按 u16 比较）。累计连接达限后
/// `is_closing → is_full` → picker 另建 carrier（滚动退役）。
fn mux_client_strategy(concurrency: u32, max_reuse_times: u32) -> ClientStrategy {
    let max_connection = if max_reuse_times == 0 {
        DEFAULT_MAX_REUSE_TIMES
    } else {
        max_reuse_times.min(u32::from(u16::MAX))
    };
    ClientStrategy { max_concurrency: concurrency, max_connection }
}

impl MuxBridge {
    /// 构造 Mux outbound handler。`concurrency` 为最大并发会话数（0 = 不限制）。
    #[must_use]
    pub fn new(tag: impl Into<String>, concurrency: u32) -> (Self, UnderlyingSlot) {
        Self::new_with_limits(tag, Some(concurrency), DEFAULT_MAX_REUSE_TIMES)
    }

    /// 按解析结果构造：`tcp_max_inner_conns = None` 表示仅 xudp 池启用，
    /// TCP（及无 xudp 可用的 UDP）直通底层出站。
    pub(crate) fn new_with_limits(
        tag: impl Into<String>,
        tcp_max_inner_conns: Option<u32>,
        max_reuse_times: u32,
    ) -> (Self, UnderlyingSlot) {
        let strategy = mux_client_strategy(tcp_max_inner_conns.unwrap_or(0), max_reuse_times);
        // 空槽构造：register Phase 2 拿到底层 handler 后 set_underlying。

        let slot: UnderlyingSlot = Arc::new(parking_lot::RwLock::new(None));
        let factory = Arc::new(DialingWorkerFactory::with_slot(Arc::clone(&slot), strategy));
        let picker = Arc::new(IncrementalWorkerPicker::new(factory));
        (
            Self {
                tag: tag.into(),
                picker,
                tcp_mux_enabled: tcp_max_inner_conns.is_some(),
                slot: Arc::clone(&slot),
                udp443_skip: false,
                udp443_policy: None,
                udp_direct: false,
                xudp_picker: None,
            },
            slot,
        )
    }

    /// 回填底层 outbound handler（register Phase 2 调用）。
    pub fn set_underlying(&self, handler: Arc<dyn DispatchHandler>) {
        *self.slot.write() = Some(handler);
    }

    /// 是否启用 mux（muxJson 在场即启用，与既有构造恒 true 一致）。
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        true
    }

    /// 开启 UDP/443 skip 旁路：UDP/443 不进 mux 会话，直发底层出站
    /// （Go `case "skip": goto out` → `proxy.Process`）。
    #[must_use]
    pub fn with_udp443_skip(mut self) -> Self {
        self.udp443_skip = true;
        self
    }

    /// 绑定本出站的 UDP/443 策略（GH #386；Go `NewHandler` 的 `h.udp443`）。
    #[must_use]
    pub fn with_udp443_policy(
        mut self,
        policy: Option<xray_app_dispatcher::default::Udp443Policy>,
    ) -> Self {
        self.udp443_policy = policy;
        self
    }

    /// 挂独立 UDP worker 管理器（`xudpMaxInnerConns > 0` / legacy
    /// `xudpConcurrency > 0`）：与 TCP 载体共用底层 slot 拨号，但并发/复用账本
    /// 独立（Go `h.xudp` 独立 ClientManager/Picker）。
    pub(crate) fn attach_xudp_manager(&mut self, concurrency: u32, max_reuse_times: u32) {
        let strategy = mux_client_strategy(concurrency, max_reuse_times);
        let factory = Arc::new(DialingWorkerFactory::with_slot(Arc::clone(&self.slot), strategy));
        self.xudp_picker = Some(Arc::new(IncrementalWorkerPicker::new(factory)));
    }

    /// 直通底层出站（`tcp_mux_enabled == false` 或 UDP 旁路）。
    fn dispatch_underlying(
        &self,
        dest: &Destination,
        link: Link,
        access: Option<xray_app_dispatcher::default::AccessContext>,
    ) -> PinFuture<()> {
        let underlying = self.slot.read().clone();
        let tag = self.tag.clone();
        let dest = dest.clone();
        Box::pin(async move {
            let Some(u) = underlying else {
                tracing::error!(tag = %tag, "mux bypass: no underlying outbound registered");
                return;
            };
            match access {
                Some(access) => u.dispatch_with_access(&dest, link, access).await,
                None => u.dispatch(&dest, link).await,
            }
        })
    }

    /// 按 picker 语义把 link 调度到 worker（对齐 Go `ClientManager.Dispatch`
    /// 的 16 次重试环，client.go:30-53）。
    ///
    /// 准入由 worker 原子判定（`dispatch_with_source`）：只有预提交拒绝
    /// （容量/滚动退役/carrier 预检关闭）归还未触碰的 Link，循环可换 worker
    /// 重试至有界预算耗尽；会话预留后的终端失败不再重放。picker 的
    /// `find_available` 跳过 closed/full worker、无可用时经 factory 新建 carrier。
    async fn dispatch_via_picker(
        picker: &Arc<IncrementalWorkerPicker>,
        dest: &Destination,
        link: Link,
        input: Option<&xray_xudp::GlobalIdInput>,
        tag: &str,
    ) {
        let mut pending = xray_mux::client::Link { reader: link.reader, writer: link.writer };
        for attempt in 0..MAX_DISPATCH_RETRY {
            let Some(worker) = picker.pick_internal().await else {
                tracing::error!(tag = %tag, "mux dispatch: no worker available, dropping link");
                drop(pending);
                return;
            };
            match worker.dispatch_with_source(dest, pending, input, None).await {
                xray_mux::client::DispatchOutcome::Accepted { .. } => return,
                xray_mux::client::DispatchOutcome::Rejected { reason, link } => {
                    if matches!(reason, xray_mux::client::DispatchRejectReason::Closed) {
                        worker.close();
                    }
                    tracing::debug!(
                        tag = %tag,
                        attempt,
                        reason = ?reason,
                        "mux dispatch rejected before commit, retrying"
                    );
                    pending = link;
                },
                xray_mux::client::DispatchOutcome::Failed { reason, session_id } => {
                    tracing::error!(
                        tag = %tag,
                        reason = ?reason,
                        session_id,
                        "mux dispatch failed after session admission, dropping link"
                    );
                    return;
                },
            }
        }
        tracing::error!(
            tag = %tag,
            retries = MAX_DISPATCH_RETRY,
            "mux dispatch: no available worker after retries, dropping link"
        );
    }
}

impl std::fmt::Debug for MuxBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxBridge")
            .field("tag", &self.tag)
            .field("enabled", &self.is_enabled())
            .finish()
    }
}
impl DispatchHandler for MuxBridge {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn udp443_policy(&self) -> Option<xray_app_dispatcher::default::Udp443Policy> {
        self.udp443_policy
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        if !self.tcp_mux_enabled {
            // 仅 xudp 池启用（`maxInnerConns == 0`）：UDP 进 xudp 池（Go
            // `c.tcp == nil` 时 `c.udp` 承担 UDP），其余直通底层出站。
            if dest.network() == xray_common::net::network::Network::UDP {
                if let Some(picker) = self.xudp_picker.clone() {
                    let dest = dest.clone();
                    let tag = self.tag.clone();
                    return Box::pin(async move {
                        Self::dispatch_via_picker(&picker, &dest, link, None, &tag).await;
                    });
                }
            }
            return self.dispatch_underlying(dest, link, None);
        }
        let dest = dest.clone();
        let tag = self.tag.clone();
        let picker = Arc::clone(&self.picker);
        Box::pin(async move {
            Self::dispatch_via_picker(&picker, &dest, link, None, &tag).await;
        })
    }

    /// bd 4jyhm：带源调度（Go client.go:271 `xudp.GetGlobalID(ctx)`）——
    /// UDP 目标 + cone 恒开（Go ce074ce5 移除 `XRAY_CONE_DISABLED`）时按入站源
    /// （`access.from`）计算 XUDP GlobalID 随 New 帧下发，服务端按 GlobalID
    /// 复用 cone 会话。TCP/无源/非白名单入站走普通 dispatch。
    /// 入站白名单逐字对齐 Go（`xudp.go:69-70`，单一事实源
    /// `xray_xudp::CONE_INBOUND_WHITELIST`；bd kol4a 起 relay 面接线 `from` +
    /// `inbound_name`，白名单由本方法显式判定而非「from 非空」近似）。
    fn dispatch_with_access(
        &self,
        dest: &Destination,
        link: Link,
        access: xray_app_dispatcher::default::AccessContext,
    ) -> PinFuture<()> {
        // UDP 直发旁路：xudpConcurrency < 0（Go `ClientManager{Enabled:false}`）
        // 全量 UDP 直发；UDP/443 skip（Go handler.go:226-228 `case "skip"`）
        // 仅 443 端口。底层未注册时回退 mux 载体。Reject 已由 dispatcher 按 tag 处理。
        if dest.network() == xray_common::net::network::Network::UDP
            && (self.udp_direct || (self.udp443_skip && dest.port().value() == 443))
        {
            let underlying = self.slot.read().clone();
            if let Some(u) = underlying {
                return u.dispatch_with_access(dest, link, access);
            }
        }
        if dest.network() != xray_common::net::network::Network::UDP || access.from.is_empty() {
            return self.dispatch(dest, link);
        }
        // bd kol4a：入站协议白名单对齐 Go `xudp.GetGlobalID`
        // （common/xudp/xudp.go:69-70——仅 dokodemo-door/socks/shadowsocks/tun
        // 四族派生 GlobalID；vless/vmess/trojan 等 UDP relay 在 Go 侧返回零值）。
        // 此前 4jyhm 以「from 非空 + UDP dest」近似；relay 接线后 from 的填写面
        // 不再与白名单重合，白名单必须显式判定（否则 vless relay 填 from 即静默
        // 扩大 cone 面）。
        if !xray_xudp::CONE_INBOUND_WHITELIST.contains(&access.inbound_name.as_str()) {
            return self.dispatch(dest, link);
        }
        let dest = dest.clone();
        let tag = self.tag.clone();
        // xudpMaxInnerConns / xudpConcurrency > 0：UDP 走独立管理器（Go
        // `h.xudp`）；否则并入 TCP 载体。TCP 关闭时无 carrier 可并入 ⇒ 直通。
        let picker = match &self.xudp_picker {
            Some(p) => Arc::clone(p),
            None if self.tcp_mux_enabled => Arc::clone(&self.picker),
            None => return self.dispatch_underlying(&dest, link, Some(access)),
        };
        let input = xray_xudp::GlobalIdInput {
            source: format!("udp:{}", access.from),
            source_network: xray_common::net::network::Network::UDP,
            cone: true,
            inbound: access.inbound_name,
        };
        Box::pin(async move {
            Self::dispatch_via_picker(&picker, &dest, link, Some(&input), &tag).await;
        })
    }
}

/// JSON 格式：`{"concurrency": 8, "via": "proxy-out"}`（concurrency 缺省 8）。
pub(crate) fn parse_mux_config(data: &[u8]) -> std::result::Result<(u32, Option<String>), String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let concurrency = v.get("concurrency").and_then(|x| x.as_u64()).unwrap_or(8) as u32;
    let via = v.get("via").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(String::from);
    Ok((concurrency, via))
}
/// 解析 vless outbound settings JSON → VlessOutboundConfig。
///
/// JSON 格式（Go 扁平形态）：`{ "address": "...", "port": 443, "id": "uuid", ... }`。
/// 嵌套 `vnext` 已在 Go 5780f0df / 4bcc8d55 移除 → 键在场即明确硬错。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn parse_vless_config(data: &[u8]) -> std::result::Result<VlessOutboundConfig, String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    if v.get("vnext").is_some() {
        return Err(xray_common::errors::removed_feature_message(
            r#"VLESS outbound "settings.vnext""#,
            r#"flat "settings" ("address", "port", ... directly in "settings")"#,
        ));
    }
    let address = v
        .get("address")
        .and_then(|a| a.as_str())
        .ok_or_else(|| r#"VLESS: "address" is not set"#.to_string())?;
    let port = v
        .get("port")
        .and_then(|p| p.as_u64())
        .ok_or_else(|| r#"VLESS: "port" is not set"#.to_string())?;
    let user_id = v
        .get("id")
        .and_then(|s| s.as_str())
        .ok_or_else(|| r#"VLESS: "id" is not set"#.to_string())?;
    let uuid = UUID::from_str(user_id)?;
    // 可选 user 字段：flow / encryption / level / email（对应 Go infra/conf outbound user）。
    let raw_flow = v.get("flow").and_then(|v| v.as_str()).unwrap_or("");
    // Go infra/conf/vless.go:329-334：白名单仅 "" / XRV / XRV+"-udp443"，其余拒启；
    // -udp443 上 wire 前截成 XRV（outbound.go:250）并把 allowUDP443 记进配置
    // （归一化在 `with_flow` 内走同一份 `normalize_outbound_flow`）。
    xray_proxy_vless::normalize_outbound_flow(raw_flow).map_err(|e| e.to_string())?;
    let encryption = v.get("encryption").and_then(|v| v.as_str()).unwrap_or("").to_string();
    // Go parseVLESSEncryption(.., true)（5d3b40fc）：缺省/空串要求显式 "none"，
    // 畸形串按 mode/rtt/key 段报 Go 同文错误；`None` = 明文 "none"。
    let enc_params = xray_proxy_vless::encryption::parse_client_encryption(&encryption)?;
    let level = v.get("level").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let email = v.get("email").and_then(|v| v.as_str()).unwrap_or("").to_string();
    // 反向代理 Bridge 装配（Go infra/conf/vless.go:302-308：`reverse.tag` 挂在 user 上；
    // 出站侧 `handler.reverse` 由它派生，见 outbound.go:104-125）。tag 指向 portal，
    // domain 取默认 `v1.rvs.cool`；空 tag（或未配置）→ 普通出站，反向域名拨号会显式报错。
    let reverse_tag = v
        .get("reverse")
        .and_then(|r| r.get("tag"))
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .map(String::from);
    // testseed/testpre（Go infra/conf/vless.go:296-321）：扁平形态读 settings 顶层字段。
    let testseed = v
        .get("testseed")
        .and_then(|s| s.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect::<Vec<u32>>())
        .unwrap_or_default();
    let testpre = v.get("testpre").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let config = VlessOutboundConfig::new(
        uuid,
        Address::Domain(address.to_string()),
        Port::new(u16::try_from(port).map_err(|_| "port out of range")?),
    )
    .with_flow(raw_flow)
    .with_encryption(encryption.clone())
    .with_encryption_params(enc_params)
    .with_testseed(testseed)
    .with_testpre(testpre)
    .with_level(level)
    .with_email(email);
    let Some(tag) = reverse_tag else {
        return Ok(config);
    };
    // portal 注册表：tag → PortalConfig{domain: v1.rvs.cool}。出站拨该域名
    // （port 0）时 [`outbound_command`] 判为反向 carrier，发 command=Rvs。
    let registry = xray_proxy_vless::ReverseRegistry::new();
    registry
        .add_reverse(xray_proxy_vless::PortalConfig::new(tag))
        .map_err(|e| format!("vless reverse: {e}"))?;
    Ok(config.with_reverse(Some(Arc::new(registry))))
}

/// 解析 trojan outbound settings JSON → TrojanOutboundConfig。
///
/// JSON 格式（Go 扁平形态）：`{ "address": "...", "port": 443, "password": "..." }`。
/// 嵌套 `servers` 已在 Go 5780f0df / 4bcc8d55 移除 → 键在场即明确硬错。
pub(crate) fn parse_trojan_config(
    data: &[u8],
) -> std::result::Result<TrojanOutboundConfig, String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    if v.get("servers").is_some() {
        return Err(xray_common::errors::removed_feature_message(
            r#"Trojan outbound "settings.servers""#,
            r#"flat "settings" ("address", "port", ... directly in "settings")"#,
        ));
    }
    // Trojan Flow 已移除（Go infra/conf/trojan.go:73-75，`PrintRemovedFeatureError`
    // 无迁移目标）。bd jwg8y：warn+忽略 = 已删功能在 Rust 侧只"半复活"，此处与
    // Go 对齐拒启。
    if let Some(w) = trojan_flow_removed_warning(&v) {
        return Err(w);
    }
    let address = v
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Trojan server address is not set.".to_string())?;
    let port = v.get("port").and_then(|v| v.as_u64()).ok_or_else(|| "missing port".to_string())?;
    let password =
        v.get("password").and_then(|v| v.as_str()).ok_or_else(|| "missing password".to_string())?;
    // 可选字段：level / email（对应 Go infra/conf outbound server）。
    let level = v.get("level").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let email = v.get("email").and_then(|v| v.as_str()).unwrap_or("").to_string();
    Ok(TrojanOutboundConfig::new(
        MemoryAccount::new(password),
        Address::Domain(address.to_string()),
        Port::new(u16::try_from(port).map_err(|_| "port out of range")?),
    )
    .with_level(level)
    .with_email(email))
}

/// 构造 hysteria 出站 rustls ClientConfig。
///
/// 对齐 Go `transport/internet/hysteria/dialer.go:327-330 Dial`：TLS 配置完全来自
/// streamSettings（`tls.ConfigFromStreamSettings`），`security != "tls"` 时配置为
/// nil → 硬错；`tlsSettings` 走与其他传输同一入口
/// [`xray_tls::client_config::build_client_config`]（缺省 webpki-roots 真实验证，
/// pcs / vcn / 自定义根按 Go 字段名生效）。
///
/// bd qp0ya：Rust 私有键 `insecure` 已删——它会关掉证书校验，绕过 Go 在
/// `PostProcessConfigureFile` 对 `allowInsecure` 的硬错语义。该键现在按未知键
/// 忽略（校验恒开）。
pub(crate) fn build_hysteria_tls_config(
    security: &str,
    tls_json: Option<&serde_json::Value>,
    server_name: &str,
) -> std::result::Result<rustls::ClientConfig, String> {
    if !security.eq_ignore_ascii_case("tls") {
        return Err(format!(
            "security must be \"tls\" (Go: tls config is nil), got \"{security}\""
        ));
    }
    let built = xray_tls::client_config::build_client_config("tls", tls_json, server_name)
        .map_err(|e| format!("tlsSettings: {e}"))?;
    match built {
        Some(cfg) => Ok((*cfg).clone()),
        // security 已是 "tls"，build_client_config 恒返回 Some（防御式拒绝而非 panic）。
        None => Err("tlsSettings: no tls config built".to_string()),
    }
}

/// 解析 freedom outbound settings JSON → FreedomConfig。
///
/// 对应 Go `proxy/freedom/freedom.go` Config 字段。JSON 格式：
/// `{ "domainStrategy": "AsIs", "fragment": {...}, "noises": [...] }`
///
/// JSON 解析失败 / domainStrategy 未知值 / finalRules 单条非法 → 硬错
/// （对齐 Go `FreedomConfig.Build` 解码期拒启），空 settings 走缺省。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn parse_freedom_config(data: &[u8]) -> std::io::Result<FreedomConfig> {
    if data.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(FreedomConfig::default());
    }
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("freedom settings JSON: {e}")))?;
    // 单数 `noise` 已移除（Go infra/conf/freedom.go:145-147 `PrintRemovedFeatureError`
    // → 解码期拒启）。bd jwg8y：warn+忽略 = 已删功能在 Rust 侧"半复活"（配置一侧
    // 跑一侧拒，且用户以为噪声生效）。此处拒启。
    if let Some(w) = freedom_noise_removed_warning(&v) {
        return Err(std::io::Error::other(w));
    }
    // Go infra/conf/freedom.go:59-62：`ipsBlocked` 已删除并迁移到 `firewall`，
    // 配置期只 LogWarning（行为 = 忽略该键，与 Go 一致）；本仓此前完全静默
    // （k873k G-15：按老文档写 ipsBlocked 毫无提示）。warn 不带取值（可能很长且
    // 已废弃），只点名键与迁移目标。
    if v.get("ipsBlocked").is_some_and(|x| !x.is_null()) {
        tracing::warn!(
            "freedom: `ipsBlocked` has been removed and migrated to `firewall`; \
             please update your config according to the release note"
        );
    }
    // targetStrategy 非空则优先（Go freedom.go:62-64），否则回退 domainStrategy。
    // Go 字段均为 string：非 string/非 null → 解码期硬错（旧实现静默退 AsIs）。
    let target_strategy = freedom_json_str(&v, "targetStrategy")?;
    let strategy_raw = if target_strategy.is_empty() {
        let domain_strategy = freedom_json_str(&v, "domainStrategy")?;
        (!domain_strategy.is_empty()).then_some(domain_strategy)
    } else {
        Some(target_strategy)
    };
    let domain_strategy = match strategy_raw {
        Some(s) => parse_freedom_domain_strategy(s)?,
        None => DomainStrategy::AsIs,
    };
    // fragment / noises：Go `infra/conf/freedom.go:92-142` + `:217-262` 语义
    // （原为「解析后丢默认值」——配了不生效的静默失效；两条都是抗审查特性，
    // 静默失效比拒启危险）。解析收敛在 freedom crate 的 `Fragment::from_json`
    // / `Noise::from_json`，与 framework 插件段解析同一份代码。
    // Go JSON：null = 缺省；类型不符 = 解码期硬错（旧实现静默当空）。
    let fragment = match v.get("fragment") {
        None | Some(serde_json::Value::Null) => None,
        Some(f) => Some(
            Fragment::from_json(f)
                .map_err(|e| std::io::Error::other(format!("freedom fragment: {e}")))?,
        ),
    };
    let noises: Vec<Noise> = match v.get("noises") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .map(|n| {
                Noise::from_json(n)
                    .map_err(|e| std::io::Error::other(format!("freedom noises: {e}")))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?,
        Some(other) => {
            return Err(std::io::Error::other(format!(
                "freedom noises: expected array, got {other}"
            )));
        },
    };
    // redirect（Go 键，字符串 `"host:port"`，freedom.go:23,166-180）优先；本仓旧扩展
    // `destinationOverride`（对象形态）降级为兼容键，仅在 redirect 缺省时生效。
    let destination_override = xray_proxy_freedom::DestinationOverride::from_settings(&v)
        .map_err(std::io::Error::other)?;
    // userLevel（Go infra/conf/freedom.go UserLevel json 键；czwu③ 出站 policy 档位）
    let user_level = freedom_json_u32(&v, "userLevel")?;
    // D8：`proxyProtocol` 废弃化——兼容读+警告，但不再生效（不写 PROXY 头）；
    // 迁移目标 `streamSettings.finalmask.tcp` 的 `proxy-protocol`。
    let raw_proxy_protocol = freedom_json_u32(&v, "proxyProtocol")?;
    xray_proxy_freedom::warn_deprecated_proxy_protocol(raw_proxy_protocol);
    let proxy_protocol = if (1..=2).contains(&raw_proxy_protocol) { raw_proxy_protocol } else { 0 };
    // firewall（旧 finalRules 兼容读 + 警告）：单条非法整出站拒启（Go Build 硬错）。
    let final_rules: Vec<xray_proxy_freedom::FinalRuleConfig> =
        xray_proxy_freedom::parse_firewall_rules(&v)
            .map_err(|e| std::io::Error::other(format!("freedom finalRule: {e}")))?;
    Ok(FreedomConfig {
        domain_strategy: domain_strategy as i32,
        destination_override,
        proxy_protocol,
        user_level,
        final_rules,
        fragment,
        noises,
    })
}

/// Go JSON string 字段解码语义：缺省/null → 空串，string → 值，其余类型硬错。
fn freedom_json_str<'a>(v: &'a serde_json::Value, key: &str) -> std::io::Result<&'a str> {
    match v.get(key) {
        None | Some(serde_json::Value::Null) => Ok(""),
        Some(serde_json::Value::String(s)) => Ok(s.as_str()),
        Some(other) => Err(std::io::Error::other(format!(
            "freedom settings: `{key}` must be a string, got {other}"
        ))),
    }
}

/// Go JSON uint32 字段解码语义：缺省/null → 0，范围内非负整数 → 值，其余硬错。
fn freedom_json_u32(v: &serde_json::Value, key: &str) -> std::io::Result<u32> {
    match v.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()).ok_or_else(|| {
            std::io::Error::other(format!(
                "freedom settings: `{key}` must be a non-negative 32-bit integer, got {n}"
            ))
        }),
    }
}

/// freedom 单数 `noise` 字段已移除（Go infra/conf/freedom.go:145-147，
/// `PrintRemovedFeatureError("noise = { ... }", "noises = [ { ... } ]")`）。
/// 返回 Go 对齐警告文案；键不存在返回 `None`。
pub(crate) fn freedom_noise_removed_warning(v: &serde_json::Value) -> Option<String> {
    v.get("noise").is_some().then(|| {
        xray_common::errors::removed_feature_message("noise = { ... }", "noises = [ { ... } ]")
    })
}

/// Trojan Flow 已移除（Go infra/conf/trojan.go:73-75 客户端 / :134-136 服务端，
/// `PrintRemovedFeatureError("Flow for Trojan", "")`）。flow 非空时返回 Go 对齐
/// 警告文案（无迁移目标）。
pub(crate) fn trojan_flow_removed_warning(user: &serde_json::Value) -> Option<String> {
    user.get("flow")
        .and_then(|f| f.as_str())
        .is_some_and(|f| !f.is_empty())
        .then(|| xray_common::errors::removed_feature_message("Flow for Trojan", ""))
}

/// 把 domainStrategy 字符串映射为枚举值（Go freedom.go:65-88：ToLower +
/// 11 值全谱含 forceip 族，未知值硬错；错误信息保留原始大小写）。
fn parse_freedom_domain_strategy(s: &str) -> std::io::Result<xray_proxy_freedom::DomainStrategy> {
    use xray_proxy_freedom::DomainStrategy;
    Ok(match s.to_ascii_lowercase().as_str() {
        "asis" | "" => DomainStrategy::AsIs,
        "useip" => DomainStrategy::UseIP,
        "useipv4" => DomainStrategy::UseIPv4,
        "useipv6" => DomainStrategy::UseIPv6,
        "useipv4v6" => DomainStrategy::UseIPv4v6,
        "useipv6v4" => DomainStrategy::UseIPv6v4,
        "forceip" => DomainStrategy::ForceIP,
        "forceipv4" => DomainStrategy::ForceIPv4,
        "forceipv6" => DomainStrategy::ForceIPv6,
        "forceipv4v6" => DomainStrategy::ForceIPv4v6,
        "forceipv6v4" => DomainStrategy::ForceIPv6v4,
        _ => {
            return Err(std::io::Error::other(format!("unsupported domain strategy: {s}")));
        },
    })
}

/// `targetStrategy` 字符串 → 枚举（大小写不敏感）。
///
/// 对应 Go `infra/conf/xray.go:257-282`（`strings.ToLower` switch 的 11 个值）。
/// 非法值返回 None（conf 层 `Config::build` 已校验合法值并硬报错，此处防御兜底）。
fn parse_target_strategy(s: &str) -> Option<DomainStrategy> {
    match s.to_lowercase().as_str() {
        "" | "asis" => Some(DomainStrategy::AsIs),
        "useip" => Some(DomainStrategy::UseIP),
        "useipv4" => Some(DomainStrategy::UseIPv4),
        "useipv6" => Some(DomainStrategy::UseIPv6),
        "useipv4v6" => Some(DomainStrategy::UseIPv4v6),
        "useipv6v4" => Some(DomainStrategy::UseIPv6v4),
        "forceip" => Some(DomainStrategy::ForceIP),
        "forceipv4" => Some(DomainStrategy::ForceIPv4),
        "forceipv6" => Some(DomainStrategy::ForceIPv6),
        "forceipv4v6" => Some(DomainStrategy::ForceIPv4v6),
        "forceipv6v4" => Some(DomainStrategy::ForceIPv6v4),
        _ => None,
    }
}

/// `internet.LookupForIP` 等价实现。
///
/// 对应 Go `transport/internet/dialer.go:87-109` 的 `localAddr == nil` 分支
/// （sendThrough/Via 未接入 bd 7zc，此处恒 nil）：
/// 1. 按 strategy 的 prefer 家族查询（dialer.go:92-95）
/// 2. 失败/空结果 + HasFallback → 按 fallback 家族再查（dialer.go:96-103）
/// 3. 空结果 → ErrEmptyResponse（dialer.go:105-106）
async fn lookup_for_ip(
    dns: &xray_app_dns::DnsService,
    domain: &str,
    strategy: DomainStrategy,
) -> std::result::Result<Vec<std::net::IpAddr>, String> {
    use xray_app_dns::config::IpOption;
    // Go `PreferIP4()/PreferIP6()`（config.go:110-116）：`strategy_table()[1] == 0`
    // 时两家族都启用。`xray_proxy_freedom::DomainStrategy` 已对齐 Go（bd 3ln），
    // 故直接复用 prefer_ipv4/6()，避免重复字面比较。
    let prefer = IpOption {
        ipv4_enable: strategy.prefer_ipv4(),
        ipv6_enable: strategy.prefer_ipv6(),
        fake_enable: false,
    };
    let mut result = dns.lookup_ip(domain, prefer).await;
    let need_fallback = match &result {
        Ok((ips, _)) => ips.is_empty(),
        Err(_) => true,
    };
    if need_fallback && strategy.has_fallback() {
        let fallback = IpOption {
            ipv4_enable: strategy.fallback_ipv4(),
            ipv6_enable: strategy.fallback_ipv6(),
            fake_enable: false,
        };
        result = dns.lookup_ip(domain, fallback).await;
    }
    match result {
        Ok((ips, _)) if !ips.is_empty() => Ok(ips),
        Ok(_) => Err("empty DNS response".to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// 用 targetStrategy 包装 dial_fn：域名目标在拨号前经 DNS 解析改写为 IP。
///
/// 对应 Go `app/proxyman/outbound/handler.go:184-205`（Handler.Dispatch 的
/// TargetStrategy 段）：`HasStrategy` + 域名目标 → `LookupForIP` → 随机选一个
/// IP 改写目标（handler.go:202 `ips[dice.Roll(len(ips))]`）；解析失败时
/// Force* 断链报错（handler.go:192-197）、Use* 回退域名直连（handler.go:190-191）。
///
/// ## `skip_dns_resolve` 门控（Go handler.go:182）
///
/// DNS 上游查询自身（`AccessContext.skip_dns_resolve`）不得再解析目标域名，否则
/// 「NS 地址是域名 → 解析 → 再 dispatch → 再解析」成递归。该标记随 dispatch
/// future 经 `xray_app_dispatcher::default::current_skip_dns_resolve` 抵达此处
/// （`DialFn` 签名不带 session 上下文）。
///
/// ## 与 Go 的差异
///
/// UDP `GetDynamicStrategy(origTargetAddr)` 动态策略未实现（Go handler.go:186-188）；
/// UDP 域名目标按原策略解析
pub(crate) fn wrap_dial_with_target_strategy(
    inner: xray_app_dispatcher::default::DialFn,
    strategy: DomainStrategy,
    dns: Option<Arc<xray_app_dns::DnsService>>,
) -> xray_app_dispatcher::default::DialFn {
    use rand::Rng;
    use xray_common::net::{address::Address, destination::Destination};
    Arc::new(move |dest: &Destination| {
        let inner = Arc::clone(&inner);
        let dns = dns.clone();
        let dest = dest.clone();
        Box::pin(async move {
            // Go handler.go:182：DNS 上游查询自身不解析（否则递归）。放在最前的原因
            // 与 Go 同序——`HasStrategy && IsDomain && !SkipDNSResolve` 里 skip 是最廉
            // 的短路项，且 Force* 策略下也不得因「解析失败」断链。
            if xray_app_dispatcher::default::current_skip_dns_resolve() {
                return inner(&dest).await;
            }
            // Go handler.go:184：仅域名目标走解析（`Family().IsDomain()` 门控）
            let Address::Domain(domain) = dest.address() else {
                return inner(&dest).await;
            };
            let domain = domain.clone();
            let Some(dns) = dns else {
                // Go dialer.go:88-90：dnsClient 未初始化 → 错误
                if strategy.force_ip() {
                    return Err(format!(
                        "failed to resolve ip for target {domain}: DNS client not initialized"
                    ));
                }
                return inner(&dest).await;
            };
            match lookup_for_ip(&dns, &domain, strategy).await {
                Ok(ips) => {
                    // Go handler.go:202：dice.Roll 随机选一个
                    let ip = ips[rand::rng().random_range(0..ips.len())];
                    tracing::debug!(target = %domain, resolved = %ip, "target strategy resolved");
                    let resolved = Destination::new(Address::from(ip), dest.port(), dest.network());
                    inner(&resolved).await
                },
                Err(e) => {
                    // Go handler.go:190-199：Force* 断链报错；Use* 回退域名直连
                    if strategy.force_ip() {
                        return Err(format!("failed to resolve ip for target {domain}: {e}"));
                    }
                    tracing::info!(target = %domain, error = %e, "resolve failed, fallback to domain");
                    inner(&dest).await
                },
            }
        })
    })
}

/// 解析 blackhole outbound settings JSON → ResponseConfig。
///
/// JSON 格式（Go `infra/conf/blackhole.go`）：
/// - `{}` 或无 `response` → None
/// - `{ "response": { "type": "none" } }` → None（`type` 大小写不敏感，Go `:24` ToLower）
/// - `{ "response": { "type": "http" } }` → Http403
/// - `{ "response": { "type": "custom", "customResponseData": "<base64>" } }` → Custom （Go
///   :38-42：base64 标准解码，失败即 Build 硬错）
/// - 未知 `type` → `Err`（Go `:36-37` `unknown blackhole response`，拒启）
///
/// 实现单份住在 [`xray_proxy_blackhole::response::response_config_from_json`]
/// （与入站面、插件面同一份），本函数只做 JSON 解包。
///
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
///
/// # Errors
/// 坏 JSON / 未知 `response.type` → `Err`（旧实现静默返回 `None`：用户以为配了
/// HTTP 403 回包，实际 `response.type` 变成 none，bd 16uis / k873k G-4）。
pub(crate) fn parse_blackhole_response(
    data: &[u8],
) -> std::result::Result<xray_proxy_blackhole::ResponseConfig, String> {
    if data.is_empty() {
        return Ok(xray_proxy_blackhole::ResponseConfig::None);
    }
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| format!("blackhole outbound settings JSON: {e}"))?;
    xray_proxy_blackhole::response::response_config_from_json(v.get("response"))
}

/// 解析 socks outbound settings JSON → (server_addr, optional (user, pass)).
///
/// JSON 格式（Go 扁平形态）：`{ "address": "...", "port": 1080, "user": "u", "pass": "p" }`。
/// 嵌套 `servers` 已在 Go 5780f0df / 4bcc8d55 移除 → 键在场即明确硬错。
pub(crate) fn parse_socks_outbound_config(
    data: &[u8],
) -> std::result::Result<(String, Option<(String, String)>), String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    if v.get("servers").is_some() {
        return Err(xray_common::errors::removed_feature_message(
            r#"SOCKS outbound "settings.servers""#,
            r#"flat "settings" ("address", "port", ... directly in "settings")"#,
        ));
    }
    let address = v
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or_else(|| r#"SOCKS: "address" is not set"#.to_string())?;
    let port = v.get("port").and_then(|v| v.as_u64()).ok_or_else(|| "missing port".to_string())?;
    let server_addr =
        format!("{address}:{}", u16::try_from(port).map_err(|_| "port out of range")?);
    // Go `infra/conf/socks.go:79-80`：`level`/`email` 落 `ServerEndpoint.User`
    // （出站 policy 档位 + stats 归属）。本仓 socks 出站不消费（client.rs 的
    // `SOCKS_HANDSHAKE_TIMEOUT` 仍是 shortcut：policyManager 未接线）⇒ 接受配置
    // 但 warn 点名（k873k G-10：此前完全静默）。
    if v.get("level").and_then(|v| v.as_u64()).unwrap_or(0) != 0
        || v.get("email").and_then(|v| v.as_str()).is_some_and(|e| !e.is_empty())
    {
        tracing::warn!(
            "socks outbound: `level`/`email` accepted but not consumed yet \
             (Go maps them to ServerEndpoint.User; outbound policy/stats not wired)"
        );
    }
    // Go：`Username` 非空才生成账号（Password 缺省空串）。
    let auth =
        v.get("user").and_then(|v| v.as_str()).filter(|u| !u.is_empty()).map(|u| {
            (u.to_string(), v.get("pass").and_then(|p| p.as_str()).unwrap_or("").to_string())
        });
    Ok((server_addr, auth))
}

/// 从 outbound 的 stream_settings_json 构造 StreamSettings。
///
/// None 或非 object 返回 None（走 raw TCP）。
pub(crate) fn parse_stream_settings(json: &Option<serde_json::Value>) -> Option<StreamSettings> {
    let s = StreamSettings::from_json(json.as_ref());
    // TCP + 无 security 且无任何 transport 级配置，才等于没 streamSettings
    // （返回 None 保持既有 raw TCP 路径）。
    // 例外一（bd enk）：配了 `sockopt` 不折叠——TCP+无 TLS 的 sockopt（如
    // dialerProxy/mark）必须到达 dial_system（Go 中 SocketSettings 存在时
    // sockopt 恒生效，dialer.go:270）。
    // 例外二（bd dppv）：`finalmask` / `tcpSettings.header` 是 transport 级伪装，
    // 折叠成 None 就绕开 tcp transport dialer → mask 与 header 双双静默丢失
    // （「以为在伪装、实际明文」）。
    let has_transport_extras =
        s.sockopt_json.is_some() || s.finalmask_json.is_some() || s.transport_json.is_some();
    if s.protocol == "tcp" && !s.is_tls() && !has_transport_extras { None } else { Some(s) }
}

// ========== StubDispatchBridge：协议 stub 注册 ==========

/// 通用 stub outbound handler：dispatch 仅 log + drop link。
/// 用于尚未完整实现拨号链路的协议。注册到 SimpleOhm 后，配置中引用该 tag 不会报错，
/// 但流量会被丢弃。
pub struct StubDispatchBridge {
    tag: String,
    protocol: String,
}

impl StubDispatchBridge {
    #[allow(dead_code)] // stub 备件（历史 stub 同款语义），复用批接线
    /// 创建 stub outbound handler。
    fn new(tag: impl Into<String>, protocol: &str) -> Self {
        Self { tag: tag.into(), protocol: protocol.to_string() }
    }
}

impl std::fmt::Debug for StubDispatchBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StubDispatchBridge")
            .field("tag", &self.tag)
            .field("protocol", &self.protocol)
            .finish()
    }
}

impl DispatchHandler for StubDispatchBridge {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        let tag = self.tag.clone();
        let protocol = self.protocol.clone();
        let dest = dest.clone();
        Box::pin(async move {
            tracing::warn!(
                tag = %tag,
                protocol = %protocol,
                dest = ?dest,
                "outbound dispatch: dial chain not yet connected, dropping link"
            );
            drop(link);
        })
    }
}

// ========== DnsDispatchBridge：DNS 查询拦截 + 规则匹配 + 转发 ==========

/// DNS 上游写半连接（实例 dialer 返回流的写半边）。
type DnsUpstreamWriter = tokio::io::WriteHalf<Box<dyn xray_proxy_dns::DnsUpstreamStream>>;
/// DNS 上游读半连接（移交 response loop）。
type DnsUpstreamReader = tokio::io::ReadHalf<Box<dyn xray_proxy_dns::DnsUpstreamStream>>;
/// lazy 上游写槽（首拨安装，坏写端随会话收尾）。
type DnsUpstreamSlot = Arc<tokio::sync::Mutex<Option<DnsUpstreamWriter>>>;

/// DNS 出站实际解析器：配置了 dns app 用 `DnsService`（hosts/缓存/nameserver/
/// FakeDNS 全语义），否则用 essential 的 `DefaultDnsFeature`（Go localdns）。
///
/// GH #277：此前 Hijack 分支仅接受 `Option<Arc<DnsService>>`，无 dns app 时
/// 直接丢弃查询；Go 侧 `proxy/dns.Handler.Init` 经 RequireFeatures 拿
/// essential `localdns.New()` 兜底。
#[derive(Clone)]
pub(crate) enum DnsResolver {
    Service(Arc<xray_app_dns::server::DnsService>),
    Client(Arc<dyn xray_features::dns::DnsClient>),
}

/// GH #277：选 DNS 出站解析器——配置的 DnsService 优先；否则实例默认 client；
/// 两者皆无时回退 essential `DefaultDnsFeature`（Go localdns）。
pub(crate) fn select_dns_resolver(
    dns: Option<&Arc<xray_app_dns::server::DnsService>>,
    dns_client: Option<&Arc<dyn xray_features::dns::DnsClient>>,
) -> Result<DnsResolver, BuildError> {
    if let Some(svc) = dns {
        Ok(DnsResolver::Service(Arc::clone(svc)))
    } else if let Some(client) = dns_client {
        Ok(DnsResolver::Client(Arc::clone(client)))
    } else {
        Ok(DnsResolver::Client(Arc::new(xray_features::dns::DefaultDnsFeature)))
    }
}

/// Hijack 查询的统一错误分类（app/features 两层 DnsError 对齐到同一响应映射）。
enum DnsLookupFailure {
    EmptyResponse,
    RCode(u16),
    Other(String),
}

#[allow(clippy::doc_lazy_continuation)] // 存量清零批次
/// DNS outbound handler：拦截 dispatcher 转发的 DNS 查询 → 规则匹配 → 转发/丢弃/返回/劫持。
///
/// 对应 Go `proxy/dns/dns.go::Handler.Process`：
/// - ownLink 防环（dns.go:242-247）：本 DNS 服务自身的上游查询原样转发
/// - 规则匹配 → Drop / Return（rCode 空响应）/ Hijack（DnsService.lookup_ip， fake_enable=true
///   可触发 FakeDNS；无 dns app 时经 DefaultDnsFeature localdns）/ Direct（原样字节转发到 rewrite
///   后的 dest）
/// - UDP 单请求-响应；TCP 双路 IO loop（request 帧 → 决策，response 帧 → 回写）
/// DNS 不走标准 DialBridge（无 dial 语义），而是直接实现 DispatchHandler。
pub(crate) struct DnsDispatchBridge {
    tag: String,
    /// 规则匹配 Handler（qType + domain → action + rCode）。
    handler: xray_proxy_dns::Handler,
    /// Hijack 解析器 + ownLink 判定（Service 变体）。
    dns: DnsResolver,
    /// §3.5.6 ①类托管：Hijack 应答 spawn 的 ctx（arm scope，停机关闸拒新）。
    plugin_ctx: Arc<xray_frame::PluginContext>,
    /// 上游拨号（GH #279）：DNS 出站条目的 sockopt/sendThrough 经实例
    /// SystemDialer 拨号，与普通 direct 出站同一条 controller 链。
    dialer: Arc<dyn xray_proxy_dns::DnsUpstreamDialer>,
}

impl DnsDispatchBridge {
    pub(crate) fn new(
        tag: impl Into<String>,
        handler: xray_proxy_dns::Handler,
        dns: DnsResolver,
        plugin_ctx: Arc<xray_frame::PluginContext>,
        dialer: Arc<dyn xray_proxy_dns::DnsUpstreamDialer>,
    ) -> Self {
        Self { tag: tag.into(), handler, dns, plugin_ctx, dialer }
    }

    /// Go `isOwnLink`（dns.go:118-120）：DnsService 实现 ownLinkVerifier。
    /// 默认 localdns 无自身出站客户端表，恒 false。
    fn is_own_link(&self, inbound_tag: &str) -> bool {
        match &self.dns {
            DnsResolver::Service(s) => s.is_own_link(inbound_tag),
            DnsResolver::Client(_) => false,
        }
    }
}

impl std::fmt::Debug for DnsDispatchBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsDispatchBridge").field("tag", &self.tag).finish()
    }
}

/// TCP DNS 帧增量解码器（RFC 1035 §4.2.2 长度前缀帧）。
struct DnsFrameDecoder {
    buf: Vec<u8>,
}

impl DnsFrameDecoder {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// 喂入字节，产出完整帧（无完整帧则缓存等待）。
    fn feed(&mut self, chunk: &[u8], out: &mut Vec<Vec<u8>>) {
        self.buf.extend_from_slice(chunk);
        while self.buf.len() >= 2 {
            let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
            if self.buf.len() < 2 + len {
                break;
            }
            out.push(self.buf[2..2 + len].to_vec());
            self.buf.drain(..2 + len);
        }
    }
}

/// 生产 DNS 上游拨号器（GH #279）。
///
/// 把 DNS 出站条目的 `streamSettings.sockopt` 与 `sendThrough` 送进实例
/// SystemDialer（[`xray_transport::system_dialer::dial_system`]），与普通
/// direct 出站共享 controller 链（mark / interface / dialerProxy 等）。
pub(crate) struct SystemDnsDialer {
    sockopt: xray_transport::sockopt::SocketOptions,
    send_through: Option<xray_transport::system_dialer::SendThroughSpec>,
}

impl SystemDnsDialer {
    pub(crate) fn new(
        sockopt: xray_transport::sockopt::SocketOptions,
        send_through: Option<xray_transport::system_dialer::SendThroughSpec>,
    ) -> Self {
        Self { sockopt, send_through }
    }

    /// UDP 目标解析：域名在**拨号层**解析（DNS crate 不提前解析，#284），返回
    /// **全部**候选地址并保留 resolver 顺序（#284：首个地址不可达时后续地址兜底）。
    async fn udp_socket_addrs(
        dest: &Destination,
        deadline: &xray_frame::deadline::BudgetDeadline,
    ) -> std::io::Result<Vec<std::net::SocketAddr>> {
        let port = dest.port().value();
        if let Some(ip) = dest.address().ip() {
            return Ok(vec![std::net::SocketAddr::new(ip, port)]);
        }
        let host = dest
            .address()
            .as_domain()
            .ok_or_else(|| std::io::Error::other("dns upstream: unsupported destination address"))?
            .to_string();
        let addrs: Vec<std::net::SocketAddr> = deadline
            .timeout(tokio::net::lookup_host((host.as_str(), port)))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "dns upstream resolve timeout")
            })?
            .map_err(std::io::Error::other)?
            .collect();
        if addrs.is_empty() {
            return Err(std::io::Error::other(format!("dns upstream: no address for {host}")));
        }
        Ok(addrs)
    }

    /// 为单个候选地址建已 connect 的 UDP socket（族随候选；sendThrough 源族
    /// 不匹配时本候选失败，由调用方改试其他候选）。
    async fn connect_udp(
        src: Option<std::net::IpAddr>,
        addr: std::net::SocketAddr,
        deadline: &xray_frame::deadline::BudgetDeadline,
    ) -> std::io::Result<tokio::net::UdpSocket> {
        let bind = match src {
            Some(ip) => std::net::SocketAddr::new(ip, 0),
            None if addr.is_ipv4() => std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            None => std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
        };
        // 与 freedom UDP 同一拨号口（controllers + Windows ICMP-unreachable 关闭）。
        let sock = deadline
            .timeout(xray_transport::system_dialer::dial_udp_packet_conn(bind, addr))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "dns upstream udp dial timeout")
            })??;
        deadline.timeout(sock.connect(addr)).await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "dns upstream udp connect timeout")
        })??;
        Ok(sock)
    }
}

impl xray_proxy_dns::DnsUpstreamDialer for SystemDnsDialer {
    fn dial_tcp<'a>(
        &'a self,
        dest: &'a Destination,
        deadline: &'a xray_frame::deadline::BudgetDeadline,
    ) -> xray_proxy_dns::DnsDialFuture<'a, Box<dyn xray_proxy_dns::DnsUpstreamStream>> {
        Box::pin(async move {
            let src = self.send_through.as_ref().and_then(|s| s.resolve());
            let dial = async {
                let conn = xray_transport::system_dialer::dial_system(dest, &self.sockopt).await?;
                Ok(Box::new(conn) as Box<dyn xray_proxy_dns::DnsUpstreamStream>)
            };
            let dial = async move {
                match src {
                    // sendThrough → Go `ob.Gateway`（dial_system 读 DIAL_SRC）。
                    Some(ip) => xray_transport::system_dialer::DIAL_SRC.scope(Some(ip), dial).await,
                    None => dial.await,
                }
            };
            match deadline.timeout(dial).await {
                Ok(r) => r,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "dns upstream dial timeout",
                )),
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        dest: &'a Destination,
        deadline: &'a xray_frame::deadline::BudgetDeadline,
    ) -> xray_proxy_dns::DnsDialFuture<'a, Vec<tokio::net::UdpSocket>> {
        Box::pin(async move {
            let addrs = Self::udp_socket_addrs(dest, deadline).await?;
            let src = self.send_through.as_ref().and_then(|s| s.resolve());
            let mut socks = Vec::with_capacity(addrs.len());
            let mut failures = Vec::new();
            for addr in addrs {
                match Self::connect_udp(src, addr, deadline).await {
                    Ok(sock) => socks.push(sock),
                    // 单族不可用（如本机无 IPv6 协议栈）不拖死整条查询。
                    Err(e) => failures.push(format!("{addr}: {e}")),
                }
            }
            if socks.is_empty() {
                return Err(std::io::Error::other(format!(
                    "dns upstream udp: all candidate address(es) failed: {}",
                    failures.join("; ")
                )));
            }
            Ok(socks)
        })
    }
}

/// 按上游网络类型原样转发（Go outboundConn + connWriter）。
async fn forward_raw(
    query: &[u8],
    upstream: &Destination,
    timeout: std::time::Duration,
    dialer: &dyn xray_proxy_dns::DnsUpstreamDialer,
) -> Option<Vec<u8>> {
    let r = if upstream.is_tcp() {
        xray_proxy_dns::forward_tcp_raw(query, upstream, timeout, dialer).await
    } else {
        xray_proxy_dns::forward_udp_raw(query, upstream, timeout, dialer).await
    };
    match r {
        Ok(resp) => Some(resp),
        Err(e) => {
            // bd c43mw：DNS 上游隧道失败 = 全部查询失效，默认 warn 门必须可见
            // （对齐 Go DNS 客户端 LogErrorInner 口径）。
            tracing::warn!(upstream = %upstream, error = %e, "dns raw forward failed");
            None
        },
    }
}

/// Hijack 动作：A/AAAA 查询经 DnsService.lookup_ip（fake_enable=true，
/// 可命中 FakeDNS client）构造响应。对应 Go `handleIPQuery`（dns.go:313-391）。
///
/// 返回 `None` = 静默不回包（Go：err 非 RCodeError/EmptyResponse 时不响应）。
async fn handle_ip_query(query: &[u8], resolver: &DnsResolver) -> Option<Vec<u8>> {
    use xray_app_dns::config::IpOption;

    let (header, question) = xray_proxy_dns::parse_dns_query(query).ok()?;
    // FakeDNS 仅配置了 dns app（DnsService）时启用；localdns 无 FakeDNS 语义。
    let fake_enable = matches!(resolver, DnsResolver::Service(_));
    let option = if question.q_type == xray_proxy_dns::QTYPE_A {
        IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable }
    } else {
        IpOption { ipv4_enable: false, ipv6_enable: true, fake_enable }
    };
    let lookup: Result<(Vec<std::net::IpAddr>, u32), DnsLookupFailure> = match resolver {
        DnsResolver::Service(svc) => svc.lookup_ip(&question.name, option).await.map_err(|e| {
            use xray_app_dns::error::DnsError as A;
            match e {
                A::EmptyResponse => DnsLookupFailure::EmptyResponse,
                A::RCodeError(0) => DnsLookupFailure::EmptyResponse,
                A::RCodeError(rc) => DnsLookupFailure::RCode(rc),
                other => DnsLookupFailure::Other(other.to_string()),
            }
        }),
        DnsResolver::Client(client) => {
            let option = xray_features::dns::IpOption {
                ipv4_enable: option.ipv4_enable,
                ipv6_enable: option.ipv6_enable,
                fake_enable: option.fake_enable,
            };
            client.lookup_ip(&question.name, option).await.map_err(|e| {
                use xray_features::dns::DnsError as F;
                match e {
                    F::EmptyResponse => DnsLookupFailure::EmptyResponse,
                    F::Rcode(0) => DnsLookupFailure::EmptyResponse,
                    F::Rcode(rc) => DnsLookupFailure::RCode(rc),
                    other => DnsLookupFailure::Other(other.to_string()),
                }
            })
        },
    };
    match lookup {
        Ok((ips, ttl)) if !ips.is_empty() => {
            Some(xray_proxy_dns::build_ip_response(&header, &question, &ips, ttl))
        },
        // Go: ErrEmptyResponse → rCode 0 空响应（dns.go:334 构造空 answer）。
        Err(DnsLookupFailure::EmptyResponse) => {
            Some(xray_proxy_dns::build_dns_response(&header, &question, 0))
        },
        // Go: RCodeFromError 提取 RCodeError → 响应带该 rCode。
        Err(DnsLookupFailure::RCode(rc)) => {
            Some(xray_proxy_dns::build_dns_response(&header, &question, rc as u8))
        },
        // Go dns.go:334-337：rCode 0 + ips 空 + 非 EmptyResponse → 留痕后不回包。
        // Go 用 `errors.LogInfoInner(ctx, err, "ip query")`（Info 级）；此处取
        // warning：现场默认 loglevel 下 Info 不可见（bd lvjw1 的症状即"零日志"）。
        Ok((_, _)) => {
            xray_common::log::warning(format!(
                "ip query: empty answer for {} (qType {})",
                question.name, question.q_type
            ));
            None
        },
        Err(DnsLookupFailure::Other(msg)) => {
            // 错误分类不丢：DnsError 的 Display 逐字带出（RecordNotFound/超时/上游异常）。
            xray_common::log::warning(format!(
                "ip query: {} (qType {}): {msg}",
                question.name, question.q_type
            ));
            None
        },
    }
}

impl DispatchHandler for DnsDispatchBridge {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        let (tag, handler, resolver, plugin_ctx) =
            (self.tag.clone(), self.handler.clone(), self.dns.clone(), self.plugin_ctx.clone());
        let dialer = Arc::clone(&self.dialer);
        let upstream = handler.rewrite_dest(dest);
        let timeout = handler.timeout;
        let own_link = self.is_own_link("");
        // 客户端侧帧格式按**入站 link 的网络**（Go proxy/dns/dns.go:163
        // `srcNetwork := ob.Target.Network`，TCP 走 TCP 帧、其余走 UDP 帧），
        // 与上游侧（rewrite 后 dest）独立。
        let client_is_udp = !dest.is_tcp();
        Box::pin(async move {
            dispatch_dns_link(
                tag,
                handler,
                resolver,
                plugin_ctx,
                dialer,
                upstream,
                timeout,
                own_link,
                client_is_udp,
                link,
            )
            .await;
        })
    }

    /// 带 access 上下文（Go ctx 携带 session.Inbound）——ownLink 判定入口。
    fn dispatch_with_access(
        &self,
        dest: &Destination,
        link: Link,
        access: xray_app_dispatcher::default::AccessContext,
    ) -> PinFuture<()> {
        let own_link = self.is_own_link(&access.inbound_tag);
        let (tag, handler, resolver, plugin_ctx) =
            (self.tag.clone(), self.handler.clone(), self.dns.clone(), self.plugin_ctx.clone());
        let dialer = Arc::clone(&self.dialer);
        let upstream = handler.rewrite_dest(dest);
        let timeout = handler.timeout;
        let client_is_udp = !dest.is_tcp();
        Box::pin(async move {
            dispatch_dns_link(
                tag,
                handler,
                resolver,
                plugin_ctx,
                dialer,
                upstream,
                timeout,
                own_link,
                client_is_udp,
                link,
            )
            .await;
        })
    }
}

/// TCP 客户端回写队列容量（uwq9n）：有界即防「客户端不读」时的无界增长。
const DNS_CLIENT_QUEUE: usize = 16;

/// 客户端写者任务收到的两种消息（uwq9n）。
enum ClientWrite {
    /// 一个待写帧（FIFO 落序 = 生产序）。
    Frame(xray_buf::multi::MultiBuffer),
    /// 会话收尾：排空在队帧后 `shutdown()` 并结束。
    Shutdown,
}

/// UDP 单会话并发在途查询上限（显式准入限；单条慢查询不阻塞后续数据报，
/// 同时不让任务堆积无界）。
const DNS_UDP_MAX_IN_FLIGHT: usize = 64;
/// UDP 响应回写队列容量（查询任务 → 会话写者）。
const DNS_UDP_RESPONSE_QUEUE: usize = 64;

/// UDP 会话在途查询句柄集：会话结束（Drop）即中止全部未完成任务。
struct UdpInFlight {
    handles: Vec<skeleton_infra::fx::Spawned<()>>,
}

impl UdpInFlight {
    fn new() -> Self {
        Self { handles: Vec::new() }
    }

    fn push(&mut self, handle: skeleton_infra::fx::Spawned<()>) {
        self.handles.push(handle);
    }

    /// 收割已完成句柄；仍在途的保留到会话收尾统一 abort。
    fn reap(&mut self) {
        self.handles.retain(|h| !h.is_finished());
    }
}

impl Drop for UdpInFlight {
    fn drop(&mut self) {
        for h in &self.handles {
            h.abort();
        }
    }
}

/// 单条 UDP DNS 查询的异步工作（Direct/ownLink 上游往返 或 Hijack 内部查询）。
enum UdpQueryWork {
    Forward { query: Vec<u8> },
    Hijack { query: Vec<u8>, resolver: DnsResolver },
}

/// 一条待执行 UDP 查询任务的输入（每查询独立任务，互不阻塞读循环）。
struct UdpQueryJob {
    work: UdpQueryWork,
    target: Option<Destination>,
    global_id: [u8; 8],
    upstream: Destination,
    timeout: std::time::Duration,
    dialer: Arc<dyn xray_proxy_dns::DnsUpstreamDialer>,
    tag: String,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// 把一条 DNS 响应装成 XUDP 帧（来源 = 请求帧目标，缺省回退 upstream）。
fn encode_udp_dns_response(
    tag: &str,
    resp: &[u8],
    target: Option<Destination>,
    upstream: &Destination,
    global_id: [u8; 8],
) -> Option<Vec<u8>> {
    let source = target.unwrap_or_else(|| upstream.clone());
    let mut frame = Vec::with_capacity(resp.len() + 64);
    let mut writer = xray_xudp::packet::PacketWriter::new(&mut frame, source, global_id);
    if let Err(e) = writer.write_packet(resp) {
        tracing::warn!(tag = %tag, "dns udp encode response: {e}");
        return None;
    }
    drop(writer);
    if frame.is_empty() {
        // Go xudp.go:100 同款跳过（空包/超 XUDP data 上限）；留痕，
        // 否则客户端只见超时。
        tracing::warn!(
            tag = %tag,
            "dns udp: {} B response exceeds XUDP data cap, dropped",
            resp.len()
        );
        return None;
    }
    Some(frame)
}

/// 后台处理一条 UDP DNS 查询（Direct/ownLink raw 转发或 Hijack），
/// 完成即把 XUDP 响应帧送入写者队列（不阻塞请求读取循环）。
async fn run_udp_query_job(job: UdpQueryJob, tx: tokio::sync::mpsc::Sender<Vec<u8>>) {
    let UdpQueryJob { work, target, global_id, upstream, timeout, dialer, tag, _permit } = job;
    let response = match work {
        UdpQueryWork::Forward { query } => {
            forward_raw(&query, &upstream, timeout, dialer.as_ref()).await
        },
        UdpQueryWork::Hijack { query, resolver } => handle_ip_query(&query, &resolver).await,
    };
    let Some(resp) = response else { return };
    let Some(frame) = encode_udp_dns_response(&tag, &resp, target, &upstream, global_id) else {
        return;
    };
    if tx.send(frame).await.is_err() {
        tracing::debug!(tag = %tag, "dns udp response dropped: session writer closed");
    }
}

/// UDP DNS link（Go `Handler.Process` 的 request/response 双 loop）：XUDP 帧 ↔ 数据报。
///
/// 每条查询经 `plugin_ctx.spawn` 托管并发执行（显式准入限
/// [`DNS_UDP_MAX_IN_FLIGHT`]）；响应经单写者任务回写，完成顺序可乱序，
/// 每帧带请求帧目标与 GlobalID 供客户端关联（#274）。
#[allow(clippy::too_many_arguments)]
async fn dispatch_dns_udp_link(
    tag: String,
    handler: xray_proxy_dns::Handler,
    resolver: DnsResolver,
    plugin_ctx: Arc<xray_frame::PluginContext>,
    dialer: Arc<dyn xray_proxy_dns::DnsUpstreamDialer>,
    upstream: Destination,
    timeout: std::time::Duration,
    own_link: bool,
    mut link: Link,
) {
    use xray_buf::{
        io::{Reader, Writer},
        multi::MultiBuffer,
    };
    use xray_xudp::packet::{FrameMetadata, ParsedFrame, classify_frame};

    // 单写者任务：查询任务按完成序把 XUDP 响应帧落到 link.writer。
    let (resp_tx, mut resp_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(DNS_UDP_RESPONSE_QUEUE);
    let mut writer_task = {
        let tag = tag.clone();
        let mut writer = link.writer;
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（kwevg · §3.5.6）：DNS outbound UDP 客户端帧泵（resp_rx → link.writer），寿命随 dispatch_dns_link 会话（会话收尾 abort），数据面泵不迁托管口"
        )]
        tokio::spawn(async move {
            while let Some(frame) = resp_rx.recv().await {
                let mb = MultiBuffer::from_buffer(xray_buf::buffer::Buffer::from_vec(frame));
                if let Err(e) = writer.write_multi_buffer(mb).await {
                    tracing::warn!(tag = %tag, "dns udp write: {e}");
                    break;
                }
            }
        })
    };

    let semaphore = Arc::new(tokio::sync::Semaphore::new(DNS_UDP_MAX_IN_FLIGHT));
    let mut in_flight = UdpInFlight::new();
    let mut accum: Vec<u8> = Vec::new();
    // 响应帧 GlobalID 沿用请求 New 帧（Go `xudp.GetGlobalID(ctx)` 同值语义）。
    let mut global_id = [0u8; 8];
    'udp_session: loop {
        in_flight.reap();
        let chunk = tokio::select! {
            _ = &mut writer_task => {
                tracing::warn!(tag = %tag, "dns udp writer exited, closing session");
                break 'udp_session;
            }
            read = tokio::time::timeout(timeout, link.reader.read_multi_buffer()) => match read {
                Ok(Ok(mb)) if !mb.is_empty() => mb,
                // EOF：会话关闭。帧边界上才是干净结束；accum 残留 = 承载在帧中途截断（#127）
                Ok(Ok(_)) => {
                    if !accum.is_empty() {
                        tracing::warn!(tag = %tag, "dns udp: truncated XUDP frame at EOF, closing");
                    }
                    break 'udp_session;
                },
                Ok(Err(e)) => {
                    match &e {
                        xray_buf::io::Error::Eof if !accum.is_empty() => {
                            tracing::warn!(
                                tag = %tag,
                                "dns udp: truncated XUDP frame at EOF, closing"
                            );
                        },
                        _ => tracing::warn!(tag = %tag, "dns udp read: {e}"),
                    }
                    break 'udp_session;
                },
                Err(_) => break 'udp_session, // 空闲超时
            },
        };
        for b in chunk.iter() {
            accum.extend_from_slice(b.bytes());
        }

        loop {
            let (query, target, frame_gid) = match classify_frame(&accum[..]) {
                ParsedFrame::Frame(pkt) => {
                    let consumed = pkt.consumed;
                    if global_id == [0u8; 8] {
                        if let Ok((meta, _)) = FrameMetadata::from_bytes(&accum[..consumed]) {
                            if let Some(gid) = meta.global_id() {
                                global_id = *gid;
                            }
                        }
                    }
                    let query = pkt.data.to_vec();
                    let target = pkt.target;
                    accum.drain(..consumed);
                    (query, target, global_id)
                },
                // 流结束帧（XUDP End）：与 link EOF 同路径收尾（会话关闭）
                ParsedFrame::Ended => break 'udp_session,
                // 半帧：等更多字节
                ParsedFrame::NeedMore => break,
                ParsedFrame::Invalid(e, _) => {
                    // 帧流已失步（link 上被写入裸报文等），无可恢复点
                    tracing::warn!(tag = %tag, "dns udp: invalid XUDP frame, closing: {e}");
                    break 'udp_session;
                },
            };

            let work = if own_link {
                // Go dns.go:242-247：自身流量原样转发，不做规则处理（防环）。
                UdpQueryWork::Forward { query }
            } else {
                match handler.process(&query).await {
                    Ok(xray_proxy_dns::ProcessOutcome::Drop) => continue,
                    Ok(xray_proxy_dns::ProcessOutcome::Respond { response }) => {
                        let Some(frame) =
                            encode_udp_dns_response(&tag, &response, target, &upstream, frame_gid)
                        else {
                            continue;
                        };
                        if resp_tx.send(frame).await.is_err() {
                            break 'udp_session;
                        }
                        continue;
                    },
                    Ok(xray_proxy_dns::ProcessOutcome::Forward { query }) => {
                        UdpQueryWork::Forward { query }
                    },
                    Ok(xray_proxy_dns::ProcessOutcome::Hijack { query }) => {
                        UdpQueryWork::Hijack { query, resolver: resolver.clone() }
                    },
                    Err(e) => {
                        tracing::warn!(tag = %tag, "dns udp process: {e}");
                        continue;
                    },
                }
            };

            let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    tracing::warn!(
                        tag = %tag,
                        limit = DNS_UDP_MAX_IN_FLIGHT,
                        "dns udp: in-flight query limit reached, dropping query"
                    );
                    continue;
                },
            };
            let job = UdpQueryJob {
                work,
                target,
                global_id: frame_gid,
                upstream: upstream.clone(),
                timeout,
                dialer: Arc::clone(&dialer),
                tag: tag.clone(),
                _permit: permit,
            };
            match plugin_ctx.spawn(run_udp_query_job(job, resp_tx.clone())) {
                Ok(handle) => in_flight.push(handle),
                Err(e) => tracing::warn!(tag = %tag, "dns udp query spawn rejected: {e}"),
            }
        }
    }
    // 会话收尾：中止仍未完成的任务（会话关闭即取消）并收掉写者任务。
    drop(in_flight);
    writer_task.abort();
}

/// DNS link 分发主体（Go `Handler.Process` 的 request/response 双 loop）。
///
/// 客户端侧帧格式由 `client_is_udp` 决定（Go `dns.go:163` `srcNetwork`）：
/// UDP → XUDP 帧流（逐帧一数据报，会话可连发多帧——对应 dokodemo UDP 的
/// per-session/per-peer link）；TCP → 长度前缀帧流（双路并发）。
/// 上游侧帧格式**另按** rewrite 后 dest 网络（Go `dns.go:203` `dest.Network`，
/// 见 [`forward_raw`] / [`write_or_inline_upstream`]）——两侧判据独立，
/// 绑在同一分支上是 D2（TCP 客户端 + UDP 上游零应答）。
#[allow(clippy::too_many_arguments)] // Go `Handler.Process` 的 ctx 面直译（客户端/上游帧判据各自独立进参，打包聚合体反失可读性）
async fn dispatch_dns_link(
    tag: String,
    handler: xray_proxy_dns::Handler,
    resolver: DnsResolver,
    plugin_ctx: Arc<xray_frame::PluginContext>,
    dialer: Arc<dyn xray_proxy_dns::DnsUpstreamDialer>,
    upstream: Destination,
    timeout: std::time::Duration,
    own_link: bool,
    client_is_udp: bool,
    mut link: Link,
) {
    use xray_buf::io::{Reader, Writer};

    if client_is_udp {
        return dispatch_dns_udp_link(
            tag, handler, resolver, plugin_ctx, dialer, upstream, timeout, own_link, link,
        )
        .await;
    }

    // ---- TCP：长度前缀帧流，双路 IO loop（Go task.Run(request, response)） ----
    // 空闲窗 = 注入的 policy ConnectionIdle（G14；Go dns.go:226 同值语义，
    // 每轮读超时重置 = inactivity 计时）。

    // 客户端写者 = 单 owner 任务 + 帧队列（uwq9n）。修前两侧 loop 抢一把
    // `Mutex<Box<dyn Writer>>` 且**持锁跨写 await**：客户端连上却不读响应时写
    // 卡在不可取消的 future 里，另一侧 loop 卡在同一把锁上，于是两侧的读超时都
    // 不再被 poll → 会话永不结束（Go 的 `writer` 无互斥，`signal.CancelAfterInactivity`
    // 走 `task.Run` 的 ctx 直接放弃阻塞 goroutine）。改成 writer 单 owner：
    // 生产者只入队、写者独占写，任一 loop 都不需要共享锁。
    let (client_tx, mut client_rx) = tokio::sync::mpsc::channel::<ClientWrite>(DNS_CLIENT_QUEUE);
    let mut writer_task = {
        let tag = tag.clone();
        let mut writer = link.writer;
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：DNS outbound 客户端帧泵（client_rx → link.writer），寿命随 dispatch_dns_link 会话，句柄无需持有；数据面泵：寿命 = dispatch_dns_link 会话（链路关闭即自终），坑约束⑫ 数据面零改动红线，不迁托管口"
        )]
        tokio::spawn(async move {
            while let Some(msg) = client_rx.recv().await {
                match msg {
                    ClientWrite::Frame(mb) => {
                        if let Err(e) = writer.write_multi_buffer(mb).await {
                            tracing::debug!(tag = %tag, "dns client write: {e}");
                            break;
                        }
                    },
                    ClientWrite::Shutdown => break,
                }
            }
            writer.shutdown();
        })
    };
    // lazy 上游写半连接（Go outboundConn：Write 首拨）。读半连接经 channel
    // 移交 response loop（Go connReady channel 的等价物）。
    let write_slot: DnsUpstreamSlot = Arc::new(tokio::sync::Mutex::new(None));
    let (read_tx, mut read_rx) = tokio::sync::mpsc::channel::<DnsUpstreamReader>(1);

    // response loop：读上游 TCP 帧 → 回写客户端（Go response()，dns.go:286-304）。
    let response_loop = {
        let client_tx = client_tx.clone();
        let tag = tag.clone();
        use tokio::io::AsyncReadExt as _;
        async move {
            // 等待上游拨号（无上游查询时挂起，任一侧断开即整体结束）。
            let Some(mut rh) = read_rx.recv().await else { return };
            let mut decoder = DnsFrameDecoder::new();
            let mut frames = Vec::new();
            let mut buf = vec![0u8; 4096];
            // 一个未成帧的字节流共享同一 deadline（Go dns.go:226/298 的同一个
            // ActivityTimer：只在完整 ReadMessage 后 timer.Update）——逐次 read
            // 重建超时 = 半帧滴灌无限续期（GH #276）。
            let mut deadline = xray_frame::deadline::Budget::tokio().deadline(timeout);
            loop {
                let n = match deadline.timeout(rh.read(&mut buf)).await {
                    Ok(Ok(0)) | Err(_) => return, // EOF / idle 超时
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => {
                        tracing::debug!(tag = %tag, "dns upstream read: {e}");
                        return;
                    },
                };
                frames.clear();
                decoder.feed(&buf[..n], &mut frames);
                if !frames.is_empty() {
                    deadline = xray_frame::deadline::Budget::tokio().deadline(timeout);
                }
                for frame in frames.drain(..) {
                    let Ok(resp) = xray_proxy_dns::encode_tcp_dns_message(&frame) else {
                        continue;
                    };
                    let mb = xray_buf::multi::MultiBuffer::from_buffer(
                        xray_buf::buffer::Buffer::from_vec(resp),
                    );
                    // 入队背压留在本 loop（写者卡住时它停在入队处，会话由
                    // request loop 的读超时收尾）；队列关闭 = 会话已收尾。
                    if client_tx.send(ClientWrite::Frame(mb)).await.is_err() {
                        return;
                    }
                }
            }
        }
    };

    // Hijack 应答回写失败的中止旗（GH #280）：应答任务在 request loop 之外，
    // 置旗让下面的 select 臂终结整会话。初始 false；发送端随 request_loop
    // future 存活（select 轮询期间不 drop）——`changed()` 的 Err（发送端全灭）
    // 在 select 期间不可达。
    let (abort_tx, mut abort_rx) = tokio::sync::watch::channel(false);

    // request loop：读客户端帧 → 决策（Go request()，dns.go:229-284）。
    let client_tx_for_req = client_tx.clone();
    let request_loop = async move {
        let mut decoder = DnsFrameDecoder::new();
        let mut frames = Vec::new();
        // 同上（Go dns.go:226/240）：半帧不续期，只有解出完整帧才重置 deadline。
        let mut deadline = xray_frame::deadline::Budget::tokio().deadline(timeout);
        loop {
            let mb = match deadline.timeout(link.reader.read_multi_buffer()).await {
                Ok(Ok(mb)) if !mb.is_empty() => mb,
                Ok(Ok(_)) | Ok(Err(_)) | Err(_) => return, // EOF / idle 超时 / 断开
            };
            let mut chunk = Vec::new();
            for b in mb.iter() {
                chunk.extend_from_slice(b.bytes());
            }
            frames.clear();
            decoder.feed(&chunk, &mut frames);
            if !frames.is_empty() {
                deadline = xray_frame::deadline::Budget::tokio().deadline(timeout);
            }
            for query in frames.drain(..) {
                if own_link {
                    // Go dns.go:242-247：自身流量原样转发（防环）。
                    if write_or_inline_upstream(
                        &write_slot,
                        &read_tx,
                        &client_tx_for_req,
                        &tag,
                        &upstream,
                        &query,
                        timeout,
                        dialer.as_ref(),
                    )
                    .await
                    {
                        // GH #285：上游写失败 → Go request 臂 `WriteMessage`
                        // 出错即 return err → task.Run 终结会话；坏 writer 随
                        // 会话销毁，不再被后续查询复用。
                        return;
                    }
                    continue;
                }
                match handler.process(&query).await {
                    Ok(xray_proxy_dns::ProcessOutcome::Drop) => {
                        tracing::debug!(tag = %tag, "dns tcp query dropped by rule");
                    },
                    Ok(xray_proxy_dns::ProcessOutcome::Respond { response }) => {
                        if write_client_frame(&client_tx_for_req, &tag, &response, timeout).await {
                            // GH #280：客户端不读至空闲窗 ⇒ 确定性收尾，客户端
                            // 重连重试；丢单帧续会话才是缺陷形态。
                            return;
                        }
                    },
                    Ok(xray_proxy_dns::ProcessOutcome::Forward { query }) => {
                        if write_or_inline_upstream(
                            &write_slot,
                            &read_tx,
                            &client_tx_for_req,
                            &tag,
                            &upstream,
                            &query,
                            timeout,
                            dialer.as_ref(),
                        )
                        .await
                        {
                            // GH #285：同 own_link 臂——上游写失败即收尾会话。
                            return;
                        }
                    },
                    Ok(xray_proxy_dns::ProcessOutcome::Hijack { query }) => {
                        // Go: go h.handleIPQuery(...)——异步不阻塞请求循环。
                        let resolver = resolver.clone();
                        let w = client_tx_for_req.clone();
                        let t = tag.clone();
                        let abort = abort_tx.clone();
                        // §3.5.6 ①类：应答任务归 DNS outbound 托管 ctx（arm
                        // scope，停机关闸拒新）。拒发分流（预期停机 DEBUG /
                        // 容量限频 WARN / NoRuntime ERROR）与计数归
                        // ArmScope::spawn（xray-frame R3 共享件）；拒发 =
                        // 本次查询应答丢失（持有件留痕，禁静默——此处不
                        // 复述「scope closed」，容量拒绝不是停机）。
                        let _ = plugin_ctx.spawn(async move {
                            if let Some(resp) = handle_ip_query(&query, &resolver).await {
                                if write_client_frame(&w, &t, &resp, timeout).await {
                                    // GH #280：Hijack 应答在 request loop 之外，
                                    // 无法直接 return——置旗收尾整会话（背压
                                    // 超窗同理，同 `write_client_frame`）。
                                    let _ = abort.send(true);
                                }
                            }
                        });
                    },
                    Err(e) => {
                        tracing::debug!(tag = %tag, "dns tcp process: {e}");
                    },
                }
            }
        }
    };

    // Go task.Run：任一 loop 结束即整体结束（abort 旗 = Hijack 应答回写失败/
    // 背压超窗，GH #280）。
    tokio::select! {
        _ = request_loop => {},
        _ = response_loop => {},
        _ = abort_rx.changed() => {},
    }
    // 收尾（Go `terminate`）：Shutdown 排在已入队帧之后 → 正常路径排空后
    // `shutdown()`；客户端不读时写者卡在不可取消的写里，最多再等一个空闲窗
    // 就放弃（Go 同样放弃阻塞的 response goroutine，不等它）。
    let _ = client_tx.try_send(ClientWrite::Shutdown);
    if tokio::time::timeout(timeout, &mut writer_task).await.is_err() {
        writer_task.abort();
    }
}

/// 入队一个客户端回写帧（TCP 帧编码）。
///
/// 不持锁（uwq9n：写者归单 owner 任务，这里只入队）；队满即**背压**
/// （`send().await` ≈ Go `writer.WriteMessage` 的阻塞写，GH #280——丢一帧 =
/// 该请求永久等不到应答）。阻塞上限 = 会话空闲窗 `timeout`：Go 的
/// `CancelAfterInactivity` 在阻塞写期间不再被 `Update`，到点 `terminate`，
/// 与这里的超窗收尾同语义（也保住 uwq9n「客户端不读不许挂死」）。
/// 返回 `true` = 会话必须收尾：响应编码失败（已无法投递）、队列已关（写者
/// 任务已退，之后每帧都送不出去）或背压超空闲窗。`false` = 已入队。
async fn write_client_frame(
    tx: &tokio::sync::mpsc::Sender<ClientWrite>,
    tag: &str,
    msg: &[u8],
    timeout: std::time::Duration,
) -> bool {
    let Ok(framed) = xray_proxy_dns::encode_tcp_dns_message(msg) else {
        tracing::warn!(tag = %tag, "dns client response encode failed, closing session");
        return true;
    };
    let mb = xray_buf::multi::MultiBuffer::from_buffer(xray_buf::buffer::Buffer::from_vec(framed));
    match tokio::time::timeout(timeout, tx.send(ClientWrite::Frame(mb))).await {
        Ok(Ok(())) => false,
        Ok(Err(_)) => {
            // 队列已关 = 写者任务已退（客户端写失败或已 shutdown）⇒ 后续响应
            // 一个都送不出去，同一「不丢帧」政策下必须收尾会话。
            tracing::warn!(tag = %tag, "dns client writer gone, closing session");
            true
        },
        Err(_) => {
            tracing::warn!(
                tag = %tag,
                "dns client write stalled past idle window, closing session"
            );
            true
        },
    }
}

/// Direct/ownLink 写上游：TCP 上游经 lazy 连接（response loop 回流）；
/// UDP 上游内联往返直接回写客户端。
/// 返回 `true` = 会话必须立即收尾：TCP 上游写失败（GH #285——坏 writer 留在
/// slot 里，吞错续用 = 后续查询全走死写端；Go request 臂 `WriteMessage` 出错
/// 即 return err 终结会话）、客户端回写背压超窗（GH #280，同
/// `write_client_frame`），或查询帧编码失败（无法转发）。
#[allow(clippy::too_many_arguments)] // 既有 7 参 + #279 注入 dialer
async fn write_or_inline_upstream(
    write_slot: &DnsUpstreamSlot,
    read_tx: &tokio::sync::mpsc::Sender<DnsUpstreamReader>,
    client_tx: &tokio::sync::mpsc::Sender<ClientWrite>,
    tag: &str,
    upstream: &Destination,
    query: &[u8],
    timeout: std::time::Duration,
    dialer: &dyn xray_proxy_dns::DnsUpstreamDialer,
) -> bool {
    // GH #275：本查询唯一绝对截止点——拨号/写帧/取锁共享，不按段重置。
    let deadline = xray_frame::deadline::Budget::tokio().deadline(timeout);
    if !upstream.is_tcp() {
        // UDP 上游：内联往返（等价 Go UDPWriter/connReader 单包语义）。
        if let Some(resp) = forward_raw(query, upstream, timeout, dialer).await {
            return write_client_frame(client_tx, tag, &resp, timeout).await;
        }
        return false;
    }

    let Ok(framed) = xray_proxy_dns::encode_tcp_dns_message(query) else {
        tracing::warn!(tag = %tag, upstream = %upstream, "dns upstream query encode failed");
        return true;
    };

    // ① 快路径：已有连接 ⇒ 持锁短写（写者半部的独占访问就是这层锁的语义）。
    // 锁等待由其他查询的短写（均受各自 deadline 约束）封顶；写本体共享本查询 deadline。
    {
        let mut guard = write_slot.lock().await;
        // 无连接 ⇒ 落到锁外拨号（bd pzxvn：resolve + connect 曾整段在临界区内，
        // 一个慢/挂的上游会把同链路后续查询全排在锁上）。
        if let Some(wh) = guard.as_mut() {
            if write_dns_frame(wh, &framed, upstream, tag, &deadline).await.is_err() {
                // GH #285：写失败即收尾——报错留痕在 write_dns_frame 内
                // （带 upstream + tag）。
                return true;
            }
        }
        if guard.is_some() {
            return false;
        }
    }

    // ② 慢路径：**锁外**拨号（GH #279：经实例 SystemDialer，域名不提前解析；
    // 拨号与本查询写帧共享同一个 deadline）。
    let conn = match dialer.dial_tcp(upstream, &deadline).await {
        Ok(conn) => conn,
        Err(e) => {
            // bd c43mw：DNS 出站上游拨号失败/超时必须默认可见。
            tracing::warn!(upstream = %upstream, error = %e, "dns upstream dial failed/timeout");
            return false;
        },
    };
    let (rh, wh) = tokio::io::split(conn);

    // ③ 安装期二次检查：并发拨号者可能已先装上连接 ⇒ 本次连接作废（两半随 drop 关闭），
    //    不覆盖先到者（先到者的 read 半边已在 response loop 里）。
    {
        let mut guard = write_slot.lock().await;
        if guard.is_some() {
            return false;
        }
        *guard = Some(wh);
    }
    let _ = read_tx.try_send(rh); // 唤醒 response loop

    // ④ 装好后立刻写本帧（再取一次锁，仍只包一次短写）。
    let mut guard = write_slot.lock().await;
    if let Some(wh) = guard.as_mut() {
        if write_dns_frame(wh, &framed, upstream, tag, &deadline).await.is_err() {
            return true;
        }
    }
    false
}

/// 往上游写一帧。持锁调用——临界区只有这一次短写（共享本查询 deadline）。
/// 失败上抛（GH #285）：写失败 = 本查询丢失且 writer 已坏，调用方必须终结
/// 会话；禁吞错后把坏 writer 留在 slot 里继续接查询。日志带 upstream 与
/// session tag（验收要求）。
async fn write_dns_frame<W>(
    wh: &mut W,
    framed: &[u8],
    upstream: &Destination,
    tag: &str,
    deadline: &xray_frame::deadline::BudgetDeadline,
) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let write = async {
        wh.write_all(framed).await.map_err(|e| {
            tracing::warn!(upstream = %upstream, tag = %tag, error = %e, "dns upstream write failed");
            e
        })
    };
    match deadline.timeout(write).await {
        Ok(r) => r,
        Err(_) => {
            let e = std::io::Error::new(std::io::ErrorKind::TimedOut, "dns upstream write timeout");
            tracing::warn!(upstream = %upstream, tag = %tag, error = %e, "dns upstream write failed");
            Err(e)
        },
    }
}

// ========== DNS Outbound 配置解析 ==========

/// dns outbound settings 已知键全集（票 alwc）：Go `infra/conf/dns_proxy.go:59-69`
/// 方言 + 本仓既有 Rust 方言（`rule`/`rewriteServer` 等）。
const DNS_OUTBOUND_KNOWN_KEYS: &[&str] = &[
    // Rust 既有方言
    "rule",
    "rewriteServer",
    "servers",
    "queryStrategy",
    "disableCache",
    "disableFallback",
    // Go 方言（dns_proxy.go:59-69）
    "rules",
    "rewriteNetwork",
    "rewriteAddress",
    "rewritePort",
    "network",
    "address",
    "port",
    "userLevel",
    "nonIPQuery",
    "blockTypes",
];

/// alwc：未知键不得静默丢弃——Go 默认也忽略未知键，这里至少 warn 留痕。
fn warn_unknown_dns_outbound_keys(v: &serde_json::Value) {
    let Some(map) = v.as_object() else { return };
    let unknown: Vec<&String> =
        map.keys().filter(|k| !DNS_OUTBOUND_KNOWN_KEYS.contains(&k.as_str())).collect();
    if !unknown.is_empty() {
        tracing::warn!(
            keys = ?unknown,
            "dns outbound settings: unrecognized keys are ignored (must match Go infra/conf/dns_proxy.go names or the Rust legacy dialect)"
        );
    }
}

/// 类型严格取键（对齐 Go：JSON 类型不匹配 → 整体配置错误拒启，而非静默忽略）。
fn go_json_str<'a>(
    v: &'a serde_json::Value,
    key: &str,
) -> std::result::Result<Option<&'a str>, String> {
    match v.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.as_str())),
        Some(other) => Err(format!("dns outbound: {key} must be a string, got {other}")),
    }
}

fn go_json_u64(v: &serde_json::Value, key: &str) -> std::result::Result<Option<u64>, String> {
    match v.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("dns outbound: {key} must be a non-negative integer, got {n}")),
        Some(other) => Err(format!("dns outbound: {key} must be an integer, got {other}")),
    }
}

/// Go `Address`（infra/conf/common.go:53-66）：字符串，`env:` 前缀读环境变量；
/// IPv4/IPv6 呈 Ip 形态，其余按 Domain。空串 → None（无重写地址）。
fn parse_go_dns_address(s: &str) -> Option<xray_proto::xray::common::net::IpOrDomain> {
    let raw = match s.strip_prefix("env:") {
        Some(var) => std::env::var(var).unwrap_or_default(),
        None => s.to_string(),
    };
    use xray_proto::xray::common::net::ip_or_domain::Address as IoD;
    if let Ok(v4) = raw.parse::<std::net::Ipv4Addr>() {
        return Some(xray_proto::xray::common::net::IpOrDomain {
            address: Some(IoD::Ip(v4.octets().to_vec())),
        });
    }
    if let Ok(v6) = raw.parse::<std::net::Ipv6Addr>() {
        return Some(xray_proto::xray::common::net::IpOrDomain {
            address: Some(IoD::Ip(v6.octets().to_vec())),
        });
    }
    if raw.is_empty() {
        None
    } else {
        Some(xray_proto::xray::common::net::IpOrDomain { address: Some(IoD::Domain(raw)) })
    }
}

/// Go `Network.Build`（infra/conf/common.go:69-80）：大小写不敏感，
/// tcp/udp/unix → proto 枚举（common/net/network.proto），其余 Unknown。
fn build_go_dns_network(s: &str) -> i32 {
    match s.to_ascii_lowercase().as_str() {
        "tcp" => 2,  // Network_TCP
        "udp" => 3,  // Network_UDP
        "unix" => 4, // Network_UNIX
        _ => 0,      // Network_Unknown → 不覆盖网络形态
    }
}

/// Go `PortList`（infra/conf/common.go:233-270）+ 本仓数组方言 → qType 列表。
/// 形态：`"53"`、`"53,80-853"`（段支持 `env:VAR` 前缀，单段 `-` 分隔区间）、
/// 数字（0 = 空 → 匹配所有类型，Go `if number != 0`）、数字数组（Rust 方言）。
fn parse_dns_q_type(v: &serde_json::Value) -> std::result::Result<Vec<i32>, String> {
    let mut out: Vec<i32> = Vec::new();
    match v {
        serde_json::Value::Number(n) => {
            let p = n.as_u64().ok_or_else(|| format!("invalid port: {v}"))?;
            // Go PortFromInt：>65535 报错；顶层 0 → 不追加（匹配所有类型）。
            if p > 65535 {
                return Err(format!("invalid port: {p}"));
            }
            if p != 0 {
                out.push(p as i32);
            }
        },
        serde_json::Value::String(s) => {
            for part in s.split(',') {
                let t = part.trim();
                if t.is_empty() {
                    continue;
                }
                if t.contains('-') || t.starts_with("env:") {
                    let (from, to) = parse_go_string_port(t)?;
                    for q in from..=to {
                        out.push(q as i32);
                    }
                } else {
                    let p: u32 = t.parse().map_err(|_| format!("invalid port: {t}"))?;
                    if p > 65535 {
                        return Err(format!("invalid port: {t}"));
                    }
                    out.push(p as i32);
                }
            }
        },
        // 本仓 Rust 方言：数字数组。
        serde_json::Value::Array(arr) => {
            for item in arr {
                let n = item.as_i64().ok_or_else(|| format!("invalid port: {item}"))?;
                if !(0..=65535).contains(&n) {
                    return Err(format!("invalid port: {n}"));
                }
                out.push(n as i32);
            }
        },
        other => return Err(format!("invalid port: {other}")),
    }
    Ok(out)
}

/// Go `parseStringPort`（infra/conf/common.go:159-181）：`env:VAR` 前缀先解析
/// 环境变量，再按首个 `-` 拆 from/to；两侧均须 0-65535。
fn parse_go_string_port(s: &str) -> std::result::Result<(u32, u32), String> {
    let resolved = match s.strip_prefix("env:") {
        Some(var) => std::env::var(var).map_err(|_| format!("invalid port range: {s}"))?,
        None => s.to_string(),
    };
    let parse_side = |side: &str| -> std::result::Result<u32, String> {
        let p: u32 = side.trim().parse().map_err(|_| format!("invalid port range: {resolved}"))?;
        if p > 65535 {
            return Err(format!("invalid port range: {resolved}"));
        }
        Ok(p)
    };
    match resolved.split_once('-') {
        None => {
            let p = parse_side(&resolved)?;
            Ok((p, p))
        },
        Some((from, to)) => Ok((parse_side(from)?, parse_side(to)?)),
    }
}

/// domain 规则串列表 → proto `DomainRule` 列表。
///
/// 对齐 Go `geodata.ParseDomainRules(*c.Domain, Domain_Substr)`（dns_proxy.go:44-49）：
/// 每条串按 Substr 默认类型解析；`geosite:` 条目就地展开为具体 Domain 条目
/// （运行时 `DnsRule::from_config` 无 geo loader，Geosite 变体会被跳过——此处
/// 展开后端到端可用）。attrs 过滤已在 `load_site_with_attrs` 内完成，展开条目
/// 不再携带 attribute。解析失败 → 错误拒启（Go 同为 Build error）。
fn parse_dns_domain_rules(
    rules: &[String],
    datadir: &std::path::Path,
    loader: &xray_geodata::loader::GeoDataLoader,
) -> std::result::Result<Vec<xray_proto::xray::common::geodata::DomainRule>, String> {
    use xray_proto::xray::common::geodata::{Domain, domain_rule::Value as PV};
    let mut out = Vec::new();
    for s in rules {
        let pb_rule = xray_geodata::rule_parser::parse_domain_rule(
            s,
            xray_geodata::geosite::DomainType::Substr,
            datadir,
        )
        .map_err(|e| format!("parse dns outbound domain rule {s}: {e}"))?;
        let Some(value) = pb_rule.value else { continue };
        match value {
            xray_geodata::pb::domain_rule::Value::Custom(d) => {
                out.push(xray_proto::xray::common::geodata::DomainRule {
                    value: Some(PV::Custom(Domain {
                        r#type: d.r#type,
                        value: d.value,
                        attribute: Vec::new(),
                    })),
                });
            },
            xray_geodata::pb::domain_rule::Value::Geosite(g) => {
                let file = if g.file.is_empty() { "geosite.dat" } else { &g.file };
                let site = loader
                    .load_site_with_attrs(file, &g.code, &g.attrs)
                    .map_err(|e| format!("load geosite {file}/{}: {e}", g.code))?;
                for d in site.domain {
                    out.push(xray_proto::xray::common::geodata::DomainRule {
                        value: Some(PV::Custom(Domain {
                            r#type: d.r#type,
                            value: d.value,
                            attribute: Vec::new(),
                        })),
                    });
                }
            },
        }
    }
    Ok(out)
}

/// rules[]/rule[] 单条 → `DnsRuleConfig`。
///
/// 对齐 Go `DNSOutboundRuleConfig.Build`（dns_proxy.go:21-56）：
/// - action 小写匹配 direct/drop/return/hijack，未知值报错（Go 文案）； 缺省 → Direct（本仓 Rust
///   方言既有行为，Go 缺省报错——宽松面保留兼容）；
/// - qType 为 PortList 展开列表；domain 为 geodata 规则；rCode ≤ 65535。
fn parse_dns_outbound_rule(
    r: &serde_json::Value,
    datadir: &std::path::Path,
    loader: &xray_geodata::loader::GeoDataLoader,
) -> std::result::Result<xray_proxy_dns::DnsRuleConfig, String> {
    let action = match r.get("action") {
        None | Some(serde_json::Value::Null) => xray_proxy_dns::RuleAction::Direct,
        Some(serde_json::Value::String(s)) => match s.to_ascii_lowercase().as_str() {
            "direct" => xray_proxy_dns::RuleAction::Direct,
            "drop" => xray_proxy_dns::RuleAction::Drop,
            "return" => xray_proxy_dns::RuleAction::Return,
            "hijack" => xray_proxy_dns::RuleAction::Hijack,
            _ => return Err(format!("unknown action: {s}")),
        },
        Some(other) => {
            return Err(format!("dns outbound: rule action must be a string, got {other}"));
        },
    };
    let q_type = match r.get("qType") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(v) => parse_dns_q_type(v)?,
    };
    let domain = match r.get("domain") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        // Go StringList（infra/conf/common.go:17-34）：单字符串按逗号拆分。
        Some(serde_json::Value::String(s)) => {
            let list: Vec<String> = s.split(',').map(str::to_string).collect();
            parse_dns_domain_rules(&list, datadir, loader)?
        },
        Some(serde_json::Value::Array(arr)) => {
            let mut list = Vec::with_capacity(arr.len());
            for item in arr {
                list.push(
                    item.as_str()
                        .ok_or_else(|| {
                            format!("dns outbound: rule domain must be strings, got {item}")
                        })?
                        .to_string(),
                );
            }
            parse_dns_domain_rules(&list, datadir, loader)?
        },
        Some(other) => {
            return Err(format!(
                "dns outbound: rule domain must be a string or array, got {other}"
            ));
        },
    };
    let r_code = match r.get("rCode") {
        None | Some(serde_json::Value::Null) => 0,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("dns outbound: rule rCode must be an integer, got {v}"))?;
            if n > 65535 {
                return Err(format!("rCode out of range: {n}"));
            }
            n as u32
        },
    };
    Ok(xray_proxy_dns::DnsRuleConfig { action, q_type, domain, r_code })
}

/// Go legacy `buildLegacyDNSPolicy`（dns_proxy.go:120-168）：
/// `[blockTypes 规则?] + hijack{qType:[1,28]} + 兜底规则`。
/// mode：reject → Return+RCode5；drop → Drop；skip → Direct；"" → Return。
fn build_legacy_dns_policy(
    non_ip_query: Option<&str>,
    block_types: Option<Vec<i32>>,
) -> std::result::Result<Vec<xray_proxy_dns::DnsRuleConfig>, String> {
    let mode = non_ip_query.unwrap_or("reject");
    match mode {
        "" | "reject" | "drop" | "skip" => {},
        other => return Err(format!("unknown nonIPQuery: {other}")),
    }
    let mut rules = Vec::new();
    if let Some(types) = block_types.filter(|t| !t.is_empty()) {
        let mut rule = xray_proxy_dns::DnsRuleConfig {
            action: xray_proxy_dns::RuleAction::Drop,
            ..Default::default()
        };
        if mode == "reject" {
            rule.action = xray_proxy_dns::RuleAction::Return;
            rule.r_code = 5;
        }
        for q in types {
            if !(0..=65535).contains(&q) {
                return Err(format!("legacy blockTypes qType out of range: {q}"));
            }
            rule.q_type.push(q);
        }
        rules.push(rule);
    }
    rules.push(xray_proxy_dns::DnsRuleConfig {
        action: xray_proxy_dns::RuleAction::Hijack,
        q_type: vec![1, 28],
        ..Default::default()
    });
    let mut last = xray_proxy_dns::DnsRuleConfig {
        action: xray_proxy_dns::RuleAction::Return,
        ..Default::default()
    };
    if mode == "reject" {
        last.r_code = 5;
    } else if mode == "drop" {
        last.action = xray_proxy_dns::RuleAction::Drop;
    } else if mode == "skip" {
        last.action = xray_proxy_dns::RuleAction::Direct;
    }
    rules.push(last);
    Ok(rules)
}

/// 从 outbound entry.data（JSON）解析 dns outbound 配置（票 alwc 双方言）。
///
/// Go 方言（`infra/conf/dns_proxy.go:59-94`）：`rules[]`（action/qType/domain/
/// rCode）、`rewriteNetwork`/`rewriteAddress`/`rewritePort`、legacy 别名
/// `network`/`address`/`port`（非空/非零覆盖 rewrite*）、`userLevel`、legacy
/// `nonIPQuery`/`blockTypes`（迁移路径，与 rules 混用报错）。
/// Rust 方言（保留）：`rule[]`（单数）、`rewriteServer` 对象（逐项覆盖）。
/// 未知键 warn 留痕，不静默。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn build_dns_outbound_config(
    data: &[u8],
) -> std::result::Result<xray_proxy_dns::Config, String> {
    // Go 兼容：v2rayN TUN 模板等省略 settings 字段 → 缺省 Config（Go 零值语义）。
    let empty = data.is_empty();
    let v: serde_json::Value = serde_json::from_slice(if empty { b"{}" } else { data })
        .map_err(|e| format!("dns outbound settings JSON: {e}"))?;
    warn_unknown_dns_outbound_keys(&v);
    let mut config = xray_proxy_dns::Config::default();

    // geodata 资源目录（geosite: 展开用；与 xray-app-dns 同源 platform 探测）。
    let datadir = xray_common::platform::get_asset_dir();
    let loader = xray_geodata::loader::GeoDataLoader::new(datadir.clone());

    // legacy nonIPQuery/blockTypes：与任一 rules 载体（Go rules / Rust rule）
    // 混用即拒（Go dns_proxy.go:99-102 文案）。
    let has_rules = v.get("rules").is_some() || v.get("rule").is_some();
    let non_ip_query = match v.get("nonIPQuery") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.as_str()),
        Some(other) => {
            return Err(format!("dns outbound: nonIPQuery must be a string, got {other}"));
        },
    };
    let block_types = match v.get("blockTypes") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Array(arr)) => {
            let mut list = Vec::with_capacity(arr.len());
            for item in arr {
                list.push(item.as_i64().and_then(|n| i32::try_from(n).ok()).ok_or_else(|| {
                    format!("dns outbound: blockTypes must be integers, got {item}")
                })?);
            }
            Some(list)
        },
        Some(other) => {
            return Err(format!("dns outbound: blockTypes must be an array, got {other}"));
        },
    };
    if non_ip_query.is_some() || block_types.is_some() {
        if has_rules {
            return Err("legacy nonIPQuery and blockTypes cannot be mixed with rules".into());
        }
        // Go errors.PrintDeprecatedFeatureWarning（feature_errors.go:15-18）。
        tracing::warn!(
            "This feature \"nonIPQuery\" and \"blockTypes\" is deprecated, will be removed soon and being migrated to \"rules\". Please update your config(s) according to release note and documentation before removal."
        );
        config.rule = build_legacy_dns_policy(non_ip_query, block_types)?;
    }

    // 新/旧规则载体按序追加（Go rules 优先，Rust rule 兼容在后）。
    //
    // 类型不符 = 配置写错：Go 侧 `Rules []*DNSOutboundRuleConfig` 的 json 反序列化
    // 硬错，静默跳过则整段规则退化成「无条规则 → Direct 全匹配」（GH #282）。
    for key in ["rules", "rule"] {
        let Some(raw) = v.get(key) else { continue };
        let arr = match raw {
            // Go：`null` slice → nil，等价缺省。
            serde_json::Value::Null => continue,
            serde_json::Value::Array(arr) => arr,
            other => return Err(format!("dns outbound: {key} must be an array, got {other}")),
        };
        for (i, r) in arr.iter().enumerate() {
            if !r.is_object() {
                return Err(format!("dns outbound: {key}[{i}] must be an object, got {r}"));
            }
            config.rule.push(parse_dns_outbound_rule(r, &datadir, &loader)?);
        }
    }

    // 重写目标（Go Build dns_proxy.go:73-94）：rewrite* 为基，legacy 别名
    // 非空/非零覆盖；rewriteServer 对象（Rust 方言）逐项再覆盖。
    let mut endpoint =
        xray_proto::xray::common::net::Endpoint { network: 0, address: None, port: 0 };
    let mut rewrite_touched = false;
    if let Some(n) = go_json_str(&v, "rewriteNetwork")? {
        endpoint.network = build_go_dns_network(n);
        rewrite_touched = true;
    }
    if let Some(a) = go_json_str(&v, "rewriteAddress")? {
        endpoint.address = parse_go_dns_address(a);
        rewrite_touched = true;
    }
    if let Some(p) = go_json_u64(&v, "rewritePort")? {
        endpoint.port = u16::try_from(p)
            .map_err(|_| format!("dns outbound: rewritePort out of range: {p}"))?
            as u32;
        rewrite_touched = true;
    }
    // legacy 别名（Go :74-82）。
    if let Some(n) = go_json_str(&v, "network")? {
        if !n.is_empty() {
            endpoint.network = build_go_dns_network(n);
            rewrite_touched = true;
        }
    }
    if let Some(a) = go_json_str(&v, "address")? {
        endpoint.address = parse_go_dns_address(a);
        rewrite_touched = true;
    }
    if let Some(p) = go_json_u64(&v, "port")? {
        if p != 0 {
            endpoint.port = u16::try_from(p)
                .map_err(|_| format!("dns outbound: port out of range: {p}"))?
                as u32;
            rewrite_touched = true;
        }
    }
    // Rust 方言 rewriteServer 对象（既有行为保留；类型宽松同旧实现）。
    if let Some(rw) = v.get("rewriteServer") {
        rewrite_touched = true;
        if let Some(n) = rw.get("network").and_then(|x| x.as_str()) {
            endpoint.network = build_go_dns_network(n);
        }
        if let Some(a) = rw.get("address").and_then(|x| x.as_str()) {
            endpoint.address = parse_go_dns_address(a);
        }
        if let Some(p) = rw.get("port").and_then(|x| x.as_u64()) {
            endpoint.port = p as u32;
        }
    }
    if rewrite_touched {
        config.rewrite_server = Some(endpoint);
    }

    // userLevel（Go dns_proxy.go:66 → dns.Config.UserLevel）。
    if let Some(level) = go_json_u64(&v, "userLevel")? {
        config.user_level = u32::try_from(level)
            .map_err(|_| format!("dns outbound: userLevel out of range: {level}"))?;
    }

    Ok(config)
}

/// G14（Go dns.go:85）：DNS 超时取 `policy.ForLevel(level).Timeouts.ConnectionIdle`。
/// 无 policy manager 时显式回退 SessionDefault（level0 = 300s）并 warn 一次，不静默。
pub(crate) fn dns_idle_timeout_for(
    policy: Option<&dyn xray_features::policy::PolicyManager>,
    level: u32,
) -> std::time::Duration {
    match policy {
        Some(pm) => pm.policy_for_level(level).timeout.connection_idle,
        None => {
            tracing::warn!(
                level,
                fallback = ?xray_features::policy::TimeoutPolicy::default().connection_idle,
                "dns: no policy manager, using SessionDefault ConnectionIdle"
            );
            xray_features::policy::TimeoutPolicy::default().connection_idle
        },
    }
}

// ========== AnyTLS 配置解析 ==========

/// 解析 anytls outbound settings JSON → ClientConfig。
///
/// JSON 格式：`{ "server": "...", "server_port": 443, "sni": "...", "insecure": false, "password":
/// "..." }`
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn parse_anytls_config(
    data: &[u8],
) -> std::result::Result<xray_proxy_anytls::ClientConfig, String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let address =
        v.get("server").and_then(|v| v.as_str()).ok_or_else(|| "missing server".to_string())?;
    let port = v
        .get("server_port")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "missing server_port".to_string())?;
    let port = u16::try_from(port).map_err(|_| "port out of range")?;
    let sni = v.get("sni").and_then(|v| v.as_str()).unwrap_or(address);
    let insecure = v.get("insecure").and_then(|v| v.as_bool()).unwrap_or(false);
    let password = v.get("password").and_then(|v| v.as_str()).unwrap_or_default();
    // 构造 rustls ClientConfig
    xray_common::ensure_default_crypto_provider();
    let tls_config = if insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth()
    } else {
        let root_store = rustls::RootCertStore {
            #[allow(clippy::iter_cloned_collect)] // 存量清零批次
            roots: webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(),
        };
        rustls::ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth()
    };
    Ok(xray_proxy_anytls::ClientConfig::new(
        format!("{address}:{port}"),
        sni,
        password,
        Arc::new(tls_config),
    ))
}

// ========== naive 配置解析 ==========

/// 解析 naive outbound settings JSON → NaiveConfig。
///
/// JSON 格式（uriclient.py 生成）：
/// `{ "server": "...", "port": 443, "sni": "...", "username": "...", "password": "..." }`
pub(crate) fn parse_naive_config(
    data: &[u8],
) -> std::result::Result<xray_transport_naive::NaiveConfig, String> {
    let v: serde_json::Value =
        serde_json::from_slice(data).map_err(|e| format!("naive settings: {e}"))?;
    xray_transport_naive::NaiveConfig::from_json(&v)
}

/// 跳过证书验证（insecure=true 场景）。
struct NoVerifier;

impl std::fmt::Debug for NoVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoVerifier").finish()
    }
}

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

/// 解析 hysteria outbound settings JSON → (server_addr, auth, server_name)。
///
/// 两种 JSON 格式都接受：
/// - Go `infra/conf/hysteria.go:13-19`：扁平 `{"version":2,"address":"...","port":443}` （auth 在
///   `streamSettings.hysteriaSettings.auth`，由调用方注入）；
/// - 单端点数组 `{"servers":[{"address":...,"port":...,"auth"|"password":...}]}`。
///
/// `version` 字段对齐 Go `infra/conf/hysteria.go:20-22`：缺省 = 2，v1 硬报错。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
///
/// 服务器选择收口 [`xray_proxy_hysteria::servers::select_server`]（与插件面
/// 同一份实现，禁第二份语义分叉）；本函数仅为 JSON 字节入口的薄壳，签名
/// 不变（调用点 `arm_builders/outbound.rs` 与 tests_config_parity 零影响）。
pub(crate) fn parse_hysteria_config(
    data: &[u8],
) -> std::result::Result<(String, String, String), String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let sel = xray_proxy_hysteria::servers::select_server(&v)?;
    Ok((sel.server_addr, sel.auth, sel.server_name))
}

// ============ TUIC UDP dispatch bridge（票 z9gp）============

/// TUIC 全局 assoc_id 计数（spec：客户端为每个 UDP 关联任意分配 id）。
static TUIC_ASSOC_ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);

/// TUIC UDP relay 懒连接参数（TCP dial_fn 与 UDP 分支各自持连接；TUIC server
/// 同端口多连接合法。ponytail: 与 TCP 共享连接池需重构 dial_fn 闭包捕获，
/// UDP 场景占比低，暂独立——但 **UDP 各流之间**必须共用一条，见 `client`）。
pub(crate) struct TuicUdpParams {
    pub(crate) server_addr: String,
    pub(crate) server_name: String,
    pub(crate) uuid: uuid::Uuid,
    pub(crate) password: String,
    pub(crate) rustls_config: Arc<rustls::ClientConfig>,
    pub(crate) options: xray_proxy_tuic::TuicConnectOptions,
    /// 全部 UDP 流共用的一条 QUIC 连接（懒建；与 TCP 侧
    /// `make_tuic_dial_fn_lazy` 的 `OnceCell` 同粒度：每出站一连接，
    /// 各流只在其上开 assoc_id，不再每流新建 endpoint + 握手 + 心跳）。
    pub(crate) client: Arc<tokio::sync::OnceCell<Arc<xray_proxy_tuic::TuicClient>>>,
}

/// TUIC 出站 dispatch bridge：TCP 走 DialBridge，UDP 从 link 读 XUDP 帧 →
/// [`xray_proxy_tuic::TuicUdpAssoc`] → 响应装 XUDP 帧写回（对应 Go tuic
/// outbound 的 UDP relay；此此前 UDP 分派被 DialBridge 当 TCP 载荷静默发出）。
pub(crate) struct TuicUdpDispatch {
    pub(crate) tag: String,
    pub(crate) tcp: Arc<DialBridge>,
    pub(crate) params: Arc<TuicUdpParams>,
}

impl std::fmt::Debug for TuicUdpDispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicUdpDispatch").field("tag", &self.tag).finish_non_exhaustive()
    }
}
impl DispatchHandler for TuicUdpDispatch {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        if dest.network() == xray_common::net::network::Network::UDP {
            let params = Arc::clone(&self.params);
            let tag = self.tag.clone();
            let dest = dest.clone();
            Box::pin(async move {
                if let Err(e) = pump_tuic_udp(dest, link, params).await {
                    tracing::warn!(tag = %tag, "tuic udp relay ended: {e}");
                }
            })
        } else {
            self.tcp.dispatch(dest, link)
        }
    }
}

/// TUIC UDP relay 主循环：lazy 连接 → dial_udp → XUDP 帧 ↔ TuicUdpAssoc。
///
/// TUIC UDP 是请求-响应语义（每包等回包，spec 响应 addr = 请求目标），
/// 逐帧串行转发即可（DNS 类一问一答为主；多目标靠帧内 per-packet 地址）。
async fn pump_tuic_udp(
    dest: Destination,
    link: Link,
    params: Arc<TuicUdpParams>,
) -> std::result::Result<(), String> {
    // 连接在出站装配期建一次（对齐 TCP 侧 `make_tuic_dial_fn_lazy`）：UDP 各流
    // 只在这条 QUIC 连接上开自己的 assoc_id（TUIC v5 SPEC：assoc 是 UDP 关联，
    // 不是连接；Go sing-quic `udpPacketConn` 同样按 sessionID 复用单连接）。
    let client = params
        .client
        .get_or_try_init(|| async {
            let client = xray_proxy_tuic::TuicClient::connect_with(
                params.server_addr.as_str(),
                &params.server_name,
                params.uuid,
                &params.password,
                Arc::clone(&params.rustls_config),
                params.options.clone(),
                xray_proxy_tuic::QuinnConnectionPool::new(),
            )
            .await
            .map_err(|e| format!("tuic udp connect: {e}"))?;
            let client = Arc::new(client);
            let _ = client.start_heartbeat(params.options.heartbeat);
            Ok::<Arc<xray_proxy_tuic::TuicClient>, String>(client)
        })
        .await?;
    let assoc = client.dial_udp(TUIC_ASSOC_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let mode = params.options.udp_relay_mode;

    let Link { mut reader, mut writer } = link;
    let default_addr = xray_proxy_tuic::dispatcher::dest_to_tuic_address(&dest)
        .map_err(|e| format!("tuic udp dest: {e}"))?;
    let global_id: [u8; 8] = rand::random();
    let mut accum: Vec<u8> = Vec::new();
    loop {
        // 尽量消费 accum 里的完整 XUDP 帧；流结束帧（End）与 link EOF 同路径收尾
        loop {
            match tuic_frame_relay(&assoc, mode, &mut accum, &default_addr, &global_id, &mut writer)
                .await
            {
                Ok(TuicRelayStep::Frame) => {},
                Ok(TuicRelayStep::NeedMore) => break,
                Ok(TuicRelayStep::Ended) => return Ok(()),
                Err(e) => {
                    tracing::debug!("tuic udp frame relay: {e}");
                    return Ok(());
                },
            }
        }
        match reader.read_multi_buffer().await {
            Ok(mb) => {
                if mb.is_empty() {
                    return Ok(()); // link EOF
                }
                for b in mb.iter() {
                    accum.extend_from_slice(b.bytes());
                }
                if accum.len() > 2 * 1024 * 1024 {
                    return Err("tuic udp accum exceeded 2MiB".to_string());
                }
            },
            Err(_) => return Ok(()),
        }
    }
}

/// tuic_frame_relay 的结论。
#[derive(Debug, PartialEq, Eq)]
enum TuicRelayStep {
    /// 消费并转发了一帧，`accum` 里可能还有完整帧
    Frame,
    /// `accum` 为空或帧不完整：等更多字节
    NeedMore,
    /// 读到流结束帧（XUDP End）：与 link EOF 同路径收尾
    Ended,
}

/// 从 accum 前端解析一个 XUDP 帧 → TuicUdpAssoc 发送 → 响应装 XUDP 帧写回。
///
/// 返回 `TuicRelayStep`（成帧 / 需更多 / 结束）；协议错误返回 `Err`。响应帧来源 = 请求目标（TUIC
/// spec：server 回包 addr 与请求目标一致）。
#[allow(clippy::too_many_arguments)] // TUIC 帧中继上下文 6 参直译，打包聚合体属内部 API 变更
async fn tuic_frame_relay(
    assoc: &xray_proxy_tuic::TuicUdpAssoc,
    mode: xray_proxy_tuic::UdpRelayMode,
    accum: &mut Vec<u8>,
    default_addr: &xray_proxy_tuic::Address,
    global_id: &[u8; 8],
    writer: &mut Box<dyn xray_buf::io::Writer>,
) -> std::io::Result<TuicRelayStep> {
    use xray_xudp::packet::{PacketWriter, ParsedFrame, classify_frame};

    if accum.is_empty() {
        return Ok(TuicRelayStep::NeedMore);
    }
    match classify_frame(&accum[..]) {
        ParsedFrame::Frame(pkt) => {
            let (data, udp_target, consumed) = (pkt.data, pkt.target, pkt.consumed);
            let addr = match udp_target.as_ref() {
                Some(d) => xray_proxy_tuic::dispatcher::dest_to_tuic_address(d)
                    .map_err(std::io::Error::other)?,
                None => default_addr.clone(),
            };
            let resp = match mode {
                xray_proxy_tuic::UdpRelayMode::Native => {
                    assoc
                        .send_native(addr.clone(), data)
                        .await
                        .map_err(|e| std::io::Error::other(format!("tuic udp send: {e}")))?;
                    assoc.recv_native(None).await
                },
                xray_proxy_tuic::UdpRelayMode::Quic => {
                    assoc
                        .send(addr.clone(), data)
                        .await
                        .map_err(|e| std::io::Error::other(format!("tuic udp send: {e}")))?;
                    assoc.recv(None).await
                },
            }
            .map_err(|e| std::io::Error::other(format!("tuic udp recv: {e}")))?;
            // 载荷借用 accum：最后一次使用之后再清理已消费字节
            accum.drain(..consumed);
            // 响应帧来源 = 请求目标（dest 若被域名帧改写则用帧内目标）
            let source = match udp_target {
                Some(d) => d,
                None => match default_addr {
                    xray_proxy_tuic::Address::Ipv4(ip, port) => Destination::udp(
                        xray_common::net::address::Address::IPv4(*ip),
                        Port::new(*port),
                    ),
                    xray_proxy_tuic::Address::Ipv6(ip, port) => Destination::udp(
                        xray_common::net::address::Address::IPv6(*ip),
                        Port::new(*port),
                    ),
                    xray_proxy_tuic::Address::Domain(d, port) => Destination::udp(
                        xray_common::net::address::Address::Domain(d.clone()),
                        Port::new(*port),
                    ),
                    xray_proxy_tuic::Address::None => dest_default_udp(),
                },
            };
            let mut frame = Vec::with_capacity(resp.len() + 64);
            let mut pw = PacketWriter::new(&mut frame, source, *global_id);
            pw.write_packet(&resp).map_err(std::io::Error::other)?;
            drop(pw);
            let mb = xray_buf::multi::MultiBuffer::from_buffer(xray_buf::buffer::Buffer::from_vec(
                frame,
            ));
            writer.write_multi_buffer(mb).await.map_err(std::io::Error::other)?;
            Ok(TuicRelayStep::Frame)
        },
        // 流结束帧（XUDP End）：与 link EOF 同路径收尾，不得继续等更多字节
        ParsedFrame::Ended => Ok(TuicRelayStep::Ended),
        // 半帧：等更多字节
        ParsedFrame::NeedMore => Ok(TuicRelayStep::NeedMore),
        ParsedFrame::Invalid(e, _) => {
            Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
        },
    }
}

fn dest_default_udp() -> Destination {
    Destination::udp(
        xray_common::net::address::Address::IPv4(std::net::Ipv4Addr::UNSPECIFIED),
        Port::new(0),
    )
}

// ============ SOCKS UDP dispatch bridge（票 ft58 S2）============

/// SOCKS 出站 dispatch bridge：TCP 走 DialBridge，UDP 走 [`xray_proxy_socks::SocksUdpClient`]
/// ASSOCIATE 会话（对应 Go `proxy/socks/client.go:112/142-160`；泵 = socks crate
/// `udp::relay`，XUDP 帧流 ↔ SOCKS5 UDP 数据报）。此前 UDP 目的地被 DialBridge
/// 当 TCP 载荷静默降级（ft58 S2 病根）。
pub(crate) struct SocksUdpDispatch {
    pub(crate) tag: String,
    pub(crate) tcp: Arc<DialBridge>,
    /// UDP ASSOCIATE 用配置（server 地址 + 可选认证；与 TCP dial 同源）。
    pub(crate) udp_cfg: xray_proxy_socks::ClientConfig,
    /// L2 能力句柄（nn8os 2b：UDP 会话响应泵经 `ctx.spawn` 托管——坑约束 5）。
    pub(crate) ctx: Arc<xray_frame::PluginContext>,
}

impl std::fmt::Debug for SocksUdpDispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocksUdpDispatch").field("tag", &self.tag).finish_non_exhaustive()
    }
}
impl DispatchHandler for SocksUdpDispatch {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        if dest.network() == xray_common::net::network::Network::UDP {
            let cfg = self.udp_cfg.clone();
            let tag = self.tag.clone();
            let ctx = Arc::clone(&self.ctx);
            let dest = dest.clone();
            Box::pin(async move {
                match xray_proxy_socks::SocksUdpClient::associate(&cfg).await {
                    Ok(client) => {
                        if let Err(e) =
                            xray_proxy_socks::udp::relay(&ctx, client, &dest, link).await
                        {
                            tracing::warn!(tag = %tag, "socks udp relay ended: {e}");
                        }
                    },
                    // ft58 S2：关联失败显式报错并终止 link，不回退 TCP
                    //（静默降级 = 假成功；link 随 drop 关闭，session 侧见 Ok(None)）。
                    Err(e) => {
                        tracing::error!(
                            tag = %tag, error = %e,
                            "socks udp associate failed; dropping link (no TCP fallback)"
                        );
                    },
                }
            })
        } else {
            self.tcp.dispatch(dest, link)
        }
    }
}

/// tuic outbound 解析结果（官方 tuic-client relay 配置子集，bd 7p0）。
///
/// 字段与默认值对齐 Itsusinn/tuic（官方 TUIC 实现后继）client config.rs。
pub(crate) struct TuicOutboundSettings {
    /// `host:port` 或 `ip:port` 原样保留；域名在 dial 时由 ToSocketAddrs 解析。
    pub(crate) server_addr: String,
    pub(crate) server_name: String,
    pub(crate) uuid: uuid::Uuid,
    pub(crate) password: String,
    /// 拥塞控制（官方默认 bbr）。
    pub(crate) congestion_control: xray_proxy_tuic::CongestionControl,
    /// Brutal 上行带宽（bps）；仅 hysteria_brutal 消费，0 = 未配置（解析层拒绝）。
    pub(crate) brutal_up_bps: u64,
    /// ALPN 列表；空 → 默认 ["h3","tuic"]。
    pub(crate) alpn: Vec<Vec<u8>>,
    /// 0-RTT（官方名 zero_rtt_handshake）。注意：quinn 0-RTT 须显式
    /// `Connection::into_0rtt`，会话恢复不会自动启用 0-RTT；本仓 reduce_rtt
    /// 实际仅启用 TLS 会话恢复（session resumption），与官方 Rust 客户端行为一致。
    pub(crate) reduce_rtt: bool,
    /// UDP relay 模式（官方默认 native）。
    pub(crate) udp_relay_mode: xray_proxy_tuic::UdpRelayMode,
    /// 心跳周期（官方默认 3s）。
    pub(crate) heartbeat: std::time::Duration,
    /// 跳过证书验证（显式 opt-in）。
    pub(crate) insecure: bool,
    /// 信任的服务端证书 PEM（自签 CA 场景）。
    pub(crate) certificate: Option<String>,
}

/// 解析 tuic outbound settings JSON。
///
/// JSON 格式：`{"servers":[{"address":"...","port":443,"uuid":"...","password":"...",
/// "server_name":"...","congestion_control":"bbr","alpn":["h3"],
/// "reduce_rtt":false,"udp_relay_mode":"native","heartbeat":3,
/// "insecure":false,"certificate":"<PEM>"}]}`。
pub(crate) fn parse_tuic_config(data: &[u8]) -> std::result::Result<TuicOutboundSettings, String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let servers = v
        .get("servers")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "missing servers array".to_string())?;
    let first = servers.first().ok_or_else(|| "servers array is empty".to_string())?;
    let address = first
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing servers[0].address".to_string())?;
    let port = first
        .get("port")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "missing servers[0].port".to_string())?;
    let uuid_str = first
        .get("uuid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing servers[0].uuid".to_string())?;
    let password = first
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing servers[0].password".to_string())?;
    let server_name =
        first.get("server_name").and_then(|v| v.as_str()).unwrap_or(address).to_string();
    // 域名地址（真实节点）保留原样，dial 时 ToSocketAddrs 解析；此处 parse::<SocketAddr>
    // 会硬拒域名（bd #17/#30 根因："invalid socket address syntax"）
    let server_addr = format!("{address}:{port}");
    let uuid = uuid::Uuid::parse_str(uuid_str).map_err(|e| format!("invalid tuic uuid: {e}"))?;

    let congestion_name = first.get("congestion_control").and_then(|v| v.as_str()).unwrap_or("bbr");
    let congestion_control = xray_proxy_tuic::CongestionControl::from_name(congestion_name)
        .ok_or_else(|| format!(
            "invalid tuic congestion_control: {congestion_name} (valid: bbr, cubic, new_reno, hysteria_bbr, hysteria_brutal)"
        ))?;
    // s8ti：hysteria_brutal 带宽必须显式配置（TUIC 协议无 Hysteria-CC-RX/TX 协商，
    // 带宽只能本地配置；未配置=0 在 crate 层会回落 BBR，这里 parse 时直接拒绝更明确）。
    let brutal_up_bps = first.get("brutal_up_bps").and_then(|v| v.as_u64()).unwrap_or(0);
    if congestion_control == xray_proxy_tuic::CongestionControl::HysteriaBrutal
        && brutal_up_bps == 0
    {
        return Err("tuic congestion_control=hysteria_brutal requires brutal_up_bps (> 0)".into());
    }
    let alpn: Vec<Vec<u8>> = first
        .get("alpn")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.as_bytes().to_vec())).collect())
        .unwrap_or_default();
    let reduce_rtt = first
        .get("reduce_rtt")
        .and_then(|v| v.as_bool())
        .or_else(|| first.get("zero_rtt_handshake").and_then(|v| v.as_bool()))
        .unwrap_or(false);
    let udp_mode_name = first.get("udp_relay_mode").and_then(|v| v.as_str()).unwrap_or("native");
    let udp_relay_mode =
        xray_proxy_tuic::UdpRelayMode::from_name(udp_mode_name).ok_or_else(|| {
            format!("invalid tuic udp_relay_mode: {udp_mode_name} (valid: native, quic)")
        })?;
    // 票 ieik④：官方 heartbeat 是 Go duration 串（"3s"/"500ms"）；数字 = 秒
    //（本仓方言兼容）。串解析失败显式报错而非静默回落 3s。
    let heartbeat = match first.get("heartbeat") {
        Some(serde_json::Value::String(s)) => crate::wiring::parse_go_duration_str(s)
            .map(|ns| std::time::Duration::from_nanos(ns.max(0) as u64))
            .ok_or_else(|| format!("invalid tuic heartbeat: {s}"))?,
        Some(v) if v.as_u64().is_some() => {
            std::time::Duration::from_secs(v.as_u64().expect("match arm guard above ensures Some"))
        },
        _ => std::time::Duration::from_secs(3),
    };
    let insecure = first.get("insecure").and_then(|v| v.as_bool()).unwrap_or(false);
    let certificate = first.get("certificate").and_then(|v| v.as_str()).map(String::from);
    if let Some(fp) = first.get("fingerprint").and_then(|v| v.as_str()) {
        tracing::warn!(fingerprint = %fp, "tuic fingerprint: rustls 无 uTLS 指纹模拟，忽略");
    }

    Ok(TuicOutboundSettings {
        server_addr,
        server_name,
        uuid,
        password: password.to_string(),
        congestion_control,
        brutal_up_bps,
        alpn,
        reduce_rtt,
        udp_relay_mode,
        heartbeat,
        insecure,
        certificate,
    })
}

/// 构造 TUIC 用的 rustls ClientConfig（ring provider）。
///
/// 默认启用服务端证书验证（webpki 根 + 可选 `certificate` 附加 CA），
/// 对齐 Go `tls.Config{InsecureSkipVerify}` 语义——仅 `insecure=true` 显式跳过。
/// `pinned_verifier`（来自 streamSettings.tlsSettings.pinnedPeerCertSha256）
/// 优先于 `certificate` CA：pin 命中即信任，替代整链验证。
pub(crate) fn build_tuic_rustls_config(
    alpn: &[Vec<u8>],
    reduce_rtt: bool,
    insecure: bool,
    certificate: Option<&str>,
    pinned_verifier: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
) -> std::result::Result<Arc<rustls::ClientConfig>, String> {
    xray_common::ensure_default_crypto_provider();
    let mut config = if insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth()
    } else if let Some(verifier) = pinned_verifier {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore {
            #[allow(clippy::iter_cloned_collect)] // 存量清零批次
            roots: webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(),
        };
        if let Some(pem) = certificate {
            let mut reader = std::io::BufReader::new(pem.as_bytes());
            let mut added = 0usize;
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert.map_err(|e| format!("tuic certificate PEM parse: {e}"))?;
                roots.add(cert).map_err(|e| format!("tuic certificate add: {e}"))?;
                added += 1;
            }
            if added == 0 {
                return Err("tuic certificate: no certificate found in PEM".to_string());
            }
        }
        rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
    };
    // TUIC v5 要求 ALPN；用户未配置时用默认 [h3, tuic]
    config.alpn_protocols =
        if alpn.is_empty() { vec![b"h3".to_vec(), b"tuic".to_vec()] } else { alpn.to_vec() };
    // 官方 zero_rtt_handshake：quinn 的 QuicClientConfig::try_from 强制
    // enable_early_data=true，故此处只需控制会话恢复——true 启用恢复票据（复连自动 0-RTT），
    // false 显式禁用（对齐官方默认：不尝试 0-RTT）。
    config.resumption = if reduce_rtt {
        rustls::client::Resumption::in_memory_sessions(256)
    } else {
        rustls::client::Resumption::disabled()
    };
    Ok(Arc::new(config))
}

/// camelCase 主键（Go infra/conf wireguard.go:17-68 JSON tag）缺失时读 snake_case 别名。
fn wg_get<'a>(v: &'a serde_json::Value, camel: &str, snake: &str) -> Option<&'a serde_json::Value> {
    v.get(camel).or_else(|| v.get(snake))
}

/// Go infra/conf/wireguard.go:148-174 `ParseWireGuardKey`：64 字符 hex 原样通过；
/// 否则按 base64（含 `+`/`/` 用标准表，否则 URL 表，容忍单个尾部 `=`）解码为小写 hex。
fn parse_wireguard_key(s: &str) -> std::result::Result<String, String> {
    use base64::Engine as _;
    if s.is_empty() {
        return Err("key must not be empty".to_string());
    }
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(s.to_string());
    }
    let trimmed = s.strip_suffix('=').unwrap_or(s);
    let decoded = if trimmed.contains('+') || trimmed.contains('/') {
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed)
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed)
    }
    .map_err(|e| format!("failed to deserialize key: {e}"))?;
    Ok(decoded.iter().map(|b| format!("{b:02x}")).collect())
}

/// Go efc9e6da 删除 domainStrategy（JSON 字段与 proto 枚举均已移除，行为回落
/// 隧道 DNS + IP 字面量先行）；此处保留解析仅为对存量配置打 deprecation 警告，
/// 不硬错（PM 拍板保翻先例）。
fn warn_wireguard_domain_strategy(s: Option<&str>) {
    if s.is_some_and(|s| !s.is_empty()) {
        tracing::warn!(
            "wireguard outbound: domainStrategy is deprecated and ignored (removed upstream, \
             efc9e6da); domain targets resolve via tunnel DNS"
        );
    }
}

/// 解析 wireguard outbound settings JSON → DeviceConfig。
///
/// JSON 格式（Go `infra/conf/wireguard.go:17-68`，camelCase 主键、snake_case 别名双读）：
/// `{"secretKey":"...","peers":[{"publicKey":"...","preSharedKey":"...","endpoint":"...",
/// "keepAlive":25,"allowedIPs":["0.0.0.0/0"]}],"mtu":1420,"reserved":[2,5,1]}`。
/// `domainStrategy` 已随 Go efc9e6da 删除：出现时警告后忽略。
pub(crate) fn parse_wireguard_config(data: &[u8]) -> std::result::Result<DeviceConfig, String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let secret_key = wg_get(&v, "secretKey", "secret_key")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing secretKey".to_string())?;
    let secret_key = parse_wireguard_key(secret_key)?;
    let mut peers = Vec::new();
    if let Some(arr) = v.get("peers").and_then(|x| x.as_array()) {
        for p in arr {
            let public_key = wg_get(p, "publicKey", "public_key")
                .and_then(|x| x.as_str())
                .ok_or_else(|| "missing peer publicKey".to_string())?;
            let public_key = parse_wireguard_key(public_key)?;
            let endpoint = p
                .get("endpoint")
                .and_then(|x| x.as_str())
                .ok_or_else(|| "missing peer endpoint".to_string())?;
            // Go wireguard.go:39-44：空 PreSharedKey → 无 PSK。
            let pre_shared_key =
                match wg_get(p, "preSharedKey", "pre_shared_key").and_then(|x| x.as_str()) {
                    Some(s) if !s.is_empty() => parse_wireguard_key(s)?,
                    _ => String::new(),
                };
            // Go wireguard.go:47-49：KeepAlive(uint32) 非零时 strconv.FormatUint
            // 转十进制字符串写入 proto（票 o7ns D1 string 语义）；0 不写入——
            // 本侧空串承载，消费端按空串跳过 persistent_keepalive_interval 行。
            let keep_alive = wg_get(p, "keepAlive", "keep_alive")
                .and_then(|x| x.as_u64())
                .map(|n| u32::try_from(n).map_err(|_| "keepAlive out of u32 range".to_string()))
                .transpose()?
                .filter(|n| *n != 0)
                .map_or_else(String::new, |n| n.to_string());
            // Go wireguard.go:50-54 AllowedIPs；缺省（字段缺失）→ 全路由
            // 双栈（Go wireguard.go:53-55 AllowedIPs == nil → 0.0.0.0/0+::0/0，
            // bd 7v0k①）。显式空数组尊重为空。
            let allowed_ips =
                match wg_get(p, "allowedIPs", "allowed_ips").and_then(|x| x.as_array()) {
                    Some(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                    None => vec!["0.0.0.0/0".to_string(), "::0/0".to_string()],
                };
            // Go wireguard.go:24-25 per-user Level/Email（server 模式 users 载荷）
            let level = wg_get(p, "level", "level").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let email =
                wg_get(p, "email", "email").and_then(|x| x.as_str()).unwrap_or("").to_string();
            peers.push(xray_proxy_wireguard::PeerConfig {
                public_key,
                endpoint: endpoint.to_string(),
                pre_shared_key,
                keep_alive,
                allowed_ips,
                level,
                email,
            });
        }
    }
    // Go wireguard.go:75-79：address 缺省 → bogon 双栈（bd 7v0k①）
    let endpoint = v
        .get("address")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_else(|| vec!["10.0.0.1".to_string(), "fd59:7153:2388:b5fd::1".to_string()]);
    // Go wireguard.go:106-110：MTU 0 → 消费侧 effective_mtu() 回落 1420。
    let mtu = wg_get(&v, "mtu", "mtu")
        .and_then(|x| x.as_i64())
        .map(|n| i32::try_from(n).map_err(|_| "mtu out of i32 range".to_string()))
        .transpose()?
        .unwrap_or(0);
    // Go wireguard.go:112-115："reserved" 应为空或恰好 3 字节。
    let reserved = wg_get(&v, "reserved", "reserved")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .map(|x| {
                    x.as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| "reserved must be a byte array".to_string())
                })
                .collect::<std::result::Result<Vec<u8>, String>>()
        })
        .transpose()?
        .unwrap_or_default();
    if !reserved.is_empty() && reserved.len() != 3 {
        return Err(r#""reserved" should be empty or 3 bytes"#.to_string());
    }
    // Go efc9e6da 删除 domainStrategy（枚举+JSON 面）；存量配置警告后忽略。
    warn_wireguard_domain_strategy(
        wg_get(&v, "domainStrategy", "domain_strategy").and_then(|x| x.as_str()),
    );
    // Go c7e569b0 + 5d3b40fc：`remoteDNS` 逐项 IP 校验（配置构建期即拒，文案
    // `WireGuard: invalid "remoteDNS" <s>`）。
    let dns = xray_proxy_wireguard::config::parse_remote_dns_from_json(wg_get(
        &v,
        "remoteDNS",
        "remote_dns",
    ))?;
    // Go wireguard.go:126 `config.NoKernelTun = c.NoKernelTun`。Rust 唯一实现是
    // 用户态 netstack（无 kernel TUN 设备路径）⇒ 本仓**恒**以 userspace 运行，
    // 该开关在本仓无消费面。缺省 false（Go 缺省 = 用内核 TUN）与显式 false 都
    // 与用户意图不符，故一律 WARN（每次装配一条，非热路径），不静默照跑
    // （bd p9gyj）。
    let no_kernel_tun =
        wg_get(&v, "noKernelTun", "no_kernel_tun").and_then(|x| x.as_bool()).unwrap_or(false);
    if !no_kernel_tun {
        tracing::warn!(
            "wireguard settings: kernel TUN is not implemented in this build; always using the \
             userspace netstack (add \"noKernelTun\":true to the settings to silence this warning)"
        );
    }
    Ok(DeviceConfig {
        secret_key,
        peers,
        endpoint,
        mtu,
        reserved,
        dns,
        no_kernel_tun,
        ..Default::default()
    })
}

/// 解析 loopback outbound settings JSON → (inbound_tag, 嗅探请求)。
///
/// JSON 格式：`{ "inboundTag": "...", "sniffing": {...} }`。对应 Go
/// `LoopbackConfig`（infra/conf/loopback.go:9-12）；sniffing 复用 inbound 的
/// [`crate::wiring::sniffing_request_from_json`] 转换（Go
/// `proxyman.BuildSniffingRequest`，由 `Loopback.init` loopback.go:56-62 注入）。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn parse_loopback_config(
    data: &[u8],
) -> std::result::Result<(String, SniffingRequest), String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let inbound_tag = v
        .get("inboundTag")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "missing inboundTag".to_string())?;
    let sniffing = crate::wiring::sniffing_request_from_json(v.get("sniffing"));
    Ok((inbound_tag, sniffing))
}

/// 解析 dokodemo outbound settings JSON → DokodemoOutboundConfig。
///
/// JSON 格式：`{ "address": "1.2.3.4", "port": 443 }`。
/// address 支持域名和 IP；port 必须 0-65535。
pub(crate) fn parse_dokodemo_config(
    data: &[u8],
) -> std::result::Result<xray_proxy_dokodemo::DokodemoOutboundConfig, String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let address_str =
        v.get("address").and_then(|v| v.as_str()).ok_or_else(|| "missing address".to_string())?;
    let port = v.get("port").and_then(|v| v.as_u64()).ok_or_else(|| "missing port".to_string())?;
    let port = u16::try_from(port).map_err(|_| "port out of range")?;
    let address = if let Ok(ip) = address_str.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => Address::IPv4(v4),
            std::net::IpAddr::V6(v6) => Address::IPv6(v6),
        }
    } else {
        Address::Domain(address_str.to_string())
    };
    Ok(xray_proxy_dokodemo::DokodemoOutboundConfig::new(
        address,
        Port::new(port),
        xray_common::net::network::Network::TCP,
    ))
}

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("outbound protocol `{0}` is not supported")]
    Unsupported(String),
    #[error("{0}")]
    Parse(String),
}

impl From<String> for BuildError {
    fn from(s: String) -> Self {
        Self::Parse(s)
    }
}

impl BuildError {
    /// 附上出站条目上下文（tag + 协议名），供装配期拒启的错误消息定位到条目
    /// （bd o91s4：fail-fast 报错必须指得出是哪一条配置错了）。
    fn with_tag(self, tag: &str, protocol: &str) -> Self {
        match self {
            Self::Unsupported(_) => self,
            Self::Parse(m) => Self::Parse(format!("outbound `{tag}` ({protocol}): {m}")),
        }
    }
}

/// DialerProxy 兼容槽测试共享锁（bd 4esho）：钩子槽是**进程级兼容槽**——生产
/// 实例的钩子走 `SimpleOhm::install_dialer_proxy_hook` + dispatch task-local（bd q1p5z），
/// 只有显式装槽的用例（`Instance::close` 摘槽 / 直拨 `dial_system` 的
/// scope 外路径）还会写它 ⇒ libtest 并行用例须串行写入，否则「写槽 → 拨号读槽」
/// 窗口内被兄弟用例接管。读槽的用例全程持锁；只写槽的站点经
/// `with_dialer_proxy_hook_lock` 转调。
/// 锁不可重入：已持锁的用例体内直接调生产函数（`register_outbounds` / `Instance::close`）。
/// 持锁跨 await 只出现在仅被 `block_on` 的测试体 / helper 里（future 不跨线程 spawn），
/// 各持锁点为此挂 `#[allow(clippy::await_holding_lock)]`。
#[cfg(test)]
pub(crate) static DIALER_PROXY_HOOK_TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// 持 `DIALER_PROXY_HOOK_TEST_LOCK` 执行一段会写 DialerProxy 钩子槽的同步测试代码。
#[cfg(test)]
pub(crate) fn with_dialer_proxy_hook_lock<T>(f: impl FnOnce() -> T) -> T {
    let _guard = DIALER_PROXY_HOOK_TEST_LOCK.lock();
    f()
}

/// 异步版：锁持有到 `fut` 完成（`start_full` 内注册写槽，失败回滚的 close 清槽）。
#[cfg(test)]
#[allow(clippy::await_holding_lock)] // 测试槽锁刻意持有到 fut 完成（bd 4esho，见锁文档）
pub(crate) async fn with_dialer_proxy_hook_lock_async<F: Future>(fut: F) -> F::Output {
    let _guard = DIALER_PROXY_HOOK_TEST_LOCK.lock();
    fut.await
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "测试基建批量豁免（bd 1z3pl ARCH-10；先例 = xray-app-dns 各测试模块 inner allow、xray-app-dispatcher lib.rs cfg_attr(test)）：本模块 31 处 tokio::spawn 全为同质测试基建（本地 echo/recorder/socks/dns 服务器与回环桥任务，句柄或被超时窗收敛或随测试体结束），4 处 std Instant 全为测试超时窗墙钟读数（非生产取时）——逐点登记将是 35 条同文复制（避属性海）；生产路径逐点登记见本文件 dialerProxy/帧泵/IP 查询三处，禁令不松"
    )]
    use std::pin::Pin;

    use xray_app_dispatcher::{OutboundHandlerManager, default::SimpleOhm};
    use xray_conf::{BuiltConfig, BuiltEntry, BuiltOutbound};

    use super::*;

    /// 测试用直连 dialer（GH #279 的注入缝）。
    ///
    /// 生产路径由 [`SystemDnsDialer`] 经实例 SystemDialer 拨号；DNS 帧/规则
    /// 语义测试只需 loopback 原生 socket，但仍消费同一条 deadline（#275）。
    pub(super) fn local_dialer() -> Arc<dyn xray_proxy_dns::DnsUpstreamDialer> {
        struct LocalDialer;

        async fn sock_addr(
            dest: &Destination,
            deadline: &xray_frame::deadline::BudgetDeadline,
        ) -> std::io::Result<std::net::SocketAddr> {
            let port = dest.port().value();
            if let Some(ip) = dest.address().ip() {
                return Ok(std::net::SocketAddr::new(ip, port));
            }
            let host = dest
                .address()
                .as_domain()
                .ok_or_else(|| std::io::Error::other("test dialer: unsupported address"))?
                .to_string();
            let addrs =
                deadline.timeout(tokio::net::lookup_host((host, port))).await.map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "test resolve timeout")
                })??;
            addrs.into_iter().next().ok_or_else(|| std::io::Error::other("test dialer: no addr"))
        }

        impl xray_proxy_dns::DnsUpstreamDialer for LocalDialer {
            fn dial_tcp<'a>(
                &'a self,
                dest: &'a Destination,
                deadline: &'a xray_frame::deadline::BudgetDeadline,
            ) -> xray_proxy_dns::DnsDialFuture<'a, Box<dyn xray_proxy_dns::DnsUpstreamStream>>
            {
                Box::pin(async move {
                    let addr = sock_addr(dest, deadline).await?;
                    let conn = deadline
                        .timeout(tokio::net::TcpStream::connect(addr))
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "test tcp dial timeout",
                            )
                        })??;
                    Ok(Box::new(conn) as Box<dyn xray_proxy_dns::DnsUpstreamStream>)
                })
            }

            fn dial_udp<'a>(
                &'a self,
                dest: &'a Destination,
                deadline: &'a xray_frame::deadline::BudgetDeadline,
            ) -> xray_proxy_dns::DnsDialFuture<'a, Vec<tokio::net::UdpSocket>> {
                Box::pin(async move {
                    let addr = sock_addr(dest, deadline).await?;
                    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                    let sock = deadline.timeout(tokio::net::UdpSocket::bind(bind)).await.map_err(
                        |_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "test udp bind timeout",
                            )
                        },
                    )??;
                    deadline.timeout(sock.connect(addr)).await.map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "test udp connect timeout",
                        )
                    })??;
                    Ok(vec![sock])
                })
            }
        }

        Arc::new(LocalDialer)
    }

    /// bd ucjcl（DC-2）+ GH #396：`senderSettings` 的 Go protobuf schema 字段
    /// （via/viaCidr、streamSettings、multiplexSettings、targetStrategy）全部保留。
    #[test]
    fn built_outbound_from_proto_maps_all_sender_settings() {
        use prost::Message as _;
        use xray_proto::xray::{
            app::proxyman::{MultiplexingConfig, SenderConfig},
            common::{
                net::{IpOrDomain, ip_or_domain::Address},
                serial::TypedMessage,
            },
            proxy::freedom,
            transport::internet::{
                DomainStrategy, SocketConfig, StreamConfig, TransportConfig, tls, websocket,
            },
        };

        let stream = StreamConfig {
            protocol_name: "websocket".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "websocket".into(),
                settings: Some(TypedMessage {
                    r#type: "xray.transport.internet.websocket.Config".into(),
                    value: websocket::Config {
                        host: "example.com".into(),
                        path: "/ws".into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                }),
            }],
            security_type: "xray.transport.internet.tls.Config".into(),
            security_settings: vec![TypedMessage {
                r#type: "xray.transport.internet.tls.Config".into(),
                value: tls::Config {
                    server_name: "example.com".into(),
                    next_protocol: vec!["h2".into()],
                    enable_session_resumption: true,
                    ..Default::default()
                }
                .encode_to_vec(),
            }],
            socket_settings: Some(SocketConfig { mark: 42, ..Default::default() }),
            ..Default::default()
        };
        let cfg = OutboundHandlerConfigProto {
            tag: "dyn-out".into(),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.freedom.Config".into(),
                value: freedom::Config {
                    domain_strategy: DomainStrategy::AsIs as i32,
                    ..Default::default()
                }
                .encode_to_vec(),
            }),
            sender_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.SenderConfig".into(),
                value: SenderConfig {
                    via: Some(IpOrDomain { address: Some(Address::Ip(vec![192, 0, 2, 123])) }),
                    via_cidr: String::new(),
                    stream_settings: Some(stream),
                    multiplex_settings: Some(MultiplexingConfig {
                        enabled: true,
                        concurrency: 4,
                        xudp_concurrency: 8,
                        xudp_proxy_udp443: "reject".into(),
                    }),
                    target_strategy: DomainStrategy::UseIp as i32,
                }
                .encode_to_vec(),
            }),
            expire: 0,
            comment: String::new(),
        };
        let ob = built_outbound_from_proto(&cfg).expect("proto config maps");
        assert_eq!(ob.tag, "dyn-out");
        assert_eq!(ob.entry.kind, "freedom");
        assert_eq!(ob.send_through.as_deref(), Some("192.0.2.123"), "via 必须透传为 sendThrough");
        let stream = ob.stream_settings_json.as_ref().expect("streamSettings 必须保留");
        assert_eq!(stream["network"], "websocket");
        assert_eq!(stream["wsSettings"]["host"], "example.com");
        assert_eq!(stream["wsSettings"]["path"], "/ws");
        assert_eq!(stream["security"], "tls");
        assert_eq!(stream["tlsSettings"]["serverName"], "example.com");
        assert_eq!(stream["tlsSettings"]["alpn"], serde_json::json!(["h2"]));
        assert_eq!(stream["sockopt"]["mark"], 42);
        let mux = ob.mux_json.as_ref().expect("multiplexSettings 必须透传");
        assert_eq!(mux["enabled"], true);
        assert_eq!(mux["concurrency"], 4);
        assert_eq!(mux["xudpConcurrency"], 8);
        assert_eq!(mux["xudpProxyUDP443"], "reject");
        assert_eq!(ob.target_strategy.as_deref(), Some("UseIP"), "targetStrategy 必须透传");
    }

    /// Go `SenderConfig.via` + `via_cidr` 还原为 sendThrough CIDR；只给 via_cidr 拒。
    #[test]
    fn built_outbound_from_proto_send_through_and_via() {
        use prost::Message as _;
        use xray_proto::xray::{
            app::proxyman::SenderConfig,
            common::{
                net::{IpOrDomain, ip_or_domain::Address},
                serial::TypedMessage,
            },
            proxy::freedom,
        };

        let make = |via: Option<IpOrDomain>, cidr: &str| OutboundHandlerConfigProto {
            tag: "o".into(),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.freedom.Config".into(),
                value: freedom::Config::default().encode_to_vec(),
            }),
            sender_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.SenderConfig".into(),
                value: SenderConfig { via, via_cidr: cidr.to_string(), ..Default::default() }
                    .encode_to_vec(),
            }),
            expire: 0,
            comment: String::new(),
        };
        let ip = IpOrDomain { address: Some(Address::Ip(vec![10, 0, 0, 5])) };
        let ob = built_outbound_from_proto(&make(Some(ip.clone()), "24")).expect("viaCidr");
        assert_eq!(ob.send_through.as_deref(), Some("10.0.0.5/24"));
        let err = built_outbound_from_proto(&make(None, "24"))
            .expect_err("viaCidr without via must fail");
        assert!(err.to_string().contains("via"), "unexpected error: {err}");
    }

    /// G14：dns_idle_timeout_for 按 level 查 policy 档位；无 manager 显式回退
    /// SessionDefault 300s（warn 一次，不静默）。
    #[test]
    fn dns_idle_timeout_for_reads_policy_level_and_falls_back() {
        use std::collections::HashMap;

        use xray_proto::xray::app::policy::policy::Timeout as PolicyTimeout;
        let mut levels = HashMap::new();
        levels.insert(
            1u32,
            xray_proto::xray::app::policy::Policy {
                timeout: Some(PolicyTimeout {
                    handshake: None,
                    connection_idle: Some(xray_proto::xray::app::policy::Second { value: 600 }),
                    uplink_only: None,
                    downlink_only: None,
                }),
                stats: None,
                buffer: None,
            },
        );
        let pm = xray_app_policy::PolicyFeature::new(xray_proto::xray::app::policy::Config {
            level: levels,
            system: None,
        })
        .unwrap();
        // level 1 命中配置档位 → 600s
        assert_eq!(dns_idle_timeout_for(Some(&pm), 1), std::time::Duration::from_secs(600));
        // level 0 未配置 → SessionDefault（300s）
        assert_eq!(
            dns_idle_timeout_for(Some(&pm), 0),
            xray_features::policy::TimeoutPolicy::default().connection_idle
        );
        // 无 policy manager → 显式回退 SessionDefault 300s
        assert_eq!(
            dns_idle_timeout_for(None, 0),
            xray_features::policy::TimeoutPolicy::default().connection_idle
        );
    }

    fn make_outbound(kind: &str, tag: &str, data: &str) -> BuiltOutbound {
        BuiltOutbound {
            entry: BuiltEntry { kind: kind.to_string(), data: data.as_bytes().to_vec() },
            tag: tag.to_string(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        }
    }

    /// 测试 helper：解析 dns outbound 配置并按给定超时构造 Handler。
    fn parse_dns_outbound_config(
        data: &[u8],
        idle_timeout: std::time::Duration,
    ) -> std::result::Result<xray_proxy_dns::Handler, String> {
        build_dns_outbound_config(data).map(|cfg| xray_proxy_dns::Handler::init(&cfg, idle_timeout))
    }

    fn mux_outbound(tag: &str, mux_json: serde_json::Value) -> BuiltOutbound {
        BuiltOutbound { mux_json: Some(mux_json), ..make_outbound("freedom", tag, "{}") }
    }

    fn dialer_proxy_outbound(tag: &str, target: &str) -> BuiltOutbound {
        BuiltOutbound {
            stream_settings_json: Some(serde_json::json!({"sockopt": {"dialerProxy": target}})),
            ..make_outbound("freedom", tag, "{}")
        }
    }

    /// bd j7xic 最小复现（修复后形态，钩子 manager 的生存期语义）：
    ///
    /// 复现路径 = 生产形态（`Arc<SimpleOhm>` 交给 `register_outbounds` ⇒ 实例表
    /// 的 dialerProxy 槽拿到 manager）→ **先 drop 出站表**（实例关闭）→ 再经
    /// manager 查 handler。修前 `OhmRef` 是 `*const SimpleOhm` + `unsafe impl
    /// Send/Sync`，这一步是**悬垂指针解引用**（UB，往往不崩、读到已释放内存，
    /// 所以只能靠结构改掉，不能靠断言覆盖）；修后是 `Weak::upgrade() == None`
    /// ⇒ 返回 `None` 并留一条 warn（fail-visible）。
    #[test]
    fn hook_manager_after_table_drop_is_none_not_ub() {
        use xray_app_dispatcher::OutboundHandlerManager;

        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(make_outbound("freedom", "direct", "{}"));
        let table = Arc::new(SimpleOhm::new());
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &table, None, None, None, None, None)
        })
        .unwrap();
        assert!(table.get_handler("direct").is_some(), "前置：表里确有 handler");

        // 生产形态：hook 侧拿到的是 Weak 门面。
        let (manager, keepalive) = ohm_ref_for_hook(&table);
        assert!(keepalive.is_none(), "Arc 路径不得退化成快照");
        assert!(manager.get_handler("direct").is_some(), "表存活时可查");

        drop(table); // 实例销毁
        assert!(
            manager.get_handler("direct").is_none(),
            "表已销毁 ⇒ 必须 fail-visible 返回 None（修前这里解引用悬垂指针 = UAF）"
        );
        assert!(manager.get_default_handler().is_none());
    }

    /// 借用路径（无 `Arc` 所有权）也不许裸指针：退化为**安装期快照**，
    /// 快照由 hook 闭包持有 ⇒ 表本体 drop 后仍能查（handler 是 `Arc` 共享）。
    #[test]
    fn borrowed_table_uses_install_time_snapshot() {
        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(make_outbound("freedom", "direct", "{}"));
        let table = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &table, None, None, None, None, None)
        })
        .unwrap();

        let (manager, keepalive) = ohm_ref_for_hook(&table);
        assert!(keepalive.is_some(), "借用路径必须持有安装期快照");
        assert!(manager.get_handler("direct").is_some());
    }

    /// 对齐 Go proxyman/outbound/outbound.go:109-111：default = 首个注册成功的
    /// outbound，后注册者绝不覆盖（Go 无任何 tag 特判）。旧实现
    /// `i==0 || ob.tag=="direct"` 使 [proxy, direct] 配置的 default 被 direct
    /// 覆盖，无路由流量全部直连（32 节点 YouTube 实测全挂的根因）。
    #[test]
    fn register_outbounds_first_success_is_default() {
        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(make_outbound("freedom", "proxy", "{}"));
        cfg.outbounds.push(make_outbound("freedom", "direct", "{}"));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &ohm, None, None, None, None, None)
        })
        .unwrap();
        let d = ohm.get_default_handler().expect("default handler set");
        assert_eq!(d.tag(), "proxy", "首个 outbound 应保持为默认出站");
    }

    /// bd 2k2yd：Go `app/proxyman/outbound/outbound.go:113-117` —— 同 tag 两出站
    /// 启动即拒 `existing tag found: <tag>`。拒绝必须零污染：不落表、不设默认、
    /// 不覆盖表中已有 handler（fail-visible 先于任何构建/注册）。
    #[test]
    fn register_outbounds_duplicate_tag_rejects_with_existing_tag_found() {
        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(make_outbound("freedom", "proxy", "{}"));
        cfg.outbounds.push(make_outbound("freedom", "proxy", "{}"));
        let ohm = SimpleOhm::new();
        let err = with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &ohm, None, None, None, None, None)
        })
        .expect_err("同 tag 两出站必须整配置拒启");
        assert!(
            err.to_string().contains("existing tag found: proxy"),
            "错误必须点名 existing tag found: {err}"
        );
        assert!(ohm.list_tags().is_empty(), "拒启不得留下部分注册：{:?}", ohm.list_tags());
        assert!(ohm.get_default_handler().is_none(), "拒启不得设置默认出站");

        // 已有表项：配置条目撞已有 tag ⇒ Err，原 handler 不被覆盖、默认不设置。
        let existing = build_single_outbound(&make_outbound("freedom", "orig", "{}")).unwrap();
        let table = SimpleOhm::new();
        table.add_if_absent("proxy", Arc::clone(&existing)).expect("seed handler");
        let mut single = BuiltConfig::default();
        single.outbounds.push(make_outbound("freedom", "proxy", "{}"));
        let err = with_dialer_proxy_hook_lock(|| {
            register_outbounds(&single, &table, None, None, None, None, None)
        })
        .expect_err("撞已注册 tag 必须拒启");
        assert!(err.to_string().contains("existing tag found: proxy"), "{err}");
        let after = table.get_handler("proxy").expect("seed handler kept");
        assert!(Arc::ptr_eq(&existing, &after), "已注册 handler 不得被覆盖");
        // add_if_absent 成功登记即填空 default（GH #379/#385）；拒启不得覆盖它。
        let default = table.get_default_handler().expect("seed handler 为默认出站");
        assert!(Arc::ptr_eq(&existing, &default), "拒启不得覆盖已有默认出站");
    }

    #[test]
    fn outbound_udp443_policy_from_mux_json() {
        use serde_json::json;
        use xray_app_dispatcher::default::Udp443Policy;

        // mux enabled 无字段 → 空串规范化为 Reject（Go MuxConfig.Build）
        assert_eq!(
            outbound_udp443_policy(&mux_outbound("m1", json!({"enabled": true}))),
            Some(Udp443Policy::Reject)
        );
        // 显式 skip / allow
        assert_eq!(
            outbound_udp443_policy(&mux_outbound(
                "m2",
                json!({"enabled": true, "xudpProxyUDP443": "skip"})
            )),
            Some(Udp443Policy::Skip)
        );
        assert_eq!(
            outbound_udp443_policy(&mux_outbound(
                "m3",
                json!({"enabled": true, "xudpProxyUDP443": "allow"})
            )),
            Some(Udp443Policy::Allow)
        );
        // mux disabled → 无策略（Go NewHandler enabled 门控）
        assert_eq!(
            outbound_udp443_policy(&mux_outbound(
                "m4",
                json!({"enabled": false, "xudpProxyUDP443": "reject"})
            )),
            None
        );
        // 无 mux 配置
        assert_eq!(outbound_udp443_policy(&make_outbound("freedom", "m5", "{}")), None);
        // 非法值 → 无策略（降级告警）
        assert_eq!(
            outbound_udp443_policy(&mux_outbound(
                "m6",
                json!({"enabled": true, "xudpProxyUDP443": "bogus"})
            )),
            None
        );
    }

    #[test]
    fn parse_loopback_config_without_sniffing_defaults_disabled() {
        let (tag, sniffing) = parse_loopback_config(br#"{"inboundTag":"socks-in"}"#).unwrap();
        assert_eq!(tag, "socks-in");
        assert!(!sniffing.enabled, "无 sniffing → default 请求（不嗅探，等价 Go 零值）");
    }

    #[test]
    fn parse_loopback_config_with_sniffing_builds_request() {
        let raw = br#"{"inboundTag":"socks-in","sniffing":{"enabled":true,"destOverride":["http","tls"],"routeOnly":true}}"#;
        let (tag, sniffing) = parse_loopback_config(raw).unwrap();
        assert_eq!(tag, "socks-in");
        assert!(sniffing.enabled);
        assert_eq!(sniffing.override_destination_for_protocol, ["http", "tls"]);
        assert!(sniffing.route_only);
    }

    #[test]
    fn register_freedom_sets_default_and_tagged() {
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("freedom", "direct", "{}"));

        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();

        assert!(ohm.get_default_handler().is_some(), "freedom should be default");
        assert!(ohm.get_handler("direct").is_some(), "freedom should be tagged");
    }

    #[test]
    fn register_multiple_outbounds_first_is_default() {
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("freedom", "proxy", "{}"));
        built.outbounds.push(make_outbound("freedom", "direct", "{}"));

        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();

        // 第一个设为 default，"direct" 也设为 default（覆盖）
        assert!(ohm.get_default_handler().is_some());
        assert!(ohm.get_handler("proxy").is_some());
        assert!(ohm.get_handler("direct").is_some());
    }

    /// GH #533：`dialerProxy` 自指必须在装配期拒启（否则拨号层层转发直到资源耗尽）。
    #[test]
    fn dialer_proxy_self_edge_is_rejected() {
        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(dialer_proxy_outbound("a", "a"));
        let err = with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &SimpleOhm::new(), None, None, None, None, None)
        })
        .expect_err("self-referential dialerProxy must be rejected at assembly");
        let msg = err.to_string();
        assert!(msg.contains("cycle"), "error must name the cycle: {msg}");
        assert!(msg.contains("a -> a"), "error must show the full path: {msg}");
    }

    /// GH #533：A→B→A 与更长环都必须拒启并报出完整环路径。
    #[test]
    fn dialer_proxy_cycles_are_rejected_with_full_path() {
        let two: (Vec<BuiltOutbound>, &[&str]) = (
            vec![dialer_proxy_outbound("a", "b"), dialer_proxy_outbound("b", "a")],
            &["a -> b -> a", "b -> a -> b"],
        );
        let long: (Vec<BuiltOutbound>, &[&str]) = (
            vec![
                dialer_proxy_outbound("a", "b"),
                dialer_proxy_outbound("b", "c"),
                dialer_proxy_outbound("c", "a"),
            ],
            &["a -> b -> c -> a", "b -> c -> a -> b", "c -> a -> b -> c"],
        );
        for (chain, rotations) in [two, long] {
            let mut cfg = BuiltConfig::default();
            cfg.outbounds.extend(chain);
            let err = with_dialer_proxy_hook_lock(|| {
                register_outbounds(&cfg, &SimpleOhm::new(), None, None, None, None, None)
            })
            .expect_err("cyclic dialerProxy must be rejected at assembly");
            let msg = err.to_string();
            assert!(msg.contains("cycle"), "error must name the cycle: {msg}");
            // 链遍历起点取决于 HashMap 顺序 ⇒ 环可旋转；整条环必须逐字出现。
            assert!(
                rotations.iter().any(|p| msg.ends_with(p)),
                "must report the full cycle path {rotations:?}: {msg}"
            );
        }
    }

    /// GH #533：无环 A→B→C 正常装配；悬空 tag 在安装钩子前拒启并点名。
    #[test]
    fn dialer_proxy_acyclic_chain_assembles_and_dangling_tag_is_rejected() {
        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(dialer_proxy_outbound("a", "b"));
        cfg.outbounds.push(dialer_proxy_outbound("b", "c"));
        cfg.outbounds.push(make_outbound("freedom", "c", "{}"));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &ohm, None, None, None, None, None)
        })
        .expect("acyclic dialerProxy chain must assemble");
        for tag in ["a", "b", "c"] {
            assert!(ohm.get_handler(tag).is_some(), "`{tag}` must be registered");
        }

        let mut dangling = BuiltConfig::default();
        dangling.outbounds.push(dialer_proxy_outbound("a", "ghost"));
        let err = with_dialer_proxy_hook_lock(|| {
            register_outbounds(&dangling, &SimpleOhm::new(), None, None, None, None, None)
        })
        .expect_err("dangling dialerProxy tag must be rejected before hook install");
        assert!(err.to_string().contains("ghost"), "error must name the tag: {err}");
    }

    /// GH #533 运行期纵深防御：同一拨号链上重复 tag 立即显式失败。
    #[tokio::test]
    async fn dialer_proxy_runtime_guard_rejects_repeated_tag() {
        use xray_transport::{
            sockopt::SocketOptions,
            system_dialer::{DIALER_PROXY, DIALER_PROXY_CHAIN, dial_system},
        };

        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(dialer_proxy_outbound("a", "b"));
        cfg.outbounds.push(make_outbound("freedom", "b", "{}"));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &ohm, None, None, None, None, None)
        })
        .unwrap();
        let hook = ohm.dialer_proxy_hook().expect("hook installed");
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1));
        let sockopt = SocketOptions { dialer_proxy: "b".into(), ..SocketOptions::default() };
        let err = match DIALER_PROXY_CHAIN
            .scope(
                vec!["a".to_string(), "b".to_string()],
                DIALER_PROXY.scope(Some(hook), dial_system(&dest, &sockopt)),
            )
            .await
        {
            Ok(_) => panic!("repeated tag on one chain must fail with an explicit cycle error"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("cycle"), "{err}");
    }

    /// GH #533：不同拨号链的 visited 集合互不共享（任务局部作用域）。
    #[tokio::test]
    async fn dialer_proxy_runtime_guard_scopes_are_independent() {
        use xray_transport::{
            sockopt::SocketOptions,
            system_dialer::{DIALER_PROXY, DIALER_PROXY_CHAIN, dial_system},
        };

        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(make_outbound("freedom", "leaf", "{}"));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &ohm, None, None, None, None, None)
        })
        .unwrap();
        let hook = ohm.dialer_proxy_hook().expect("hook installed");
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1));
        let sockopt = SocketOptions { dialer_proxy: "leaf".into(), ..SocketOptions::default() };
        // 另一条链已在别处走过 "other"——本链没走过 "leaf"，不得误判成环。
        let conn = DIALER_PROXY_CHAIN
            .scope(
                vec!["other".to_string()],
                DIALER_PROXY.scope(Some(hook), dial_system(&dest, &sockopt)),
            )
            .await
            .expect("unrelated chain state must not trip the guard");
        drop(conn);
    }

    /// 动态注册的出站可绕过装配期图校验：运行期自环必须被显式掐断，
    /// 且失败的任务关闭 duplex 服务端（调用方读到 EOF，不悬着）。
    #[tokio::test]
    async fn dialer_proxy_dynamic_self_cycle_is_cut_and_closes_link() {
        use std::{sync::atomic::AtomicUsize, time::Duration};

        use tokio::io::AsyncReadExt;
        use xray_transport::{
            sockopt::SocketOptions,
            system_dialer::{DIALER_PROXY, dial_system},
        };

        /// 绕过静态图的动态 handler：dispatch 时再用同一个 tag 拨号（自环）。
        #[derive(Debug)]
        struct SelfDialsProxy {
            outcome: Arc<AtomicUsize>,
        }

        impl DispatchHandler for SelfDialsProxy {
            fn tag(&self) -> &str {
                "leaf"
            }

            fn dispatch(&self, dest: &Destination, _link: Link) -> PinFuture<()> {
                let dest = dest.clone();
                let outcome = Arc::clone(&self.outcome);
                Box::pin(async move {
                    let sockopt =
                        SocketOptions { dialer_proxy: "leaf".into(), ..SocketOptions::default() };
                    let code = match dial_system(&dest, &sockopt).await {
                        Err(e) if e.to_string().contains("cycle") => 1,
                        Err(_) => 2,
                        Ok(_) => 3,
                    };
                    outcome.store(code, std::sync::atomic::Ordering::SeqCst);
                })
            }
        }

        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(dialer_proxy_outbound("dyn", "leaf"));
        cfg.outbounds.push(make_outbound("freedom", "leaf", "{}"));
        // 生产形态（Arc 出站表）：钩子持 Weak ⇒ 运行期动态注册对它可见。
        // 借用 &SimpleOhm 会退化为安装期快照，动态替换不可见。
        let ohm = Arc::new(SimpleOhm::new());
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &ohm, None, None, None, None, None)
        })
        .unwrap();
        // 装配期无环；动态注册把 leaf 换成自环 handler。
        let outcome = Arc::new(AtomicUsize::new(0));
        ohm.add("leaf", Arc::new(SelfDialsProxy { outcome: Arc::clone(&outcome) }));

        let hook = ohm.dialer_proxy_hook().expect("hook installed");
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1));
        let sockopt = SocketOptions { dialer_proxy: "leaf".into(), ..SocketOptions::default() };
        let mut conn = DIALER_PROXY
            .scope(Some(hook), dial_system(&dest, &sockopt))
            .await
            .expect("first hop returns the client half of the duplex");

        let waited = tokio::time::timeout(Duration::from_secs(2), async {
            while outcome.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            waited.is_ok(),
            "dispatch task must finish; outcome={}",
            outcome.load(std::sync::atomic::Ordering::SeqCst)
        );
        assert_eq!(
            outcome.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "nested dial must report an explicit cycle error"
        );

        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("read must not hang")
            .expect("read");
        assert_eq!(n, 0, "failed dispatch must close the server half (EOF)");
    }

    /// GH #533：无环多跳链（a→b→leaf）必须逐跳转发并在终点 handler 恰好命中一次
    /// ——嵌套 dispatch 任务必须继承实例钩子（task-local 不跨 spawn）。
    #[tokio::test]
    async fn dialer_proxy_acyclic_chain_reaches_terminal_handler_once() {
        use std::time::Duration;

        use xray_transport::{
            sockopt::SocketOptions,
            system_dialer::{DIALER_PROXY, dial_system},
        };

        #[derive(Debug)]
        struct CountingLeaf {
            calls: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl DispatchHandler for CountingLeaf {
            fn tag(&self) -> &str {
                "leaf"
            }

            fn dispatch(&self, _dest: &Destination, _link: Link) -> PinFuture<()> {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async {})
            }
        }

        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(dialer_proxy_outbound("a", "b"));
        cfg.outbounds.push(dialer_proxy_outbound("b", "leaf"));
        cfg.outbounds.push(make_outbound("freedom", "leaf", "{}"));
        let ohm = Arc::new(SimpleOhm::new());
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &ohm, None, None, None, None, None)
        })
        .unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        ohm.add("leaf", Arc::new(CountingLeaf { calls: Arc::clone(&calls) }));

        let hook = ohm.dialer_proxy_hook().expect("hook installed");
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1));
        let sockopt = SocketOptions { dialer_proxy: "a".into(), ..SocketOptions::default() };
        let _conn = DIALER_PROXY
            .scope(Some(hook), dial_system(&dest, &sockopt))
            .await
            .expect("first hop returns the client half of the duplex");

        tokio::time::timeout(Duration::from_secs(2), async {
            while calls.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("acyclic chain must reach the terminal handler");
        // 留一个窗口让任何重复转发也计上数（终态必须是恰好一次）。
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "terminal handler must be reached exactly once"
        );
    }

    /// GH #198/#555：两实例各持自己的出站表与 dialerProxy 钩子——同一目标各走
    /// 自己的 manager；释放 A 的表后 A 的钩子显式失败（不直连绕行），B 仍命中
    /// 自己的表。
    #[tokio::test]
    async fn two_outbound_tables_resolve_dialer_proxy_through_own_manager() {
        use std::time::Duration;

        use xray_transport::{
            sockopt::SocketOptions,
            system_dialer::{DIALER_PROXY, dial_system},
        };

        #[derive(Debug)]
        struct CountingLeaf {
            calls: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl DispatchHandler for CountingLeaf {
            fn tag(&self) -> &str {
                "leaf"
            }

            fn dispatch(&self, _dest: &Destination, _link: Link) -> PinFuture<()> {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async {})
            }
        }

        let mut cfg = BuiltConfig::default();
        cfg.outbounds.push(make_outbound("freedom", "leaf", "{}"));
        let a = Arc::new(SimpleOhm::new());
        let b = Arc::new(SimpleOhm::new());
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&cfg, &a, None, None, None, None, None)?;
            register_outbounds(&cfg, &b, None, None, None, None, None)
        })
        .unwrap();
        let calls_a = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_b = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        a.add("leaf", Arc::new(CountingLeaf { calls: Arc::clone(&calls_a) }));
        b.add("leaf", Arc::new(CountingLeaf { calls: Arc::clone(&calls_b) }));
        let hook_a = a.dialer_proxy_hook().expect("A hook");
        let hook_b = b.dialer_proxy_hook().expect("B hook");

        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(1));
        let sockopt = SocketOptions { dialer_proxy: "leaf".into(), ..SocketOptions::default() };
        let wait_for = |n: usize, counter: Arc<std::sync::atomic::AtomicUsize>| async move {
            tokio::time::timeout(Duration::from_secs(2), async {
                while counter.load(std::sync::atomic::Ordering::SeqCst) < n {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("leaf handler must be reached");
        };

        let (ra, rb) = tokio::join!(
            DIALER_PROXY.scope(Some(hook_a.clone()), dial_system(&dest, &sockopt)),
            DIALER_PROXY.scope(Some(hook_b.clone()), dial_system(&dest, &sockopt)),
        );
        assert!(ra.is_ok(), "A dialerProxy hop must resolve through A table: {:?}", ra.err());
        assert!(rb.is_ok(), "B dialerProxy hop must resolve through B table: {:?}", rb.err());
        wait_for(1, Arc::clone(&calls_a)).await;
        wait_for(1, Arc::clone(&calls_b)).await;
        assert_eq!(calls_a.load(std::sync::atomic::Ordering::SeqCst), 1, "A 命中 A 的表");
        assert_eq!(calls_b.load(std::sync::atomic::Ordering::SeqCst), 1, "B 命中 B 的表");

        // 关闭/释放 A 的出站表：A 的钩子必须显式失败（绝不直连），B 仍可用。
        drop(a);
        let err = match DIALER_PROXY.scope(Some(hook_a), dial_system(&dest, &sockopt)).await {
            Ok(_) => panic!("closed instance hook must fail visibly, never fall back to direct"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("no outbound handler"), "unexpected error: {err}");
        assert_eq!(
            calls_a.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "释放 A 后不得再命中 A 的表"
        );

        let conn_b = DIALER_PROXY
            .scope(Some(hook_b), dial_system(&dest, &sockopt))
            .await
            .expect("B table must stay usable after A is released");
        drop(conn_b);
        wait_for(2, Arc::clone(&calls_b)).await;
        assert_eq!(calls_b.load(std::sync::atomic::Ordering::SeqCst), 2, "B 仍命中 B 的表");
    }

    /// bd 7zc：sendThrough → 拨号源 IP bind（Go xray.go:287 → handler.go:303 →
    /// dialer.go:228 → system_dialer.go:33 bind 链）。
    ///
    /// 绑 127.0.0.2（loopback /8 内非默认源，有区分度：未生效时 OS 默认源是
    /// 127.0.0.1），echo server accept 记录 peer 断言源 IP。
    #[tokio::test]
    async fn freedom_send_through_binds_source_ip() {
        use std::net::IpAddr;

        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        use xray_app_dispatcher::default::{DefaultDispatcher, SniffingRequest};
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_common::net::{
            address::Address, destination::Destination, network::Network, port::Port,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = listener.local_addr().unwrap().port();
        let peer_ip = std::sync::Arc::new(parking_lot::Mutex::new(None::<IpAddr>));
        let peer_recorder = std::sync::Arc::clone(&peer_ip);
        let accept_task = tokio::spawn(async move {
            let (mut sock, peer) = listener.accept().await.unwrap();
            *peer_recorder.lock() = Some(peer.ip());
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        // 2. freedom outbound + sendThrough
        // macOS/FreeBSD 默认只配 127.0.0.1（无 127/8 全段），源 IP 退化为
        // 127.0.0.1；Linux/Windows 用 127.0.0.2 证伪"未生效源=默认源"。
        let send_through_ip = if cfg!(any(target_os = "macos", target_os = "freebsd")) {
            "127.0.0.1"
        } else {
            "127.0.0.2"
        };
        let ob = BuiltOutbound {
            send_through: Some(send_through_ip.to_string()),
            ..make_outbound("freedom", "via-test", "{}")
        };
        let (handler, _, _) = try_build_handler(
            &ob,
            None,
            &mut Vec::new(),
            None,
            &std::collections::HashMap::new(),
            None,
            None,
        )
        .expect("build freedom handler");

        // 3. dispatcher → dispatch → echo
        let ohm = SimpleOhm::new();
        ohm.set_default(handler);
        let mut d = DefaultDispatcher::new();
        d.ohm = Some(std::sync::Arc::new(ohm));

        let dest = Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(echo_port),
            Network::TCP,
        );
        let inbound = d
            .dispatch(&dest, &SniffingRequest::default(), None, None)
            .expect("dispatch returns inbound Link");

        let mut w = inbound.writer;
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"ping");
        w.write_multi_buffer(mb).await.unwrap();

        accept_task.await.unwrap();
        assert_eq!(
            *peer_ip.lock(),
            Some(send_through_ip.parse().unwrap()),
            "连接源 IP 应为 sendThrough 指定的源"
        );
    }

    /// bd 7zc：parse_send_through 对齐 Go xray.go:287-301 解析与校验。
    #[test]
    fn parse_send_through_forms() {
        use xray_transport::system_dialer::SendThroughSpec;

        assert_eq!(parse_send_through(&None).unwrap(), None);
        assert_eq!(
            parse_send_through(&Some("192.168.1.5".into())).unwrap(),
            Some(SendThroughSpec::Fixed("192.168.1.5".parse().unwrap()))
        );
        assert_eq!(
            parse_send_through(&Some("fd00::1".into())).unwrap(),
            Some(SendThroughSpec::Fixed("fd00::1".parse().unwrap()))
        );
        assert_eq!(
            parse_send_through(&Some("10.0.0.0/24".into())).unwrap(),
            Some(SendThroughSpec::Cidr { base: "10.0.0.0".parse().unwrap(), prefix: 24 })
        );
        assert_eq!(
            parse_send_through(&Some("origin".into())).unwrap(),
            Some(SendThroughSpec::Origin)
        );
        assert_eq!(
            parse_send_through(&Some("srcip".into())).unwrap(),
            Some(SendThroughSpec::SrcIp)
        );
        // 非 origin/srcip 域名：构建失败（Go "unable to send through"）
        assert!(parse_send_through(&Some("example.com".into())).is_err());
        // 非法 IP
        assert!(parse_send_through(&Some("999.1.1.1".into())).is_err());
        // CIDR 前缀非法
        assert!(parse_send_through(&Some("10.0.0.0/xx".into())).is_err());
        assert!(parse_send_through(&Some("10.0.0.0/33".into())).is_err());
    }
    #[test]
    fn register_vless_parses_flat() {
        let settings = r#"{
            "address": "example.com",
            "port": 443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "encryption": "none"
        }"#;
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("vless", "vless-out", settings));

        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();

        assert!(ohm.get_handler("vless-out").is_some(), "vless should be registered");
    }

    /// Go 5780f0df + 4bcc8d55：嵌套 `vnext` 形态移除 → 键在场即明确硬错。
    #[test]
    fn register_vless_rejects_nested_vnext() {
        let settings = r#"{
            "vnext": [{
                "address": "example.com",
                "port": 443,
                "users": [{ "id": "b831381d-6324-4d53-ad4f-8cda48b30811" }]
            }]
        }"#;
        let err = parse_vless_config(settings.as_bytes()).unwrap_err();
        assert!(err.contains(r#"VLESS outbound "settings.vnext""#), "got: {err}");
        assert!(err.contains("has been removed and migrated to"), "got: {err}");
    }

    #[test]
    fn register_trojan_parses_flat() {
        let settings = r#"{
            "address": "example.com",
            "port": 443,
            "password": "mypassword"
        }"#;
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("trojan", "trojan-out", settings));

        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();

        assert!(ohm.get_handler("trojan-out").is_some(), "trojan should be registered");
    }

    #[test]
    fn register_dokodemo_parses_config() {
        let settings = r#"{ "address": "192.168.1.1", "port": 8080 }"#;
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("dokodemo", "dokodemo-out", settings));

        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();

        assert!(ohm.get_handler("dokodemo-out").is_some(), "dokodemo should be registered");
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    #[test]
    fn register_tun_outbound() {
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("tun", "tun-out", "{}"));

        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();

        assert!(ohm.get_handler("tun-out").is_some(), "tun should be registered");
    }

    /// bd b8i 对称面 + bd o91s4：不支持平台（Windows/macOS 等）tun outbound 构建
    /// → `BuildError::Unsupported` → 整配置**拒启**（不再 warn+跳过；跳过会让默认
    /// 出站前移，用户以为在走隧道实际直连）。
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
    #[test]
    fn tun_outbound_rejected_on_unsupported_platform() {
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("tun", "tun-out", "{}"));

        let ohm = SimpleOhm::new();
        let err = with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .expect_err("tun on unsupported platform must reject the config");
        let msg = err.to_string();
        assert!(msg.contains("only supported on"), "error must state the platform gate: {msg}");
    }

    /// bd o91s4：配置解析失败必须拒启（Go 解码期硬错），不得 warn+skip——
    /// E1 实证：vless id 非法 → 旧行为 WARN skip → 兜底出站成为默认 → 明文直连。
    #[test]
    fn register_vless_invalid_uuid_rejected() {
        let settings = r#"{
            "address": "example.com",
            "port": 443,
            "id": "this-id-is-longer-than-thirty-bytes!!"
        }"#;
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("vless", "bad-vless", settings));

        let ohm = SimpleOhm::new();
        let err = with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .expect_err("invalid vless uuid must reject the config");
        let msg = err.to_string();
        assert!(msg.contains("bad-vless"), "error must name the tag: {msg}");
        assert!(msg.contains("vless"), "error must name the protocol: {msg}");
    }

    #[test]
    fn register_empty_outbounds_noop() {
        let built = BuiltConfig::default();
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();
        assert!(ohm.get_default_handler().is_none());
    }

    #[test]
    fn parse_vless_config_extracts_fields() {
        let data = r#"{
            "address": "server.example.com",
            "port": 8443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "encryption": "none"
        }"#;
        let config = parse_vless_config(data.as_bytes()).unwrap();
        assert_eq!(config.server_port.value(), 8443);
        match &config.server_address {
            Address::Domain(d) => assert_eq!(d, "server.example.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
    }

    /// 回归（bd s3xx + 5d3b40fc）：encryption 按 Go `parseVLESSEncryption` 校验——
    /// 缺字段/null/空串要求显式 "none"；未知 mode/rtt、畸形/缺失 key 段启动硬错；
    /// `"none"` 明文通过；合法 mlkem 串挂载 enc_params。
    #[test]
    fn parse_vless_config_encryption_mismatch_hard_error() {
        let mk = |enc: &str| {
            format!(
                r#"{{
                    "address": "s.example.com",
                    "port": 443,
                    "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                    "encryption": "{enc}"
                }}"#
            )
        };

        // 拼错 mode（nativ ≠ native）→ 拒启，Go 同文 mode 错误。
        let err =
            parse_vless_config(mk("mlkem768x25519plus.nativ.0rtt.AAAA").as_bytes()).unwrap_err();
        assert_eq!(err, r#"VLESS users: unsupported "encryption" mode: nativ"#);

        // 非法 rtt / 畸形 key 段 / 缺失 key 段同样拒启（Go 同文）。
        assert_eq!(
            parse_vless_config(mk("mlkem768x25519plus.native.5rtt.AAAA").as_bytes()).unwrap_err(),
            r#"VLESS users: unsupported "encryption" rtt: 5rtt"#
        );
        assert_eq!(
            parse_vless_config(mk("mlkem768x25519plus.native.0rtt.!!!not-base64!").as_bytes())
                .unwrap_err(),
            r#"VLESS users: missing "encryption" key segment"#
        );
        assert_eq!(
            parse_vless_config(mk("mlkem768x25519plus.native.0rtt.abc").as_bytes()).unwrap_err(),
            r#"VLESS users: missing "encryption" key segment"#
        );

        // 空串 / 缺字段 / null → Go 语义要求显式 "none"。
        assert_eq!(
            parse_vless_config(mk("").as_bytes()).unwrap_err(),
            r#"VLESS users: please add/set "encryption":"none""#
        );
        for bare in [
            r#"{"address":"s.example.com","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}"#,
            r#"{"address":"s.example.com","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":null}"#,
        ] {
            assert_eq!(
                parse_vless_config(bare.as_bytes()).unwrap_err(),
                r#"VLESS users: please add/set "encryption":"none""#
            );
        }
        // 缺 address（Go 5d3b40fc 后 AnyIP；本仓维持 fail-visible）
        let err = parse_vless_config(
            br#"{"port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}"#,
        )
        .unwrap_err();
        assert_eq!(err, r#"VLESS: "address" is not set"#);

        // none → 明文通过。
        assert!(parse_vless_config(mk("none").as_bytes()).is_ok());

        // 合法 mlkem 串（32B base64url X25519 ek）→ Ok 且 params 已挂载。
        let ok = mk("mlkem768x25519plus.native.0rtt.GS1D3kYFox-0dmcTK1u-2LaiSB-iM_Kve8N4bT--DhE");
        let config = parse_vless_config(ok.as_bytes()).expect("合法 mlkem 串必须通过");
        assert!(config.enc_params.is_some(), "合法串应挂载 enc_params");
    }

    /// 8i4c：testseed/testpre 解析。标准 vnext 形式 user 级优先；扁平形式读
    /// settings 顶层（Go vless.go:296-321 两分支等价覆盖）。
    #[test]
    fn parse_vless_config_testseed_testpre() {
        // 扁平形式：顶层 testseed/testpre。
        let flat = r#"{
            "address": "flat.example.com",
            "port": 443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "encryption": "none",
            "testseed": [900,500,900,256],
            "testpre": 2
        }"#;
        let config = parse_vless_config(flat.as_bytes()).unwrap();
        assert_eq!(config.testseed, vec![900, 500, 900, 256]);
        assert_eq!(config.testpre, 2);

        // 缺省：空 seed + testpre=0（运行时兜底默认，对齐 Go len<4 分支）。
        let bare = r#"{
            "address": "b.example.com", "port": 443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"
        }"#;
        let config = parse_vless_config(bare.as_bytes()).unwrap();
        assert!(config.testseed.is_empty());
        assert_eq!(config.testpre, 0);
    }

    /// 反向代理 Bridge 装配（Go infra/conf/vless.go:302-308 → outbound.go:104-125）：
    /// **仅 simplified（扁平）形式**允许 `reverse.tag`（注入出站注册表，domain 缺省
    /// `v1.rvs.cool`）；**vnext 形式 + user reverse ⇒ 配置期硬错**（bd k873k 对齐
    /// Go `infra/conf/vless.go:318-320`「please use simplified outbound's config
    /// style to use "reverse"」—— 此前正负两用例在同一 commit 里自相矛盾，已改判）。
    #[test]
    fn parse_vless_config_reverse_tag_wires_registry() {
        // 嵌套 vnext 形态整体已移除（Go 5780f0df + 4bcc8d55）→ 拒启。
        let vnext = r#"{
            "vnext": [{
                "address": "s.example.com",
                "port": 443,
                "users": [{ "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                            "reverse": { "tag": "portal-tag" } }]
            }]
        }"#;
        let err = parse_vless_config(vnext.as_bytes())
            .expect_err("嵌套 vnext 必须拒启（Go 5780f0df + 4bcc8d55）");
        assert!(err.contains("has been removed"), "got: {err}");

        // 扁平形式（Go simplified settings）：reverse 同样注入出站注册表。
        let flat = r#"{
            "address": "flat.example.com",
            "port": 443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "encryption": "none",
            "reverse": { "tag": "portal-flat" }
        }"#;
        let config = parse_vless_config(flat.as_bytes()).unwrap();
        let registry = config.reverse.as_ref().expect("reverse tag must wire a portal registry");
        assert_eq!(registry.len(), 1);
        assert!(registry.contains("portal-flat"));
        assert!(registry.contains_domain(xray_proxy_vless::RVS_DOMAIN));

        // 未配置 reverse（或空 tag）→ 普通出站：反向域名拨号由 dispatcher 报错。
        let bare = r#"{
            "address": "b.example.com", "port": 443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"
        }"#;
        assert!(parse_vless_config(bare.as_bytes()).unwrap().reverse.is_none());
        let empty_tag = r#"{
            "address": "b.example.com",
            "port": 443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "encryption": "none",
            "reverse": { "tag": "" }
        }"#;
        assert!(parse_vless_config(empty_tag.as_bytes()).unwrap().reverse.is_none());
    }

    /// Go 5d3b40fc 后缺 address 走 AnyIP 兜底；本仓六族维持 fail-visible 硬错，
    /// 文案对齐 Go 显式错误（缺字段 / null 同判）。
    #[test]
    fn outbound_client_missing_address_messages_match_go() {
        assert_eq!(
            parse_trojan_config(br#"{"port":443,"password":"p"}"#).unwrap_err(),
            "Trojan server address is not set."
        );
        assert_eq!(
            parse_trojan_config(br#"{"address":null,"port":443,"password":"p"}"#).unwrap_err(),
            "Trojan server address is not set."
        );
        assert_eq!(
            parse_socks_outbound_config(br#"{"port":1080}"#).unwrap_err(),
            r#"SOCKS: "address" is not set"#
        );
        assert_eq!(
            parse_socks_outbound_config(br#"{"address":null,"port":1080}"#).unwrap_err(),
            r#"SOCKS: "address" is not set"#
        );
    }

    #[test]
    fn parse_trojan_config_extracts_fields() {
        let data = r#"{
            "address": "trojan.example.com",
            "port": 443,
            "password": "secret"
        }"#;
        let config = parse_trojan_config(data.as_bytes()).unwrap();
        assert_eq!(config.server_port.value(), 443);
        assert_eq!(config.account.password, "secret");
        match &config.server_address {
            Address::Domain(d) => assert_eq!(d, "trojan.example.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
    }

    // ===== 扁平 outbound 形式（Go infra/conf 顶层 address → vnext/servers[0]） =====

    /// Go vless.go:263-271：顶层 address/id/flow → vnext[0]。
    #[test]
    fn parse_vless_config_flat_form() {
        let data = r#"{
            "address": "flat.example.com",
            "port": 8443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "encryption": "none",
            "flow": "xtls-rprx-vision"
        }"#;
        let config = parse_vless_config(data.as_bytes()).unwrap();
        assert_eq!(config.server_port.value(), 8443);
        assert_eq!(config.user_uuid.to_string(), "b831381d-6324-4d53-ad4f-8cda48b30811");
        assert_eq!(config.flow, "xtls-rprx-vision");
        match &config.server_address {
            Address::Domain(d) => assert_eq!(d, "flat.example.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
    }

    /// Go trojan.go:45-56：顶层 address/password → servers[0]。
    #[test]
    fn parse_trojan_config_flat_form() {
        let data = r#"{ "address": "trojan.example.com", "port": 443, "password": "flat-pw" }"#;
        let config = parse_trojan_config(data.as_bytes()).unwrap();
        assert_eq!(config.server_port.value(), 443);
        assert_eq!(config.account.password, "flat-pw");
        match &config.server_address {
            Address::Domain(d) => assert_eq!(d, "trojan.example.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
    }

    /// Go 4bcc8d55：`servers` 键在场即硬错（即使同时写了 flat 字段，不再覆盖）。
    #[test]
    fn nested_servers_rejected_even_with_flat_fields() {
        let trojan = r#"{
            "address": "flat.example.com",
            "port": 443,
            "password": "flat-pw",
            "servers": [{ "address": "array.example.com", "port": 9999, "password": "array-pw" }]
        }"#;
        let err = parse_trojan_config(trojan.as_bytes()).unwrap_err();
        assert!(
            err.contains(r#"Trojan outbound "settings.servers""#)
                && err.contains("has been removed"),
            "got: {err}"
        );
    }

    // ===== wireguard 六键解析透传 =====

    #[test]
    fn parse_wireguard_config_six_keys_passthrough() {
        let secret = "aa".repeat(32);
        let pub_key = "bb".repeat(32);
        let psk = "cc".repeat(32);
        let data = format!(
            r#"{{
                "secretKey": "{secret}",
                "peers": [{{
                    "publicKey": "{pub_key}",
                    "endpoint": "1.2.3.4:51820",
                    "preSharedKey": "{psk}",
                    "keepAlive": 25,
                    "allowedIPs": ["0.0.0.0/0", "::/0"]
                }}],
                "mtu": 1400,
                "reserved": [2, 5, 1],
                "domainStrategy": "ForceIPv4"
            }}"#
        );
        let config = parse_wireguard_config(data.as_bytes()).unwrap();
        assert_eq!(config.secret_key, secret);
        assert_eq!(config.effective_mtu(), 1400);
        assert_eq!(config.reserved, vec![2, 5, 1]);
        // domainStrategy 已删除（efc9e6da）：解析成功（警告回落），字段不存在。
        let peer = &config.peers[0];
        assert_eq!(peer.public_key, pub_key);
        assert_eq!(peer.pre_shared_key, psk);
        assert_eq!(peer.keep_alive, "25");
        assert_eq!(peer.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
        // 既有消费链：解析出的六键能直接构造 Tunnel（PSK/keepalive 进 boringtun）
        xray_proxy_wireguard::Tunnel::from_config(&config, peer)
            .expect("parsed keys must feed the existing tunnel chain");
    }

    #[test]
    fn parse_wireguard_config_snake_aliases_and_base64_key() {
        // snake_case 别名双读 + base64 密钥归一化（Go ParseWireGuardKey → hex）
        use base64::Engine as _;
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode([0xddu8; 32]);
        let data = format!(
            r#"{{
                "secretKey": "{}",
                "peers": [{{
                    "publicKey": "{}",
                    "endpoint": "1.2.3.4:51820",
                    "pre_shared_key": "{psk_b64}",
                    "keep_alive": 15,
                    "allowed_ips": ["10.0.0.0/8"]
                }}]
            }}"#,
            "aa".repeat(32),
            "bb".repeat(32),
        );
        let config = parse_wireguard_config(data.as_bytes()).unwrap();
        let peer = &config.peers[0];
        assert_eq!(peer.pre_shared_key, "dd".repeat(32), "base64 PSK normalized to hex");
        assert_eq!(peer.keep_alive, "15");
        assert_eq!(peer.allowed_ips, vec!["10.0.0.0/8"]);
    }

    #[test]
    fn parse_wireguard_config_no_kernel_tun_parsed() {
        // bd p9gyj：Go wireguard.go:126 `config.NoKernelTun = c.NoKernelTun`；本仓恒 userspace
        // ⇒ 值只作记录 + 缺省/显式 false 走 WARN（不静默照跑）。
        let mk = |extra: &str| {
            format!(
                r#"{{"secretKey": "{}", "peers": [{{"publicKey": "{}", "endpoint": "e:1"}}]{extra}}}"#,
                "aa".repeat(32),
                "bb".repeat(32),
            )
        };
        assert!(
            parse_wireguard_config(mk(r#", "noKernelTun": true"#).as_bytes())
                .unwrap()
                .no_kernel_tun
        );
        assert!(!parse_wireguard_config(mk("").as_bytes()).unwrap().no_kernel_tun);
        // snake_case 别名（本仓双读惯例）
        assert!(
            parse_wireguard_config(mk(r#", "no_kernel_tun": true"#).as_bytes())
                .unwrap()
                .no_kernel_tun
        );
    }

    #[test]
    fn parse_wireguard_config_rejects_bad_reserved_and_warns_deprecated_strategy() {
        let base = |extra: &str| {
            format!(
                r#"{{"secretKey": "{}", "peers": [{{"publicKey": "{}", "endpoint": "e:1"}}], {extra}}}"#,
                "aa".repeat(32),
                "bb".repeat(32),
            )
        };
        // Go wireguard.go:112-115：reserved 非空须恰好 3 字节
        let err = parse_wireguard_config(base(r#""reserved": [1, 2]"#).as_bytes()).unwrap_err();
        assert!(err.contains("should be empty or 3 bytes"), "got {err}");
        // domainStrategy 已删除（efc9e6da）：未知值不再硬错，警告后忽略。
        let cfg = parse_wireguard_config(base(r#""domainStrategy": "bogus""#).as_bytes()).unwrap();
        assert!(cfg.dns.is_empty());
    }

    #[test]
    fn parse_wireguard_config_go_defaults_and_user_fields() {
        // bd 7v0k①：address 缺省 → Go bogon 双栈（wireguard.go:75-79）；
        // allowedIPs 缺省 → 全路由双栈（wireguard.go:53-55）；level/email 键
        // 透传（wireguard.go:24-25，Go server users 载荷）。
        let data = format!(
            r#"{{"secretKey": "{}", "peers": [{{"publicKey": "{}", "endpoint": "e:1",
                "level": 2, "email": "u@wg"}}]}}"#,
            "aa".repeat(32),
            "bb".repeat(32),
        );
        let config = parse_wireguard_config(data.as_bytes()).unwrap();
        assert_eq!(
            config.endpoint,
            vec!["10.0.0.1", "fd59:7153:2388:b5fd::1"],
            "address 缺省 = Go bogon 双栈"
        );
        assert_eq!(
            config.peers[0].allowed_ips,
            vec!["0.0.0.0/0", "::0/0"],
            "allowedIPs 缺省 = 全路由双栈"
        );
        assert_eq!(config.peers[0].level, 2);
        assert_eq!(config.peers[0].email, "u@wg");
    }

    #[test]
    fn parse_wireguard_config_remote_dns_passthrough() {
        // Go c7e569b0：`remoteDNS` → DeviceConfig.dns（infra/conf wireguard.go:69,145）。
        let secret = "aa".repeat(32);
        let pub_key = "bb".repeat(32);
        let data = format!(
            r#"{{"secretKey": "{}", "peers": [{{"publicKey": "{}", "endpoint": "e:1"}}],
                "remoteDNS": ["local"]}}"#,
            secret, pub_key
        );
        let config = parse_wireguard_config(data.as_bytes()).unwrap();
        assert_eq!(config.dns, vec!["local".to_string()]);

        // 缺省 → 空（消费侧 resolve_dns 回落 Cloudflare 默认四址）。
        let data2 = format!(
            r#"{{"secretKey": "{}", "peers": [{{"publicKey": "{}", "endpoint": "e:1"}}]}}"#,
            secret, pub_key
        );
        let config2 = parse_wireguard_config(data2.as_bytes()).unwrap();
        assert!(config2.dns.is_empty());
    }

    #[test]
    fn parse_wireguard_config_explicit_empty_allowedips_respected() {
        // Go：显式空数组（非 nil）不展开缺省全路由
        let data = format!(
            r#"{{"secretKey": "{}", "peers": [{{"publicKey": "{}", "endpoint": "e:1", "allowedIPs": []}}]}}"#,
            "aa".repeat(32),
            "bb".repeat(32),
        );
        let config = parse_wireguard_config(data.as_bytes()).unwrap();
        assert!(config.peers[0].allowed_ips.is_empty(), "显式空 allowedIPs 尊重为空");
    }

    #[test]
    fn freedom_noise_removed_warning_aligns_go() {
        // Go infra/conf/freedom.go:145-147：单数 noise 已移除。
        let v: serde_json::Value = serde_json::from_str(r#"{"noise":{"lengthMin":100}}"#).unwrap();
        assert_eq!(
            freedom_noise_removed_warning(&v),
            Some(
                "The feature noise = { ... } has been removed and migrated to \
                 noises = [ { ... } ]. Please update your config(s) according to \
                 release note and documentation."
                    .to_string()
            )
        );
        // 复数 noises（现行形式）与缺省不触发
        let v: serde_json::Value = serde_json::from_str(r#"{"noises":[]}"#).unwrap();
        assert!(freedom_noise_removed_warning(&v).is_none());
        assert!(freedom_noise_removed_warning(&serde_json::json!({})).is_none());
        // bd jwg8y：单数 noise 在装配期**拒启**（不再 warn+忽略）
        let err = parse_freedom_config(br#"{"noise":{"lengthMin":100}}"#)
            .expect_err("removed `noise` key must reject the outbound");
        assert!(err.to_string().contains("noise = { ... }"), "unexpected error: {err}");
    }

    /// 装配接线：freedom settings JSON 的 redirect / proxyProtocol /
    /// firewall（reply）经 parse_freedom_config 进入强类型 Config（Go 键，
    /// `infra/conf/freedom.go:23,166-180` + 7daa8e4b）。
    #[test]
    fn parse_freedom_config_wires_override_proxy_protocol_and_firewall() {
        let json = r#"{
            "domainStrategy": "UseIP",
            "redirect": "9.9.9.9:1080",
            "proxyProtocol": 2,
            "firewall": [
                {
                    "action": "block",
                    "network": "tcp,udp",
                    "port": "53",
                    "ip": ["10.0.0.0/8"],
                    "reply": {"type": "custom", "customResponseData": "Y3VzdG9t"}
                }
            ]
        }"#;
        let cfg = parse_freedom_config(json.as_bytes()).expect("valid freedom settings");
        let ov = cfg.destination_override.expect("override parsed");
        let server = ov.server.expect("server set");
        assert_eq!(server.port, 1080);
        assert!(server.address.is_some(), "redirect 带 host → 改写地址");
        assert_eq!(cfg.proxy_protocol, 2, "旧键兼容读保留；运行时不生效");
        assert_eq!(cfg.final_rules.len(), 1);
        let rule = xray_proxy_freedom::FinalRule::build(&cfg.final_rules[0]).unwrap();
        assert_eq!(rule.action, xray_proxy_freedom::RuleAction::Block);
        assert_eq!(rule.reply, b"custom");
        assert!(rule.apply(2, 53, Some("10.1.2.3".parse().unwrap())));
        assert!(!rule.apply(2, 53, Some("8.8.8.8".parse().unwrap())));
    }

    /// 双键并存：Go 键 `redirect` 优先，本仓扩展 `destinationOverride` 兜底；
    /// 非法 `redirect` 整出站拒启（Go `Build` 语义）。
    #[test]
    fn parse_freedom_config_redirect_priority_and_errors() {
        let both = br#"{
            "redirect": ":8443",
            "destinationOverride": {"server": {"address": "9.9.9.9", "port": 1080}}
        }"#;
        let cfg = parse_freedom_config(both).expect("valid freedom settings");
        let server = cfg.destination_override.expect("override").server.expect("server");
        assert_eq!(server.port, 8443, "redirect 优先");
        assert!(server.address.is_none(), "空 host → 仅端口改写");

        let ext_only =
            br#"{"destinationOverride": {"server": {"address": "9.9.9.9", "port": 1080}}}"#;
        let cfg = parse_freedom_config(ext_only).expect("extension key still accepted");
        assert_eq!(cfg.destination_override.expect("override").server.expect("server").port, 1080);

        for bad in [&b"{\"redirect\": \"1.2.3.4\"}"[..], &b"{\"redirect\": \"::1:443\"}"[..]] {
            let err = parse_freedom_config(bad).expect_err("invalid redirect must reject outbound");
            assert!(err.to_string().contains("invalid redirect"), "got: {err}");
        }
    }

    /// vrll①：domainStrategy ToLower + forceip 族全谱（Go freedom.go:65-88）。
    #[test]
    fn parse_freedom_domain_strategy_full_spectrum() {
        use xray_proxy_freedom::DomainStrategy as DS;
        let cases = [
            ("AsIs", DS::AsIs),
            ("asis", DS::AsIs),
            ("UseIP", DS::UseIP),
            ("useipv4", DS::UseIPv4),
            ("UseIPv6", DS::UseIPv6),
            ("forceip", DS::ForceIP),
            ("ForceIPv4", DS::ForceIPv4),
            ("forceipv6", DS::ForceIPv6),
            ("ForceIPv4v6", DS::ForceIPv4v6),
            ("forceipv6v4", DS::ForceIPv6v4),
        ];
        for (raw, want) in cases {
            assert_eq!(parse_freedom_domain_strategy(raw).unwrap(), want, "case {raw}");
        }
        #[allow(clippy::err_expect)] // 存量清零批次
        // 未知值拒启，错误信息保留原始大小写（Go :88）。
        let err = parse_freedom_domain_strategy("UseIPv3").err().expect("must reject");
        assert!(err.to_string().contains("unsupported domain strategy: UseIPv3"), "got: {err}");
    }

    /// vrll①：targetStrategy 非空优先于 domainStrategy（Go freedom.go:62-64）。
    #[test]
    fn parse_freedom_config_target_strategy_priority() {
        let json = br#"{"domainStrategy":"UseIP","targetStrategy":"ForceIPv4"}"#;
        let cfg = parse_freedom_config(json).unwrap();
        assert_eq!(cfg.domain_strategy, 7, "targetStrategy must win");
        // targetStrategy 空串 → 回退 domainStrategy。
        let json2 = br#"{"domainStrategy":"UseIP","targetStrategy":""}"#;
        let cfg2 = parse_freedom_config(json2).unwrap();
        assert_eq!(cfg2.domain_strategy, 1);
    }

    /// GH #434 config parity：Go `FreedomConfig.Build` 的 null / 类型不符语义。
    #[test]
    fn parse_freedom_config_null_and_type_parity() {
        // Go：null 指针/切片 = 缺省（旧实现 `fragment: null` 被当非法对象拒启）。
        let cfg = parse_freedom_config(
            br#"{"fragment": null, "noises": null, "finalRules": null, "userLevel": null, "proxyProtocol": null}"#,
        )
        .expect("null fields mean absent");
        assert!(cfg.fragment.is_none());
        assert!(cfg.noises.is_empty());
        assert!(cfg.final_rules.is_empty());
        assert_eq!((cfg.user_level, cfg.proxy_protocol), (0, 0));

        // 兼容读：1..=2 保留原值（D8 运行时不生效），其余留 0。
        assert_eq!(parse_freedom_config(br#"{"proxyProtocol": 3}"#).unwrap().proxy_protocol, 0);
        assert_eq!(parse_freedom_config(br#"{"proxyProtocol": 2}"#).unwrap().proxy_protocol, 2);

        // Go json.Unmarshal 类型不符/越界 = 解码期硬错（旧实现静默退缺省）。
        for bad in [
            r#"{"domainStrategy": 123}"#,
            r#"{"targetStrategy": 1}"#,
            r#"{"noises": {"type": "str"}}"#,
            r#"{"noises": ["raw"]}"#,
            r#"{"firewall": {"action": "block"}}"#,
            r#"{"finalRules": {"action": "block"}}"#,
            r#"{"userLevel": "1"}"#,
            r#"{"proxyProtocol": -1}"#,
        ] {
            assert!(parse_freedom_config(bad.as_bytes()).is_err(), "must reject: {bad}");
        }
    }

    /// Go `infra/conf/hysteria.go`：客户端 settings 是扁平 `{version,address,port}`，
    /// 不是单端点数组（v2rayN 生成的正是扁平形态；auth 在 streamSettings）。
    #[test]
    fn parse_hysteria_config_accepts_go_flat_shape() {
        let flat = br#"{"address":"example.com","port":39622,"version":2}"#;
        let (addr, auth, sni) = parse_hysteria_config(flat).unwrap();
        assert_eq!(addr, "example.com:39622");
        assert_eq!(auth, "", "扁平原生不带 auth，由 streamSettings 注入");
        assert_eq!(sni, "example.com");
        // 单端点数组形态仍受支持（既有 dist 配置生成器用这个）。
        let arr = br#"{"servers":[{"address":"a.com","port":443,"auth":"pw","sni":"b.com"}]}"#;
        let (addr, auth, sni) = parse_hysteria_config(arr).unwrap();
        assert_eq!((addr.as_str(), auth.as_str(), sni.as_str()), ("a.com:443", "pw", "b.com"));
        // version != 2 仍硬错。
        assert!(parse_hysteria_config(br#"{"address":"a.com","port":443,"version":1}"#).is_err());
    }

    /// x2ci：hysteria 出站 TLS 配置按 streamSettings（Go dialer.go:327-330）。
    #[test]
    fn build_hysteria_tls_config_validates_security() {
        // security 非 tls → 硬错（Go "tls config is nil"），缺失/未知值同拒。
        assert!(build_hysteria_tls_config("", None, "a.com").is_err());
        assert!(build_hysteria_tls_config("reality", None, "a.com").is_err());
        assert!(build_hysteria_tls_config("xtls", None, "a.com").is_err());
        assert!(build_hysteria_tls_config("tls", None, "a.com").is_ok());
        assert!(
            build_hysteria_tls_config("TLS", None, "a.com").is_ok(),
            "大小写归一对齐 Go ToLower"
        );
    }

    /// bd qp0ya 判别器：`tlsSettings` 上的 Rust 私有键 `insecure` 不再关闭证书验证。
    ///
    /// 修前该键 → `NoVerifier`（自签证书握手成功）；修后按未知键忽略，握手必须以
    /// 证书校验失败告终（Go 对应字段 `allowInsecure` 已在 conf 层硬错移除）。
    #[tokio::test]
    async fn hysteria_private_insecure_key_no_longer_disables_cert_verification() {
        use rustls::pki_types::ServerName;

        // 自签证书服务端（inbound 既有 helper，SAN = localhost）。
        let (acceptor, _pw) =
            crate::inbound::parse_anytls_tls_acceptor(b"{}", None).expect("self-signed acceptor");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });

        let tls_json = serde_json::json!({ "insecure": true, "serverName": "localhost" });
        let cfg = build_hysteria_tls_config("tls", Some(&tls_json), "localhost")
            .expect("security=tls 构造成功");
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let sni = ServerName::try_from("localhost").expect("sni");
        let err = match connector.connect(sni, tcp).await {
            Ok(_) => panic!("私有键 insecure 不得关闭证书验证：自签证书握手竟然成功"),
            Err(e) => e,
        };
        let msg = err.to_string().to_lowercase();
        assert!(msg.contains("certificate"), "必须是证书校验失败，实得: {err}");
        server.await.expect("server task");
    }

    /// bd qp0ya 配套：删私有键不等于封死自签节点——Go 语义的
    /// `disableSystemRoot` + `certificates[]`（Go `loadSelfCertPool`）仍放行，
    /// 与 interop 脚本 Go 侧 `pinnedPeerCertSha256` 走同一 streamSettings 入口。
    #[tokio::test]
    async fn hysteria_self_signed_trusted_via_custom_root_certificate() {
        use rustls::pki_types::{PrivateKeyDer, ServerName};

        xray_common::ensure_default_crypto_provider();
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        let cert = params.self_signed(&key_pair).expect("self signed");
        let server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key_pair.serialize_der()).expect("key der"),
            )
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });

        let tls_json = serde_json::json!({
            "serverName": "localhost",
            "disableSystemRoot": true,
            "certificates": [{ "certificate": cert.pem() }],
        });
        let cfg = build_hysteria_tls_config("tls", Some(&tls_json), "localhost")
            .expect("security=tls 构造成功");
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let sni = ServerName::try_from("localhost").expect("sni");
        let _stream = connector.connect(sni, tcp).await.expect("自定义信任根必须放行自签证书");
        server.await.expect("server task");
    }

    /// vrll①③：settings JSON 坏 / 未知 strategy / finalRules 单条非法 →
    /// 整出站拒启，不再静默 default / 逐条丢弃。
    #[test]
    fn parse_freedom_config_hard_errors() {
        assert!(parse_freedom_config(b"{bad json").is_err(), "broken JSON rejected");
        assert!(parse_freedom_config(b"").unwrap().domain_strategy == 0, "empty settings default");
        let unknown = br#"{"domainStrategy":"UseIPv3"}"#;
        assert!(parse_freedom_config(unknown).is_err(), "unknown strategy rejected");
        // firewall：一条合法 + 一条非法 → 整体 Err（Go freedom.go Build 硬错）。
        let mixed = br#"{"firewall":[
            {"action":"block","port":"53"},
            {"action":"nope","port":"443"}
        ]}"#;
        #[allow(clippy::err_expect)] // 存量清零批次
        let err = parse_freedom_config(mixed).err().expect("must reject");
        assert!(err.to_string().contains("finalRule"), "got: {err}");
    }

    #[test]
    fn trojan_flow_removed_warning_aligns_go() {
        // Go infra/conf/trojan.go:74 / :135：Flow for Trojan 已移除（无迁移目标）。
        let user = serde_json::json!({"password": "p", "flow": "xtls-rprx-vision"});
        assert_eq!(
            trojan_flow_removed_warning(&user),
            Some(
                "The feature Flow for Trojan has been removed. Please update your \
                 config(s) according to release note and documentation."
                    .to_string()
            )
        );
        // 空 flow（缺省）与非字符串不触发
        assert!(trojan_flow_removed_warning(&serde_json::json!({"flow": ""})).is_none());
        assert!(trojan_flow_removed_warning(&serde_json::json!({"password": "p"})).is_none());
    }

    #[test]
    fn parse_trojan_config_with_flow_rejected() {
        // bd jwg8y：Flow for Trojan 已移除（Go trojan.go:73-75）→ 拒启，不再忽略字段。
        let data = r#"{
            "address": "trojan.example.com",
            "port": 443,
            "password": "secret",
            "flow": "xtls-rprx-vision"
        }"#;
        let err = parse_trojan_config(data.as_bytes()).expect_err("trojan flow must reject");
        assert!(err.contains("Flow for Trojan"), "unexpected error: {err}");
    }

    /// Go 4bcc8d55：嵌套 `servers` 已移除 → 任何形态都报 `PrintRemovedFeatureError` 同文。
    #[test]
    fn parse_trojan_config_rejects_servers_shape() {
        for data in [
            r#"{
                "servers": [
                    {"address": "a.example.com", "port": 443, "password": "pa"},
                    {"address": "b.example.com", "port": 443, "password": "pb"}
                ]
            }"#,
            r#"{ "servers": [] }"#,
        ] {
            let err = parse_trojan_config(data.as_bytes()).unwrap_err();
            assert!(
                err.contains(r#"Trojan outbound "settings.servers""#)
                    && err.contains("has been removed and migrated to"),
                "expected Go removed-feature error, got: {err}"
            );
        }
    }
    #[test]
    fn parse_stream_settings_none_returns_none() {
        assert!(parse_stream_settings(&None).is_none());
        assert!(parse_stream_settings(&Some(serde_json::Value::Null)).is_none());
    }

    #[test]
    fn parse_stream_settings_tcp_no_security_returns_none() {
        let v: serde_json::Value = serde_json::from_str(r#"{"network":"tcp"}"#).unwrap();
        assert!(parse_stream_settings(&Some(v)).is_none());
    }

    #[test]
    fn parse_stream_settings_ws_tls_returns_some() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"network":"ws","security":"tls","wsSettings":{"path":"/ray"}}"#,
        )
        .unwrap();
        let s = parse_stream_settings(&Some(v)).unwrap();
        assert_eq!(s.protocol, "ws");
        assert!(s.is_tls());
    }

    /// TCP+无 TLS 但有 sockopt → 不折叠为 None（bd enk：dialerProxy 等
    /// sockopt 字段必须到达 dial_system）。
    #[test]
    fn parse_stream_settings_tcp_sockopt_keeps_some() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"sockopt": {"dialerProxy": "proxy-out"}}"#).unwrap();
        let s = parse_stream_settings(&Some(v)).expect("sockopt must keep Some");
        assert_eq!(s.socket_options().dialer_proxy, "proxy-out");
    }

    #[test]
    fn parse_stream_settings_tcp_finalmask_keeps_some() {
        // bd dppv：裸 TCP + finalmask 折叠成 None 会绕开 tcp transport dialer，
        // mask 被静默丢弃（明文上线）。
        let v: serde_json::Value = serde_json::from_str(
            r#"{"network":"tcp","finalmask":{"tcp":[{"type":"sudoku","settings":{}}]}}"#,
        )
        .unwrap();
        let s = parse_stream_settings(&Some(v)).expect("finalmask must keep Some");
        assert!(s.finalmask_json.is_some());
        assert!(!s.is_tls());
    }

    #[test]
    fn parse_stream_settings_tcp_header_keeps_some() {
        // tcpSettings.header 同属 transport 级伪装，折叠会丢 header auth。
        let v: serde_json::Value =
            serde_json::from_str(r#"{"network":"tcp","tcpSettings":{"header":{"type":"http"}}}"#)
                .unwrap();
        let s = parse_stream_settings(&Some(v)).expect("tcpSettings.header must keep Some");
        assert!(s.transport_json.is_some());
    }

    #[test]
    fn register_blackhole_parses_response() {
        // 默认 response（空 settings）→ None
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("blackhole", "bh", "{}"));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();
        assert!(ohm.get_handler("bh").is_some(), "blackhole should register");
    }

    #[test]
    fn register_blackhole_http_response_type() {
        // ponytail: blackhole response.type=http 注册不报错即可（dispatch 行为已在 blackhole crate
        // 测过）
        let settings = r#"{"response":{"type":"http"}}"#;
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("blackhole", "bh-http", settings));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();
        assert!(ohm.get_handler("bh-http").is_some());
    }

    #[test]
    fn register_socks_outbound_parses_noauth() {
        let settings = r#"{"address":"1.2.3.4","port":1080}"#;
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("socks", "socks-out", settings));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();
        assert!(ohm.get_handler("socks-out").is_some(), "socks outbound should register");
    }

    #[test]
    fn register_socks_outbound_parses_auth() {
        let settings = r#"{"address":"1.2.3.4","port":1080,"user":"u","pass":"p"}"#;
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("socks", "socks-auth", settings));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();
        assert!(ohm.get_handler("socks-auth").is_some());
    }

    #[test]
    fn register_mux_outbound_parses_concurrency() {
        let settings = r#"{"concurrency":16}"#;
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("mux", "mux-out", settings));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();
        assert!(ohm.get_handler("mux-out").is_some(), "mux outbound should register");
    }

    #[test]
    fn register_mux_outbound_default_concurrency() {
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("mux", "mux-default", "{}"));
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();
        assert!(ohm.get_handler("mux-default").is_some());
    }

    #[test]
    fn parse_mux_config_extracts_concurrency() {
        assert_eq!(super::parse_mux_config(br#"{"concurrency":32}"#).unwrap(), (32, None));
        assert_eq!(
            super::parse_mux_config(br#"{"concurrency":16,"via":"proxy-out"}"#).unwrap(),
            (16, Some("proxy-out".to_string()))
        );
    }

    #[test]
    fn parse_mux_config_defaults_to_8() {
        assert_eq!(super::parse_mux_config(b"{}").unwrap(), (8, None));
    }

    /// 出站级 mux 并发门控（Go NewHandler :124-133）：enabled=false /
    /// concurrency<0 / 无 mux_json 不包装；concurrency==0 → 8、其余按配置值。
    ///
    /// 本测试同时钉住 **bd 1sl22 用户裁决的刻意偏差**（GH #389 not planned）：
    /// Go 把 `0..=128` 一律改写为 128，本仓保留旧缺省；恢复归一化须先过 A/B 门。
    #[test]
    fn mux_concurrency_keeps_ruled_deviation_bd_1sl22() {
        use serde_json::json;
        let ob = |mux: Option<serde_json::Value>| BuiltOutbound {
            mux_json: mux,
            ..make_outbound("freedom", "m", "{}")
        };
        let conc = |c: i64| {
            super::resolve_outbound_mux(&ob(Some(json!({"enabled": true, "concurrency": c}))))
                .and_then(|m| m.tcp_max_inner_conns)
        };
        // enabled=false → None（Go h.mux = nil）
        assert_eq!(super::resolve_outbound_mux(&ob(Some(json!({"enabled": false})))), None);
        // 无 mux_json → None
        assert_eq!(super::resolve_outbound_mux(&ob(None)), None);
        // GH #389 边界表：-1 / 0 / 1 / 128 / 129。
        // concurrency<0 → None（Go ClientManager{Enabled: false} 直通）
        assert_eq!(conc(-1), None);
        // 缺省 0 → 8（Go 为 128：本仓刻意偏差，bd 1sl22）
        assert_eq!(
            super::resolve_outbound_mux(&ob(Some(json!({"enabled": true}))))
                .unwrap()
                .tcp_max_inner_conns,
            Some(8)
        );
        // 低值透传（Go 钳成 128）
        assert_eq!(conc(1), Some(1));
        assert_eq!(conc(4), Some(4));
        // 128 / >128 与 Go 相同
        assert_eq!(conc(128), Some(128));
        assert_eq!(conc(129), Some(129));
    }

    /// `ClientStrategy` 复用次数（Go `maxReuseTimes`/`xudpMaxReuseTimes`，缺省 1024）：
    /// 0 → 1024；显式值生效；> u16::MAX 夹到 65535（Go worker count 封顶）。
    #[test]
    fn mux_client_strategy_uses_reuse_times_with_1024_default() {
        for n in [1, 4, 128, 129, 1024, 1025] {
            let s = super::mux_client_strategy(n, 0);
            assert_eq!(s.max_concurrency, n, "max_concurrency 必须跟随入参");
            assert_eq!(s.max_connection, 1024, "缺省复用次数 1024（Go NormalizeConfig）");
            let s = super::mux_client_strategy(n, 2048);
            assert_eq!(s.max_connection, 2048, "显式 maxReuseTimes 生效");
        }
        assert_eq!(super::mux_client_strategy(4, 70_000).max_connection, 65_535);
    }

    /// legacy xudpConcurrency 三态解析（Go NewHandler :143-164）。
    #[test]
    fn outbound_xudp_mode_tri_state_like_go_new_handler() {
        use serde_json::json;

        use super::{XudpMode, resolve_outbound_mux};
        let ob = |mux: Option<serde_json::Value>| BuiltOutbound {
            mux_json: mux,
            ..make_outbound("freedom", "m", "{}")
        };
        // -1 → Direct（UDP 直发，Go ClientManager{Enabled:false}）
        assert_eq!(
            resolve_outbound_mux(&ob(Some(json!({"enabled": true, "xudpConcurrency": -1})))),
            Some(super::ResolvedMux {
                tcp_max_inner_conns: Some(8),
                xudp_mode: XudpMode::Direct,
                udp443_policy: Some(xray_app_dispatcher::default::Udp443Policy::Reject),
                max_reuse_times: 1024,
                xudp_max_reuse_times: 1024,
            })
        );
        // 0 / 缺省 → Carrier（并入常规 mux 载体，Go h.xudp = nil）
        assert_eq!(
            resolve_outbound_mux(&ob(Some(json!({"enabled": true, "xudpConcurrency": 0}))))
                .unwrap()
                .xudp_mode,
            XudpMode::Carrier
        );
        assert_eq!(
            resolve_outbound_mux(&ob(Some(json!({"enabled": true})))).unwrap().xudp_mode,
            XudpMode::Carrier
        );
        // >0 → Manager(n)（独立管理器）
        assert_eq!(
            resolve_outbound_mux(&ob(Some(json!({"enabled": true, "xudpConcurrency": 4}))))
                .unwrap()
                .xudp_mode,
            XudpMode::Manager(4)
        );
        // mux 未启用 → 不包装
        assert_eq!(
            resolve_outbound_mux(&ob(Some(json!({"enabled": false, "xudpConcurrency": -1})))),
            None
        );
        assert_eq!(resolve_outbound_mux(&ob(None)), None);
    }

    /// `settings.multiplex` 新形态（7a229698）：键名映射、缺省 1024、仅 xudp 启
    /// 用（maxInnerConns=0）时 TCP 关闭、两池皆 0 → 不启用。
    #[test]
    fn resolve_outbound_mux_new_settings_multiplex_shape() {
        use serde_json::json;
        use xray_app_dispatcher::default::Udp443Policy;

        use super::{XudpMode, resolve_outbound_mux};
        let ob = |mux: serde_json::Value| BuiltOutbound {
            mux_json: Some(mux),
            ..make_outbound("vless", "m", "{}")
        };
        let both = resolve_outbound_mux(&ob(json!({
            "maxInnerConns": 4,
            "xudpMaxInnerConns": 8,
            "xudpProxyUDP443": "allow",
            "maxReuseTimes": 32,
            "xudpMaxReuseTimes": 64,
        })))
        .expect("both pools");
        assert_eq!(
            both,
            super::ResolvedMux {
                tcp_max_inner_conns: Some(4),
                xudp_mode: XudpMode::Manager(8),
                udp443_policy: Some(Udp443Policy::Allow),
                max_reuse_times: 32,
                xudp_max_reuse_times: 64,
            }
        );
        let udp_only = resolve_outbound_mux(&ob(json!({
            "maxInnerConns": 0,
            "xudpMaxInnerConns": 8,
            "xudpProxyUDP443": "reject",
            "maxReuseTimes": 1024,
            "xudpMaxReuseTimes": 1024,
        })))
        .expect("xudp only");
        assert_eq!(udp_only.tcp_max_inner_conns, None, "maxInnerConns=0 → TCP 不经 mux");
        assert_eq!(udp_only.xudp_mode, XudpMode::Manager(8));
        assert_eq!(udp_only.udp443_policy, Some(Udp443Policy::Reject));
        let tcp_only = resolve_outbound_mux(&ob(json!({
            "maxInnerConns": 4,
            "xudpMaxInnerConns": 0,
            "xudpProxyUDP443": "skip",
            "maxReuseTimes": 1024,
            "xudpMaxReuseTimes": 1024,
        })))
        .expect("tcp only");
        assert_eq!(tcp_only.tcp_max_inner_conns, Some(4));
        assert_eq!(tcp_only.xudp_mode, XudpMode::Carrier);
        assert_eq!(tcp_only.udp443_policy, Some(Udp443Policy::Skip));
        assert_eq!(
            resolve_outbound_mux(&ob(json!({
                "maxInnerConns": 0,
                "xudpMaxInnerConns": 0,
                "xudpProxyUDP443": "reject",
                "maxReuseTimes": 1024,
                "xudpMaxReuseTimes": 1024,
            }))),
            None
        );
    }

    /// Direct 行为（xudpConcurrency=-1）：UDP dispatch_with_access 绕过 mux
    /// 载体直发底层出站（Go ClientManager{Enabled:false}）。
    #[tokio::test]
    async fn mux_bridge_xudp_direct_sends_udp_straight_to_underlying() {
        use tokio::io::AsyncWriteExt as _;
        use xray_buf::io::Reader as _;

        #[derive(Debug)]
        struct CaptureUnderlying {
            captured: Arc<parking_lot::Mutex<Vec<u8>>>,
        }
        impl DispatchHandler for CaptureUnderlying {
            fn tag(&self) -> &str {
                "capture-direct"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
                let captured = Arc::clone(&self.captured);
                Box::pin(async move {
                    let mut r = xray_buf::reader::BufferedReader::new(link.reader);
                    loop {
                        match r.read_multi_buffer().await {
                            Ok(mb) if !mb.is_empty() => {
                                let mut c = captured.lock();
                                for b in mb.iter() {
                                    c.extend_from_slice(b.bytes());
                                }
                            },
                            _ => break,
                        }
                    }
                })
            }
        }

        let (mut bridge, _slot) = MuxBridge::new("mux-direct", 4);
        let captured: Arc<parking_lot::Mutex<Vec<u8>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        bridge.set_underlying(Arc::new(CaptureUnderlying { captured: Arc::clone(&captured) }));
        bridge.udp_direct = true;
        let bridge = Arc::new(bridge);

        let (mut child, child_server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(child_server);
        let link = Link::new(xray_buf::io::new_reader(sr), xray_buf::io::new_writer(sw));
        child.write_all(b"raw-udp-probe").await.unwrap();

        let dest = Destination::new(
            Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            Port::new(53),
            xray_common::net::network::Network::UDP,
        );
        let access = xray_app_dispatcher::default::AccessContext {
            from: "10.0.0.9:5555".to_string(),
            ..Default::default()
        };
        let task = tokio::spawn(bridge.dispatch_with_access(&dest, link, access));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if !captured.lock().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("direct UDP bytes reach underlying within timeout");
        let snap = captured.lock().clone();
        assert_eq!(
            &snap[..],
            b"raw-udp-probe",
            "xudpConcurrency=-1 must bypass mux (no New frame meta prefix)"
        );
        task.abort();
    }

    /// Manager 行为（xudpConcurrency>0）：UDP 走独立 picker（并发账本独立
    /// 于 TCP 载体 picker，二者均经同一 slot 拨号，Go h.xudp 独立 ClientManager）。
    #[test]
    fn mux_bridge_xudp_manager_attaches_independent_picker() {
        let (mut bridge, _slot) = MuxBridge::new("mux-mgr", 4);
        assert!(bridge.xudp_picker.is_none(), "default is carrier mode");
        bridge.attach_xudp_manager(6, 2048);
        let p = bridge.xudp_picker.as_ref().expect("manager picker attached");
        // 独立 picker 与 TCP 载体 picker 不同实例
        assert!(!Arc::ptr_eq(p, &bridge.picker), "xudp picker must be independent");
    }

    /// 仅 xudp 池启用（`maxInnerConns=0`）时 TCP 直通底层出站（Go `c.tcp == nil`）。
    #[tokio::test]
    async fn mux_bridge_tcp_disabled_bypasses_tcp_to_underlying() {
        use tokio::io::AsyncWriteExt as _;
        use xray_buf::io::Reader as _;

        #[derive(Debug)]
        struct CaptureUnderlying {
            captured: Arc<parking_lot::Mutex<Vec<u8>>>,
        }
        impl DispatchHandler for CaptureUnderlying {
            fn tag(&self) -> &str {
                "capture-tcp-bypass"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
                let captured = Arc::clone(&self.captured);
                Box::pin(async move {
                    let mut r = xray_buf::reader::BufferedReader::new(link.reader);
                    loop {
                        match r.read_multi_buffer().await {
                            Ok(mb) if !mb.is_empty() => {
                                let mut c = captured.lock();
                                for b in mb.iter() {
                                    c.extend_from_slice(b.bytes());
                                }
                            },
                            _ => break,
                        }
                    }
                })
            }
        }

        let (bridge, _slot) = MuxBridge::new_with_limits("mux-udp-only", None, 1024);
        let captured: Arc<parking_lot::Mutex<Vec<u8>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        bridge.set_underlying(Arc::new(CaptureUnderlying { captured: Arc::clone(&captured) }));
        let bridge = Arc::new(bridge);

        let (mut child, child_server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(child_server);
        let link = Link::new(xray_buf::io::new_reader(sr), xray_buf::io::new_writer(sw));
        child.write_all(b"tcp-bypass-probe").await.unwrap();

        let dest = Destination::new(
            Address::ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            Port::new(80),
            xray_common::net::network::Network::TCP,
        );
        let task = tokio::spawn(bridge.dispatch(&dest, link));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if !captured.lock().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("TCP bypass bytes reach underlying within timeout");
        assert_eq!(
            &captured.lock()[..],
            b"tcp-bypass-probe",
            "xudp-only multiplex must not wrap TCP in mux"
        );
        task.abort();
    }

    /// 包装行为：mux enabled 的 freedom 出站构建出 MuxBridge（tag 不变、
    /// underlying 已回填）。`proxySettings` 已移除（bd jwg8y）→ chain tag 恒 None。
    #[tokio::test]
    async fn mux_enabled_freedom_outbound_wraps_in_mux_bridge() {
        let ob = BuiltOutbound {
            mux_json: Some(serde_json::json!({"enabled": true, "concurrency": 8})),
            ..make_outbound("freedom", "muxed", "{}")
        };
        let (handler, bridge_ref, chain_tag) = super::try_build_handler(
            &ob,
            None,
            &mut Vec::new(),
            None,
            &std::collections::HashMap::new(),
            None,
            None,
        )
        .expect("build muxed freedom handler");
        assert_eq!(handler.tag(), "muxed", "wrapper keeps outbound tag");
        assert_eq!(chain_tag, None, "proxySettings removed → no application-layer chain");
        // 应用层代理链移除后 arm builder 不再回填 DialBridge 引用（Phase 2 链回填
        // 已无消费方）；MuxBridge 包装本身照旧。
        assert!(bridge_ref.is_none(), "no chain tag → no Phase 2 dial bridge ref");
        // 包装类型可由 Debug 名识别（MuxBridge 手写 Debug 以结构名开头）
        assert!(
            format!("{handler:?}").starts_with("MuxBridge"),
            "mux enabled must wrap in MuxBridge, got: {handler:?}"
        );
    }

    /// `settings.multiplex` 新面（vless/vmess）经 xray-conf Build → register_outbounds
    /// 仍包 MuxBridge（两协议路径均不静默去 mux）。
    #[test]
    fn settings_multiplex_vless_and_vmess_outbounds_wrap_in_mux_bridge() {
        let json = r#"{
            "outbounds": [
                { "protocol": "vless", "tag": "vless-new-mux",
                  "settings": { "address": "127.0.0.1", "port": 443,
                    "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none",
                    "multiplex": { "maxInnerConns": 4 } } },
                { "protocol": "vmess", "tag": "vmess-new-mux",
                  "settings": { "address": "127.0.0.1", "port": 443,
                    "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                    "multiplex": { "xudpMaxInnerConns": 8 } } }
            ]
        }"#;
        let built = xray_conf::Config::from_json_str(json).unwrap().build().unwrap();
        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .unwrap();
        for tag in ["vless-new-mux", "vmess-new-mux"] {
            let h = ohm.get_handler(tag).unwrap_or_else(|| panic!("{tag} registered"));
            assert!(
                format!("{h:?}").starts_with("MuxBridge"),
                "{tag} settings.multiplex must wrap MuxBridge, got {h:?}"
            );
        }
    }

    #[test]
    fn mux_disabled_freedom_outbound_not_wrapped() {
        let plain = BuiltOutbound {
            mux_json: Some(serde_json::json!({"enabled": false})),
            ..make_outbound("freedom", "plain", "{}")
        };
        let (handler, _, _) = super::try_build_handler(
            &plain,
            None,
            &mut Vec::new(),
            None,
            &std::collections::HashMap::new(),
            None,
            None,
        )
        .expect("build plain freedom handler");
        assert!(
            !format!("{handler:?}").starts_with("MuxBridge"),
            "mux disabled must not wrap, got: {handler:?}"
        );
    }

    /// UDP/443 skip 旁路行为（Go `case "skip": goto out`）：skip 出站的
    /// UDP/443 字节直达底层出站（无 mux New 帧前缀），仍走 mux 会话的流量
    /// 才会带帧头。helper 门控：仅 skip 值为 true。
    #[test]
    fn outbound_mux_udp443_skip_gate() {
        let ob = |mux: Option<serde_json::Value>| BuiltOutbound {
            mux_json: mux,
            ..make_outbound("freedom", "m", "{}")
        };
        let skip = |mux| {
            super::resolve_outbound_mux(&ob(mux)).and_then(|m| m.udp443_policy)
                == Some(xray_app_dispatcher::default::Udp443Policy::Skip)
        };
        assert!(skip(Some(serde_json::json!({"enabled": true, "xudpProxyUDP443": "skip"}))));
        // reject / allow / 缺省（规范化 reject）/ disabled 均不旁路
        assert!(!skip(Some(serde_json::json!({"enabled": true, "xudpProxyUDP443": "reject"}))));
        assert!(!skip(Some(serde_json::json!({"enabled": true, "xudpProxyUDP443": "allow"}))));
        assert!(!skip(Some(serde_json::json!({"enabled": true}))));
        assert!(!skip(None));
    }

    #[tokio::test]
    async fn udp443_skip_sends_raw_to_underlying() {
        use tokio::io::AsyncWriteExt as _;
        use xray_buf::io::Reader as _;

        #[derive(Debug)]
        struct CaptureUnderlying {
            captured: Arc<parking_lot::Mutex<Vec<u8>>>,
        }
        impl DispatchHandler for CaptureUnderlying {
            fn tag(&self) -> &str {
                "capture-skip"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
                let captured = Arc::clone(&self.captured);
                Box::pin(async move {
                    let mut r = xray_buf::reader::BufferedReader::new(link.reader);
                    loop {
                        match r.read_multi_buffer().await {
                            Ok(mb) if !mb.is_empty() => {
                                let mut c = captured.lock();
                                for b in mb.iter() {
                                    c.extend_from_slice(b.bytes());
                                }
                            },
                            _ => break,
                        }
                    }
                })
            }
        }

        let captured: Arc<parking_lot::Mutex<Vec<u8>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (bridge, _slot) = MuxBridge::new("mux-skip", 8);
        let bridge = bridge.with_udp443_skip();
        bridge.set_underlying(Arc::new(CaptureUnderlying { captured: Arc::clone(&captured) }));
        let bridge = Arc::new(bridge);

        let (mut child, child_server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(child_server);
        let link = Link::new(xray_buf::io::new_reader(sr), xray_buf::io::new_writer(sw));
        child.write_all(b"raw-probe").await.unwrap();

        let dest = Destination::new(
            Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            Port::new(443),
            xray_common::net::network::Network::UDP,
        );
        let access = xray_app_dispatcher::default::AccessContext {
            from: "10.0.0.9:5555".to_string(),
            ..Default::default()
        };
        let task = tokio::spawn(bridge.dispatch_with_access(&dest, link, access));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if !captured.lock().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("raw bytes reach underlying within timeout");
        let snap = captured.lock().clone();
        assert_eq!(
            &snap[..],
            b"raw-probe",
            "UDP/443 skip must bypass mux (no New frame meta prefix)"
        );
        task.abort();
    }

    /// bd o91s4：settings 缺必需字段（socks 无 servers）→ 拒启（Go 解码/构建期硬错）。
    #[test]
    fn register_socks_missing_servers_rejected() {
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("socks", "bad-socks", "{}"));
        let ohm = SimpleOhm::new();
        let err = with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .expect_err("socks without servers must reject the config");
        assert!(err.to_string().contains("bad-socks"), "error must name the tag: {err}");
    }

    /// bd jwg8y：`proxySettings` 在 Go 26.10.17 已移除（infra/conf/xray.go:322-324
    /// `PrintRemovedFeatureError`）→ Rust 同样拒启，不再建应用层代理链。
    /// 幸存的链形态是 `streamSettings.sockopt.dialerProxy`（transport 层）。
    #[test]
    fn register_outbound_with_proxy_settings_rejected() {
        let mut built = BuiltConfig::default();
        built.outbounds.push(make_outbound("freedom", "proxy-out", "{}"));
        let mut ob = make_outbound("freedom", "chain-out", "{}");
        ob.proxy_settings_json = Some(serde_json::json!({ "tag": "proxy-out" }));
        built.outbounds.push(ob);

        let ohm = SimpleOhm::new();
        let err = with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, None, None, None, None)
        })
        .expect_err("proxySettings must reject the config (removed in Go 26.10.17)");
        let msg = err.to_string();
        assert!(msg.contains("proxySettings"), "error must name the key: {msg}");
        assert!(msg.contains("dialerProxy"), "error must point at the replacement: {msg}");
    }

    // ===== TUIC outbound 配置解析 + TLS 验证（bd 7p0） =====

    const TUIC_TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn tuic_json(extra: &str) -> String {
        format!(
            r#"{{"servers":[{{"address":"127.0.0.1","port":8443,"uuid":"{TUIC_TEST_UUID}","password":"pw"{extra}}}]}}"#
        )
    }

    /// 官方默认值（Itsusinn/tuic config.rs）：bbr / native / 3s / zero_rtt=false / 验证开启。
    #[test]
    fn parse_tuic_config_defaults_official() {
        let s = parse_tuic_config(tuic_json("").as_bytes()).unwrap();
        assert_eq!(s.congestion_control, xray_proxy_tuic::CongestionControl::Bbr);
        assert_eq!(s.udp_relay_mode, xray_proxy_tuic::UdpRelayMode::Native);
        assert_eq!(s.heartbeat, std::time::Duration::from_secs(3));
        assert!(!s.reduce_rtt);
        assert!(!s.insecure);
        assert!(s.certificate.is_none());
        assert!(s.alpn.is_empty());
        assert_eq!(s.server_name, "127.0.0.1");
    }

    /// 域名 address 必须保留原样（String），由 dial 时 ToSocketAddrs 解析；
    /// 配置解析期 parse::<SocketAddr> 会硬拒真实节点（bd #17/#30 根因）。
    #[test]
    fn parse_tuic_config_domain_address_kept_for_dial() {
        let json = format!(
            r#"{{"servers":[{{"address":"sg.example.top","port":443,"uuid":"{TUIC_TEST_UUID}","password":"pw"}}]}}"#
        );
        let s = parse_tuic_config(json.as_bytes()).unwrap();
        assert_eq!(s.server_addr, "sg.example.top:443");
        assert_eq!(s.server_name, "sg.example.top");
    }

    #[test]
    fn parse_tuic_config_all_fields() {
        let json = tuic_json(
            r#","congestion_control":"cubic","alpn":["h3"],"reduce_rtt":true,"udp_relay_mode":"quic","heartbeat":10,"insecure":true,"certificate":"-----BEGIN CERTIFICATE-----""#,
        );
        let s = parse_tuic_config(json.as_bytes()).unwrap();
        assert_eq!(s.congestion_control, xray_proxy_tuic::CongestionControl::Cubic);
        assert_eq!(s.alpn, vec![b"h3".to_vec()]);
        assert!(s.reduce_rtt);
        assert_eq!(s.udp_relay_mode, xray_proxy_tuic::UdpRelayMode::Quic);
        assert_eq!(s.heartbeat, std::time::Duration::from_secs(10));
        assert!(s.insecure);
        assert_eq!(s.certificate.as_deref(), Some("-----BEGIN CERTIFICATE-----"));
    }

    /// 官方字段名 zero_rtt_handshake 作为 reduce_rtt 的别名。
    #[test]
    fn parse_tuic_config_zero_rtt_handshake_alias() {
        let json = tuic_json(r#","zero_rtt_handshake":true"#);
        assert!(parse_tuic_config(json.as_bytes()).unwrap().reduce_rtt);
    }

    #[test]
    fn parse_tuic_config_invalid_values_rejected() {
        assert!(parse_tuic_config(tuic_json(r#","udp_relay_mode":"udp""#).as_bytes()).is_err());
        assert!(
            parse_tuic_config(tuic_json(r#","congestion_control":"bbrv3""#).as_bytes()).is_err()
        );
    }

    /// s8ti：hysteria_bbr / hysteria_brutal 变体解析；brutal 必须显式带 brutal_up_bps。
    #[test]
    fn parse_tuic_config_hysteria_cc_variants() {
        let json = tuic_json(r#","congestion_control":"hysteria_bbr""#);
        let s = parse_tuic_config(json.as_bytes()).unwrap();
        assert_eq!(s.congestion_control, xray_proxy_tuic::CongestionControl::HysteriaBbr);
        assert_eq!(s.brutal_up_bps, 0);

        let json = tuic_json(r#","congestion_control":"hysteria_brutal","brutal_up_bps":10485760"#);
        let s = parse_tuic_config(json.as_bytes()).unwrap();
        assert_eq!(s.congestion_control, xray_proxy_tuic::CongestionControl::HysteriaBrutal);
        assert_eq!(s.brutal_up_bps, 10_485_760);

        // hysteria_brutal 无带宽 → 解析期拒绝（crate 层的 0 回落 BBR 只保护编程构造路径）。
        let json = tuic_json(r#","congestion_control":"hysteria_brutal""#);
        assert!(parse_tuic_config(json.as_bytes()).is_err());
        // 既有三臂不受 brutal_up_bps 影响（配了也忽略）。
        let json = tuic_json(r#","congestion_control":"bbr","brutal_up_bps":10485760"#);
        let s = parse_tuic_config(json.as_bytes()).unwrap();
        assert_eq!(s.congestion_control, xray_proxy_tuic::CongestionControl::Bbr);
    }

    /// fingerprint（uTLS 指纹）rustls 不支持——解析不报错，仅告警忽略。
    #[test]
    fn parse_tuic_config_fingerprint_ignored() {
        let json = tuic_json(r#","fingerprint":"chrome""#);
        assert!(parse_tuic_config(json.as_bytes()).is_ok());
    }

    #[test]
    fn build_tuic_rustls_config_alpn_default_and_custom() {
        let c = build_tuic_rustls_config(&[], false, false, None, None).unwrap();
        assert_eq!(c.alpn_protocols, vec![b"h3".to_vec(), b"tuic".to_vec()]);
        let c = build_tuic_rustls_config(&[b"h3".to_vec()], false, false, None, None).unwrap();
        assert_eq!(c.alpn_protocols, vec![b"h3".to_vec()]);
    }

    #[test]
    fn build_tuic_rustls_config_bad_certificate_rejected() {
        assert!(build_tuic_rustls_config(&[], false, false, Some("not a pem"), None).is_err());
    }

    /// DER → PEM（e2e 测试用）。
    fn der_to_pem(der: &[u8]) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    }

    /// 起一个 mock TUIC server，返回 (addr, cert_der)。
    async fn start_tuic_mock() -> (std::net::SocketAddr, Vec<u8>) {
        let uuid = uuid::Uuid::parse_str(TUIC_TEST_UUID).unwrap();
        let (server, cert_der) = xray_proxy_tuic::TuicMockServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            "localhost",
            uuid,
            "pw".to_string(),
        )
        .await
        .expect("mock bind");
        let addr = server.local_addr();
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        (addr, cert_der)
    }

    /// e2e：默认（验证开启，无自签 CA）→ 自签证书被拒（~30s 后浮现 TLS 错误）。
    #[tokio::test]
    async fn tuic_default_tls_rejects_self_signed() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (addr, _cert) = start_tuic_mock().await;
        let cfg = build_tuic_rustls_config(&[], false, false, None, None).unwrap();
        let uuid = uuid::Uuid::parse_str(TUIC_TEST_UUID).unwrap();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(45),
            xray_proxy_tuic::TuicClient::connect(
                addr,
                "localhost",
                uuid,
                "pw",
                cfg,
                xray_proxy_tuic::QuinnConnectionPool::new(),
            ),
        )
        .await
        .expect("connect timed out");
        assert!(res.is_err(), "default (verifying) TLS must reject self-signed cert");
    }

    /// e2e：certificate 指定服务端自签证书 → 验证通过连接成功。
    #[tokio::test]
    async fn tuic_certificate_pinned_tls_accepts_self_signed() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (addr, cert_der) = start_tuic_mock().await;
        let pem = der_to_pem(&cert_der);
        let cfg = build_tuic_rustls_config(&[], false, false, Some(&pem), None).unwrap();
        let uuid = uuid::Uuid::parse_str(TUIC_TEST_UUID).unwrap();
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            xray_proxy_tuic::TuicClient::connect(
                addr,
                "localhost",
                uuid,
                "pw",
                cfg,
                xray_proxy_tuic::QuinnConnectionPool::new(),
            ),
        )
        .await
        .expect("connect timed out")
        .expect("connect failed");
        client.close(0u32.into(), b"");
    }

    /// e2e（interop #36）：streamSettings.tlsSettings.pinnedPeerCertSha256 →
    /// 自签证书按 pin 验证放行（此前 tuic 出站不消费该字段，自签证书走
    /// webpki 链验证恒 UnknownIssuer 拒）。
    #[tokio::test]
    async fn tuic_stream_settings_pinned_hash_accepts_self_signed() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (addr, cert_der) = start_tuic_mock().await;
        let pin = xray_tls::pin::generate_cert_hash_hex(&cert_der);
        let tls_json = serde_json::json!({ "pinnedPeerCertSha256": pin });
        let verifier = xray_tls::client_config::build_server_cert_verifier(Some(&tls_json))
            .expect("verifier build")
            .expect("pin config yields a verifier");
        let cfg = build_tuic_rustls_config(&[], false, false, None, Some(verifier)).unwrap();
        let uuid = uuid::Uuid::parse_str(TUIC_TEST_UUID).unwrap();
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            xray_proxy_tuic::TuicClient::connect(
                addr,
                "localhost",
                uuid,
                "pw",
                cfg,
                xray_proxy_tuic::QuinnConnectionPool::new(),
            ),
        )
        .await
        .expect("connect timed out")
        .expect("pinned-hash connect failed");
        client.close(0u32.into(), b"");
    }

    /// e2e：insecure=true 显式跳过验证 → 自签证书放行。
    #[tokio::test]
    async fn tuic_insecure_tls_accepts_self_signed() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (addr, _cert) = start_tuic_mock().await;
        let cfg = build_tuic_rustls_config(&[], false, true, None, None).unwrap();
        let uuid = uuid::Uuid::parse_str(TUIC_TEST_UUID).unwrap();
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            xray_proxy_tuic::TuicClient::connect(
                addr,
                "localhost",
                uuid,
                "pw",
                cfg,
                xray_proxy_tuic::QuinnConnectionPool::new(),
            ),
        )
        .await
        .expect("connect timed out")
        .expect("connect failed");
        client.close(0u32.into(), b"");
    }

    // ========== targetStrategy（bd bqm）==========

    use parking_lot::Mutex;
    use xray_app_dispatcher::default::DialFn;
    use xray_common::net::{
        address::Address, destination::Destination, network::Network, port::Port,
    };

    /// 记录 dest 的 fake dial_fn，返回 duplex 连接（不断链）。
    fn recording_dial(recorded: Arc<Mutex<Vec<Destination>>>) -> DialFn {
        Arc::new(move |dest: &Destination| {
            let dest = dest.clone();
            let recorded = Arc::clone(&recorded);
            Box::pin(async move {
                recorded.lock().push(dest);
                let (client, _server) = tokio::io::duplex(4096);
                Ok(Box::new(xray_transport::connection::DuplexConnection::new(client))
                    as Box<dyn xray_transport::connection::Connection>)
            })
        })
    }

    /// 构造带静态 hosts 的 DnsService（hosts：resolve-test.invalid → 127.0.0.1）。
    fn hosts_dns_service() -> Arc<xray_app_dns::DnsService> {
        let cfg: xray_app_dns::DnsAppConfig =
            serde_json::from_str(r#"{"hosts": {"resolve-test.invalid": "127.0.0.1"}}"#)
                .expect("dns config json");
        let svc = cfg.build().expect("dns config build");
        Arc::new(xray_app_dns::DnsService::new(svc))
    }

    fn domain_dest(domain: &str) -> Destination {
        Destination::new(Address::Domain(domain.to_string()), Port::new(443), Network::TCP)
    }

    #[test]
    fn parse_target_strategy_maps_go_enum_values() {
        use xray_proxy_freedom::DomainStrategy;
        // Go infra/conf/xray.go:257-282（ToLower switch）11 值 + 大小写不敏感。
        assert_eq!(parse_target_strategy("AsIs"), Some(DomainStrategy::AsIs));
        assert_eq!(parse_target_strategy("asis"), Some(DomainStrategy::AsIs));
        assert_eq!(parse_target_strategy(""), Some(DomainStrategy::AsIs));
        assert_eq!(parse_target_strategy("UseIP"), Some(DomainStrategy::UseIP));
        assert_eq!(parse_target_strategy("useipv4"), Some(DomainStrategy::UseIPv4));
        assert_eq!(parse_target_strategy("UseIPv6"), Some(DomainStrategy::UseIPv6));
        assert_eq!(parse_target_strategy("useipv4v6"), Some(DomainStrategy::UseIPv4v6));
        assert_eq!(parse_target_strategy("useipv6v4"), Some(DomainStrategy::UseIPv6v4));
        assert_eq!(parse_target_strategy("ForceIP"), Some(DomainStrategy::ForceIP));
        assert_eq!(parse_target_strategy("forceipv4"), Some(DomainStrategy::ForceIPv4));
        assert_eq!(parse_target_strategy("ForceIPv6"), Some(DomainStrategy::ForceIPv6));
        assert_eq!(parse_target_strategy("forceipv4v6"), Some(DomainStrategy::ForceIPv4v6));
        assert_eq!(parse_target_strategy("forceipv6v4"), Some(DomainStrategy::ForceIPv6v4));
        assert_eq!(parse_target_strategy("Nonsense"), None);
    }

    /// UseIP：域名 dest 在拨号前被解析改写为 IP（Go handler.go:200-202）。
    #[tokio::test]
    async fn target_strategy_useip_resolves_domain_before_dial() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let dial = wrap_dial_with_target_strategy(
            recording_dial(Arc::clone(&recorded)),
            xray_proxy_freedom::DomainStrategy::UseIP,
            Some(hosts_dns_service()),
        );
        dial(&domain_dest("resolve-test.invalid")).await.expect("dial ok");
        let got = recorded.lock().pop().expect("dial called");
        assert_eq!(
            got.address(),
            &Address::from(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            "domain target should be rewritten to resolved IP"
        );
    }

    /// IP dest 透传不查 DNS（Go handler.go:184 `Family().IsDomain()` 门控）。
    #[tokio::test]
    async fn target_strategy_skips_resolution_for_ip_dest() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let dial = wrap_dial_with_target_strategy(
            recording_dial(Arc::clone(&recorded)),
            xray_proxy_freedom::DomainStrategy::ForceIP,
            None, // 无 DNS：若误查 DNS 则 ForceIP 必报错
        );
        dial(&Destination::new(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(443),
            Network::TCP,
        ))
        .await
        .expect("ip dest dials without DNS");
        assert_eq!(recorded.lock().len(), 1);
    }

    /// UseIP 解析失败回退域名直连（Go handler.go:190-199 非 Force 分支）。
    #[tokio::test]
    async fn target_strategy_useip_falls_back_to_domain_without_dns() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let dial = wrap_dial_with_target_strategy(
            recording_dial(Arc::clone(&recorded)),
            xray_proxy_freedom::DomainStrategy::UseIP,
            None,
        );
        dial(&domain_dest("resolve-test.invalid")).await.expect("dial ok");
        let got = recorded.lock().pop().expect("dial called");
        assert_eq!(got.address(), &Address::Domain("resolve-test.invalid".into()));
    }

    /// ForceIP 解析失败直接断链（Go handler.go:192-197 Interrupt 分支）。
    #[tokio::test]
    async fn target_strategy_forceip_fails_without_dns() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let dial = wrap_dial_with_target_strategy(
            recording_dial(Arc::clone(&recorded)),
            xray_proxy_freedom::DomainStrategy::ForceIP,
            None,
        );
        let err = match dial(&domain_dest("resolve-test.invalid")).await {
            Err(e) => e,
            Ok(_) => panic!("ForceIP must fail when DNS unavailable"),
        };
        assert!(err.contains("resolve-test.invalid"), "error mentions domain: {err}");
        assert!(recorded.lock().is_empty(), "inner dial must not run");
    }

    // ========== P1-4：skip_dns_resolve 门控（DNS 回环防护）==========

    /// 递归上限：门控缺失时链会一直展开，截断以便断言「有界」而不是挂死。
    const LOOP_RECURSION_CAP: usize = 8;

    /// DNS nameserver 桩：查询一律经 dispatcher 再出站。
    ///
    /// 等价 Go `nameserver_{tcp,doh,quic}.go` 把查询交给 dispatcher 的形态，
    /// 且必带 `skip_dns_resolve=true`。
    struct LoopNameServer {
        dispatcher: Arc<std::sync::OnceLock<Arc<xray_app_dispatcher::default::DefaultDispatcher>>>,
        queries: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl xray_app_dns::nameserver::Server for LoopNameServer {
        fn name(&self) -> &str {
            "loop-ns"
        }

        fn is_disable_cache(&self) -> bool {
            true
        }

        fn query_ip<'a>(
            &'a self,
            domain: &'a str,
            _option: xray_app_dns::config::IpOption,
        ) -> std::pin::Pin<
            Box<
                dyn Future<
                        Output = Result<
                            (Vec<std::net::IpAddr>, u32),
                            xray_app_dns::error::DnsError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                let n = self.queries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n >= LOOP_RECURSION_CAP {
                    // 门控失效时到此截断（生产是单飞去重 + 超时后逐层重发，同样无界）。
                    return Err(xray_app_dns::error::DnsError::EmptyResponse);
                }
                let dispatcher = self.dispatcher.get().expect("dispatcher installed before query");
                let access = xray_app_dispatcher::default::AccessContext {
                    skip_dns_resolve: true,
                    ..xray_app_dispatcher::default::AccessContext::default()
                };
                dispatcher
                    .dispatch_with_access(
                        &domain_dest(domain),
                        &xray_app_dispatcher::default::SniffingRequest::default(),
                        None,
                        None,
                        Some(access),
                    )
                    .map_err(|_| xray_app_dns::error::DnsError::EmptyResponse)?;
                Ok((vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)], 60))
            })
        }
    }

    /// 等被 spawn 的 dispatch future 走到 dial（有界轮询：不拿固定 sleep 当断言）。
    // nn8os 2b 残余豁免：测试超时上限读数（墙钟差），非生产时钟取用。
    #[allow(clippy::disallowed_methods, reason = "测试超时上限读数，非生产时钟取用")]
    async fn wait_for_dial(recorded: &Arc<Mutex<Vec<Destination>>>, want: usize) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while recorded.lock().len() < want {
            assert!(std::time::Instant::now() < deadline, "dial did not run within 10s");
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }

    /// 门控阻断「目标域名 → DNS server → 该 server 地址也是域名 → 再解析」递归。
    ///
    /// 反向自检锚点：删掉 `wrap_dial_with_target_strategy` 里的
    /// `current_skip_dns_resolve()` 早退 ⇒ 第二段的 `queries` 会涨到
    /// `LOOP_RECURSION_CAP`，两条断言必红。
    #[tokio::test]
    async fn target_strategy_gate_breaks_dns_dispatch_recursion() {
        use std::sync::{
            Arc as SharedArc,
            atomic::{AtomicUsize, Ordering},
        };

        use xray_app_dispatcher::default::{
            AccessContext, DefaultDispatcher, DialBridge, SimpleOhm, SniffingRequest,
        };

        let slot: SharedArc<std::sync::OnceLock<SharedArc<DefaultDispatcher>>> =
            SharedArc::new(std::sync::OnceLock::new());
        let queries = SharedArc::new(AtomicUsize::new(0));

        // 生产 DnsService：配置照常 build，仅把 nameserver 换成「经 dispatcher」的桩。
        let raw: xray_app_dns::DnsAppConfig =
            serde_json::from_str(r#"{"servers":["8.8.8.8"],"disableCache":true}"#)
                .expect("dns config json");
        let mut svc_cfg = raw.build().expect("dns config build");
        svc_cfg.clients = vec![SharedArc::new(
            xray_app_dns::nameserver::Client::new(
                xray_app_dns::nameserver::NameServerConfig::default(),
                xray_app_dns::config::IpOption {
                    ipv4_enable: true,
                    ipv6_enable: true,
                    fake_enable: false,
                },
                Box::new(LoopNameServer {
                    dispatcher: SharedArc::clone(&slot),
                    queries: SharedArc::clone(&queries),
                }),
            )
            .expect("loop nameserver client"),
        )];
        svc_cfg.domain_matcher = None;
        svc_cfg.matcher_infos.clear();
        let dns = SharedArc::new(xray_app_dns::DnsService::new(svc_cfg));

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let dial = wrap_dial_with_target_strategy(
            recording_dial(Arc::clone(&recorded)),
            xray_proxy_freedom::DomainStrategy::UseIP,
            Some(SharedArc::clone(&dns)),
        );
        let ohm = SimpleOhm::new();
        ohm.set_default(SharedArc::new(DialBridge::new("freedom", dial)));
        let mut dispatcher = DefaultDispatcher::new();
        dispatcher.ohm = Some(SharedArc::new(ohm));
        let dispatcher = SharedArc::new(dispatcher);
        slot.set(SharedArc::clone(&dispatcher)).expect("install dispatcher");

        let dest = domain_dest("ns.test");

        // ① 对照组：普通出站（skip=false）必须解析 ⇒ dial 收到 IP。
        let inbound = dispatcher
            .dispatch_with_access(&dest, &SniffingRequest::default(), None, None, None)
            .expect("control dispatch");
        drop(inbound);
        wait_for_dial(&recorded, 1).await;
        assert_eq!(queries.load(Ordering::SeqCst), 1, "对照组：普通出站必须解析域名");
        assert_eq!(
            recorded.lock()[0].address(),
            &Address::from(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            "对照组：域名被改写成解析后的 IP"
        );

        // ② 门控组：DNS 上游查询自身的 dispatch 不再解析 ⇒ 递归有界。
        recorded.lock().clear();
        let access = AccessContext { skip_dns_resolve: true, ..AccessContext::default() };
        let inbound = dispatcher
            .dispatch_with_access(&dest, &SniffingRequest::default(), None, None, Some(access))
            .expect("gated dispatch");
        drop(inbound);
        wait_for_dial(&recorded, 1).await;
        assert_eq!(
            recorded.lock()[0].address(),
            &Address::Domain("ns.test".into()),
            "skip 时 dial 必须收到原域名（未解析）"
        );
        assert_eq!(queries.load(Ordering::SeqCst), 1, "skip 时不得再查 DNS（递归被门控阻断）");
    }

    /// e2e：JSON `targetStrategy: "UseIP"` → BuiltConfig → register_outbounds →
    /// dispatch 域名 dest → hosts 解析 → freedom 拨号 → echo 回显。
    /// 对照组（无 targetStrategy）：OS 无法解析 `.invalid` 域名 → 无回显。
    #[tokio::test]
    async fn target_strategy_end_to_end_json_to_echo() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        use xray_buf::multi::MultiBuffer;

        // echo server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = sock.write_all(&buf[..n]).await;
                    },
                }
            }
        });

        #[allow(clippy::useless_format)] // 存量清零批次
        let json = format!(
            r#"{{"outbounds": [{{"protocol": "freedom", "tag": "out", "targetStrategy": "UseIP"}}]}}"#
        );
        let cfg = xray_conf::Config::from_json_str(&json).unwrap();
        let built = cfg.build().unwrap();

        let ohm = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&built, &ohm, None, Some(hosts_dns_service()), None, None, None)
        })
        .unwrap();
        let handler = ohm.get_handler("out").expect("outbound registered");

        // inbound 侧 link：pipe 双向
        let (up_r, mut up_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (mut dn_r, dn_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let link = xray_transport::link::Link::new(
            Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
        );
        let dest = Destination::new(
            Address::Domain("resolve-test.invalid".into()),
            Port::new(echo_port),
            Network::TCP,
        );
        let fut = handler.dispatch(&dest, link);
        tokio::spawn(async move {
            let _ = fut.await;
        });

        // 写上行 → dispatch → UseIP 解析 → 127.0.0.1:echo_port → echo → 读下行
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"target-strategy-e2e");
        up_w.write_multi_buffer(mb).await.unwrap();
        let resp =
            tokio::time::timeout(std::time::Duration::from_secs(5), dn_r.read_multi_buffer())
                .await
                .expect("echo should come back via resolved IP")
                .unwrap();
        assert_eq!(resp.to_vec(), b"target-strategy-e2e");

        // 对照组：无 targetStrategy → 域名直连 OS 解析失败（.invalid RFC 6761）→ 无回显
        let plain = xray_conf::Config::from_json_str(
            r#"{"outbounds": [{"protocol": "freedom", "tag": "plain"}]}"#,
        )
        .unwrap()
        .build()
        .unwrap();
        let ohm2 = SimpleOhm::new();
        with_dialer_proxy_hook_lock(|| {
            register_outbounds(&plain, &ohm2, None, Some(hosts_dns_service()), None, None, None)
        })
        .unwrap();
        let h2 = ohm2.get_handler("plain").unwrap();
        let (up_r2, mut up_w2) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (mut dn_r2, dn_w2) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let link2 = xray_transport::link::Link::new(
            Box::new(up_r2) as Box<dyn xray_buf::io::Reader>,
            Box::new(dn_w2) as Box<dyn xray_buf::io::Writer>,
        );
        let dest2 = Destination::new(
            Address::Domain("resolve-test.invalid".into()),
            Port::new(echo_port),
            Network::TCP,
        );
        let fut2 = h2.dispatch(&dest2, link2);
        tokio::spawn(async move {
            let _ = fut2.await;
        });
        let mut mb2 = MultiBuffer::new();
        mb2.merge_bytes(b"should-not-echo");
        up_w2.write_multi_buffer(mb2).await.unwrap();
        // 无回显 = 超时或下行 EOF（拨号失败立即关下行，批次 A 兜底）；
        // 只有读回数据才证明域名被 DNS 服务解析了。
        match tokio::time::timeout(std::time::Duration::from_secs(3), dn_r2.read_multi_buffer())
            .await
        {
            Err(_) | Ok(Err(_)) => {},
            Ok(Ok(buf)) => panic!(
                "AsIs (no strategy) must not resolve domain via DNS service, got {} bytes",
                buf.len()
            ),
        }
    }

    // ===== DialerProxy（bd enk）=====

    /// echo server：原样回显。返回端口。
    async fn spawn_echo() -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                        }
                    }
                });
            }
        });
        port
    }

    /// 手工 socks5 服务器：no-auth 握手 + 记录 CONNECT 目标 + 双向桥接。
    /// 记录是「经代理而非直连」的判别器。返回 (端口, 记录)。
    async fn spawn_socks5_recorder() -> (u16, Arc<Mutex<Vec<(std::net::IpAddr, u16)>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded: Arc<Mutex<Vec<(std::net::IpAddr, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let rec = Arc::clone(&rec);
                tokio::spawn(async move {
                    // 生产版握手（与 SocksClient 交互已验证）→ 记录 CONNECT 目标 → 桥接。
                    // 目标可能是 Domain（协议层不解析，由 socks server 端解析）——
                    // 与真 socks server 行为一致：lookup_host 解析后拨号。
                    let req = xray_proxy_socks::socks5_server_handshake(
                        &mut sock,
                        &xray_proxy_socks::ServerConfig::default(),
                    )
                    .await;
                    let Ok(xray_proxy_socks::server::SocksRequest::TcpConnect(addr)) = req else {
                        return;
                    };
                    let target_addr = match &addr.host {
                        xray_proxy_socks::Host::Domain(d) => {
                            tokio::net::lookup_host(format!("{d}:{}", addr.port))
                                .await
                                .ok()
                                .and_then(|mut i| i.next())
                        },
                        h => h.to_socket_addr(addr.port),
                    };
                    let Some(target_addr) = target_addr else {
                        return;
                    };
                    rec.lock().push((target_addr.ip(), target_addr.port()));
                    let Ok(mut target) = tokio::net::TcpStream::connect(target_addr).await else {
                        return;
                    };
                    let _ = tokio::io::copy_bidirectional(&mut sock, &mut target).await;
                });
            }
        });
        (port, recorded)
    }

    // ===== SOCKS outbound UDP（ft58 S2）=====

    /// SOCKS5 UDP echo server：no-auth 握手（udp_enabled）→ ASSOCIATE →
    /// 把收到的 SOCKS5 UDP 帧原样回显（帧头 DST = 帧内目标）。
    /// `served_cmd` 记录客户端请求的 CMD（ASSOCIATE=3 / CONNECT=1）——
    /// 「走真 UDP 而非 TCP 降级」的判别器。返回 (端口, cmd 记录)。
    async fn spawn_socks5_udp_echo() -> (u16, Arc<Mutex<Vec<u8>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let served_cmd = Arc::new(Mutex::new(Vec::new()));
        let cmd_out = Arc::clone(&served_cmd);
        tokio::spawn(async move {
            let Ok((mut ctrl, _)) = listener.accept().await else { return };
            let config = xray_proxy_socks::ServerConfig { udp_enabled: true, ..Default::default() };
            match xray_proxy_socks::socks5_server_handshake(&mut ctrl, &config).await {
                Ok(xray_proxy_socks::server::SocksRequest::UdpAssociate {
                    socket: relay, ..
                }) => {
                    cmd_out.lock().push(xray_proxy_socks::CMD_UDP_ASSOCIATE);
                    // relay socket 未 connect：必须 recv_from/send_to——connected 语义的
                    // send 在 Windows 上失败即终止会话（run_udp_echo_server 同款形态）。
                    let mut buf = vec![0u8; 65535];
                    if let Ok((n, peer)) = relay.recv_from(&mut buf).await {
                        if let Ok((dst, payload)) = xray_proxy_socks::decode_udp_packet(&buf[..n]) {
                            let frame = xray_proxy_socks::encode_udp_packet(&dst, payload).unwrap();
                            let _ = relay.send_to(&frame, peer).await;
                        }
                    }
                    // 保活 ctrl 至回包送达（SOCKS UDP 语义：ctrl 断则关联终结）
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                },
                Ok(xray_proxy_socks::server::SocksRequest::TcpConnect(_)) => {
                    cmd_out.lock().push(xray_proxy_socks::CMD_TCP_CONNECT);
                },
                _ => {},
            }
        });
        (port, served_cmd)
    }

    /// e2e（ft58 S2）：socks outbound 的 UDP 目的地必须走 UDP ASSOCIATE relay，
    /// 不得静默降级 TCP。链路：UdpDispatchSession → socks outbound（被测）→
    /// 本地 SOCKS5 server(udp:true) → UDP 回显。
    /// 判别器：server 记录到的 CMD 必须是 ASSOCIATE，且载荷经 relay 回显。
    #[tokio::test]
    async fn socks_outbound_udp_relays_via_associate_not_tcp_downgrade() {
        let (socks_port, served_cmd) = spawn_socks5_udp_echo().await;
        let ob = BuiltOutbound {
            entry: BuiltEntry {
                kind: "socks".into(),
                data: format!(r#"{{"address":"127.0.0.1","port":{socks_port}}}"#).into_bytes(),
            },
            tag: "socks-udp-out".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        };
        let handler = build_single_outbound(&ob).expect("build socks outbound");

        let dest = Destination::udp(Address::from_ipv4_bytes([10, 9, 8, 7]), Port::new(5353));
        let payload = b"socks-udp-echo-ft58";
        let mut session = xray_app_dispatcher::UdpDispatchSession::new(handler);
        session.send_packet(&dest, payload).await.expect("send udp via socks outbound");

        let (_, resp) =
            match tokio::time::timeout(std::time::Duration::from_secs(5), session.recv_packet())
                .await
            {
                Err(_) => panic!("timeout: no UDP echo back (TCP downgrade or associate failure)"),
                Ok(Err(e)) => panic!("recv io error: {e}"),
                Ok(Ok(None)) => panic!("udp session closed by outbound (associate failed?)"),
                Ok(Ok(Some(pair))) => pair,
            };
        assert_eq!(resp, payload, "payload must round-trip via SOCKS5 UDP relay");
        assert_eq!(
            *served_cmd.lock(),
            vec![xray_proxy_socks::CMD_UDP_ASSOCIATE],
            "server must see UDP ASSOCIATE (cmd=3), got TCP CONNECT downgrade"
        );
    }

    /// 互通探针（ft58 S2）：Rust socks outbound UDP 全链 ↔ Go xray socks inbound
    /// (udp:true) → freedom → 本机 UDP echo。`#[ignore]`，由
    /// `run_socks_udp_go_interop.py` 编排（env：`XRAY_GO_SOCKS_ADDR` / `XRAY_ECHO_ADDR`）。
    /// 64 包变长 UDP 逐包往返，内容逐包比对；sha256 汇总在编排层（echo 收到的
    /// 原始包流）打印。
    #[tokio::test]
    #[ignore = "needs Go xray socks server + echo（run_socks_udp_go_interop.py 编排）"]
    async fn socks_outbound_udp_go_server_interop() {
        let go_addr = std::env::var("XRAY_GO_SOCKS_ADDR").expect("XRAY_GO_SOCKS_ADDR");
        let echo_addr = std::env::var("XRAY_ECHO_ADDR").expect("XRAY_ECHO_ADDR");
        let (echo_ip, echo_port) = echo_addr.rsplit_once(':').expect("echo ip:port");
        let echo_port: u16 = echo_port.parse().expect("echo port");
        let (go_host, go_port) = go_addr.rsplit_once(':').expect("go addr ip:port");

        let ob = BuiltOutbound {
            entry: BuiltEntry {
                kind: "socks".into(),
                data: format!(r#"{{"address":"{go_host}","port":{go_port}}}"#).into_bytes(),
            },
            tag: "socks-udp-out".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        };
        let handler = build_single_outbound(&ob).expect("build socks outbound");
        let dest = Destination::udp(
            Address::from_ipv4_bytes(
                echo_ip
                    .split('.')
                    .map(|o| o.parse().expect("echo octet"))
                    .collect::<Vec<u8>>()
                    .try_into()
                    .expect("ipv4"),
            ),
            Port::new(echo_port),
        );

        let mut session = xray_app_dispatcher::UdpDispatchSession::new(handler);
        let mut total_bytes = 0usize;
        for i in 0..64u32 {
            let payload = format!("socks-udp-go-interop-{i:04}-{}", "x".repeat((i % 512) as usize));
            session.send_packet(&dest, payload.as_bytes()).await.expect("send udp");
            let (_, resp) =
                tokio::time::timeout(std::time::Duration::from_secs(5), session.recv_packet())
                    .await
                    .unwrap_or_else(|_| panic!("packet {i}: no echo back (timeout)"))
                    .expect("packet {i}: udp session closed by outbound")
                    .unwrap_or_else(|| panic!("packet {i}: relay closed"));
            assert_eq!(resp, payload.as_bytes(), "packet {i}: payload mismatch");
            total_bytes += resp.len();
        }
        println!("interop ok: 64/64 packets round-trip, {total_bytes} bytes total");
    }

    /// e2e（bd enk）：transport 层代理——trojan-out 的底层 TCP 拨号经 socks-out
    /// outbound 而非直连（Go dialer.go:270-279 redirect 语义）。
    /// 两阶段：① `sockopt.dialerProxy` 直配 ② `proxySettings.transportLayer`
    /// 配置注入（Go xray.go:316-327）。断言：socks5 服务器记录到
    /// CONNECT = trojan 服务器地址（echo 端口），且 payload 经全链路回显。
    /// 钩子随本实例表作用域绑定（bd q1p5z），两轮/并行用例互不干扰。
    #[tokio::test]
    async fn dialer_proxy_routes_transport_dial_via_socks_outbound() {
        use xray_buf::multi::MultiBuffer;

        for use_transport_layer in [false, true] {
            let echo_port = spawn_echo().await;
            let (socks_port, recorded) = spawn_socks5_recorder().await;

            let (stream_json, proxy_json) = if use_transport_layer {
                (
                    String::new(),
                    r#", "proxySettings": {"tag": "socks-out", "transportLayer": true }"#
                        .to_string(),
                )
            } else {
                (
                    r#", "streamSettings": {"sockopt": {"dialerProxy": "socks-out"}}"#.to_string(),
                    String::new(),
                )
            };
            let json = format!(
                r#"{{"outbounds": [
                    {{"protocol": "trojan", "tag": "trojan-out",
                      "settings": {{"address": "127.0.0.1", "port": {echo_port}, "password": "test-pass-12345"}}{stream_json}{proxy_json}}},
                    {{"protocol": "socks", "tag": "socks-out",
                      "settings": {{"address": "127.0.0.1", "port": {socks_port}}}}}
                ]}}"#
            );
            let cfg = xray_conf::Config::from_json_str(&json).unwrap();
            let built = cfg.build().unwrap();

            let ohm = SimpleOhm::new();
            // 质量门 (i) 仍把 `register_outbounds` 归为槽写入站点（历史模型）；实例钩子
            // 已改挂本表（bd q1p5z），拨号阶段不再依赖这把进程级锁。
            with_dialer_proxy_hook_lock(|| {
                register_outbounds(&built, &ohm, None, None, None, None, None)
            })
            .unwrap();
            let handler = ohm.get_handler("trojan-out").expect("trojan-out registered");

            let (up_r, mut up_w) =
                xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
            let (mut dn_r, dn_w) =
                xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
            let link = xray_transport::link::Link::new(
                Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
                Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
            );
            // 最终目标（进入 trojan 头，socks 层不可见——socks 只见 trojan 服务器地址）
            let dest = Destination::new(
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(80),
                Network::TCP,
            );
            // bd q1p5z：本实例钩子经 task-local 作用域绑定（生产 dispatcher 的
            // 每连接 dispatch scope 同形）——不再依赖进程级单槽，无需测试同锁。
            let fut = xray_transport::system_dialer::DIALER_PROXY
                .scope(ohm.dialer_proxy_hook(), handler.dispatch(&dest, link));
            tokio::spawn(async move {
                let _ = fut.await;
            });

            let payload = b"dialer-proxy-e2e";
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(payload);
            up_w.write_multi_buffer(mb).await.unwrap();

            // 读回显：echo 会把 trojan 头 + payload 原样反射回来
            let mut acc: Vec<u8> = Vec::new();
            let echoed = loop {
                if acc.windows(payload.len()).any(|w| w == payload) {
                    break true;
                }
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    dn_r.read_multi_buffer(),
                )
                .await
                {
                    Ok(Ok(chunk)) => acc.extend_from_slice(&chunk.to_vec()),
                    _ => break false,
                }
            };
            assert!(
                echoed,
                "transportLayer={use_transport_layer}: payload should echo via proxy chain"
            );

            // 「经代理而非直连」判别：socks5 服务器必须见到 CONNECT → echo 端口
            let rec = recorded.lock();
            assert!(
                rec.iter().any(|(_, p)| *p == echo_port),
                "transportLayer={use_transport_layer}: socks outbound should see CONNECT to echo:{echo_port}, got {rec:?}"
            );
        }
    }

    /// e2e（mcq5/#6742）：freedom 配 finalRules block-all + 链式出站
    /// （`proxySettings.transportLayer: true` → 装配期折算成
    /// `sockopt.dialerProxy`，Go xray.go:316-327）→ finalRules 不生效
    /// （freedom 非最终出站，Go freedom.go:193-198 Init 早退 + :263-265
    /// defaultRule=nil），流量经链路正常到达目标。
    ///
    /// 裸 `proxySettings.tag`（应用层链）形态已移除（bd jwg8y，Go 26.10.17 拒启）——
    /// 只剩 transportLayer 一条链路径。
    #[tokio::test]
    async fn freedom_final_rules_ignored_when_chained_via_dialer_proxy() {
        use xray_buf::multi::MultiBuffer;

        // 回显等待是事件驱动的（窗口里出现 payload 即结束），下面这个上界只当 hang 守卫：
        // 本路径全在 127.0.0.1 回环（IP 字面量，无 DNS、无 dial 回退），一跳往返
        // 远小于 1 s，无任何「5 s」语义；原 5 s 紧界在全仓并行负载下被调度抖动
        // 打穿（bd 6wqg2/ytx6i）。30 s 取本 crate e2e 的最宽口径（`functions.rs` 上界）。
        const ECHO_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

        for use_transport_layer in [false, true] {
            let echo_port = spawn_echo().await;
            let (socks_port, recorded) = spawn_socks5_recorder().await;

            let (proxy_json, stream_json) = if use_transport_layer {
                (
                    r#", "proxySettings": {"tag": "socks-out", "transportLayer": true}"#
                        .to_string(),
                    String::new(),
                )
            } else {
                (
                    String::new(),
                    r#", "streamSettings": {"sockopt": {"dialerProxy": "socks-out"}}"#.to_string(),
                )
            };
            let json = format!(
                r#"{{"outbounds": [
                    {{"protocol": "freedom", "tag": "freedom-out",
                      "settings": {{"firewall": [{{"action": "block"}}]}}{proxy_json}{stream_json}}},
                    {{"protocol": "socks", "tag": "socks-out",
                      "settings": {{"address": "127.0.0.1", "port": {socks_port}}}}}
                ]}}"#
            );
            let cfg = xray_conf::Config::from_json_str(&json).unwrap();
            let built = cfg.build().unwrap();

            let ohm = SimpleOhm::new();
            // 质量门 (i) 仍把 `register_outbounds` 归为槽写入站点（历史模型）；实例钩子
            // 已改挂本表（bd q1p5z），拨号阶段不再依赖这把进程级锁。
            with_dialer_proxy_hook_lock(|| {
                register_outbounds(&built, &ohm, None, None, None, None, None)
            })
            .unwrap();
            let handler = ohm.get_handler("freedom-out").expect("freedom-out registered");

            let (up_r, mut up_w) =
                xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
            let (mut dn_r, dn_w) =
                xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
            let link = xray_transport::link::Link::new(
                Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
                Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
            );
            let dest = Destination::new(
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(echo_port),
                Network::TCP,
            );
            // bd q1p5z：本实例钩子经 task-local 作用域绑定（同生产 dispatch scope）。
            let fut = xray_transport::system_dialer::DIALER_PROXY
                .scope(ohm.dialer_proxy_hook(), handler.dispatch(&dest, link));
            tokio::spawn(async move {
                let _ = fut.await;
            });

            let payload = b"freedom-chain-e2e";
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(payload);
            up_w.write_multi_buffer(mb).await.unwrap();

            let wait_started = std::time::Instant::now();
            let echo = tokio::time::timeout(ECHO_WAIT, async {
                let mut acc: Vec<u8> = Vec::new();
                while !acc.windows(payload.len()).any(|w| w == payload) {
                    // 回读错误（如链路提前关闭 = EOF）单独成臂，别与超时混报（bd ytx6i）
                    let chunk = dn_r.read_multi_buffer().await.unwrap_or_else(|e| {
                        panic!(
                            "transportLayer={use_transport_layer}: read failed before echo \
                             completed ({e}), accumulated {} bytes",
                            acc.len()
                        )
                    });
                    acc.extend_from_slice(&chunk.to_vec());
                }
            })
            .await;
            assert!(
                echo.is_ok(),
                "transportLayer={use_transport_layer}: echo timeout after {:?} (bound {ECHO_WAIT:?}), \
                 payload never came back through the chain despite block-all finalRules",
                wait_started.elapsed()
            );

            // 「经链路而非直连」判别：socks5 服务器必须见到 CONNECT → echo 端口
            let rec = recorded.lock();
            assert!(
                rec.iter().any(|(_, p)| *p == echo_port),
                "transportLayer={use_transport_layer}: socks outbound should see CONNECT to echo:{echo_port}, got {rec:?}"
            );
        }
    }

    // ========== DnsDispatchBridge e2e（bd 8hl） ==========

    /// 构造最小 DNS 查询（Header + Question）。
    fn dns_make_query(id: u16, domain: &str, q_type: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        buf.extend_from_slice(&[0; 6]); // AN/NS/AR
        for label in domain.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&q_type.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes()); // IN
        buf
    }

    /// mock UDP DNS server：记录收到的原始 query，回固定响应。
    async fn spawn_dns_udp_mock(
        response: Vec<u8>,
        captured: Arc<parking_lot::Mutex<Option<Vec<u8>>>>,
    ) -> std::net::SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            if let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                *captured.lock() = Some(buf[..n].to_vec());
                let _ = sock.send_to(&response, peer).await;
            }
        });
        addr
    }

    /// DnsService（含 fakedns client）——Hijack 动作 e2e 用。
    fn make_fakedns_service(client_tag: &str) -> Arc<xray_app_dns::server::DnsService> {
        use xray_app_dns::{
            fakedns::Holder,
            nameserver::{Server, fakedns::FakeDnsServer},
        };

        let fake: Box<dyn Server> = Box::new(FakeDnsServer::new(Holder::new_default().unwrap()));
        make_dns_service(client_tag, fake)
    }

    /// DnsService 单一上游 `server`（其余固定：UseIp / 串行查询 / 无静态 hosts）。
    fn make_dns_service(
        client_tag: &str,
        server: Box<dyn xray_app_dns::nameserver::Server>,
    ) -> Arc<xray_app_dns::server::DnsService> {
        use xray_app_dns::nameserver::{Client, NameServerConfig};

        let ns = NameServerConfig { tag: client_tag.to_string(), ..Default::default() };
        let client = Client::new(ns, xray_app_dns::config::IpOption::all(), server).unwrap();
        Arc::new(xray_app_dns::server::DnsService::new(xray_app_dns::server::DnsServiceConfig {
            client_ip: Vec::new(),
            query_strategy: xray_app_dns::config::QueryStrategy::UseIp,
            tag: "test-dns".into(),
            hosts: xray_app_dns::hosts::StaticHosts::new(Vec::new()).unwrap(),
            clients: vec![Arc::new(client)],
            disable_fallback: false,
            disable_fallback_if_match: false,
            enable_parallel_query: false,
            disable_cache: false,
            serve_stale: false,
            serve_expired_ttl: 0,
            use_system_hosts: false,
            domain_matcher: None,
            matcher_infos: Vec::new(),
            script: None,
        }))
    }

    fn test_dns_resolver() -> DnsResolver {
        DnsResolver::Client(Arc::new(xray_features::dns::DefaultDnsFeature))
    }

    /// 恒失败的上游 nameserver（bd lvjw1：非 EmptyResponse/RCodeError 失败）。
    struct FailingNameServer;

    impl xray_app_dns::nameserver::Server for FailingNameServer {
        fn name(&self) -> &str {
            "failing-upstream"
        }

        fn is_disable_cache(&self) -> bool {
            false
        }

        fn query_ip<'a>(
            &'a self,
            _domain: &'a str,
            _option: xray_app_dns::config::IpOption,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = std::result::Result<
                            (Vec<std::net::IpAddr>, u32),
                            xray_app_dns::error::DnsError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Err(xray_app_dns::error::DnsError::RecordNotFound) })
        }
    }

    /// 捕获 general 通道落样（bd lvjw1 留痕断言）。
    struct GeneralCaptureSink {
        lines: Arc<parking_lot::Mutex<Vec<String>>>,
    }

    impl xray_common::log::ChannelSink for GeneralCaptureSink {
        fn channel(&self) -> xray_common::log::Channel {
            xray_common::log::Channel::General
        }

        fn level(&self) -> xray_common::log::LevelFilter {
            xray_common::log::LevelFilter::Trace
        }

        fn write(&self, _level: xray_common::log::Level, _target: &str, message: &str) {
            self.lines.lock().push(message.to_string());
        }

        fn dropped_lines(&self) -> u64 {
            0
        }
    }

    /// rCode 0 且非 EmptyResponse 的错误由代理层留痕（Go proxy/dns/dns.go:334-337）。
    struct OtherFailDnsClient;

    #[async_trait::async_trait]
    impl xray_features::dns::DnsClient for OtherFailDnsClient {
        async fn lookup_ip(
            &self,
            _domain: &str,
            _option: xray_features::dns::IpOption,
        ) -> Result<(Vec<std::net::IpAddr>, u32), xray_features::dns::DnsError> {
            Err(xray_features::dns::DnsError::Other("record not found".into()))
        }
    }

    /// bd lvjw1：hijack 的上游查询失败必须留痕（Go dns.go:334-337 `LogInfoInner`）。
    ///
    /// 修前 `Ok((_, _)) | Err(_) => None` 全程零日志，现场只见 DNS 无响应直到超时。
    ///
    /// 全局 General 槽是一次性单例（无注销面）：整包联跑时若已被生产 sink（app-log，
    /// 任一 `Instance::start` 装表）占用，本用例在**全新进程**里用 `current_exe` 重跑
    /// 自己（专用 env，子进程只选本测试）——子进程 General 槽空闲，留样断言始终真实
    /// 执行，不再出现「槽被占 ⇒ 直接 return = 零断言通过」（bd 00ndh）。留样按本用例
    /// 域名过滤，并行用例经同一 General sink 落的其它行不混入。
    #[tokio::test]
    async fn hijack_ip_query_failure_is_logged() {
        const CHILD_ENV: &str = "XRAY_CORE_HIJACK_LOG_CHILD";
        const TEST_NAME: &str = "outbound::tests::hijack_ip_query_failure_is_logged";

        let assert_logged = |lines: &Arc<parking_lot::Mutex<Vec<String>>>| {
            let seen: Vec<String> = lines
                .lock()
                .iter()
                .filter(|line| line.contains("ip query:") && line.contains("failing.example.com"))
                .cloned()
                .collect();
            assert_eq!(seen.len(), 1, "失败必须留痕恰一条: {seen:?}");
            assert!(seen[0].contains("failing.example.com"), "告警要带域名: {}", seen[0]);
            assert!(seen[0].contains("record not found"), "错误分类不丢: {}", seen[0]);
        };

        let lines = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let own_sink = xray_common::log::register_channel(Arc::new(GeneralCaptureSink {
            lines: Arc::clone(&lines),
        }))
        .is_ok();

        if own_sink {
            // rCode 0 且非 EmptyResponse 的错误走代理层留痕（Go proxy/dns/dns.go:334-337）。
            // Service 路径的 all RecordNotFound 在 v26.12.22 已归并为 SERVFAIL，
            // 故此处用 Client 路径直接注入 Other 错误验证日志分支。
            let resolver = DnsResolver::Client(Arc::new(OtherFailDnsClient));
            let query = dns_make_query(0x1234, "failing.example.com", 1);
            assert!(
                handle_ip_query(&query, &resolver).await.is_none(),
                "失败路径仍不回包（Go 语义不变）"
            );
            assert_logged(&lines);
            return;
        }

        assert!(std::env::var_os(CHILD_ENV).is_none(), "子进程内 General 槽仍被占用，无法验证留样");
        let exe = std::env::current_exe().expect("current_exe");
        let output = std::process::Command::new(exe)
            .args(["--exact", TEST_NAME, "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output()
            .expect("spawn isolated child test process");
        assert!(
            output.status.success(),
            "隔离子进程失败（留样断言必须真实通过）：\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "子进程未执行本用例（filter 失配 = 假绿）:\n{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    /// Go ca37c21c：全部 nameserver 返回 RecordNotFound 时 mergeQueryErrors 产
    /// `RCodeServerFailure(2)`，代理层按 RCode 回 SERVFAIL 响应（不再静默丢包）。
    #[tokio::test]
    async fn hijack_ip_query_all_servers_not_found_returns_servfail() {
        let svc = make_dns_service("failing-upstream", Box::new(FailingNameServer));
        let resolver = DnsResolver::Service(svc);
        let query = dns_make_query(0x1234, "failing.example.com", 1);
        let resp = handle_ip_query(&query, &resolver)
            .await
            .expect("all RecordNotFound must produce SERVFAIL response");
        assert_eq!(resp[3] & 0x0F, 2, "RCodeServerFailure(2)");
    }

    /// dispatch bridge 并返回 (up_writer, dn_reader)。
    fn spawn_dns_bridge(
        bridge: &DnsDispatchBridge,
        dest: &Destination,
        access: Option<xray_app_dispatcher::default::AccessContext>,
    ) -> (Box<dyn xray_buf::io::Writer>, Box<dyn xray_buf::io::Reader>) {
        let (up_r, up_w) = xray_buf::pipe::new();
        let (dn_r, dn_w) = xray_buf::pipe::new();
        let link = Link::new(
            Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
            Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
        );
        match access {
            Some(ctx) => {
                let fut = bridge.dispatch_with_access(dest, link, ctx);
                tokio::spawn(async move {
                    let _ = fut.await;
                });
            },
            None => {
                let fut = bridge.dispatch(dest, link);
                tokio::spawn(async move {
                    let _ = fut.await;
                });
            },
        }
        (
            Box::new(up_w) as Box<dyn xray_buf::io::Writer>,
            Box::new(dn_r) as Box<dyn xray_buf::io::Reader>,
        )
    }

    /// 往 UDP link 写一帧 XUDP New 帧包住 DNS 报文。
    ///
    /// link 契约 = `UdpDispatchSession::send_packet`（`xray-app-dispatcher/src/
    /// udp_session.rs`）：流上流动的是**帧**，裸报文只出现在帧 payload 里。
    /// 修前本 helper 直接把裸报文写进 link，测试复制了产品侧的错误契约
    /// （D12：单测全绿 + 生产零应答）。
    async fn write_udp_query(
        w: &mut Box<dyn xray_buf::io::Writer>,
        dest: &Destination,
        payload: &[u8],
    ) {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_xudp::packet::PacketWriter;

        let mut frames = Vec::new();
        let mut pw = PacketWriter::new(&mut frames, dest.clone(), [0u8; 8]);
        pw.write_packet(payload).expect("encode XUDP query frame");
        drop(pw);
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frames);
        w.write_multi_buffer(mb).await.expect("write XUDP query frame");
    }

    /// 从 UDP link 读回一帧响应并按帧解出 `(来源, DNS 报文)`。
    ///
    /// 契约 = `UdpDispatchSession::recv_packet`：响应流是帧流，裸报文 = 坏帧。
    async fn read_udp_response(r: &mut Box<dyn xray_buf::io::Reader>) -> (Destination, Vec<u8>) {
        use xray_buf::io::Reader as _;
        use xray_xudp::packet::{PacketError, PacketReader};

        let mut accum: Vec<u8> = Vec::new();
        loop {
            let (parsed, consumed) = {
                let mut cursor = std::io::Cursor::new(&accum[..]);
                let mut pr = PacketReader::new(&mut cursor);
                (pr.read_packet(), cursor.position() as usize)
            };
            match parsed {
                Ok(Some(pkt)) => {
                    accum.drain(..consumed);
                    let (data, target) = pkt.into_parts();
                    return (target.expect("response frame must carry source target"), data);
                },
                Ok(None) => {},
                Err(PacketError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {},
                Err(e) => panic!("response link carries a non-XUDP frame: {e}"),
            }
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
                .await
                .expect("timeout waiting response frame")
                .expect("read response frame");
            assert!(!n.is_empty(), "response link closed before a full frame");
            accum.extend_from_slice(&n.to_vec());
        }
    }

    // ===== alwc：dns outbound settings Go 方言（解析层单测）=====

    /// Go `DNSOutboundConfig` 全键样例（对齐 Go dns_proxy_test.go:35-44 形态）→
    /// 运行时 Config 逐字段落位；并打印结构 dump（报告取证，--nocapture）。
    #[test]
    fn dns_go_dialect_full_config_parses_and_dumps() {
        use xray_proto::xray::common::net::ip_or_domain::Address as IoD;
        let config = build_dns_outbound_config(
            br#"{
                "rules": [{
                    "action": "direct",
                    "qType": "1,3,23-24",
                    "domain": ["domain:example.com", "full:api.example.com"]
                }, {
                    "action": "hijack",
                    "qType": 53
                }],
                "rewriteNetwork": "tcp",
                "rewriteAddress": "8.8.8.8",
                "rewritePort": 5353,
                "userLevel": 2
            }"#,
        )
        .unwrap();
        println!("dns outbound Go dialect config dump:\n{config:#?}");
        assert_eq!(config.user_level, 2);
        let rw = config.rewrite_server.expect("rewrite server set");
        assert_eq!(rw.network, 2); // Network_TCP
        assert_eq!(rw.port, 5353);
        assert_eq!(
            rw.address.as_ref().and_then(|a| a.address.as_ref()),
            Some(&IoD::Ip(vec![8, 8, 8, 8]))
        );
        assert_eq!(config.rule.len(), 2);
        let r0 = &config.rule[0];
        assert_eq!(r0.action, xray_proxy_dns::RuleAction::Direct);
        assert_eq!(r0.q_type, vec![1, 3, 23, 24], "PortList range 23-24 must expand");
        assert_eq!(r0.domain.len(), 2);
        // "domain:example.com" → proto Domain{type: Domain(2), value}
        match r0.domain[0].value.as_ref().unwrap() {
            xray_proto::xray::common::geodata::domain_rule::Value::Custom(d) => {
                assert_eq!(d.r#type, 2);
                assert_eq!(d.value, "example.com");
            },
            v => panic!("expected custom domain rule, got {v:?}"),
        }
        let r1 = &config.rule[1];
        assert_eq!(r1.action, xray_proxy_dns::RuleAction::Hijack);
        assert_eq!(r1.q_type, vec![53]);
    }

    /// Go `StringList` 单字符串按逗号拆分（infra/conf/common.go:17-34）：
    /// `"domain": "keyword:example,full:a.com"` → 两条规则。
    #[test]
    fn dns_go_domain_string_list_comma_splits() {
        let config = build_dns_outbound_config(
            br#"{"rules": [{"action": "return", "rCode": 5, "domain": "keyword:example,full:a.com"}]}"#,
        )
        .unwrap();
        assert_eq!(config.rule.len(), 1);
        assert_eq!(config.rule[0].domain.len(), 2, "comma split must yield 2 rules");
        match config.rule[0].domain[1].value.as_ref().unwrap() {
            xray_proto::xray::common::geodata::domain_rule::Value::Custom(d) => {
                assert_eq!(d.r#type, 3, "full: prefix → Full type");
                assert_eq!(d.value, "a.com");
            },
            v => panic!("expected custom domain rule, got {v:?}"),
        }
    }

    /// legacy 别名 `network`/`address`/`port` 非空/非零覆盖 rewrite*（Go
    /// dns_proxy.go:74-82）；rewriteServer 对象（Rust 方言）逐项再覆盖。
    #[test]
    fn dns_go_legacy_aliases_override_rewrite_keys() {
        use xray_proto::xray::common::net::ip_or_domain::Address as IoD;
        let config = build_dns_outbound_config(
            br#"{
                "rewriteNetwork": "udp", "network": "tcp",
                "rewritePort": 1, "port": 5353,
                "rewriteAddress": "9.9.9.9", "address": "dns.example.com"
            }"#,
        )
        .unwrap();
        let rw = config.rewrite_server.expect("rewrite set");
        assert_eq!(rw.network, 2, "legacy network must override rewriteNetwork");
        assert_eq!(rw.port, 5353, "legacy port must override rewritePort");
        assert_eq!(
            rw.address.as_ref().and_then(|a| a.address.as_ref()),
            Some(&IoD::Domain("dns.example.com".into()))
        );

        // 纯 Rust 方言对象不回归：network 缺省 0、字符串地址走 Domain。
        let config = build_dns_outbound_config(
            br#"{"rewriteServer": {"network": "udp", "address": "1.1.1.1", "port": 53}}"#,
        )
        .unwrap();
        let rw = config.rewrite_server.expect("rewrite set");
        assert_eq!(rw.network, 3); // Network_UDP
        assert_eq!(rw.port, 53);
        assert_eq!(
            rw.address.as_ref().and_then(|a| a.address.as_ref()),
            Some(&IoD::Ip(vec![1, 1, 1, 1]))
        );
    }

    /// legacy `nonIPQuery`/`blockTypes` 迁移路径（Go buildLegacyDNSPolicy
    /// dns_proxy.go:120-168）：drop/skip/reject 三种模式的规则序列。
    #[test]
    fn dns_go_legacy_non_ip_query_builds_policy() {
        // drop：[Drop(blockTypes), Hijack(1,28), Drop]
        let config =
            build_dns_outbound_config(br#"{"nonIPQuery": "drop", "blockTypes": [65, 28]}"#)
                .unwrap();
        assert_eq!(config.rule.len(), 3);
        assert_eq!(config.rule[0].action, xray_proxy_dns::RuleAction::Drop);
        assert_eq!(config.rule[0].q_type, vec![65, 28]);
        assert_eq!(config.rule[1].action, xray_proxy_dns::RuleAction::Hijack);
        assert_eq!(config.rule[1].q_type, vec![1, 28]);
        assert_eq!(config.rule[2].action, xray_proxy_dns::RuleAction::Drop);

        // reject：兜底规则 Return+RCode5。
        let config = build_dns_outbound_config(br#"{"nonIPQuery": "reject"}"#).unwrap();
        assert_eq!(config.rule.len(), 2);
        let last = config.rule.last().unwrap();
        assert_eq!(last.action, xray_proxy_dns::RuleAction::Return);
        assert_eq!(last.r_code, 5);

        // skip：兜底规则 Direct。
        let config = build_dns_outbound_config(br#"{"nonIPQuery": "skip"}"#).unwrap();
        assert_eq!(config.rule.last().unwrap().action, xray_proxy_dns::RuleAction::Direct);
    }

    /// legacy 与 rules 混用 → 拒（Go dns_proxy.go:99-102 文案）。
    #[test]
    fn dns_go_legacy_mixed_with_rules_errors() {
        let err = build_dns_outbound_config(
            br#"{"rules": [{"action": "direct", "qType": 65}], "blockTypes": [65]}"#,
        )
        .unwrap_err();
        assert!(
            err.contains("legacy nonIPQuery and blockTypes cannot be mixed with rules"),
            "got: {err}"
        );
    }

    /// Go 硬错面：未知 action / rCode 越界 / qType 越界 / 类型不匹配。
    #[test]
    fn dns_go_strict_errors() {
        // 未知 action（Go "unknown action: "）。
        let err = build_dns_outbound_config(br#"{"rules": [{"action": "trais", "qType": 1}]}"#)
            .unwrap_err();
        assert!(err.contains("unknown action: trais"), "got: {err}");
        // rCode 越界（Go "rCode out of range: "）。
        let err =
            build_dns_outbound_config(br#"{"rules": [{"action": "return", "rCode": 65536}]}"#)
                .unwrap_err();
        assert!(err.contains("rCode out of range: 65536"), "got: {err}");
        // qType 数字越界（Go PortFromInt：>65535 报错）。
        let err = build_dns_outbound_config(br#"{"rules": [{"action": "drop", "qType": 70000}]}"#)
            .unwrap_err();
        assert!(err.contains("invalid port"), "got: {err}");
        // 类型不匹配（Go unmarshal error）。
        let err = build_dns_outbound_config(br#"{"rewritePort": "53"}"#).unwrap_err();
        assert!(err.contains("rewritePort must be an integer"), "got: {err}");
    }

    /// GH #282：`rules`/`rule` 键在场但类型不符必须拒启并点名（旧实现 `let
    /// Some(Value::Array(..)) else { continue }` 静默跳过 ⇒ 无条规则 = Direct 全匹配）。
    #[test]
    fn dns_rules_type_mismatch_is_rejected() {
        let err = build_dns_outbound_config(br#"{"rules": "x"}"#).unwrap_err();
        assert!(err.contains("rules must be an array"), "got: {err}");

        let err = build_dns_outbound_config(br#"{"rules": [1]}"#).unwrap_err();
        assert!(err.contains("rules[0] must be an object"), "got: {err}");

        let err = build_dns_outbound_config(br#"{"rule": {}}"#).unwrap_err();
        assert!(err.contains("rule must be an array"), "got: {err}");

        // `null` = Go nil slice，等价缺省，不拒。
        let cfg = build_dns_outbound_config(br#"{"rules": null}"#).expect("null rules == absent");
        assert!(cfg.rule.is_empty());
    }

    /// alwc 验收 ③：未知键产生真实 tracing warn（WarnCapture 模式取自 xray-tls）；
    /// 已知键（双侧方言）不误报。
    #[test]
    fn dns_unknown_key_warns_with_names() {
        #[derive(Clone, Default)]
        struct WarnCapture(Arc<parking_lot::Mutex<Vec<String>>>);
        impl tracing::Subscriber for WarnCapture {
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

        let capture = WarnCapture::default();
        tracing::subscriber::with_default(capture.clone(), || {
            build_dns_outbound_config(br#"{"rules": [], "rewiteServer": {}}"#).unwrap();
        });
        let warns = capture.0.lock();
        for w in warns.iter() {
            // e2e 取证（--nocapture）：真实 warn 文本。
            println!("[e2e] warn: {w}");
        }
        assert!(
            warns.iter().any(|w| w.contains(r#"["rewiteServer"]"#)),
            "unknown key must warn, got: {warns:?}"
        );

        // 双方言已知键不误报。
        let capture = WarnCapture::default();
        tracing::subscriber::with_default(capture.clone(), || {
            build_dns_outbound_config(
                br#"{"rule": [], "rules": [], "rewriteServer": {}, "userLevel": 1, "nonIPQuery": "drop", "blockTypes": [1]}"#,
            )
            .unwrap_err(); // nonIPQuery + rules 混用报错，但 warn 判定不受影响
        });
        assert!(capture.0.lock().is_empty(), "known keys must not warn");
    }

    /// e2e：UDP Direct 规则 → 原样 query 转发到上游 → 响应回客户端。
    #[tokio::test]
    async fn dns_udp_direct_forwards_raw_roundtrip() {
        let upstream_resp = dns_make_query(0x7777, "example.com", 1); // 原样回显即可
        let captured: Arc<parking_lot::Mutex<Option<Vec<u8>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let addr = spawn_dns_udp_mock(upstream_resp.clone(), captured.clone()).await;

        // Direct 规则（qType A）。
        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}]}"#,
            std::time::Duration::from_secs(300),
        )
        .unwrap();
        let bridge = DnsDispatchBridge::new(
            "dns-out",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest =
            Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(addr.port()));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x1234, "example.com", 1);
        write_udp_query(&mut up_w, &dest, &query).await;

        let (source, resp) = read_udp_response(&mut dn_r).await;
        assert_eq!(source, dest, "响应帧来源 = 请求目标");
        assert_eq!(resp, upstream_resp);
        // 上游收到原样 query（未重新编码，且帧头已剥）。
        assert_eq!(captured.lock().clone(), Some(query));
    }

    /// e2e：默认（无规则）A 查询 → Hijack → DnsService(fakedns) → fake IP 响应。
    #[tokio::test]
    async fn dns_udp_default_a_hijacks_via_fakedns() {
        let svc = make_fakedns_service("fake-in");
        let handler =
            parse_dns_outbound_config(b"{}", std::time::Duration::from_secs(300)).unwrap();
        let bridge = DnsDispatchBridge::new(
            "dns-out",
            handler,
            DnsResolver::Service(svc),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        // dest 无所谓（Hijack 不转发）。
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x4242, "fakedns.example.com", 1); // A
        write_udp_query(&mut up_w, &dest, &query).await;

        let (_, resp) = read_udp_response(&mut dn_r).await;
        // Header：id 回显 + QR=1。
        assert_eq!(&resp[0..2], &0x4242u16.to_be_bytes());
        assert_eq!(resp[2] & 0x80, 0x80, "response bit");
        assert_eq!(resp[3] & 0x0F, 0, "rcode 0");
        // ANCOUNT=1（fake IP 一条）。
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
    }

    /// bd 4jyhm：MuxBridge::dispatch_with_access——UDP 目标 + 入站源时
    /// carrier New 帧必须携带 XUDP GlobalID（Go client.go:271
    /// `xudp.GetGlobalID(ctx)` 语义）；TCP 目标退化为无源 dispatch。
    #[tokio::test]
    async fn mux_bridge_dispatch_with_access_carries_global_id_for_udp() {
        use tokio::io::AsyncWriteExt as _;
        use xray_buf::io::Reader as _;
        // ---- 捕获 carrier 字节的假 underlying（DialingWorkerFactory 拨号落点）----
        #[derive(Debug)]
        struct CaptureUnderlying {
            captured: Arc<parking_lot::Mutex<Vec<u8>>>,
        }
        impl DispatchHandler for CaptureUnderlying {
            fn tag(&self) -> &str {
                "capture-underlying"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
                let captured = Arc::clone(&self.captured);
                Box::pin(async move {
                    let mut r = xray_buf::reader::BufferedReader::new(link.reader);
                    loop {
                        match r.read_multi_buffer().await {
                            Ok(mb) if !mb.is_empty() => {
                                let mut c = captured.lock();
                                for b in mb.iter() {
                                    c.extend_from_slice(b.bytes());
                                }
                            },
                            _ => break,
                        }
                    }
                })
            }
        }

        #[allow(unused_variables)] // 存量清零批次
        let (bridge, slot) = MuxBridge::new("mux-gid", 4);
        let captured: Arc<parking_lot::Mutex<Vec<u8>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        bridge.set_underlying(Arc::new(CaptureUnderlying { captured: Arc::clone(&captured) }));

        // 子会话 link：client 侧首包 "probe" 随 New 帧下发。
        let (mut child_client, child_server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(child_server);
        let link = Link::new(xray_buf::io::new_reader(sr), xray_buf::io::new_writer(sw));
        child_client.write_all(b"probe").await.unwrap();

        let dest =
            Destination::udp(Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), Port::new(53));
        // bd kol4a：GlobalID 派生按 Go 入站白名单判定——用例以白名单族 "socks" 表达
        // 「生产 relay（handle_udp_associate）接线后的形态」。
        let access = xray_app_dispatcher::default::AccessContext {
            from: "10.0.0.9:5555".to_string(),
            inbound_name: "socks".to_string(),
            ..Default::default()
        };
        // session done 永不等来（无回程），spawn 丢后半程——只关心 carrier 字节。
        // Go ce074ce5：旧 `XRAY_CONE_DISABLED`/`xray.cone.disabled` 已移除，cone 恒开；
        // 构造调用期间把两个旧 env 名都设 `"true"`，GlobalID 仍必须派生（旧实现会归零）。
        let fut = {
            let keys = ["xray.cone.disabled", "XRAY_CONE_DISABLED"];
            struct Restore([(&'static str, Option<std::ffi::OsString>); 2]);
            impl Drop for Restore {
                fn drop(&mut self) {
                    // SAFETY: 测试同步窗口内恢复 env，不把测试态泄漏给同进程其它测试
                    unsafe {
                        for (k, v) in &mut self.0 {
                            match v.take() {
                                Some(v) => std::env::set_var(k, v),
                                None => std::env::remove_var(k),
                            }
                        }
                    }
                }
            }
            let _restore = Restore(keys.map(|k| (k, std::env::var_os(k))));
            // SAFETY: 同上；写窗口仅覆盖同步的 dispatch_with_access 调用
            unsafe {
                for k in keys {
                    std::env::set_var(k, "true");
                }
            }
            bridge.dispatch_with_access(&dest, link, access)
        };
        let task = tokio::spawn(fut);

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let snap = captured.lock().clone();
                if snap.len() > 6 {
                    let meta_len = u16::from_be_bytes([snap[0], snap[1]]) as usize;
                    if snap.len() >= 2 + meta_len {
                        break snap;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("carrier New frame within timeout");

        let snap = captured.lock().clone();
        let meta_len = u16::from_be_bytes([snap[0], snap[1]]) as usize;
        let (meta, _) = xray_mux::frame::FrameMetadata::read_from_bytes(&snap[..2 + meta_len])
            .expect("parse New frame meta");
        let expected_gid = xray_xudp::global_id(&xray_xudp::GlobalIdInput {
            source: "udp:10.0.0.9:5555".to_string(),
            source_network: xray_common::net::network::Network::UDP,
            cone: true,
            inbound: "socks".to_string(),
        });
        assert_ne!(expected_gid, [0u8; 8]);
        assert_eq!(
            meta.global_id(),
            Some(&expected_gid),
            "UDP New frame must carry source-derived GlobalID"
        );
        task.abort();
    }

    /// bd 4jyhm 对称面：TCP 目标不携带 GlobalID（Go GetGlobalID 仅 UDP 源）。
    #[tokio::test]
    async fn mux_bridge_dispatch_with_access_tcp_has_no_global_id() {
        use tokio::io::AsyncWriteExt as _;
        use xray_buf::io::Reader as _;
        #[derive(Debug)]
        struct CaptureUnderlying {
            captured: Arc<parking_lot::Mutex<Vec<u8>>>,
        }
        impl DispatchHandler for CaptureUnderlying {
            fn tag(&self) -> &str {
                "capture-underlying-tcp"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
                let captured = Arc::clone(&self.captured);
                Box::pin(async move {
                    let mut r = xray_buf::reader::BufferedReader::new(link.reader);
                    loop {
                        match r.read_multi_buffer().await {
                            Ok(mb) if !mb.is_empty() => {
                                let mut c = captured.lock();
                                for b in mb.iter() {
                                    c.extend_from_slice(b.bytes());
                                }
                            },
                            _ => break,
                        }
                    }
                })
            }
        }

        #[allow(unused_variables)] // 存量清零批次
        let (bridge, slot) = MuxBridge::new("mux-gid-tcp", 4);
        let captured: Arc<parking_lot::Mutex<Vec<u8>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        bridge.set_underlying(Arc::new(CaptureUnderlying { captured: Arc::clone(&captured) }));

        let (mut child_client, child_server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(child_server);
        let link = Link::new(xray_buf::io::new_reader(sr), xray_buf::io::new_writer(sw));
        child_client.write_all(b"probe").await.unwrap();

        let dest = Destination::new(
            Address::new_domain("example.com".to_string()),
            Port::new(443),
            xray_common::net::network::Network::TCP,
        );
        let access = xray_app_dispatcher::default::AccessContext {
            from: "10.0.0.9:5555".to_string(),
            ..Default::default()
        };
        let fut = bridge.dispatch_with_access(&dest, link, access);
        let task = tokio::spawn(fut);

        let snap = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let s = captured.lock().clone();
                if s.len() > 6 {
                    let meta_len = u16::from_be_bytes([s[0], s[1]]) as usize;
                    if s.len() >= 2 + meta_len {
                        break s;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("carrier New frame within timeout");

        let meta_len = u16::from_be_bytes([snap[0], snap[1]]) as usize;
        let (meta, _) = xray_mux::frame::FrameMetadata::read_from_bytes(&snap[..2 + meta_len])
            .expect("parse New frame meta");
        assert_eq!(meta.global_id(), None, "TCP New frame must not carry GlobalID");
        task.abort();
    }

    /// bd kol4a：入站协议白名单（Go `xudp.go:69-70`）——`from` 非空但
    /// `inbound_name` 不在白名单（此处以 "vless" 表达：Go vless UDP relay
    /// 恒零值）时 UDP New 帧不带 GlobalID。
    #[tokio::test]
    async fn mux_bridge_dispatch_with_access_non_whitelisted_inbound_has_no_global_id() {
        use tokio::io::AsyncWriteExt as _;
        use xray_buf::io::Reader as _;
        #[derive(Debug)]
        struct CaptureUnderlying {
            captured: Arc<parking_lot::Mutex<Vec<u8>>>,
        }
        impl DispatchHandler for CaptureUnderlying {
            fn tag(&self) -> &str {
                "capture-underlying-gid-vless"
            }

            fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
                let captured = Arc::clone(&self.captured);
                Box::pin(async move {
                    let mut r = xray_buf::reader::BufferedReader::new(link.reader);
                    loop {
                        match r.read_multi_buffer().await {
                            Ok(mb) if !mb.is_empty() => {
                                let mut c = captured.lock();
                                for b in mb.iter() {
                                    c.extend_from_slice(b.bytes());
                                }
                            },
                            _ => break,
                        }
                    }
                })
            }
        }

        let (bridge, _slot) = MuxBridge::new("mux-gid-vless", 4);
        let captured: Arc<parking_lot::Mutex<Vec<u8>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        bridge.set_underlying(Arc::new(CaptureUnderlying { captured: Arc::clone(&captured) }));

        let (mut child_client, child_server) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(child_server);
        let link = Link::new(xray_buf::io::new_reader(sr), xray_buf::io::new_writer(sw));
        child_client.write_all(b"probe").await.unwrap();

        let dest =
            Destination::udp(Address::ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), Port::new(53));
        let access = xray_app_dispatcher::default::AccessContext {
            from: "10.0.0.9:5555".to_string(),
            inbound_name: "vless".to_string(),
            ..Default::default()
        };
        let fut = bridge.dispatch_with_access(&dest, link, access);
        let task = tokio::spawn(fut);

        let snap = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let s = captured.lock().clone();
                if s.len() > 6 {
                    let meta_len = u16::from_be_bytes([s[0], s[1]]) as usize;
                    if s.len() >= 2 + meta_len {
                        break s;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("carrier New frame within timeout");

        let meta_len = u16::from_be_bytes([snap[0], snap[1]]) as usize;
        let (meta, _) = xray_mux::frame::FrameMetadata::read_from_bytes(&snap[..2 + meta_len])
            .expect("parse New frame meta");
        assert_eq!(
            meta.global_id(),
            None,
            "非白名单入站（vless）UDP New 帧不得携带 GlobalID（Go xudp.go:69-70）"
        );
        task.abort();
    }

    /// e2e：ownLink（inbound tag = nameserver client tag）→ 原样转发不劫持。
    #[tokio::test]
    async fn dns_udp_own_link_bypasses_rules() {
        let upstream_resp = dns_make_query(0x9999, "upstream.com", 1);
        let captured: Arc<parking_lot::Mutex<Option<Vec<u8>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let addr = spawn_dns_udp_mock(upstream_resp.clone(), captured.clone()).await;

        // 无规则（A 默认 Hijack）+ DnsService 带 client tag "self-loop"。
        let svc = make_fakedns_service("self-loop");
        let handler =
            parse_dns_outbound_config(b"{}", std::time::Duration::from_secs(300)).unwrap();
        let bridge = DnsDispatchBridge::new(
            "dns-out",
            handler,
            DnsResolver::Service(svc),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest =
            Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(addr.port()));

        let access = xray_app_dispatcher::default::AccessContext {
            inbound_tag: "self-loop".into(),
            ..Default::default()
        };
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, Some(access));

        let query = dns_make_query(0x5678, "raw.example.com", 1);
        write_udp_query(&mut up_w, &dest, &query).await;

        let (_, resp) = read_udp_response(&mut dn_r).await;
        // 响应来自 mock（非 fakedns），上游收到原样 query。
        assert_eq!(resp, upstream_resp);
        assert_eq!(captured.lock().clone(), Some(query));
    }

    /// e2e：Return 规则 + rCode 5 + TXT 查询 → REFUSED 响应（Go rejectNonIPQuery）。
    #[tokio::test]
    async fn dns_udp_return_rule_responds_rcode() {
        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"return","qType":[16],"rCode":5}]}"#,
            std::time::Duration::from_secs(300),
        )
        .unwrap();
        let bridge = DnsDispatchBridge::new(
            "dns-out",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x3141, "txt.example.com", 16); // TXT
        write_udp_query(&mut up_w, &dest, &query).await;

        let (_, resp) = read_udp_response(&mut dn_r).await;
        assert_eq!(&resp[0..2], &0x3141u16.to_be_bytes());
        assert_eq!(resp[2] & 0x80, 0x80, "response bit");
        assert_eq!(resp[3] & 0x0F, 5, "rcode REFUSED");
    }

    /// e2e（D12 回归钉）：**生产链路** `UdpDispatchSession` → `DnsDispatchBridge`。
    ///
    /// session 往 link 写 XUDP 帧、从 link 读 XUDP 帧；dns outbound 必须拆帧取
    /// payload（帧头不是 DNS 头）再装帧回包。修前 outbound 按裸报文读写 →
    /// 上游收到整条 46B 帧、回包裸写 → 客户端零应答，而 helper 版单测全绿
    /// （测试复制了错误契约 = 本 bug 的逃逸点）。
    /// 同会话连发两包：第二包必须照样往返（修前首包后即 `writer.shutdown()`）。
    #[tokio::test]
    async fn dns_udp_dispatch_session_framed_roundtrip() {
        // mock 上游：逐包回显查询本身，并记录每包收到的字节。
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let captured: Arc<parking_lot::Mutex<Vec<Vec<u8>>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let cap = Arc::clone(&captured);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                let datagram = buf[..n].to_vec();
                cap.lock().push(datagram.clone());
                let _ = upstream.send_to(&datagram, peer).await;
            }
        });

        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}]}"#,
            std::time::Duration::from_secs(300),
        )
        .unwrap();
        let bridge = DnsDispatchBridge::new(
            "dns-out",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(upstream_addr.port()),
        );

        let mut session = xray_app_dispatcher::UdpDispatchSession::new(Arc::new(bridge));
        let q1 = dns_make_query(0x5a1a, "first.session.test", 1);
        let q2 = dns_make_query(0x5a2b, "second.session.test", 1);
        for q in [&q1, &q2] {
            session.send_packet(&dest, q).await.expect("send XUDP query");
            let (source, resp) =
                tokio::time::timeout(std::time::Duration::from_secs(5), session.recv_packet())
                    .await
                    .expect("timeout waiting response")
                    .expect("recv_packet")
                    .expect("session must stay open across packets");
            assert_eq!(source, dest, "回包来源 = 请求目标");
            assert_eq!(&resp, q, "响应 payload 必须是裸 DNS 报文（帧已拆）");
        }
        // 上游每包收到的都是剥帧后的裸 DNS 报文（不是 46B 整帧）。
        assert_eq!(captured.lock().clone(), vec![q1, q2]);
    }

    /// 会话寿命（D12 风险项）：多包循环不得让 UDP 会话永活——空闲超过
    /// policy ConnectionIdle（此处注入 150ms）后 outbound 退出、link 关闭，
    /// 会话侧 `recv_packet` 收到 EOF。
    #[tokio::test]
    async fn dns_udp_session_closes_after_idle_timeout() {
        let svc = make_fakedns_service("fake-idle");
        let handler =
            parse_dns_outbound_config(b"{}", std::time::Duration::from_millis(150)).unwrap();
        let bridge = DnsDispatchBridge::new(
            "dns-out",
            handler,
            DnsResolver::Service(svc),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53));

        let mut session = xray_app_dispatcher::UdpDispatchSession::new(Arc::new(bridge));
        let query = dns_make_query(0x7210, "idle.example.com", 1);
        session.send_packet(&dest, &query).await.expect("send XUDP query");
        let (_, resp) =
            tokio::time::timeout(std::time::Duration::from_secs(5), session.recv_packet())
                .await
                .expect("timeout waiting response")
                .expect("recv_packet")
                .expect("session open");
        assert_eq!(resp[2] & 0x80, 0x80, "hijack response bit");

        // 空闲 > 150ms → outbound 读超时退出 → link 关闭。
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), session.recv_packet())
            .await
            .expect("idle session must close, not live forever");
        assert!(matches!(closed, Ok(None)), "idle session must see link EOF: {closed:?}");
    }

    /// e2e：TCP 双路 loop——Direct 规则经 TCP 上游多查询 pipeline 往返。
    #[tokio::test]
    async fn dns_tcp_direct_dual_loop_pipeline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_buf::{
            io::{Reader as _, Writer as _},
            multi::MultiBuffer,
        };

        // mock TCP DNS server：帧循环回显（改 id 尾字节区分）。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut pending = Vec::new();
            loop {
                let n = match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                pending.extend_from_slice(&buf[..n]);
                // 解帧回显。
                while pending.len() >= 2 {
                    let len = u16::from_be_bytes([pending[0], pending[1]]) as usize;
                    if pending.len() < 2 + len {
                        break;
                    }
                    let mut frame = pending[2..2 + len].to_vec();
                    // 标记响应位，证明来自 mock 而非客户端反射。
                    frame[2] |= 0x80;
                    sock.write_all(&(frame.len() as u16).to_be_bytes()).await.unwrap();
                    sock.write_all(&frame).await.unwrap();
                    pending.drain(..2 + len);
                }
            }
        });

        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}]}"#,
            std::time::Duration::from_secs(300),
        )
        .unwrap();
        let bridge = DnsDispatchBridge::new(
            "dns-out",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest =
            Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(upstream_port));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        // 连发两帧（pipeline，不等第一响应）。
        let q1 = dns_make_query(0x1111, "first.example.com", 1);
        let q2 = dns_make_query(0x2222, "second.example.com", 1);
        let mut all = Vec::new();
        for q in [&q1, &q2] {
            let framed = xray_proxy_dns::encode_tcp_dns_message(q).unwrap();
            all.extend_from_slice(&framed);
        }
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&all);
        up_w.write_multi_buffer(mb).await.unwrap();
        // 不 shutdown——shutdown 触发 request loop EOF 退出（Go task.Run 同语义），
        // 真实 TCP DNS 客户端等响应期间保持连接不关写侧。

        // 读回两帧响应。
        let mut acc = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while acc.len() < q1.len() + q2.len() + 4 && std::time::Instant::now() < deadline {
            match tokio::time::timeout(
                std::time::Duration::from_millis(1500),
                dn_r.read_multi_buffer(),
            )
            .await
            {
                Ok(Ok(chunk)) => acc.extend_from_slice(&chunk.to_vec()),
                _ => break,
            }
        }
        assert!(
            acc.len() >= q1.len() + q2.len() + 4,
            "two framed responses expected, got {} bytes: {:02x?}",
            acc.len(),
            acc
        );
        // 首帧 id 回显 + QR 位（来自 mock）。
        let l1 = u16::from_be_bytes([acc[0], acc[1]]) as usize;
        assert_eq!(&acc[2..4], &0x1111u16.to_be_bytes());
        assert_eq!(acc[4] & 0x80, 0x80, "QR from mock");
        let off = 2 + l1;
        let l2 = u16::from_be_bytes([acc[off], acc[off + 1]]) as usize;
        assert_eq!(&acc[off + 2..off + 4], &0x2222u16.to_be_bytes());
        assert_eq!(l1, q1.len(), "frame1 length");
        assert_eq!(l2, q2.len(), "frame2 length");
    }

    /// GH #276：半帧滴灌不得给空闲窗续命——同一个未解出完整帧的字节流共享一个
    /// deadline（Go dns.go:226/240：只在完整 `ReadMessage` 后 `timer.Update`）。
    #[tokio::test]
    async fn dns_tcp_half_frame_dribble_does_not_extend_idle_deadline() {
        use xray_buf::{
            io::{Reader as _, Writer as _},
            multi::MultiBuffer,
        };

        let idle = std::time::Duration::from_millis(500);
        let handler =
            parse_dns_outbound_config(br#"{"rule":[{"action":"direct","qType":[1]}]}"#, idle)
                .unwrap();
        let bridge = DnsDispatchBridge::new(
            "dns-dribble",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        // 半帧永不成帧 ⇒ 从不拨上游，dest 只需可解析。
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(9));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        // 每 100ms 滴一点：先发声明 64 字节的长度前缀，再逐字节滴 payload——
        // 永不凑满一帧。持续 2s（远长于 idle 窗）并同时盯客户端读端收尾；
        // 会话必须在**滴灌期间**关（≈idle 后）。「最后一次滴灌之后再等一个 idle
        // 窗才关」= 每次 read 重建超时的旧行为（GH #276）。
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(100));
        ticker.tick().await; // 吃掉 interval 的立即首拍
        let start = std::time::Instant::now();
        let mut closed_at = None;
        let mut prefix_sent = false;
        while start.elapsed() < std::time::Duration::from_millis(2000) {
            tokio::select! {
                _ = ticker.tick() => {
                    let mut mb = MultiBuffer::new();
                    if prefix_sent {
                        mb.merge_bytes(&[0u8]);
                    } else {
                        // 长度前缀 0x0040 = 64 字节 payload，随后永不凑满。
                        mb.merge_bytes(&[0u8, 0x40]);
                        prefix_sent = true;
                    }
                    if up_w.write_multi_buffer(mb).await.is_err() {
                        closed_at = Some(start.elapsed());
                        break;
                    }
                },
                r = dn_r.read_multi_buffer() => {
                    assert!(
                        r.is_err() || r.as_ref().is_ok_and(|mb| mb.is_empty()),
                        "会话收尾前客户端读到过数据（半帧不该产出应答）"
                    );
                    closed_at = Some(start.elapsed());
                    break;
                },
            }
        }
        let closed_at = closed_at.expect("会话必须在半帧滴灌期间收尾（GH #276）");
        assert!(
            closed_at <= std::time::Duration::from_millis(1200),
            "空闲窗从总 deadline 起算（≈{idle:?}），不得被滴灌续到 {closed_at:?}"
        );
    }

    /// 对照（同一修复不得误杀）：完整帧之间的间隔 < idle 窗时 deadline 每帧重置，
    /// 会话继续服务（Go `timer.Update` 语义）。
    #[tokio::test]
    async fn dns_tcp_complete_frames_reset_idle_deadline() {
        use xray_buf::{
            io::{Reader as _, Writer as _},
            multi::MultiBuffer,
        };

        let idle = std::time::Duration::from_secs(1);
        // action=return → 直接回空响应，无需上游。
        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"return","qType":[1],"rCode":0}]}"#,
            idle,
        )
        .unwrap();
        let bridge = DnsDispatchBridge::new(
            "dns-reset",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(9));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        // 4 轮 × 400ms 间隔（总 1.6s > idle）：只有「每帧重置」才活得下来——
        // 固定 deadline 的版本会在第 4 轮前收尾；单帧间隔 400ms 远小于 idle，
        // 慢机器上也不会误判。
        for id in 0..4u16 {
            let query = dns_make_query(0x3000 + id, "keep.example.com", 1);
            let framed = xray_proxy_dns::encode_tcp_dns_message(&query).unwrap();
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(&framed);
            up_w.write_multi_buffer(mb).await.expect("write query frame");
            let resp =
                tokio::time::timeout(std::time::Duration::from_secs(2), dn_r.read_multi_buffer())
                    .await
                    .unwrap_or_else(|_| panic!("round {id}: 完整帧后 deadline 必须已重置"))
                    .unwrap_or_else(|e| panic!("round {id}: read response: {e}"));
            assert!(!resp.is_empty(), "round {id}: 必须有响应帧");
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        }
    }

    /// bd czwu③：freedom settings.userLevel 决定出站 DialBridge policy 档位
    /// （Go freedom.go:222-225 policyManager.ForLevel(config.UserLevel)）。
    /// 行为断言：userLevel=3（connIdle=1s）的出站腿空载 ~1s 断连；
    /// 对照 userLevel=0（SessionDefault 300s）同窗口不断。
    #[tokio::test]
    async fn freedom_user_level_drives_conn_idle() {
        use std::collections::HashMap;

        use xray_proto::xray::app::policy::policy::Timeout as PolicyTimeout;
        let mut levels = HashMap::new();
        levels.insert(
            3u32,
            xray_proto::xray::app::policy::Policy {
                timeout: Some(PolicyTimeout {
                    handshake: None,
                    connection_idle: Some(xray_proto::xray::app::policy::Second { value: 1 }),
                    uplink_only: None,
                    downlink_only: None,
                }),
                stats: None,
                buffer: None,
            },
        );
        let feat = xray_app_policy::PolicyFeature::new(xray_proto::xray::app::policy::Config {
            level: levels,
            system: None,
        })
        .unwrap();

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                        }
                    }
                });
            }
        });

        let build = |settings: &str| {
            try_build_handler(
                &make_outbound("freedom", "direct", settings),
                None,
                &mut Vec::new(),
                None,
                &std::collections::HashMap::new(),
                Some(&feat),
                None,
            )
            .unwrap()
            .0
        };
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(echo_port));
        let pipe_opt = xray_buf::pipe::PipeOption::default();
        let new_link = || {
            #[allow(unused_variables)] // 存量清零批次
            let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
            let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
            (
                xray_transport::link::Link::new(
                    Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
                    Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
                ),
                dn_r,
            )
        };

        // userLevel=3 → connIdle=1s：空载出站腿 ~1s 后断（EOF）
        let (link, mut dn_r) = new_link();
        let handler = build(r#"{"userLevel":3}"#);
        let task = tokio::spawn(handler.dispatch_with_access(
            &dest,
            link,
            xray_app_dispatcher::AccessContext::default(),
        ));
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match dn_r.read_multi_buffer().await {
                    Ok(mb) if !mb.is_empty() => continue,
                    _ => break,
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "userLevel=3 connIdle=1s must close idle outbound leg");
        let _ = task.await;

        // 对照 userLevel=0 → SessionDefault 300s：同窗口不断
        let (link, mut dn_r) = new_link();
        let handler = build("{}");
        let task = tokio::spawn(handler.dispatch_with_access(
            &dest,
            link,
            xray_app_dispatcher::AccessContext::default(),
        ));
        let still_open = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                match dn_r.read_multi_buffer().await {
                    Ok(mb) if !mb.is_empty() => continue,
                    _ => break,
                }
            }
        })
        .await;
        assert!(still_open.is_err(), "userLevel=0 default 300s must stay open in 3s window");
        task.abort();
    }

    /// 票 z9gp：tuic 出站 UDP dispatch（XUDP 帧 → TuicUdpAssoc → mock server
    /// → UDP echo → 响应 XUDP 帧回 link）。修复前 UDP 分派被 DialBridge 当
    /// TCP 载荷静默发出、响应永不回流。
    #[tokio::test]
    async fn tuic_udp_dispatch_relays_xudp_frames() {
        use xray_xudp::packet::{PacketReader, PacketWriter};

        let _ = rustls::crypto::ring::default_provider().install_default();
        // 1. mock tuic server（客户端 insecure，免 trust store）
        let uuid = uuid::Uuid::new_v4();
        let (server, _cert) = xray_proxy_tuic::TuicMockServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            "localhost",
            uuid,
            "udp-e2e".to_string(),
        )
        .await
        .expect("mock server bind");
        let server_addr = server.local_addr();
        tokio::spawn(async move {
            let _ = server.run().await;
        });

        // 2. 真实目标 UDP echo
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else {
                    break;
                };
                if echo.send_to(&buf[..n], peer).await.is_err() {
                    break;
                }
            }
        });

        // 3. tuic outbound handler
        let settings = format!(
            r#"{{"servers":[{{"address":"{ip}","port":{port},"uuid":"{uuid}","password":"udp-e2e","insecure":true}}]}}"#,
            ip = server_addr.ip(),
            port = server_addr.port(),
        );
        let (handler, _, _) = try_build_handler(
            &make_outbound("tuic", "tuic-udp", &settings),
            None,
            &mut Vec::new(),
            None,
            &std::collections::HashMap::new(),
            None,
            None,
        )
        .expect("build tuic outbound");

        // 4. UDP dispatch：link 双管道，XUDP 帧进 → 响应帧出
        let echo_v4 = match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => v4,
            std::net::IpAddr::V6(_) => panic!("expected v4 echo addr"),
        };
        let dest = Destination::udp(Address::IPv4(echo_v4), Port::new(echo_addr.port()));
        let (up_r, mut up_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let (mut dn_r, dn_w) =
            xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
        let fut = handler.dispatch(
            &dest,
            Link::new(
                Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
                Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
            ),
        );
        tokio::spawn(fut);

        // 5. 写 XUDP 请求帧
        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, dest.clone(), [7u8; 8]);
            pw.write_packet(b"tuic-udp-e2e").unwrap();
        }
        let mut mb = xray_buf::multi::MultiBuffer::new();
        mb.push(xray_buf::buffer::Buffer::from_vec(frame));
        up_w.write_multi_buffer(mb).await.unwrap();

        // 6. 读响应帧（tuic server → UDP echo 回流）
        let mut resp_bytes = Vec::new();
        for _ in 0..100 {
            match tokio::time::timeout(
                std::time::Duration::from_millis(200),
                dn_r.read_multi_buffer(),
            )
            .await
            {
                Ok(Ok(mb2)) if !mb2.is_empty() => {
                    resp_bytes.extend_from_slice(&mb2.to_vec());
                    break;
                },
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => panic!("read resp: {e}"),
                Err(_) => continue,
            }
        }
        assert!(!resp_bytes.is_empty(), "no udp response within timeout");
        let mut cursor = std::io::Cursor::new(&resp_bytes[..]);
        let mut pr = PacketReader::new(&mut cursor);
        let pkt = pr.read_packet().expect("parse resp xudp frame").expect("empty stream");
        let (data, _src) = pkt.into_parts();
        assert_eq!(data, b"tuic-udp-e2e");
    }

    /// bd w06sd (b)：TUIC UDP 出站**复用同一条 QUIC 连接**——两条并发 UDP 流只建
    /// 1 条（修前每条流各自 `connect_with` + 新空池 ⇒ 2 条连接 + 2 个 endpoint +
    /// 2 个心跳任务）。判据 = mock server 的 accept 计数。
    #[tokio::test]
    async fn tuic_udp_flows_share_one_quic_connection() {
        use xray_xudp::packet::{PacketReader, PacketWriter};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let uuid = uuid::Uuid::new_v4();
        let (server, _cert) = xray_proxy_tuic::TuicMockServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            "localhost",
            uuid,
            "udp-share".to_string(),
        )
        .await
        .expect("mock server bind");
        let server_addr = server.local_addr();
        let accepted = server.accepted_connections();
        tokio::spawn(async move {
            let _ = server.run().await;
        });

        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else {
                    break;
                };
                if echo.send_to(&buf[..n], peer).await.is_err() {
                    break;
                }
            }
        });

        let settings = format!(
            r#"{{"servers":[{{"address":"{ip}","port":{port},"uuid":"{uuid}","password":"udp-share","insecure":true}}]}}"#,
            ip = server_addr.ip(),
            port = server_addr.port(),
        );
        let (handler, _, _) = try_build_handler(
            &make_outbound("tuic", "tuic-udp-share", &settings),
            None,
            &mut Vec::new(),
            None,
            &std::collections::HashMap::new(),
            None,
            None,
        )
        .expect("build tuic outbound");

        let std::net::IpAddr::V4(echo_v4) = echo_addr.ip() else {
            panic!("expected v4 echo addr");
        };
        let dest = Destination::udp(Address::IPv4(echo_v4), Port::new(echo_addr.port()));

        let mut flows = Vec::new();
        for payload in [&b"flow-a"[..], &b"flow-b"[..]] {
            let handler = Arc::clone(&handler);
            let dest = dest.clone();
            flows.push(tokio::spawn(async move {
                let (up_r, mut up_w) =
                    xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
                let (mut dn_r, dn_w) =
                    xray_buf::pipe::new_with_option(xray_buf::pipe::PipeOption::default());
                let fut = handler.dispatch(
                    &dest,
                    Link::new(
                        Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
                        Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
                    ),
                );
                tokio::spawn(fut);

                let mut frame = Vec::new();
                {
                    let mut pw = PacketWriter::new(&mut frame, dest.clone(), [9u8; 8]);
                    pw.write_packet(payload).unwrap();
                }
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.push(xray_buf::buffer::Buffer::from_vec(frame));
                up_w.write_multi_buffer(mb).await.unwrap();

                let mut resp_bytes = Vec::new();
                for _ in 0..100 {
                    match tokio::time::timeout(
                        std::time::Duration::from_millis(200),
                        dn_r.read_multi_buffer(),
                    )
                    .await
                    {
                        Ok(Ok(mb2)) if !mb2.is_empty() => {
                            resp_bytes.extend_from_slice(&mb2.to_vec());
                            break;
                        },
                        Ok(Ok(_)) => continue,
                        Ok(Err(e)) => panic!("read resp: {e}"),
                        Err(_) => continue,
                    }
                }
                let mut cursor = std::io::Cursor::new(&resp_bytes[..]);
                let mut pr = PacketReader::new(&mut cursor);
                let pkt = pr.read_packet().expect("parse resp xudp frame").expect("empty stream");
                let (data, _src) = pkt.into_parts();
                assert_eq!(data, payload);
            }));
        }
        for flow in flows {
            flow.await.expect("udp flow task");
        }
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "UDP 各流必须复用同一条 QUIC 连接"
        );
    }

    // ===== GH #271/#272/#273/#274：DNS proxy 查询路径 =====

    use std::future::Future;

    /// 构造带 EDNS0 OPT、多问题与非默认 flags 的 DNS 查询（验证 Direct 原样保留）。
    fn dns_raw_query_with_edns() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x6A6Au16.to_be_bytes()); // ID
        buf.extend_from_slice(&0x0120u16.to_be_bytes()); // flags: RD + AD
        buf.extend_from_slice(&2u16.to_be_bytes()); // QDCOUNT=2
        buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        buf.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT（EDNS0 OPT）
        for (name, qtype) in [("raw.example.com", 1u16), ("extra.example.org", 28u16)] {
            for label in name.split('.') {
                buf.push(label.len() as u8);
                buf.extend_from_slice(label.as_bytes());
            }
            buf.push(0);
            buf.extend_from_slice(&qtype.to_be_bytes());
            buf.extend_from_slice(&1u16.to_be_bytes()); // IN
        }
        // EDNS0 OPT RR：root name, TYPE=41, UDP payload=1232, TTL=0, RDLEN=0
        buf.push(0);
        buf.extend_from_slice(&41u16.to_be_bytes());
        buf.extend_from_slice(&1232u16.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf
    }

    /// 与请求逐字节不同的上游响应（非默认 flags + 尾部扩展字段）。
    fn dns_raw_upstream_response(query: &[u8]) -> Vec<u8> {
        let mut resp = query.to_vec();
        resp[2] = 0x85;
        resp[3] = 0xA0;
        resp.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        resp
    }

    async fn write_udp_query_with_gid(
        w: &mut Box<dyn xray_buf::io::Writer>,
        dest: &Destination,
        payload: &[u8],
        gid: [u8; 8],
    ) {
        use xray_buf::{io::Writer as _, multi::MultiBuffer};
        use xray_xudp::packet::PacketWriter;

        let mut frames = Vec::new();
        let mut pw = PacketWriter::new(&mut frames, dest.clone(), gid);
        pw.write_packet(payload).expect("encode XUDP query frame");
        drop(pw);
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(&frames);
        w.write_multi_buffer(mb).await.expect("write XUDP query frame");
    }

    /// 读取一帧响应并解出 (来源目标, GlobalID, DNS 载荷)。
    async fn read_udp_response_with_meta(
        r: &mut Box<dyn xray_buf::io::Reader>,
    ) -> (Destination, [u8; 8], Vec<u8>) {
        use xray_buf::io::Reader as _;
        use xray_xudp::packet::FrameMetadata;

        let mut accum: Vec<u8> = Vec::new();
        loop {
            if accum.len() >= 2 {
                let body_len = u16::from_be_bytes([accum[0], accum[1]]) as usize;
                if body_len >= 4 && accum.len() >= 2 + body_len {
                    if let Ok((meta, _)) = FrameMetadata::from_bytes(&accum[..2 + body_len]) {
                        if meta.has_data() && accum.len() >= 2 + body_len + 2 {
                            let data_len =
                                u16::from_be_bytes([accum[2 + body_len], accum[2 + body_len + 1]])
                                    as usize;
                            if accum.len() >= 2 + body_len + 2 + data_len {
                                let payload =
                                    accum[2 + body_len + 2..2 + body_len + 2 + data_len].to_vec();
                                let target = meta
                                    .target()
                                    .cloned()
                                    .expect("response frame must carry target");
                                let gid = meta.global_id().copied().unwrap_or([0u8; 8]);
                                return (target, gid, payload);
                            }
                        }
                    }
                }
            }
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_multi_buffer())
                .await
                .expect("timeout waiting response frame")
                .expect("read response frame");
            assert!(!n.is_empty(), "response link closed before full frame");
            accum.extend_from_slice(&n.to_vec());
        }
    }

    fn dns_skip_name(msg: &[u8], mut off: usize) -> usize {
        loop {
            let len = msg[off] as usize;
            if len == 0 {
                return off + 1;
            }
            if len & 0xC0 == 0xC0 {
                return off + 2;
            }
            off += 1 + len;
        }
    }

    /// 简易解析响应 Answer 段 → `(TYPE, TTL, RDATA)` 列表（测试断言用）。
    fn dns_parse_answers(msg: &[u8]) -> Vec<(u16, u32, Vec<u8>)> {
        let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
        let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
        let mut off = 12;
        for _ in 0..qd {
            off = dns_skip_name(msg, off);
            off += 4;
        }
        let mut out = Vec::with_capacity(an);
        for _ in 0..an {
            off = dns_skip_name(msg, off);
            let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
            off += 2;
            off += 2; // class
            let ttl = u32::from_be_bytes([msg[off], msg[off + 1], msg[off + 2], msg[off + 3]]);
            off += 4;
            let rdlen = u16::from_be_bytes([msg[off], msg[off + 1]]) as usize;
            off += 2;
            out.push((rtype, ttl, msg[off..off + rdlen].to_vec()));
            off += rdlen;
        }
        out
    }

    enum NameResult {
        Ips { v4: Vec<std::net::IpAddr>, v6: Vec<std::net::IpAddr>, ttl: u32 },
        RCode(u16),
    }

    type SeenQueries = Arc<parking_lot::Mutex<Vec<(String, bool, bool, bool)>>>;

    /// 可控 nameserver：记录实际收到的查询选项，按族返回 v4/v6 或 rcode 错误。
    struct FixedNameServer {
        name: &'static str,
        result: NameResult,
        seen: SeenQueries,
    }

    impl xray_app_dns::nameserver::Server for FixedNameServer {
        fn name(&self) -> &str {
            self.name
        }

        fn is_disable_cache(&self) -> bool {
            true
        }

        fn query_ip<'a>(
            &'a self,
            domain: &'a str,
            option: xray_app_dns::config::IpOption,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = std::result::Result<
                            (Vec<std::net::IpAddr>, u32),
                            xray_app_dns::error::DnsError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let domain = domain.to_string();
            let seen = Arc::clone(&self.seen);
            let result = match &self.result {
                NameResult::Ips { v4, v6, ttl } => {
                    let mut ips = Vec::new();
                    if option.ipv4_enable {
                        ips.extend(v4.iter().copied());
                    }
                    if option.ipv6_enable {
                        ips.extend(v6.iter().copied());
                    }
                    Ok((ips, *ttl))
                },
                NameResult::RCode(rc) => Err(xray_app_dns::error::DnsError::RCodeError(*rc)),
            };
            Box::pin(async move {
                seen.lock().push((
                    domain,
                    option.ipv4_enable,
                    option.ipv6_enable,
                    option.fake_enable,
                ));
                result
            })
        }
    }

    /// Hijack 并发测试用：指定域名查询挂起，其他域名立即返回。
    struct GatedNameServer {
        slow_domain: &'static str,
        gate: Arc<tokio::sync::Notify>,
        seen: Arc<parking_lot::Mutex<Vec<String>>>,
    }

    impl xray_app_dns::nameserver::Server for GatedNameServer {
        fn name(&self) -> &str {
            "gated-ns"
        }

        fn is_disable_cache(&self) -> bool {
            true
        }

        fn query_ip<'a>(
            &'a self,
            domain: &'a str,
            _option: xray_app_dns::config::IpOption,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = std::result::Result<
                            (Vec<std::net::IpAddr>, u32),
                            xray_app_dns::error::DnsError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let slow = domain == self.slow_domain;
            let gate = Arc::clone(&self.gate);
            let seen = Arc::clone(&self.seen);
            let domain = domain.to_string();
            Box::pin(async move {
                seen.lock().push(domain);
                if slow {
                    gate.notified().await;
                }
                Ok((vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 9, 8, 7))], 5))
            })
        }
    }

    struct ArcHolderMulti(Arc<xray_app_dns::fakedns::HolderMulti>);

    impl xray_app_dns::nameserver::fakedns::FakeDnsEngine for ArcHolderMulti {
        fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<std::net::IpAddr> {
            self.0.get_fake_ip_for_domain(domain)
        }

        fn get_fake_ip_for_domain_3(
            &self,
            domain: &str,
            ipv4: bool,
            ipv6: bool,
        ) -> Vec<std::net::IpAddr> {
            self.0.get_fake_ip_for_domain_3(domain, ipv4, ipv6)
        }

        fn get_domain_from_fake_dns(&self, ip: std::net::IpAddr) -> Option<String> {
            self.0.get_domain_from_fake_dns(ip)
        }

        fn is_ip_in_pool(&self, ip: std::net::IpAddr) -> bool {
            self.0.is_ip_in_pool(ip)
        }
    }

    fn make_dns_service_ext(
        client_tag: &str,
        server: Box<dyn xray_app_dns::nameserver::Server>,
        hosts: xray_app_dns::hosts::StaticHosts,
    ) -> Arc<xray_app_dns::server::DnsService> {
        use xray_app_dns::nameserver::{Client, NameServerConfig};

        let ns = NameServerConfig { tag: client_tag.to_string(), ..Default::default() };
        let client = Client::new(ns, xray_app_dns::config::IpOption::all(), server).unwrap();
        Arc::new(xray_app_dns::server::DnsService::new(xray_app_dns::server::DnsServiceConfig {
            client_ip: Vec::new(),
            query_strategy: xray_app_dns::config::QueryStrategy::UseIp,
            tag: "test-dns".into(),
            hosts,
            clients: vec![Arc::new(client)],
            disable_fallback: false,
            disable_fallback_if_match: false,
            enable_parallel_query: false,
            disable_cache: false,
            serve_stale: false,
            serve_expired_ttl: 0,
            use_system_hosts: false,
            domain_matcher: None,
            matcher_infos: Vec::new(),
            script: None,
        }))
    }

    fn empty_hosts() -> xray_app_dns::hosts::StaticHosts {
        xray_app_dns::hosts::StaticHosts::new(Vec::new()).expect("empty hosts")
    }

    /// GH #271：仅 rewritePort 配置 → 实际 UDP 上游 socket 命中改写端口。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_rewrite_port_only_reaches_rewritten_udp_port() {
        let upstream_resp = dns_make_query(0x2711, "rewritten.example.com", 1);
        let captured: Arc<parking_lot::Mutex<Option<Vec<u8>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let addr = spawn_dns_udp_mock(upstream_resp.clone(), Arc::clone(&captured)).await;
        let cfg = format!(
            r#"{{"rule":[{{"action":"direct","qType":[1]}}],"rewritePort":{}}}"#,
            addr.port()
        );
        let handler = parse_dns_outbound_config(cfg.as_bytes(), std::time::Duration::from_secs(2))
            .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-rw-port",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(9));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x2712, "rewritten.example.com", 1);
        write_udp_query(&mut up_w, &dest, &query).await;
        let (source, resp) = read_udp_response(&mut dn_r).await;
        assert_eq!(source, dest);
        assert_eq!(resp, upstream_resp);
        assert_eq!(captured.lock().clone(), Some(query));
    }

    /// GH #271：仅 rewriteAddress 配置 → 原端口保留、地址改写生效。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_rewrite_address_only_keeps_original_port() {
        let upstream_resp = dns_make_query(0x2721, "addr.example.com", 1);
        let captured: Arc<parking_lot::Mutex<Option<Vec<u8>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let addr = spawn_dns_udp_mock(upstream_resp.clone(), Arc::clone(&captured)).await;
        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}],"rewriteAddress":"127.0.0.1"}"#,
            std::time::Duration::from_secs(1),
        )
        .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-rw-addr",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        // 原地址不可达（192.0.2.0/24）；仅改地址后命中本地 mock 原端口。
        let dest =
            Destination::udp(Address::from_ipv4_bytes([192, 0, 2, 1]), Port::new(addr.port()));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x2722, "addr.example.com", 1);
        write_udp_query(&mut up_w, &dest, &query).await;
        let (_, resp) = read_udp_response(&mut dn_r).await;
        assert_eq!(resp, upstream_resp);
        assert_eq!(captured.lock().clone(), Some(query));
    }

    /// GH #271：仅 rewriteNetwork 配置（tcp）→ 实际拨 TCP 上游并按 TCP 帧收发。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_rewrite_network_only_uses_tcp_upstream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind tcp mock");
        let tcp_port = listener.local_addr().expect("addr").port();
        let upstream_resp = dns_make_query(0x2A2A, "net-rewrite.example.com", 1);
        let captured: Arc<parking_lot::Mutex<Option<Vec<u8>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let resp_for_server = upstream_resp.clone();
        let cap_for_server = Arc::clone(&captured);
        let server = xray_common::testing::spawn("mock-dns-tcp-net-rewrite", async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut len = [0u8; 2];
            sock.read_exact(&mut len).await.expect("read len");
            let n = u16::from_be_bytes(len) as usize;
            let mut q = vec![0u8; n];
            sock.read_exact(&mut q).await.expect("read query");
            *cap_for_server.lock() = Some(q);
            let mut framed = Vec::with_capacity(2 + resp_for_server.len());
            framed.extend_from_slice(&(resp_for_server.len() as u16).to_be_bytes());
            framed.extend_from_slice(&resp_for_server);
            sock.write_all(&framed).await.expect("write response");
        });
        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}],"rewriteNetwork":"tcp"}"#,
            std::time::Duration::from_secs(2),
        )
        .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-rw-net",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(tcp_port));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x2A2B, "net-rewrite.example.com", 1);
        write_udp_query(&mut up_w, &dest, &query).await;
        let (source, resp) =
            tokio::time::timeout(std::time::Duration::from_secs(3), read_udp_response(&mut dn_r))
                .await
                .expect("response timeout");
        assert_eq!(source, dest);
        assert_eq!(resp, upstream_resp);
        assert_eq!(captured.lock().clone(), Some(query));
        server.await.expect("tcp server");
    }

    /// GH #271：显式零/未知 rewrite 字段不覆盖原始目标。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_rewrite_zero_and_unknown_fields_preserve_destination() {
        let upstream_resp = dns_make_query(0x2731, "zero.example.com", 1);
        let captured: Arc<parking_lot::Mutex<Option<Vec<u8>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let addr = spawn_dns_udp_mock(upstream_resp.clone(), Arc::clone(&captured)).await;
        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}],"rewriteNetwork":"bogus","rewriteAddress":"","rewritePort":0}"#,
            std::time::Duration::from_secs(2),
        )
        .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-rw-zero",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest =
            Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(addr.port()));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x2732, "zero.example.com", 1);
        write_udp_query(&mut up_w, &dest, &query).await;
        let (_, resp) = read_udp_response(&mut dn_r).await;
        assert_eq!(resp, upstream_resp);
        assert_eq!(captured.lock().clone(), Some(query));
    }

    /// GH #272：UDP Direct 原样保留 EDNS0/多问题/非默认 flags，响应字节原样回传。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_udp_direct_preserves_raw_edns_and_multi_question_dns() {
        let query = dns_raw_query_with_edns();
        let upstream_resp = dns_raw_upstream_response(&query);
        let captured: Arc<parking_lot::Mutex<Option<Vec<u8>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let addr = spawn_dns_udp_mock(upstream_resp.clone(), Arc::clone(&captured)).await;
        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}]}"#,
            std::time::Duration::from_secs(2),
        )
        .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-raw-udp",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest =
            Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(addr.port()));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        write_udp_query(&mut up_w, &dest, &query).await;
        let (source, resp) = read_udp_response(&mut dn_r).await;
        assert_eq!(source, dest);
        assert_eq!(captured.lock().clone(), Some(query.clone()), "上游收到的请求必须逐字节一致");
        assert_eq!(resp, upstream_resp, "上游响应必须原样回传");
    }

    /// GH #272：TCP Direct 原样保留请求/响应字节（含 rewriteServer 目标）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_tcp_direct_preserves_raw_bytes_with_rewrite() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_buf::io::{Reader as _, Writer as _};

        let query = dns_raw_query_with_edns();
        let upstream_resp = dns_raw_upstream_response(&query);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind tcp mock");
        let tcp_port = listener.local_addr().expect("addr").port();
        let captured: Arc<parking_lot::Mutex<Option<Vec<u8>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let resp_for_server = upstream_resp.clone();
        let cap_for_server = Arc::clone(&captured);
        let server = xray_common::testing::spawn("mock-dns-tcp-raw", async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut len = [0u8; 2];
            sock.read_exact(&mut len).await.expect("read len");
            let n = u16::from_be_bytes(len) as usize;
            let mut q = vec![0u8; n];
            sock.read_exact(&mut q).await.expect("read query");
            *cap_for_server.lock() = Some(q);
            let mut framed = Vec::with_capacity(2 + resp_for_server.len());
            framed.extend_from_slice(&(resp_for_server.len() as u16).to_be_bytes());
            framed.extend_from_slice(&resp_for_server);
            sock.write_all(&framed).await.expect("write response");
        });
        let cfg =
            format!(r#"{{"rule":[{{"action":"direct","qType":[1]}}],"rewritePort":{tcp_port}}}"#);
        let handler = parse_dns_outbound_config(cfg.as_bytes(), std::time::Duration::from_secs(2))
            .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-raw-tcp",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(9));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let framed = xray_proxy_dns::encode_tcp_dns_message(&query).expect("frame query");
        let mut mb = xray_buf::multi::MultiBuffer::new();
        mb.merge_bytes(&framed);
        up_w.write_multi_buffer(mb).await.expect("write query frame");

        let mut acc: Vec<u8> = Vec::new();
        let mut body = None;
        for _ in 0..100 {
            if acc.len() >= 2 {
                let len = u16::from_be_bytes([acc[0], acc[1]]) as usize;
                if acc.len() >= 2 + len {
                    body = Some(acc[2..2 + len].to_vec());
                    break;
                }
            }
            let chunk =
                tokio::time::timeout(std::time::Duration::from_secs(2), dn_r.read_multi_buffer())
                    .await
                    .expect("response timeout")
                    .expect("read response");
            assert!(!chunk.is_empty(), "response link closed before frame complete");
            acc.extend_from_slice(&chunk.to_vec());
        }
        let body = body.expect("complete TCP DNS response frame");
        assert_eq!(body, upstream_resp, "TCP 响应体必须逐字节原样");
        assert_eq!(captured.lock().clone(), Some(query), "TCP 请求体必须逐字节原样");
        server.await.expect("tcp server");
    }

    /// GH #273：A/AAAA Hijack 经配置的 Xray nameserver（族过滤 + TTL 保留）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_hijack_uses_configured_nameserver_family_and_ttl() {
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = FixedNameServer {
            name: "fixed-ns",
            result: NameResult::Ips {
                v4: vec!["10.20.30.40".parse().expect("v4")],
                v6: vec!["2001:db8::42".parse().expect("v6")],
                ttl: 77,
            },
            seen: Arc::clone(&seen),
        };
        let svc = make_dns_service_ext("ns-client", Box::new(server), empty_hosts());
        let handler = parse_dns_outbound_config(b"{}", std::time::Duration::from_secs(2))
            .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-hijack-ns",
            handler,
            DnsResolver::Service(svc),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query_a = dns_make_query(0x0A01, "family.example.com", 1);
        write_udp_query(&mut up_w, &dest, &query_a).await;
        let (_, _, resp_a) = read_udp_response_with_meta(&mut dn_r).await;
        assert_eq!(&resp_a[0..2], &0x0A01u16.to_be_bytes());
        assert_eq!(resp_a[3] & 0x0F, 0, "rcode NOERROR");
        let ans = dns_parse_answers(&resp_a);
        assert_eq!(ans.len(), 1);
        assert_eq!(ans[0].0, 1, "A type");
        assert_eq!(ans[0].1, 77, "TTL 保留");
        assert_eq!(ans[0].2, vec![10, 20, 30, 40]);

        let query_aaaa = dns_make_query(0x0A02, "family.example.com", 28);
        write_udp_query(&mut up_w, &dest, &query_aaaa).await;
        let (_, _, resp_aaaa) = read_udp_response_with_meta(&mut dn_r).await;
        assert_eq!(&resp_aaaa[0..2], &0x0A02u16.to_be_bytes());
        let ans6 = dns_parse_answers(&resp_aaaa);
        assert_eq!(ans6.len(), 1);
        assert_eq!(ans6[0].0, 28, "AAAA type");
        assert_eq!(ans6[0].1, 77);
        assert_eq!(
            ans6[0].2,
            "2001:db8::42".parse::<std::net::Ipv6Addr>().expect("addr").octets().to_vec()
        );

        let seen = seen.lock().clone();
        assert_eq!(seen.len(), 2, "两个查询各到 nameserver 一次");
        assert_eq!(seen[0], ("family.example.com".to_string(), true, false, true));
        assert_eq!(seen[1], ("family.example.com".to_string(), false, true, true));
    }

    /// GH #273：Hijack 命中配置的静态 hosts（不走上游 nameserver）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_hijack_uses_configured_static_hosts() {
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = FixedNameServer {
            name: "unused-ns",
            result: NameResult::Ips {
                v4: vec!["10.0.0.99".parse().expect("v4")],
                v6: Vec::new(),
                ttl: 11,
            },
            seen: Arc::clone(&seen),
        };
        let hosts = xray_app_dns::hosts::StaticHosts::new(vec![xray_app_dns::hosts::HostMapping {
            domain: "hosts.example".into(),
            ips: vec!["10.9.8.7".parse().expect("host ip")],
            proxied_domain: String::new(),
            matcher_rules: Vec::new(),
        }])
        .expect("hosts");
        let svc = make_dns_service_ext("hosts-client", Box::new(server), hosts);
        let handler = parse_dns_outbound_config(b"{}", std::time::Duration::from_secs(2))
            .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-hijack-hosts",
            handler,
            DnsResolver::Service(svc),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x0B01, "hosts.example", 1);
        write_udp_query(&mut up_w, &dest, &query).await;
        let (_, _, resp) = read_udp_response_with_meta(&mut dn_r).await;
        let ans = dns_parse_answers(&resp);
        assert_eq!(ans.len(), 1, "hosts 记录应答");
        assert_eq!(ans[0].0, 1);
        assert_eq!(ans[0].2, vec![10, 9, 8, 7]);
        assert!(seen.lock().is_empty(), "命中 hosts 后不得再查 nameserver");
    }

    /// GH #273：Hijack 的 RCodeError 映射为响应 RCODE。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_hijack_maps_rcode_error() {
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = FixedNameServer {
            name: "rcode-ns",
            result: NameResult::RCode(3),
            seen: Arc::clone(&seen),
        };
        let svc = make_dns_service_ext("rcode-client", Box::new(server), empty_hosts());
        let handler = parse_dns_outbound_config(b"{}", std::time::Duration::from_secs(2))
            .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-hijack-rcode",
            handler,
            DnsResolver::Service(svc),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x0C01, "nx.example.com", 1);
        write_udp_query(&mut up_w, &dest, &query).await;
        let (_, _, resp) = read_udp_response_with_meta(&mut dn_r).await;
        assert_eq!(&resp[0..2], &0x0C01u16.to_be_bytes());
        assert_eq!(resp[3] & 0x0F, 3, "RCODE 来自 nameserver 错误");
        assert!(dns_parse_answers(&resp).is_empty());
    }

    /// GH #273：FakeDNS 池分配 + 同引擎反查（dispatcher 侧桥） + AAAA 空响应。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_hijack_fakedns_pool_and_reverse_lookup() {
        use xray_app_dns::{
            fakedns::{FakeDnsPool, HolderMulti},
            nameserver::fakedns::FakeDnsServer,
        };

        let multi = Arc::new(HolderMulti::new(vec![FakeDnsPool::default_v4()]).expect("holder"));
        let fake: Box<dyn xray_app_dns::nameserver::Server> =
            Box::new(FakeDnsServer::new(ArcHolderMulti(Arc::clone(&multi))));
        let svc = make_dns_service_ext("fake-client", fake, empty_hosts());
        let handler = parse_dns_outbound_config(b"{}", std::time::Duration::from_secs(2))
            .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-hijack-fake",
            handler,
            DnsResolver::Service(svc),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let query = dns_make_query(0x0D01, "fakedns.pool.example", 1);
        write_udp_query(&mut up_w, &dest, &query).await;
        let (_, _, resp) = read_udp_response_with_meta(&mut dn_r).await;
        let ans = dns_parse_answers(&resp);
        assert_eq!(ans.len(), 1, "fake IP 一条 A 记录");
        assert_eq!(ans[0].0, 1);
        assert_eq!(ans[0].1, 1, "FakeDNS TTL=1");
        let ip_bytes: [u8; 4] = ans[0].2.as_slice().try_into().expect("4 bytes");
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip_bytes));
        assert!(multi.is_ip_in_pool(ip), "返回 IP 必须在 FakeDNS 池内");
        assert_eq!(multi.get_domain_from_fake_dns(ip).as_deref(), Some("fakedns.pool.example"));
        let dispatcher_bridge = crate::register::fake_dns_engine_bridge(Arc::clone(&multi));
        assert_eq!(
            dispatcher_bridge.get_domain_from_fake_dns(&ip),
            "fakedns.pool.example",
            "dispatcher 反查同引擎同池"
        );

        // v4 池上 AAAA 查询：FakeDNS 返回空 → NOERROR 空响应（Go ErrEmptyResponse 语义）。
        let query_aaaa = dns_make_query(0x0D02, "fakedns.pool.example", 28);
        write_udp_query(&mut up_w, &dest, &query_aaaa).await;
        let (_, _, resp_aaaa) = read_udp_response_with_meta(&mut dn_r).await;
        assert_eq!(&resp_aaaa[0..2], &0x0D02u16.to_be_bytes());
        assert_eq!(resp_aaaa[3] & 0x0F, 0, "EmptyResponse → rcode 0");
        assert!(dns_parse_answers(&resp_aaaa).is_empty());
    }

    /// GH #273：两个 Instance/bridge 各自持有 DnsService，互不串用。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_hijack_two_instances_remain_isolated() {
        let seen_a = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let svc_a = make_dns_service_ext(
            "tag-a",
            Box::new(FixedNameServer {
                name: "ns-a",
                result: NameResult::Ips {
                    v4: vec!["10.0.0.1".parse().expect("v4")],
                    v6: Vec::new(),
                    ttl: 11,
                },
                seen: Arc::clone(&seen_a),
            }),
            empty_hosts(),
        );
        let seen_b = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let svc_b = make_dns_service_ext(
            "tag-b",
            Box::new(FixedNameServer {
                name: "ns-b",
                result: NameResult::Ips {
                    v4: vec!["10.0.0.2".parse().expect("v4")],
                    v6: Vec::new(),
                    ttl: 22,
                },
                seen: Arc::clone(&seen_b),
            }),
            empty_hosts(),
        );
        let handler_a = parse_dns_outbound_config(b"{}", std::time::Duration::from_secs(2))
            .expect("dns handler a");
        let handler_b = parse_dns_outbound_config(b"{}", std::time::Duration::from_secs(2))
            .expect("dns handler b");
        let bridge_a = DnsDispatchBridge::new(
            "dns-a",
            handler_a,
            DnsResolver::Service(svc_a),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let bridge_b = DnsDispatchBridge::new(
            "dns-b",
            handler_b,
            DnsResolver::Service(svc_b),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53));
        let (mut up_w_a, mut dn_r_a) = spawn_dns_bridge(&bridge_a, &dest, None);
        let (mut up_w_b, mut dn_r_b) = spawn_dns_bridge(&bridge_b, &dest, None);

        let query_a = dns_make_query(0x0E01, "same.example.com", 1);
        write_udp_query(&mut up_w_a, &dest, &query_a).await;
        let (_, _, resp_a) = read_udp_response_with_meta(&mut dn_r_a).await;
        let ans_a = dns_parse_answers(&resp_a);
        assert_eq!(ans_a.len(), 1);
        assert_eq!(ans_a[0].2, vec![10, 0, 0, 1]);
        assert_eq!(ans_a[0].1, 11);

        let query_b = dns_make_query(0x0E02, "same.example.com", 1);
        write_udp_query(&mut up_w_b, &dest, &query_b).await;
        let (_, _, resp_b) = read_udp_response_with_meta(&mut dn_r_b).await;
        let ans_b = dns_parse_answers(&resp_b);
        assert_eq!(ans_b.len(), 1);
        assert_eq!(ans_b[0].2, vec![10, 0, 0, 2]);
        assert_eq!(ans_b[0].1, 22);
        assert_eq!(seen_a.lock().len(), 1);
        assert_eq!(seen_b.lock().len(), 1);
    }

    /// GH #274：UDP Direct 并发——第一条上游挂起时第二条立即完成（乱序回包）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_udp_direct_queries_complete_out_of_order() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind mock");
        let upstream_port = sock.local_addr().expect("addr").port();
        let gate = Arc::new(tokio::sync::Notify::new());
        let server_gate = Arc::clone(&gate);
        let server = xray_common::testing::spawn("mock-dns-udp-gated", async move {
            let sock = Arc::new(sock);
            let mut buf = [0u8; 1500];
            let mut joins = Vec::new();
            for _ in 0..2 {
                let (n, peer) = sock.recv_from(&mut buf).await.expect("recv");
                let data = buf[..n].to_vec();
                let id = u16::from_be_bytes([data[0], data[1]]);
                let s = Arc::clone(&sock);
                let g = Arc::clone(&server_gate);
                joins.push(tokio::spawn(async move {
                    if id == 0x1111 {
                        g.notified().await;
                    }
                    let _ = s.send_to(&data, peer).await;
                }));
            }
            for j in joins {
                let _ = j.await;
            }
        });

        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}]}"#,
            std::time::Duration::from_secs(5),
        )
        .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-conc-direct",
            handler,
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest =
            Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(upstream_port));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let gid = [0x5Au8; 8];
        let q1 = dns_make_query(0x1111, "slow.example.com", 1);
        let q2 = dns_make_query(0x2222, "fast.example.com", 1);
        write_udp_query_with_gid(&mut up_w, &dest, &q1, gid).await;
        write_udp_query_with_gid(&mut up_w, &dest, &q2, gid).await;

        // 第一条尚未获释，第二条响应必须先到（未串行）。
        let (source2, gid2, resp2) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_udp_response_with_meta(&mut dn_r),
        )
        .await
        .expect("second query must not wait for first");
        assert_eq!(&resp2[0..2], &0x2222u16.to_be_bytes(), "later query completes first");
        assert_eq!(source2, dest, "响应来源保持请求目标");
        assert_eq!(gid2, gid, "响应 GlobalID 沿用请求");

        gate.notify_one();
        let (source1, gid1, resp1) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_udp_response_with_meta(&mut dn_r),
        )
        .await
        .expect("first response after gate release");
        assert_eq!(&resp1[0..2], &0x1111u16.to_be_bytes());
        assert_eq!(source1, dest);
        assert_eq!(gid1, gid);
        server.await.expect("server");
    }

    /// GH #274：UDP Hijack 并发——第一条慢查询不阻塞后续 Hijack。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_udp_hijack_queries_complete_out_of_order() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let svc = make_dns_service_ext(
            "hijack-client",
            Box::new(GatedNameServer {
                slow_domain: "slow.hijack.example",
                gate: Arc::clone(&gate),
                seen: Arc::clone(&seen),
            }),
            empty_hosts(),
        );
        let handler = parse_dns_outbound_config(b"{}", std::time::Duration::from_secs(5))
            .expect("dns handler");
        let bridge = DnsDispatchBridge::new(
            "dns-conc-hijack",
            handler,
            DnsResolver::Service(svc),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
        );
        let dest = Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53));
        let (mut up_w, mut dn_r) = spawn_dns_bridge(&bridge, &dest, None);

        let gid = [0x6Bu8; 8];
        let slow = dns_make_query(0x3333, "slow.hijack.example", 1);
        let fast = dns_make_query(0x4444, "fast.hijack.example", 1);
        write_udp_query_with_gid(&mut up_w, &dest, &slow, gid).await;
        write_udp_query_with_gid(&mut up_w, &dest, &fast, gid).await;

        let (_, _, resp_fast) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_udp_response_with_meta(&mut dn_r),
        )
        .await
        .expect("fast hijack must not wait for slow lookup");
        assert_eq!(&resp_fast[0..2], &0x4444u16.to_be_bytes());
        let ans_fast = dns_parse_answers(&resp_fast);
        assert_eq!(ans_fast.len(), 1);
        assert_eq!(ans_fast[0].2, vec![10, 9, 8, 7]);

        gate.notify_one();
        let (_, _, resp_slow) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_udp_response_with_meta(&mut dn_r),
        )
        .await
        .expect("slow hijack after gate release");
        assert_eq!(&resp_slow[0..2], &0x3333u16.to_be_bytes());
        let ans_slow = dns_parse_answers(&resp_slow);
        assert_eq!(ans_slow.len(), 1);
        assert_eq!(ans_slow[0].2, vec![10, 9, 8, 7]);
        let mut seen = seen.lock().clone();
        seen.sort();
        assert_eq!(
            seen,
            vec!["fast.hijack.example".to_string(), "slow.hijack.example".to_string()]
        );
    }

    /// GH #274：会话关闭（客户端 EOF）时在途查询任务被取消、managed scope 归零。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_udp_session_shutdown_cancels_in_flight_queries() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let upstream_port = upstream.local_addr().expect("addr").port();
        let seen = Arc::new(tokio::sync::Notify::new());
        let seen_server = Arc::clone(&seen);
        let server = xray_common::testing::spawn("mock-dns-udp-blackhole", async move {
            let mut buf = [0u8; 1500];
            let (_n, _peer) = upstream.recv_from(&mut buf).await.expect("recv");
            seen_server.notify_one();
            std::future::pending::<()>().await;
        });

        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}]}"#,
            std::time::Duration::from_secs(30),
        )
        .expect("dns handler");
        let ctx = Arc::new(xray_frame::PluginContext::for_plugin("dns"));
        let bridge = DnsDispatchBridge::new(
            "dns-shutdown",
            handler,
            test_dns_resolver(),
            Arc::clone(&ctx),
            local_dialer(),
        );
        let dest =
            Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(upstream_port));
        let (up_r, up_w) = xray_buf::pipe::new();
        let mut up_w: Box<dyn xray_buf::io::Writer> = Box::new(up_w);
        let (mut dn_r, dn_w) = xray_buf::pipe::new();
        let fut = bridge.dispatch(&dest, Link::new(Box::new(up_r), Box::new(dn_w)));
        let task = tokio::spawn(async move {
            let _ = fut.await;
        });

        let query = dns_make_query(0x5555, "blackhole.example.com", 1);
        write_udp_query(&mut up_w, &dest, &query).await;
        tokio::time::timeout(std::time::Duration::from_secs(2), seen.notified())
            .await
            .expect("upstream receives query");
        assert!(ctx.arm_scope().in_flight() >= 1, "query task must be tracked in managed scope");

        // 关闭客户端请求侧 → 会话 EOF → 收尾取消在途任务。
        {
            use xray_buf::io::Writer as _;
            up_w.shutdown();
        }
        drop(up_w);
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("session closes on client EOF")
            .expect("session task join");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if ctx.arm_scope().in_flight() == 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "in-flight query must be cancelled/drained on session shutdown"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let closed =
            tokio::time::timeout(std::time::Duration::from_millis(200), dn_r.read_multi_buffer())
                .await;
        if let Ok(Ok(mb)) = closed {
            assert!(mb.is_empty(), "cancelled query must not emit response");
        }
        server.abort();
    }

    /// GH #274：单会话并发在途查询受显式准入限约束（超限包留痕丢弃不无界堆积）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_udp_in_flight_queries_are_bounded() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let upstream_port = upstream.local_addr().expect("addr").port();
        let received = Arc::new(AtomicUsize::new(0));
        let recv_counter = Arc::clone(&received);
        let server = xray_common::testing::spawn("mock-dns-udp-count", async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok(_r) = upstream.recv_from(&mut buf).await else { break };
                recv_counter.fetch_add(1, Ordering::SeqCst);
            }
        });

        let handler = parse_dns_outbound_config(
            br#"{"rule":[{"action":"direct","qType":[1]}]}"#,
            std::time::Duration::from_secs(30),
        )
        .expect("dns handler");
        let ctx = Arc::new(xray_frame::PluginContext::for_plugin("dns"));
        let bridge = DnsDispatchBridge::new(
            "dns-bounded",
            handler,
            test_dns_resolver(),
            Arc::clone(&ctx),
            local_dialer(),
        );
        let dest =
            Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(upstream_port));
        let (up_r, up_w) = xray_buf::pipe::new();
        let mut up_w: Box<dyn xray_buf::io::Writer> = Box::new(up_w);
        let (_dn_r, dn_w) = xray_buf::pipe::new();
        let fut = bridge.dispatch(&dest, Link::new(Box::new(up_r), Box::new(dn_w)));
        let task = tokio::spawn(async move {
            let _ = fut.await;
        });

        let total = DNS_UDP_MAX_IN_FLIGHT + 5;
        for i in 0..total {
            let query = dns_make_query(0x6000 + i as u16, &format!("q{i}.example.com"), 1);
            write_udp_query(&mut up_w, &dest, &query).await;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while received.load(Ordering::SeqCst) < DNS_UDP_MAX_IN_FLIGHT {
            assert!(
                std::time::Instant::now() < deadline,
                "expected {DNS_UDP_MAX_IN_FLIGHT} in-flight forwards, saw {}",
                received.load(Ordering::SeqCst)
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(
            received.load(Ordering::SeqCst),
            DNS_UDP_MAX_IN_FLIGHT,
            "excess queries over admission limit must not reach upstream"
        );

        {
            use xray_buf::io::Writer as _;
            up_w.shutdown();
        }
        drop(up_w);
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("session closes")
            .expect("join");
        let drain_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while ctx.arm_scope().in_flight() > 0 {
            assert!(
                std::time::Instant::now() < drain_deadline,
                "in-flight tasks must drain on session shutdown"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        server.abort();
    }
}

/// uwq9n：DNS-over-TCP 客户端「连上却不读响应」的会话收尾回归 / 反证。
///
/// 修前两侧 loop 抢一把 `Mutex<Box<dyn Writer>>` 且**持锁跨写 await**：客户端
/// 不读 → 写卡死在不可取消的 `write_multi_buffer` future 里 → 另一 loop 卡在
/// 同一把锁上 → 两侧读超时都不再被 poll → 会话永不结束（本模块两条用例修前
/// 全红：本条挂死、并发条在同进程里等不到收尾）。
#[cfg(test)]
mod dns_client_writer_queue {
    #![allow(
        clippy::disallowed_methods,
        reason = "测试面批量豁免（bd 1z3pl ARCH-10）：2 处 spawn 起 dispatch_dns_link 测试会话、1 处 std Instant 为测试超时预算墙钟读数（uwq9n 收尾门）；生产禁令不松，理由同 mod tests 头"
    )]
    use std::{
        future::Future,
        pin::Pin,
        time::{Duration, Instant},
    };

    use xray_buf::{buffer::Buffer, io, multi::MultiBuffer, pipe};

    use super::{tests::local_dialer, *};

    fn test_dns_resolver() -> DnsResolver {
        DnsResolver::Client(std::sync::Arc::new(xray_features::dns::DefaultDnsFeature))
    }

    /// 客户端 TCP 长度前缀查询帧（`Return` 规则命中 → 规则应答，不碰上游）。
    fn query_frame() -> Vec<u8> {
        let mut query = vec![0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in ["example", "com"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let mut frame = vec![(query.len() >> 8) as u8, query.len() as u8];
        frame.extend_from_slice(&query);
        frame
    }

    /// `Return` 规则 → 规则应答（Go dns.go:250-260 同分支），无需真实上游。
    fn respond_handler(idle: Duration) -> xray_proxy_dns::Handler {
        let cfg = xray_proxy_dns::Config {
            rule: vec![xray_proxy_dns::DnsRuleConfig {
                action: xray_proxy_dns::RuleAction::Return,
                q_type: vec![1],
                ..Default::default()
            }],
            ..Default::default()
        };
        xray_proxy_dns::Handler::init(&cfg, idle)
    }

    /// 永不完成的写端 = 客户端不读响应（TCP send buffer 满时 `poll_write` 恒
    /// Pending 的同一形态：写 future 不可取消）。
    struct StalledWriter;

    impl io::Writer for StalledWriter {
        fn write_multi_buffer(
            &mut self,
            _mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
            Box::pin(std::future::pending())
        }
    }

    fn stalled_dest() -> Destination {
        Destination::udp(Address::Domain("8.8.8.8".into()), Port::new(53))
    }

    /// 挂死会话：客户端先投一帧查询、此后既不发也不关（pipe 无 EOF → 只能靠
    /// 空闲超时收尾），响应写端永不完成。
    ///
    /// 返回的 pipe 写端必须保活——drop 即 close = 给读端 EOF（会走 EOF 收尾而
    /// 非本用例要验的空闲超时路径）。
    async fn spawn_stalled_client(idle: Duration) -> (tokio::task::JoinHandle<()>, pipe::Writer) {
        let (link_reader, mut client_query_tx) = pipe::new();
        client_query_tx
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(query_frame())))
            .await
            .expect("seed query frame");
        let session = tokio::spawn(dispatch_dns_link(
            "uwq9n-stalled".into(),
            respond_handler(idle),
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
            stalled_dest(),
            idle,
            false,
            false,
            Link::new(Box::new(link_reader), Box::new(StalledWriter)),
        ));
        (session, client_query_tx)
    }

    /// 反证主体：客户端连上、发一帧、永不读响应 → 会话必须在空闲窗内收尾。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_client_session_ends_within_idle_window() {
        let idle = Duration::from_millis(300);
        // 预算 = 读空闲窗 + 一个排空窗 + 调度余量（墙钟截止轮询，非固定 sleep）。
        let budget = idle * 3 + Duration::from_millis(700);
        let (session, _client_query_tx) = spawn_stalled_client(idle).await;

        let start = Instant::now();
        while !session.is_finished() {
            assert!(
                start.elapsed() < budget,
                "客户端不读响应时会话必须收尾：{budget:?} 内未结束（修前挂死形态）"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        session.await.expect("dns session task must not panic");
    }

    /// 慢客户端不阻塞其它会话：挂死会话空闲窗 5s，健康会话必须在 1s 内完成一个
    /// 完整往返（防修复引入跨会话串行——共享锁 / 全局写队列）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_session_does_not_block_healthy_session() {
        let (stalled, _stalled_query_tx) = spawn_stalled_client(Duration::from_secs(5)).await;

        let idle = Duration::from_secs(5);
        let (link_reader, mut client_query_tx) = pipe::new();
        let (mut client_resp_reader, link_writer) = pipe::new();
        let healthy = tokio::spawn(dispatch_dns_link(
            "uwq9n-healthy".into(),
            respond_handler(idle),
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
            stalled_dest(),
            idle,
            false,
            false,
            Link::new(Box::new(link_reader), Box::new(link_writer)),
        ));

        client_query_tx
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(query_frame())))
            .await
            .expect("client query write");
        let resp =
            tokio::time::timeout(Duration::from_secs(1), client_resp_reader.read_multi_buffer())
                .await
                .expect("健康会话必须远早于挂死会话的空闲窗完成往返")
                .expect("read response");

        let mut bytes = Vec::new();
        for b in resp.iter() {
            bytes.extend_from_slice(b.bytes());
        }
        assert_eq!(
            bytes.len(),
            2 + u16::from_be_bytes([bytes[0], bytes[1]]) as usize,
            "回写必须是完整长度前缀帧"
        );
        assert_eq!(&bytes[2..4], &[0xAB, 0xCD], "响应 ID 必须与查询一致");

        healthy.abort();
        stalled.abort();
    }
}

/// GH #285 / GH #280：DNS proxy TCP 失败策略。
///
/// - GH #285：上游写失败必须上抛为「会话收尾」旗（Go request 臂 `connWriter.WriteMessage` 出错即
///   return err → task.Run 终结）；修前吞错返回 `()`，坏 writer 留在 slot 里， 后续查询全走死写端。
/// - GH #280：客户端回写必须**背压**而非丢弃（Go `writer.WriteMessage` 是阻塞写）；阻塞 上限 =
///   会话空闲窗（Go `CancelAfterInactivity` 到点 `terminate`）。修前 `try_send`
///   失败仅告警、会话继续接查询，被丢响应的请求永久无应答。
#[cfg(test)]
mod dns_tcp_failure_policy {
    #![allow(
        clippy::disallowed_methods,
        reason = "测试面批量豁免（bd 1z3pl ARCH-10）：spawn 起测试会话/上游泵、std Instant 为测试超时预算墙钟读数（uwq9n 同款）；生产禁令不松"
    )]
    use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

    use xray_buf::{buffer::Buffer, io, multi::MultiBuffer, pipe};

    use super::{tests::local_dialer, *};

    fn test_dns_resolver() -> DnsResolver {
        DnsResolver::Client(Arc::new(xray_features::dns::DefaultDnsFeature))
    }

    /// 客户端 TCP 长度前缀查询帧（可带自定义 id 便于多帧连发）。
    fn query_frame(id: u16) -> Vec<u8> {
        let mut query =
            vec![(id >> 8) as u8, (id & 0xFF) as u8, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in ["example", "com"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let mut frame = vec![(query.len() >> 8) as u8, query.len() as u8];
        frame.extend_from_slice(&query);
        frame
    }

    /// `Return` 规则 → 规则应答（不碰上游），与 uwq9n 测试同款。
    fn respond_handler(idle: Duration) -> xray_proxy_dns::Handler {
        let cfg = xray_proxy_dns::Config {
            rule: vec![xray_proxy_dns::DnsRuleConfig {
                action: xray_proxy_dns::RuleAction::Return,
                q_type: vec![1],
                ..Default::default()
            }],
            ..Default::default()
        };
        xray_proxy_dns::Handler::init(&cfg, idle)
    }

    /// 永不完成的写端 = 客户端不读响应（uwq9n 同款替身）。
    struct StalledWriter;

    impl io::Writer for StalledWriter {
        fn write_multi_buffer(
            &mut self,
            _mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
            Box::pin(std::future::pending())
        }
    }

    /// GH #280（单元）：队列填满时 `write_client_frame` 必须**背压等待**，既不
    /// 丢帧也不立返致命。修前 `try_send` 立返 `true`（帧丢 + 会话被关）。
    #[tokio::test]
    async fn full_queue_backpressures_instead_of_dropping() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ClientWrite>(1);
        tx.try_send(ClientWrite::Frame(MultiBuffer::from_buffer(Buffer::from_vec(vec![0u8; 1]))))
            .expect("先占满 1 容量队列");

        let idle = Duration::from_secs(5);
        let waiter = tokio::spawn({
            let tx = tx.clone();
            async move {
                write_client_frame(&tx, "gh280-backpressure", &query_frame(0x2222), idle).await
            }
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiter.is_finished(), "队满必须背压等待，不得立即返回");

        assert!(matches!(rx.recv().await.expect("取走占位帧"), ClientWrite::Frame(_)));
        let fatal = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("占位帧被消费后背压必须放行")
            .expect("task must not panic");
        assert!(!fatal, "背压成功后不得判会话收尾");
        assert!(
            matches!(
                tokio::time::timeout(Duration::from_secs(1), rx.recv())
                    .await
                    .expect("响应必须真的入队（GH #280：不得丢）")
                    .expect("队列未关"),
                ClientWrite::Frame(_)
            ),
            "队里必须是被背压的那一帧响应"
        );
    }

    /// 客户端写永久失败 ⇒ 写者任务退出、队列关闭 ⇒ 后续响应一个都送不出去，
    /// 会话必须收尾（同「不丢帧」政策），不得丢帧后继续接查询。
    struct FailingWriter;

    impl io::Writer for FailingWriter {
        fn write_multi_buffer(
            &mut self,
            _mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
            Box::pin(async { Err(io::Error::WriteError("peer gone".into())) })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn client_write_failure_ends_session_instead_of_dropping() {
        // 空闲窗远离预算 ⇒ 会话只可能因写失败收尾，而不是等读超时。
        let idle = Duration::from_secs(5);
        let (link_reader, mut client_query_tx) = pipe::new();
        let session = tokio::spawn(dispatch_dns_link(
            "gh280-client-gone".into(),
            respond_handler(idle),
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
            Destination::udp(Address::Domain("8.8.8.8".into()), Port::new(53)),
            idle,
            false,
            false,
            Link::new(Box::new(link_reader), Box::new(FailingWriter)),
        ));

        // 持续喂查询：写者任务写失败退出后，之后每个响应都撞「队列已关」⇒
        // 必须收尾（预算 2s ≪ 空闲窗 5s，排除读超时收尾）。
        let pump = tokio::spawn(async move {
            for i in 0u16..200 {
                let mb = MultiBuffer::from_buffer(Buffer::from_vec(query_frame(0x5000 + i)));
                if client_query_tx.write_multi_buffer(mb).await.is_err() {
                    break; // 会话已收尾（读端 drop → pipe 关闭）
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let start = std::time::Instant::now();
        let budget = Duration::from_secs(2);
        while !session.is_finished() {
            assert!(
                start.elapsed() < budget,
                "客户端写失败后会话必须收尾（GH #280），{budget:?} 内未结束"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        session.await.expect("dns session task must not panic");
        pump.abort();
    }

    /// GH #280：客户端不读 → 写者卡死 → 请求循环在背压上等满空闲窗 ⇒ 会话
    /// 确定性收尾（Go `CancelAfterInactivity` 同语义）。持续喂查询不得让它永活
    /// （Go 此形态会泄漏阻塞写 goroutine，这里取有界收尾）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_client_with_continuous_queries_ends_after_idle_window() {
        let idle = Duration::from_millis(300);
        let (link_reader, mut client_query_tx) = pipe::new();
        let session = tokio::spawn(dispatch_dns_link(
            "gh280-stalled".into(),
            respond_handler(idle),
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
            Destination::udp(Address::Domain("8.8.8.8".into()), Port::new(53)),
            idle,
            false,
            false,
            Link::new(Box::new(link_reader), Box::new(StalledWriter)),
        ));

        let pump = tokio::spawn(async move {
            for i in 0u16..200 {
                let mb = MultiBuffer::from_buffer(Buffer::from_vec(query_frame(0x1000 + i)));
                if client_query_tx.write_multi_buffer(mb).await.is_err() {
                    break; // 会话已收尾（读端 drop → pipe 关闭）
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let start = std::time::Instant::now();
        let budget = idle * 3 + Duration::from_millis(700);
        while !session.is_finished() {
            assert!(
                start.elapsed() < budget,
                "客户端不读时背压必须在空闲窗内收尾会话（GH #280），{budget:?} 内未结束"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        session.await.expect("dns session task must not panic");
        pump.abort();
    }

    /// 写端先卡住、由测试放行后正常收字节（= 客户端短暂不读）。
    struct GatedWriter {
        release: tokio::sync::watch::Receiver<bool>,
        out: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl io::Writer for GatedWriter {
        fn write_multi_buffer(
            &mut self,
            mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
            Box::pin(async move {
                let mut release = self.release.clone();
                while !*release.borrow() {
                    if release.changed().await.is_err() {
                        break;
                    }
                }
                let out = self.out.clone();
                let mut buf = out.lock().expect("gate buffer");
                for b in mb.iter() {
                    buf.extend_from_slice(b.bytes());
                }
                Ok(())
            })
        }
    }

    /// GH #280（e2e）：客户端短暂不读（写端卡住）⇒ 会话必须活着背压等待，
    /// 放行后 **40 个响应全部送达**且 ID 一个不少。修前 `try_send` 只送前 17 个
    /// 就把会话关了，其余请求永久无应答。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn responses_survive_transient_write_stall() {
        const QUERIES: u16 = 40;
        let idle = Duration::from_secs(5);
        let (link_reader, mut client_query_tx) = pipe::new();
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        let out = Arc::new(std::sync::Mutex::new(Vec::new()));
        let session = tokio::spawn(dispatch_dns_link(
            "gh280-no-drop".into(),
            respond_handler(idle),
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
            Destination::udp(Address::Domain("8.8.8.8".into()), Port::new(53)),
            idle,
            false,
            false,
            Link::new(
                Box::new(link_reader),
                Box::new(GatedWriter { release: release_rx, out: out.clone() }),
            ),
        ));

        for i in 0..QUERIES {
            client_query_tx
                .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(query_frame(
                    0x3000 + i,
                ))))
                .await
                .expect("feed query frame");
        }
        // 16 帧队列填满后请求循环在背压上等；客户端此时仍未读。
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!session.is_finished(), "写端短暂卡住不得关会话（GH #280：背压而非丢弃）");
        release_tx.send(true).expect("放行写端");

        let start = std::time::Instant::now();
        let budget = Duration::from_secs(3);
        let mut ids = std::collections::BTreeSet::new();
        while ids.len() < QUERIES as usize {
            assert!(
                start.elapsed() < budget,
                "放行后 {QUERIES} 个响应必须全部送达，实到 {} 个",
                ids.len()
            );
            let bytes = out.lock().expect("gate buffer").clone();
            ids.clear();
            let mut rest = &bytes[..];
            while rest.len() >= 2 {
                let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
                if rest.len() < 2 + len {
                    break;
                }
                if len >= 2 {
                    ids.insert(u16::from_be_bytes([rest[2], rest[3]]));
                }
                rest = &rest[2 + len..];
            }
            if ids.len() < QUERIES as usize {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        session.abort();
    }

    /// GH #285（单元）：slot 里缓存的 writer 写失败 ⇒ `write_or_inline_upstream`
    /// 必须返回「会话须收尾」。上游 accept 后立刻断开（RST），轮询写直到写端
    /// 确认坏（首写可能被内核缓冲吞掉，RST 未到时 Ok 属预期）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn upstream_write_failure_reports_session_fatal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            // 立刻 drop ⇒ RST（回环毫秒级到达）
        });

        let conn = tokio::net::TcpStream::connect(("127.0.0.1", upstream_port)).await.unwrap();
        let (_rh, mut wh) =
            tokio::io::split(Box::new(conn) as Box<dyn xray_proxy_dns::DnsUpstreamStream>);
        server.await.unwrap();

        use tokio::io::AsyncWriteExt as _;
        let mut broken = false;
        for _ in 0..40 {
            match wh.write(&[0u8; 16]).await {
                Err(_) => {
                    broken = true;
                    break;
                },
                Ok(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        assert!(broken, "上游断开后写端必须在 2s 内报错");

        let write_slot = Arc::new(tokio::sync::Mutex::new(Some(wh)));
        let (read_tx, _read_rx) = tokio::sync::mpsc::channel(1);
        let (client_tx, _client_rx) = tokio::sync::mpsc::channel::<ClientWrite>(16);
        let upstream =
            Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(upstream_port));

        let fatal = write_or_inline_upstream(
            &write_slot,
            &read_tx,
            &client_tx,
            "gh285-unit",
            &upstream,
            &query_frame(0x4242),
            Duration::from_secs(5),
            local_dialer().as_ref(),
        )
        .await;
        assert!(fatal, "上游写失败必须上抛为会话收尾旗（GH #285）");
    }

    /// GH #285（e2e）：上游连接被对端断开 ⇒ 会话必须终结，客户端 link 全程
    /// 不关（无 EOF、空闲窗远未到）——回归钉「上游坏连接不得续会话」。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn upstream_breakage_terminates_session() {
        // 上游：accept → 250ms 后断开（查询已留在对端缓冲 ⇒ RST）。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(250)).await;
            drop(sock);
        });

        let idle = Duration::from_secs(5);
        let (link_reader, mut client_query_tx) = pipe::new();
        let (client_resp_reader, link_writer) = pipe::new();
        let session = tokio::spawn(dispatch_dns_link(
            "gh285-e2e".into(),
            respond_handler(idle),
            test_dns_resolver(),
            Arc::new(xray_frame::PluginContext::for_plugin("dns")),
            local_dialer(),
            Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(upstream_port)),
            idle,
            true, // own_link：查询原样转发上游（Go dns.go:242-247 防环路径）
            false,
            Link::new(Box::new(link_reader), Box::new(link_writer)),
        ));

        client_query_tx
            .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(query_frame(0x0101))))
            .await
            .expect("write query frame");
        // 保活响应读端（不读）：客户端 link 两侧都在，会话只能因上游故障收尾。

        let start = std::time::Instant::now();
        let budget = Duration::from_secs(2);
        while !session.is_finished() {
            assert!(
                start.elapsed() < budget,
                "上游断开后会话必须终结（GH #285），空闲窗 {idle:?} 远未到"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        session.await.expect("dns session task must not panic");
        let _ = client_resp_reader; // 保活到会话结束之后
    }
}

/// bd 9c8k6 ③：动态 AddOutbound 的「查重 + 插入」必须原子。
///
/// 修前 `ApiOutboundRuntime::add_outbound` = `get_handler` 查重 + `ohm.add`
/// 插入**两步**：并发同 tag 的两个请求都能通过查重，后者 `ohm.add` 静默覆盖
/// 前者的 handler —— 两个调用都返回 Ok，赢家/输家无从分辨（"静默覆盖"）。
///
/// 修后权威判定落在 `SimpleOhm::add_if_absent`（查重与插入同一临界区）：并发同
/// tag 恰好一个成功，其余拿到明确失败（`existing tag found: <tag>`）。
#[cfg(test)]
mod api_outbound_atomic_add {
    #![allow(
        clippy::disallowed_methods,
        reason = "测试面批量豁免（bd 1z3pl ARCH-10）：1 处 spawn 起并发 add_outbound 竞态测试任务；生产禁令不松，理由同 mod tests 头"
    )]
    use std::sync::Arc;

    use xray_app_commander::OutboundRuntime as _;
    use xray_proto::xray::{common::serial::TypedMessage, core::OutboundHandlerConfig};

    use super::*;

    /// 一个最小可建 handler 的出站配置（freedom + 空 settings）。
    fn freedom_outbound(tag: &str) -> OutboundHandlerConfig {
        OutboundHandlerConfig {
            tag: tag.to_string(),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.freedom.Config".to_string(),
                value: Vec::new(),
            }),
            sender_settings: None,
            expire: 0,
            comment: String::new(),
        }
    }

    /// 并发同 tag：恰好 1 成功、N-1 失败，且失败方读到明确错误。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_same_tag_add_outbound_exactly_one_wins() {
        const N: usize = 8;
        let ohm = Arc::new(SimpleOhm::new());
        let runtime = Arc::new(ApiOutboundRuntime::new(Arc::clone(&ohm)));
        let barrier = Arc::new(tokio::sync::Barrier::new(N));
        let mut tasks = Vec::new();
        for _ in 0..N {
            let runtime = Arc::clone(&runtime);
            let barrier = Arc::clone(&barrier);
            let cfg = freedom_outbound("dyn-tag");
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                runtime.add_outbound(&cfg)
            }));
        }
        let mut ok = 0usize;
        let mut errs: Vec<String> = Vec::new();
        for task in tasks {
            match task.await.expect("add_outbound task join") {
                Ok(()) => ok += 1,
                Err(e) => errs.push(e),
            }
        }
        assert_eq!(ok, 1, "并发同 tag 必须恰好 1 个成功（其余明确失败）");
        assert_eq!(errs.len(), N - 1, "其余 {N} - 1 个调用必须失败");
        for e in &errs {
            assert!(
                e.contains("existing tag found"),
                "失败方必须读到明确错误（existing tag found），实得: {e}"
            );
        }
        assert!(
            ohm.get_handler("dyn-tag").is_some(),
            "赢家注册的 handler 必须仍在表内（不得被静默覆盖掉）"
        );
        assert_eq!(
            ohm.get_default_handler().expect("first inserted handler becomes default").tag(),
            "dyn-tag",
            "GH #379: default must be the same registration that won the concurrent add"
        );
    }

    /// 串行重复添加同 tag：第二次明确失败（不覆盖首个 handler）。
    #[tokio::test]
    async fn duplicate_tag_add_outbound_is_rejected_without_overwrite() {
        let ohm = Arc::new(SimpleOhm::new());
        let runtime = ApiOutboundRuntime::new(Arc::clone(&ohm));
        runtime.add_outbound(&freedom_outbound("dup")).expect("first add");
        let err = runtime.add_outbound(&freedom_outbound("dup")).expect_err("dup must fail");
        assert!(err.contains("existing tag found"), "实得: {err}");
        assert!(ohm.get_handler("dup").is_some(), "首个 handler 仍在表内");
    }

    /// GH #385：非空 tag 的 RemoveOutbound 幂等（Go `RemoveHandler` 直接
    /// `delete`，不存在也返 nil）；空 tag 才是错（Go `common.ErrNoClue`）。
    #[tokio::test]
    async fn remove_outbound_is_idempotent_for_unknown_tag() {
        let ohm = Arc::new(SimpleOhm::new());
        let runtime = ApiOutboundRuntime::new(Arc::clone(&ohm));
        runtime.add_outbound(&freedom_outbound("gone")).expect("add");
        runtime.remove_outbound("gone").expect("remove existing");
        assert!(ohm.get_handler("gone").is_none(), "handler 必须已被摘除");
        runtime.remove_outbound("gone").expect("重复 remove 必须幂等（GH #385）");
        runtime.remove_outbound("never-existed").expect("未知非空 tag 不得报错（GH #385）");

        let err = runtime.remove_outbound("").expect_err("空 tag 必须报错");
        assert!(err.contains("not enough information"), "Go ErrNoClue 文案，实得: {err}");
    }

    /// GH #381/#379/#385：动态 AddOutbound 接受多个空 tag（untagged 有序列表），
    /// 首条成 default、列表面同时列出 untagged 与 tagged；空 tag remove 失败。
    #[tokio::test]
    async fn dynamic_untagged_outbounds_coexist_listed_and_first_is_default() {
        let ohm = Arc::new(SimpleOhm::new());
        let runtime = ApiOutboundRuntime::new(Arc::clone(&ohm));
        runtime.add_outbound(&freedom_outbound("")).expect("first untagged outbound");
        runtime.add_outbound(&freedom_outbound("")).expect("second untagged outbound");
        runtime.add_outbound(&freedom_outbound("tagged")).expect("tagged outbound");
        assert_eq!(
            runtime.list_outbound_tags(),
            vec![String::new(), String::new(), "tagged".to_string()],
            "ListOutbounds must include untagged templates plus tagged entries"
        );
        let first = ohm.get_default_handler().expect("first untagged handler is default");
        assert_eq!(first.tag(), "", "first untagged handler becomes default");
        runtime.remove_outbound("").expect_err("empty tag remove must fail (ErrNoClue)");
        runtime.remove_outbound("tagged").expect("remove tagged");
        assert_eq!(
            ohm.list_handler_tags(),
            vec![String::new(), String::new()],
            "removing tagged outbound must not remove untagged entries"
        );
    }

    // ===== GH #277：DNS outbound 无 dns app 时用 DefaultDnsFeature =====

    fn raw_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in domain.trim_end_matches('.').split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    struct StubDnsClient {
        seen: parking_lot::Mutex<Vec<(String, bool, bool, bool)>>,
    }

    #[async_trait::async_trait]
    impl xray_features::dns::DnsClient for StubDnsClient {
        async fn lookup_ip(
            &self,
            domain: &str,
            option: xray_features::dns::IpOption,
        ) -> Result<(Vec<std::net::IpAddr>, u32), xray_features::dns::DnsError> {
            self.seen.lock().push((
                domain.to_string(),
                option.ipv4_enable,
                option.ipv6_enable,
                option.fake_enable,
            ));
            match domain.trim_end_matches('.') {
                "empty.test" => Err(xray_features::dns::DnsError::EmptyResponse),
                "nx.test" => Err(xray_features::dns::DnsError::Rcode(3)),
                _ if option.ipv4_enable => {
                    Ok((vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 2, 3, 4))], 77))
                },
                _ => Ok((vec![std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)], 77)),
            }
        }
    }

    /// GH #277：无 dns app 时 Hijack A/AAAA 经 DefaultDnsFeature 客户端解析并返回，
    /// localdns 不启用 FakeDNS。
    #[tokio::test]
    async fn dns_hijack_uses_fallback_client_without_dns_app() {
        let stub = Arc::new(StubDnsClient { seen: parking_lot::Mutex::new(Vec::new()) });
        let resolver = DnsResolver::Client(stub.clone());

        let query_a = raw_dns_query("fallback.test", xray_proxy_dns::QTYPE_A);
        let resp = handle_ip_query(&query_a, &resolver).await.expect("A response");
        assert_eq!(&resp[..2], &[0xAB, 0xCD], "ID echoed");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1, "one answer");
        assert_eq!(&resp[resp.len() - 4..], &[10, 2, 3, 4], "A rdata from fallback client");

        let query_aaaa = raw_dns_query("fallback.test", xray_proxy_dns::QTYPE_AAAA);
        let resp6 = handle_ip_query(&query_aaaa, &resolver).await.expect("AAAA response");
        assert_eq!(u16::from_be_bytes([resp6[6], resp6[7]]), 1);
        assert_eq!(
            &resp6[resp6.len() - 16..],
            &std::net::Ipv6Addr::LOCALHOST.octets(),
            "AAAA rdata"
        );

        let seen = stub.seen.lock().clone();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].0, "fallback.test");
        assert!(seen[0].1);
        assert!(!seen[0].2, "A query enables only v4");
        assert!(!seen[0].3, "default localdns must not enable FakeDNS");
        assert!(!seen[1].1 && seen[1].2, "AAAA query enables only v6");
    }

    /// GH #277：fallback 客户端的 EmptyResponse/Rcode 映射为 DNS 响应码。
    #[tokio::test]
    async fn dns_hijack_maps_fallback_client_errors_to_rcodes() {
        let stub = Arc::new(StubDnsClient { seen: parking_lot::Mutex::new(Vec::new()) });
        let resolver = DnsResolver::Client(stub);

        let resp = handle_ip_query(&raw_dns_query("empty.test", 1), &resolver)
            .await
            .expect("empty response still replies");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0, "no answers");
        assert_eq!(resp[3] & 0x0F, 0, "rcode 0");

        let resp = handle_ip_query(&raw_dns_query("nx.test", 1), &resolver)
            .await
            .expect("NXDOMAIN still replies");
        assert_eq!(resp[3] & 0x0F, 3, "rcode propagated");
    }

    /// GH #277：配置的 DnsService 优先于默认客户端；两者皆无时回退 DefaultDnsFeature（Go
    /// localdns）。
    #[tokio::test]
    async fn dns_outbound_requires_resolver_and_prefers_configured_service() {
        let stub: Arc<dyn xray_features::dns::DnsClient> =
            Arc::new(StubDnsClient { seen: parking_lot::Mutex::new(Vec::new()) });
        let svc = Arc::new(xray_app_dns::DnsService::new(
            serde_json::from_str::<xray_app_dns::DnsAppConfig>("{}").unwrap().build().unwrap(),
        ));

        assert!(matches!(select_dns_resolver(None, None).unwrap(), DnsResolver::Client(_)));
        assert!(matches!(select_dns_resolver(None, Some(&stub)).unwrap(), DnsResolver::Client(_)));
        assert!(matches!(
            select_dns_resolver(Some(&svc), Some(&stub)).unwrap(),
            DnsResolver::Service(_)
        ));

        // 生产构造入口：无显式解析器时回退 DefaultDnsFeature（Go localdns）也能构造。
        let ob = xray_conf::BuiltOutbound {
            entry: xray_conf::BuiltEntry {
                kind: "dns".to_string(),
                data: br#"{"servers":["8.8.8.8"]}"#.to_vec(),
            },
            tag: "dns-out".to_string(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        };
        let mut bridges = Vec::new();
        let empty_rules = std::collections::HashMap::new();
        build_protocol_handler(&ob, None, &mut bridges, None, None, &empty_rules, None)
            .expect("dns outbound without explicit resolver must fall back to DefaultDnsFeature");
        let mut bridges = Vec::new();
        build_protocol_handler(&ob, None, &mut bridges, None, Some(&stub), &empty_rules, None)
            .expect("dns outbound with fallback client must construct");
    }

    /// GH #534：loopback 出站配置（GH #396：标准类型名下 TypedMessage.value 必须是 protobuf
    /// wire）。
    fn loopback_outbound(tag: &str, inbound_tag: &str) -> OutboundHandlerConfig {
        use prost::Message as _;
        OutboundHandlerConfig {
            tag: tag.to_string(),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.loopback.Config".to_string(),
                value: xray_proto::xray::proxy::loopback::Config {
                    inbound_tag: inbound_tag.to_string(),
                    ..Default::default()
                }
                .encode_to_vec(),
            }),
            sender_settings: None,
            expire: 0,
            comment: String::new(),
        }
    }

    /// 回显 handler：记录重分发 access 并把收到的上行字节原样回写。
    #[derive(Debug)]
    struct EchoDispatch {
        seen: Arc<parking_lot::Mutex<Vec<xray_app_dispatcher::AccessContext>>>,
    }

    impl DispatchHandler for EchoDispatch {
        fn tag(&self) -> &str {
            "echo-out"
        }

        fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
            self.dispatch_with_access(dest, link, xray_app_dispatcher::AccessContext::default())
        }

        fn dispatch_with_access(
            &self,
            _dest: &Destination,
            link: Link,
            access: xray_app_dispatcher::AccessContext,
        ) -> PinFuture<()> {
            self.seen.lock().push(access);
            Box::pin(async move {
                use xray_buf::io::{Reader, Writer};
                let Link { mut writer, mut reader } = link;
                if let Ok(mb) = reader.read_multi_buffer().await {
                    let _ = writer.write_multi_buffer(mb).await;
                }
                writer.shutdown();
            })
        }
    }

    /// GH #534：无 dispatcher sink 的动态 loopback AddOutbound 必须显式失败，
    /// 不得注册一个流量黑洞式 handler（API success + data-plane failure）。
    #[tokio::test]
    async fn dynamic_loopback_without_sink_is_rejected_explicitly() {
        let ohm = Arc::new(SimpleOhm::new());
        let runtime = ApiOutboundRuntime::new(Arc::clone(&ohm));
        let err = runtime
            .add_outbound(&loopback_outbound("dyn-lb", "target-in"))
            .expect_err("sink-less loopback must fail");
        assert!(err.contains("loopback"), "error must name loopback: {err}");
        assert!(err.contains("sink"), "error must name missing sink: {err}");
        assert!(ohm.get_handler("dyn-lb").is_none(), "sink-less loopback must not register");
        assert!(ohm.list_tags().is_empty(), "no tags after rejected add");
    }

    /// GH #534：注入实例 sink 后动态 loopback AddOutbound 重分发到默认出站并
    /// 完成回显往返；Remove 后 handler 释放。
    #[tokio::test]
    async fn dynamic_loopback_with_instance_sink_reinjects_and_echoes() {
        use xray_buf::multi::MultiBuffer;

        let ohm = Arc::new(SimpleOhm::new());
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        ohm.set_default(
            Arc::new(EchoDispatch { seen: Arc::clone(&seen) }) as Arc<dyn DispatchHandler>
        );

        let mut d = DefaultDispatcher::new();
        d.ohm = Some(Arc::clone(&ohm) as Arc<dyn OutboundHandlerManager>);
        let dispatcher = Arc::new(d);
        let sink: Arc<dyn LoopbackSink> =
            Arc::new(DispatcherLoopbackSink::new(Arc::clone(&dispatcher)));
        let runtime = ApiOutboundRuntime::new(Arc::clone(&ohm)).with_loopback_sink(sink);

        runtime
            .add_outbound(&loopback_outbound("dyn-lb", "target-in"))
            .expect("loopback with instance sink registers");
        let handler = ohm.get_handler("dyn-lb").expect("dynamic loopback handler present");

        let origin = xray_app_dispatcher::AccessContext {
            from: "10.0.0.9:5555".to_string(),
            email: "u@example.com".to_string(),
            inbound_tag: "client-in".to_string(),
            inbound_name: "vless".to_string(),
            level: 7,
            ..Default::default()
        };
        let dest = Destination::new(
            Address::Domain("loopback.test".to_string()),
            Port::new(80),
            xray_common::net::network::Network::TCP,
        );
        let (up_r, mut up_w) = xray_buf::pipe::new();
        let (dn_r, dn_w) = xray_buf::pipe::new();
        let outbound_link = Link::new(Box::new(up_r), Box::new(dn_w));

        handler.dispatch_with_access(&dest, outbound_link, origin).await;

        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"ping-loopback");
        up_w.write_multi_buffer(mb).await.expect("write upstream ping");

        let mut down = dn_r;
        let resp =
            tokio::time::timeout(std::time::Duration::from_secs(5), down.read_multi_buffer())
                .await
                .expect("loopback echo within 5s")
                .expect("read echo");
        let got: Vec<u8> = resp.iter().flat_map(|b| b.bytes().to_vec()).collect();
        assert_eq!(got, b"ping-loopback".to_vec(), "dynamic loopback must echo payload");

        let captured = seen.lock().first().cloned().expect("reinjected access recorded");
        assert_eq!(captured.inbound_tag, "target-in", "inbound tag replaced");
        assert!(captured.skip_dns_resolve, "loopback sets SkipDNSResolve");
        assert_eq!(captured.from, "10.0.0.9:5555", "source preserved");
        assert_eq!(captured.email, "u@example.com", "user preserved");
        assert_eq!(captured.level, 7, "level preserved");

        runtime.remove_outbound("dyn-lb").expect("remove dynamic loopback");
        assert!(ohm.get_handler("dyn-lb").is_none(), "handler removed from table");
        let weak = Arc::downgrade(&handler);
        drop(handler);
        tokio::task::yield_now().await;
        assert!(weak.upgrade().is_none(), "removed dynamic handler must be released");
    }
}
