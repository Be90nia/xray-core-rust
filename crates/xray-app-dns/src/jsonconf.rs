//! JSON 配置 → [`DnsServiceConfig`] 桥接。
//!
//! 对应 Go `infra/conf.DNSConfig`（JSON）→ `app/dns/config.go::Config` 的转换。
//! `xray-conf` 把顶层 `dns` 配置作为 `serde_json::Value` 占位序列化为 JSON 字节，
//! 由本模块反序列化为强类型 [`DnsAppConfig`]，再经 [`DnsAppConfig::build`] 构造
//! [`DnsServiceConfig`]（含真实 nameserver clients + 静态 hosts）。
//!
//! ## bd mcpo 后的形态
//!
//! - nameserver `address` 接受域名（如 `"https://dns.google"`）：不再启动期 bootstrap 钉死
//!   IP。经路由出站时由路由系统/outbound 解析；直连兜底每查询 经 `dial::HostResolver`
//!   现解析（上游地址变更后新查询用新 IP）。
//! - nameserver 构造失败（未知 scheme 等）→ `build` 返回错误（Go NewClient 失败 →
//!   实例启动失败语义），不再跳过。
//! - EDNS0 `clientIp` 经 `new_server_with_config` 全量透传到 Server 构造 （4ah3 接通；`new_server`
//!   薄包装保留默认字段行为）。

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use serde::Deserialize;
use xray_geodata::matcher::domain::{DomainRule as MatcherDomainRule, MphDomainMatcher};

use crate::{
    config::{
        IpOption, QueryStrategy, generate_random_tag, ip_option_from_strategy,
        validate_client_ip_len,
    },
    error::DnsError,
    hosts::{HostMapping, StaticHosts},
    nameserver::{Client, NameServerConfig, new_server_with_config},
    server::{DnsServiceConfig, DomainMatcherInfo},
};

/// 顶层 DNS app JSON 配置。对应 Go `infra/conf.DNSConfig`。
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct DnsAppConfig {
    /// Nameserver 列表（每个含 address/port/skipFallback 等）。条目兼容对象
    /// 与裸字符串两种形式（见 `deserialize_servers`）。
    #[serde(deserialize_with = "deserialize_servers")]
    pub servers: Vec<NameServerJson>,
    /// 静态 hosts：key 可带类型前缀（`domain:` / `full:`），value 为 IP 字符串或数组。
    /// GH #265：显式 `null` 等价缺省空表（Go `*HostsWrapper` 指针 null → nil）。
    #[serde(deserialize_with = "deserialize_hosts")]
    pub hosts: serde_json::Map<String, serde_json::Value>,
    /// 全局 EDNS0 client IP（字符串形式，如 `"1.2.3.4"`）。Go tag `clientIp`
    /// （infra/conf/dns.go:163）；此前缺 rename，camelCase 配置被静默忽略（8kha 修复）。
    #[serde(rename = "clientIp")]
    pub client_ip: Option<String>,
    /// 服务 tag（用于日志）；缺省生成随机 tag。
    pub tag: Option<String>,
    #[serde(rename = "queryStrategy")]
    pub query_strategy: Option<String>,
    /// 禁用 fallback（所有 nameserver 都失败时不再兜底）。Go tag
    /// `disableFallback`（infra/conf/dns.go），此前缺 rename → camelCase 配
    /// 置被静默忽略（照旧兜底）；snake 形态保留为别名。
    #[serde(rename = "disableFallback", alias = "disable_fallback")]
    pub disable_fallback: Option<bool>,
    /// 命中匹配后禁用 fallback。Go tag `disableFallbackIfMatch`。
    #[serde(rename = "disableFallbackIfMatch", alias = "disable_fallback_if_match")]
    pub disable_fallback_if_match: Option<bool>,
    /// 禁用 DNS 缓存。对应 Go `disableCache`。
    #[serde(rename = "disableCache")]
    pub disable_cache: Option<bool>,
    /// 缓存过期后继续提供过期数据。对应 Go `serveStale`。
    #[serde(rename = "serveStale")]
    pub serve_stale: Option<bool>,
    /// 过期数据的 TTL（秒）。对应 Go `serveExpiredTTL`。
    #[serde(rename = "serveExpiredTTL")]
    pub serve_expired_ttl: Option<u32>,
    /// 启用并行查询。对应 Go `enableParallelQuery`。
    #[serde(rename = "enableParallelQuery")]
    pub enable_parallel_query: Option<bool>,
    /// 使用系统 hosts 文件。对应 Go `useSystemHosts`。
    #[serde(rename = "useSystemHosts")]
    pub use_system_hosts: Option<bool>,
    /// Lua 调度脚本文件路径。对应 Go `script`（infra/conf/dns.go:158）。
    /// 构建期做 Go 兼容的互斥检查与 prepare（读取+语法编译）；运行期由
    /// `DnsService` 的实例级脚本运行时执行 `HandleDNSQuery`。
    pub script: Option<String>,
    /// 未识别的顶层键（alwc：未知键不得静默丢弃，`build` 时 warn 列出）。
    #[serde(flatten)]
    pub unknown_keys: std::collections::BTreeMap<String, serde_json::Value>,
}

/// 单个 nameserver JSON 配置。对应 Go `infra/conf.NameServerConfig`。
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct NameServerJson {
    /// 服务地址（IP / `tcp://` / `tls://` / `https://` / `quic://`）。
    pub address: String,
    /// 端口覆盖（地址已含端口时忽略）。
    pub port: Option<u16>,
    /// 本 server 的 EDNS0 client IP。Go tag `clientIp`（infra/conf/dns.go:21）；
    /// 此前缺 rename，camelCase 配置被静默忽略（8kha 修复——policy key 依赖此字段）。
    #[serde(rename = "clientIp")]
    pub client_ip: Option<String>,
    /// 是否跳过 fallback。
    #[serde(rename = "skipFallback")]
    pub skip_fallback: bool,
    /// 自定义超时（毫秒）；0 表示默认 4000ms。对应 Go `timeoutMs`
    /// （infra/conf/dns.go:30/57 为 uint64；全 u64 范围精确保留，GH #716；
    /// `timeout` 仅作 Rust 旧配置别名保留）。
    #[serde(rename = "timeoutMs", alias = "timeout")]
    pub timeout: Option<u64>,
    /// 本 server 的查询策略覆写。
    #[serde(rename = "queryStrategy")]
    pub query_strategy: Option<String>,
    /// 仅解析这些域名时使用本 server。对应 Go `domains`（Go 类型 `StringList`：
    /// 字符串形态按逗号切分）。
    #[serde(deserialize_with = "deserialize_string_list")]
    pub domains: Option<Vec<String>>,
    /// 期望返回的 IP 列表（CIDR）。对应 Go `expectedIPs`。
    #[serde(rename = "expectedIPs", deserialize_with = "deserialize_string_list")]
    pub expected_ips: Option<Vec<String>>,
    /// 期望 IP 列表旧名（`expectedIPs` 为空时回填）。对应 Go `expectIPs`
    /// （infra/conf/dns.go:26、dns.go:94-96）。
    #[serde(rename = "expectIPs", deserialize_with = "deserialize_string_list")]
    pub expect_ips: Option<Vec<String>>,
    #[serde(rename = "unexpectedIPs", deserialize_with = "deserialize_string_list")]
    pub unexpected_ips: Option<Vec<String>>,
    /// 本 server 的 tag（路由引用用）。对应 Go `tag`。
    pub tag: Option<String>,
    /// 是否最终查询。对应 Go `finalQuery`。
    #[serde(rename = "finalQuery")]
    pub final_query: Option<bool>,
    /// 本 server 禁用缓存。对应 Go `disableCache`。
    #[serde(rename = "disableCache")]
    pub disable_cache: Option<bool>,
    /// 是否优先解析（本 server 命中 expectedIPs 时强制启用）。对应 Go `NameServer.ActPrior`。
    #[serde(rename = "actPrior")]
    pub act_prior: Option<bool>,
    /// 是否降级解析（本 server 命中 unexpectedIPs 时强制启用）。对应 Go `NameServer.ActUnprior`。
    #[serde(rename = "actUnprior")]
    pub act_unprior: Option<bool>,
    /// 策略 ID。供上游派生 hash（独立 issue 8kha）。对应 Go proto `NameServer.policyID`。
    #[serde(rename = "policyID")]
    pub policy_id: Option<u32>,
    /// 缓存过期后继续提供过期数据。对应 Go `serveStale`。
    #[serde(rename = "serveStale")]
    pub serve_stale: Option<bool>,
    /// 过期数据可服务的负 TTL（秒）。对应 Go `serveExpiredTTL`。
    #[serde(rename = "serveExpiredTTL")]
    pub serve_expired_ttl: Option<u32>,
    /// 负缓存 TTL（秒）；None/0 = 禁用。Rust 内部 cache 字段，Go 端无对应 JSON 字段。
    #[serde(rename = "negativeTtlSecs")]
    pub negative_ttl_secs: Option<u32>,
    /// 服务 id。对应 Go `id`（infra/conf/dns.go:19；注入 Lua script 桥
    /// `xray.dns.Servers[i].ID`，见 app/dns/lua.go:48,61 与 script.rs）。
    pub id: Option<String>,
    /// 未识别的键（alwc：未知键不得静默丢弃，`build` 时 warn 列出）。
    #[serde(flatten)]
    pub unknown_keys: std::collections::BTreeMap<String, serde_json::Value>,
}

/// 单个 server 条目的双形式反序列化：裸字符串等价 `{address: <str>, ..其余字段默认}`，
/// 其余值走原对象 derive 路径。对齐 Go `infra/conf.NameServerConfig.UnmarshalJSON`
/// （infra/conf/dns.go:37-41：先试字符串 Address，成功即返回，失败再试结构体）；
/// v2rayN 等客户端会在 `servers` 数组内混用两种形式。经 [`DnsAppConfig::servers`]
/// 接线（唯一生产解析入口）；不在类型上自定义 `Deserialize`——对象路径若再走
/// `serde_json::from_value::<NameServerJson>` 会递归回自定义 impl，且镜像结构体
/// 会引入字段漂移风险。
fn name_server_from_json(value: serde_json::Value) -> Result<NameServerJson, serde_json::Error> {
    match value {
        serde_json::Value::String(address) => Ok(NameServerJson { address, ..Default::default() }),
        other => serde_json::from_value(other),
    }
}

/// [`DnsAppConfig::servers`] 的逐条目双形式兼容（`deserialize_with` 接线）。
fn deserialize_servers<'de, D>(deserializer: D) -> Result<Vec<NameServerJson>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // GH #265：Go `[]*NameServerConfig` 切片 `null` → nil（等价缺省空表），
    // 非 null 非数组形状仍报错。
    let vals = Option::<Vec<serde_json::Value>>::deserialize(deserializer)?.unwrap_or_default();
    vals.into_iter()
        .map(name_server_from_json)
        .collect::<Result<Vec<_>, _>>()
        .map_err(serde::de::Error::custom)
}

/// [`DnsAppConfig::hosts`] 的 `null` 兼容（GH #265：Go `*HostsWrapper` null → nil
/// 等价空表；非 null 非对象形状仍报错）。
fn deserialize_hosts<'de, D>(
    deserializer: D,
) -> Result<serde_json::Map<String, serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<serde_json::Map<String, serde_json::Value>>::deserialize(deserializer)? {
        Some(map) => Ok(map),
        None => Ok(serde_json::Map::new()),
    }
}

/// Go `infra/conf.StringList.UnmarshalJSON`（infra/conf/common.go:28-46）语义的
/// `Option<Vec<String>>` 形态：**字符串**按 `,` 切分（不 trim、不丢空串），
/// **数组**元素原样（元素内不再切），数组内非字符串条目硬错（静默丢会让规则变宽）。
fn deserialize_string_list<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;

    match Option::<serde_json::Value>::deserialize(deserializer)? {
        None | Some(serde_json::Value::Null) => Ok(None),
        // Go `strings.Split(rawstr, ",")`：不 trim。
        Some(serde_json::Value::String(s)) => Ok(Some(s.split(',').map(str::to_string).collect())),
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .map(|x| {
                x.as_str().map(str::to_string).ok_or_else(|| {
                    D::Error::custom(format!("string list entry is not a string: {x}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(other) => Err(D::Error::custom(format!("unknown format of a string list: {other}"))),
    }
}

impl DnsAppConfig {
    /// 构造 [`DnsServiceConfig`]：解析全局策略 → 构建 clients → 构建 hosts。
    ///
    /// 不可构造的 nameserver（如域名地址）被跳过并告警，而非让整个 dns feature
    /// 注册失败——保持 Go 的「尽力而为」语义。
    pub fn build(self) -> Result<DnsServiceConfig, DnsError> {
        self.build_with_system_hosts_path(&crate::hosts::system_hosts_path())
    }

    /// 同 [`build`](Self::build)，但系统 hosts 文件路径可注入（测试/嵌入缝，不依赖
    /// 宿主真实 hosts 文件）。`useSystemHosts=false` 时不访问该路径。
    pub fn build_with_system_hosts_path(
        self,
        system_hosts_path: &std::path::Path,
    ) -> Result<DnsServiceConfig, DnsError> {
        // alwc：未知键不得静默丢弃——顶层 + 逐 server 聚合成一条 warn。
        // 已知键（含 serde alias `timeout`、Rust 扩展 actPrior/actUnprior/policyID/
        // negativeTtlSecs）已被字段消费，不会进入 unknown_keys。
        let mut unknown_report: Vec<String> = unknown_keys_report("dns", &self.unknown_keys, None);
        for (i, ns) in self.servers.iter().enumerate() {
            unknown_report.extend(unknown_keys_report(
                "dns",
                &ns.unknown_keys,
                Some(&format!("servers[{i}] (address={:?})", ns.address)),
            ));
        }
        if !unknown_report.is_empty() {
            tracing::warn!(
                keys = ?unknown_report,
                "dns config: unrecognized keys are ignored (must match Go infra/conf/dns.go names or the Rust legacy aliases)"
            );
        }

        // Go `infra/conf/dns.go:275-283`：script 与
        // disableFallback/disableFallbackIfMatch/enableParallelQuery 及任何 server 的
        // domains/skipFallback/finalQuery 互斥 → 配置构建期硬错（顺序先于脚本 prepare）。
        if let Some(script) = self.script.as_deref().filter(|s| !s.is_empty()) {
            if self.disable_fallback.unwrap_or(false)
                || self.disable_fallback_if_match.unwrap_or(false)
                || self.enable_parallel_query.unwrap_or(false)
            {
                return Err(DnsError::Features(xray_features::dns::DnsError::Other(
                    "DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery".into(),
                )));
            }
            for (i, server) in self.servers.iter().enumerate() {
                if server.domains.as_ref().is_some_and(|d| !d.is_empty())
                    || server.skip_fallback
                    || server.final_query.unwrap_or(false)
                {
                    return Err(DnsError::Features(xray_features::dns::DnsError::Other(format!(
                        "DNS script cannot be used with domains, skipFallback or finalQuery in server {i}"
                    ))));
                }
            }
            // Go `newScriptEngine`（app/dns/script.go:22 / dns.go:174-178）：解析脚本
            // 文件并语法编译；失败即构建期报错，带脚本路径与行列上下文。
            crate::script::validate_script(script)?;
        }

        let query_strategy = parse_query_strategy(self.query_strategy.as_deref());
        let base_ip_option = ip_option_from_strategy(query_strategy);
        // Go dns.go:89-92：`defaultTag := config.Tag`，空则随机——**在构建 clients
        // 之前**算定，各 nameserver 缺 tag 时用它（dns.go:142-145 `tag := defaultTag`）。
        // 缺这层，client tag 恒随机 → 配置了顶层 `tag` 也命不中 ownLink。
        let service_tag = match self.tag.as_deref() {
            Some(t) if !t.is_empty() => t.to_string(),
            _ => generate_random_tag(),
        };

        let client_ip = parse_client_ip(self.client_ip.as_deref())?;
        validate_client_ip_len(client_ip.len())?;

        let datadir = resolve_asset_dir();
        let loader = xray_geodata::loader::GeoDataLoader::new(datadir.clone());

        let mut clients: Vec<Arc<Client>> = Vec::with_capacity(self.servers.len());
        // kvl：聚合 per-nameserver domain 规则（对应 Go dns.go effectiveRules/matcherInfos）。
        let mut all_rules: Vec<MatcherDomainRule> = Vec::new();
        let mut matcher_infos: Vec<DomainMatcherInfo> = Vec::new();
        // 8kha：policy_id = 8 元组等价类的顺序编号。对应 Go `buildPolicyID`
        // （infra/conf/dns.go:288-352）：规范化 key → map 去重，`nextPolicyID`
        // 从 1 递增；相同元组复用同 id。非 hash（Go 语义如此），消费端
        // `make_groups` 仅按 id 相等分组。
        let mut policy_map: HashMap<String, u32> = HashMap::new();
        let mut next_policy_id: u32 = 1;
        for (i, ns) in self.servers.iter().enumerate() {
            // JSON `policyID` 非零为手动覆盖（4ah3 钦定扩展，Go 无此字段）；
            // 否则用派生值。
            let policy_id = match ns.policy_id.filter(|&v| v != 0) {
                Some(v) => v,
                None => *policy_map.entry(policy_key(ns)).or_insert_with(|| {
                    let id = next_policy_id;
                    next_policy_id += 1;
                    id
                }),
            };
            // Go nameserver.go:150-153：NewClient 失败（nameserver 构造/matcher
            // 构建等）→ NewClient 返回错误 → dns app 整体启动失败，而非跳过。
            let c = build_client(
                ns,
                &client_ip,
                base_ip_option,
                &datadir,
                policy_id,
                self.disable_cache.unwrap_or(false),
                self.serve_stale.unwrap_or(false),
                self.serve_expired_ttl.unwrap_or(0),
                &service_tag,
            )?;
            let client_idx = clients.len() as u16;
            clients.push(Arc::new(c));
            // localhost server 优先本地域（Go localTLDsAndDotlessDomainsRules）。
            let push_rule = |dt,
                             value: &str,
                             infos: &mut Vec<DomainMatcherInfo>,
                             rules: &mut Vec<MatcherDomainRule>| {
                infos.push(DomainMatcherInfo { client_idx, domain_rule: value.to_string() });
                rules.push(MatcherDomainRule::new(dt, value, rules.len() as u32));
            };
            if ns.address.trim().eq_ignore_ascii_case("localhost") {
                for (dt, v) in local_tlds_and_dotless_rules() {
                    push_rule(dt, v, &mut matcher_infos, &mut all_rules);
                }
            }
            for s in ns.domains.iter().flatten() {
                // Go infra/conf/dns.go:89-92 ParseDomainRules 失败 → 整体报错
                // 启动失败。修复前 warn+skip 静默丢规则 → domain 限定失效，
                // server 退化全域名 fallback（bd wmdn③）。
                let entries = parse_ns_domain_rule(s, &datadir, &loader).map_err(|e| {
                    DnsError::Features(xray_features::dns::DnsError::Other(format!(
                        "parse dns domain rule {s}: {e}"
                    )))
                })?;
                for (dt, v) in entries {
                    // 正则规则在此先编译一次：末尾全局 matcher 构建失败只剩裸原因，
                    // 无位置信息（bd P1-5 要求错误可定位到配置项）。
                    if dt == xray_geodata::matcher::domain::DomainType::Regex {
                        xray_geodata::matcher::RegexMatcher::new(&v).map_err(|e| {
                            DnsError::Features(xray_features::dns::DnsError::Other(format!(
                                "dns servers[{i}] (address={:?}) domains {s:?}: {e}",
                                ns.address
                            )))
                        })?;
                    }
                    matcher_infos.push(DomainMatcherInfo { client_idx, domain_rule: s.clone() });
                    all_rules.push(MatcherDomainRule::new(dt, v, all_rules.len() as u32));
                }
            }
        }

        // Go dns.go:167-170：无任何 nameserver 时注入 `localhost` client
        // （NewLocalDNSClient —— nameserver_local.go:51-53，系统 resolver 兜底）。
        // 注意：Go 此路径不走 updateRules，故不加 localTLDs 域名规则。
        if clients.is_empty() {
            match crate::nameserver::local::new_local_name_server() {
                Ok(server) => {
                    clients.push(Arc::new(Client::new(
                        NameServerConfig::default(),
                        base_ip_option,
                        server,
                    )?));
                },
                // Go NewLocalNameServer 不会失败；Rust 系统 resolver 配置不可读时
                // 保持空 clients（查询时返回 EmptyResponse）而非阻断整个 feature。
                Err(e) => tracing::warn!(error = %e, "dns: default localhost client unavailable"),
            }
        }
        let domain_matcher = if all_rules.is_empty() {
            None
        } else {
            // Go dns.go:162-165：`BuildDomainMatcher` 失败 → `New` 返回错误 → 实例启动
            // 失败。此前 warn + None ⇒ 整个 DNS 域限定失效（后续所有域名都允许解析），
            // 用户配了 white/black 白名单却写错一个就静默变「全域放行」（bd P1-5）。
            let matcher = MphDomainMatcher::build(&all_rules).map_err(|e| {
                DnsError::Features(xray_features::dns::DnsError::Other(format!(
                    "dns: domain matcher build failed ({} rule(s) from per-nameserver \"domains\"): {e}",
                    all_rules.len()
                )))
            })?;
            Some(Box::new(matcher) as Box<dyn xray_geodata::matcher::domain::DomainMatcher>)
        };

        let mut mappings = parse_hosts(&self.hosts, &datadir, &loader)?;
        // 98g：useSystemHosts → 系统 hosts 合并（对应 Go readSystemHosts）。
        // GH #260：读失败必须传播（不再静默当空表）。
        if self.use_system_hosts.unwrap_or(false) {
            mappings.extend(crate::hosts::read_system_hosts_from_path(system_hosts_path)?);
        }
        let hosts = StaticHosts::new(mappings)?;

        let tag = service_tag;

        Ok(DnsServiceConfig {
            client_ip,
            query_strategy,
            tag,
            hosts,
            clients,
            disable_fallback: self.disable_fallback.unwrap_or(false),
            disable_fallback_if_match: self.disable_fallback_if_match.unwrap_or(false),
            enable_parallel_query: self.enable_parallel_query.unwrap_or(false),
            disable_cache: self.disable_cache.unwrap_or(false),
            serve_stale: self.serve_stale.unwrap_or(false),
            serve_expired_ttl: self.serve_expired_ttl.unwrap_or(0),
            use_system_hosts: self.use_system_hosts.unwrap_or(false),
            domain_matcher,
            matcher_infos,
            script: self.script.filter(|s| !s.is_empty()),
        })
    }
}

/// 聚合一层未知键为可读列表；`scope` 为 None 表顶层，Some 前缀表嵌套位置。
fn unknown_keys_report(
    scope_root: &str,
    unknown: &std::collections::BTreeMap<String, serde_json::Value>,
    scope: Option<&str>,
) -> Vec<String> {
    match scope {
        None => unknown.keys().map(|k| format!("{scope_root}.{k}")).collect(),
        Some(s) => unknown.keys().map(|k| format!("{scope_root}.{s}.{k}")).collect(),
    }
}

/// 解析查询策略字符串。未知值回退到 `UseIp`（与 Go 默认一致）。
///
/// 别名表完整对齐 Go `resolveQueryStrategy`（infra/conf/dns.go:381-394）：
/// - `UseIP`：useip / use_ip / use-ip
/// - `UseIPv4`：useip4 / useipv4 / use_ip4 / use_ipv4 / use_ip_v4 / use-ip4 / use-ipv4 / use-ip-v4
/// - `UseIPv6`：useip6 / useipv6 / use_ip6 / use_ipv6 / use_ip_v6 / use-ip6 / use-ipv6 / use-ip-v6
/// - `UseSys`：usesys / usesystem / use_sys / use_system / use-sys / use-system
/// - `Lookup` 不在 Go 别名表内——保留为未知
fn parse_query_strategy(s: Option<&str>) -> QueryStrategy {
    match s.map(str::to_ascii_lowercase).as_deref() {
        Some(
            "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4" | "use-ipv4"
            | "use-ip-v4",
        ) => QueryStrategy::UseIp4,
        Some(
            "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6" | "use-ipv6"
            | "use-ip-v6",
        ) => QueryStrategy::UseIp6,
        Some("usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system") => {
            QueryStrategy::UseSys
        },
        Some("useip" | "use_ip" | "use-ip") => QueryStrategy::UseIp,
        _ => QueryStrategy::UseIp,
    }
}

/// 解析 EDNS0 client IP 字符串为字节（空串 → 空 Vec）。
fn parse_client_ip(s: Option<&str>) -> Result<Vec<u8>, DnsError> {
    match s.filter(|t| !t.is_empty()) {
        None => Ok(Vec::new()),
        Some(text) => {
            let ip: IpAddr = text.parse().map_err(|_| {
                DnsError::Features(xray_features::dns::DnsError::Other(format!(
                    "invalid clientIp: {text}"
                )))
            })?;
            Ok(match ip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            })
        },
    }
}

/// 把 JSON `port` 注入地址字符串（地址已含端口或 scheme 路径时不重复注入）。
fn build_server_url(address: &str, port: Option<u16>) -> String {
    let Some(p) = port.filter(|&p| p != 0) else {
        return address.to_string();
    };
    if let Some((scheme, rest)) = address.split_once("://") {
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        // GH #269：IPv6 字面量的冒号 ≠ 端口分隔符。bracketed host 仅当 `]:数字`
        // 才算已带端口；裸 host 维持"含冒号即视为已带端口"（裸 v6 本就歧义，不动）。
        let has_explicit_port = if host.starts_with('[') {
            host.rsplit_once("]:").is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        } else {
            host.contains(':')
        };
        if has_explicit_port {
            return address.to_string();
        }
        if path.is_empty() {
            format!("{scheme}://{host}:{p}")
        } else {
            format!("{scheme}://{host}:{p}/{path}")
        }
    } else if address.contains(':') {
        address.to_string()
    } else {
        format!("{address}:{p}")
    }
}

/// 从 JSON nameserver 构造 [`Client`]。
///
/// `derived_policy_id` 为上游按 8 元组派生的策略 id（`build` 循环）；
/// JSON `policyID` 非零时覆盖之（Go 无此字段，见 `build`）。
#[allow(clippy::too_many_arguments)] // Go 装配 API 参数面直译，打包结构属 API 变更
fn build_client(
    ns: &NameServerJson,
    global_client_ip: &[u8],
    base_ip_option: IpOption,
    datadir: &std::path::Path,
    derived_policy_id: u32,
    global_disable_cache: bool,
    global_serve_stale: bool,
    global_serve_expired_ttl: u32,
    // 顶层 `dns.tag`（空则已由 `build` 生成随机值）：per-server 无 tag 时的
    // 缺省（Go dns.go:142-145 `tag := defaultTag`）。
    global_tag: &str,
) -> Result<Client, DnsError> {
    let client_ip = parse_client_ip(ns.client_ip.as_deref())?;
    let client_ip = if client_ip.is_empty() {
        global_client_ip.to_vec()
    } else {
        validate_client_ip_len(client_ip.len())?;
        client_ip
    };
    // bd mcpo：域名地址（如 `tls://dns.example.com`）不再启动期 bootstrap 钉死 IP，
    // 直接把域名传给 nameserver——经路由出站时由路由系统解析，直连兜底每查询
    // 现解析（上游地址变更后新查询用新 IP）。
    let url = build_server_url(&ns.address, ns.port);

    // 6r0：expectedIPs/unexpectedIPs → IpRule（CIDR + geoip 展开）。
    // expectedIPs 为空时回填 expectIPs（Go dns.go:94-96，policy key 同读回填值）。
    // Go infra/conf/dns.go:98-116："*" 哨兵剥离并推导 actPrior/actUnprior
    // （此前 "*" 不剥离，混合列表变硬过滤且优先/降级语义丢失）。
    let (expected_entries, star_prior) = strip_star_sentinel(effective_expected_ips(ns));
    let (unexpected_entries, star_unprior) =
        strip_star_sentinel(ns.unexpected_ips.as_deref().unwrap_or(&[]));
    let expected_ip_rules = parse_ns_ip_rules(&expected_entries, datadir)?;
    let unexpected_ip_rules = parse_ns_ip_rules(&unexpected_entries, datadir)?;

    let ns_cfg = NameServerConfig {
        client_ip,
        skip_fallback: ns.skip_fallback,
        timeout_ms: ns.timeout.unwrap_or(0),
        query_strategy: ns.query_strategy.as_deref().map(|s| parse_query_strategy(Some(s))),
        // Go dns.go:142-145：`tag := defaultTag; if len(ns.Tag) > 0 { tag = ns.Tag }`
        // ——缺省不是随机量，而是顶层 `dns.tag`（校验点 = is_own_link 的 client 集合）。
        tag: match ns.tag.as_deref() {
            Some(t) if !t.is_empty() => t.to_string(),
            _ => global_tag.to_string(),
        },
        final_query: ns.final_query.unwrap_or(false),
        // Go app/dns/dns.go:127-130：disableCache := config.DisableCache;
        // if ns.DisableCache != nil { disableCache = *ns.DisableCache }。
        disable_cache: Some(ns.disable_cache.unwrap_or(global_disable_cache)),
        // Go app/dns/dns.go:131-139：per-NS optional 覆盖全局缺省
        // （serveStale := config.ServeStale; if ns.ServeStale != nil { ... }）。
        serve_stale: Some(ns.serve_stale.unwrap_or(global_serve_stale)),
        serve_expired_ttl: Some(ns.serve_expired_ttl.unwrap_or(global_serve_expired_ttl)),
        act_prior: ns.act_prior.unwrap_or(false) || star_prior,
        act_unprior: ns.act_unprior.unwrap_or(false) || star_unprior,
        negative_ttl_secs: ns.negative_ttl_secs,
        policy_id: ns.policy_id.filter(|&v| v != 0).unwrap_or(derived_policy_id),
        expected_ip_rules,
        unexpected_ip_rules,
        ..Default::default()
    };

    // 4ah3：ns_cfg 全量经 new_server_with_config 流入具体 nameserver 构造
    // （Go nameserver.go NewServer 收全量 proto——cache/timeout/clientIp 不丢字段）。
    let (server, ns_cfg) = new_server_with_config(&url, ns_cfg)?;
    let mut client = Client::new(ns_cfg, base_ip_option, server)?;
    // Go nameserver.go:101 `client := &Client{id: ns.Id}`：仅 Lua 脚本桥使用。
    client.id = ns.id.clone().unwrap_or_default();
    Ok(client)
}

/// Go dns.go:94-96：`expectedIPs` 为空时回填 `expectIPs`（`Build` 内改写，
/// `buildPolicyID` 与 IP 规则解析均读回填后的值）。
fn effective_expected_ips(ns: &NameServerJson) -> &[String] {
    const EMPTY: &[String] = &[];
    let expected = ns.expected_ips.as_deref().unwrap_or(EMPTY);
    if expected.is_empty() { ns.expect_ips.as_deref().unwrap_or(EMPTY) } else { expected }
}

/// Go infra/conf/dns.go:98-116：列表中 `"*"` 哨兵剥离，返回（剥离后列表, 是否含 *）。
fn strip_star_sentinel(list: &[String]) -> (Vec<String>, bool) {
    let mut out = Vec::with_capacity(list.len());
    let mut starred = false;
    for s in list {
        if s == "*" {
            starred = true;
        } else {
            out.push(s.clone());
        }
    }
    (out, starred)
}

/// 构造 policy 等价键。对应 Go `buildPolicyID` 的 key 段构造
/// （infra/conf/dns.go:291-343）：`client|skip|qs|tag|domains|expected|expect|unexpected`
/// 8 段，`|` 分隔；列表段元素 trim + 小写 + 排序后逗号连接，空列表为 `=[]`；
/// `*` 不剥离（dns.go:99-106 的 actPrior 剥离只写局部变量，不影响 key）；
/// `client` 段用 per-server JSON 值的规范化 IP 形式（全局 `clientIp` 不参与）。
fn policy_key(ns: &NameServerJson) -> String {
    fn write_list(sb: &mut String, tag: &str, lst: &[String]) {
        sb.push_str(tag);
        if lst.is_empty() {
            sb.push_str("=[]|");
            return;
        }
        let mut cp: Vec<String> = lst.iter().map(|s| s.trim().to_lowercase()).collect();
        cp.sort();
        sb.push('=');
        sb.push_str(&cp.join(","));
        sb.push('|');
    }

    let mut sb = String::new();
    match ns.client_ip.as_deref().filter(|t| !t.is_empty()) {
        Some(text) => {
            // Go 写 net.Address 规范化形式（IP canonical，如 v6 压缩小写）。
            let canon = text
                .parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| text.to_string());
            sb.push_str("client=");
            sb.push_str(&canon);
            sb.push('|');
        },
        None => sb.push_str("client=none|"),
    }
    sb.push_str(if ns.skip_fallback { "skip=1|" } else { "skip=0|" });
    sb.push_str("qs=");
    sb.push_str(&ns.query_strategy.as_deref().unwrap_or_default().trim().to_lowercase());
    sb.push('|');
    sb.push_str("tag=");
    sb.push_str(&ns.tag.as_deref().unwrap_or_default().trim().to_lowercase());
    sb.push('|');
    write_list(&mut sb, "domains", ns.domains.as_deref().unwrap_or(&[]));
    write_list(&mut sb, "expected", effective_expected_ips(ns));
    write_list(&mut sb, "expect", ns.expect_ips.as_deref().unwrap_or(&[]));
    write_list(&mut sb, "unexpected", ns.unexpected_ips.as_deref().unwrap_or(&[]));
    sb
}

/// 资源目录（geosite.dat / geoip.dat 查找路径）。
///
/// 统一走 platform 探测（`XRAY_LOCATION_ASSET` → exe 目录 → 非 Windows 共享
/// 安装路径，Go others.go:15-32）；此前 env 未设时回退 cwd，非 cwd 启动
/// （systemd/计划任务）下 DNS `geosite:` 规则会 fail-closed 启动失败。
fn resolve_asset_dir() -> std::path::PathBuf {
    xray_common::platform::get_asset_dir()
}

/// 本地域 TLD + 无点域名规则（Go `localTLDsAndDotlessDomainsRules`，app/dns/config.go）。
fn local_tlds_and_dotless_rules() -> Vec<(xray_geodata::matcher::domain::DomainType, &'static str)>
{
    use xray_geodata::matcher::domain::DomainType;
    vec![
        (DomainType::Regex, "^[^.]+$"),
        (DomainType::Domain, "local"),
        (DomainType::Domain, "localdomain"),
        (DomainType::Domain, "localhost"),
        (DomainType::Domain, "lan"),
        (DomainType::Domain, "home.arpa"),
        (DomainType::Domain, "example"),
        (DomainType::Domain, "invalid"),
        (DomainType::Domain, "test"),
    ]
}

/// 解析单条 domain 规则字符串。`default_type`：ns domains 用 Substr
/// （Go `ParseDomainRule(s, Domain_Substr)`），hosts key 用 Full。
///
/// 返回 `(DomainType, value)`；geosite 条目经 loader 展开为多条。
fn parse_domain_rule_entries(
    s: &str,
    default_type: xray_geodata::geosite::DomainType,
    datadir: &std::path::Path,
    loader: &xray_geodata::loader::GeoDataLoader,
) -> Result<Vec<(xray_geodata::matcher::domain::DomainType, String)>, DnsError> {
    use xray_geodata::{matcher::domain::DomainType, pb::domain_rule::Value as DV};

    let pb_rule = xray_geodata::rule_parser::parse_domain_rule(s, default_type, datadir)
        .map_err(|e| DnsError::Features(xray_features::dns::DnsError::Other(e.to_string())))?;
    let Some(value) = pb_rule.value else {
        return Ok(Vec::new());
    };
    // pb `Domain.Type` 与 matcher `DomainType` 编号不同（见 protos/common/geodata/geodat.proto）：
    // pb = Substr0/Regex1/Domain2/Full3，matcher = Full0/Domain1/Substr2/Regex3。
    // 直接透传 `from_i32` 会把每类规则错位一格（Substr→Full、Regex→Domain…）：
    // `domains:["google.com"]` 只精确匹配、`regexp:` 永不编译。
    // 单一来源见 `xray_geodata::matcher::domain::from_proto_type`。
    fn to_matcher_type(t: i32) -> Result<DomainType, DnsError> {
        xray_geodata::matcher::domain::from_proto_type(t).ok_or_else(|| {
            DnsError::Features(xray_features::dns::DnsError::Other(format!(
                "unknown domain type: {t}"
            )))
        })
    }
    match value {
        DV::Custom(d) => Ok(vec![(to_matcher_type(d.r#type)?, d.value)]),
        DV::Geosite(g) => {
            let file = if g.file.is_empty() { "geosite.dat" } else { &g.file };
            let site = loader.load_site_with_attrs(file, &g.code, &g.attrs).map_err(|e| {
                DnsError::Features(xray_features::dns::DnsError::Other(e.to_string()))
            })?;
            Ok(site
                .domain
                .into_iter()
                .filter_map(|d| Some((to_matcher_type(d.r#type).ok()?, d.value)))
                .collect())
        },
    }
}

/// ns `domains` 条目（Go `ParseDomainRule(s, Domain_Substr)`）。
fn parse_ns_domain_rule(
    s: &str,
    datadir: &std::path::Path,
    loader: &xray_geodata::loader::GeoDataLoader,
) -> Result<Vec<(xray_geodata::matcher::domain::DomainType, String)>, DnsError> {
    parse_domain_rule_entries(s, xray_geodata::geosite::DomainType::Substr, datadir, loader)
}

/// hosts key（Go `ParseDomainRule(rule, Domain_Full)`，infra/conf/dns.go:258）。
fn parse_hosts_key(
    s: &str,
    datadir: &std::path::Path,
    loader: &xray_geodata::loader::GeoDataLoader,
) -> Result<Vec<(xray_geodata::matcher::domain::DomainType, String)>, DnsError> {
    parse_domain_rule_entries(s, xray_geodata::geosite::DomainType::Full, datadir, loader)
}

/// 解析 nameserver IP 规则字符串列表（CIDR / `!` 反向 / geoip tag）。
///
/// 只做「字符串 → proto `IpRule`」，`geoip:`/`ext:`/`ext-ip:` 保持 tag 形态交给
/// `IP_REG.build_ip_matcher` 在**构造期**解析（Go `nameserver.go:115`
/// `IPReg.BuildIPMatcher` 同路径）。此前在此把 geoip 展开成 CIDR 是绕开注册表的
/// 旧路（`build_optimized_ip_matcher` 的 geoip 分支曾是空集 stub），展开还会丢
/// tag 身份、热更无法就地重建。
fn parse_ns_ip_rules(
    rules: &[String],
    datadir: &std::path::Path,
) -> Result<Vec<xray_geodata::pb::IpRule>, DnsError> {
    let mut out = Vec::with_capacity(rules.len());
    for s in rules {
        // 逐条包上下文：`LoaderError` 只带 IO 错不带路径，规则串里才有文件名
        // （`ext-ip:geoip.dat:CN` 缺文件时必须能看出是哪个文件）。
        let parsed = xray_geodata::rule_parser::parse_ip_rules(std::slice::from_ref(s), datadir)
            .map_err(|e| {
                DnsError::Features(xray_features::dns::DnsError::Other(format!(
                    "parse nameserver ip rule {s}: {e}"
                )))
            })?;
        out.extend(parsed);
    }
    Ok(out)
}

/// 解析静态 hosts map 为 [`HostMapping`] 列表。
///
/// 对齐 Go `HostsWrapper.Build`（infra/conf/dns.go:254-266）：key 全部走
/// `geodata.ParseDomainRule(rule, Domain_Full)` —— 无前缀 = Full 精确匹配，
/// `domain:`/`full:`/`regexp:`/`keyword:`/`geosite:`/`ext:` 全前缀均支持
/// （此前仅 domain:/full:，其余前缀告警跳过 = 静默失效）。value 为 IP 字符串、
/// IP 数组，或域名重定向字符串。
fn parse_hosts(
    hosts: &serde_json::Map<String, serde_json::Value>,
    datadir: &std::path::Path,
    loader: &xray_geodata::loader::GeoDataLoader,
) -> Result<Vec<HostMapping>, DnsError> {
    let mut mappings = Vec::new();
    for (key, value) in hosts {
        // Go infra/conf/dns.go:258-261/444-447 hosts key 解析失败 → 整体报错
        // 启动失败。修复前 warn+skip 静默丢映射（bd wmdn③）。
        let matcher_rules = parse_hosts_key(key, datadir, loader).map_err(|e| {
            DnsError::Features(xray_features::dns::DnsError::Other(format!(
                "parse dns hosts key {key}: {e}"
            )))
        })?;
        // GH #262：host value 解析可失败（Go `HostAddress.UnmarshalJSON` 的
        // `invalid address`）——带 key 上下文上抛，禁静默丢条目。
        let (ips, proxied) = parse_host_value(value).map_err(|e| {
            DnsError::Features(xray_features::dns::DnsError::Other(format!("dns hosts {key}: {e}")))
        })?;
        // GH #256：保持空映射条目（Go Build 对空 HostMapping 仍 append + 注册
        // matcher 规则）——命中后返回空响应并短路 EmptyResponse，不得落 upstream。
        mappings.push(HostMapping {
            domain: key.to_ascii_lowercase(),
            ips,
            proxied_domain: proxied,
            matcher_rules,
        });
    }
    Ok(mappings)
}

/// 解析单个 host value：返回 (IP 列表, 域名重定向)。两者互斥（非 IP 串视为重定向）。
///
/// GH #262：对齐 Go `HostAddress.UnmarshalJSON`——只接受 IP/域名字符串或其数组；
/// 数组内非字符串元素、顶层其它 JSON 形状一律报错（Go `invalid address`），
/// 禁静默丢弃。数组内首个域名串 → 域名重定向（Go `newHostMapping` 同语义，
/// 其后元素不再消费）。空数组合法（Go：空 Ip 列表 mapping）。
fn parse_host_value(v: &serde_json::Value) -> Result<(Vec<IpAddr>, String), String> {
    match v {
        serde_json::Value::String(s) => Ok(parse_one_host_value(s)),
        serde_json::Value::Array(arr) => {
            let mut ips = Vec::new();
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(format!("invalid host address element: {item}"));
                };
                if let Ok(ip) = s.parse::<IpAddr>() {
                    ips.push(ip);
                } else {
                    return Ok((Vec::new(), s.to_string()));
                }
            }
            Ok((ips, String::new()))
        },
        other => Err(format!("invalid host address value: {other}")),
    }
}

fn parse_one_host_value(s: &str) -> (Vec<IpAddr>, String) {
    match s.parse::<IpAddr>() {
        Ok(ip) => (vec![ip], String::new()),
        Err(_) => (Vec::new(), s.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_empty_config_injects_localhost_client() {
        // Go dns.go:167-170：无任何 nameserver → 注入 localhost 默认 client
        // （NewLocalDNSClient，系统 resolver 兜底）。
        let cfg: DnsAppConfig = serde_json::from_str("{}").unwrap();
        let built = cfg.build().unwrap();
        // 系统 resolver 配置不可读的极端环境注入失败 → 0；正常环境恰 1。
        assert!(built.clients.len() <= 1, "unexpected client count: {}", built.clients.len());
        if let Some(c) = built.clients.first() {
            assert_eq!(c.server.name(), "localhost");
            assert!(c.server.is_disable_cache());
        }
        assert_eq!(built.query_strategy, QueryStrategy::UseIp);
        assert!(!built.disable_fallback);
        assert!(built.tag.starts_with("xray.system."));
    }

    /// GH #260：useSystemHosts 启用时不可读/缺失 hosts 文件 → build Err（保留路径与原因）。
    /// 关闭时不访问该路径（注入不存在路径仍成功）。
    #[test]
    fn build_system_hosts_error_propagation_and_opt_out() {
        let dir = std::env::temp_dir().join(format!("xray-dns-conf-hosts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("no-such-hosts");

        let cfg: DnsAppConfig =
            serde_json::from_str(r#"{"servers":[{"address":"8.8.8.8"}],"useSystemHosts":true}"#)
                .unwrap();
        let err = cfg
            .build_with_system_hosts_path(&missing)
            .map(|_| ())
            .expect_err("missing hosts must fail");
        let msg = err.to_string();
        assert!(msg.contains("failed to read system hosts"), "unexpected error: {msg}");
        assert!(msg.contains(&missing.display().to_string()), "error must name path: {msg}");

        let off: DnsAppConfig =
            serde_json::from_str(r#"{"servers":[{"address":"8.8.8.8"}],"useSystemHosts":false}"#)
                .unwrap();
        assert!(off.build_with_system_hosts_path(&missing).is_ok(), "disabled must not touch fs");

        let hosts_file = dir.join("hosts");
        std::fs::write(&hosts_file, "10.9.8.7 sys.example.test\n").unwrap();
        let on: DnsAppConfig =
            serde_json::from_str(r#"{"servers":[{"address":"8.8.8.8"}],"useSystemHosts":true}"#)
                .unwrap();
        let built = on.build_with_system_hosts_path(&hosts_file).expect("readable file builds");
        let looked_up = built
            .hosts
            .lookup("sys.example.test", crate::config::IpOption::all())
            .unwrap()
            .expect("system host mapping present");
        assert_eq!(looked_up.len(), 1, "system hosts loaded into StaticHosts");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_with_udp_server_and_hosts() {
        let json = r#"{
            "servers": [{"address": "8.8.8.8", "port": 53}],
            "hosts": {"example.com": "1.2.3.4", "domain:test.com": ["10.0.0.1", "10.0.0.2"]},
            "queryStrategy": "UseIP4",
            "tag": "my_dns"
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let built = cfg.build().unwrap();
        assert_eq!(built.clients.len(), 1);
        assert_eq!(built.query_strategy, QueryStrategy::UseIp4);
        assert_eq!(built.tag, "my_dns");
        // hosts lookup 走 StaticHosts::lookup，这里只验证不 panic。
    }

    /// GH #256：配置层空 hosts 映射不得被丢弃——保留为「命中但空」映射，
    /// 供 DnsService 短路 EmptyResponse 而不是落 upstream。
    #[test]
    fn build_preserves_empty_hosts_mapping() {
        let json = r#"{
            "servers": [{"address": "8.8.8.8", "port": 53}],
            "hosts": {"blocked.test": []}
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let built = cfg.build().unwrap();
        let out = built.hosts.lookup("blocked.test", IpOption::all()).unwrap();
        assert_eq!(out, Some(Vec::new()), "matched empty mapping must be preserved");
        assert!(built.hosts.lookup("other.test", IpOption::all()).unwrap().is_none());
    }

    /// bd mcpo：域名 NS 运行期解析——域名地址 server 正常构造（不再跳过），
    /// DoH 经 443 默认端口 + /dns-query 路径。
    #[test]
    fn build_accepts_domain_address_server() {
        // workspace feature unification 可能同时启用 ring+aws-lc-rs 两个
        // CryptoProvider，rustls 进程级自动裁决会 panic；测试显式安装 ring。
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let json = r#"{"servers": [{"address": "https://dns.google"}]}"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let built = cfg.build().unwrap();
        assert_eq!(built.clients.len(), 1, "domain nameserver must build");
        assert!(built.clients[0].server.name().starts_with("DoH:"));
    }

    /// bd mcpo：bootstrap 失败语义对齐 Go——不可构造的 nameserver 使
    /// build() 返回错误（Go NewClient 失败 → 实例启动失败），而非静默跳过。
    #[test]
    fn build_propagates_unbuildable_nameserver_error() {
        let json = r#"{"servers": [{"address": "foo://8.8.8.8"}]}"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.build().is_err(), "unknown scheme must fail the build");
    }

    /// GH #715：`script` 指向 Lua 脚本文件（Go `infra/conf/dns.go:158` +
    /// `newScriptEngine` 语义）。合法 .lua 文件构建成功并保留配置；非 .lua /
    /// 缺失 / 语法错误在构建期带诊断硬错，不得静默忽略。
    #[test]
    fn build_validates_lua_script_file() {
        let dir = std::env::temp_dir();
        let valid = dir.join(format!("dns-conf-valid-{}.lua", uuid::Uuid::new_v4()));
        std::fs::write(&valid, "function HandleDNSQuery(domain, v4, v6, fake) return nil, 0 end")
            .unwrap();
        let json = format!(
            r#"{{"servers":[{{"address":"8.8.8.8"}}],"script":{:?}}}"#,
            valid.display().to_string()
        );
        let cfg: DnsAppConfig = serde_json::from_str(&json).unwrap();
        let built = cfg.build().expect("valid lua script must build");
        assert_eq!(built.script.as_deref(), Some(valid.display().to_string().as_str()));

        // 非 .lua 路径（含内联源码）→ Go ResolveLuaFile 同语义硬错。
        let json = r#"{
            "servers": [{"address": "8.8.8.8"}],
            "script": "function dispatch(ctx) return ctx.server end"
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let err = cfg.build().map(|_| ()).expect_err("non-.lua script must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("failed to prepare DNS script"), "unexpected error: {msg}");
        assert!(msg.contains(".lua"), "error must explain script file rule: {msg}");

        // 语法错误 → 带路径的 prepare 诊断。
        let bad = dir.join(format!("dns-conf-syntax-{}.lua", uuid::Uuid::new_v4()));
        std::fs::write(&bad, "function HandleDNSQuery(").unwrap();
        let json = format!(
            r#"{{"servers":[{{"address":"8.8.8.8"}}],"script":{:?}}}"#,
            bad.display().to_string()
        );
        let cfg: DnsAppConfig = serde_json::from_str(&json).unwrap();
        let msg = cfg.build().map(|_| ()).expect_err("syntax error must fail").to_string();
        assert!(msg.contains("failed to prepare DNS script"), "{msg}");
        assert!(msg.contains(&bad.display().to_string()), "missing script path: {msg}");

        // 空串 = 未设置（Go `if script != ""` 同语义），放行。
        let empty: DnsAppConfig =
            serde_json::from_str(r#"{"servers":[{"address":"8.8.8.8"}],"script":""}"#).unwrap();
        assert!(empty.build().is_ok(), "empty script must be accepted");
    }

    /// 强制 Go 不兼容配置检查（infra/conf/dns.go:275-283）：script 不得与
    /// disableFallback / disableFallbackIfMatch / enableParallelQuery 或任一
    /// server 的 domains / skipFallback / finalQuery 组合。
    #[test]
    fn build_enforces_script_incompatibility_matrix() {
        let dir = std::env::temp_dir();
        let valid = dir.join(format!("dns-conf-incompat-{}.lua", uuid::Uuid::new_v4()));
        std::fs::write(&valid, "function HandleDNSQuery(d, v4, v6, fake) return nil, 0 end")
            .unwrap();
        let script = serde_json::json!(valid.display().to_string());

        let top_bad = [
            (
                "disableFallback",
                "DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery",
            ),
            (
                "disableFallbackIfMatch",
                "DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery",
            ),
            (
                "enableParallelQuery",
                "DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery",
            ),
        ];
        for (key, want) in top_bad {
            let mut v = serde_json::json!({"servers": [{"address": "8.8.8.8"}], "script": script});
            v[key] = serde_json::json!(true);
            let cfg: DnsAppConfig = serde_json::from_value(v).unwrap();
            let msg = cfg.build().map(|_| ()).expect_err("incompat must fail").to_string();
            assert!(msg.contains(want), "{key}: {msg}");
        }
        let server_bad = [
            (
                "domains",
                serde_json::json!(["example.com"]),
                "DNS script cannot be used with domains, skipFallback or finalQuery in server 0",
            ),
            (
                "skipFallback",
                serde_json::json!(true),
                "DNS script cannot be used with domains, skipFallback or finalQuery in server 0",
            ),
            (
                "finalQuery",
                serde_json::json!(true),
                "DNS script cannot be used with domains, skipFallback or finalQuery in server 0",
            ),
        ];
        for (key, value, want) in server_bad {
            let mut ns = serde_json::json!({"address": "8.8.8.8"});
            ns[key] = value;
            let v = serde_json::json!({"servers": [ns], "script": script});
            let cfg: DnsAppConfig = serde_json::from_value(v).unwrap();
            let msg = cfg.build().map(|_| ()).expect_err("incompat must fail").to_string();
            assert!(msg.contains(want), "{key}: {msg}");
        }
        // 发送顺序之外：server index 1 报 1。
        let v = serde_json::json!({
            "servers": [{"address": "8.8.8.8"}, {"address": "1.1.1.1", "skipFallback": true}],
            "script": script
        });
        let cfg: DnsAppConfig = serde_json::from_value(v).unwrap();
        let msg = cfg.build().map(|_| ()).expect_err("incompat must fail").to_string();
        assert!(msg.contains("server 1"), "{msg}");

        // 无互斥项：合法脚本配置正常构建。
        let v = serde_json::json!({"servers": [{"address": "8.8.8.8"}], "script": script});
        let cfg: DnsAppConfig = serde_json::from_value(v).unwrap();
        cfg.build().expect("plain script config builds");
    }

    /// `servers[].id` 对齐 Go：流入 `Client.id` 并由 Lua 脚本桥暴露为
    /// `xray.dns.Servers[i].ID`（app/dns/lua.go:48,61）。
    #[test]
    fn servers_id_reaches_client_and_script_bridge() {
        let json = r#"{
            "servers": [{"address": "8.8.8.8", "id": "primary", "tag": "dns-primary"}]
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let built = cfg.build().expect("id must not block the build");
        assert_eq!(built.clients.len(), 1);
        assert_eq!(built.clients[0].id, "primary");
        assert!(!built.clients[0].tag.is_empty(), "运行期寻址键 = tag（id 不参与）");
    }

    /// bd wmdn③ 回归：nameserver domains 规则解析失败 → 启动硬错（Go
    /// infra/conf/dns.go:89-92），不再 warn+skip 静默丢规则。
    #[test]
    fn build_hard_fails_on_bad_nameserver_domain_rule() {
        // 不存在的 geosite code → parse_ns_domain_rule 必败。
        let json = r#"{
            "servers": [{"address": "8.8.8.8", "domains": ["geosite:zz-no-such-code-xyz"]}]
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.build().is_err(), "bad domains rule must fail the build");
    }

    /// bd wmdn③ 回归：hosts key 解析失败 → 启动硬错（Go
    /// infra/conf/dns.go:258-261/444-447），不再 warn+skip 静默丢映射。
    #[test]
    fn build_hard_fails_on_bad_hosts_key() {
        let json = r#"{
            "servers": [{"address": "8.8.8.8"}],
            "hosts": {"geosite:zz-no-such-code-xyz": "1.2.3.4"}
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.build().is_err(), "bad hosts key must fail the build");
    }

    /// P1-5：matcher 构建失败 ⇒ 启动硬错（Go dns.go:162-165）。此前 warn + None
    /// 会让整个域名限定失效——用户写坏一个 `domains` 就静默变「全域放行」。
    ///
    /// 反向自检锚点：把 `MphDomainMatcher::build` 的 `?` 换回 warn + None ⇒
    /// `expect_err` 必红。
    #[test]
    fn build_hard_fails_on_bad_regexp_domain_rule() {
        let json = r#"{
            "servers": [
                {"address": "8.8.8.8", "domains": ["regexp:([unclosed"]},
                {"address": "1.1.1.1"}
            ]
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let err = cfg.build().map(|_| ()).expect_err("bad regexp rule must fail the build");
        let msg = err.to_string();
        assert!(msg.contains("servers[0]"), "error must locate the offending server: {msg}");
        assert!(
            msg.contains("regexp:([unclosed"),
            "error must quote the offending domains entry: {msg}"
        );
        assert!(msg.contains("正则表达式编译失败"), "error must carry the reason: {msg}");
    }

    /// 对照：合法 `regexp:` 规则照常构建（fail-visible 不得误伤正常配置）。
    #[test]
    fn build_accepts_valid_regexp_domain_rule() {
        let json = r#"{
            "servers": [{"address": "8.8.8.8", "domains": ["regexp:^ads\\..*$"]}]
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let built = cfg.build().expect("valid regexp rule must build");
        assert!(built.domain_matcher.is_some(), "matcher must be present");
        assert_eq!(built.matcher_infos.len(), 1);
    }

    /// pb `Domain.Type`（Substr0/Regex1/Domain2/Full3）→ matcher `DomainType`
    /// （Full0/Domain1/Substr2/Regex3）必须换表，不能透传 `from_i32`。
    ///
    /// 未加前缀的 `domains` 条目走 Go `ParseDomainRule(s, Domain_Substr)` ⇒ **子串**匹配；
    /// `full:` 才是精确匹配；`regexp:` 才真的编译正则。
    #[test]
    fn ns_domain_rule_types_map_from_pb_numbering() {
        let json = r#"{
            "servers": [{
                "address": "8.8.8.8",
                "domains": [
                    "substr-marker.test",
                    "full:full-marker.test",
                    "regexp:^ads\\..*\\.regexp$"
                ]
            }]
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let built = cfg.build().expect("build");
        let matcher = built.domain_matcher.expect("matcher");
        // 未加前缀 ⇒ Substr：任意包含即命中
        assert!(!matcher.match_domain("a.substr-marker.test").is_empty(), "substr rule must match");
        // full: ⇒ Full：子域不命中
        assert!(!matcher.match_domain("full-marker.test").is_empty(), "full rule must match");
        assert!(matcher.match_domain("x.full-marker.test").is_empty(), "full rule must be exact");
        // regexp: ⇒ 真的编译并按正则匹配
        assert!(!matcher.match_domain("ads.x.regexp").is_empty(), "regexp rule must match");
        assert!(matcher.match_domain("x.ads.x.regexp").is_empty(), "regexp rule is anchored");
    }

    #[test]
    fn parse_query_strategy_variants() {
        assert_eq!(parse_query_strategy(None), QueryStrategy::UseIp);
        assert_eq!(parse_query_strategy(Some("UseIP")), QueryStrategy::UseIp);
        assert_eq!(parse_query_strategy(Some("useip4")), QueryStrategy::UseIp4);
        assert_eq!(parse_query_strategy(Some("UseIP6")), QueryStrategy::UseIp6);
        assert_eq!(parse_query_strategy(Some("UseSys")), QueryStrategy::UseSys);
        assert_eq!(parse_query_strategy(Some("bogus")), QueryStrategy::UseIp);
    }

    #[test]
    fn build_server_url_injects_port() {
        assert_eq!(build_server_url("1.1.1.1", Some(53)), "1.1.1.1:53");
        assert_eq!(build_server_url("1.1.1.1:5353", Some(53)), "1.1.1.1:5353");
        assert_eq!(
            build_server_url("https://8.8.8.8/dns-query", Some(443)),
            "https://8.8.8.8:443/dns-query"
        );
        assert_eq!(build_server_url("tls://1.1.1.1", None), "tls://1.1.1.1");
        assert_eq!(build_server_url("8.8.8.8", Some(0)), "8.8.8.8");
    }

    /// GH #269：bracketed IPv6 无显式端口时仍注入 `port` 覆盖；已带端口保持。
    #[test]
    fn build_server_url_handles_bracketed_ipv6_port() {
        assert_eq!(
            build_server_url("https://[2001:db8::1]", Some(8443)),
            "https://[2001:db8::1]:8443"
        );
        assert_eq!(
            build_server_url("https://[2001:db8::1]:9443", Some(8443)),
            "https://[2001:db8::1]:9443"
        );
        assert_eq!(build_server_url("tls://[2001:db8::1]", Some(8853)), "tls://[2001:db8::1]:8853");
        assert_eq!(
            build_server_url("https://[2001:db8::1]/resolve", Some(8443)),
            "https://[2001:db8::1]:8443/resolve"
        );
    }

    /// GH #265：顶层 `servers: null` / `hosts: null` 等价缺省空表（Go 切片/指针
    /// null → nil）；错误形状仍拒绝（servers:{} / hosts:[]）。
    #[test]
    fn null_servers_and_hosts_are_empty_optionals() {
        for json in ["{}", r#"{"servers":null,"hosts":null}"#] {
            let cfg: DnsAppConfig =
                serde_json::from_str(json).unwrap_or_else(|e| panic!("{json} must parse: {e}"));
            assert!(cfg.servers.is_empty());
            assert!(cfg.hosts.is_empty());
            cfg.build().unwrap_or_else(|e| panic!("{json} must build: {e}"));
        }
        assert!(serde_json::from_str::<DnsAppConfig>(r#"{"servers":{}}"#).is_err());
        assert!(serde_json::from_str::<DnsAppConfig>(r#"{"hosts":[]}"#).is_err());
    }

    /// GH #262：畸形 hosts value 必须让 build 失败（带 key 上下文），禁静默丢条目；
    /// 合法形状（标量 IP / IP 数组 / 域名重定向）不变。
    #[test]
    fn malformed_hosts_values_rejected_not_dropped() {
        // 数组内非字符串元素 → build Err。
        let bad = r#"{"servers":["8.8.8.8"],"hosts":{"a.test":["1.2.3.4",123]}}"#;
        let Err(err) =
            serde_json::from_str::<DnsAppConfig>(bad).expect("json itself must parse").build()
        else {
            panic!("non-string array member must fail build");
        };
        assert!(err.to_string().contains("a.test"), "error must name key: {err}");
        // 顶层形状错误 → build Err。
        for v in [r#"{"a.test":123}"#, r#"{"a.test":{"x":1}}"#, r#"{"a.test":true}"#] {
            let json = format!(r#"{{"servers":["8.8.8.8"],"hosts":{v}}}"#);
            let Err(err) = serde_json::from_str::<DnsAppConfig>(&json)
                .expect("json itself must parse")
                .build()
            else {
                panic!("non-string/array host value must fail build: {v}");
            };
            assert!(err.to_string().contains("a.test"), "{v}: {err}");
        }
        // 合法形状照旧：IP 标量、IP 数组、域名重定向（首域名）。
        let ok = r#"{"servers":["8.8.8.8"],"hosts":{
            "ip.test":"1.2.3.4",
            "ips.test":["1.2.3.4","5.6.7.8"],
            "redir.test":"canonical.example"
        }}"#;
        let cfg: DnsAppConfig = serde_json::from_str(ok).unwrap();
        let built = cfg.build().unwrap();
        let ip = built
            .hosts
            .lookup("ip.test", crate::config::IpOption::all())
            .expect("lookup ok")
            .expect("scalar IP mapping present");
        assert!(!ip.is_empty());
        let redir = built
            .hosts
            .lookup("redir.test", crate::config::IpOption::all())
            .expect("lookup ok")
            .expect("redirect mapping present");
        assert!(!redir.is_empty());
    }

    /// kvl：per-nameserver domains 路由——命中域名的 server 优先。
    #[test]
    fn build_domains_rule_routes_matching_domain_first() {
        let json = r#"{
            "servers": [
                {"address": "8.8.8.8", "tag": "fallback"},
                {"address": "1.1.1.1", "tag": "cn", "domains": ["domain:cn.test"]}
            ]
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let svc = crate::server::DnsService::new(cfg.build().unwrap());

        // 命中 domain:cn.test → cn client 优先。
        let sorted = svc.sort_clients("www.cn.test");
        assert_eq!(sorted.len(), 2);
        assert_eq!(sorted[0].tag, "cn");

        // 未命中 → 按配置顺序 fallback。
        let sorted = svc.sort_clients("example.com");
        assert_eq!(sorted[0].tag, "fallback");
    }

    /// kvl：localhost server 自动附加本地域规则（Go localTLDsAndDotlessDomainsRules）。
    #[test]
    fn build_localhost_server_prioritizes_local_domains() {
        let json = r#"{
            "servers": [
                {"address": "8.8.8.8", "tag": "remote"},
                {"address": "localhost", "tag": "local"}
            ]
        }"#;
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let svc = crate::server::DnsService::new(cfg.build().unwrap());

        // 无点域名（^[^.]+$）与 *.lan 命中 local client。
        let sorted = svc.sort_clients("myhost");
        assert_eq!(sorted[0].tag, "local");
        let sorted = svc.sort_clients("printer.lan");
        assert_eq!(sorted[0].tag, "local");
        // 普通域名不命中。
        let sorted = svc.sort_clients("example.com");
        assert_eq!(sorted[0].tag, "remote");
    }

    /// 4ah3：6 字段（actPrior/actUnprior/policyID/serveStale/serveExpiredTTL/negativeTtlSecs）
    /// JSON 反序列化正确（含 camelCase rename + Option 默认 None）。
    #[test]
    fn nameserver_json_6_extra_fields_roundtrip() {
        let json = r#"{
            "address": "1.1.1.1",
            "actPrior": true,
            "actUnprior": false,
            "policyID": 42,
            "serveStale": true,
            "serveExpiredTTL": 60,
            "negativeTtlSecs": 30
        }"#;
        let ns: NameServerJson = serde_json::from_str(json).unwrap();
        assert_eq!(ns.act_prior, Some(true));
        assert_eq!(ns.act_unprior, Some(false));
        assert_eq!(ns.policy_id, Some(42));
        assert_eq!(ns.serve_stale, Some(true));
        assert_eq!(ns.serve_expired_ttl, Some(60));
        assert_eq!(ns.negative_ttl_secs, Some(30));

        // 缺省：6 字段全部 None（serde(default)）。
        let empty: NameServerJson = serde_json::from_str(r#"{"address": "1.1.1.1"}"#).unwrap();
        assert_eq!(empty.act_prior, None);
        assert_eq!(empty.act_unprior, None);
        assert_eq!(empty.policy_id, None);
        assert_eq!(empty.serve_stale, None);
        assert_eq!(empty.serve_expired_ttl, None);
        assert_eq!(empty.negative_ttl_secs, None);
    }

    /// 4ah3：6 字段透传到 NameServerConfig（最终落 Client.policy_id/act_prior/act_unprior +
    /// Server 内 cache 的 serve_stale/serve_expired_ttl/negative_ttl_secs）。
    #[test]
    fn build_client_propagates_6_extra_fields() {
        use crate::nameserver::Client;
        let json = r#"{
            "address": "1.1.1.1",
            "actPrior": true,
            "actUnprior": true,
            "policyID": 7,
            "serveStale": true,
            "serveExpiredTTL": 45,
            "negativeTtlSecs": 15,
            "disableCache": true
        }"#;
        let ns: NameServerJson = serde_json::from_str(json).unwrap();
        let datadir = std::path::Path::new("");
        let client: Client = build_client(
            &ns,
            &[],
            crate::config::IpOption::all(),
            datadir,
            0,
            false,
            false,
            0,
            "xray.system.test",
        )
        .unwrap();

        // Client 公开字段。
        assert_eq!(client.policy_id, 7);
        assert!(client.act_prior);
        assert!(client.act_unprior);

        // Server 公开接口：is_disable_cache 验证 disableCache 全链路接线
        // （JSON → build_client → new_server_with_config → UdpNameServer cache）。
        // serveStale/serveExpiredTTL/negativeTtlSecs 落 Server 内 CacheController，
        // dyn Server 不暴露 cache——字段级断言见 udp.rs from_config 测试。
        assert!(client.server.is_disable_cache());
        assert!(client.server.name().starts_with("UDP:"));
    }

    /// 乐观缓存开关接线（Go app/dns/dns.go:131-139）：全局 serveStale 缺省流入
    /// 每个 nameserver；per-NS 显式值覆盖全局。serveExpiredTTL 与 bool 在同一处
    /// 合并（NameServerConfig 填充点），数值段由 udp.rs from_config 测试断言。
    #[test]
    fn build_client_merges_global_serve_stale_with_per_ns_override() {
        use crate::nameserver::Client;
        let mk = |json: &str| -> Client {
            let ns: NameServerJson = serde_json::from_str(json).unwrap();
            build_client(
                &ns,
                &[],
                crate::config::IpOption::all(),
                std::path::Path::new(""),
                0,
                false, // 全局 disableCache = false
                true,  // 全局 serveStale = true
                30,    // 全局 serveExpiredTTL = 30
                "xray.system.test",
            )
            .unwrap()
        };

        // 无 per-NS 配置 → 继承全局 serveStale=true。
        let inherited = mk(r#"{ "address": "1.1.1.1" }"#);
        assert!(
            inherited.server.is_serve_stale(),
            "无 per-NS 配置应继承全局 serveStale（修复前全局开关为死配置）"
        );

        // per-NS 显式 false 覆盖全局 true。
        let overridden = mk(r#"{ "address": "1.1.1.1", "serveStale": false }"#);
        assert!(!overridden.server.is_serve_stale(), "per-NS serveStale=false 应覆盖全局 true");
    }

    /// disableCache 全局→per-NS 合并（Go app/dns/dns.go:127-130）：全局缺省
    /// 流入每个 nameserver；per-NS 显式值覆盖全局。与 serveStale 同处合并。
    #[test]
    fn build_client_merges_global_disable_cache_with_per_ns_override() {
        use crate::nameserver::Client;
        let mk = |json: &str| -> Client {
            let ns: NameServerJson = serde_json::from_str(json).unwrap();
            build_client(
                &ns,
                &[],
                crate::config::IpOption::all(),
                std::path::Path::new(""),
                0,
                true, // 全局 disableCache = true
                false,
                0,
                "xray.system.test",
            )
            .unwrap()
        };

        // 无 per-NS 配置 → 继承全局 disableCache=true。
        let inherited = mk(r#"{ "address": "1.1.1.1" }"#);
        assert!(inherited.server.is_disable_cache(), "无 per-NS 配置应继承全局 disableCache");

        // per-NS 显式 false 覆盖全局 true。
        let overridden = mk(r#"{ "address": "1.1.1.1", "disableCache": false }"#);
        assert!(!overridden.server.is_disable_cache(), "per-NS disableCache=false 应覆盖全局 true");
    }

    /// S4（bd snr4r）：nameserver IP 规则不再在这里展开 geoip——`geoip:` / `ext:
    /// / ext-ip:` 保持 tag 形态，资产解析交给 `IP_REG.build_ip_matcher`（Go
    /// `nameserver.go:115` `IPReg.BuildIPMatcher`）。展开会丢 tag 身份，热更后
    /// 无法按规则重建。
    ///
    /// 反向断言：把展开逻辑放回来 ⇒ `rules.len()` 变成 3（逐 CIDR）这里立刻红。
    #[test]
    fn ns_ip_rules_keep_geoip_tag_and_name_missing_asset() {
        use prost::Message;
        use xray_geodata::pb::{Cidr, GeoIp, GeoIpList};

        let dir = std::env::temp_dir().join(format!("xray-dns-nsip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let list = GeoIpList {
            entry: vec![GeoIp {
                code: "CN".into(),
                cidr: vec![
                    Cidr { ip: vec![103, 0, 0, 0], prefix: 8 },
                    Cidr { ip: vec![1, 0, 1, 0], prefix: 24 },
                ],
                reverse_match: false,
            }],
        };
        std::fs::write(dir.join("geoip.dat"), list.encode_to_vec()).unwrap();

        let rules = parse_ns_ip_rules(&["geoip:CN".into(), "10.0.0.0/8".into()], &dir).unwrap();
        assert_eq!(rules.len(), 2, "geoip 只留一条 tag 规则（不再展开成逐条 CIDR）");
        assert!(
            matches!(rules[0].value, Some(xray_geodata::pb::ip_rule::Value::Geoip(_))),
            "geoip 必须保持 tag 形态: {:?}",
            rules[0]
        );

        // 缺文件：parse 期硬错，且消息点名文件（`LoaderError` 只带 IO 错）。
        let err = parse_ns_ip_rules(&["ext-ip:s4-missing-geoip.dat:CN".into()], &dir).unwrap_err();
        assert!(err.to_string().contains("s4-missing-geoip.dat"), "错误必须点名文件: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 7qxjj②：Go dns.go:89-92/142-145——per-server 无 `tag` 时 client tag 取
    /// **顶层 `dns.tag`**（缺省才随机）。ownLink 判定比对的就是这组 client tag，
    /// 缺这层时配了顶层 tag 也命不中（每条 client 各自随机）。
    #[test]
    fn client_tag_defaults_to_service_tag() {
        let cfg: DnsAppConfig = serde_json::from_str(
            r#"{
            "tag": "dns-service",
            "servers": [
                {"address": "1.1.1.1"},
                {"address": "8.8.8.8", "tag": "explicit"}
            ]
        }"#,
        )
        .unwrap();
        let built = cfg.build().unwrap();
        let tags: Vec<&str> = built.clients.iter().map(|c| c.tag.as_str()).collect();
        assert_eq!(tags, vec!["dns-service", "explicit"]);
        // 服务级 tag 同时是 DnsServiceConfig.tag（ownLink 的另一半）。
        assert_eq!(built.tag, "dns-service");
    }

    /// 8kha：构建 DNS 配置并返回各 client 的 policy_id（按 servers 顺序）。
    fn policy_ids(json: &str) -> Vec<u32> {
        let cfg: DnsAppConfig = serde_json::from_str(json).unwrap();
        let built = cfg.build().unwrap();
        built.clients.iter().map(|c| c.policy_id).collect()
    }

    /// 8kha：8 元组相同（address 不参与 key）→ 复用同 id；规范化（大小写/
    /// 空白/列表序）后等价视为相同；id 从 1 顺序递增（Go buildPolicyID，
    /// infra/conf/dns.go:288-352，非 hash）。
    #[test]
    fn policy_id_same_tuple_shares_sequential_id() {
        let ids = policy_ids(
            r#"{
            "servers": [
                {"address": "8.8.8.8", "tag": "dns-a", "queryStrategy": "UseIPv4",
                 "domains": ["b.com", "a.com"]},
                {"address": "1.1.1.1", "tag": "DNS-A ", "queryStrategy": " useipv4 ",
                 "domains": ["A.com", " b.com"]},
                {"address": "9.9.9.9", "tag": "other"}
            ]
        }"#,
        );
        assert_eq!(ids, vec![1, 1, 2]);
    }

    /// 8kha：8 元组任一字段不同 → 不同 id（client/skip/qs/tag/domains/
    /// expected/expect/unexpected 逐项变异）。
    #[test]
    fn policy_id_any_tuple_field_difference_changes_id() {
        let baseline = r#"{"address":"8.8.8.8"}"#;
        let mutants = [
            r#"{"address":"8.8.8.8","clientIp":"1.2.3.4"}"#,
            r#"{"address":"8.8.8.8","skipFallback":true}"#,
            r#"{"address":"8.8.8.8","queryStrategy":"useIPv6"}"#,
            r#"{"address":"8.8.8.8","tag":"t"}"#,
            r#"{"address":"8.8.8.8","domains":["a.com"]}"#,
            r#"{"address":"8.8.8.8","expectedIPs":["10.0.0.0/8"]}"#,
            r#"{"address":"8.8.8.8","expectIPs":["192.168.0.0/16"]}"#,
            r#"{"address":"8.8.8.8","unexpectedIPs":["172.16.0.0/12"]}"#,
        ];
        for m in mutants {
            let ids = policy_ids(&format!(r#"{{"servers":[{baseline},{m}]}}"#));
            assert_eq!(ids.len(), 2, "mutant {m}: both servers must build");
            assert_ne!(ids[0], ids[1], "mutant {m} must yield distinct policy_id");
        }
    }

    /// 8kha：expectedIPs 为空时回填 expectIPs（Go dns.go:94-96）——key 的
    /// expected/expect 两段为 (X, X)；显式 expectedIPs=X（expect 空）段为
    /// (X, [])，故与回填形式不同 id。
    #[test]
    fn policy_id_expected_backfill_from_expectips() {
        let ids = policy_ids(
            r#"{
            "servers": [
                {"address": "8.8.8.8", "expectIPs": ["10.0.0.0/8"]},
                {"address": "1.1.1.1", "expectIPs": ["10.0.0.0/8"]},
                {"address": "9.9.9.9", "expectedIPs": ["10.0.0.0/8"]}
            ]
        }"#,
        );
        assert_eq!(ids, vec![1, 1, 2]);
    }

    /// 8kha：JSON `policyID` 非零手动覆盖派生值（4ah3 扩展，Go 无此字段）；
    /// 覆盖不消耗派生计数器，未覆盖 server 仍从 1 派生。
    #[test]
    fn policy_id_json_override_wins_over_derivation() {
        let ids = policy_ids(
            r#"{
            "servers": [
                {"address": "8.8.8.8", "policyID": 100},
                {"address": "1.1.1.1", "policyID": 100},
                {"address": "9.9.9.9"}
            ]
        }"#,
        );
        assert_eq!(ids, vec![100, 100, 1]);
    }

    // 8b4c：queryStrategy 别名完整对齐 Go `resolveQueryStrategy`
    // （infra/conf/dns.go:381-394）。覆盖 useip/ipv4/ipv6/sys 全部分隔形式。
    #[test]
    fn query_strategy_aliases_match_go_resolve_query_strategy() {
        use super::parse_query_strategy;
        use crate::config::QueryStrategy;
        assert_eq!(parse_query_strategy(Some("UseIp")), QueryStrategy::UseIp);
        assert_eq!(parse_query_strategy(Some("use_ip")), QueryStrategy::UseIp);
        assert_eq!(parse_query_strategy(Some("use-ip")), QueryStrategy::UseIp);
        assert_eq!(parse_query_strategy(Some("useipv4")), QueryStrategy::UseIp4);
        assert_eq!(parse_query_strategy(Some("use_ip4")), QueryStrategy::UseIp4);
        assert_eq!(parse_query_strategy(Some("use_ipv4")), QueryStrategy::UseIp4);
        assert_eq!(parse_query_strategy(Some("use_ip_v4")), QueryStrategy::UseIp4);
        assert_eq!(parse_query_strategy(Some("use-ip4")), QueryStrategy::UseIp4);
        assert_eq!(parse_query_strategy(Some("use-ipv4")), QueryStrategy::UseIp4);
        assert_eq!(parse_query_strategy(Some("use-ip-v4")), QueryStrategy::UseIp4);
        assert_eq!(parse_query_strategy(Some("USEIPV6")), QueryStrategy::UseIp6);
        assert_eq!(parse_query_strategy(Some("use_ipv6")), QueryStrategy::UseIp6);
        assert_eq!(parse_query_strategy(Some("use-ipv6")), QueryStrategy::UseIp6);
        assert_eq!(parse_query_strategy(Some("usesystem")), QueryStrategy::UseSys);
        assert_eq!(parse_query_strategy(Some("use-sys")), QueryStrategy::UseSys);
        // 未知值 → UseIp 默认
        assert_eq!(parse_query_strategy(Some("uselookup")), QueryStrategy::UseIp);
        assert_eq!(parse_query_strategy(None), QueryStrategy::UseIp);
    }

    /// dnsfix P1：裸字符串 server 条目（对齐 Go infra/conf/dns.go:37-41；
    /// v2rayN 生成的配置在 `servers` 数组混用对象与字符串形式，此前启动即失败）。
    /// 字符串形式等价 `{address: <str>, ..其余字段默认}`。
    #[test]
    fn servers_accept_bare_string_entries() {
        let cfg: DnsAppConfig =
            serde_json::from_str(r#"{"servers": ["https://cloudflare-dns.com/dns-query"]}"#)
                .unwrap();
        let ns = &cfg.servers[0];
        assert_eq!(ns.address, "https://cloudflare-dns.com/dns-query");
        // 其余字段全默认。
        assert_eq!(ns.port, None);
        assert_eq!(ns.client_ip, None);
        assert!(!ns.skip_fallback);
        assert_eq!(ns.timeout, None);
        assert_eq!(ns.query_strategy, None);
        assert_eq!(ns.domains, None);
        assert_eq!(ns.expected_ips, None);
        assert_eq!(ns.expect_ips, None);
        assert_eq!(ns.tag, None);

        let cfg: DnsAppConfig = serde_json::from_str(r#"{"servers": ["localhost"]}"#).unwrap();
        assert_eq!(cfg.servers[0].address, "localhost");
    }

    /// dnsfix P1：对象与字符串混排（用户真实配置缩样）反序列化成功且对象条目
    /// 语义不变；字符串条目与对象条目同样能 build 出 client。
    #[test]
    fn servers_accept_mixed_object_and_string_entries() {
        let cfg: DnsAppConfig = serde_json::from_str(
            r#"{
            "servers": [
                {"address": "119.29.29.29", "domains": ["domain:example.com"], "skipFallback": true},
                "https://cloudflare-dns.com/dns-query",
                {"address": "8.8.8.8"}
            ]
        }"#,
        )
        .unwrap();
        assert_eq!(cfg.servers.len(), 3);
        assert_eq!(cfg.servers[0].address, "119.29.29.29");
        assert!(cfg.servers[0].skip_fallback);
        assert_eq!(cfg.servers[0].domains, Some(vec!["domain:example.com".to_string()]));
        assert_eq!(cfg.servers[1].address, "https://cloudflare-dns.com/dns-query");
        assert!(!cfg.servers[1].skip_fallback);
        assert_eq!(cfg.servers[2].address, "8.8.8.8");

        let built = cfg.build().unwrap();
        assert_eq!(built.clients.len(), 3, "string entry must build like object");
    }

    /// 回归钉：Go 的 nameserver 四列表字段是 `StringList`（infra/conf/common.go:28-46），
    /// 字符串形态按逗号切分——只收 `Vec<String>` 时 `"domains": "geosite:cn"` 直接
    /// 反序列化失败（整份 dns 配置拒启，Go 却能起）。
    #[test]
    fn string_list_fields_accept_comma_separated_string() {
        let cfg: DnsAppConfig = serde_json::from_str(
            r#"{"servers": [{
                "address": "8.8.8.8",
                "domains": "geosite:cn,domain:example.com",
                "expectedIPs": "1.1.1.0/24",
                "expectIPs": "geoip:cn,geoip:us",
                "unexpectedIPs": "10.0.0.0/8"
            }]}"#,
        )
        .expect("Go StringList string form must parse");
        let ns = &cfg.servers[0];
        assert_eq!(
            ns.domains,
            Some(vec!["geosite:cn".to_string(), "domain:example.com".to_string()]),
            "字符串形态按逗号切分"
        );
        assert_eq!(ns.expected_ips, Some(vec!["1.1.1.0/24".to_string()]));
        assert_eq!(ns.expect_ips, Some(vec!["geoip:cn".to_string(), "geoip:us".to_string()]));
        assert_eq!(ns.unexpected_ips, Some(vec!["10.0.0.0/8".to_string()]));

        // 数组形态不变（元素内不再切分——Go 只对字符串形态 split）。
        let cfg: DnsAppConfig = serde_json::from_str(
            r#"{"servers": [{"address": "8.8.8.8", "domains": ["geosite:cn,geoip:us"]}]}"#,
        )
        .unwrap();
        assert_eq!(
            cfg.servers[0].domains,
            Some(vec!["geosite:cn,geoip:us".to_string()]),
            "数组元素原样保留，不做二次切分"
        );

        // 缺省 / null → None（不因 deserialize_with 变成 Some(空)）。
        let cfg: DnsAppConfig =
            serde_json::from_str(r#"{"servers": [{"address": "8.8.8.8", "domains": null}]}"#)
                .unwrap();
        assert_eq!(cfg.servers[0].domains, None);
    }

    // ===== alwc：Go 方言键补齐 + 未知键不静默 =====

    /// 极简 warn 捕获 subscriber（模式取自 xray-tls WarnCapture）：断言未知键
    /// 告警真实发出（真实 tracing 事件，非 mock）。
    #[derive(Clone, Default)]
    struct WarnCapture(Arc<std::sync::Mutex<Vec<String>>>);

    impl tracing::Subscriber for WarnCapture {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            meta.level() <= &tracing::Level::WARN
        }

        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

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
            self.0.lock().unwrap().push(v.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Go `DNSConfig.script`（infra/conf/dns.go:158）：字段解析保留，构建期
    /// 走脚本 prepare（非 .lua 路径按 Go `ResolveLuaFile` 语义硬错）。
    #[test]
    fn go_script_key_parsed_and_prepare_failure_rejected() {
        let cfg: DnsAppConfig =
            serde_json::from_str(r#"{"servers": ["8.8.8.8"], "script": "not-a-lua-file.txt"}"#)
                .unwrap();
        assert_eq!(cfg.script.as_deref(), Some("not-a-lua-file.txt"));
        let err = match cfg.build() {
            Err(e) => e.to_string(),
            Ok(_) => panic!("invalid script path must fail the build"),
        };
        assert!(err.contains("failed to prepare DNS script"), "error must mention prepare: {err}");

        // 空串 = 未设置（Go `if c.Script != ""`），放行。
        let cfg: DnsAppConfig = serde_json::from_str(r#"{"script": ""}"#).unwrap();
        cfg.build().unwrap();
    }

    /// GH #714：Go 的 serveExpiredTTL 类型为 uint32（infra/conf/dns.go:33,60），
    /// 全 u32 范围必须一致表征——不得在缓存控制器构造时截断/调试 panic。
    #[test]
    fn serve_expired_ttl_over_i32_range_builds_without_overflow() {
        for value in [i32::MAX as u32, i32::MAX as u32 + 1, u32::MAX] {
            let json = format!(
                r#"{{"servers":[{{"address":"8.8.8.8","serveExpiredTTL":{value}}}],"serveStale":true}}"#
            );
            let cfg: DnsAppConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(cfg.servers[0].serve_expired_ttl, Some(value));
            let built = cfg.build().expect("serveExpiredTTL <= u32::MAX must build");
            assert_eq!(built.serve_expired_ttl, 0, "global default remains 0");
        }
        for value in [0u32, 1, i32::MAX as u32, i32::MAX as u32 + 1, u32::MAX] {
            let json = format!(
                r#"{{"servers":[{{"address":"8.8.8.8"}}],"serveStale":true,"serveExpiredTTL":{value}}}"#
            );
            let cfg: DnsAppConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(cfg.serve_expired_ttl, Some(value));
            let built = cfg.build().unwrap_or_else(|e| panic!("value {value}: {e}"));
            assert_eq!(built.serve_expired_ttl, value);
        }
    }

    /// GH #714：超出 Go uint32 的 serveExpiredTTL（负数 / > u32::MAX）解码期即拒
    /// （encoding/json 对 uint32 字段同样拒绝）。
    #[test]
    fn serve_expired_ttl_outside_u32_range_is_rejected_like_go() {
        for bad in ["-1", "4294967296"] {
            let top = format!(r#"{{"servers":[{{"address":"8.8.8.8"}}],"serveExpiredTTL":{bad}}}"#);
            assert!(
                serde_json::from_str::<DnsAppConfig>(&top).is_err(),
                "top-level serveExpiredTTL {bad} must be rejected"
            );
            let per_ns =
                format!(r#"{{"servers":[{{"address":"8.8.8.8","serveExpiredTTL":{bad}}}]}}"#);
            assert!(
                serde_json::from_str::<DnsAppConfig>(&per_ns).is_err(),
                "per-nameserver serveExpiredTTL {bad} must be rejected"
            );
        }
    }

    /// GH #716：Go 的 timeoutMs 是 uint64（infra/conf/dns.go:30,57）；全 u64 范围
    /// 必须被接受且值精确保留，0 仍表示缺省 4000ms。
    #[test]
    fn nameserver_timeout_ms_preserves_go_u64_range() {
        use std::time::Duration;
        for value in [0u64, 1, u64::from(u32::MAX), u64::from(u32::MAX) + 1, u64::MAX] {
            let json = format!(r#"{{"servers":[{{"address":"8.8.8.8","timeoutMs":{value}}}]}}"#);
            let cfg: DnsAppConfig = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("timeoutMs {value} must parse as Go uint64: {e}"));
            let built = cfg.build().unwrap_or_else(|e| panic!("timeoutMs {value}: {e}"));
            let expected =
                if value == 0 { Duration::from_millis(4000) } else { Duration::from_millis(value) };
            assert_eq!(built.clients[0].timeout, expected, "timeoutMs {value}");
        }
        for bad in ["-1", "18446744073709551616"] {
            let json = format!(r#"{{"servers":[{{"address":"8.8.8.8","timeoutMs":{bad}}}]}}"#);
            assert!(
                serde_json::from_str::<DnsAppConfig>(&json).is_err(),
                "timeoutMs {bad} must be rejected like Go"
            );
        }
    }

    /// e2e 取证：JSON 配置探测——边界内值安全构建、超界值解码期 Err。
    #[test]
    #[allow(clippy::print_stdout)] // e2e 取证输出（--nocapture 人眼核对）
    fn dns_config_range_e2e_probe() {
        let ok: DnsAppConfig = serde_json::from_str(
            r#"{"servers":[{"address":"8.8.8.8","timeoutMs":18446744073709551615}],"serveStale":true,"serveExpiredTTL":4294967295}"#,
        )
        .unwrap();
        let built = ok.build().unwrap();
        println!(
            "[e2e] safe: timeout={:?} serveExpiredTTL={}",
            built.clients[0].timeout, built.serve_expired_ttl
        );
        for bad in [
            r#"{"servers":[{"address":"8.8.8.8","timeoutMs":18446744073709551616}]}"#,
            r#"{"serveExpiredTTL":4294967296}"#,
        ] {
            let err = serde_json::from_str::<DnsAppConfig>(bad).unwrap_err();
            println!("[e2e] rejected: {bad} -> {err}");
        }
    }

    /// Go `NameServerConfig.id`（infra/conf/dns.go:19）：Go 侧仅注入 Lua 桥
    /// （app/dns/lua.go:48,61），Rust 解析保留作配置兼容。
    #[test]
    fn go_nameserver_id_key_accepted() {
        let cfg: DnsAppConfig =
            serde_json::from_str(r#"{"servers": [{"address": "8.8.8.8", "id": "dns-primary"}]}"#)
                .unwrap();
        assert_eq!(cfg.servers[0].id.as_deref(), Some("dns-primary"));
        assert!(cfg.servers[0].unknown_keys.is_empty(), "id is a known Go key");
        cfg.build().unwrap();
    }

    /// alwc 验收 ③：未知键不得静默丢弃——顶层与 servers[] 内未知键均产生
    /// 真实 tracing warn 且列出键名；已知键（含 Rust 扩展/alias）不误报。
    #[test]
    fn unknown_keys_produce_warn_listing_names() {
        let capture = WarnCapture::default();
        tracing::subscriber::with_default(capture.clone(), || {
            let cfg: DnsAppConfig = serde_json::from_str(
                r#"{
                "servers": [
                    {"address": "8.8.8.8", "typoKey": 1, "timeout": 4000, "actPrior": true}
                ],
                "someUnknownTop": true
            }"#,
            )
            .unwrap();
            cfg.build().unwrap();
        });
        let warns = capture.0.lock().unwrap();
        #[allow(clippy::print_stdout)] // e2e 取证输出（--nocapture 人眼核对）
        for w in warns.iter() {
            println!("[e2e] warn: {w}");
        }
        assert!(
            warns.iter().any(|w| {
                w.contains("dns.someUnknownTop")
                    && w.contains("dns.servers[0] (address=")
                    && w.contains(".typoKey")
            }),
            "warn must list both unknown keys, got: {warns:?}"
        );
        // 已知键（alias timeout / Rust 扩展 actPrior）不得出现在 warn 中。
        assert!(
            !warns.iter().any(|w| w.contains("timeout") || w.contains("actPrior")),
            "known keys must not warn, got: {warns:?}"
        );
    }
}
