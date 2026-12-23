//! 静态 hosts 表。对应 Go `app/dns/hosts.go`。
//!
//! 业务核心独立可测，仅依赖 `xray_geodata::matcher::domain::{DomainMatcher,
//! DomainRule, DomainType, MphDomainMatcher}`。
//!
//! P2-16：无前缀 key 注册为 `DomainType::Full` **精确匹配**，与 Go 对齐——
//! Go hosts key 统一过 `geodata.ParseDomainRule(rule, geodata.Domain_Full)`
//! （config: `infra/conf/dns.go:263`；系统 hosts: `dns.go:461`），无前缀落
//! `domain.Type = defaultType`（`common/geodata/rule_parser.go:258`）。
//! `domain:` 等前缀分流语义不变（`rule_parser.go:234-236` Domain_Domain）。

use std::{
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
};

use xray_common::net::address::Address;
use xray_features::dns::DnsError as FeaturesDnsError;
use xray_geodata::matcher::domain::{DomainMatcher, DomainRule, MphDomainMatcher};

use crate::{config::IpOption, error::DnsError};

/// 一条 hosts 映射记录。对应 Go `Config_HostMapping` proto message。
///
/// `proxied_domain` 非空时：
/// - 以 `#` 开头后接数字：表示 RCode 错误码。
/// - 否则为重定向目标域名。
#[derive(Debug, Clone)]
pub struct HostMapping {
    /// 匹配的源域名（`matcher_rules` 为空时按 Domain_Full 精确匹配注册）。
    pub domain: String,
    /// 匹配返回的 IP 列表（与 `proxied_domain` 互斥）。
    pub ips: Vec<IpAddr>,
    /// 重定向域名或 `#<rcode>`。
    pub proxied_domain: String,
    /// 展开后的 matcher 规则（Go hosts key 全前缀语法：`full:`/`domain:`/
    /// `regexp:`/`geosite:` 等，infra/conf/dns.go:254-266 ParseDomainRule）。
    /// 空 = 无前缀 key，按 `domain` 字段走 Domain 后缀匹配（旧路径）。
    pub matcher_rules: Vec<(xray_geodata::matcher::domain::DomainType, String)>,
}

/// 静态 hosts 表。对应 Go `StaticHosts`。
///
/// 根据 `DomainMatcher` 的 rule_id 索引到 `responses`。
pub struct StaticHosts {
    /// 与 matcher rule_id 对齐的响应数组。
    responses: Vec<Vec<ResponseEntry>>,
    matcher: Option<Box<dyn xray_geodata::matcher::domain::DomainMatcher>>,
}

/// 一条 hosts 响应：IP 或域名重定向或 RCode。
#[derive(Debug, Clone)]
enum ResponseEntry {
    Ip(IpAddr),
    Domain(String),
    RCode(u16),
}

impl StaticHosts {
    /// 从 hosts 映射列表构造。对应 Go `NewStaticHosts`。
    ///
    /// `mappings` 为空返回空实例（matcher 为 `None`，`Lookup` 始终返回空）。
    pub fn new(mappings: Vec<HostMapping>) -> Result<Self, DnsError> {
        if mappings.is_empty() {
            return Ok(Self { responses: Vec::new(), matcher: None });
        }

        // 构造响应数组。
        let mut responses: Vec<Vec<ResponseEntry>> = Vec::with_capacity(mappings.len());
        for m in &mappings {
            let mut reps = Vec::new();
            if !m.proxied_domain.is_empty() {
                if let Some(rcode_str) = m.proxied_domain.strip_prefix('#') {
                    let rcode: u16 = rcode_str.parse().map_err(|_| {
                        DnsError::Features(FeaturesDnsError::Other(format!(
                            "invalid rcode in proxied_domain: {}",
                            m.proxied_domain
                        )))
                    })?;
                    reps.push(ResponseEntry::RCode(rcode));
                } else {
                    reps.push(ResponseEntry::Domain(m.proxied_domain.clone()));
                }
            } else {
                for ip in &m.ips {
                    reps.push(ResponseEntry::Ip(*ip));
                }
            }
            responses.push(reps);
        }

        // 构造 matcher：无 `matcher_rules` 的条目（系统 hosts / 直构裸域名）按
        // `DomainType::Full` 精确匹配注册——与 Go 对齐：Go hosts key 统一过
        // `ParseDomainRule(rule, geodata.Domain_Full)`（infra/conf/dns.go:263
        // config / dns.go:461 系统 hosts），无前缀落 defaultType（rule_parser.go:258），
        // Full 等值判定 = map 查 `matchers[input]`（geodata/strmatcher/matcherset_full.go:21-23）。
        let rules: Vec<DomainRule> = mappings
            .iter()
            .enumerate()
            .flat_map(|(i, m)| {
                if m.matcher_rules.is_empty() {
                    // 无前缀 key：Domain_Full 精确匹配（example.com 仅命中自身）。
                    vec![DomainRule::full(m.domain.to_lowercase(), i as u32)]
                } else {
                    m.matcher_rules
                        .iter()
                        .map(|(dt, v)| DomainRule::new(*dt, v.clone(), i as u32))
                        .collect()
                }
            })
            .collect();
        let matcher: Box<dyn DomainMatcher> =
            Box::new(MphDomainMatcher::build(&rules).map_err(|e| {
                DnsError::Features(FeaturesDnsError::Other(format!(
                    "mph matcher build failed: {e}"
                )))
            })?);

        Ok(Self { responses, matcher: Some(matcher) })
    }

    /// 查询域名。对应 Go `(*StaticHosts).Lookup`（hosts.go:96-116）。
    /// `Some([Address::Domain(_)])` = 域名替换（递归 unwrap 最大 5 次防 A→B→A 环，
    /// 耗尽后返回尾域名，由上层走 nameservers 查询）。
    pub fn lookup(&self, domain: &str, option: IpOption) -> Result<Option<Vec<Address>>, DnsError> {
        let Some(m) = &self.matcher else {
            return Ok(None);
        };
        let m: &dyn DomainMatcher = m.as_ref();
        self.lookup_inner(domain, option, 5, m)
    }

    fn lookup_inner(
        &self,
        domain: &str,
        option: IpOption,
        max_depth: i32,
        matcher: &dyn DomainMatcher,
    ) -> Result<Option<Vec<Address>>, DnsError> {
        let lower = domain.to_lowercase();
        let matched_ids = matcher.match_domain(&lower);

        // GH #256：区分「无规则命中」与「命中但规则无响应条目」。Go
        // hosts.go::lookupInternal 对每个命中规则置 found=true，空映射也返回
        // 非 nil 空切片 ⇒ 上层短路 EmptyResponse 而非继续走 upstream。
        let mut matched = false;
        let mut entries: Vec<&ResponseEntry> = Vec::new();
        for id in matched_ids {
            matched = true;
            let idx = id as usize;
            if idx < self.responses.len() {
                for e in &self.responses[idx] {
                    entries.push(e);
                }
            }
        }

        if entries.is_empty() {
            return Ok(matched.then(Vec::new));
        }

        // 先处理首个 RCode（Go 行为：单返回匹配返回 rcode）。
        for e in &entries {
            if let ResponseEntry::RCode(code) = e {
                return Err(DnsError::from_rcode(*code));
            }
        }

        // 单个域名响应：递归 unwrap。
        if entries.len() == 1 {
            if let ResponseEntry::Domain(d) = entries[0] {
                if max_depth > 0 {
                    let inner = self.lookup_inner(d, option, max_depth - 1, matcher)?;
                    if let Some(inner) = inner {
                        // 子域已记录（含"记录但过滤后为空"，对齐 Go unwrapped != nil）。
                        return Ok(Some(inner));
                    }
                }
                // unwrap 耗尽或子域未记录：返回尾域名，上层以它走 nameservers。
                return Ok(Some(vec![Address::Domain(d.clone())]));
            }
        }

        // 过滤 IP。
        Ok(Some(filter_ip_entries(&entries, option)))
    }
}

/// 系统 hosts 文件加载错误；保留路径与底层 I/O 错误（Go `readSystemHosts`
/// 返回的 `os.Open`/scanner 错误链）。
#[derive(Debug, thiserror::Error)]
pub enum HostsLoadError {
    /// 打开或读取 hosts 文件失败。
    #[error("failed to read system hosts file {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

// `io::Error` 不可 Clone；错误聚合浅克隆只需保留路径 + 错误类别与文案。
impl Clone for HostsLoadError {
    fn clone(&self) -> Self {
        match self {
            Self::Read { path, source } => Self::Read {
                path: path.clone(),
                source: std::io::Error::new(source.kind(), source.to_string()),
            },
        }
    }
}

/// 平台系统 hosts 文件路径（Go `infra/conf/dns.go::readSystemHosts`）：
/// Windows `%SystemRoot%\System32\drivers\etc\hosts`（`SystemRoot` 缺失时同 Go
/// 得到相对路径 → open 失败，不静默回退到 `C:\Windows`），其他 `/etc/hosts`。
#[must_use]
pub fn system_hosts_path() -> PathBuf {
    if cfg!(windows) {
        std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

/// 读取系统 hosts 文件（98g，对应 Go `readSystemHosts`）。
///
/// 缺失/不可读/非 UTF-8/读取失败返回显式错误（不再静默当空表——否则
/// `useSystemHosts` 启用的本地映射全部失效且无人知晓）。
pub fn read_system_hosts() -> Result<Vec<HostMapping>, HostsLoadError> {
    read_system_hosts_from_path(&system_hosts_path())
}

/// 从指定路径读取系统 hosts 文件（路径注入缝；行为同 [`read_system_hosts`]）。
pub fn read_system_hosts_from_path(path: &Path) -> Result<Vec<HostMapping>, HostsLoadError> {
    let file = std::fs::File::open(path)
        .map_err(|source| HostsLoadError::Read { path: path.to_path_buf(), source })?;
    read_system_hosts_from(file)
        .map_err(|source| HostsLoadError::Read { path: path.to_path_buf(), source })
}

/// 从 reader 读取并解析 hosts 文本（对应 Go `readSystemHostsFrom` 的 reader 缝）。
/// 读错误/非 UTF-8 直接返回错误，不返回部分结果。
pub fn read_system_hosts_from<R: Read>(mut reader: R) -> std::io::Result<Vec<HostMapping>> {
    let mut content = String::new();
    reader.read_to_string(&mut content)?;
    Ok(parse_system_hosts(&content))
}

/// 解析 hosts 文件内容（对应 Go `readSystemHostsFrom`）：
/// 去行内 `#` 注释 → fields（ip + 域名列表）→ 域名去尾 `.` + 小写 → 按域合并。
/// 首 field 非 IP 的行跳过。
pub fn parse_system_hosts(content: &str) -> Vec<HostMapping> {
    use std::collections::HashMap;
    let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in content.lines() {
        let line = line.trim();
        let line = match line.find('#') {
            Some(i) => &line[..i],
            None => line,
        };
        let mut fields = line.split_whitespace();
        let Some(ip_str) = fields.next() else { continue };
        let Ok(ip) = ip_str.parse::<IpAddr>() else { continue };
        for domain in fields {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            hosts.entry(domain).or_default().push(ip);
        }
    }
    hosts
        .into_iter()
        .map(|(domain, ips)| HostMapping {
            domain,
            ips,
            proxied_domain: String::new(),
            matcher_rules: Vec::new(),
        })
        .collect()
}

/// 按 IPOption 过滤 IP（同 Go `filterIP`）。
fn filter_ip_entries(entries: &[&ResponseEntry], option: IpOption) -> Vec<Address> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        if let ResponseEntry::Ip(ip) = e {
            let keep = match ip {
                IpAddr::V4(_) => option.ipv4_enable,
                IpAddr::V6(_) => option.ipv6_enable,
            };
            if keep {
                out.push(Address::ipv4_or_v6(*ip));
            }
        }
    }
    out
}

/// P2-16：hosts 无前缀 key = Domain_Full 精确匹配（Go infra/conf/dns.go:263/:461
/// 统一 `ParseDomainRule(rule, Domain_Full)`）；`domain:` 前缀键子域语义不变。
// Address 构造辅助。
trait AddressExt {
    fn ipv4_or_v6(ip: IpAddr) -> Self;
}
impl AddressExt for Address {
    fn ipv4_or_v6(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v) => Self::IPv4(v),
            IpAddr::V6(v) => Self::IPv6(v),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn mapping_ip(domain: &str, ips: &[&str]) -> HostMapping {
        let ips: Vec<IpAddr> = ips.iter().map(|s| s.parse().unwrap()).collect();
        HostMapping {
            domain: domain.to_string(),
            ips,
            proxied_domain: String::new(),
            matcher_rules: Vec::new(),
        }
    }

    fn mapping_redirect(domain: &str, target: &str) -> HostMapping {
        HostMapping {
            domain: domain.to_string(),
            ips: Vec::new(),
            proxied_domain: target.to_string(),
            matcher_rules: Vec::new(),
        }
    }

    #[test]
    fn empty_mappings_returns_empty_lookup() {
        let h = StaticHosts::new(Vec::new()).unwrap();
        let out = h.lookup("anything.com", IpOption::all()).unwrap();
        assert!(out.is_none());
    }

    #[test]
    fn lookup_returns_ips_for_known_domain() {
        let h = StaticHosts::new(vec![mapping_ip("example.com", &["1.2.3.4"])]).unwrap();
        let out = h.lookup("example.com", IpOption::all()).unwrap().unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].is_ipv4());
    }

    #[test]
    fn lookup_case_insensitive() {
        let h = StaticHosts::new(vec![mapping_ip("example.com", &["1.2.3.4"])]).unwrap();
        let out = h.lookup("EXAMPLE.COM", IpOption::all()).unwrap().unwrap();
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn lookup_returns_empty_for_unknown_domain() {
        let h = StaticHosts::new(vec![mapping_ip("example.com", &["1.2.3.4"])]).unwrap();
        let out = h.lookup("other.com", IpOption::all()).unwrap();
        assert!(out.is_none());
    }

    #[test]
    fn lookup_filters_by_ip_option() {
        let h = StaticHosts::new(vec![mapping_ip("example.com", &["1.2.3.4", "::1"])]).unwrap();
        let v4_only = IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: true };
        let out = h.lookup("example.com", v4_only).unwrap().unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].is_ipv4());
    }

    #[test]
    fn lookup_unwraps_redirect_domain() {
        let h = StaticHosts::new(vec![
            mapping_redirect("alias.com", "target.com"),
            mapping_ip("target.com", &["9.9.9.9"]),
        ])
        .unwrap();
        let out = h.lookup("alias.com", IpOption::all()).unwrap().unwrap();
        assert_eq!(out.len(), 1);
        match &out[0] {
            Address::IPv4(v) => assert_eq!(*v, Ipv4Addr::new(9, 9, 9, 9)),
            other => panic!("expected IPv4, got {other:?}"),
        }
    }

    #[test]
    fn lookup_returns_rcode_when_hash_prefix() {
        let h = StaticHosts::new(vec![HostMapping {
            domain: "blocked.com".to_string(),
            ips: Vec::new(),
            proxied_domain: "#3".to_string(), // NX_DOMAIN
            matcher_rules: Vec::new(),
        }])
        .unwrap();
        match h.lookup("blocked.com", IpOption::all()) {
            Err(DnsError::RCodeError(3)) => {},
            other => panic!("expected RCodeError(3), got {other:?}"),
        }
    }

    #[test]
    fn lookup_keeps_redirect_domain_when_unwrap_fails() {
        let h = StaticHosts::new(vec![mapping_redirect("alias.com", "unknown.com")]).unwrap();
        let out = h.lookup("alias.com", IpOption::all()).unwrap().unwrap();
        assert_eq!(out.len(), 1);
        match &out[0] {
            Address::Domain(d) => assert_eq!(d, "unknown.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
    }

    #[test]
    fn lookup_redirect_cycle_terminates_with_tail_domain() {
        // a.com ↔ b.com 互指：unwrap 深度耗尽后返回尾域名，不死循环。
        let h = StaticHosts::new(vec![
            mapping_redirect("a.com", "b.com"),
            mapping_redirect("b.com", "a.com"),
        ])
        .unwrap();
        let out = h.lookup("a.com", IpOption::all()).unwrap().unwrap();
        assert_eq!(out.len(), 1);
        match &out[0] {
            Address::Domain(d) => assert_eq!(d, "a.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
    }

    /// GH #260：可读空文件是合法空 hosts 源；不可读/缺失/中途读错显式报错。
    #[test]
    fn read_system_hosts_from_seams() {
        // 空内容 → Ok(空表)
        assert!(read_system_hosts_from(&b""[..]).unwrap().is_empty());
        // 合法内容 → 正常解析（含别名/注释/非法行跳过）
        let got = read_system_hosts_from(&b"# c\n127.0.0.1 localhost aliases.test\nbad line\n"[..])
            .unwrap();
        assert_eq!(got.len(), 2);

        // 中途读错 → Err（不产出半张表）
        struct FailingReader {
            data: &'static [u8],
            done: bool,
        }
        impl Read for FailingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.done {
                    return Err(std::io::Error::other("mid-stream read failure"));
                }
                self.done = true;
                let n = self.data.len().min(buf.len());
                buf[..n].copy_from_slice(&self.data[..n]);
                Ok(n)
            }
        }
        let mut reader = FailingReader { data: b"127.0.0.1 localhost\n", done: false };
        let err = read_system_hosts_from(&mut reader).unwrap_err();
        assert!(err.to_string().contains("mid-stream read failure"), "{err}");
    }

    /// GH #260：路径注入缝——缺失路径 → 显式错误并保留路径；临时文件可读。
    #[test]
    fn read_system_hosts_from_path_open_failure_and_valid_file() {
        let dir = std::env::temp_dir().join(format!("xray-dns-hosts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing-hosts");
        let err = read_system_hosts_from_path(&missing).unwrap_err();
        match &err {
            HostsLoadError::Read { path, source } => {
                assert_eq!(path, &missing);
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            },
        }
        assert!(err.to_string().contains(&missing.display().to_string()), "{err}");

        let empty = dir.join("empty-hosts");
        std::fs::write(&empty, "").unwrap();
        assert!(read_system_hosts_from_path(&empty).unwrap().is_empty());

        let valid = dir.join("valid-hosts");
        std::fs::write(&valid, "10.1.2.3 sys.example.test\n").unwrap();
        let mappings = read_system_hosts_from_path(&valid).unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].domain, "sys.example.test");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 98g：系统 hosts 解析（对齐 Go readSystemHostsFrom 语义）。
    #[test]
    fn parse_system_hosts_merges_and_normalizes() {
        let content = "# comment\n127.0.0.1 localhost\n::1 localhost Localhost. # inline\nnot-an-ip skip.me\n10.0.0.1 alias.example.com other.example.com\n";
        let mut mappings = parse_system_hosts(content);
        assert_eq!(mappings.len(), 3); // localhost + alias + other
        mappings.sort_by(|a, b| a.domain.cmp(&b.domain));
        assert_eq!(mappings[0].domain, "alias.example.com");
        let localhost = mappings.iter().find(|m| m.domain == "localhost").unwrap();
        // "Localhost." 归一为 localhost → 重复 append（Go 同不去重）
        assert_eq!(localhost.ips.len(), 3);
        // 尾点剥离
        let alias = mappings.iter().find(|m| m.domain == "alias.example.com").unwrap();
        assert_eq!(alias.ips, vec![IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1))]);
        // 非法 IP 行整体跳过
        assert!(mappings.iter().all(|m| m.domain != "skip.me"));
    }

    /// P2-16 Go 行为对拍 fixture（Xray-core v26.10.17）：
    /// - hosts key 统一 `geodata.ParseDomainRule(rule, geodata.Domain_Full)`： config
    ///   `infra/conf/dns.go:263`、系统 hosts `dns.go:461`；无前缀落 `domain.Type =
    ///   defaultType`（`common/geodata/rule_parser.go:258`）。
    /// - `domain:` 前缀 → Domain_Domain（`rule_parser.go:234-236`）。
    /// - Full 等值判定 = map 查 `matchers[input]`
    ///   （`common/geodata/strmatcher/matcherset_full.go:21-23`）。
    /// - 查询侧小写化（`app/dns/hosts.go:98`）。
    /// - Go 自家 fixture：`app/dns/hosts_test.go:21`（Domain_Full "example.com"） 与
    ///   `:39`+`:103`（Domain_Domain "example.cn" → "www.example.cn" 命中）。
    #[test]
    fn lookup_full_exact_match_semantics() {
        // ① 无前缀 key（兜底路径，Go = Domain_Full 精确）。
        let h = StaticHosts::new(vec![mapping_ip("example.com", &["1.2.3.4"])]).unwrap();
        for (q, want) in [
            ("example.com", true),      // apex 精确命中（Go hosts_test.go:21+64）
            ("EXAMPLE.COM", true),      // 查询侧小写化（Go hosts.go:98）
            ("sub.example.com", false), // 子域不命中（Domain_Full 精确）
            ("a.b.example.com", false),
            ("notexample.com", false), // 不同顶级域不命中
        ] {
            let out = h.lookup(q, IpOption::all()).unwrap();
            assert_eq!(out.is_some(), want, "query {q}: want hit={want}, got {out:?}");
        }
        // ② 前缀分流键保持自身语义（零回归）：`domain:example.cn` → Domain 子域匹配。
        let mut m = mapping_ip("example.cn", &["2.2.2.2"]);
        m.matcher_rules =
            vec![(xray_geodata::matcher::domain::DomainType::Domain, "example.cn".into())];
        let h = StaticHosts::new(vec![m]).unwrap();
        for q in ["example.cn", "www.example.cn"] {
            // Go hosts_test.go:103
            assert!(h.lookup(q, IpOption::all()).unwrap().is_some(), "domain: prefix {q} must hit");
        }
        assert!(h.lookup("example.org", IpOption::all()).unwrap().is_none());
    }

    /// kzmx：hosts 命中但按 IP 族过滤后为空 → 返回 `Some(vec![])`（"命中但
    /// 过滤空"），由 server 层据此短路 `EmptyResponse` 而非继续走
    /// nameservers 上游查询（`xray-app-dns/src/server.rs:257-258` 路径）。
    #[test]
    fn lookup_returns_empty_when_filtered_out_by_ip_option() {
        let h = StaticHosts::new(vec![mapping_ip("example.com", &["1.2.3.4"])]).unwrap();
        // 仅 IPv6 启用但条目只有 IPv4 → 过滤后空。返回 `Ok(Some(vec![]))`
        // 是 server 层短路 `EmptyResponse` 的信号（kzmx）。
        let v6_only = IpOption { ipv4_enable: false, ipv6_enable: true, fake_enable: true };
        let out = h.lookup("example.com", v6_only).unwrap();
        let addrs =
            out.expect("kzmx: matched entry must yield Some, not None (server短路 EmptyResponse)");
        assert!(addrs.is_empty(), "kzmx: ipv6-only filter on ipv4-only entry must yield empty vec");
    }

    /// GH #256：命中规则但响应为空（ips/proxied_domain 都空）必须返回
    /// `Some(vec![])`（"记录但空"），不能折叠成 None 让上层落 upstream。
    #[test]
    fn lookup_preserves_matched_empty_mapping() {
        let h = StaticHosts::new(vec![HostMapping {
            domain: "blocked.test".to_string(),
            ips: Vec::new(),
            proxied_domain: String::new(),
            matcher_rules: Vec::new(),
        }])
        .unwrap();
        let out = h.lookup("blocked.test", IpOption::all()).unwrap();
        assert_eq!(out, Some(Vec::new()), "matched empty mapping must be Some(empty), not None");
        // 未命中仍 None。
        assert!(h.lookup("other.test", IpOption::all()).unwrap().is_none());
    }

    /// GH #256：多条命中规则中一条为空、一条有有效 IP → 保留有效 IP（Go 聚合）。
    #[test]
    fn lookup_aggregates_empty_and_nonempty_matched_rules() {
        let h = StaticHosts::new(vec![
            HostMapping {
                domain: "multi.test".to_string(),
                ips: Vec::new(),
                proxied_domain: String::new(),
                matcher_rules: Vec::new(),
            },
            mapping_ip("multi.test", &["5.6.7.8"]),
        ])
        .unwrap();
        let out = h.lookup("multi.test", IpOption::all()).unwrap().unwrap();
        assert_eq!(out.len(), 1, "valid IP from non-empty matched rule must survive aggregation");
        assert!(out[0].is_ipv4());
    }
}
