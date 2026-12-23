//! 初始化注册器：注册 [`Config`] 后处理阶段。
//!
//! 对应 Go `infra/conf/init.go`：在 `infra/conf` 包 `init()` 时执行
//! `RegisterConfigureFilePostProcessingStage("FakeDNS", &FakeDNSPostProcessingStage{})`。
//!
//! Rust 没有跨 crate 的自动 `init()`，故提供 [`register_builtin_stages`]，
//! 由启动路径（`xray-core`）在早期显式调用一次。
//!
//! 当前内置阶段仅 `FakeDNS` 一项，对应 Go `FakeDNSPostProcessingStage`
//! （Go 源 `infra/conf/fakedns.go:73-134`）：
//!
//! 1. 扫描 `dns.servers[]` —— 含 `fakedns` 地址时视为启用 FakeDNS；
//! 2. 按 `dns.queryStrategy` 推断 IPv4/IPv6 开关；
//! 3. 若启用 FakeDNS 且 `cfg.fake_dns` 缺失，则根据 IPv4/6 开关填充默认 IP 池 （IPv4 =
//!    `198.18.0.0/15`，IPv6 = `2001:2::/48`，LRU 默认 `32768`，仅 IPv4 或 IPv6 时 LRU = `65535`）；
//! 4. 若启用 FakeDNS 但没有任何 inbound 启用 `destOverride: ["fakedns"|"fakedns+others"]`， 通过
//!    `tracing::warn!` 记录警告（Go 等价物是 `errors.LogWarning(...)`）。
//!
//! 注意：Rust 端 `dns` 字段当前为 `serde_json::Value` 占位（参见 `config.rs`），
//! 本阶段以尽力解析的方式扫描；将来 `xray-app-dns` 强类型化后可改写。
use std::sync::Arc;

use skeleton::lint::LintError;
use xray_common::{
    errors::{print_non_removal_deprecated_feature_warning, removed_feature_message},
    net::transport::is_known_transport_protocol,
};

use crate::{
    config::Config,
    lint::{LintStage, register_stage, registered_stages},
};
/// Go 等价物：`func init() { RegisterConfigureFilePostProcessingStage("FakeDNS", ...) }`
/// 在 `infra/conf` 包初始化时自动执行。
pub fn register_builtin_stages() {
    // udf 注册表是**追加**语义（同名不去重），而 Go 是 `map[k] = v` 同名覆盖，
    // 且 `Config::build()` 每次都自举一次 → 按名跳过已注册项：等价旧实现
    // 「同名覆盖」的幂等性，且不抹掉他方注册的阶段。
    let registered = registered_stages();
    if !registered.contains(&FakeDnsStage.name()) {
        register_stage(Arc::new(FakeDnsStage));
    }
    if !registered.contains(&ValidationStage.name()) {
        register_stage(Arc::new(ValidationStage));
    }
}

/// FakeDNS 后处理阶段。对应 Go `infra/conf.fakeDNSPostProcessingStage`。
///
/// 阶段名 `FakeDNS` 与 Go `RegisterConfigureFilePostProcessingStage("FakeDNS", ...)` 一致。
pub struct FakeDnsStage;

impl LintStage<Config> for FakeDnsStage {
    fn name(&self) -> &'static str {
        "FakeDNS"
    }

    fn run(&self, cfg: &mut Config) -> Result<(), LintError> {
        // 1. 扫 dns.servers：是否存在 `fakedns` 地址。
        let fake_dns_in_use = dns_servers_use_fakedns(cfg);

        if !fake_dns_in_use {
            return Ok(());
        }

        // 2. 推断 IPv4/IPv6 开关（默认双开）。
        let (ipv4, ipv6) =
            match cfg.dns.as_ref().and_then(|v| v.get("queryStrategy")).and_then(|v| v.as_str()) {
                Some(s)
                    if s.eq_ignore_ascii_case("useip4")
                        || s.eq_ignore_ascii_case("useipv4")
                        || s.eq_ignore_ascii_case("use_ip4")
                        || s.eq_ignore_ascii_case("use_ipv4")
                        || s.eq_ignore_ascii_case("use_ip_v4")
                        || s.eq_ignore_ascii_case("use-ip4")
                        || s.eq_ignore_ascii_case("use-ipv4")
                        || s.eq_ignore_ascii_case("use-ip-v4") =>
                {
                    (true, false)
                },
                Some(s)
                    if s.eq_ignore_ascii_case("useip6")
                        || s.eq_ignore_ascii_case("useipv6")
                        || s.eq_ignore_ascii_case("use_ip6")
                        || s.eq_ignore_ascii_case("use_ipv6")
                        || s.eq_ignore_ascii_case("use_ip_v6")
                        || s.eq_ignore_ascii_case("use-ip6")
                        || s.eq_ignore_ascii_case("use-ipv6")
                        || s.eq_ignore_ascii_case("use-ip-v6") =>
                {
                    (false, true)
                },
                _ => (true, true),
            };

        // 3. FakeDNS 已配置 → 不覆盖；未配置 → 按 IPv4/6 开关填默认池。
        // Go fakedns.go:94-118：双开 = pools[198.18.0.0/15 + 2001:2::/48] 各
        // 32768（两池）；单开 = 单池 65535。
        if cfg.fake_dns.is_none() {
            use crate::app_config::{FakeDnsConfig, FakeDnsPoolElement};
            let v4 = || FakeDnsPoolElement {
                ip_pool: Some("198.18.0.0/15".into()),
                pool_size: Some(32768),
            };
            let v6 = || FakeDnsPoolElement {
                ip_pool: Some("2001:2::/48".into()),
                pool_size: Some(32768),
            };
            let single = |pool: &str| FakeDnsConfig {
                ip_pool: Some(pool.into()),
                pool_size: Some(65535),
                pools: None,
            };
            cfg.fake_dns = Some(match (ipv4, ipv6) {
                (true, true) => {
                    FakeDnsConfig { ip_pool: None, pool_size: None, pools: Some(vec![v4(), v6()]) }
                },
                (false, true) => single("2001:2::/48"),
                (true, false) => single("198.18.0.0/15"),
                (false, false) => FakeDnsConfig::default(),
            });
        }

        // 4. 检查是否有 inbound 启用 `destOverride: ["fakedns"|"fakedns+others"]`。
        let has_dest_override = cfg.inbound_configs.iter().any(|ib| {
            ib.sniffing.as_ref().is_some_and(|sn| {
                sn.enabled
                    && sn.dest_override.0.iter().any(|d| {
                        d.eq_ignore_ascii_case("fakedns")
                            || d.eq_ignore_ascii_case("fakedns+others")
                    })
            })
        });

        if !has_dest_override {
            tracing::warn!(
                target: "xray_conf",
                "Defined FakeDNS but haven't enabled FakeDNS destOverride at any inbound."
            );
        }

        Ok(())
    }
}

/// Build 期校验：捕获三处 Go 硬错 Rust 静默的配置形态（2cq2）。
///
/// 1. `inbounds[].sniffing.destOverride[]` 含未知协议——Go `SniffingConfig.Build` 对每个 protocol 做
///    `switch`，未知值 `errors.New("unknown protocol: ...")` 启动期硬拒。Rust 已在 wiring.rs
///    归一化已知别名（https/ssl→tls 等，va51①）， 未知值仍由此处硬拒（wiring
///    归一化对未知值透传保持零行为差）。
/// 2. `outbounds[].mux.xudpProxyUDP443` 非法值（不在 `{reject, allow, skip}`）— Go
///    `MuxConfig.Build` 直接返回错误；Rust `Udp443Policy::from_mux` 返回 None 并被 `tracing::warn`
///    忽略（outbound.rs:516-518），降级为无策略。
/// 3. `burstObservatory` 启用但 `pingConfig` 缺失——Go `BurstObservatoryConfig.Build` 必拒； Rust
///    此处 + `burst_observatory_factory`（feature 构造函数）双层同拒（bd bqb28）。
///
/// 阶段名 `Validation` 与 Go `RegisterConfigureFilePostProcessingStage` 命名风格一致。
pub struct ValidationStage;

impl LintStage<Config> for ValidationStage {
    fn name(&self) -> &'static str {
        "Validation"
    }

    fn run(&self, cfg: &mut Config) -> Result<(), LintError> {
        // 1. destOverride 未知协议（启用 sniffing 才校验）。Go 硬拒 → 这里也硬拒。
        for ib in &cfg.inbound_configs {
            let Some(sn) = ib.sniffing.as_ref() else { continue };
            if !sn.enabled {
                continue;
            }
            for d in &sn.dest_override.0 {
                if !is_known_dest_override(d) {
                    return Err(LintError::new(format!(
                        "inbound '{}' sniffing.destOverride contains unknown protocol '{}' \
                         (Go infra/conf/xray.go:65-79 switch rejects at build time)",
                        ib.tag, d
                    )));
                }
            }
        }

        // 2. xudpProxyUDP443 非法值。Go MuxConfig.Build 硬拒 → 这里也硬拒。
        for ob in &cfg.outbound_configs {
            let Some(mux) = ob.mux.as_ref() else { continue };
            if mux.xudp_proxy_udp_443.is_empty() {
                continue; // 空串规范化为 reject（与 Go MuxConfig.Build 一致）
            }
            if !matches!(mux.xudp_proxy_udp_443.as_str(), "reject" | "allow" | "skip") {
                return Err(LintError::new(format!(
                    "outbound '{}' mux.xudpProxyUDP443='{}' is invalid \
                     (Go MuxConfig.Build rejects; allowed: reject|allow|skip)",
                    ob.tag, mux.xudp_proxy_udp_443
                )));
            }
        }

        // 3. burstObservatory 启用但 pingConfig 缺失。Go 必拒 → 这里也必拒。
        if let Some(b) = cfg.burst_observatory.as_ref() {
            if b.ping_config.is_none() {
                return Err(LintError::new(
                    "burstObservatory enabled but pingConfig is missing \
                     (Go BurstObservatoryConfig.Build rejects at build time)"
                        .to_string(),
                ));
            }
        }

        // 4. 三级严格度硬错（bd 5x41/1c4z，Go v26.9.9 feature_errors.go:9-31）：
        //    streamSettings.network 已移除/弃用 transport + tlsSettings.allowInsecure 硬错 +
        //    hysteria version != 2 三处硬错。
        for ib in &cfg.inbound_configs {
            check_hysteria_protocol_version(
                "inbound",
                &ib.tag,
                &ib.protocol,
                ib.settings.as_ref(),
            )?;
            if let Some(ss) = ib.stream_settings.as_ref() {
                check_stream_strictness("inbound", &ib.tag, ss)?;
            }
            // 5. xdrive transport 专项校验（Go infra/conf/xray.go:273-319 validateXDrive， bd hjtlk
            //    B0）。非 xdrive 网络恒 Ok。
            crate::xdrive::validate_xdrive(
                "inbound",
                &ib.tag,
                &ib.protocol,
                ib.settings.as_ref(),
                ib.stream_settings.as_ref(),
                None,
                ib.port.as_ref(),
            )?;
        }
        for ob in &cfg.outbound_configs {
            check_hysteria_protocol_version(
                "outbound",
                &ob.tag,
                &ob.protocol,
                ob.settings.as_ref(),
            )?;
            if let Some(ss) = ob.stream_settings.as_ref() {
                check_stream_strictness("outbound", &ob.tag, ss)?;
            }
            // 5. xdrive transport 专项校验（出站带 mux 面；Go :399 同款）。
            // VLESS/VMess 新面 `settings.multiplex` 先校验（负值/非法策略硬错），
            // 在场时折算为有效 mux 配置供 xdrive 判据（legacy 面保持原文案/语义）。
            let effective_mux =
                match crate::built::parse_settings_multiplex(&ob.protocol, ob.settings.as_ref())
                    .map_err(LintError::new)?
                {
                    crate::built::SettingsMultiplex::Enabled(mp) => {
                        Some(crate::config::MuxConfig {
                            enabled: true,
                            concurrency: mp.max_inner_conns,
                            xudp_concurrency: mp.xudp_max_inner_conns,
                            xudp_proxy_udp_443: mp.xudp_proxy_udp_443,
                        })
                    },
                    crate::built::SettingsMultiplex::Disabled => None,
                    crate::built::SettingsMultiplex::Absent => ob.mux.clone(),
                };
            crate::xdrive::validate_xdrive(
                "outbound",
                &ob.tag,
                &ob.protocol,
                ob.settings.as_ref(),
                ob.stream_settings.as_ref(),
                effective_mux.as_ref(),
                None,
            )?;
        }

        Ok(())
    }
}

/// destOverride 已知协议集合（与 Go `infra/conf/xray.go:65-79` switch 对齐）。
///
/// 注意：`fakedns+others` 与 `fakedns` 都映射到 fakedns，是同一个嗅探协议的
/// 两种触发写法，故两个都算合法。`https` / `ssl` 映射到 `tls`。
fn is_known_dest_override(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "http" | "tls" | "https" | "ssl" | "quic" | "fakedns" | "fakedns+others"
    )
}

/// streamSettings 三级严格度。对应 Go `infra/conf/transport_internet.go:16-42`
/// （TransportProtocol.Build 的 removed/deprecated 分支）、`transport_security.go:361-363`
/// （allowInsecure 硬错）、`transport_method.go:759-762`（hysteria transport version）。
fn check_stream_strictness(kind: &str, tag: &str, ss: &serde_json::Value) -> Result<(), LintError> {
    // 1) network：已移除 → 硬错；弃用未移除 → warn 继续（文案逐字对齐 Go）。
    // `method` 优先于 `network`（Go transport_internet.go:85-88：`if c.Method != nil {
    // c.Network = c.Method }`——method 覆盖 network）。
    let net = ss.get("method").or_else(|| ss.get("network")).and_then(|v| v.as_str()).unwrap_or("");
    match net.to_ascii_lowercase().as_str() {
        "http" | "h2" | "h3" => {
            return Err(LintError::new(format!(
                "{kind} '{tag}' streamSettings.network=\"{net}\": {}",
                removed_feature_message(
                    "HTTP transport (without header padding, etc.)",
                    "XHTTP stream-one H2 & H3"
                )
            )));
        },
        "grpc" => print_non_removal_deprecated_feature_warning(
            "gRPC transport (with unnecessary costs, etc.)",
            "XHTTP stream-up H2",
        ),
        "ws" | "websocket" => print_non_removal_deprecated_feature_warning(
            "WebSocket transport (with ALPN http/1.1, etc.)",
            "XHTTP H2 & H3",
        ),
        "httpupgrade" => print_non_removal_deprecated_feature_warning(
            "HTTPUpgrade transport (with ALPN http/1.1, etc.)",
            "XHTTP H2 & H3",
        ),
        // 1b) 未知网络名 → 硬错（Go transport_internet.go:45-46 `default: return "",
        //     errors.New("Config: unknown transport protocol: ", p)`）。Rust 此前**静默接受**
        //     任意 network 名（`protocol_settings_key` 返 None → transport_json 落空 →
        //     拨号期才报 "dialer not registered"），配置期无任何提示。已知名集合与
        //     xray-transport 的 settings 键查找共用
        //     `xray_common::net::transport::canonical_transport_protocol`（单一表）。
        //     `net` 为空（network/method 均缺省）→ Go 走默认 "tcp"（同 :74
        //     `config.ProtocolName = "tcp"`），不报错。
        _ if !net.is_empty() && !is_known_transport_protocol(net) => {
            return Err(LintError::new(format!(
                "{kind} '{tag}': Config: unknown transport protocol: {net}"
            )));
        },
        _ => {},
    }

    // 1c) Go transport_internet.go:280-283（5d3b40fc）：XHTTP（网络名 splithttp 归一
    //     为 xhttp）配 quicParams.congestion == "brutal" → 配置期硬错（brutal 是
    //     Hysteria 服务端的控制器）。Go 在 QuicParamsConfig.Build 里先 ToLower。
    if matches!(net.to_ascii_lowercase().as_str(), "xhttp" | "splithttp") {
        let congestion = ss
            .get("finalmask")
            .and_then(|fm| fm.get("quicParams"))
            .and_then(|q| q.get("congestion"))
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if congestion == "brutal" {
            return Err(LintError::new(format!(
                "{kind} '{tag}': XHTTP: \"brutal\" is for Hysteria, use \"force-brutal\", \"bbr\" or \"reno\""
            )));
        }
    }

    // 2) allowInsecure：tls security 下硬错。pinnedPeerCertSha256 / verifyPeerCertByName
    //    不受影响（运行时继续支持，Go transport_security.go:364-389）。
    let is_tls =
        ss.get("security").and_then(|v| v.as_str()).is_some_and(|s| s.eq_ignore_ascii_case("tls"));
    if is_tls
        && ss
            .get("tlsSettings")
            .and_then(|t| t.get("allowInsecure"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        return Err(LintError::new(format!(
            "{kind} '{tag}': {}",
            removed_feature_message(
                "\"allowInsecure\"",
                "\"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn)"
            )
        )));
    }

    // 2b) useSystemCA（bd 1avs1）：已接线——`xray_tls::client_config::verifier_roots`
    //     按 Go `loadCA(UseSystemCa)` 读 OS 信任库（`rustls-native-certs`）；缺省
    //     （false）仍用内置根 bundle（Go `x509roots` / Rust `webpki-roots`，同源
    //     Mozilla 根集）。只校验类型，非 bool 手误按"已设置"拒启（bd zl5t 惯例）。
    if is_tls
        && ss
            .get("tlsSettings")
            .and_then(|t| t.get("useSystemCA"))
            .is_some_and(|v| !matches!(v, serde_json::Value::Bool(_) | serde_json::Value::Null))
    {
        return Err(LintError::new(format!(
            "{kind} '{tag}': tlsSettings.useSystemCA must be a boolean"
        )));
    }

    // 2c) 票 037f：Go 有 Rust 无的 streamSettings 键——出现即配置层硬错。
    //     bd hjtlk B0 放开 xdrive 面；bd 55yh7 B4 放开 masque 面：
    //     `masqueSettings`/`network=masque` 已接线（xray-transport-masque hub
    //     dialer + xray-proxy-masque server/client；masqueSettings 深校验 =
    //     装配期 xray-proxy-masque parse_*_settings fail-visible，配置 lint 只
    //     保放行）。
    //     `warp`（Cloudflare WARP 变体）已实现（h2 路径），L1 已验：
    //     reports/2026-11-12-masque-warp-nonmainland.md（`xray-transport-masque`
    //     `warp` 模块；masqueSettings.warp 经本 lint 放行）。

    // 3) hysteria transport（hysteriaSettings）：显式 version != 2 → 硬错。
    if net.eq_ignore_ascii_case("hysteria") {
        check_hysteria_version(kind, tag, "hysteriaSettings", ss.get("hysteriaSettings"))?;
    }
    Ok(())
}

/// 协议级 hysteria settings 的 version 门。对应 Go `conf/hysteria.go:19-22`
/// （客户端）/ `:45-48`（服务端）。settings 无 `version` 字段时跳过——Rust 方言
/// （出站 `servers[]` 形态 / 入站 `auth+cert` 形态）不携带 version，属 Go 不存在的
/// 扩展形态，不可按 Go 的"缺省 = 0 != 2"语义拒绝。
fn check_hysteria_protocol_version(
    kind: &str,
    tag: &str,
    protocol: &str,
    settings: Option<&serde_json::Value>,
) -> Result<(), LintError> {
    if protocol.eq_ignore_ascii_case("hysteria") {
        return check_hysteria_version(kind, tag, "settings", settings);
    }
    Ok(())
}

fn check_hysteria_version(
    kind: &str,
    tag: &str,
    field: &str,
    settings: Option<&serde_json::Value>,
) -> Result<(), LintError> {
    if let Some(ver) = settings.and_then(|s| s.get("version")).and_then(|v| v.as_i64()) {
        if ver != 2 {
            return Err(LintError::new(format!(
                "{kind} '{tag}' {field}.version={ver}: version != 2 \
                 (Go hysteria Build requires version == 2)"
            )));
        }
    }
    Ok(())
}

/// 扫描 `cfg.dns.servers[]`：任一地址为 `"fakedns"`（domain family）即视为启用。
fn dns_servers_use_fakedns(cfg: &Config) -> bool {
    let Some(dns) = cfg.dns.as_ref() else {
        return false;
    };
    let Some(servers) = dns.get("servers").and_then(|v| v.as_array()) else {
        return false;
    };
    for server in servers {
        // Go dns 配置形态多样：纯字符串（"fakedns"）/对象（{address: "fakedns", port: ...}）。
        let addr = server
            .as_str()
            .map(str::to_owned)
            .or_else(|| server.get("address").and_then(|a| a.as_str()).map(str::to_owned));
        if let Some(a) = addr {
            // Go FakeDNSPostProcessingStage 判定：address.Family() == Domain
            // 且 domain == "fakedns"（大小写不敏感）。
            if a.eq_ignore_ascii_case("fakedns") {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::lint::{clear_stages, post_process, registered_stages, tests::TEST_LOCK};

    #[test]
    fn register_builtin_stages_records_fakedns() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let names = registered_stages();
        assert!(names.contains(&"FakeDNS"), "FakeDNS stage should be registered, got {names:?}");
    }

    #[test]
    fn register_is_idempotent() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        register_builtin_stages(); // udf 注册表是追加语义 → 幂等由注册点按名跳过保证
        let names = registered_stages();
        assert_eq!(names.iter().filter(|n| **n == "FakeDNS").count(), 1);
        // 执行序 = 注册序；旧本地实现为名字字典序，对现存两阶段两者一致（见 lint.rs doc）。
        assert_eq!(names, vec!["FakeDNS", "Validation"]);
    }

    #[test]
    fn post_process_no_fakedns_is_noop() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config::default();
        post_process(&mut cfg).unwrap();
        assert!(cfg.fake_dns.is_none());
    }

    #[test]
    fn post_process_fills_default_pool_when_fakedns_enabled() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            dns: Some(json!({
                "servers": ["fakedns"]
            })),
            ..Default::default()
        };
        post_process(&mut cfg).unwrap();
        let fd = cfg.fake_dns.expect("fake_dns should be auto-filled");
        // Go fakedns.go:97-107：IPv4+IPv6 双开 = pools 两池各 32768。
        let pools = fd.pools.expect("dual-stack default fills pools[]");
        assert_eq!(pools.len(), 2);
        assert_eq!(pools[0].ip_pool.as_deref(), Some("198.18.0.0/15"));
        assert_eq!(pools[0].pool_size, Some(32768));
        assert_eq!(pools[1].ip_pool.as_deref(), Some("2001:2::/48"));
        assert_eq!(pools[1].pool_size, Some(32768));
        assert!(fd.ip_pool.is_none(), "dual-stack uses pools[], not single pool");
    }

    #[test]
    fn post_process_ipv4_only_uses_65535() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            dns: Some(json!({
                "servers": ["fakedns"],
                "queryStrategy": "UseIPv4"
            })),
            ..Default::default()
        };
        post_process(&mut cfg).unwrap();
        let fd = cfg.fake_dns.unwrap();
        assert_eq!(fd.ip_pool.as_deref(), Some("198.18.0.0/15"));
        assert_eq!(fd.pool_size, Some(65535)); // 单开 = 65535
    }

    #[test]
    fn post_process_ipv6_only_uses_default_v6_pool() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            dns: Some(json!({
                "servers": ["fakedns"],
                "queryStrategy": "UseIPv6"
            })),
            ..Default::default()
        };
        post_process(&mut cfg).unwrap();
        let fd = cfg.fake_dns.unwrap();
        assert_eq!(fd.ip_pool.as_deref(), Some("2001:2::/48"));
        assert_eq!(fd.pool_size, Some(65535));
    }

    #[test]
    fn post_process_preserves_existing_fakedns() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            dns: Some(json!({
                "servers": ["fakedns"]
            })),
            fake_dns: Some(crate::app_config::FakeDnsConfig {
                ip_pool: Some("198.18.0.0/16".into()),
                pool_size: Some(12345),
                pools: None,
            }),
            ..Default::default()
        };
        post_process(&mut cfg).unwrap();
        let fd = cfg.fake_dns.unwrap();
        assert_eq!(fd.ip_pool.as_deref(), Some("198.18.0.0/16"));
        assert_eq!(fd.pool_size, Some(12345));
    }

    #[test]
    fn post_process_recognizes_object_form_fakedns_address() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            dns: Some(json!({
                "servers": [{"address": "fakedns", "port": 53}]
            })),
            ..Default::default()
        };
        post_process(&mut cfg).unwrap();
        assert!(cfg.fake_dns.is_some(), "fakedns object address should trigger");
    }

    #[test]
    fn post_process_case_insensitive_fakedns() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            dns: Some(json!({
                "servers": ["FakeDNS"]
            })),
            ..Default::default()
        };
        post_process(&mut cfg).unwrap();
        assert!(cfg.fake_dns.is_some());
    }

    #[test]
    fn dns_servers_check_accepts_string_and_object_forms() {
        // 内部 helper：字符串形式。
        assert!(dns_servers_use_fakedns(&Config {
            dns: Some(json!({"servers": ["fakedns"]})),
            ..Default::default()
        }));
        // 对象形式。
        assert!(dns_servers_use_fakedns(&Config {
            dns: Some(json!({"servers": [{"address": "fakedns"}]})),
            ..Default::default()
        }));
        // 非 fakedns 地址。
        assert!(!dns_servers_use_fakedns(&Config {
            dns: Some(json!({"servers": ["1.1.1.1"]})),
            ..Default::default()
        }));
        // dns 为空。
        assert!(!dns_servers_use_fakedns(&Config::default()));
    }

    #[test]
    fn post_process_warns_when_no_dest_override_but_keeps_running() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // 即使没有 destOverride，post_process 仍应返回 Ok（仅警告）。
        let mut cfg = Config {
            dns: Some(json!({
                "servers": ["fakedns"]
            })),
            ..Default::default()
        };
        post_process(&mut cfg).unwrap();
        // fake_dns 仍被填充。
        assert!(cfg.fake_dns.is_some());
    }

    #[test]
    fn post_process_succeeds_when_dest_override_present() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // 提供 destOverride: ["fakedns"] 不再触发警告分支。
        let mut cfg = Config {
            dns: Some(json!({"servers": ["fakedns"]})),
            inbound_configs: vec![crate::config::InboundDetourConfig {
                protocol: "vless".into(),
                tag: "in".into(),
                sniffing: Some(crate::config::SniffingConfig {
                    enabled: true,
                    dest_override: crate::common::StringList(vec!["fakedns".into()]),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        post_process(&mut cfg).unwrap();
        assert!(cfg.fake_dns.is_some());
    }

    // ========== ValidationStage tests（2cq2）==========

    #[test]
    fn validation_rejects_unknown_dest_override() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            inbound_configs: vec![crate::config::InboundDetourConfig {
                protocol: "vless".into(),
                tag: "in".into(),
                sniffing: Some(crate::config::SniffingConfig {
                    enabled: true,
                    dest_override: crate::common::StringList(vec![
                        "http".into(),
                        "bogus".into(), // 未知 → Go 硬拒
                    ]),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = post_process(&mut cfg).expect_err("unknown destOverride must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("bogus"), "expected error mentioning 'bogus', got: {msg}");
        assert!(msg.contains("destOverride"), "expected error mentioning destOverride, got: {msg}");
    }

    #[test]
    fn validation_accepts_all_known_dest_overrides() {
        // http/tls/https/ssl/quic/fakedns/fakedns+others 都应通过。
        for known in ["http", "tls", "https", "ssl", "quic", "fakedns", "fakedns+others"] {
            assert!(
                is_known_dest_override(known),
                "destOverride protocol {known:?} must be accepted"
            );
        }
        assert!(!is_known_dest_override("bogus"));
        // 大小写不敏感：Go switch 用 strings.ToLower
        assert!(is_known_dest_override("HTTP"));
    }
    #[test]
    fn validation_rejects_bad_xudp_proxy_udp443() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "vless".into(),
                tag: "ob".into(),
                mux: Some(crate::config::MuxConfig {
                    enabled: true,
                    xudp_proxy_udp_443: "bogus".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = post_process(&mut cfg).expect_err("invalid xudpProxyUDP443 must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("xudpProxyUDP443"), "got: {msg}");
        assert!(msg.contains("bogus"), "got: {msg}");
    }

    #[test]
    fn validation_silent_on_valid_xudp_proxy_udp443() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "vless".into(),
                tag: "ob".into(),
                mux: Some(crate::config::MuxConfig {
                    enabled: true,
                    xudp_proxy_udp_443: "skip".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        post_process(&mut cfg).unwrap();
    }

    #[test]
    fn validation_rejects_burst_missing_ping_config() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mut cfg = Config {
            burst_observatory: Some(crate::app_config::BurstObservatoryConfig {
                subject_selector: Some(vec!["p1".into()]),
                subject_outbound: None,
                ping_config: None, // 缺失 → Go 硬拒
            }),
            ..Default::default()
        };
        let err =
            post_process(&mut cfg).expect_err("burstObservatory w/o pingConfig must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("pingConfig"), "got: {msg}");
    }
    // ========== 三级严格度硬错（bd 5x41/1c4z，Go v26.9.9）==========

    #[test]
    fn strictness_rejects_allow_insecure_tls_settings() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // 入站与出站的 streamSettings 都要拒；security 大小写不敏感。
        let cases = [
            (
                "inbound",
                Config {
                    inbound_configs: vec![crate::config::InboundDetourConfig {
                        protocol: "vless".into(),
                        tag: "in".into(),
                        stream_settings: Some(json!({
                            "network": "tcp", "security": "tls",
                            "tlsSettings": {"allowInsecure": true}
                        })),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ),
            (
                "outbound",
                Config {
                    outbound_configs: vec![crate::config::OutboundDetourConfig {
                        protocol: "vless".into(),
                        tag: "ob".into(),
                        stream_settings: Some(json!({
                            "network": "ws", "security": "TLS",
                            "tlsSettings": {"allowInsecure": true, "serverName": "x"}
                        })),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ),
        ];
        for (kind, mut cfg) in cases {
            let err = post_process(&mut cfg)
                .err()
                .unwrap_or_else(|| panic!("{kind}: allowInsecure must be rejected"));
            let msg = err.to_string();
            assert!(msg.contains("allowInsecure"), "{kind}: got: {msg}");
            assert!(msg.contains("removed"), "{kind}: got: {msg}");
        }
    }

    /// bd 1avs1：tlsSettings.useSystemCA 已接线（OS 信任库）→ true/false/缺省全放行；
    /// 非 bool 类型手误仍硬错点名（bd zl5t 类型错误 fail-loud 惯例）。
    #[test]
    #[allow(clippy::err_expect)] // 存量清零批次：测试断言期 expect（Config 无 Debug，禁 expect_err）
    fn strictness_allows_use_system_ca_bool() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        for value in [json!(true), json!(false), serde_json::Value::Null] {
            let mut cfg = Config {
                outbound_configs: vec![crate::config::OutboundDetourConfig {
                    protocol: "vless".into(),
                    tag: "ob".into(),
                    stream_settings: Some(json!({
                        "network": "tcp", "security": "tls",
                        "tlsSettings": {"serverName": "x", "useSystemCA": value}
                    })),
                    ..Default::default()
                }],
                ..Default::default()
            };
            post_process(&mut cfg).unwrap_or_else(|e| panic!("useSystemCA={value} must pass: {e}"));
        }

        // 类型手误（字符串）→ 硬错点名字段
        let mut cfg = Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "vless".into(),
                tag: "ob".into(),
                stream_settings: Some(json!({
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"serverName": "x", "useSystemCA": "yes"}
                })),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = post_process(&mut cfg).err().expect("non-bool useSystemCA must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("useSystemCA"), "got: {msg}");
        assert!(msg.contains("boolean"), "got: {msg}");
    }

    /// 票 037f：Go 有 Rust 无的 streamSettings 顶层键与 network 面。
    /// bd hjtlk B0 放开 xdrive；bd 55yh7 B4 放开 masque（masqueSettings 与
    /// network=masque 装配面已接线，配置 lint 保放行）。本测试钉：
    /// masque 两项**放行**；xdrive 继续走 validateXDrive 专项（mux/encryption
    /// 不合规仍拒——双向断言）。
    #[test]
    #[allow(clippy::err_expect)] // 存量清零批次：测试断言期 expect（Config 无 Debug，禁 expect_err）
    fn strictness_rejects_masque_xdrive_and_fronting_keys() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mk = |ss: serde_json::Value| Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "vless".into(),
                tag: "ob".into(),
                stream_settings: Some(ss),
                ..Default::default()
            }],
            ..Default::default()
        };
        // masque 两项放行（55yh7 B4）：masqueSettings 存在 / network=masque 均过 lint。
        for ss in [
            json!({"network": "masque", "masqueSettings": {}}),
            json!({"network": "masque"}),
            json!({"network": "tcp", "masqueSettings": {"path": "/x"}}),
        ] {
            post_process(&mut mk(ss)).unwrap_or_else(|e| panic!("masque must pass lint now: {e}"));
        }
        // 「xdrive 仍走 xdrive lint」的负向半边 = xdrive.rs 测试矩阵既有断言
        // （`xdrive_full_config_passes_and_missing_mux_fails` 等 199 例）——本处
        // 不重复构造 vless+mux 组合形态（masque 放行不短路 xdrive lint 路径由
        // 本测试前半 + 该矩阵共同保证）。
        // xdriveSettings 已放开：xdrive 出站需同时过 validateXDrive（mux + encryption）。
        let enc = "mlkem768x25519plus.native.0rtt.GS1D3kYFox-0dmcTK1u-2LaiSB-iM_Kve8N4bT--DhE";
        let mut xdrive = mk(json!({"network": "xdrive", "xdriveSettings": {"service": "local"}}));
        xdrive.outbound_configs[0].settings = Some(json!({
            "address": "s.example.com", "port": 443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "encryption": enc
        }));
        xdrive.outbound_configs[0].mux = Some(crate::config::MuxConfig {
            enabled: true,
            concurrency: 128,
            ..Default::default()
        });
        post_process(&mut xdrive).expect("xdrive outbound with mux+encryption must pass");
        // fronting address/port 挂普通 tcp 网络放行（Go 同款：仅 xdrive 消费，他 transport 忽略）。
        post_process(&mut mk(json!({"network": "tcp", "address": "front.example.com"})))
            .expect("fronting address must pass");
        post_process(&mut mk(json!({"network": "tcp", "port": 8443})))
            .expect("fronting port must pass");
        // 常规配置不受影响。
        post_process(&mut mk(json!({"network": "tcp", "security": "tls"})))
            .expect("plain tcp/tls must pass");
    }

    /// Go transport_internet.go:280-283（5d3b40fc）：XHTTP 配 quicParams congestion
    /// "brutal" 配置期硬错（Go 同文）；bbr / force-brutal / 无 quicParams 放行。
    #[test]
    fn strictness_rejects_xhttp_brutal_quic_params() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let mk = |ss: serde_json::Value| Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "vless".into(),
                tag: "ob".into(),
                stream_settings: Some(ss),
                ..Default::default()
            }],
            ..Default::default()
        };
        for net in ["xhttp", "splithttp", "XHTTP"] {
            let mut cfg =
                mk(json!({"network": net, "finalmask": {"quicParams": {"congestion": "BRUTAL"}}}));
            let err = post_process(&mut cfg)
                .err()
                .unwrap_or_else(|| panic!("{net} + brutal 必须在配置装载期拒"));
            assert!(err.to_string().contains("XHTTP: \"brutal\" is for Hysteria"), "{err}");
        }
        for ss in [
            json!({"network": "xhttp", "finalmask": {"quicParams": {"congestion": "bbr"}}}),
            json!({"network": "xhttp", "finalmask": {"quicParams": {"congestion": "force-brutal"}}}),
            json!({"network": "xhttp"}),
            json!({"network": "tcp", "finalmask": {"quicParams": {"congestion": "brutal"}}}),
        ] {
            let mut cfg = mk(ss.clone());
            post_process(&mut cfg).unwrap_or_else(|e| panic!("必须放行 {ss}: {e}"));
        }
    }

    /// bd yc54c G3/G4 端到端：两类 Go 配置期硬错必须**在配置装载期**（`post_process`
    /// = 生产 funnel）报，不是启动/拨号后才报——h3 的 brutal（Go
    /// `transport_internet.go:277-283`）与 xmux 双上限互斥（Go `XDriveConfig.Build:1031`）。
    #[test]
    fn strictness_rejects_xdrive_h3_brutal_and_xmux_double_limit() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        let enc = "mlkem768x25519plus.native.0rtt.GS1D3kYFox-0dmcTK1u-2LaiSB-iM_Kve8N4bT--DhE";
        let mk_xd = |ss: serde_json::Value| {
            let mut cfg = Config {
                outbound_configs: vec![crate::config::OutboundDetourConfig {
                    protocol: "vless".into(),
                    tag: "ob".into(),
                    stream_settings: Some(ss),
                    ..Default::default()
                }],
                ..Default::default()
            };
            cfg.outbound_configs[0].settings = Some(json!({
                "address": "s.example.com", "port": 443,
                "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                "encryption": enc
            }));
            cfg.outbound_configs[0].mux = Some(crate::config::MuxConfig {
                enabled: true,
                concurrency: 128,
                ..Default::default()
            });
            cfg
        };
        // h3 + brutal ⇒ 配置装载期拒。
        let err = post_process(&mut mk_xd(json!({
            "network": "xdrive", "security": "tls", "tlsSettings": {"alpn": ["h3"]},
            "xdriveSettings": {"service": "local"},
            "finalmask": {"quicParams": {"congestion": "brutal"}},
        })))
        .err()
        .unwrap_or_else(|| panic!("h3 + brutal 必须在配置装载期拒"));
        assert!(err.to_string().contains("XDRIVE: brutal is for Hysteria servers"), "{err}");
        // xmux 双上限 ⇒ 配置装载期拒（旧时点差：拖到建池才失败）。
        let err = post_process(&mut mk_xd(json!({
            "network": "xdrive",
            "xdriveSettings": {"service": "local", "xmux": {
                "maxConnections": {"from": 1, "to": 1},
                "maxConcurrency": {"from": 1, "to": 1},
            }},
        })))
        .err()
        .unwrap_or_else(|| panic!("xmux 双上限必须在配置装载期拒"));
        assert!(err.to_string().contains("maxConnections cannot be specified together"), "{err}");
        // 正例：h3 + bbr + 单侧 xmux 上限放行。
        post_process(&mut mk_xd(json!({
            "network": "xdrive", "security": "tls", "tlsSettings": {"alpn": ["h3"]},
            "xdriveSettings": {"service": "local",
                               "xmux": {"maxConnections": {"from": 2, "to": 2}}},
            "finalmask": {"quicParams": {"congestion": "bbr"}},
        })))
        .unwrap_or_else(|e| panic!("h3 + bbr + 单侧上限必须放行: {e}"));
    }

    #[test]
    fn strictness_allows_pinned_peer_cert_sha256() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // Go transport_security.go:364-378：pinned 迁移路径必须保持可用。
        let mut cfg = Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "vless".into(),
                tag: "ob".into(),
                stream_settings: Some(json!({
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": format!(
                            "{}:{}",
                            "ab".repeat(16),
                            "cd".repeat(16)
                        )
                    }
                })),
                ..Default::default()
            }],
            ..Default::default()
        };
        post_process(&mut cfg).expect("pinnedPeerCertSha256 must stay allowed");
    }

    #[test]
    fn strictness_rejects_removed_http_transports() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // Go transport_internet.go:33-34：h2/h3/http 已移除；大小写不敏感。
        for net in ["http", "h2", "h3", "H2"] {
            let mut cfg = Config {
                outbound_configs: vec![crate::config::OutboundDetourConfig {
                    protocol: "vless".into(),
                    tag: "ob".into(),
                    stream_settings: Some(json!({ "network": net })),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let err = post_process(&mut cfg)
                .err()
                .unwrap_or_else(|| panic!("network {net:?} must be rejected"));
            let msg = err.to_string();
            assert!(msg.contains("removed"), "network {net:?}: got: {msg}");
            assert!(msg.contains("ob"), "network {net:?}: tag missing: {msg}");
        }
    }

    #[test]
    fn strictness_rejects_unknown_transport_protocol() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // Go transport_internet.go:45-46：未知网络名硬错 "Config: unknown transport
        // protocol: <p>"。Rust 此前静默接受 → 拨号期才报 "dialer not registered"。
        for net in ["tcpx", "ws2", "nope"] {
            let mut cfg = Config {
                outbound_configs: vec![crate::config::OutboundDetourConfig {
                    protocol: "vless".into(),
                    tag: "ob".into(),
                    stream_settings: Some(json!({ "network": net })),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let err = post_process(&mut cfg)
                .err()
                .unwrap_or_else(|| panic!("network {net:?} must be rejected"));
            let msg = err.to_string();
            assert!(msg.contains("unknown transport protocol"), "network {net:?}: got: {msg}");
            assert!(msg.contains(net), "network {net:?} name missing: {msg}");
        }
    }

    #[test]
    fn strictness_allows_known_transport_protocols() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // Go transport_internet.go:19-44 的全部已知名（+ Rust 自有别名）必须放行。
        for net in [
            "tcp",
            "raw",
            "ws",
            "websocket",
            "grpc",
            "httpupgrade",
            "splithttp",
            "xhttp",
            "kcp",
            "mkcp",
            "hysteria",
            "hysteria2",
            "quic",
            "domainsocket",
            "reality",
        ] {
            let mut cfg = Config {
                outbound_configs: vec![crate::config::OutboundDetourConfig {
                    protocol: "vless".into(),
                    tag: "ob".into(),
                    stream_settings: Some(json!({ "network": net })),
                    ..Default::default()
                }],
                ..Default::default()
            };
            post_process(&mut cfg)
                .unwrap_or_else(|e| panic!("network {net:?} must be allowed: {e}"));
        }
        // 缺省（network/method 均无）→ Go 默认 "tcp"（transport_internet.go:74），不报错。
        let mut cfg = Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "vless".into(),
                tag: "ob".into(),
                stream_settings: Some(json!({ "security": "tls" })),
                ..Default::default()
            }],
            ..Default::default()
        };
        post_process(&mut cfg).expect("absent network must default to tcp");
    }

    #[test]
    fn strictness_allows_deprecated_transports_with_warning() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // Go transport_internet.go:25-31：grpc/ws/httpupgrade 弃用但未移除 → 仅告警。
        for net in ["grpc", "ws", "websocket", "httpupgrade"] {
            let mut cfg = Config {
                inbound_configs: vec![crate::config::InboundDetourConfig {
                    protocol: "vless".into(),
                    tag: "in".into(),
                    stream_settings: Some(json!({ "network": net })),
                    ..Default::default()
                }],
                ..Default::default()
            };
            post_process(&mut cfg)
                .unwrap_or_else(|e| panic!("deprecated transport {net:?} must only warn: {e}"));
        }
    }

    #[test]
    fn strictness_rejects_hysteria_client_version_not_2() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // Go conf/hysteria.go:19-22（客户端）。
        let mut cfg = Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "hysteria".into(),
                tag: "hy".into(),
                settings: Some(json!({"version": 1, "address": "127.0.0.1", "port": 443})),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err =
            post_process(&mut cfg).expect_err("hysteria client version != 2 must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("version"), "got: {msg}");
        assert!(msg.contains("version != 2"), "got: {msg}");
    }

    #[test]
    fn strictness_allows_hysteria_version_2_and_rust_dialect() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // Go 平铺形态 version=2 → Ok。
        let mut cfg = Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "hysteria".into(),
                tag: "hy".into(),
                settings: Some(json!({"version": 2, "address": "127.0.0.1", "port": 443})),
                ..Default::default()
            }],
            ..Default::default()
        };
        post_process(&mut cfg).expect("hysteria version=2 must pass");
        // Rust 方言 servers 形态（无 version）：Go 的"缺省=0!=2"语义不适用于
        // Go 不存在的扩展形态。
        let mut cfg = Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "hysteria".into(),
                tag: "hy".into(),
                settings: Some(
                    json!({"servers": [{"address": "127.0.0.1", "port": 443, "auth": "t"}]}),
                ),
                ..Default::default()
            }],
            ..Default::default()
        };
        post_process(&mut cfg).expect("Rust servers-form (no version) must pass");
    }

    #[test]
    fn strictness_rejects_hysteria_server_version_not_2() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // Go conf/hysteria.go:45-48（服务端）。
        let mut cfg = Config {
            inbound_configs: vec![crate::config::InboundDetourConfig {
                protocol: "hysteria".into(),
                tag: "hy-in".into(),
                settings: Some(json!({"version": 3, "users": [{"auth": "t"}]})),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err =
            post_process(&mut cfg).expect_err("hysteria server version != 2 must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("version"), "got: {msg}");
    }

    #[test]
    fn strictness_rejects_hysteria_transport_version_not_2() {
        let _g = TEST_LOCK.lock();
        clear_stages();
        register_builtin_stages();
        // Go transport_method.go:759-762（streamSettings.hysteriaSettings）。
        let mut cfg = Config {
            inbound_configs: vec![crate::config::InboundDetourConfig {
                protocol: "hysteria".into(),
                tag: "hy-in".into(),
                stream_settings: Some(json!({
                    "network": "hysteria", "security": "tls",
                    "hysteriaSettings": {"version": 0, "auth": "t"}
                })),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err =
            post_process(&mut cfg).expect_err("hysteriaSettings version != 2 must be rejected");
        assert!(err.to_string().contains("version"), "got: {err}");
        // version=2 正例。
        cfg.inbound_configs[0].stream_settings = Some(json!({
            "network": "hysteria", "security": "tls",
            "hysteriaSettings": {"version": 2, "auth": "t"}
        }));
        post_process(&mut cfg).expect("hysteriaSettings version=2 must pass");
    }

    #[test]
    fn build_fires_lint_even_with_empty_registry() {
        let _g = TEST_LOCK.lock();
        // 清空注册表后直接 build：证明 build() 自举内置阶段（生产 funnel），
        // 不依赖调用方先 register_builtin_stages。
        clear_stages();
        let cfg = Config {
            outbound_configs: vec![crate::config::OutboundDetourConfig {
                protocol: "vless".into(),
                tag: "ob".into(),
                stream_settings: Some(json!({
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"allowInsecure": true}
                })),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = cfg.build().expect_err("build must reject allowInsecure");
        let msg = err.to_string();
        assert!(msg.contains("allowInsecure"), "got: {msg}");
        assert!(msg.contains("removed"), "got: {msg}");
    }
}
