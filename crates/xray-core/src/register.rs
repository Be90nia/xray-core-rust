//! Feature 注册中心 —— 将 kind 字符串映射到 FeatureFactory。
//!
//! Go 用 `init()` 自注册（每个协议/应用在 init 中调用 `common.RegisterConfig`）。
//! Rust 没有 init，需要程序入口显式调用 [`register_all_features`]。
//!
//! 当前状态：App kind（log/routing/dns/policy/api/metrics/stats/fakeDns/
//! observatory/burstObservatory/version/geodata/reverse）全部是**真实 factory**；
//! 仅 proxy inbound/outbound kind 仍是 stub factory（返回
//! `FeatureError::StartFailed`）——proxy 的真实构建走 `arm_builders` 构造表，
//! 不经本 registry。`Instance` 对 stub 的 `StartFailed` 已拒启（bd 16uis：
//! 静默跳过会让节点无感消失）。

use std::{path::PathBuf, sync::Arc};

use xray_features::{Feature, FeatureError, FeatureFactory, registry};

/// 注册所有已知 kind 的 FeatureFactory。
///
/// App kind = 真实 factory；proxy in/outbound kind = stub（返回 `StartFailed`，
/// 真实构建走 `arm_builders`，不经 registry——见模块头）。
///
/// 必须在 `Instance::new_from_built` 之前调用，否则所有 kind 查找返回 `NotFound`。
///
/// # 注册的 kind 列表
///
/// App: log, routing, dns, policy, api, metrics, stats, fakeDns,
///      observatory, burstObservatory, version, geodata
///
/// Proxy inbound: socks, http, shadowsocks, vmess, vless, trojan,
///                dokodemo, blackhole, dns, hysteria2, tuic, wireguard, anytls, tun*, loopback
///
/// Proxy outbound: freedom, blackhole, dns, socks, http, shadowsocks,
///                 vmess, vless, trojan, hysteria2, tuic, wireguard, loopback, tun*
///
/// *tun 全平台注册（bd b8i，对齐 Go 无条件 init 注册）；支持平台
/// （Linux/Android/FreeBSD）真实构建在 inbound/outbound 构建层，
/// 不支持平台 factory/构建层明确拒绝。
///
/// 幂等：进程内只真正注册一次（对齐 Go `init()`），重复调用为 no-op。
pub fn register_all_features() {
    // `register_feature` 严格拒绝重复注册（Go `RegisterConfig` 语义），而本函数
    // 会被进程内多次启动/装配（`start_full` / `start_from_built` / 测试）重复调用
    // ——用 Once 把「内建 kind 注册」钉成一次，重复调用不得把内建 kind 报成冲突。
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(register_all_features_inner);
}

fn register_all_features_inner() {
    // 注册失败聚合口（bd u0pe2 ③）：失败按 kind 收集，末尾一条汇总 warn；正常
    // 路径零日志。失败只剩两种来源：外部先占了同名 kind（`AlreadyRegistered`，
    // 带冲突名）或注册表满（`RegistryFull`）——静默覆盖已被 registry 拒绝。
    let mut failed: Vec<&'static str> = Vec::new();
    fn reg(failed: &mut Vec<&'static str>, kind: &'static str, factory: FeatureFactory) {
        if registry::register_feature(kind, factory).is_err() {
            failed.push(kind);
        }
    }

    // --- App kinds ---
    // Real factories (construct actual Feature implementations)
    reg(&mut failed, "log", log_factory());
    reg(&mut failed, "dns", dns_factory());
    reg(&mut failed, "routing", default_feature_factory("routing"));
    reg(&mut failed, "policy", policy_factory());
    reg(&mut failed, "observatory", observatory_factory());
    reg(&mut failed, "metrics", metrics_factory());
    reg(&mut failed, "stats", default_feature_factory("stats"));
    reg(&mut failed, "api", commander_factory());
    reg(&mut failed, "fakeDns", fake_dns_factory());

    reg(&mut failed, "burstObservatory", burst_observatory_factory());
    reg(&mut failed, "version", version_factory());
    reg(&mut failed, "geodata", geodata_factory());
    // Reverse：proto Config 程序化构造（Go v26 已移除 JSON 配置路径，见 reverse_factory）
    reg(&mut failed, "reverse", reverse_factory());

    // --- Proxy inbound kinds ---
    for &kind in PROXY_INBOUND_KINDS {
        reg(&mut failed, kind, stub_factory(kind));
    }

    // --- Proxy outbound kinds ---
    for &kind in PROXY_OUTBOUND_KINDS {
        // 入站/出站共用的 kind（socks/http/vmess/...）两边是同一 stub 工厂，入站
        // 循环已注册——跨表复用不算重复注册。表内自身重复仍会撞 `register_feature`
        // 的重复拒绝并进 failed（fail-visible）。
        if PROXY_INBOUND_KINDS.contains(&kind) {
            continue;
        }
        reg(&mut failed, kind, stub_factory(kind));
    }

    // TUN（入站/出站同 kind "tun"）——全平台注册，平台差异在
    // （支持/不支持由 factory 构造层裁决，见 tun_factory 与注释）
    for &kind in TUN_KINDS {
        reg(&mut failed, kind, tun_factory(kind));
    }

    if !failed.is_empty() {
        tracing::warn!(
            "feature registration: {} kind(s) FAILED (already registered or registry full): {}",
            failed.len(),
            failed.join(", ")
        );
    }
}

/// 注册所有传输层 dialer + listener。
///
/// 必须在 `register_outbounds` / `spawn_inbounds` 之前调用，
/// 否则传输注册表为空——除裸 TCP 外所有 dial/listen 返回 NotFound。
///
/// **注册错误聚合 warn**（bd ccar4）：正常路径唯一失败是
/// `io::ErrorKind::AlreadyExists`（同名重复注册保护，见 `xray-transport/src/
/// dialer.rs` / `listener_registry.rs`）——重复调用幂等，静默略过。其它失败
/// （表满、内部构造失败、feature 缺失）逐个收集、末尾一条汇总 warn：旧实现的
/// 全量 `let _ =` 会把该契约假设之外的失败吞掉，让传输在拨号期才报 NotFound。
pub fn register_all_transports() {
    // 聚合口：同 `register_all_features` 形态（正常路径零日志）。
    let mut failed: Vec<String> = Vec::new();
    fn reg(failed: &mut Vec<String>, name: &str, r: std::io::Result<()>) {
        match r {
            Ok(()) => {},
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {},
            Err(e) => failed.push(format!("{name}: {e}")),
        }
    }

    // TCP（系统传输）
    reg(&mut failed, "tcp", xray_transport::tcp::register_tcp_transport());

    // TCP dialer（出站 + security 包装：tls/reality）——独立 crate，
    // 因 xray-transport 核心不能依赖 xray-tls（循环依赖）。
    reg(&mut failed, "tcp dialer", xray_transport_tcp::register::register_dialer());

    // WebSocket
    reg(&mut failed, "ws dialer", xray_transport_websocket::register::register_dialer());
    reg(&mut failed, "ws listener", xray_transport_websocket::register::register_listener());

    // HTTPUpgrade
    reg(&mut failed, "httpupgrade dialer", xray_transport_httpupgrade::register::register_dialer());
    reg(
        &mut failed,
        "httpupgrade listener",
        xray_transport_httpupgrade::register::register_listener(),
    );

    // gRPC
    reg(&mut failed, "grpc dialer", xray_transport_grpc::register::register_dialer());
    reg(&mut failed, "grpc listener", xray_transport_grpc::register::register_listener());

    // SplitHTTP / XHTTP
    reg(&mut failed, "splithttp dialer", xray_transport_splithttp::register::register_dialer());
    reg(&mut failed, "splithttp listener", xray_transport_splithttp::register::register_listener());

    // xdrive（对象存储承载传输；bd hjtlk B1）
    reg(&mut failed, "xdrive dialer", xray_transport_xdrive::register::register_dialer());
    reg(&mut failed, "xdrive listener", xray_transport_xdrive::register::register_listener());

    // MASQUE（RFC 9484 CONNECT-IP；bd 55yh7 B4）：dialer = 隧道拨号 + 裸流适配
    //（通用 transport 管线面；proxy 层直调 crate 取强类型会话）。listener =
    // hub 装配 + 缺省 gate 恒拒（无 users 面 fail-closed；生产装配入口 =
    // arm_builders inbound:masque 提供 users gate）。
    reg(&mut failed, "masque dialer", xray_transport_masque::register::register_dialer());
    reg(&mut failed, "masque listener", xray_transport_masque::register::register_listener());

    // mKCP
    //
    // finalmask 语义注（o54c）：mKCP 不走异步 `UdpmaskManager`（PacketConn 包装），
    // 而用同步逐包 codec 链 `xray_transport::finalmask::CodecChain`
    // （`parse_finalmask_udp_chain`）——KCP 栈基于 `std::net::UdpSocket` 同步读，
    // 在 socket 读写 seam 逐包 encode/decode，语义等价 Go
    // `UdpmaskManager.WrapPacketConnClient/Server`（mkcp 算子对称、无握手，
    // 双端共用同一编解码）。接线见 `xray-transport-kcp/src/register.rs`
    // （`MaskedUdpHub` / `MaskedPacketInput`）。
    reg(&mut failed, "kcp dialer", xray_transport_kcp::register::register_dialer());
    reg(&mut failed, "kcp listener", xray_transport_kcp::register::register_listener());

    // Hysteria transport
    reg(&mut failed, "hysteria dialer", xray_transport_hysteria::register::register_dialer());
    reg(&mut failed, "hysteria listener", xray_transport_hysteria::register::register_listener());

    // QUIC
    reg(&mut failed, "quic dialer", xray_transport_quic::register::register_dialer());
    reg(&mut failed, "quic listener", xray_transport_quic::register::register_listener());

    // REALITY
    reg(&mut failed, "reality dialer", xray_reality::register::register_dialer());

    // transport 级 Unix socket 监听（Go system_listener.go UnixAddr 分支）。
    // 与 TCP listener 平行的一张注册表（`register_transport_unix_listener`）：
    // 不注册则 unix 路径 listen 查表即 NotFound——e2e 测试若自注册会掩盖此缺口，
    // 故此处必须显式注册（审计 finding F2 / bd yubhp）。
    #[cfg(unix)]
    {
        reg(&mut failed, "tcp unix", xray_transport::tcp::register_tcp_unix_transport());
        reg(
            &mut failed,
            "ws unix listener",
            xray_transport_websocket::register::register_unix_listener(),
        );
        reg(
            &mut failed,
            "httpupgrade unix listener",
            xray_transport_httpupgrade::register::register_unix_listener(),
        );
        reg(
            &mut failed,
            "splithttp unix listener",
            xray_transport_splithttp::register::register_unix_listener(),
        );
        reg(
            &mut failed,
            "grpc unix listener",
            xray_transport_grpc::register::register_unix_listener(),
        );
    }

    if !failed.is_empty() {
        tracing::warn!(
            "transport registration: {} entry(ies) FAILED: {}",
            failed.len(),
            failed.join(", ")
        );
    }
    tracing::info!("all transport dialers + listeners registered");
}

#[allow(dead_code)] // kind 清单锚点：与 xray-conf built.rs push_app! 宏对齐（文档性）
/// App kind 列表（与 `xray-conf/src/built.rs` push_app! 宏的 kind 一致）。
const APP_KINDS: &[&str] = &[
    "log",
    "routing",
    "dns",
    "policy",
    "api",
    "metrics",
    "stats",
    "fakeDns",
    "observatory",
    "burstObservatory",
    "version",
    "geodata",
];

/// 代理入站 kind 列表（与 `xray-conf` 解析的 protocol 值一致）。
/// TUN 单独注册（见 [`TUN_KINDS`]，全平台注册 + 平台感知 factory）。
const PROXY_INBOUND_KINDS: &[&str] = &[
    "socks",
    "http",
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "dokodemo",
    "blackhole",
    "hysteria2",
    "tuic",
    "wireguard",
    "anytls",
    "loopback",
];

/// TUN 入站/出站 kind——**全平台注册**（bd b8i）。
///
/// 对齐 Go `proxy/tun/handler.go:186-194` init() 无条件 `RegisterConfig`：
/// 注册不挑平台，平台差异在设备创建层拒绝（Go 设备层支持五平台——
/// tun_windows.go/tun_darwin.go 均存在；tun_default.go:18-20 对五平台外
/// 在 NewTun 报 "Tun is not supported on your platform"）。
///
/// Rust 设备适配目前仅 Linux/Android/FreeBSD（Windows/macOS 留后，
/// bd b8i non-goal），不支持平台由 [`tun_factory`] 返回明确错误 +
/// 构建层拒绝（`spawn_one_inbound` 硬错 / `try_build_handler`
/// Unsupported→warn 跳过），而非不注册。
const TUN_KINDS: &[&str] = &["tun"];

/// 代理出站 kind 列表（与 `xray-conf` 解析的 protocol 值一致）。
/// TUN 单独注册（见 [`TUN_KINDS`]，全平台注册 + 平台感知 factory）。
const PROXY_OUTBOUND_KINDS: &[&str] = &[
    "freedom",
    "blackhole",
    "socks",
    "http",
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "hysteria2",
    "tuic",
    "wireguard",
    "loopback",
];

/// TUN 平台感知 factory（bd b8i）。
///
/// - Linux/Android/FreeBSD：stub factory（"not yet implemented"）——真实 inbound/outbound 构建不经
///   registry（`spawn_one_inbound` / `try_build_handler` 直连 `xray-proxy-tun`）。
/// - 其他平台（Windows/macOS 等）：明确 platform 错误。registry 消费方（instance.rs） 对
///   StartFailed 现已**拒启**（bd 16uis）；tun 只出现在 in/outbound 表、不进
///   `built.apps`，该路径实际不可达。
fn tun_factory(kind: &'static str) -> FeatureFactory {
    if cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "windows"
    )) {
        stub_factory(kind)
    } else {
        Arc::new(move |_data: &[u8]| {
            Err(FeatureError::StartFailed {
                name: kind,
                message: format!(
                    "tun: not supported on {} (Rust port supports Linux/Android/FreeBSD/Windows; \
                     macOS device adaptation pending)",
                    std::env::consts::OS
                ),
            })
        })
    }
}

/// 创建 stub factory：返回 `StartFailed` 错误提示 "not yet implemented"。
fn stub_factory(kind: &'static str) -> FeatureFactory {
    Arc::new(move |_data: &[u8]| {
        Err(FeatureError::StartFailed {
            name: kind,
            message: format!("{kind}: not yet implemented (stub factory registered)"),
        })
    })
}

/// Log app 真实 factory：解析 log JSON（`xray-conf` 的 `LogConfig` 字节）→
/// [`xray_app_log::LogConfig`] → [`LogFeature`]。
///
/// 对应 Go `infra/conf.LogConfig.Build()`（log.go:26-64）语义：
/// - `access`/`error`：`"none"` → LogType::None；非空 → File + path；缺省 → Console （注意：Go 在
///   log 块存在时 access 默认 Console，与无 log 块的
///   `DefaultLogConfig`（access=None）不同，此处保持一致）
/// - `loglevel`：debug/info/error 映射级别，`none` 双双关闭，缺省 Warning
/// - `dnsLog`/`maskAddress` 直传；`format`（Rust 扩展）`"json"` → Json
fn log_factory() -> FeatureFactory {
    Arc::new(|data: &[u8]| {
        let json_cfg: xray_conf::app_config::LogConfig =
            serde_json::from_slice(data).map_err(|e| FeatureError::ConfigInvalid {
                name: "log",
                message: format!("invalid log config: {e}"),
            })?;
        let config = build_log_config(&json_cfg);
        let feature = xray_app_log::LogFeature::new(config)?;
        Ok(Arc::new(feature) as Arc<dyn Feature>)
    })
}

/// JSON `LogConfig` → [`xray_app_log::LogConfig`]（Go `infra/conf/log.go Build`）。
fn build_log_config(v: &xray_conf::app_config::LogConfig) -> xray_app_log::LogConfig {
    use xray_app_log::{LogConfig, LogFormat, LogType, SeverityLevel};

    let mut config = LogConfig {
        error_log_type: LogType::Console,
        access_log_type: LogType::Console,
        enable_dns_log: v.dns_log.unwrap_or(false),
        ..LogConfig::default()
    };

    match v.access.as_deref() {
        Some("none") => config.access_log_type = LogType::None,
        Some(p) if !p.is_empty() => {
            config.access_log_path = p.to_string();
            config.access_log_type = LogType::File;
        },
        _ => {},
    }
    match v.error.as_deref() {
        Some("none") => config.error_log_type = LogType::None,
        Some(p) if !p.is_empty() => {
            config.error_log_path = p.to_string();
            config.error_log_type = LogType::File;
        },
        _ => {},
    }

    match v.loglevel.as_deref().map(str::to_lowercase).as_deref() {
        Some("debug") => config.error_log_level = SeverityLevel::Debug,
        Some("info") => config.error_log_level = SeverityLevel::Info,
        Some("error") => config.error_log_level = SeverityLevel::Error,
        Some("none") => {
            config.error_log_type = LogType::None;
            config.access_log_type = LogType::None;
        },
        _ => config.error_log_level = SeverityLevel::Warning,
    }

    config.mask_address = v.mask_address.clone().unwrap_or_default();
    config.format = v.format.as_deref().map(LogFormat::parse).unwrap_or(LogFormat::Console);
    config
}

/// DNS app 真实 factory：解析顶层 dns JSON → [`DnsServiceConfig`] → [`DnsService`]。
///
/// 对应 Go `app/dns` 的 `init()` 注册 + `New(ctx, config)`。`xray-conf` 把顶层 dns
/// 配置作为 JSON 字节传入；本 factory 反序列化为 [`xray_app_dns::DnsAppConfig`]
/// 再 [`DnsAppConfig::build`] 构造（含真实 nameserver clients + 静态 hosts）。
///
/// 之前此处返回 no-op `DefaultDnsFeature`，丢弃整个配置（bd issue 9gu3）。
fn dns_factory() -> FeatureFactory {
    Arc::new(|data: &[u8]| {
        let cfg: xray_app_dns::DnsAppConfig = serde_json::from_slice(data).map_err(|e| {
            FeatureError::ConfigInvalid { name: "dns", message: format!("invalid dns config: {e}") }
        })?;
        let svc = cfg
            .build()
            .map_err(|e| FeatureError::ConfigInvalid { name: "dns", message: e.to_string() })?;
        let dns = xray_app_dns::DnsService::new(svc);
        Ok(Arc::new(dns) as Arc<dyn Feature>)
    })
}

/// Policy app 真实 factory：解析 JSON → proto Config → [`xray_app_policy::PolicyFeature`]。
///
/// 对应 Go `app/policy` 的 `init()` + `New(ctx, config)`。JSON 来自
/// `xray-conf` 的 `PolicyConfig`（levels + system），转换为 proto
/// `xray.app.policy.Config` 后构造 [`PolicyFeature`](xray_app_policy::PolicyFeature)。
fn policy_factory() -> FeatureFactory {
    Arc::new(|data: &[u8]| {
        // Go infra/conf/policy.go:73 `map[uint32]` 解码期硬错：JSON 损坏 /
        // 非数字 level 键一律拒启，不再 unwrap_or_default / continue 静默丢级。
        // 空配置（policy 节缺省）走缺省。
        let json_cfg: xray_conf::app_config::PolicyConfig =
            if data.iter().all(|b| b.is_ascii_whitespace()) {
                Default::default()
            } else {
                serde_json::from_slice(data).map_err(|e| FeatureError::ConfigInvalid {
                    name: "policy",
                    message: format!("invalid policy config: {e}"),
                })?
            };

        let mut proto = xray_proto::xray::app::policy::Config::default();
        for (lv_str, pl) in &json_cfg.levels {
            let lv = lv_str.parse::<u32>().map_err(|_| FeatureError::ConfigInvalid {
                name: "policy",
                message: format!("invalid policy level key: {lv_str:?} (need unsigned integer)"),
            })?;
            let level_policy = policy_level_to_proto(pl);
            if let Some(buf) = level_policy.buffer.as_ref() {
                // 启动可见性：打印该 level 生效的 per-connection 缓冲（字节；-1=无限）。
                // 未配置 buffer_size 的 level 走 xray-features env 缺省语义
                // （`default_buffer_connection_from_env`，对齐 Go -17 哨兵/分架构默认）。
                tracing::info!(
                    level = lv,
                    connection = buf.connection,
                    "policy: per-connection buffer size"
                );
            }
            proto.level.insert(lv, level_policy);
        }
        if let Some(sys) = json_cfg.system.as_ref() {
            proto.system = Some(policy_system_to_proto(sys));
        }

        let feature = xray_app_policy::PolicyFeature::new(proto)?;
        Ok(Arc::new(feature) as Arc<dyn Feature>)
    })
}

/// Observatory app 真实 factory：解析 JSON → [`xray_app_observatory::ObservatoryConfig`]
/// → [`ObservatoryFeature`](xray_app_observatory::ObservatoryFeature)。
///
/// 对应 Go `app/observatory` 的 `init()` + `New(ctx, config)`。
/// 探测循环：装配阶段 `set_io(selector, executor)` 后由 `Feature::start` 启动
/// （factory 时无 outbound.Manager/dispatcher 可取，对应 Go RequireFeatures）。
fn observatory_factory() -> FeatureFactory {
    Arc::new(|data: &[u8]| {
        // Go GetInstance 解码硬错（core/xray.go:198-200）→ 致命，不吞。
        let json_cfg: xray_conf::app_config::ObservatoryConfig = serde_json::from_slice(data)
            .map_err(|e| FeatureError::ConfigInvalid {
                name: "observatory",
                message: format!("invalid observatory config: {e}"),
            })?;

        let config = xray_app_observatory::ObservatoryConfig {
            // z9ma：Go `subjectSelector` 数组优先，单值方言 `subjectOutbound`
            // 兜底（数组键缺失时取其单值）。
            subject_selector: json_cfg
                .subject_selector
                .clone()
                .or_else(|| json_cfg.subject_outbound.clone().map(|s| vec![s]))
                .unwrap_or_default(),
            probe_url: json_cfg.probe_url.unwrap_or_default(),
            probe_interval: match json_cfg.probe_interval.as_deref() {
                // GH #512：Go `duration.Duration`（cfgcommon/duration.go）只收
                // 字符串并走 `time.ParseDuration`，解析失败 = JSON 解码硬错
                // → 配置拒启；此前 `unwrap_or(0)` 把非法输入静默换成 10s 默认。
                // 单位 = 纳秒（Go proto `Config.probe_interval` 即 ns；
                // `int64(o.ProbeInterval)` 原样透传）。0（含 `"0"`）→ 10s
                // 默认的语义保留在调度边界（observer.rs）。
                Some(s) => xray_common::go_duration::parse_duration_ns(s).ok_or_else(|| {
                    FeatureError::ConfigInvalid {
                        name: "observatory",
                        message: format!(
                            "invalid probeInterval {s:?}: expect a Go duration string like \"30s\""
                        ),
                    }
                })?,
                None => 0,
            },
            enable_concurrency: json_cfg.enable_concurrency.unwrap_or(false),
        };
        // GH #463：负 probeInterval（如 "-1s" → 负 ns）在配置阶段拒收——
        // 此前会经调度边界 `as u64` cast 成巨型 sleep，健康检查被无限期停摆。
        config.validated_probe_interval_nanos().map_err(|e| FeatureError::ConfigInvalid {
            name: "observatory",
            message: e.to_string(),
        })?;

        let feature = xray_app_observatory::ObservatoryFeature::new(config);
        Ok(Arc::new(feature) as Arc<dyn Feature>)
    })
}

/// Burst Observatory app 真实 factory：解析 `BurstObservatoryConfig` JSON →
/// [`BurstObservatoryFeature`](xray_app_observatory::BurstObservatoryFeature)。
///
/// 对应 Go `app/observatory/burst` 的 `init()` + `New(ctx, config)`。
/// 探测循环：装配阶段 `set_io(executor)` 后由 `Feature::start` 启动
/// scheduler（factory 时无 outbound.Manager/dispatcher 可取，
/// 对应 Go RequireFeatures）。
fn burst_observatory_factory() -> FeatureFactory {
    Arc::new(|data: &[u8]| {
        // Go GetInstance 解码硬错（core/xray.go:198-200）→ 致命，不吞。
        let json_cfg: xray_conf::app_config::BurstObservatoryConfig = serde_json::from_slice(data)
            .map_err(|e| FeatureError::ConfigInvalid {
                name: "burstObservatory",
                message: format!("invalid burstObservatory config: {e}"),
            })?;

        // z9ma：Go `subjectSelector` 数组优先，单值方言兜底（Go
        // BurstObservatoryConfig 只有 SubjectSelector + pingConfig）。
        let subject_selector = json_cfg
            .subject_selector
            .clone()
            .or_else(|| json_cfg.subject_outbound.clone().map(|s| vec![s]))
            .unwrap_or_default();
        let ping_config = json_cfg.ping_config.as_ref();

        let feature =
            xray_app_observatory::BurstObservatoryFeature::new(subject_selector, ping_config)
                .map_err(|e| FeatureError::ConfigInvalid {
                    name: "burstObservatory",
                    message: e.to_string(),
                })?;
        Ok(Arc::new(feature) as Arc<dyn Feature>)
    })
}

/// Go `infra/conf/metrics.go:19-21`：`tag` 为空时补 `"Metrics"`。
///
/// 调用点已先用 [`xray_app_metrics::MetricsConfig::validate`] 拒掉「tag 与 listen
/// 双空」，故 tag 空必伴 listen 非空。缺了这条缺省，路由规则 `outboundTag:"Metrics"`
/// 的抓取面在配置层就不存在（`listen` 直抓不受影响）——按 Go 语义写的路由静默
/// 不生效（bd ix8xd D-2）。
fn default_metrics_tag(tag: &str) -> String {
    if tag.is_empty() { "Metrics".to_string() } else { tag.to_string() }
}

/// Metrics app 真实 factory：解析 JSON → proto Config →
/// [`xray_app_metrics::MetricsConfig`] → [`MetricsFeature`](xray_app_metrics::MetricsFeature)。
///
/// 对应 Go `app/metrics` 的 `init()` + `New(ctx, config)` + `Handler.Start()`。
/// `Feature::start` 调用时启动 [`xray_app_metrics::TokioHttpServer`] 绑 `MetricsConfig::listen`
/// 端口并 `tokio::spawn` accept loop，`GET /metrics` 返回 Prometheus exposition format。
fn metrics_factory() -> FeatureFactory {
    Arc::new(|data: &[u8]| {
        // Go GetInstance 解码硬错（core/xray.go:198-200）→ 致命，不吞。
        let json_cfg: xray_conf::app_config::MetricsConfig =
            serde_json::from_slice(data).map_err(|e| FeatureError::ConfigInvalid {
                name: "metrics",
                message: format!("invalid metrics config: {e}"),
            })?;

        // bd 2bmns G-6：`tags` 是 Rust 扩展（Go `metrics.Config` 只有 tag/listen），
        // 但曝光层（`MetricsConfig` → `format_prometheus`）没有 per-tag 过滤面，
        // 配了也无处生效。此前解析后直接丢弃——改为显式拒启（不静默吞）。
        if json_cfg.tags.as_ref().is_some_and(|t| !t.is_empty()) {
            return Err(FeatureError::ConfigInvalid {
                name: "metrics",
                message: "metrics.tags is not supported in this build (the Prometheus \
                          exposition has no per-tag filtering); remove the key and use \
                          \"tag\"/\"listen\""
                    .into(),
            });
        }

        // hfwq：Go metrics.go:8-11 tag 字段接线（listen 兼容形态；inbound
        // handler 供路由暴露属架构接线，与 4qjw 同类设计先行票，此处只保字段不丢）。
        let proto = xray_proto::xray::app::metrics::Config {
            tag: json_cfg.tag.clone().unwrap_or_default(),
            listen: json_cfg.listen.clone().unwrap_or_default(),
        };

        let mut config = xray_app_metrics::MetricsConfig::from_proto(&proto);
        // c1mg：tag 与 listen 至少一项非空——两者皆空 metrics 永远不可达，配置错误。
        // Go metrics.go:15 Build 硬错（bd onx4：ConfigInvalid 致命）。
        if let Err(e) = config.validate() {
            return Err(xray_features::FeatureError::ConfigInvalid {
                name: "metrics",
                #[allow(clippy::useless_format)] // 存量清零批次
                message: format!("{e}"),
            });
        }
        // bd ix8xd D-2（Go metrics.go:19-21）：缺省 tag = "Metrics"，供路由
        // `outboundTag:"Metrics"` 抓取。顺序必须在 validate 之后（双空先前已拒）。
        config.tag = default_metrics_tag(&config.tag);
        let feature = xray_app_metrics::MetricsFeature::new(config);
        Ok(Arc::new(feature) as Arc<dyn Feature>)
    })
}

/// JSON `PolicyLevel` → proto `Policy`。
fn policy_level_to_proto(
    pl: &xray_conf::app_config::PolicyLevel,
) -> xray_proto::xray::app::policy::Policy {
    use xray_proto::xray::app::policy::{Policy, Second, policy};

    let mut p = Policy {
        timeout: Some(policy::Timeout {
            handshake: pl.handshake.map(|v| Second { value: v }),
            connection_idle: pl.conn_idle.map(|v| Second { value: v }),
            uplink_only: pl.uplink.map(|v| Second { value: v }),
            downlink_only: pl.downlink.map(|v| Second { value: v }),
        }),
        ..Default::default()
    };

    if pl.stats_user_uplink.is_some()
        || pl.stats_user_downlink.is_some()
        || pl.stats_user_online.is_some()
    {
        p.stats = Some(policy::Stats {
            user_uplink: pl.stats_user_uplink.unwrap_or(false),
            user_downlink: pl.stats_user_downlink.unwrap_or(false),
            user_online: pl.stats_user_online.unwrap_or(false),
        });
    }

    if let Some(bs) = pl.buffer_size {
        // 对齐 Go infra/conf/policy.go:42-50：JSON 值以 KB 计，>=0 时 ×1024 转字节；
        // <0 为显式无限制，固定 -1 哨兵（pipe 侧 limit<0 即无限）。乘法溢出 wrap
        // 与 Go int32 溢出行为一致。
        let connection = if bs >= 0 { bs.wrapping_mul(1024) } else { -1 };
        p.buffer = Some(policy::Buffer { connection });
    }
    p
}

/// JSON `PolicySystem` → proto `SystemPolicy`。
fn policy_system_to_proto(
    sys: &xray_conf::app_config::PolicySystem,
) -> xray_proto::xray::app::policy::SystemPolicy {
    use xray_proto::xray::app::policy::{SystemPolicy, system_policy};
    SystemPolicy {
        stats: Some(system_policy::Stats {
            inbound_uplink: sys.stats_inbound_uplink.unwrap_or(false),
            inbound_downlink: sys.stats_inbound_downlink.unwrap_or(false),
            outbound_uplink: sys.stats_outbound_uplink.unwrap_or(false),
            outbound_downlink: sys.stats_outbound_downlink.unwrap_or(false),
        }),
    }
}
/// 为 routing/stats 创建 Default*Feature 工厂。
///
/// routing 是 xray-features 占位实现（路由由 dispatcher 直接匹配）；
/// stats 是真实 [`AppStatsFeature`]（包 `xray_app_stats::Manager`，计数器可注册/查询）。
/// policy 走 [`policy_factory`]，dns 走 [`dns_factory`]。
fn default_feature_factory(kind: &'static str) -> FeatureFactory {
    Arc::new(move |_data: &[u8]| match kind {
        "routing" => Ok(Arc::new(xray_features::routing::DefaultRouterFeature) as Arc<dyn Feature>),
        "stats" => Ok(Arc::new(AppStatsFeature::new()) as Arc<dyn Feature>),
        _ => Err(FeatureError::StartFailed {
            name: kind,
            message: format!("{kind}: no Default*Feature available"),
        }),
    })
}

/// 真实 stats Feature：包装 `xray_app_stats::Manager`（对应 Go `app/stats.Instance`）。
///
/// counter/online_map/channel 可真实注册与计数，
/// api/其它 feature 经 [`xray_features::stats::Manager`] trait 消费。
///
/// 生命周期：`start`/`close` 委托底层 Manager；close 幂等，close 后再次 start
/// 复用同一 Manager（channels/online_maps 已清空，counters 按 Go Close 语义保留）。
pub struct AppStatsFeature {
    manager: std::sync::Arc<xray_app_stats::Manager>,
}

impl AppStatsFeature {
    #[must_use]
    pub fn new() -> Self {
        Self { manager: std::sync::Arc::new(xray_app_stats::Manager::new()) }
    }

    /// 内部真实 Manager（供 commander/stats service 消费）。
    #[must_use]
    pub fn manager(&self) -> &std::sync::Arc<xray_app_stats::Manager> {
        &self.manager
    }
}

/// Reverse app factory：prost 解码 `xray.app.reverse.Config` → [`ReverseFeature`]。
///
/// 对应 Go `app/reverse` 的 `init()` + `New(ctx, config)`。Go v26 已移除 JSON
/// reverse 配置（`infra/conf/xray.go:569-571` PrintRemovedFeatureError，迁移至
/// VLESS Reverse Proxy），app/reverse 仅经 VLESS（`v1.rvs.cool`）程序化消费——
/// 故本 factory 不经 xray-conf（顶层 `reverse` 字段被 `ConfError::Removed` 拦截），
/// 消费方（VLESS 反向代理 / 程序化装配）直接以 proto 字节调用。
///
/// dispatcher/registrar 在 factory 时刻不可得（对应 Go `core.RequireFeatures`），
/// 经 [`ReverseFeature::set_deps`] 注入后 `Feature::start` 生效；未注入时
/// start 为 warn+跳过。
fn reverse_factory() -> FeatureFactory {
    use prost::Message as _;
    Arc::new(|data: &[u8]| {
        let proto = xray_proto::xray::app::reverse::Config::decode(data).map_err(|e| {
            FeatureError::ConfigInvalid { name: "reverse", message: format!("config decode: {e}") }
        })?;
        let feature = xray_app_reverse::ReverseFeature::new(
            xray_app_reverse::ReverseConfig::from_proto(&proto),
        );
        Ok(Arc::new(feature) as Arc<dyn Feature>)
    })
}

impl Default for AppStatsFeature {
    fn default() -> Self {
        Self::new()
    }
}

impl xray_features::Feature for AppStatsFeature {
    fn feature_name(&self) -> &'static str {
        "stats"
    }

    /// 启动底层 Manager（对应 Go `Manager.Start`）：置运行态并启动已注册 channels。
    fn start(&self) -> xray_features::Result<()> {
        self.manager
            .start()
            .map_err(|e| FeatureError::StartFailed { name: "stats", message: e.to_string() })
    }

    /// 关闭底层 Manager（对应 Go `Manager.Close`）：停止并移除 channels、
    /// 清空 online_maps；同步 join worker 后返回。重复 close 幂等。
    fn close(&self) -> xray_features::Result<()> {
        self.manager
            .close()
            .map_err(|e| FeatureError::CloseFailed { name: "stats", message: e.to_string() })
    }
}

impl xray_features::stats::Manager for AppStatsFeature {
    fn register_counter(
        &self,
        name: &str,
    ) -> Result<std::sync::Arc<dyn xray_features::stats::Counter>, xray_features::stats::ManagerError>
    {
        self.manager.register_counter(name)
    }

    fn unregister_counter(&self, name: &str) {
        self.manager.unregister_counter(name)
    }

    /// 转发到内层真实 Manager 的原子取舍（gh #359）：trait 默认实现是
    /// 「先读后写」，不转发会让生产入口退回非原子路径。
    fn get_or_register_counter(
        &self,
        name: &str,
    ) -> Result<std::sync::Arc<dyn xray_features::stats::Counter>, xray_features::stats::ManagerError>
    {
        self.manager.get_or_register_counter(name)
    }

    fn get_counter(&self, name: &str) -> Option<std::sync::Arc<dyn xray_features::stats::Counter>> {
        self.manager.get_counter(name)
    }

    fn visit_counters(&self, f: &mut dyn FnMut(&str, &dyn xray_features::stats::Counter) -> bool) {
        self.manager.visit_counters(f)
    }

    fn register_online_map(
        &self,
        name: &str,
    ) -> Result<
        std::sync::Arc<dyn xray_features::stats::OnlineMap>,
        xray_features::stats::ManagerError,
    > {
        self.manager.register_online_map(name)
    }

    fn unregister_online_map(&self, name: &str) {
        self.manager.unregister_online_map(name)
    }

    fn get_or_register_online_map(
        &self,
        name: &str,
    ) -> Result<
        std::sync::Arc<dyn xray_features::stats::OnlineMap>,
        xray_features::stats::ManagerError,
    > {
        self.manager.get_or_register_online_map(name)
    }

    fn get_online_map(
        &self,
        name: &str,
    ) -> Option<std::sync::Arc<dyn xray_features::stats::OnlineMap>> {
        self.manager.get_online_map(name)
    }

    fn visit_online_maps(
        &self,
        f: &mut dyn FnMut(&str, &dyn xray_features::stats::OnlineMap) -> bool,
    ) {
        self.manager.visit_online_maps(f)
    }

    fn register_channel(
        &self,
        name: &str,
    ) -> Result<std::sync::Arc<dyn xray_features::stats::Channel>, xray_features::stats::ManagerError>
    {
        self.manager.register_channel(name)
    }

    fn unregister_channel(&self, name: &str) {
        self.manager.unregister_channel(name)
    }

    fn get_or_register_channel(
        &self,
        name: &str,
    ) -> Result<std::sync::Arc<dyn xray_features::stats::Channel>, xray_features::stats::ManagerError>
    {
        self.manager.get_or_register_channel(name)
    }

    fn get_channel(&self, name: &str) -> Option<std::sync::Arc<dyn xray_features::stats::Channel>> {
        self.manager.get_channel(name)
    }

    fn get_all_online_users(&self) -> Vec<String> {
        self.manager.get_all_online_users()
    }
}

/// bd 3xmjx：metrics `/metrics` 端点的真实 stats 源。
///
/// 对应 Go app/metrics/metrics.go:181-196 `stats()`——VisitCounters 解析
/// `>>>` 命名计数器（`inbound>>>tag>>>traffic>>>uplink`），len<4 跳过；
/// 类型取 `0`（inbound/outbound/user），tag/user 取 `1`，方向取 `3`。
impl xray_app_metrics::StatsCollector for AppStatsFeature {
    fn collect(&self) -> xray_app_metrics::StatsSnapshot {
        use xray_features::stats::Manager as _;
        let mut snap = xray_app_metrics::StatsSnapshot::default();
        self.manager.visit_counters(&mut |name, counter| {
            let parts: Vec<&str> = name.split(">>>").collect();
            if parts.len() < 4 {
                return true; // Go len(nameSplit) < 4 跳过
            }
            let value = counter.value();
            // GH #387：标准三类之外的自定义命名空间进 `other`（Go
            // `MetricsHandler.stats` 对任意 typeName 都建 map 发布）——
            // 扩展/插件计数不再被静默丢弃。
            if parts[0] != "inbound" && parts[0] != "outbound" && parts[0] != "user" {
                snap.other
                    .entry(parts[0].to_string())
                    .or_default()
                    .entry(parts[1].to_string())
                    .or_default()
                    .insert(parts[3].to_string(), value);
                return true;
            }
            let entry = match parts[0] {
                "inbound" => snap.inbound.entry(parts[1].to_string()).or_default(),
                "outbound" => snap.outbound.entry(parts[1].to_string()).or_default(),
                _ => snap.user.entry(parts[1].to_string()).or_default(),
            };
            match parts[3] {
                "uplink" => entry.uplink = value,
                "downlink" => entry.downlink = value,
                _ => {},
            }
            true
        });
        snap
    }
}

/// Commander (api) 真实 factory：解析 JSON `ApiConfig` → [`Commander`]。
///
/// 对应 Go `infra/conf/api.go APIConfig.Build`：tag 必填（空 → 硬错）；
/// `services` 按大小写不敏感匹配六服务名（reflectionservice/handlerservice/
/// loggerservice/statsservice/observatoryservice/routingservice），未知名
/// warn 忽略。声明的 marker 经 [`Commander::add_service`] 记录，
/// `Feature::start` 按声明集门控实际 gRPC 暴露面（bd dnw3）。
fn commander_factory() -> FeatureFactory {
    use xray_app_commander::{
        DeclaredServiceMarker, HandlerServiceMarker, ReflectionService, api_services,
    };
    Arc::new(|data: &[u8]| {
        // Go GetInstance 解码硬错（core/xray.go:198-200）→ 致命，不吞。
        let cfg: xray_conf::app_config::ApiConfig = serde_json::from_slice(data).map_err(|e| {
            FeatureError::ConfigInvalid { name: "api", message: format!("invalid api config: {e}") }
        })?;
        // Go api.go:23-25：`API tag can't be empty.`（Build 硬错）。
        // bd onx4：ConfigInvalid = 致命（区别于 stub 未实现的 warn+跳过）。
        let tag = cfg.tag.clone().unwrap_or_default();
        if tag.is_empty() {
            return Err(FeatureError::ConfigInvalid {
                name: "api",
                message: "API tag can't be empty.".to_string(),
            });
        }
        let commander = xray_app_commander::Commander::new(tag, cfg.listen.clone());
        if let Some(services) = &cfg.services {
            for svc in services {
                // Go api.go:29-42：strings.ToLower 后六分支匹配。
                let marker: Option<std::sync::Arc<dyn xray_app_commander::Service>> = match svc
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "reflectionservice" => Some(std::sync::Arc::new(ReflectionService::new())),
                    "handlerservice" => Some(std::sync::Arc::new(HandlerServiceMarker)),
                    "loggerservice" => Some(std::sync::Arc::new(DeclaredServiceMarker::new(
                        "LoggerService",
                        api_services::LOGGER,
                    ))),
                    "statsservice" => Some(std::sync::Arc::new(DeclaredServiceMarker::new(
                        "StatsService",
                        api_services::STATS,
                    ))),
                    "observatoryservice" => Some(std::sync::Arc::new(DeclaredServiceMarker::new(
                        "ObservatoryService",
                        api_services::OBSERVATORY,
                    ))),
                    "routingservice" => Some(std::sync::Arc::new(DeclaredServiceMarker::new(
                        "RoutingService",
                        api_services::ROUTING,
                    ))),
                    other => {
                        tracing::warn!(service = %other, "commander: unknown api service, ignored");
                        None
                    },
                };
                if let Some(m) = marker {
                    commander.add_service(m);
                }
            }
        }
        Ok(std::sync::Arc::new(commander) as std::sync::Arc<dyn Feature>)
    })
}

/// FakeDNS app 真实 factory：解析 `ipPool`/`poolSize` 或 `pools[]` JSON →
/// 初始化 [`HolderMulti`]。
///
/// 对应 Go `app/dns/fakedns` 的 `init()` + `New(ctx, config)`：配置层永远
/// 产出 `FakeDnsPoolMulti`（单池 = 一元素池），查询语义 = 扇出全部池
/// （`IsIPInIPPool` any / `GetFakeIPForDomain` concat / 反查 first-match，
/// Go fake.go:141-182，bd qigp）。
fn fake_dns_factory() -> FeatureFactory {
    Arc::new(|data: &[u8]| {
        let cfg: xray_conf::app_config::FakeDnsConfig =
            serde_json::from_slice(data).map_err(|e| FeatureError::ConfigInvalid {
                name: "fakeDns",
                message: format!("parse FakeDnsConfig: {e}"),
            })?;
        let holder = build_fake_dns_holder(&cfg)?;
        // bd 9vu4：DNS 侧 fakedns nameserver 与 dispatcher 嗅探共享同一引擎
        // （Go nameserver.go:70-79 RequireFeatures 全局唯一 FakeDNSEngine）。
        // xray-app-dns 不能反向依赖 xray-core，经 crate 级共享槽传递，
        // DNS 侧查询时惰性取用（dns app 可能先于本 feature 构建）。
        xray_app_dns::fakedns::set_shared_multi(Some(holder.clone()));
        Ok(Arc::new(FakeDnsFeature { holder }) as Arc<dyn Feature>)
    })
}

/// FakeDnsConfig → 已初始化 HolderMulti。单池缺省 `240.0.0.0/4` + LRU 65535。
fn build_fake_dns_holder(
    cfg: &xray_conf::app_config::FakeDnsConfig,
) -> Result<Arc<xray_app_dns::fakedns::HolderMulti>, FeatureError> {
    let element_to_pool =
        |e: &xray_conf::app_config::FakeDnsPoolElement| xray_app_dns::fakedns::FakeDnsPool {
            ip_pool: e
                .ip_pool
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "240.0.0.0/4".to_string()),
            lru_size: u64::from(e.pool_size.unwrap_or(65535)),
        };
    let pools: Vec<xray_app_dns::fakedns::FakeDnsPool> = if let Some(pools) = &cfg.pools {
        pools.iter().map(element_to_pool).collect()
    } else {
        // 单池形态（含全空 → 缺省池）。
        vec![xray_app_dns::fakedns::FakeDnsPool {
            ip_pool: cfg
                .ip_pool
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "240.0.0.0/4".to_string()),
            lru_size: u64::from(cfg.pool_size.unwrap_or(65535)),
        }]
    };
    let multi = xray_app_dns::fakedns::HolderMulti::new(pools).map_err(|e| {
        FeatureError::ConfigInvalid {
            name: "fakeDns",
            message: format!("initialize fake dns pools: {e}"),
        }
    })?;
    Ok(Arc::new(multi))
}

/// FakeDNS Feature：持有真实 `HolderMulti`（多池 LRU 域名↔Fake IP 引擎）。
///
/// pub 供装配层（functions.rs）`instance.get_feature::<FakeDnsFeature>()` 取出，
/// 经 [`fake_dns_engine_bridge`] 注入 dispatcher（对应 Go dispatcher.fdns）。
pub struct FakeDnsFeature {
    holder: Arc<xray_app_dns::fakedns::HolderMulti>,
}

impl Feature for FakeDnsFeature {
    fn feature_name(&self) -> &'static str {
        "fakeDns"
    }
}

impl FakeDnsFeature {
    /// 引擎视图：DNS app / dispatcher 嗅探共用同一 HolderMulti。
    #[must_use]
    pub fn engine(&self) -> Arc<xray_app_dns::fakedns::HolderMulti> {
        Arc::clone(&self.holder)
    }
}

/// `HolderMulti` → dispatcher `FakeDnsEngine` 适配（嗅探阶段反查 fake IP 域名）。
///
/// dispatcher crate 定义独立 trait 避免反向依赖；xray-app-dns 的引擎 trait 签名
/// 不同（`IpAddr -> Option<String>`），在此桥接为 dispatcher 形态
/// （`&IpAddr -> String`，无匹配返回空串）。
pub struct FakeDnsEngineBridge(Arc<xray_app_dns::fakedns::HolderMulti>);

impl std::fmt::Debug for FakeDnsEngineBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeDnsEngineBridge").finish()
    }
}

impl xray_app_dispatcher::fakednssniffer::FakeDnsEngine for FakeDnsEngineBridge {
    fn get_domain_from_fake_dns(&self, addr: &std::net::IpAddr) -> String {
        self.0.get_domain_from_fake_dns(*addr).unwrap_or_default()
    }

    /// GH #268：池成员判定必须穿透桥接（Go `FakeDNSEngineRev0.IsIPInIPPool`）。
    /// 默认 false 会让 `fakedns+others` 兜底（映射被 LRU 淘汰但 IP 仍属池）永久失效。
    fn is_ip_in_ip_pool(&self, addr: &std::net::IpAddr) -> bool {
        self.0.is_ip_in_pool(*addr)
    }
}

/// 从 fakeDns Feature 引擎构造 dispatcher 侧引擎桥。
#[must_use]
pub fn fake_dns_engine_bridge(
    holder: Arc<xray_app_dns::fakedns::HolderMulti>,
) -> Arc<dyn xray_app_dispatcher::fakednssniffer::FakeDnsEngine> {
    Arc::new(FakeDnsEngineBridge(holder))
}
/// Geodata app 真实 factory：解析 JSON → [`xray_app_geodata::GeodataConfig`]
/// → [`GeodataFeature`](xray_app_geodata::GeodataFeature)。
///
/// 对应 Go `app/geodata` 的 `init()` + `New(ctx, config)`。JSON shape 对齐 Go
/// `{cron, outbound, assets}`；映射时按 Go `infra/conf` Build() 语义校验
/// （cron 非法 / asset url 非 https / asset file 本地缺失 → `ConfigInvalid`，
/// Go geodata.go:20,23,53 Build 硬错，bd onx4：启动期致命）。cron 为空时
/// `GeodataInstance.start_with_callback` 不调度（与 Go `if config.Cron == ""`
/// 等价）。
///
/// 之前此处解析后弃用 `_json_cfg`（bd issue Xray-core-rust-xei2）；更早为
/// no-op `SimpleFeature`（bd issue Xray-core-rust-gpc）。
fn geodata_factory() -> FeatureFactory {
    Arc::new(|data: &[u8]| {
        use xray_app_geodata::{
            CronScheduler, GeodataFeature, RealAssetDownloader,
            downloader::{AssetDownloader, GeodataReloader, ReloadBothRegistries},
            instance::Scheduler,
        };

        let json_cfg: xray_conf::app_config::GeodataConfig =
            serde_json::from_slice(data).map_err(|e| FeatureError::ConfigInvalid {
                name: "geodata",
                message: format!("invalid geodata config: {e}"),
            })?;

        let config = map_geodata_config(json_cfg)?;

        let scheduler: Arc<dyn Scheduler> = Arc::new(CronScheduler::new());
        let downloader: Arc<dyn AssetDownloader> =
            Arc::new(RealAssetDownloader::new(default_asset_dir()));
        let reloader: Arc<dyn GeodataReloader> = Arc::new(ReloadBothRegistries);

        let feature = GeodataFeature::new(config, scheduler, downloader, reloader);
        Ok(Arc::new(feature) as Arc<dyn Feature>)
    })
}

/// JSON 字段映射进运行时 [`xray_app_geodata::GeodataConfig`]，并按 Go 分层语义校验：
///
/// - `infra/conf/geodata.go:48-57`：cron 非法 → 硬错；`validateHTTPS`（:33-40） **恒跑**（与 cron
///   是否为空无关）。
/// - `infra/conf/geodata.go:22-31` `migrateGeodataURL`：rules-dat 仓的裸 `.dat` → `.dat.gz`（bd
///   ix8xd D-4；下载器按 gzip magic 解压，落盘内容不变）。
/// - `app/geodata/geodata.go:29-31`：`cron == ""` **提前 return** ⇒ 扩展名（`.dat`）
///   与文件存在性**不校验**、也不下载（bd ix8xd D-9）。start 侧同口径（cron 空不
///   调度），故此处跳过是等价的，仍保留下载期 `validate_extension` 兜底。
///
/// `geodata.outbound` 原样保留（GH #409）：装配期由 `GeodataFeature::
/// install_geodata_dialer` 交给下载器——空 = Dispatcher 正常路由，非空 = forced-tag
/// （`SkipDNSResolve=true`，防递归；Go `tagged.Dialer` 语义）。
fn map_geodata_config(
    json_cfg: xray_conf::app_config::GeodataConfig,
) -> Result<xray_app_geodata::GeodataConfig, FeatureError> {
    // GH #409：`geodata.outbound` 经 Instance Dispatcher 的 forced-tag 拨号
    // （空 = 正常路由）。装配期 `install_geodata_dialer` 把它交给下载器。
    let outbound = json_cfg.outbound.unwrap_or_default();
    let cron = json_cfg.cron.unwrap_or_default();
    let mut assets = Vec::new();
    for a in json_cfg.assets.unwrap_or_default() {
        let mut asset = xray_app_geodata::GeodataAsset {
            url: a.url.unwrap_or_default(),
            file: a.file.unwrap_or_default(),
        };
        // Go `infra/conf/geodata.go:33-40` `validateHTTPS`（https + host 非空 + 无
        // fragment）：conf 层恒跑，与 cron 无关。URL 已在 `InvalidAssetUrl` 内脱敏。
        asset
            .validate_url()
            .map_err(|e| FeatureError::ConfigInvalid { name: "geodata", message: e.to_string() })?;
        let migrated = xray_app_geodata::migrate_geodata_url(&asset.url);
        if migrated != asset.url {
            // Go `errors.PrintDeprecatedFeatureWarning(url, url+".gz")`。
            tracing::warn!(
                url = %asset.url,
                "geodata asset url is deprecated: downloading the .gz form instead",
            );
            asset.url = migrated;
        }
        // Go `app/geodata/geodata.go:29-31`：cron 空 ⇒ assets 不下载、不校验（bd ix8xd
        // D-9）。扩展名仍由下载期 `GeodataAsset::validate_extension` 兜底。
        if !cron.is_empty() {
            // Go `:36-41`：扩展名必须 `.dat`（大小写不敏感）+ 文件须本机存在。
            asset.validate_extension().map_err(|e| FeatureError::ConfigInvalid {
                name: "geodata",
                message: e.to_string(),
            })?;
            let file = &asset.file;
            if file.is_empty() || !default_asset_dir().join(file).exists() {
                return Err(FeatureError::ConfigInvalid {
                    name: "geodata",
                    message: format!("invalid geodata asset file: {file}"),
                });
            }
        }
        assets.push(asset);
    }
    let config = xray_app_geodata::GeodataConfig { cron, outbound, assets };
    if !config.cron.is_empty() {
        xray_app_geodata::CronScheduler::validate(&config.cron).map_err(|e| {
            FeatureError::ConfigInvalid {
                name: "geodata",
                message: format!("invalid geodata cron: {e}"),
            }
        })?;
    }
    Ok(config)
}

/// 默认 geodata asset 目录：与 geodata/规则加载同一探测链
/// （`xray.location.asset`/exe 目录 → `/usr/local/share/xray` → `/usr/share/xray`
/// → `/opt/share/xray`，Windows 另含 exe 父目录），见
/// [`xray_common::platform::get_asset_dir`]。
///
/// 旧实现取 `get_resource_path()`（只有 env/exe 目录）⇒ 非 Windows 上
/// `/usr/local/share/xray` 里的 `.dat` 被判缺失（GH #418）。
fn default_asset_dir() -> PathBuf {
    xray_common::platform::get_asset_dir()
}

/// Version app 真实 factory：解析 `VersionConfig` JSON → [`xray_app_version::Config`]
/// → [`xray_app_version::Version`] → [`VersionFeature`](xray_app_version::VersionFeature)。
///
/// 核心版本取 [`crate::version()`]——与 `xray version` 展示同源（GH #567）。
/// `Version::new` 在版本不满足时直接返回 `Err`，factory 透传为
/// `FeatureError::ConfigInvalid`（Go version.go:24,33 Build 硬错，bd onx4 致命）。
fn version_factory() -> FeatureFactory {
    Arc::new(|data: &[u8]| {
        // Go GetInstance 解码硬错 → 致命，不吞。
        let json_cfg: xray_conf::app_config::VersionConfig =
            serde_json::from_slice(data).map_err(|e| FeatureError::ConfigInvalid {
                name: "version",
                message: format!("invalid version config: {e}"),
            })?;
        let core_version = crate::version();
        let feature = xray_app_version::version::VersionFeature::new(
            core_version,
            json_cfg.min,
            json_cfg.max,
        )
        .map_err(|e| FeatureError::ConfigInvalid {
            name: "version",
            message: format!("version constraint not satisfied: {e}"),
        })?;
        Ok(Arc::new(feature) as Arc<dyn Feature>)
    })
}

#[cfg(test)]
mod tests {
    /// `XRAY_LOCATION_ASSET` 是进程全局：本模块内读它的用例持同一把锁串行执行。
    static ASSET_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// 回归钉子（审计 F2 / bd yubhp）：`register_all_transports` 之后，
    /// 五个 transport 的 unix 监听必须在注册表里可查——生产路径不得依赖
    /// e2e 测试的自注册。Windows 无 unix 监听面，跳过。
    #[cfg(unix)]
    #[test]
    fn register_all_transports_registers_unix_listeners() {
        super::register_all_transports();
        for proto in ["tcp", "ws", "httpupgrade", "splithttp", "grpc"] {
            assert!(
                xray_transport::listener_registry::get_transport_unix_listener(proto).is_some(),
                "unix listener for {proto:?} not registered by register_all_transports"
            );
        }
    }

    /// xdrive 接线证明（bd hjtlk 门 B1 验收②）：生产注册面
    /// `register_all_transports` 之后，dialer/listener 注册表必须可见 xdrive，
    /// 且入站分派白名单必须放行 `xdrive`（不加则 xdrive 入站静默落裸 TCP 分支）。
    #[test]
    fn xdrive_transports_registered_and_whitelisted() {
        super::register_all_transports();
        assert!(
            xray_transport::dialer::get_transport_dialer("xdrive").is_some(),
            "xdrive dialer not registered by register_all_transports"
        );
        assert!(
            xray_transport::listener_registry::get_transport_listener("xdrive").is_some(),
            "xdrive listener not registered by register_all_transports"
        );
        assert!(
            crate::inbound::is_transport_listener_protocol("xdrive"),
            "is_transport_listener_protocol must accept \"xdrive\""
        );
        assert!(!crate::inbound::is_transport_listener_protocol("xdive"));
    }

    use super::*;

    /// uasr①：policy levels 非数字键 / 损坏 JSON 拒启（Go policy.go:73
    /// map[uint32] 解码期硬错），不再 continue 静默丢级 / unwrap_or_default。
    /// bd onx4：此类配置硬错归 `ConfigInvalid`（启动期致命）。
    #[test]
    fn policy_factory_rejects_bad_level_keys_and_broken_json() {
        let factory = policy_factory();
        // 非数字 level 键 → ConfigInvalid("policy")。
        let err = registry_err(factory(br#"{"levels":{"abc":{"handshake":5}}}"#));
        assert!(err.contains("invalid policy level key"), "{err}");
        // 损坏 JSON → ConfigInvalid。
        let err = registry_err(factory(b"{not json"));
        assert!(err.contains("invalid policy config"), "{err}");
        // 合法数字键通过。
        assert!(factory(br#"{"levels":{"0":{"handshake":5}}}"#).is_ok(), "valid levels must pass");
        // 空配置（缺省）通过。
        assert!(factory(b"").is_ok());
    }

    /// GH #567：version gate 的核心版本必须与展示版本 (`version()`) 同源。
    ///
    /// 旧实现（或版本常量漂移时）会用过期核心版本判 min/max——本测试钉住
    /// `min == version()` 必过、`min == 下一修订` 必拒、`max == version()` 必过。
    #[test]
    fn version_factory_gate_matches_displayed_version() {
        let factory = version_factory();
        let shown = crate::version();
        let min_ok = format!(r#"{{"min":"{shown}"}}"#);
        let feature = factory(min_ok.as_bytes())
            .unwrap_or_else(|e| panic!("min == displayed version ({shown}) must pass: {e:?}"));
        assert_eq!(feature.feature_name(), "version");

        let next = format!("{}.{}.{}", crate::VERSION_X, crate::VERSION_Y, crate::VERSION_Z + 1);
        let min_fail = format!(r#"{{"min":"{next}"}}"#);
        let err = match factory(min_fail.as_bytes()) {
            Err(e) => e,
            Ok(_) => panic!("min above displayed version ({next}) must fail"),
        };
        assert!(
            matches!(err, FeatureError::ConfigInvalid { name, .. } if name == "version"),
            "unexpected error: {err:?}"
        );

        let max_ok = format!(r#"{{"max":"{shown}"}}"#);
        assert!(factory(max_ok.as_bytes()).is_ok(), "max == displayed version must pass");
    }

    /// 从 factory 结果提取 ConfigInvalid 消息（非 ConfigInvalid 时 panic）。
    fn registry_err(result: Result<Arc<dyn Feature>, FeatureError>) -> String {
        match result {
            Err(FeatureError::ConfigInvalid { name, message }) => {
                assert_eq!(name, "policy");
                message
            },
            Err(_) => panic!("expected ConfigInvalid, got other error variant"),
            Ok(_) => panic!("expected ConfigInvalid, got Ok"),
        }
    }

    #[test]
    fn register_all_features_makes_all_kinds_findable() {
        register_all_features();

        for &kind in
            APP_KINDS.iter().chain(PROXY_INBOUND_KINDS).chain(TUN_KINDS).chain(PROXY_OUTBOUND_KINDS)
        {
            // stub factory 应能被找到（不再返回 NotFound）
            let result = registry::create_feature(kind, b"{}");
            assert!(
                !matches!(result, Err(FeatureError::NotFound { .. })),
                "kind={kind} should be registered, got NotFound"
            );
            // stub factory 返回 StartFailed
            if let Err(FeatureError::StartFailed { name, .. }) = result {
                assert_eq!(name, kind);
            }
        }
    }

    /// bd issue Xray-core-rust-b8i：TUN kind **全平台注册**（对齐 Go
    /// `proxy/tun/handler.go:186-194` init() 无条件 `RegisterConfig`——
    /// 注册不挑平台，平台差异在设备创建层拒绝，tun_default.go:18-20）。
    /// 修复前 Windows/macOS 上 `create_feature("tun")` 返回 NotFound。
    #[test]
    fn tun_kind_registered_on_all_platforms() {
        register_all_features();

        let result = registry::create_feature("tun", b"{}");
        assert!(
            !matches!(result, Err(FeatureError::NotFound { .. })),
            "tun must be registered on all platforms (Go registers unconditionally)"
        );
        if let Err(FeatureError::StartFailed { name, message }) = result {
            assert_eq!(name, "tun");
            if cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "windows"
            )) {
                assert!(message.contains("not yet implemented"), "got: {message}");
            } else {
                assert!(message.contains("not supported"), "got: {message}");
            }
        }
    }

    #[test]
    fn dns_factory_parses_config_and_returns_feature() {
        register_all_features();

        // 空 JSON → 默认 DnsServiceConfig，注册成功。
        let feat = registry::create_feature("dns", b"{}").expect("empty dns config should build");
        assert_eq!(feat.feature_name(), "dns");

        // 含 servers + hosts 的真实配置 → 构造含 nameserver clients 的 DnsService。
        let json = br#"{
            "servers": [{"address": "8.8.8.8", "port": 53}],
            "hosts": {"example.com": "1.2.3.4"},
            "queryStrategy": "UseIP4",
            "tag": "test_dns"
        }"#;
        let feat = registry::create_feature("dns", json).expect("real dns config should build");
        assert_eq!(feat.feature_name(), "dns");
    }

    #[test]
    fn dns_factory_rejects_malformed_json() {
        register_all_features();
        let result = registry::create_feature("dns", b"{not json");
        assert!(matches!(result, Err(FeatureError::ConfigInvalid { name, .. }) if name == "dns"));
    }
    #[test]
    fn stats_factory_wires_real_manager() {
        register_all_features();

        // factory 路径：kind=stats 构建成功且 name 正确（原 DefaultStatsFeature 是 Noop）。
        let feat = registry::create_feature("stats", b"{}").expect("stats config should build");
        assert_eq!(feat.feature_name(), "stats");
    }

    /// bd issue Xray-core-rust-gpc 验收：geodata 注册为真实 factory，
    /// 不再是 SimpleFeature no-op。`create_feature("geodata", ...)` 应
    /// 返回 `feature_name() == "geodata"` 的真实 GeodataFeature。
    #[test]
    fn geodata_factory_returns_real_feature_not_simple_noop() {
        register_all_features();

        let feat = registry::create_feature("geodata", b"{}").expect("geodata config should build");
        assert_eq!(
            feat.feature_name(),
            "geodata",
            "factory must return real GeodataFeature (was SimpleFeature name='simple' before fix)"
        );
    }

    /// bd issue Xray-core-rust-xei2：JSON `{cron, outbound, assets}` 必须
    /// 真正映射进运行时配置（此前解析后弃用 `_json_cfg`，恒 default 空值，
    /// 自动更新静默永不发生）。
    #[test]
    fn geodata_mapping_captures_cron_and_assets() {
        let _env = ASSET_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = default_asset_dir();
        std::fs::create_dir_all(&dir).expect("asset dir should create");
        let asset_file = dir.join("xei2-test-geo.dat");
        std::fs::write(&asset_file, b"test").expect("asset file should write");

        let json: xray_conf::app_config::GeodataConfig = serde_json::from_str(
            r#"{"cron":"0 0 11 9 *",
                "assets":[{"url":"https://example.com/geoip.dat","file":"xei2-test-geo.dat"}]}"#,
        )
        .expect("json should parse");
        let cfg = map_geodata_config(json).expect("valid config should map");
        assert_eq!(cfg.cron, "0 0 11 9 *");
        assert!(cfg.outbound.is_empty(), "outbound 无接线 → 恒空（bd 3nt18）");
        assert_eq!(cfg.assets.len(), 1);
        assert_eq!(cfg.assets[0].url, "https://example.com/geoip.dat");
        assert_eq!(cfg.assets[0].file, "xei2-test-geo.dat");

        let _ = std::fs::remove_file(&asset_file);
    }

    /// GH #418：`default_asset_dir` 走 `get_asset_dir` 的完整回退链（旧实现只取
    /// env/exe 目录 ⇒ 回退目录里的 `.dat` 被判缺失）。fixture：env 目录为空、
    /// 其**父目录**有 `geoip.dat`，只有回退探测能命中。
    ///
    /// 仅 Windows：非 Windows 的回退链（`/usr/local/share/xray` 等）无法在测试里
    /// 建目录，由 `xray_common::platform` 的回退链用例覆盖。
    #[cfg(windows)]
    #[test]
    fn default_asset_dir_hits_geodata_fallback_dir() {
        let _env = ASSET_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("xray-gh418-{}", std::process::id()));
        let env_dir = root.join("bin");
        std::fs::create_dir_all(&env_dir).expect("create env dir");
        std::fs::write(root.join("geoip.dat"), b"probe").expect("write geodata probe");
        let prev = std::env::var_os("XRAY_LOCATION_ASSET");
        // SAFETY: 本模块内读该变量的用例都持 ASSET_ENV_LOCK ⇒ 无并发读写。
        unsafe { std::env::set_var("XRAY_LOCATION_ASSET", &env_dir) };
        let dir = super::default_asset_dir();
        let hit = dir.join("geoip.dat").is_file();
        match prev {
            Some(p) => unsafe { std::env::set_var("XRAY_LOCATION_ASSET", p) },
            None => unsafe { std::env::remove_var("XRAY_LOCATION_ASSET") },
        }
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(dir, root, "env 目录无 .dat ⇒ 必须回退到父目录");
        assert!(hit, "回退目录里的 geoip.dat 必须被认作存在（GH #418）");
    }

    /// GH #409：`geodata.outbound` 必须原样进运行时配置（装配期交给 Dispatcher
    /// 拨号器），不再"读进来扔掉"，也不再拒启。
    #[test]
    fn geodata_mapping_keeps_outbound() {
        let json: xray_conf::app_config::GeodataConfig =
            serde_json::from_str(r#"{"outbound":"worker"}"#).expect("json should parse");
        let cfg = map_geodata_config(json).expect("outbound must map");
        assert_eq!(cfg.outbound, "worker");
    }

    /// cron 非法 → Build 期硬错，对齐 Go infra/conf `invalid geodata cron`。
    #[test]
    fn geodata_mapping_rejects_invalid_cron() {
        let json: xray_conf::app_config::GeodataConfig =
            serde_json::from_str(r#"{"cron":"not a cron"}"#).expect("json should parse");
        let err = map_geodata_config(json).expect_err("invalid cron must fail");
        assert!(err.to_string().contains("invalid geodata cron"), "unexpected error: {err}");
    }

    /// 资产校验对齐 Go 的分层（bd ix8xd D-9）：`infra/conf/geodata.go` `validateHTTPS`
    /// 恒跑；`app/geodata.New` 的扩展名/存在性校验只在 `cron` 非空时跑（`geodata.go:29-31`
    /// 在 `cron == ""` 时提前 return，assets 完全惰性）。
    #[test]
    fn geodata_mapping_rejects_bad_assets() {
        let http_url: xray_conf::app_config::GeodataConfig = serde_json::from_str(
            r#"{"assets":[{"url":"http://example.com/geoip.dat","file":"geoip.dat"}]}"#,
        )
        .expect("json should parse");
        let err = map_geodata_config(http_url).expect_err("http url must fail");
        assert!(err.to_string().contains("invalid geodata asset url"));

        let missing_file: xray_conf::app_config::GeodataConfig = serde_json::from_str(
            r#"{"cron":"*/5 * * * *",
                "assets":[{"url":"https://example.com/geoip.dat","file":"no-such-xei2.dat"}]}"#,
        )
        .expect("json should parse");
        let err = map_geodata_config(missing_file).expect_err("missing file must fail");
        assert!(err.to_string().contains("invalid geodata asset file"));

        // cron 空 ⇒ Go `New()` 提前 return：扩展名/存在性都不校验（assets 惰性）。
        let missing_file_no_cron: xray_conf::app_config::GeodataConfig = serde_json::from_str(
            r#"{"assets":[{"url":"https://example.com/geoip.dat","file":"no-such-xei2.dat"}]}"#,
        )
        .expect("json should parse");
        map_geodata_config(missing_file_no_cron)
            .expect("cron 空时不校验资产存在性（Go app/geodata.New 提前 return）");
    }

    /// 工厂接线：合法配置建出真实 feature；非法 cron 在 create_feature 层硬错
    /// （装配循环 warn+skip，即本票"告警"面）。调度触发计数链路由
    /// xray-app-geodata feature/instance 测试覆盖（schedule_calls==1 +
    /// 回调驱动 reload_count 递增），此处验证 cron 值原样到达映射。
    #[test]
    fn geodata_factory_builds_valid_and_rejects_invalid_cron() {
        register_all_features();

        let feat = registry::create_feature("geodata", br#"{"cron":"*/5 * * * *"}"#)
            .expect("valid cron should build");
        assert_eq!(feat.feature_name(), "geodata");

        let err = match registry::create_feature("geodata", br#"{"cron":"nope"}"#) {
            Ok(_) => panic!("invalid cron must fail at factory"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("invalid geodata cron"));
    }

    /// bd ix8xd D-2：Go `metrics.go:19-21` 空 tag 补 `"Metrics"`（路由 `outboundTag`
    /// 抓取面）。双空在补缺省前已由 `MetricsConfig::validate` 拒（用例见
    /// `metrics_factory_returns_real_metrics_feature`）。
    #[test]
    fn metrics_default_tag_matches_go() {
        assert_eq!(super::default_metrics_tag(""), "Metrics");
        assert_eq!(super::default_metrics_tag("Metrics"), "Metrics", "重复应用幂等");
        assert_eq!(super::default_metrics_tag("my-metrics"), "my-metrics");
    }

    /// bd ix8xd D-9 接线证明：`create_feature("geodata", …)`（生产入口）在 cron 空时放行
    /// 惰性 assets —— Go `app/geodata/geodata.go:29-31` 提前 return。校验口径本身（含 cron
    /// 非空时扩展名/存在性/URL 的负向面）见 `geodata_mapping_rejects_bad_assets`。
    #[test]
    fn geodata_assets_without_cron_are_inert_like_go() {
        register_all_features();
        // 非 .dat 扩展名 + 不存在的文件 + 合法 https URL：cron 空 ⇒ Go 接受。
        let json =
            br#"{"assets":[{"url":"https://github.com/xtls/xray-rules-dat/raw/main/geoip.dat",
            "file":"missing-asset.lua"}]}"#;
        let feat = registry::create_feature("geodata", json)
            .unwrap_or_else(|e| panic!("cron 空时 assets 必须惰性放行（Go 提前 return）: {e}"));
        assert_eq!(feat.feature_name(), "geodata");
    }

    #[test]
    fn app_stats_feature_counts_for_real() {
        use xray_features::stats::Manager as _;

        let mgr = AppStatsFeature::new();
        let name = "user>>>email[test@a.com]>>>traffic>>>uplink";
        let counter = mgr.register_counter(name).expect("counter should register");
        counter.add(1024);
        counter.add(23);
        assert_eq!(counter.value(), 1047, "counter must actually accumulate (Noop stays 0)");

        // 查询路径：get_counter 命中且值非零。
        let got = mgr.get_counter(name).expect("counter should be queryable");
        assert_eq!(got.value(), 1047);

        // 遍历路径：visit_counters 能看到注册的 counter。
        let mut seen = 0;
        mgr.visit_counters(&mut |n, c| {
            if n == name {
                seen += 1;
                assert_eq!(c.value(), 1047);
            }
            true
        });
        assert_eq!(seen, 1, "visit_counters should see the registered counter");

        // unregister 后查询为空。
        mgr.unregister_counter(name);
        assert!(mgr.get_counter(name).is_none());
    }

    /// GH #724：Feature 生命周期必须把 start/close 委托给底层 Manager——
    /// close 停止 channel worker、清空 channel 注册与 online_map，重复 close 幂等，
    /// close 后可重新 start（counter 按 Go Close 语义保留）。
    #[test]
    fn app_stats_feature_close_delegates_to_manager_and_is_idempotent() {
        use xray_features::stats::{ChannelError, Manager as _};

        let mgr = AppStatsFeature::new();
        mgr.start().expect("start");
        let ch = mgr.register_channel("ch").expect("register channel");
        let _sub = ch.subscribe().expect("subscribe");
        let om = mgr.register_online_map("user>>>u").expect("register online map");
        om.add_ip("10.0.0.1");
        mgr.register_counter("kept").expect("register counter").add(7);
        assert!(ch.running(), "channel starts while feature is running");

        mgr.close().expect("close");
        assert_eq!(
            mgr.get_counter("kept").map(|c| c.value()),
            Some(7),
            "counters retained per Go Close semantics"
        );
        assert!(!ch.running(), "close must stop channel worker");
        assert!(mgr.get_channel("ch").is_none(), "channel registration must be cleared");
        assert!(mgr.get_online_map("user>>>u").is_none(), "online map must be cleared");
        assert!(
            matches!(ch.publish(std::sync::Arc::new(1_u32)), Err(ChannelError::Closed)),
            "closed channel must reject publish"
        );
        mgr.close().expect("repeated close is idempotent");

        mgr.start().expect("restart after close");
        let ch2 = mgr.register_channel("ch2").expect("register channel after restart");
        assert!(ch2.running(), "restarted manager auto-starts new channel");
        assert_eq!(mgr.get_counter("kept").map(|c| c.value()), Some(7));
    }

    /// bd 3xmjx：AppStatsFeature 作为 metrics StatsCollector——`>>>` 命名
    /// 解析（Go metrics.go:181-196）：[0]=类型、[1]=tag/user、[3]=方向；
    /// len<4 与未知类型跳过。
    #[test]
    fn app_stats_feature_collects_metrics_snapshot() {
        use xray_app_metrics::StatsCollector as _;
        use xray_features::stats::Manager as _;

        let mgr = AppStatsFeature::new();
        mgr.register_counter("inbound>>>socks-in>>>traffic>>>uplink").expect("register").add(111);
        mgr.register_counter("inbound>>>socks-in>>>traffic>>>downlink").expect("register").add(222);
        mgr.register_counter("outbound>>>direct>>>traffic>>>uplink").expect("register").add(7);
        mgr.register_counter("user>>>a@b>>>traffic>>>downlink").expect("register").add(9);
        // len<4 与未知类型/方向：跳过。
        mgr.register_counter("short>>>name").expect("register");
        mgr.register_counter("bogus>>>x>>>traffic>>>uplink").expect("register");
        mgr.register_counter("inbound>>>socks-in>>>traffic>>>sideways").expect("register");

        let snap = mgr.collect();
        assert_eq!(snap.inbound["socks-in"].uplink, 111);
        assert_eq!(snap.inbound["socks-in"].downlink, 222);
        assert_eq!(snap.outbound["direct"].uplink, 7);
        assert_eq!(snap.user["a@b"].downlink, 9);
        assert_eq!(snap.outbound.len(), 1, "bogus type must not land");
        assert_eq!(snap.inbound.len(), 1, "unknown direction must not land");
    }

    /// 共享槽是进程级全局：涉 fakeDns factory 的测试须串行。
    static FAKEDNS_SLOT_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[test]
    fn fake_dns_factory_builds_working_engine() {
        let _slot_guard = FAKEDNS_SLOT_LOCK.lock();
        register_all_features();
        let json = br#"{"ipPool":"198.18.0.0/15","poolSize":1024}"#;
        let feat = registry::create_feature("fakeDns", json).expect("fakeDns config should build");
        assert_eq!(feat.feature_name(), "fakeDns");
        assert_ne!(feat.feature_name(), "simple", "should not be SimpleFeature");

        // 直接验证引擎可做域名↔Fake IP 双向映射。
        let cfg: xray_conf::app_config::FakeDnsConfig = serde_json::from_slice(json).unwrap();
        let engine = build_fake_dns_holder(&cfg).expect("holder should initialize");
        let ips = engine.get_fake_ip_for_domain("example.com");
        assert!(!ips.is_empty(), "engine should allocate fake IPs");
        let ip = ips[0];
        assert!(engine.is_ip_in_pool(ip));
        assert_eq!(engine.get_domain_from_fake_dns(ip).as_deref(), Some("example.com"));
    }

    /// bd 9vu4 验收：fakeDns factory 把引擎注册进共享槽，DNS 侧
    /// `new_server_with_config("fakedns")` 与 dispatcher 侧（同一 `HolderMulti`
    /// 的桥）互通——DNS 发的 fake IP 能被 dispatcher 引擎反查命中。
    #[test]
    fn fake_dns_factory_shares_engine_with_dns_side() {
        register_all_features();

        let json = br#"{"ipPool":"198.18.0.0/15","poolSize":1024}"#;
        let _slot_guard = FAKEDNS_SLOT_LOCK.lock();
        let feat = registry::create_feature("fakeDns", json).expect("fakeDns config should build");

        // factory 必须把引擎写入共享槽。
        let shared = xray_app_dns::fakedns::shared_multi().expect("factory must set shared slot");

        // dispatcher 侧桥（functions.rs 同路径）。
        let bridge = fake_dns_engine_bridge(shared.clone());

        // DNS 侧 server：发的 fake IP 必须落在共享池 198.18.0.0/15。
        let (server, _) = xray_app_dns::nameserver::new_server_with_config(
            "fakedns",
            xray_app_dns::nameserver::NameServerConfig::default(),
        )
        .expect("fakedns server should build");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (ips, _) = rt.block_on(async {
            server
                .query_ip("example.com", xray_app_dns::config::IpOption::all())
                .await
                .expect("fakedns query should succeed")
        });
        assert!(
            shared.is_ip_in_pool(ips[0]),
            "DNS-side fake IP must come from the shared pool, got {ips:?}"
        );

        // dispatcher 侧反查命中（嗅探闭环）。
        assert_eq!(
            bridge.get_domain_from_fake_dns(&ips[0]),
            "example.com",
            "dispatcher bridge must reverse-resolve the DNS-side fake IP"
        );

        // 引擎身份一致：共享槽里的就是 feature 持有的那个。
        let any: Arc<dyn std::any::Any + Send + Sync> = feat;
        let typed =
            any.downcast::<FakeDnsFeature>().expect("feature should downcast to FakeDnsFeature");
        assert!(Arc::ptr_eq(&typed.engine(), &shared), "engine identity must match");

        xray_app_dns::fakedns::set_shared_multi(None);
    }

    #[test]
    fn fake_dns_factory_uses_default_pool_when_config_empty() {
        let cfg: xray_conf::app_config::FakeDnsConfig = serde_json::from_slice(b"{}").unwrap();
        let engine = build_fake_dns_holder(&cfg).expect("default pool should initialize");
        let ips = engine.get_fake_ip_for_domain("x.com");
        assert!(!ips.is_empty());
        // 缺省池 240.0.0.0/4——分配的 IP 必须落在池内。
        assert!(engine.is_ip_in_pool(ips[0]));
    }

    /// 批 3②：feature("fakeDns") → FakeDnsFeature::engine() → dispatcher 桥
    /// （fake_ip → 域名反查；dispatcher 侧签名 &IpAddr -> String）。
    #[test]
    fn fake_dns_engine_bridge_recovers_domain_from_fake_ip() {
        let cfg: xray_conf::app_config::FakeDnsConfig =
            serde_json::from_slice(br#"{"ipPool":"198.18.0.0/15"}"#).unwrap();
        let feature = FakeDnsFeature { holder: build_fake_dns_holder(&cfg).unwrap() };
        let engine = feature.engine();
        let ip = engine.get_fake_ip_for_domain("bridge.example.com")[0];

        let bridged = fake_dns_engine_bridge(engine);
        assert_eq!(
            bridged.get_domain_from_fake_dns(&ip),
            "bridge.example.com",
            "dispatcher-side engine must recover the domain"
        );
        assert_eq!(
            bridged.get_domain_from_fake_dns(&std::net::IpAddr::from([8, 8, 8, 8])),
            "",
            "non-fake IP yields empty string"
        );
    }

    /// GH #268：生产桥接必须转发池成员判定（Go `FakeDNSEngineRev0.IsIPInIPPool`），
    /// 否则映射被淘汰但 IP 仍在 fake 池时 `fakedns+others` 兜底永久失效。
    #[test]
    fn fake_dns_engine_bridge_forwards_pool_membership() {
        let cfg: xray_conf::app_config::FakeDnsConfig =
            serde_json::from_slice(br#"{"ipPool":"198.18.0.0/15"}"#).unwrap();
        let feature = FakeDnsFeature { holder: build_fake_dns_holder(&cfg).unwrap() };
        let engine = feature.engine();
        let ip = engine.get_fake_ip_for_domain("pool.example.com")[0];

        let bridged = fake_dns_engine_bridge(engine);
        assert!(
            bridged.is_ip_in_ip_pool(&ip),
            "in-pool fake IP must report true through the production bridge"
        );
        assert!(
            !bridged.is_ip_in_ip_pool(&std::net::IpAddr::from([8, 8, 8, 8])),
            "out-of-pool address must report false"
        );
    }

    /// GH #268 验收：池内但映射已丢失（LRU 淘汰）的 fake IP 仍能被内容嗅探的
    /// `fakedns+others` 兜底改写——桥接转发是这条 Go 恢复路径的前提。
    #[test]
    fn fake_dns_engine_bridge_reports_pool_membership_without_mapping() {
        let cfg: xray_conf::app_config::FakeDnsConfig =
            serde_json::from_slice(br#"{"ipPool":"198.18.0.0/15","poolSize":1}"#).unwrap();
        let feature = FakeDnsFeature { holder: build_fake_dns_holder(&cfg).unwrap() };
        let engine = feature.engine();
        let evicted = engine.get_fake_ip_for_domain("evicted.example.com")[0];
        // poolSize=1：再分配一次必然把上一条映射挤出 LRU（fake_ip 分配仍落在同池）。
        let _ = engine.get_fake_ip_for_domain("replacement.example.com");

        let bridged = fake_dns_engine_bridge(engine);
        assert_eq!(
            bridged.get_domain_from_fake_dns(&evicted),
            "",
            "evicted mapping must be gone (precondition of the fakedns+others path)"
        );
        assert!(
            bridged.is_ip_in_ip_pool(&evicted),
            "evicted fake IP must still be recognized as pool membership"
        );
    }

    #[test]
    fn policy_factory_returns_real_policy_feature() {
        register_all_features();
        let feat =
            registry::create_feature("policy", b"{}").expect("empty policy config should build");
        assert_eq!(feat.feature_name(), "policy");
        assert_ne!(feat.feature_name(), "simple", "should not be SimpleFeature");
    }

    #[test]
    fn policy_factory_parses_levels() {
        register_all_features();
        let json = br#"{
            "levels": {
                "0": {"handshake": 5, "conn_idle": 300, "uplink": 120, "downlink": 120},
                "5": {"handshake": 10, "buffer_size": 4096, "stats_user_uplink": true}
            },
            "system": {"stats_inbound_uplink": true}
        }"#;
        let feat =
            registry::create_feature("policy", json).expect("policy with levels should build");
        assert_eq!(feat.feature_name(), "policy");
        assert_ne!(feat.feature_name(), "simple");
    }
    /// bufferSize 单位与负值语义：KB→字节（×1024）；负值 → -1（无限制）。
    /// 对齐 Go infra/conf/policy.go:42-50。
    #[test]
    fn policy_level_buffer_size_kb_to_bytes_negative_means_unlimited() {
        let pl: xray_conf::app_config::PolicyLevel =
            serde_json::from_str(r#"{"buffer_size": 512}"#).unwrap();
        let p = policy_level_to_proto(&pl);
        assert_eq!(p.buffer.expect("buffer set").connection, 512 * 1024);

        let pl: xray_conf::app_config::PolicyLevel =
            serde_json::from_str(r#"{"buffer_size": -1}"#).unwrap();
        let p = policy_level_to_proto(&pl);
        assert_eq!(p.buffer.expect("buffer set").connection, -1);
    }

    #[test]
    fn observatory_factory_returns_real_observatory_feature() {
        register_all_features();
        let feat = registry::create_feature("observatory", b"{}")
            .expect("empty observatory config should build");
        assert_eq!(feat.feature_name(), "observatory");
        assert_ne!(feat.feature_name(), "simple");
    }

    #[test]
    fn observatory_factory_parses_config() {
        register_all_features();
        let json = br#"{
            "subject_outbound": "proxy1",
            "probe_url": "https://example.com/generate_204",
            "probe_interval": "30s"
        }"#;
        let feat =
            registry::create_feature("observatory", json).expect("observatory config should build");
        assert_eq!(feat.feature_name(), "observatory");
    }
    /// GH #463：负 probeInterval（如 "-1s" → 负 ns）在 factory 配置阶段拒收
    /// （ConfigInvalid 点名字段与值），不再经 `as u64` cast 成巨型 sleep。
    #[test]
    fn observatory_factory_rejects_negative_probe_interval() {
        register_all_features();
        let json = br#"{
            "subject_outbound": "proxy1",
            "probe_interval": "-1s"
        }"#;
        let err = match registry::create_feature("observatory", json) {
            Ok(_) => panic!("negative probe_interval must be rejected"),
            Err(e) => e,
        };
        let msg = format!("{err:?}");
        assert!(msg.contains("probe_interval"), "must name the field: {msg}");
        assert!(msg.contains("-1000000000"), "must name the value: {msg}");
    }

    /// bd z9ma：Go 标准键 `subjectSelector`（数组）+ `enableConcurrency` 经
    /// factory 落进 ObservatoryConfig；单值方言 `subjectOutbound` 兜底。
    #[test]
    fn observatory_factory_parses_go_subject_selector_and_concurrency() {
        use std::{any::Any, sync::Arc as StdArc};
        register_all_features();
        let json = br#"{
            "subjectSelector": ["proxy", "warp"],
            "enableConcurrency": true,
            "probeInterval": "30s"
        }"#;
        let feat =
            registry::create_feature("observatory", json).expect("observatory config should build");
        let any_arc: StdArc<dyn Any + Send + Sync> = feat;
        let f = StdArc::downcast::<xray_app_observatory::ObservatoryFeature>(any_arc)
            .expect("feature is ObservatoryFeature");
        let cfg = f.observer().config();
        assert_eq!(cfg.subject_selector, vec!["proxy".to_string(), "warp".to_string()]);
        assert!(cfg.enable_concurrency);
        // GH #512：probe_interval 单位 = 纳秒（Go proto int64 ns）。
        assert_eq!(cfg.probe_interval, 30_000_000_000);

        // 单值方言兜底：Go 数组键缺失时取 subjectOutbound 单值。
        let feat2 = registry::create_feature("observatory", br#"{"subjectOutbound": "p1"}"#)
            .expect("legacy dialect should build");
        let any_arc2: StdArc<dyn Any + Send + Sync> = feat2;
        let f2 = StdArc::downcast::<xray_app_observatory::ObservatoryFeature>(any_arc2)
            .expect("feature is ObservatoryFeature");
        assert_eq!(f2.observer().config().subject_selector, vec!["p1".to_string()]);
        assert!(!f2.observer().config().enable_concurrency);
    }
    /// bd z9ma：burst factory 同样消费 Go `subjectSelector` 数组（单值方言兜底）。
    #[test]
    fn burst_factory_parses_go_subject_selector() {
        use std::{any::Any, sync::Arc as StdArc};
        register_all_features();
        let json = br#"{
            "subjectSelector": ["a", "b"],
            "pingConfig": {"destination": "http://127.0.0.1:1/"}
        }"#;
        let feat = registry::create_feature("burstObservatory", json)
            .expect("burst observatory config should build");
        let any_arc: StdArc<dyn Any + Send + Sync> = feat;
        let f = StdArc::downcast::<xray_app_observatory::BurstObservatoryFeature>(any_arc)
            .expect("feature is BurstObservatoryFeature");
        // start 走 selector 闭包——间接验证：非空 subject 不再是空 no-op。
        // 直接断言内部列表不可行（私有字段），以 start 行为收口。
        let err = f.start().expect_err("without executor injection start must fail");
        assert!(
            matches!(
                err,
                xray_features::FeatureError::StartFailed { name: "burstObservatory", .. }
            ),
            "non-empty selector must reach executor check, got: {err:?}"
        );
    }

    /// bd bqb28：`pingConfig` 缺失 = Go `BurstObservatoryConfig.Build` 硬错 →
    /// factory 建 Feature 即失败（拒启），错误含缺失字段名。
    #[test]
    fn burst_factory_rejects_missing_ping_config() {
        register_all_features();
        let json = br#"{"subjectSelector": ["a", "b"]}"#;
        let err = match registry::create_feature("burstObservatory", json) {
            Ok(_) => panic!("missing pingConfig must be rejected"),
            Err(e) => e,
        };
        assert!(
            format!("{err:?}").contains("pingConfig"),
            "error must name the missing field, got: {err:?}"
        );
    }

    /// bd f23r：factory 阶段不注入 IO——`init_dependencies` 接到
    /// `DepBag` 后才注入；subject_selector 非空时 start 会 fail-fast（返
    /// StartFailed）直到 IO 就绪。
    #[test]
    fn observatory_factory_does_not_inject_io_at_construction() {
        register_all_features();
        let json = br#"{"subject_outbound": "proxy1", "probe_interval": "30s"}"#;
        let feat =
            registry::create_feature("observatory", json).expect("observatory config should build");
        // factory 仅构造 ObservatoryFeature，IO 在 init_dependencies 阶段注入。
        // start 阶段（无 IO + subject_selector 非空）必返 StartFailed。
        let err = feat.start().expect_err("start must fail without IO injection");
        assert!(
            matches!(err, xray_features::FeatureError::StartFailed { name: "observatory", .. }),
            "expected StartFailed, got: {err:?}"
        );
    }

    /// bd f23r + GH #497：Instance 装配路径——`init_dependencies(DepBag)` 只注入
    /// selector（不再偷偷造直连 executor），start 必须 StartFailed 点名缺
    /// tag-aware executor；显式 `set_io(selector, executor)` 后 start 成功。
    #[tokio::test]
    async fn observatory_init_dependencies_wires_selector_and_requires_tag_aware_executor() {
        use std::{any::Any, sync::Arc as StdArc};

        use xray_app_observatory::{NoopOutboundSelector, ProbeExecutor, ProbeResult};
        use xray_features::{DepBag, OutboundTagSelector};

        register_all_features();
        let json =
            br#"{"subject_outbound": "node1", "probe_url": "http://127.0.0.1:1/", "probe_interval": "60s"}"#;
        let feat =
            registry::create_feature("observatory", json).expect("observatory config should build");

        // 构造一个简单 backend——返回固定 tag 列表。
        struct EchoBackend;
        impl OutboundTagSelector for EchoBackend {
            fn select_by_prefix(&self, p: &[String]) -> Vec<String> {
                p.to_vec()
            }
        }
        let bag = DepBag::new()
            .with_outbound_selector(StdArc::new(EchoBackend) as StdArc<dyn OutboundTagSelector>);
        feat.init_dependencies(&bag).expect("dependency injection should succeed");
        // GH #497：只注 selector 时 start 必须 fail-fast，不得回退直连探测。
        let err = feat.start().expect_err("start must fail without tag-aware executor");
        assert!(
            matches!(err, xray_features::FeatureError::StartFailed { name: "observatory", .. }),
            "expected StartFailed, got: {err:?}"
        );

        struct DummyExecutor;
        impl ProbeExecutor for DummyExecutor {
            fn probe(&self, _tag: &str) -> ProbeResult {
                ProbeResult { alive: true, delay: 1, last_error_reason: String::new() }
            }
        }
        let any_arc: StdArc<dyn Any + Send + Sync> = feat;
        let f = StdArc::downcast::<xray_app_observatory::ObservatoryFeature>(any_arc)
            .expect("feature is ObservatoryFeature");
        f.set_io(
            StdArc::new(NoopOutboundSelector::new(vec!["node1".to_string()])),
            StdArc::new(DummyExecutor),
        );
        f.start().expect("start should succeed after explicit set_io executor");
    }

    #[test]
    fn metrics_factory_returns_real_metrics_feature() {
        register_all_features();
        // c1mg：tag/listen 双空 fail-closed（Go infra/conf/metrics.go 同构）
        assert!(registry::create_feature("metrics", b"{}").is_err());
        let feat = registry::create_feature("metrics", br#"{"listen": "127.0.0.1:0"}"#)
            .expect("metrics with listen should build");
        assert_eq!(feat.feature_name(), "metrics");
        assert_ne!(feat.feature_name(), "simple");
    }

    #[test]
    fn metrics_factory_parses_config() {
        register_all_features();
        let json = br#"{"listen": "127.0.0.1:9100"}"#;
        let feat = registry::create_feature("metrics", json).expect("metrics config should build");
        assert_eq!(feat.feature_name(), "metrics");
    }

    /// bd 2bmns G-6：`metrics.tags` 是 Rust 扩展，但曝光层没有 per-tag 过滤面 →
    /// 配了即拒启（此前解析后静默丢弃）。
    #[test]
    fn metrics_factory_rejects_unsupported_tags() {
        register_all_features();
        let err = registry::create_feature(
            "metrics",
            br#"{"listen": "127.0.0.1:9100", "tags": ["inbound-a"]}"#,
        )
        .map(|_| ())
        .expect_err("metrics.tags must be rejected");
        assert!(err.to_string().contains("metrics.tags"), "unexpected error: {err}");

        // 空数组 = 未配置（不误伤只写 `"tags": []` 的配置）。
        registry::create_feature("metrics", br#"{"listen": "127.0.0.1:9102", "tags": []}"#)
            .expect("empty tags must build");
    }

    /// GH #512：probeInterval 差分对拍——合法 Go duration 全集按**纳秒**落进
    /// config（Go proto 即 ns，旧实现 ms + 亚毫秒凑 1ms 丢失精度）；非法输入
    /// 必须 ConfigInvalid 拒启，不再静默换 10s 默认。
    #[test]
    fn observatory_probe_interval_go_duration_parity() {
        use std::{any::Any, sync::Arc as StdArc};

        register_all_features();
        let build = |s: &str| {
            let json = format!(r#"{{"subjectOutbound": "p1", "probeInterval": "{s}"}}"#);
            match registry::create_feature("observatory", json.as_bytes()) {
                Ok(feat) => {
                    let any_arc: StdArc<dyn Any + Send + Sync> = feat;
                    let f = StdArc::downcast::<xray_app_observatory::ObservatoryFeature>(any_arc)
                        .expect("feature is ObservatoryFeature");
                    f.observer().config().probe_interval
                },
                Err(e) => panic!("valid Go duration {s:?} must build, got: {e}"),
            }
        };
        // 与 Go time.ParseDuration 对拍（crates/xray-common/src/go_duration.rs
        // 的单元测试含全集向量；此处钉 factory 接线 + ns 单位）。
        assert_eq!(build("30s"), 30_000_000_000);
        assert_eq!(build("1m30s"), 90_000_000_000);
        assert_eq!(build("500us"), 500_000, "亚毫秒精度保留（Go proto = ns）");
        assert_eq!(build("1.5ms"), 1_500_000);
        // GH #463：负值（如 "-1s"）解析层 parity 钉在 xray-common
        // go_duration.rs 单测（`parse_duration_ns("-1s") == Some(-1e9)`），
        // 但 factory 配置策略改为拒收——见
        // observatory_factory_rejects_negative_probe_interval。
        assert_eq!(build("0"), 0, "显式 0 = 未配置，调度边界走 10s 默认");
    }

    /// GH #512：非法 probeInterval = 配置硬错（拒启），不静默回落默认。
    #[test]
    fn observatory_probe_interval_rejects_invalid_input() {
        register_all_features();
        for bad in ["abc", "1m30", " 30s", "30s ", "1.5", "1x", ""] {
            let json = format!(r#"{{"subjectOutbound": "p1", "probeInterval": "{bad}"}}"#);
            let err = match registry::create_feature("observatory", json.as_bytes()) {
                Ok(_) => panic!("malformed probeInterval {bad:?} must be a config error"),
                Err(e) => e,
            };
            assert!(
                matches!(
                    err,
                    xray_features::FeatureError::ConfigInvalid { name: "observatory", .. }
                ),
                "expected ConfigInvalid for {bad:?}, got: {err:?}"
            );
        }
    }

    /// log 配置块解析（bd 4uu，对齐 Go infra/conf/log.go Build 语义）。
    #[test]
    fn log_factory_parses_full_config() {
        use xray_app_log::{LogFormat, LogType, SeverityLevel};

        let json = br#"{
            "loglevel": "debug",
            "access": "/tmp/access.log",
            "error": "none",
            "dnsLog": true,
            "maskAddress": "half",
            "format": "json"
        }"#;
        let json_cfg: xray_conf::app_config::LogConfig =
            serde_json::from_slice(json).expect("log config should parse");
        let cfg = build_log_config(&json_cfg);
        assert_eq!(cfg.error_log_level, SeverityLevel::Debug);
        assert_eq!(cfg.access_log_type, LogType::File);
        assert_eq!(cfg.access_log_path, "/tmp/access.log");
        assert_eq!(cfg.error_log_type, LogType::None);
        assert!(cfg.enable_dns_log);
        assert_eq!(cfg.mask_address, "half");
        assert_eq!(cfg.format, LogFormat::Json);
    }

    /// 缺省 log 块字段：log 块存在时 access/error 缺省 Console（Go Build 语义），
    /// loglevel 缺省 Warning，format 缺省 Console。
    #[test]
    fn log_factory_defaults_when_log_block_present() {
        use xray_app_log::{LogFormat, LogType, SeverityLevel};

        let json_cfg: xray_conf::app_config::LogConfig = serde_json::from_slice(b"{}").unwrap();
        let cfg = build_log_config(&json_cfg);
        assert_eq!(cfg.access_log_type, LogType::Console);
        assert_eq!(cfg.error_log_type, LogType::Console);
        assert_eq!(cfg.error_log_level, SeverityLevel::Warning);
        assert_eq!(cfg.format, LogFormat::Console);
    }

    /// loglevel=none：error 与 access 双双关闭（Go log.go:57-59）。
    #[test]
    fn log_factory_loglevel_none_disables_both() {
        use xray_app_log::LogType;

        let json_cfg: xray_conf::app_config::LogConfig =
            serde_json::from_slice(br#"{"loglevel": "none"}"#).unwrap();
        let cfg = build_log_config(&json_cfg);
        assert_eq!(cfg.error_log_type, LogType::None);
        assert_eq!(cfg.access_log_type, LogType::None);
    }

    /// log factory 从 JSON 字节构建 LogFeature 并 start（log 块真实生效链路）。
    #[test]
    fn log_factory_builds_feature_from_json() {
        register_all_features();
        let feat = registry::create_feature("log", br#"{"loglevel": "warning"}"#)
            .expect("log config should build");
        assert_eq!(feat.feature_name(), "log");
    }

    #[test]
    fn all_kinds_are_unique() {
        let mut all: Vec<&str> = Vec::new();
        all.extend(APP_KINDS);
        all.extend(PROXY_INBOUND_KINDS);
        all.extend(TUN_KINDS);
        all.extend(PROXY_OUTBOUND_KINDS);
        let mut sorted = all.clone();
        sorted.sort();
        sorted.dedup();
        // "dns", "blackhole", "loopback" 出现在多个列表中是正常的（不同上下文）
        // 只检查同一个列表内无重复
        for list in &[APP_KINDS, PROXY_INBOUND_KINDS, PROXY_OUTBOUND_KINDS] {
            let mut seen = std::collections::HashSet::new();
            for &k in *list {
                assert!(seen.insert(k), "duplicate kind in same list: {k}");
            }
        }
    }
}
