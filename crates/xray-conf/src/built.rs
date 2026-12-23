//! # 构建产物
//!
//! 对应 Go `infra/conf.Config.Build()` 的输出。Go 端返回 `*core.Config`（prost），
//! App/Inbound/Outbound 各项是 `*serial.TypedMessage`。Rust 端绕过 prost 中间层：
//!
//! - 每个 entry 直接持有 **JSON 字节**（`data`）+ **种类键**（`kind`）
//! - 由调用方（`Instance::new`，见 k5v 任务）根据 `kind` 查询 `FeatureFactory` 注册表
//! - factory 内部 `serde_json::from_slice` 解码为对应 crate 的 strong-typed Config
//!
//! ## 设计理由（vs prost Any 中间层）
//!
//! 1. **避免循环依赖**：xray-conf 不依赖具体 crate，无法生成 prost Any.bytes
//! 2. **零反射**：Rust 没有 Go reflect.TypeOf 跨 crate 类型分发，所以走注册表
//! 3. **YAGNI**： prost Any.value 与 JSON bytes 同构（都是序列化字节），跳过 prost 编码步骤
//!
//! ## kind 命名约定
//!
//! - `apps[i].kind`：app 字段名（`"log"` / `"routing"` / `"dns"` / `"policy"` / `"api"` /
//!   `"metrics"` / `"stats"` / `"fakeDns"` / `"observatory"` / `"burstObservatory"` / `"version"` /
//!   `"geodata"`）
//! - `inbounds[i].kind`：协议名（`"vless"` / `"vmess"` / `"socks"` / `"freedom"` / ...）
//! - `outbounds[i].kind`：协议名（同上）
//!
//! 注：顶层 `reverse` 字段在 Go 中已 `PrintRemovedFeatureError`（removed feature），
//! Rust 端 `Config::build()` 遇 `reverse` 同样返回 `ConfError::Removed` 硬报错。

use serde_json::Value;

use crate::{
    config::{Config, MultiplexConfig},
    error::{ConfError, Result},
    outbound_security::{validate_outbound_flat_format, validate_outbound_transport_security},
};

/// VLESS/VMess `settings.multiplex` 的解析结果（区分「键缺失」与「显式关闭」）。
pub(crate) enum SettingsMultiplex {
    /// 未配置或 `null`：走 legacy 顶层 `mux` 兼容路径。
    Absent,
    /// 键在场且两池皆 0（Go `NormalizeConfig` 返回 nil）：显式关闭 mux（覆盖 legacy）。
    Disabled,
    /// 规范化后的新 schema 配置。
    Enabled(MultiplexConfig),
}

/// 解析 VLESS/VMess `settings.multiplex`（Go `infra/conf.MultiplexConfig.Build` +
/// `NormalizeConfig`）。非 VLESS/VMess 忽略该键（Go 仅这两族解析 Multiplex）。
pub(crate) fn parse_settings_multiplex(
    protocol: &str,
    settings: Option<&Value>,
) -> std::result::Result<SettingsMultiplex, String> {
    if !(protocol.eq_ignore_ascii_case("vless") || protocol.eq_ignore_ascii_case("vmess")) {
        return Ok(SettingsMultiplex::Absent);
    }
    let Some(mp) = settings.and_then(|s| s.get("multiplex")) else {
        return Ok(SettingsMultiplex::Absent);
    };
    if mp.is_null() {
        return Ok(SettingsMultiplex::Absent);
    }
    let parsed: MultiplexConfig = serde_json::from_value(mp.clone())
        .map_err(|e| format!("outbound settings.multiplex: {e}"))?;
    match parsed.normalize()? {
        Some(normalized) => Ok(SettingsMultiplex::Enabled(normalized)),
        None => Ok(SettingsMultiplex::Disabled),
    }
}

/// 单个构建产物条目：种类键 + JSON 字节。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltEntry {
    /// 种类键（字段名/协议名），用于查询 `FeatureFactory` 注册表。
    pub kind: String,
    /// JSON 序列化字节，由 factory 反序列化为 strong-typed Config。
    pub data: Vec<u8>,
}

/// 入站构建条目：携带 tag 与监听信息，方便上层 dispatcher 注册 handler。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltInbound {
    /// 入站公共条目（kind = 协议名，data = settings JSON）。
    pub entry: BuiltEntry,
    /// 入站 tag，路由匹配与日志关联。
    pub tag: String,
    /// 监听端口集合（PortList 全部 range 按闭区间展开，保序；UDS/tun 为空）。
    ///
    /// 一个逻辑入站 = 一份共享配置 + 多个监听端口（Go `AlwaysOnInboundHandler`
    /// 每端口一个 worker、同 tag）：端口不是独立入站，运行时按本集合起多个
    /// listener、共用一个 slot。
    pub ports: Vec<u16>,
    /// 监听地址（IP / Domain 字符串）。
    pub listen: Option<String>,
    /// streamSettings 子对象（TLS/WS/gRPC 等），原样透传给传输层。
    pub stream_settings_json: Option<Value>,
    /// sniffing 子对象，原样透传。
    pub sniffing_json: Option<Value>,
}

/// 出站构建条目：携带 tag 与 sendThrough。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltOutbound {
    /// 出站公共条目（kind = 协议名，data = settings JSON）。
    pub entry: BuiltEntry,
    /// 出站 tag，路由匹配与链式代理。
    pub tag: String,
    /// sendThrough（绑定本端 IP）。
    pub send_through: Option<String>,
    /// streamSettings 子对象。
    pub stream_settings_json: Option<Value>,
    /// proxySettings（链式代理）子对象。
    pub proxy_settings_json: Option<Value>,
    /// mux 子对象。
    pub mux_json: Option<Value>,
    /// 出站目标解析策略（JSON `targetStrategy`，Go `OutboundDetourConfig.TargetStrategy`）。
    ///
    /// 原样字符串；合法性已在 [`Config::build`] 校验（对齐 Go
    /// `infra/conf/xray.go:257-282` Build 时的 switch + 硬报错），
    /// 枚举转换由消费端（`xray-core`）完成。
    pub target_strategy: Option<String>,
}

/// 顶层配置构建产物，对应 Go `*core.Config`（prost）。
#[derive(Debug, Default, Clone)]
pub struct BuiltConfig {
    /// App 列表：日志/路由/DNS/policy/...
    pub apps: Vec<BuiltEntry>,
    /// 入站列表。
    pub inbounds: Vec<BuiltInbound>,
    /// 出站列表。
    pub outbounds: Vec<BuiltOutbound>,
}

impl BuiltConfig {
    /// 入站数量。
    pub fn inbound_count(&self) -> usize {
        self.inbounds.len()
    }

    /// 出站数量。
    pub fn outbound_count(&self) -> usize {
        self.outbounds.len()
    }

    /// App 数量。
    pub fn app_count(&self) -> usize {
        self.apps.len()
    }
}

impl Config {
    /// 把解析后的 [`Config`] 构建为 [`BuiltConfig`]。
    ///
    /// 对应 Go `infra/conf.Config.Build()`。每个非空字段产生一个 [`BuiltEntry`]，
    /// 入/出站每条产生一个 [`BuiltInbound`] / [`BuiltOutbound`]。
    ///
    /// # 错误
    ///
    /// - [`ConfError::Removed`]：使用了全局 `transport` 字段（Go `xray.go:624-626`
    ///   PrintRemovedFeatureError）或顶层 `reverse` 字段（`xray.go:569-571`）。
    /// - [`ConfError::Build`]：JSON 字段序列化失败（极少见，因字段已成功解析）。
    pub fn build(&self) -> Result<BuiltConfig> {
        // bd 5x41/1c4z：三级严格度硬错的执行点。Go 在 decode 后、Build 前跑
        // `PostProcessConfigureFile`（allowInsecure / 已移除 transport / hysteria
        // version 等硬错都在该链触发）。Rust 的 lint 注册表此前仅测试调用
        // （生产死代码），而 build() 是所有配置的唯一生产 funnel（xray-cli
        // run.rs `load_first_config` → `Config::build`），故在此自举内置阶段
        // （register_builtin_stages 按名跳过已注册项，幂等）并执行。
        //
        // 阶段回调是**写回型**（FakeDNS 默认池填充），故在克隆体上跑后必须由产物侧
        // 读**该克隆体**（bd j9rn3）：此前把克隆体丢掉、继续读原始 `self`，注入结果
        // 全丢——`dns.servers:["fakedns"]` 而无 `fakeDns` 块时产物缺 fakeDns app，
        // DNS 照常返回 240/4 假 IP 但无反向映射，连接全失败且零日志。
        crate::init::register_builtin_stages();
        let mut staged = self.clone();
        crate::lint::post_process(&mut staged)?;
        staged.build_staged()
    }

    /// [`Config::build`] 的后半程：读已完成 lint 阶段的配置（注入已回写）。
    fn build_staged(&self) -> Result<BuiltConfig> {
        // Go xray.go:532-536：Build 第一步注入 env，先于后续 env:VAR 值展开。
        // SAFETY: build_config 在进程启动早期、工作线程/异步 runtime 创建之前
        // 单次调用，与 Go os.Setenv（xray.go:534）语义对齐；无并发 env 访问窗口。
        if let Some(env) = &self.env {
            for (key, value) in env {
                unsafe { std::env::set_var(key, value) };
            }
        }
        if self.uses_deprecated_transport() {
            // Go infra/conf/xray.go:624-626：Global transport config 已移除。
            return Err(ConfError::Removed {
                feature: "Global transport config",
                migrate: "streamSettings in inbounds and outbounds",
            });
        }

        // Go infra/conf/xray.go: `c.Reverse != nil` → PrintRemovedFeatureError 硬报错。
        if self.reverse.is_some() {
            return Err(ConfError::Removed {
                feature: r#""legacy reverse""#,
                migrate: r#""VLESS Reverse Proxy""#,
            });
        }
        let mut out = BuiltConfig::default();

        // App 字段：保持 Go 中的处理顺序，方便后续 Instance::new 注册 essentialFeatures。
        // reverse 已在 build() 开头报 `ConfError::Removed`（Go v26 已移除该 feature）。

        macro_rules! push_app {
            ($field:expr, $kind:literal) => {
                if let Some(v) = $field.as_ref() {
                    out.apps.push(BuiltEntry {
                        kind: $kind.to_string(),
                        data: serde_json::to_vec(v).map_err(|e| ConfError::Build {
                            what: $kind,
                            message: e.to_string(),
                        })?,
                    });
                }
            };
        }
        push_app!(self.log, "log");
        push_app!(self.routing, "routing");
        push_app!(self.dns, "dns");
        push_app!(self.policy, "policy");
        push_app!(self.api, "api");
        push_app!(self.metrics, "metrics");
        push_app!(self.stats, "stats");
        // reverse 在 Go v26 已移除，见 build() 开头的 ConfError::Removed 检查。
        push_app!(self.fake_dns, "fakeDns");
        push_app!(self.observatory, "observatory");
        push_app!(self.burst_observatory, "burstObservatory");
        push_app!(self.version, "version");
        push_app!(self.geodata, "geodata");

        // Inbounds
        for ib in &self.inbound_configs {
            let data = match ib.settings.as_ref() {
                Some(v) => serde_json::to_vec(v).map_err(|e| ConfError::Build {
                    what: "inbound.settings",
                    message: e.to_string(),
                })?,
                None => Vec::new(),
            };
            // PortList 全部 range 按闭区间展开为**一个**逻辑入站的端口集合
            //（对齐 Go multi-port 监听：同 tag 下每端口一个 worker，不拆成多条）。
            let ports: Vec<u16> = match &ib.port {
                Some(pl) => pl.0.iter().flat_map(|r| r.start..=r.end).collect(),
                None => vec![],
            };
            // 6k4h：UDS/tun 协议可无端口（tun 用网络接口而非 socket，UDS 走 listen
            // 域套接字路径）。Go xray.go:140-168 对 tun/ListenOn 域套接字分支豁免。
            let listen_is_uds = ib
                .listen
                .as_ref()
                .map(|a| {
                    let d = a.0.as_str();
                    d.starts_with('/') || d.starts_with('@')
                })
                .unwrap_or(false);
            let portless_ok = ib.protocol.eq_ignore_ascii_case("tun") || listen_is_uds;
            if ports.is_empty() && !portless_ok {
                return Err(ConfError::Build {
                    what: "inbound.port",
                    message: format!(
                        "inbound '{}' has no port (UDS/tun: set 'listen' to a domain-socket path or protocol='tun')",
                        ib.tag
                    ),
                });
            }
            // 一条配置 = 一个 BuiltInbound（UDS/tun 无端口时 ports 为空，上层按
            // listen 形态接管）。
            out.inbounds.push(BuiltInbound {
                entry: BuiltEntry { kind: ib.protocol.clone(), data },
                tag: ib.tag.clone(),
                ports,
                listen: ib.listen.as_ref().map(|a| a.0.clone()),
                stream_settings_json: ib.stream_settings.clone(),
                sniffing_json: ib
                    .sniffing
                    .as_ref()
                    .map(|s| serde_json::to_value(s).unwrap_or(Value::Null)),
            });
        }

        // Outbounds
        for ob in &self.outbound_configs {
            let data = match ob.settings.as_ref() {
                Some(v) => serde_json::to_vec(v).map_err(|e| ConfError::Build {
                    what: "outbound.settings",
                    message: e.to_string(),
                })?,
                None => Vec::new(),
            };
            if let Some(s) = ob.target_strategy.as_deref() {
                if !is_valid_target_strategy(s) {
                    return Err(ConfError::Build {
                        what: "outbound.targetStrategy",
                        message: format!("unsupported target domain strategy: {s}"),
                    });
                }
            }
            // transportLayer 代理门控（bd enk，Go infra/conf/xray.go:244-252 + 316-327）：
            let (stream_settings_json, proxy_settings_json) =
                normalize_outbound_proxy(ob.stream_settings.as_ref(), ob.proxy_settings.as_ref())?;
            // Go 5780f0df + 4bcc8d55：六族出站 settings 带 vnext/servers 键 →
            // `PrintRemovedFeatureError` 同文硬错（flat 形态继续可用）。
            validate_outbound_flat_format(&ob.protocol, ob.settings.as_ref())?;
            // 明文出站禁令（d7fa2076，对应 Go infra/conf/xray.go:245-266）：
            // vless encryption=none 或 trojan 无 TLS 且目标非私网时报错。
            validate_outbound_transport_security(
                &ob.protocol,
                &data,
                stream_settings_json.as_ref(),
            )?;
            // 7a229698 / e17392a9：VLESS/VMess `settings.multiplex` 新面（新键
            // maxInnerConns/xudpMaxInnerConns/maxReuseTimes/xudpMaxReuseTimes）；
            // 校验失败 = 启动硬错（负值/非法 xudpProxyUDP443）。
            let settings_multiplex =
                parse_settings_multiplex(&ob.protocol, ob.settings.as_ref())
                    .map_err(|message| ConfError::Build { what: "outbound.multiplex", message })?;
            // D1=b：顶层 legacy `mux` 继续生效（不静默去 mux），但打 deprecated 警告。
            if ob.mux.is_some() {
                tracing::warn!(
                    target: "xray_conf",
                    tag = %ob.tag,
                    r#"The legacy "mux" setting is deprecated; use "settings.multiplex" for VLESS or VMess outbounds. It is still honored for compatibility."#
                );
            }
            // `settings.multiplex` 在场即覆盖 legacy（Go 新面唯一入口；Rust 保留
            // legacy 兼容）。新形态 JSON 用 Go 新键，运行期 `xray-core` 按键识别。
            let mux_json = match &settings_multiplex {
                SettingsMultiplex::Enabled(mp) => Some(serde_json::to_value(mp).map_err(|e| {
                    ConfError::Build { what: "outbound.multiplex", message: e.to_string() }
                })?),
                SettingsMultiplex::Disabled => None,
                SettingsMultiplex::Absent => {
                    ob.mux.as_ref().map(|m| serde_json::to_value(m).unwrap_or(Value::Null))
                },
            };
            // 35805f93（Go `infra/conf/xray.go:376-379`）：XHTTP（splithttp/xhttp）
            // 与 VLESS Multiplex 同开时告警不拦截（文案逐字对齐 Go）。新面按
            // Go `MaxInnerConns != 0`；legacy 面按本仓判据 `enabled && concurrency >= 0`。
            let multiplex_over_xhttp = match &settings_multiplex {
                SettingsMultiplex::Enabled(mp) => mp.max_inner_conns != 0,
                SettingsMultiplex::Disabled => false,
                SettingsMultiplex::Absent => {
                    ob.mux.as_ref().is_some_and(|m| m.enabled && m.concurrency >= 0)
                },
            };
            if ob.protocol.eq_ignore_ascii_case("vless")
                && multiplex_over_xhttp
                && is_xhttp_stream_settings(stream_settings_json.as_ref())
            {
                tracing::warn!(
                    target: "xray_conf",
                    "ATTENTION: Using VLESS Multiplex over XHTTP XMUX"
                );
            }
            out.outbounds.push(BuiltOutbound {
                entry: BuiltEntry { kind: ob.protocol.clone(), data },
                tag: ob.tag.clone(),
                send_through: ob.send_through.clone(),
                stream_settings_json,
                proxy_settings_json,
                mux_json,
                target_strategy: ob.target_strategy.clone(),
            });
        }

        Ok(out)
    }
}

/// 校验 `targetStrategy` 字符串合法性（大小写不敏感）。
///
/// 对应 Go `infra/conf/xray.go:257-282`：`strings.ToLower` switch 的 11 个合法值
/// + 空串（等价 AsIs），其余 Build 硬报错。枚举转换在消费端完成（见
///   `xray_core::outbound::parse_target_strategy`）。
fn is_valid_target_strategy(s: &str) -> bool {
    matches!(
        s.to_lowercase().as_str(),
        "" | "asis"
            | "useip"
            | "useipv4"
            | "useipv6"
            | "useipv4v6"
            | "useipv6v4"
            | "forceip"
            | "forceipv4"
            | "forceipv6"
            | "forceipv4v6"
            | "forceipv6v4"
    )
}

/// streamSettings 是否 XHTTP（Go `StreamSettings.ProtocolName == "xhttp"`）。
/// 本仓接受 `xhttp`/`splithttp` 两种写法；`method` 优先于 `network`（与
/// `check_stream_strictness` 及 Go `transport_internet.go:85-88` 同序）。
fn is_xhttp_stream_settings(ss: Option<&Value>) -> bool {
    let net =
        ss.and_then(|s| s.get("method").or_else(|| s.get("network"))).and_then(|v| v.as_str());
    matches!(net.map(str::to_ascii_lowercase).as_deref(), Some("xhttp" | "splithttp"))
}

/// proxySettings/streamSettings 的代理门控归一化（bd enk）。
///
/// 对应 Go `infra/conf/xray.go`：
/// - `checkChainProxyConfig`（:244-252）：`proxySettings.tag` 与 `sockopt.dialerProxy` 同时非空 →
///   Build 硬报错（warning 级）。
/// - transportLayer 注入（:316-327）：`transportLayer: true` 时把 tag 注入
///   `sockopt.dialerProxy`（sockopt/streamSettings 不存在则创建），并清空 proxySettings（应用层链路
///   → transport 层代理）。
fn normalize_outbound_proxy(
    stream_settings: Option<&Value>,
    proxy_settings: Option<&Value>,
) -> Result<(Option<Value>, Option<Value>)> {
    let Some(ps) = proxy_settings else {
        return Ok((stream_settings.cloned(), proxy_settings.cloned()));
    };
    let tag = ps.get("tag").and_then(|v| v.as_str()).unwrap_or("");
    // 冲突检查（Go xray.go:248-250）。
    let dialer_proxy = stream_settings
        .and_then(|s| s.get("sockopt"))
        .and_then(|s| s.get("dialerProxy"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !tag.is_empty() && !dialer_proxy.is_empty() {
        return Err(ConfError::Build {
            what: "outbound.proxySettings",
            message: "proxySettings.tag is conflicted with sockopt.dialerProxy".to_string(),
        });
    }
    // transportLayer 注入（Go xray.go:316-327）。JSON key 为 `transportLayer`
    //（Go infra/conf/transport_internet.go:2251）。
    if !ps.get("transportLayer").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Ok((stream_settings.cloned(), proxy_settings.cloned()));
    }
    let mut ss = match stream_settings.cloned() {
        Some(v) if v.is_object() => v,
        _ => serde_json::json!({}),
    };
    let obj = ss.as_object_mut().expect("guarded to object");
    let sockopt = obj.entry("sockopt").or_insert_with(|| serde_json::json!({}));
    if let Some(so) = sockopt.as_object_mut() {
        so.insert("dialerProxy".to_string(), Value::String(tag.to_string()));
    }
    Ok((Some(ss), None))
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    /// cfg.build() 走 lint 后处理 stages + 进程 env 注入；与 lint::tests::TEST_LOCK
    /// 共用一把串行化所有 build() 测试——bd 5x41 同族，CI run 35087312070
    /// macOS 并行下未持锁的 built.rs::build_apps_have_correct_kinds 踩到
    /// registry 残留 Boom 阶段炸 "rejected by postprocessing stage boom: kaboom"。
    /// 锁内重置注册表并装回内置 stages（serial.rs:502 先例），单测试一行收编。
    fn registry_lock() -> parking_lot::MutexGuard<'static, ()> {
        let g = crate::lint::tests::TEST_LOCK.lock();
        crate::lint::clear_stages();
        crate::init::register_builtin_stages();
        g
    }

    /// 测试用 tracing 捕获器：记录 ≤WARN 级别事件的 `field=value` 文本。
    #[derive(Clone, Default)]
    struct WarnCapture(std::sync::Arc<parking_lot::Mutex<Vec<String>>>);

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
            self.0.lock().push(v.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    const MINIMAL_CONFIG: &str = r#"{
        "inbounds": [
            {
                "protocol": "vless",
                "port": 443,
                "listen": "0.0.0.0",
                "settings": { "clients": [] },
                "tag": "vless-in",
                "streamSettings": { "network": "tcp" },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
            }
        ],
        "outbounds": [
            { "protocol": "freedom", "tag": "direct" },
            { "protocol": "vless", "tag": "proxy",
              "settings": { "address": "127.0.0.1", "port": 443 } }
        ],
        "routing": { "rules": [] },
        "log": { "loglevel": "warning" }
    }"#;

    #[test]
    fn build_injects_env_vars() {
        // 锁序：先 ENV 后 TEST（与其它测试一致 TEST→ENV/单锁无嵌套；此处 ENV 优先
        // 因 env 注入在 build 内读，TEST 锁期间 registry 重置不影响 env 行为）。
        let _g = ENV_LOCK.lock();
        let _r = registry_lock();
        let probe = "XRAY_CONF_BUILD_ENV_PROBE";
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe { std::env::remove_var(probe) };

        let cfg =
            Config::from_json_str(r#"{ "env": { "XRAY_CONF_BUILD_ENV_PROBE": "injected" } }"#)
                .unwrap();
        cfg.build().expect("build must succeed");

        assert_eq!(std::env::var(probe).as_deref(), Ok("injected"));
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe { std::env::remove_var(probe) };
    }

    #[test]
    fn build_minimal_config_counts() {
        let _g = registry_lock();
        let cfg = Config::from_json_str(MINIMAL_CONFIG).expect("parse");
        let built = cfg.build().expect("build");
        // log + routing = 2 apps
        assert_eq!(built.app_count(), 2);
        assert_eq!(built.inbound_count(), 1);
        assert_eq!(built.outbound_count(), 2);
    }

    /// bd bx7my：udf 注册表是**追加**语义（同名不去重），而 `build()` 每次自举内置
    /// 阶段——幂等靠 `register_builtin_stages` 按名跳过，连续 build 后阶段表必须恒定
    /// （旧本地实现是 `map[k] = v` 同名覆盖）。
    #[test]
    fn repeated_build_does_not_grow_stage_table() {
        let _g = registry_lock();
        crate::lint::clear_stages();
        let cfg = Config::from_json_str(MINIMAL_CONFIG).expect("parse");
        for round in 1..=5 {
            cfg.build().expect("build");
            assert_eq!(
                crate::lint::registered_stages(),
                vec!["FakeDNS", "Validation"],
                "第 {round} 次 build 后阶段表必须仍是两项"
            );
        }
    }

    #[test]
    fn build_apps_have_correct_kinds() {
        let _g = registry_lock();
        let cfg = Config::from_json_str(MINIMAL_CONFIG).unwrap();
        let built = cfg.build().unwrap();
        let kinds: Vec<&str> = built.apps.iter().map(|a| a.kind.as_str()).collect();
        assert!(kinds.contains(&"log"));
        assert!(kinds.contains(&"routing"));
        // dns/policy/etc 不在 MINIMAL_CONFIG 中，不应出现
        assert!(!kinds.contains(&"dns"));
    }

    #[test]
    fn build_apps_data_is_json_bytes() {
        let _g = registry_lock();
        let cfg = Config::from_json_str(MINIMAL_CONFIG).unwrap();
        let built = cfg.build().unwrap();
        let log_entry = built.apps.iter().find(|a| a.kind == "log").unwrap();
        let v: Value = serde_json::from_slice(&log_entry.data).unwrap();
        assert_eq!(v["loglevel"], "warning");
    }

    #[test]
    fn build_inbound_preserves_tag_and_protocol() {
        let _g = registry_lock();
        let cfg = Config::from_json_str(MINIMAL_CONFIG).unwrap();
        let built = cfg.build().unwrap();
        let ib = &built.inbounds[0];
        assert_eq!(ib.entry.kind, "vless");
        assert_eq!(ib.tag, "vless-in");
        // settings JSON 包含 clients
        let s: Value = serde_json::from_slice(&ib.entry.data).unwrap();
        assert!(s["clients"].is_array());
        // stream_settings 透传
        assert!(ib.stream_settings_json.is_some());
        // sniffing 透传
        assert!(ib.sniffing_json.is_some());
    }

    #[test]
    fn build_outbound_preserves_tag_and_protocol() {
        let _g = registry_lock();
        let cfg = Config::from_json_str(MINIMAL_CONFIG).unwrap();
        let built = cfg.build().unwrap();
        let direct = built.outbounds.iter().find(|o| o.tag == "direct").unwrap();
        assert_eq!(direct.entry.kind, "freedom");
        // 无 settings → 空 data
        assert!(direct.entry.data.is_empty());

        let proxy = built.outbounds.iter().find(|o| o.tag == "proxy").unwrap();
        assert_eq!(proxy.entry.kind, "vless");
        let s: Value = serde_json::from_slice(&proxy.entry.data).unwrap();
        assert_eq!(s["address"], "127.0.0.1");
    }

    #[test]
    fn build_outbound_target_strategy_passthrough() {
        let _g = registry_lock();
        let json = r#"{
            "outbounds": [
                { "protocol": "freedom", "tag": "direct", "targetStrategy": "UseIP" },
                { "protocol": "freedom", "tag": "asis-out" }
            ]
        }"#;
        let cfg = Config::from_json_str(json).unwrap();
        let built = cfg.build().unwrap();
        assert_eq!(built.outbounds[0].target_strategy.as_deref(), Some("UseIP"));
        assert_eq!(built.outbounds[1].target_strategy, None);
    }

    #[test]
    fn build_outbound_target_strategy_invalid_rejected() {
        let _g = registry_lock();
        // Go infra/conf/xray.go:280-281：非法值 Build 硬报错。
        let json = r#"{
            "outbounds": [
                { "protocol": "freedom", "tag": "direct", "targetStrategy": "Nonsense" }
            ]
        }"#;
        let cfg = Config::from_json_str(json).unwrap();
        let err = cfg.build().expect_err("invalid targetStrategy must fail build");
        assert!(
            err.to_string().contains("unsupported target domain strategy"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn build_empty_config() {
        let _g = registry_lock();
        let cfg: Config = serde_json::from_str("{}").unwrap();
        let built = cfg.build().unwrap();
        assert_eq!(built.app_count(), 0);
        assert_eq!(built.inbound_count(), 0);
        assert_eq!(built.outbound_count(), 0);
    }

    #[test]
    fn build_deprecated_transport_errors() {
        let _g = registry_lock();
        let json = r#"{ "transport": { "http": { "path": "/x" } } }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let err = cfg.build().unwrap_err();
        // Go xray.go:624-626：PrintRemovedFeatureError（硬报错，文案对齐）。
        assert!(matches!(err, ConfError::Removed { .. }));
        assert_eq!(
            err.to_string(),
            "The feature Global transport config has been removed and migrated to \
             streamSettings in inbounds and outbounds. Please update your config(s) \
             according to release note and documentation."
        );
    }

    #[test]
    fn build_reverse_config_errors() {
        let _g = registry_lock();
        // Go infra/conf/xray.go: `c.Reverse != nil` → PrintRemovedFeatureError。
        let json =
            r#"{ "reverse": { "bridges": [ { "tag": "b", "domain": "test.example.com" } ] } }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let err = cfg.build().unwrap_err();
        assert!(matches!(err, ConfError::Removed { .. }));
        // 文案对齐 Go common/errors/feature_errors.go:27
        assert_eq!(
            err.to_string(),
            "The feature \"legacy reverse\" has been removed and migrated to \
             \"VLESS Reverse Proxy\". Please update your config(s) according \
             to release note and documentation."
        );
    }

    #[test]
    fn build_fakedns_and_burst_observatory_camel_case() {
        let _g = registry_lock();
        let json = r#"{
            "fakeDns": { "pools": [] },
            "burstObservatory": { "subjectSelector": ["p1"], "pingConfig": { "destination": "https://x" } }
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().unwrap();
        let kinds: Vec<&str> = built.apps.iter().map(|a| a.kind.as_str()).collect();
        assert!(kinds.contains(&"fakeDns"));
        assert!(kinds.contains(&"burstObservatory"));
    }

    /// bd j9rn3（bd w5krw T-3）：走 `build()` 全链，钉住**注入回写生效**。
    ///
    /// `dns.servers: ["fakedns"]` 且未写 `fakeDns` 块 ⇒ `FakeDNS` 阶段在 build 内
    /// 填默认池（Go `infra/conf/fakedns.go:74-118`），该填充必须出现在 `BuiltConfig.apps`
    /// 里——否则 fakeDns app 缺失，DNS 照常返回 240/4 假 IP 但无反向映射，连接全失败
    /// 且零日志。修前此断言必红（post_process 跑在克隆体上且不回写）。
    #[test]
    fn build_applies_fakedns_default_pool_injection() {
        let _g = registry_lock();
        let json = r#"{
            "dns": { "servers": ["fakedns"] },
            "outbounds": [{ "protocol": "freedom", "tag": "direct" }]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().expect("build");
        let entry = built
            .apps
            .iter()
            .find(|a| a.kind == "fakeDns")
            .expect("FakeDNS stage must inject default pools into built apps");
        let v: Value = serde_json::from_slice(&entry.data).unwrap();
        let pools = v.as_array().expect("dual-stack default = pool array");
        assert_eq!(pools.len(), 2, "双栈默认双池, got {v}");
        assert_eq!(pools[0]["ipPool"], "198.18.0.0/15");
        assert_eq!(pools[0]["poolSize"], 32768);
        assert_eq!(pools[1]["ipPool"], "2001:2::/48");
    }

    // ===== transportLayer 代理门控（bd enk）=====

    /// transportLayer=true → tag 注入 sockopt.dialerProxy，proxySettings 清空。
    #[test]
    fn build_transport_layer_proxy_injects_dialer_proxy() {
        let _g = registry_lock();
        let json = r#"{
            "outbounds": [
                {
                    "protocol": "vless", "tag": "out",
                    "proxySettings": { "tag": "proxy-out", "transportLayer": true },
                    "streamSettings": { "network": "tcp", "security": "tls" }
                }
            ]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().unwrap();
        let ob = &built.outbounds[0];
        assert!(ob.proxy_settings_json.is_none(), "proxySettings should be cleared");
        let ss = ob.stream_settings_json.as_ref().unwrap();
        assert_eq!(ss["sockopt"]["dialerProxy"], "proxy-out");
        // 已有字段保留。
        assert_eq!(ss["network"], "tcp");
        assert_eq!(ss["security"], "tls");
    }

    /// transportLayer=true 且无 streamSettings → 创建 sockopt 容器。
    #[test]
    fn build_transport_layer_proxy_without_stream_settings() {
        let _g = registry_lock();
        let json = r#"{
            "outbounds": [
                {
                    "protocol": "vless", "tag": "out",
                    "settings": { "address": "127.0.0.1", "port": 443 },
                    "proxySettings": { "tag": "proxy-out", "transportLayer": true }
                }
            ]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().unwrap();
        let ob = &built.outbounds[0];
        assert!(ob.proxy_settings_json.is_none());
        assert_eq!(
            ob.stream_settings_json.as_ref().unwrap()["sockopt"]["dialerProxy"],
            "proxy-out"
        );
    }

    /// transportLayer 缺省（false）→ 原样保留（应用层链路，Go xray.go:328）。
    #[test]
    fn build_plain_proxy_settings_passthrough() {
        let _g = registry_lock();
        let json = r#"{
            "outbounds": [
                {
                    "protocol": "vless", "tag": "out",
                    "settings": { "address": "127.0.0.1", "port": 443 },
                    "proxySettings": { "tag": "proxy-out" }
                }
            ]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().unwrap();
        assert_eq!(built.outbounds[0].proxy_settings_json.as_ref().unwrap()["tag"], "proxy-out");
        assert!(built.outbounds[0].stream_settings_json.is_none());
    }

    /// proxySettings.tag 与 sockopt.dialerProxy 同时设置 → 冲突报错（Go xray.go:248-250）。
    #[test]
    fn build_tag_conflicts_with_dialer_proxy_errors() {
        let _g = registry_lock();
        let json = r#"{
            "outbounds": [
                {
                    "protocol": "vless", "tag": "out",
                    "proxySettings": { "tag": "proxy-out" },
                    "streamSettings": { "sockopt": { "dialerProxy": "other-out" } }
                }
            ]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let err = cfg.build().unwrap_err();
        assert!(err.to_string().contains("conflicted"), "unexpected error: {err}");
    }

    #[test]
    fn built_entry_data_roundtrips_through_serde_json() {
        let _g = registry_lock();
        // 验证 data 字段确实是合法 JSON 字节
        let cfg = Config::from_json_str(MINIMAL_CONFIG).unwrap();
        let built = cfg.build().unwrap();
        for app in &built.apps {
            assert!(
                serde_json::from_slice::<Value>(&app.data).is_ok(),
                "app {:?} data should be valid JSON",
                app.kind
            );
        }
    }

    /// 6k4h: UDS listen（域套接字路径）允许无 port（Go xray.go:140-168 豁免）。
    #[test]
    fn build_inbound_uds_path_no_port_ok() {
        let _g = registry_lock();
        let json = r#"{
            "inbounds": [
                { "protocol": "vless", "tag": "uds-in", "listen": "/tmp/xray.sock" }
            ],
            "outbounds": [{ "protocol": "freedom", "tag": "direct" }]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().expect("UDS inbound without port should build");
        assert_eq!(built.inbounds.len(), 1);
        let ib = &built.inbounds[0];
        assert_eq!(ib.tag, "uds-in");
        assert!(ib.ports.is_empty(), "UDS inbound should have no ports");
        assert_eq!(ib.listen.as_deref(), Some("/tmp/xray.sock"));
    }

    /// 6k4h: `@`-prefixed abstract UDS 路径也允许无 port。
    #[test]
    fn build_inbound_abstract_uds_path_no_port_ok() {
        let _g = registry_lock();
        let json = r#"{
            "inbounds": [
                { "protocol": "vless", "tag": "abs", "listen": "@xray" }
            ],
            "outbounds": [{ "protocol": "freedom", "tag": "direct" }]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().expect("abstract UDS inbound should build");
        assert!(built.inbounds[0].ports.is_empty());
    }

    /// 6k4h: protocol=tun 不需要 port（Go xray.go:140-143 豁免）。
    #[test]
    fn build_inbound_tun_no_port_ok() {
        let _g = registry_lock();
        let json = r#"{
            "inbounds": [
                { "protocol": "tun", "tag": "tun0" }
            ],
            "outbounds": [{ "protocol": "freedom", "tag": "direct" }]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().expect("tun inbound should build without port");
        assert_eq!(built.inbounds[0].entry.kind, "tun");
        assert!(built.inbounds[0].ports.is_empty());
    }

    /// 6k4h: 其它协议（vless）无 port 仍应硬报错（保持原行为）。
    #[test]
    fn build_inbound_no_port_no_uds_still_errors() {
        let _g = registry_lock();
        let json = r#"{
            "inbounds": [
                { "protocol": "vless", "tag": "in", "listen": "0.0.0.0" }
            ],
            "outbounds": [{ "protocol": "freedom", "tag": "direct" }]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let err = cfg.build().unwrap_err();
        assert!(err.to_string().contains("inbound.port"), "unexpected error: {err}");
    }

    /// bd k6hpb（GH #403）：PortList 端口范围 = **一个**逻辑入站的多端口集合
    /// （Go `AlwaysOnInboundHandler` 每端口一个 worker、同 tag），不得拆成同 tag
    /// 多条——拆开后第二个端口就因 `existing tag found` 拒启。
    #[test]
    fn build_port_range_is_one_inbound_with_all_ports() {
        let _g = registry_lock();
        let json = r#"{
            "inbounds": [
                { "protocol": "vless", "tag": "multi", "port": "10000-10003",
                  "settings": { "decryption": "none" } }
            ],
            "outbounds": [{ "protocol": "freedom", "tag": "direct" }]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().expect("port range inbound should build");
        assert_eq!(built.inbounds.len(), 1, "range must stay one logical inbound");
        assert_eq!(built.inbounds[0].ports, vec![10000, 10001, 10002, 10003]);
    }

    /// bd k6hpb：多个不相邻 range 同样落在一个入站的端口集合里（保序）。
    #[test]
    fn build_multiple_disjoint_ranges_share_one_inbound() {
        let _g = registry_lock();
        let json = r#"{
            "inbounds": [
                { "protocol": "vless", "tag": "multi", "port": "10000-10001,10005",
                  "settings": { "decryption": "none" } }
            ],
            "outbounds": [{ "protocol": "freedom", "tag": "direct" }]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let built = cfg.build().expect("multi-range inbound should build");
        assert_eq!(built.inbounds.len(), 1);
        assert_eq!(built.inbounds[0].ports, vec![10000, 10001, 10005]);
    }

    /// 35805f93（Go `infra/conf/xray.go:376-379`）：XHTTP（splithttp/xhttp）与
    /// VLESS multiplex 同时启用时输出 Go 等价警告，仅告警不拦截；缺一不告警。
    #[test]
    fn build_warns_vless_multiplex_over_xhttp() {
        let _g = registry_lock();
        let json = r#"{
            "outbounds": [
                { "protocol": "vless", "tag": "xhttp-mux", "settings": {},
                  "streamSettings": { "network": "xhttp", "security": "tls" },
                  "mux": { "enabled": true, "concurrency": 8 } },
                { "protocol": "vless", "tag": "method-splithttp-mux", "settings": {},
                  "streamSettings": { "network": "tcp", "method": "splithttp", "security": "tls" },
                  "mux": { "enabled": true, "concurrency": 0 } },
                { "protocol": "vless", "tag": "xhttp-no-mux", "settings": {},
                  "streamSettings": { "network": "xhttp", "security": "tls" } },
                { "protocol": "vless", "tag": "tcp-mux", "settings": {},
                  "streamSettings": { "network": "tcp", "security": "tls" },
                  "mux": { "enabled": true, "concurrency": 8 } },
                { "protocol": "vless", "tag": "xhttp-mux-disabled", "settings": {},
                  "streamSettings": { "network": "xhttp", "security": "tls" },
                  "mux": { "enabled": false, "concurrency": 8 } },
                { "protocol": "vless", "tag": "xhttp-mux-negative", "settings": {},
                  "streamSettings": { "network": "xhttp", "security": "tls" },
                  "mux": { "enabled": true, "concurrency": -1 } },
                { "protocol": "vmess", "tag": "vmess-xhttp-mux", "settings": {},
                  "streamSettings": { "network": "xhttp", "security": "tls" },
                  "mux": { "enabled": true, "concurrency": 8 } }
            ]
        }"#;
        let cfg = Config::from_json_str(json).expect("parse");
        let capture = WarnCapture::default();
        let built = tracing::subscriber::with_default(capture.clone(), || cfg.build())
            .expect("warning must not reject config");
        assert_eq!(built.outbound_count(), 7);
        let warns = capture.0.lock();
        let xhttp: Vec<_> = warns
            .iter()
            .filter(|w| w.contains("ATTENTION: Using VLESS Multiplex over XHTTP XMUX"))
            .collect();
        assert_eq!(xhttp.len(), 2, "only xhttp+vless+mux entries warn, got: {warns:?}");
        let legacy: Vec<_> =
            warns.iter().filter(|w| w.contains("legacy") && w.contains("deprecated")).collect();
        assert_eq!(legacy.len(), 6, "every legacy top-level mux warns once: {warns:?}");
        assert_eq!(warns.len(), 8, "2 xhttp + 6 legacy deprecated, got: {warns:?}");
    }

    fn multiplex_config(protocol: &str, multiplex: serde_json::Value) -> Config {
        let mut settings = serde_json::json!({
            "address": "127.0.0.1",
            "port": 443,
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
        });
        if protocol == "vless" {
            settings["encryption"] = serde_json::json!("none");
        }
        settings["multiplex"] = multiplex;
        let json = serde_json::json!({
            "outbounds": [{ "protocol": protocol, "tag": "out", "settings": settings }]
        });
        Config::from_json_str(&json.to_string()).expect("parse multiplex config")
    }

    /// 7a229698：VLESS/VMess `settings.multiplex` 新键解析（双语种）、缺省补值、
    /// 旧键 `concurrency`/`xudpConcurrency` 在 `settings.multiplex` 内不再被识别。
    #[test]
    fn build_settings_multiplex_new_keys_vless_and_vmess() {
        let _g = registry_lock();
        for protocol in ["vless", "vmess"] {
            let built = multiplex_config(protocol, serde_json::json!({"maxInnerConns": 4}))
                .build()
                .unwrap_or_else(|e| panic!("{protocol}: {e}"));
            let mux = built.outbounds[0].mux_json.as_ref().expect("mux_json set");
            assert_eq!(mux["maxInnerConns"], serde_json::json!(4), "{protocol}");
            assert_eq!(mux["xudpMaxInnerConns"], serde_json::json!(0), "{protocol}");
            assert_eq!(mux["xudpProxyUDP443"], serde_json::json!("reject"), "{protocol}");
            assert_eq!(mux["maxReuseTimes"], serde_json::json!(1024), "{protocol}");
            assert_eq!(mux["xudpMaxReuseTimes"], serde_json::json!(1024), "{protocol}");

            let built = multiplex_config(protocol, serde_json::json!({"xudpMaxInnerConns": 8}))
                .build()
                .unwrap_or_else(|e| panic!("{protocol}: {e}"));
            let mux = built.outbounds[0].mux_json.as_ref().expect("mux_json set");
            assert_eq!(mux["maxInnerConns"], serde_json::json!(0), "{protocol}");
            assert_eq!(mux["xudpMaxInnerConns"], serde_json::json!(8), "{protocol}");
            assert_eq!(mux["xudpProxyUDP443"], serde_json::json!("reject"), "{protocol}");
            assert_eq!(mux["maxReuseTimes"], serde_json::json!(1024), "{protocol}");
            assert_eq!(mux["xudpMaxReuseTimes"], serde_json::json!(1024), "{protocol}");

            let built = multiplex_config(
                protocol,
                serde_json::json!({
                    "maxInnerConns": 4,
                    "xudpMaxInnerConns": 8,
                    "maxReuseTimes": 32,
                    "xudpMaxReuseTimes": 64,
                    "xudpProxyUDP443": "allow",
                }),
            )
            .build()
            .unwrap_or_else(|e| panic!("{protocol}: {e}"));
            let mux = built.outbounds[0].mux_json.as_ref().expect("mux_json set");
            assert_eq!(mux["maxInnerConns"], serde_json::json!(4), "{protocol}");
            assert_eq!(mux["xudpMaxInnerConns"], serde_json::json!(8), "{protocol}");
            assert_eq!(mux["maxReuseTimes"], serde_json::json!(32), "{protocol}");
            assert_eq!(mux["xudpMaxReuseTimes"], serde_json::json!(64), "{protocol}");
            assert_eq!(mux["xudpProxyUDP443"], serde_json::json!("allow"), "{protocol}");

            // 旧键在 settings.multiplex 内不再被 Go 识别 ⇒ 两池皆 0 ⇒ 不启用 mux。
            let built = multiplex_config(
                protocol,
                serde_json::json!({"concurrency": 4, "xudpConcurrency": 8}),
            )
            .build()
            .unwrap_or_else(|e| panic!("{protocol}: {e}"));
            assert!(
                built.outbounds[0].mux_json.is_none(),
                "{protocol}: renamed keys must not be accepted in settings.multiplex"
            );
        }
    }

    /// 7a229698 `NormalizeConfig`：四值负值硬错、非法 xudpProxyUDP443 硬错（双语种）。
    #[test]
    fn build_settings_multiplex_rejects_negative_and_invalid_policy() {
        let _g = registry_lock();
        let cases: &[(serde_json::Value, &str)] = &[
            (
                serde_json::json!({"maxInnerConns": -1, "xudpMaxInnerConns": 8}),
                "must be non-negative",
            ),
            (
                serde_json::json!({"maxInnerConns": 4, "xudpMaxInnerConns": -1}),
                "must be non-negative",
            ),
            (serde_json::json!({"maxInnerConns": 4, "maxReuseTimes": -1}), "must be non-negative"),
            (
                serde_json::json!({"xudpMaxInnerConns": 8, "xudpMaxReuseTimes": -1}),
                "must be non-negative",
            ),
            (
                serde_json::json!({"maxInnerConns": 4, "xudpProxyUDP443": "invalid"}),
                r#"unknown "xudpProxyUDP443": invalid"#,
            ),
        ];
        for protocol in ["vless", "vmess"] {
            for (multiplex, needle) in cases {
                let err = multiplex_config(protocol, multiplex.clone())
                    .build()
                    .expect_err("invalid multiplex must fail");
                let msg = err.to_string();
                assert!(msg.contains(needle), "{protocol} {multiplex}: got {msg}");
            }
        }
    }

    /// D1=b：顶层 legacy `mux` 仍生效（mux_json 保留旧形态）且打 deprecated 警告；
    /// `settings.multiplex` 在场覆盖 legacy；新面两池皆 0 显式关闭 mux。
    #[test]
    fn build_legacy_mux_still_effective_warns_and_new_multiplex_overrides() {
        let _g = registry_lock();
        fn capture_build(json: &str) -> (BuiltConfig, Vec<String>) {
            let cfg = Config::from_json_str(json).expect("parse");
            let cap = WarnCapture::default();
            let built = tracing::subscriber::with_default(cap.clone(), || cfg.build())
                .expect("build should succeed");
            let warns = cap.0.lock().clone();
            (built, warns)
        }

        for protocol in ["vless", "vmess"] {
            let base = if protocol == "vless" {
                r#"{"address":"127.0.0.1","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}"#
            } else {
                r#"{"address":"127.0.0.1","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}"#
            };
            // legacy 单独在场：生效 + 警告
            let json = format!(
                r#"{{"outbounds":[{{"protocol":"{protocol}","tag":"out","settings":{base},
                    "mux":{{"enabled":true,"concurrency":8}}}}]}}"#
            );
            let (built, warns) = capture_build(&json);
            let mux = built.outbounds[0].mux_json.as_ref().expect("legacy mux kept");
            assert_eq!(mux["enabled"], serde_json::json!(true), "{protocol}");
            assert_eq!(mux["concurrency"], serde_json::json!(8), "{protocol}");
            assert_eq!(
                warns.iter().filter(|w| w.contains("legacy") && w.contains("deprecated")).count(),
                1,
                "{protocol}: expected one legacy mux warning, got {warns:?}"
            );

            // 新旧并存：settings.multiplex 覆盖 legacy，legacy 仍警告
            let settings = base.replacen(
                "}",
                r#","multiplex":{"maxInnerConns":4,"xudpProxyUDP443":"skip"}}"#,
                1,
            );
            let json = format!(
                r#"{{"outbounds":[{{"protocol":"{protocol}","tag":"out","settings":{settings},
                    "mux":{{"enabled":true,"concurrency":8}}}}]}}"#
            );
            let (built, warns) = capture_build(&json);
            let mux = built.outbounds[0].mux_json.as_ref().expect("new multiplex wins");
            assert_eq!(mux["maxInnerConns"], serde_json::json!(4), "{protocol}");
            assert_eq!(mux["xudpProxyUDP443"], serde_json::json!("skip"), "{protocol}");
            assert!(mux.get("enabled").is_none(), "{protocol}: new schema JSON shape");
            assert_eq!(
                warns.iter().filter(|w| w.contains("legacy") && w.contains("deprecated")).count(),
                1,
                "{protocol}: legacy warning still emitted, got {warns:?}"
            );

            // 新面两池皆 0：显式关闭 mux（覆盖 legacy）
            let settings = base.replacen("}", r#","multiplex":{}}"#, 1);
            let json = format!(
                r#"{{"outbounds":[{{"protocol":"{protocol}","tag":"out","settings":{settings},
                    "mux":{{"enabled":true,"concurrency":8}}}}]}}"#
            );
            let (built, _) = capture_build(&json);
            assert!(built.outbounds[0].mux_json.is_none(), "{protocol}: zero pools disable mux");
        }
    }

    /// 35805f93 XHTTP 警告同步新面：maxInnerConns!=0 才告警（仅 xudp 不告警）。
    #[test]
    fn build_warns_vless_settings_multiplex_over_xhttp() {
        let _g = registry_lock();
        let json = r#"{
            "outbounds": [
                { "protocol": "vless", "tag": "xhttp-new-mux",
                  "settings": { "address": "127.0.0.1", "port": 443,
                    "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none",
                    "multiplex": { "maxInnerConns": 4 } },
                  "streamSettings": { "network": "xhttp", "security": "tls" } },
                { "protocol": "vless", "tag": "xhttp-xudp-only",
                  "settings": { "address": "127.0.0.1", "port": 443,
                    "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none",
                    "multiplex": { "xudpMaxInnerConns": 8 } },
                  "streamSettings": { "network": "xhttp", "security": "tls" } }
            ]
        }"#;
        let cfg = Config::from_json_str(json).expect("parse");
        let cap = WarnCapture::default();
        let built = tracing::subscriber::with_default(cap.clone(), || cfg.build())
            .expect("build should succeed");
        assert_eq!(built.outbound_count(), 2);
        let warns = cap.0.lock();
        let hits = warns
            .iter()
            .filter(|w| w.contains("ATTENTION: Using VLESS Multiplex over XHTTP XMUX"))
            .count();
        assert_eq!(hits, 1, "only maxInnerConns!=0 warns over xhttp, got {warns:?}");
    }

    /// Go 5780f0df + 4bcc8d55：六族出站 settings 带 `vnext`/`servers` 键 → 启动期
    /// `Config::build()` 硬错（`PrintRemovedFeatureError` 同文）；flat 字段继续可用。
    #[test]
    fn build_rejects_removed_nested_outbound_format_six_families() {
        let _g = registry_lock();
        let migrate = r#"flat "settings" ("address", "port", ... directly in "settings")"#;
        let cases = [
            ("vless", r#"{"vnext":[]}"#, r#"VLESS outbound "settings.vnext""#),
            ("vmess", r#"{"vnext":[]}"#, r#"VMess outbound "settings.vnext""#),
            ("trojan", r#"{"servers":[]}"#, r#"Trojan outbound "settings.servers""#),
            ("shadowsocks", r#"{"servers":[]}"#, r#"Shadowsocks outbound "settings.servers""#),
            ("socks", r#"{"servers":[]}"#, r#"SOCKS outbound "settings.servers""#),
            ("http", r#"{"servers":[]}"#, r#"HTTP outbound "settings.servers""#),
        ];
        for (protocol, nested, feature) in cases {
            let json = format!(
                r#"{{"outbounds":[{{"protocol":"{protocol}","tag":"out","settings":{nested}}}]}}"#
            );
            let cfg = Config::from_json_str(&json).unwrap();
            let err = cfg.build().unwrap_err();
            let expected = xray_common::errors::removed_feature_message(feature, migrate);
            assert_eq!(err.to_string(), expected, "protocol={protocol}");
        }
        let flats = [
            (
                "vless",
                r#"{"address":"127.0.0.1","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}"#,
            ),
            (
                "vmess",
                r#"{"address":"127.0.0.1","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}"#,
            ),
            ("trojan", r#"{"address":"127.0.0.1","port":443,"password":"pw"}"#),
            (
                "shadowsocks",
                r#"{"address":"127.0.0.1","port":8388,"method":"aes-256-gcm","password":"pw"}"#,
            ),
            ("socks", r#"{"address":"127.0.0.1","port":1080}"#),
            ("http", r#"{"address":"127.0.0.1","port":8080}"#),
        ];
        for (protocol, flat) in flats {
            let json = format!(
                r#"{{"outbounds":[{{"protocol":"{protocol}","tag":"out","settings":{flat}}}]}}"#
            );
            let cfg = Config::from_json_str(&json).unwrap();
            let built = cfg.build().unwrap_or_else(|e| panic!("{protocol} flat must build: {e}"));
            assert_eq!(built.outbound_count(), 1);
        }
    }
}
