//! 拨号器抽象：客户端 IO 边界。
//!
//! 对应 Go `transport/internet/dialer.go` 的 `Dialer` interface。
//!
//! **范围说明**：本模块仅定义 trait，不提供具体实现。Go 版本的 `Dialer`
//! 全局注册表（`transportDialerCache`）和 `redirect()` 机制依赖 Phase 4+
//! 未就绪的 `outbound.Manager` / `session.Outbound` / `pipe.New` / `dns.Client`，
//! 因此本会话只交付 trait 边界，让下游 crate 可引用类型；具体传输
//! （TCP/TLS/WebSocket/gRPC 等）在各协议 crate 内实现并通过下游显式构造
//! 注入。

use std::{future::Future, io, net::IpAddr, pin::Pin};

use xray_common::{
    errors::removed_feature_message,
    net::{address::Address, destination::Destination},
};

use crate::connection::Connection;

/// 客户端拨号器 trait。对应 Go `transport/internet/dialer.go::Dialer`。
///
/// Go 原型（有 3 个方法）：
/// ```text
/// type Dialer interface {
///     Dial(ctx context.Context, dest net.Destination) (stat.Connection, error)
///     DestIpAddress() net.IP
///     SetOutboundGateway(ctx context.Context, ob *session.Outbound)
/// }
/// ```
///
/// Rust 翻译取舍：
/// - `dial` 返回 `Box<dyn Connection>`（而非 Go 的 `stat.Connection`——那是 `net.Conn`
///   接口别名，统计包装通过 `CounterConnection` 装饰，不在 trait 级强制）
/// - `set_outbound_gateway` 依赖未实现的 `session.Outbound`，此处仅声明为 `&self`
///   可选项，下游实现可暂返回 `Ok(())` 或暂不实现直到 Phase 4+ Outbound 就绪。必要时后续拆成子
///   trait。
pub trait Dialer: Send + Sync {
    /// 向 `dest` 发起连接。返回的 Connection 对象以 trait object 形式交由上层多态使用。
    fn dial<'a>(&'a self, dest: &'a Destination) -> crate::connection::BoxedConnFuture<'a>;

    /// 返回该拨号器将使用的出口 IP 地址（对应 Go `DestIpAddress()`）。
    /// Go 原型返回 `net.IP`，可能为 nil。Rust 翻译为 `Option<IpAddr>` 表达 nil 语义。
    fn dest_ip_address(&self) -> Option<IpAddr>;

    /// 配置出口网关（对应 Go `SetOutboundGateway`）。
    ///
    /// 当前为接口占位，下游实现可暂不实现（返回 `Ok(())`）——`session.Outbound`
    /// 类型在 Phase 4+ 才出现。后续在此 trait 升级为参数化的版本，或拆分为
    /// `GatewayAwareDialer` 子 trait。
    fn set_outbound_gateway(&self) -> io::Result<()> {
        // ponytail: 默认实现，等 Phase 4+ session.Outbound 就绪后细化
        Ok(())
    }
}

// ===== Transport Dialer 全局注册表 =====
//
// 对应 Go `dialer.go::transportDialerCache` + `RegisterTransportDialer` + `Dial`。
// 每个 transport 协议（tcp/tls/websocket/grpc/httpupgrade/splithttp/reality/kcp/hysteria）
// 在 init() 中注册自己的 dialFunc。上层拨号时按 streamSettings.ProtocolName 查找。

use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

use parking_lot::RwLock;

use crate::sockopt::{HappyEyeballsConfig, SocketOptions};

/// Transport 协议拨号函数签名。对应 Go `dialFunc`。
///
/// 每个协议注册一个此类型函数，接收目标地址 + socket 选项，返回包装后的 Connection。
/// Transport 协议拨号函数签名。对应 Go `dialFunc`。
///
/// 每个协议注册一个此类型函数，接收目标地址 + socket 选项 + streamSettings（含 transport/security
/// 配置）， 返回包装后的 Connection。
pub type TransportDialFn = Arc<
    dyn Fn(
            &Destination,
            &SocketOptions,
            &StreamSettings,
        ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn Connection>>> + Send>>
        + Send
        + Sync,
>;

/// 传输层流设置。对应 Go `transport/internet/config.go::MemoryStreamConfig`（精简版）。
///
/// 承载拨号所需的全部上下文：协议名（tcp/websocket/grpc/...）、协议特定配置 JSON、
/// 安全设置（tls/reality/none）及其配置 JSON、socket 选项已由参数级 `SocketOptions` 承载。
///
/// `transport_json` / `security_json` 为原始 `serde_json::Value`，由各 transport crate 自行解析
/// 成自己的强类型 `Config`（与 Go 端 `ProtocolSettings proto.Message` 弱类型对应）。
#[derive(Debug, Clone, Default)]
pub struct StreamSettings {
    /// 传输协议名（`"tcp"` / `"websocket"` / `"grpc"` / `"httpupgrade"` / `"splithttp"` / ...）。
    /// 空字符串视为 `"tcp"`。
    ///
    /// **不变量（bd vwhnw）**：经 [`StreamSettings::from_json`] 构造时恒为小写
    /// （归一化真源）。程序化构造须自行给规范值——下游按精确匹配 / 注册表键
    /// （[`get_transport_dialer`] 大小写敏感）消费。
    pub protocol: String,
    /// 安全层名（`"none"` / `"tls"` / `"reality"`）。空或 `"none"` 表示无 TLS。
    ///
    /// **不变量（bd vwhnw）**：同 [`Self::protocol`]，经 [`StreamSettings::from_json`]
    /// 构造时恒为小写；[`Self::is_tls`] 与 [`Self::validate_security`] 另做一次
    /// 忽略大小写的防御（程序化构造面）。
    pub security: String,
    /// 传输层配置 JSON（对应 Go `ProtocolSettings`）。各协议 crate 自行 `serde_json::from_value`。
    pub transport_json: Option<serde_json::Value>,
    /// 安全层配置 JSON（对应 Go TLS/Reality Config）。
    pub security_json: Option<serde_json::Value>,
    /// Socket 选项配置 JSON（对应 Go `StreamConfig.SocketConfig` / `sockopt`）。
    /// 由 sockopt 模块自行解析为 `SocketOptions`。
    pub sockopt_json: Option<serde_json::Value>,
    /// Finalmask 流量伪装配置 JSON（对应 Go `finalmask` 字段，本仓库 finalmask 模块）。
    pub finalmask_json: Option<serde_json::Value>,
    /// fronting 连接目标（Go `StreamConfig.Address`/`Port` → `MemoryStreamConfig.Destination`，
    /// transport_internet.go:51-52 + memory_settings.go:39-44）。仅 xdrive fronting 消费
    /// （bd hjtlk B1）；缺省 `None` ⇒ 既有 transport 行为零变化。
    pub fronting: Option<(Address, u16)>,
}

/// `streamSettings.address` + `port` → fronting 目标（Go `memory_settings.go:39-44` 的
/// `MemoryStreamConfig.Destination` 语义：address 非空即建 Destination，port 缺省 0）。
///
/// 返回 `None`：address 缺失/为空（Go 同款：Address 为 nil 不建 Destination）。port 越界
/// 落 0——xray-conf lint 硬拒（Go 是 JSON unmarshal 硬错），此处运行时宽容。`Address`
/// 的 `FromStr` 对任意非空串返回 `Domain`（Go `net.ParseAddress` 同款），`filter` 已保非空。
pub(crate) fn parse_fronting(v: &serde_json::Value) -> Option<(Address, u16)> {
    let addr = v.get("address").and_then(|a| a.as_str()).filter(|s| !s.is_empty())?;
    let port =
        v.get("port").and_then(|p| p.as_u64()).and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
    addr.parse::<Address>().ok().map(|address| (address, port))
}

impl StreamSettings {
    /// 构造默认 TCP + 无 TLS 的 stream settings（等价 Go `ToMemoryStreamConfig(nil)`）。
    #[must_use]
    pub fn tcp() -> Self {
        Self {
            protocol: "tcp".to_string(),
            security: String::new(),
            transport_json: None,
            security_json: None,
            sockopt_json: None,
            finalmask_json: None,
            fronting: None,
        }
    }

    /// 从 outbound/inbound 的 `streamSettings` JSON 对象解析。
    ///
    /// JSON 格式（Go `StreamConfig` JSON）：
    /// `{ "network": "ws", "security": "tls", "tlsSettings": {...}, "wsSettings": {...} }`
    ///
    /// # 参数
    /// - `json`：`Some(v)` 取 `network` / `security` / `<proto>Settings` / `tlsSettings` /
    ///   `realitySettings`； `None` 返回默认 TCP。
    pub fn from_json(json: Option<&serde_json::Value>) -> Self {
        let Some(v) = json else {
            return Self::tcp();
        };
        // 已移除特性警告（Go infra/conf 硬报错；Rust 保留宽容行为：warn + 继续解析）。
        for w in removed_feature_warnings(v) {
            xray_common::log::warning(w);
        }
        // 归一化真源（bd vwhnw）：`protocol` 与 `security` 在此**统一转小写**，下游
        // 所有精确匹配（`protocol == "tcp"`、`security == "reality"`、
        // `get_transport_dialer(protocol)` 的 HashMap 键）因此天然安全。
        // 形态选 `to_ascii_lowercase`：两字段的合法值全是 ASCII 字面量
        // （Go `network`/`security` 枚举），ASCII 折叠与其 `strings.ToLower`
        // 在这些值上等同，且不查 Unicode 表。
        let protocol = v
            .get("method")
            .or_else(|| v.get("network"))
            .and_then(|n| n.as_str())
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        // Go `infra/conf/transport_internet.go` 对 `security` 做 `strings.ToLower`
        // 归一（TLS 两端也已归一）。此处**一处归到底**：下游 `xray-transport-tcp`
        // 的 register 用 `== "reality"` 精确匹配，`security:"REALITY"` 曾因此落到
        // 普通 TLS 分支（握手失败但不落明文）——本行修掉全部下游精确匹配点。
        let security =
            v.get("security").and_then(|s| s.as_str()).unwrap_or("").to_ascii_lowercase();
        // 协议特定配置：尝试 `<protocol>Settings`（如 `wsSettings`/`grpcSettings`/`tcpSettings`）。
        // Go JSON 解析器约定 `network` 值与 settings 字段名对应（`tcp`→`tcpSettings`,
        // `ws`→`wsSettings`, ...）。 ponytail: Go JSON 字段名约定 `<proto>Settings`，但 Go
        // xhttp 网络对应的 JSON 字段是 `xhttpSettings`（与 splithttpSettings
        // 都合法；客户端常混用）。 ponytail: 取两者之一，避免 xhttpSettings JSON
        // 字段被丢弃导致 splithttp 配置丢失（host/path/mode 等全部退化为默认 + dest
        // fallback）。 ponytail: 回退**仅限 xhttp/splithttp 协议**——Go 侧
        // `XHTTPSettings` 只进 `splithttp` 的 TransportSettings（transport_internet.go:154-166），
        // 别的协议拿不到它；此前全局回退会让 `network:"ws"` 且缺 `wsSettings` 的配置
        // 静默吃下 xhttpSettings（映射串协议）。
        let is_xhttp = matches!(
            xray_common::net::transport::canonical_transport_protocol(&protocol),
            Some(xray_common::net::transport::TransportProtocol::SplitHttp)
        );
        let transport_json = protocol_settings_key(&protocol)
            .and_then(|k| {
                if k == "tcpSettings" {
                    // Go transport_internet.go:135-136：`rawSettings` 非空时直接覆盖
                    // `tcpSettings`（`if c.RAWSettings != nil { c.TCPSettings = c.RAWSettings
                    // }`）。 仅作用于 tcp/raw 协议的 settings 选择，不影响
                    // ws/grpc 等其他 transport。
                    match v.get("rawSettings") {
                        Some(raw) if !raw.is_null() => Some(raw.clone()),
                        _ => v.get(k).cloned(),
                    }
                } else {
                    v.get(k).cloned()
                }
            })
            .or_else(|| if is_xhttp { v.get("xhttpSettings").cloned() } else { None });
        let security_json =
            v.get("tlsSettings").cloned().or_else(|| v.get("realitySettings").cloned());
        // Socket 选项（`sockopt`）与 finalmask 流量伪装配置。
        let sockopt_json = v.get("sockopt").cloned();
        let finalmask_json = v.get("finalmask").cloned();
        let fronting = parse_fronting(v);
        Self {
            protocol,
            security,
            transport_json,
            security_json,
            sockopt_json,
            finalmask_json,
            fronting,
        }
    }

    /// 是否启用 TLS（`security == "tls"` 或 `security == "reality"`，大小写不敏感
    /// ——对齐 Go `strings.ToLower(c.Security)`）。
    ///
    /// 形态选 `eq_ignore_ascii_case`：候选值全是 ASCII 字面量，ASCII 折叠与 Go
    /// `ToLower` 在它们上等同；比 `to_lowercase()` 少一次分配，也不做 Unicode
    /// 折叠（`"ＴＬＳ"` 在 Go 里同样判否）。方向性防御：`from_json` 已归一，
    /// 这里兜程序化构造。
    #[must_use]
    pub fn is_tls(&self) -> bool {
        self.security.eq_ignore_ascii_case("tls") || self.security.eq_ignore_ascii_case("reality")
    }

    /// security 值启动/拨号期校验（对齐 Go `infra/conf/transport_internet.go:100-132`
    /// Build 语义，大小写归一同 Go ToLower）：`""`/`none`/`tls`/`reality` 合法；
    /// `xtls` 是已移除特性硬错；其他未知值硬错。此前未知值（含 `xtls`、拼写错误）
    /// 经 `is_tls()==false` 静默裸连。
    ///
    /// 归一形态同 [`Self::is_tls`]：合法值全是 ASCII 字面量 ⇒ `to_ascii_lowercase`
    /// 与 Go `ToLower` 等值（错误文案回显原始 `other`，不改写用户输入）。
    pub fn validate_security(&self) -> io::Result<()> {
        match self.security.to_ascii_lowercase().as_str() {
            "" | "none" | "tls" | "reality" => Ok(()),
            "xtls" => Err(io::Error::other(
                "Legacy XTLS has been removed, please use xtls-rprx-vision with TLS or REALITY",
            )),
            other => Err(io::Error::other(format!("Unknown security \"{other}\"."))),
        }
    }

    /// 启动期 sockopt 校验（对齐 Go 解码期硬错）。
    ///
    /// 参数是 `streamSettings.sockopt` **子对象**（不是整个 `streamSettings`；
    /// 取法 `stream_settings_json.and_then(|v| v.get("sockopt"))`）。
    ///
    /// Go `SocketConfig.Build`（infra/conf/transport_sockopt.go:70-84）对
    /// `tcpFastOpen` 非 bool/数字类型硬错；int32 字段越界在 `json.Unmarshal`
    /// 解码期即报错。Rust 此前 `as i32`/`as u32` 静默回绕、非法类型静默忽略，
    /// 此处在装配期对齐为拒启。`interface` 名解析失败同样在此拒启（bd fop51）。
    pub fn validate_sockopt_json(v: Option<&serde_json::Value>) -> std::io::Result<()> {
        const I32_MIN: i64 = i32::MIN as i64;
        const I32_MAX: i64 = i32::MAX as i64;
        let Some(obj) = v.and_then(|v| v.as_object()) else {
            return Ok(());
        };
        if let Some(tfo) = obj.get("tcpFastOpen") {
            if tfo.as_bool().is_none() && tfo.as_i64().is_none() {
                return Err(std::io::Error::other(
                    "sockopt.tcpFastOpen: only boolean and integer value is acceptable",
                ));
            }
        }
        // domainStrategy / addressPortStrategy 非法值（Go transport_sockopt.go:117
        // "unsupported domain strategy" / :146 同型硬错；票 037f 前静默回退
        // AsIs/None）。运行时 socket_options 路径保留宽容 warn（programmatic
        // 构造可达），装配期在此对齐拒启。
        if let Some(v) = obj.get("domainStrategy").and_then(|v| v.as_str()) {
            if parse_domain_strategy(v).is_none() {
                return Err(std::io::Error::other(format!(
                    "sockopt.domainStrategy: unsupported domain strategy: {v}"
                )));
            }
        }
        if let Some(v) = obj.get("addressPortStrategy").and_then(|v| v.as_str()) {
            if parse_address_port_strategy(v).is_none() {
                return Err(std::io::Error::other(format!(
                    "sockopt.addressPortStrategy: unsupported address and port strategy: {v}"
                )));
            }
        }
        // int32 数值字段越界（Go json.Unmarshal 硬错；Rust 此前 as i32 回绕）。
        for key in [
            "mark",
            "tcpWindowClamp",
            "tcpMaxSeg",
            "tcpUserTimeout",
            "receiveBufferSize",
            "sendBufferSize",
            "tcpKeepAliveInterval",
            "tcpKeepAliveIdle",
        ] {
            if let Some(raw) = obj.get(key) {
                match raw.as_i64() {
                    Some(n) if (I32_MIN..=I32_MAX).contains(&n) => {},
                    _ => {
                        return Err(std::io::Error::other(format!(
                            "sockopt.{key}: integer value out of int32 range"
                        )));
                    },
                }
            }
        }
        // Go system_dialer.go:111 / system_listener.go:93：idle×interval<0 硬错
        // （一个关、一个开是自相矛盾配置）。负值本身合法=关 keepalive（bd kyy50）。
        let ka_idle = obj.get("tcpKeepAliveIdle").and_then(|v| v.as_i64()).unwrap_or(0);
        let ka_interval = obj.get("tcpKeepAliveInterval").and_then(|v| v.as_i64()).unwrap_or(0);
        if ka_idle != 0 && ka_interval != 0 && (ka_idle < 0) != (ka_interval < 0) {
            return Err(std::io::Error::other(format!(
                "sockopt: invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: \
                 {ka_idle} {ka_interval}"
            )));
        }
        // `interface`：名字解析不出来 = 拒启。Go 逐平台核过——windows
        // sockopt_windows.go:36-39 "failed to find the interface"、darwin
        // sockopt_darwin.go:136-140/226-230 "failed to get interface <name>"、
        // linux sockopt_linux.go:23-27 BindToDevice 失败 "failed to set Interface"
        // 全是硬错（无 warn 路径）。只有 freebsd 例外：sockopt_freebsd.go 的
        // apply*SocketOptions 完全不读 `Interface`（Go 静默忽略该字段），故 freebsd
        // 不校验，保持「Go 能起的配置能起」。
        // 注：`socket_options()` 里仍保留 warn 降级，那是 programmatic 构造面
        // （不经过此门）的兜底；生产装配必经本函数，故不会静默不绑网卡。
        #[cfg(not(target_os = "freebsd"))]
        if let Some(name) = obj.get("interface").and_then(|v| v.as_str()).filter(|n| !n.is_empty())
        {
            crate::sockopt::resolve_interface_index(name).map_err(|e| {
                std::io::Error::other(format!(
                    "sockopt.interface: failed to get interface {name}: {e}"
                ))
            })?;
        }
        Ok(())
    }

    /// 从 `sockopt_json` 解析 SocketOptions（对应 Go `SocketConfig`）。
    ///
    /// 支持字段：`mark` / `tcpFastOpen` / `tcpKeepAliveInterval`（秒）/
    /// `tcpKeepAliveIdle`（秒）/ `tcpMptcp` / `tcpCongestion` / `tproxy`（字符串枚举或 bool）/
    /// `acceptProxyProtocol` / `reusePort` /
    /// `v6only` / `dialerProxy` / `happyEyeballs` / `domainStrategy` /
    /// `addressPortStrategy` / `trustedXForwardedFor` / `tcpWindowClamp` / `tcpMaxSeg` /
    /// `penetrate` / `tcpUserTimeout`（毫秒）/ `customSockopt` / `receiveBufferSize` /
    /// `sendBufferSize`（本仓库 opt-in，Go 无此字段）。
    /// 缺省字段用 [`SocketOptions::default`]。`interface`（接口名字符串，Go
    /// `SocketConfig.Interface`）在本处解析为 `bind_if_index`（见下方解析段）。
    #[must_use]
    pub fn socket_options(&self) -> SocketOptions {
        let mut opts = SocketOptions::default();
        let Some(obj) = self.sockopt_json.as_ref().and_then(|v| v.as_object()) else {
            return opts;
        };
        if let Some(v) = obj.get("mark").and_then(|v| v.as_u64()) {
            opts.mark = v as u32;
        }
        // Go TFO 是 interface{}（transport_sockopt.go:71-84）：bool true→256 /
        // false→-1；数字=queue 长度（>0 启用，0/负 禁用）。Rust bool 字段仅保留
        // 开/关语义；非法类型由 [`validate_sockopt_json`] 启动期硬错。
        if let Some(v) = obj.get("tcpFastOpen") {
            opts.tcp_fast_open = v.as_bool().unwrap_or_else(|| v.as_i64().is_some_and(|n| n > 0));
        }
        // Go system_dialer.go:110-125：idle/interval 任一为负 = 关闭 keepalive
        // （Chrome 45s 缺省不套用，`keepAliveConfig.Enable=false`）；两者符号相反
        // = Go 硬错，装配期 [`Self::validate_sockopt_json`] 已拒。此前用
        // `as_u64()` 把 -1 静默吞成 None，"关 keepalive" 的配置变成什么都不做
        // （bd kyy50），保底仍是 45s 探测。
        let ka_idle = obj.get("tcpKeepAliveIdle").and_then(|v| v.as_i64());
        let ka_interval = obj.get("tcpKeepAliveInterval").and_then(|v| v.as_i64());
        if ka_idle.is_some_and(|v| v < 0) || ka_interval.is_some_and(|v| v < 0) {
            // 双零 = `set_keepalive_config` 直接 no-op，即 Go `Enable: false`。
            opts.tcp_keepalive_idle = std::time::Duration::ZERO;
            opts.tcp_keepalive_interval = std::time::Duration::ZERO;
        } else {
            if let Some(v) = ka_idle {
                opts.tcp_keepalive_idle = std::time::Duration::from_secs(v as u64);
            }
            if let Some(v) = ka_interval {
                opts.tcp_keepalive_interval = std::time::Duration::from_secs(v as u64);
            }
        }
        // MPTCP（bd 6tl，Go `SocketConfig.TcpMptcp` 字段 19，JSON `tcpMptcp`）。
        if let Some(v) = obj.get("tcpMptcp").and_then(|v| v.as_bool()) {
            opts.tcp_mptcp = v;
        }
        // TFO（Go `SocketConfig.Tfo` JSON `tcpFastOpen`）在 socket_options 已解析；其余
        // sockopt 字段（sockopt_linux.go:40-44 / :104-108 / sockopt_freebsd.go:128-132）：
        if let Some(v) = obj.get("tcpCongestion").and_then(|v| v.as_str()) {
            opts.tcp_congestion = Some(v.to_string());
        }
        // TCP_WINDOW_CLAMP / TCP_MAXSEG / penetrate / TCP_USER_TIMEOUT（Go
        // `SocketConfig` 字段 15/17/18/16，JSON tcpWindowClamp/tcpMaxSeg/penetrate/
        // tcpUserTimeout，infra/conf/transport_sockopt.go:55-58；三个 TCP 选项仅
        // Linux 应用，其余平台解析存储——见 sockopt 模块）。
        if let Some(v) = obj.get("tcpWindowClamp").and_then(|v| v.as_i64()) {
            opts.tcp_window_clamp = v as i32;
        }
        if let Some(v) = obj.get("tcpMaxSeg").and_then(|v| v.as_i64()) {
            opts.tcp_max_seg = v as i32;
        }
        if let Some(v) = obj.get("penetrate").and_then(|v| v.as_bool()) {
            opts.penetrate = v;
        }
        if let Some(v) = obj.get("tcpUserTimeout").and_then(|v| v.as_i64()) {
            opts.tcp_user_timeout = v as i32;
        }
        // receiveBufferSize（SO_RCVBUF 字节；本仓库 opt-in 扩展，Go `SocketConfig`
        // 无此字段——JSON 命名对齐 Go camelCase 风格）。0/缺省=TCP 路径取
        // 4MB 默认（bd 88m0/0kqj，见 [`SocketOptions::receive_buffer_size`]）。
        if let Some(v) = obj.get("receiveBufferSize").and_then(|v| v.as_i64()) {
            opts.receive_buffer_size = v as i32;
        }
        // sendBufferSize（SO_SNDBUF 字节；同 receiveBufferSize 的 opt-in 扩展语义，
        // 消费点 QUIC 系 UDP 端点 [`xray_transport::sockopt::bind_udp_endpoint`]）。
        if let Some(v) = obj.get("sendBufferSize").and_then(|v| v.as_i64()) {
            opts.send_buffer_size = v as i32;
        }
        // tproxy（Go `SocketConfig.TProxy` JSON 是字符串枚举：transport_sockopt.go:48，
        // Build() :85-93 仅 "tproxy"/"redirect"（大小写不敏感）启用，其余静默 Off；
        // Rust 历史 JSON 常写 bool——双类型兼容，其他类型一律 false）。
        if let Some(v) = obj.get("tproxy") {
            opts.tproxy = parse_tproxy(v);
        }
        // acceptProxyProtocol（Go `SocketConfig.AcceptProxyProtocol` 字段 7，
        // transport_sockopt.go:49；消费点 system_listener.go:169-172）。
        if let Some(v) = obj.get("acceptProxyProtocol").and_then(|v| v.as_bool()) {
            opts.accept_proxy_protocol = v;
        }
        if let Some(v) = obj.get("reusePort").and_then(|v| v.as_bool()) {
            opts.reuse_port = v;
        }
        if let Some(v) = obj.get("v6only").and_then(|v| v.as_bool()) {
            opts.ipv6_only = v;
        }
        if let Some(v) = obj.get("dialerProxy").and_then(|v| v.as_str()) {
            opts.dialer_proxy = v.to_string();
        }
        // sockopt.interface → bind_if_index（Go `SocketConfig.Interface` 字段 21，
        // JSON 键 `interface`，infra/conf/transport_sockopt.go:51；Go 各平台
        // apply*SocketOptions 通过 net.InterfaceByName 解析为 interface index 后填到
        // IP_BOUND_IF/SO_BINDTODEVICE/IP_UNICAST_IF 等 setsockopt）。Rust 端提前在
        // JSON 解析阶段做 name→index 解析，避免 connect/accept 高频路径上 syscall。
        //
        // 解析失败在装配期已被 [`Self::validate_sockopt_json`] 硬拒（bd fop51，
        // 对齐 Go 三平台硬错），这里的 warn 降级只剩 programmatic 构造面
        // （不经配置门的直接构造）可达，属兜底而非生产路径。
        if let Some(v) = obj.get("interface").and_then(|v| v.as_str()) {
            use crate::sockopt::resolve_interface_index;
            match resolve_interface_index(v) {
                Ok(idx) => opts.bind_if_index = idx,
                Err(e) => crate::LOG.warn(format!(
                    "interface={v} error={e} failed to resolve interface name to index (Go sockopt rejects); ignoring sockopt.interface"
                )),
            }
        }
        // Happy Eyeballs（bd 0ko，Go `SocketConfig.HappyEyeballs`）。
        if let Some(he) = obj.get("happyEyeballs").and_then(|v| v.as_object()) {
            let mut cfg = HappyEyeballsConfig::default();
            if let Some(v) = he.get("prioritizeIPv6").and_then(|v| v.as_bool()) {
                cfg.prioritize_ipv6 = v;
            }
            if let Some(v) = he.get("tryDelayMs").and_then(|v| v.as_u64()) {
                cfg.try_delay_ms = v;
            }
            if let Some(v) = he.get("interleave").and_then(|v| v.as_u64()) {
                cfg.interleave = v as u32;
            }
            if let Some(v) = he.get("maxConcurrentTry").and_then(|v| v.as_u64()) {
                cfg.max_concurrent_try = v as u32;
            }
            opts.happy_eyeballs = Some(cfg);
        }
        // domainStrategy（Go transport_sockopt.go:96-116，大小写不敏感；运行时
        // 路径对未知值宽容回退 AsIs 并 warn——装配期 validate_sockopt_json 硬错）。
        if let Some(v) = obj.get("domainStrategy").and_then(|v| v.as_str()) {
            opts.domain_strategy = parse_domain_strategy(v).unwrap_or_else(|| {
                crate::LOG.warn(format!("value={v} unsupported domain strategy, fallback to AsIs"));
                crate::sockopt::DomainStrategy::AsIs
            });
        }
        // addressPortStrategy（Go transport_sockopt.go:124-146，同上宽容）。
        if let Some(v) = obj.get("addressPortStrategy").and_then(|v| v.as_str()) {
            opts.address_port_strategy = parse_address_port_strategy(v).unwrap_or_else(|| {
                crate::LOG
                    .warn(format!("value={v} unsupported address port strategy, fallback to None"));
                crate::sockopt::AddressPortStrategy::None
            });
        }
        // customSockopt（Go `SocketConfig.CustomSockopt` 字段 20，infra/conf
        // transport_sockopt.go:12-19/123-135；全 string 字段原样透传，应用层
        // `apply_custom_sockopt` 按 system/network 过滤后 setsockopt）。
        if let Some(arr) = obj.get("customSockopt").and_then(|v| v.as_array()) {
            opts.custom_sockopt = arr
                .iter()
                .filter_map(|c| {
                    let o = c.as_object()?;
                    Some(crate::sockopt::CustomSockopt {
                        system: o
                            .get("system")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string(),
                        network: o
                            .get("network")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string(),
                        level: o
                            .get("level")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string(),
                        opt: o.get("opt").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
                        value: o
                            .get("value")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string(),
                        r#type: o
                            .get("type")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string(),
                    })
                })
                .collect();
        }

        // trustedXForwardedFor（Go `SocketConfig.TrustedXForwardedFor` 字段 23，
        // JSON 字符串数组；headers.go ApplyTrustedXForwardedFor 信任门控名单）。
        if let Some(v) = obj.get("trustedXForwardedFor").and_then(|v| v.as_array()) {
            opts.trusted_x_forwarded_for =
                v.iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
        }
        opts
    }
}

/// `domainStrategy` 字符串 → 枚举。对应 Go transport_sockopt.go:96-116
/// 的 `strings.ToLower` switch；未知值返回 `None`（Go conf Build 硬错）。
/// 运行时路径（[`StreamSettings::socket_options`]）对 None 宽容回退 AsIs 并
/// warn（programmatic 构造可达）；装配期 [`StreamSettings::validate_sockopt_json`]
/// 对 None 硬错，对齐 Go。
fn parse_domain_strategy(s: &str) -> Option<crate::sockopt::DomainStrategy> {
    use crate::sockopt::DomainStrategy;
    match s.to_ascii_lowercase().as_str() {
        "asis" | "" => Some(DomainStrategy::AsIs),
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

/// `addressPortStrategy` 字符串 → 枚举。对应 Go transport_sockopt.go:124-146；
/// 未知值 `None`（Go 硬错），处置同 [`parse_domain_strategy`]。
fn parse_address_port_strategy(s: &str) -> Option<crate::sockopt::AddressPortStrategy> {
    use crate::sockopt::AddressPortStrategy;
    match s.to_ascii_lowercase().as_str() {
        "none" | "" => Some(AddressPortStrategy::None),
        "srvportonly" => Some(AddressPortStrategy::SrvPortOnly),
        "srvaddressonly" => Some(AddressPortStrategy::SrvAddressOnly),
        "srvportandaddress" => Some(AddressPortStrategy::SrvPortAndAddress),
        "txtportonly" => Some(AddressPortStrategy::TxtPortOnly),
        "txtaddressonly" => Some(AddressPortStrategy::TxtAddressOnly),
        "txtportandaddress" => Some(AddressPortStrategy::TxtPortAndAddress),
        _ => None,
    }
}

/// `tproxy` 值 → bool。Go JSON `tproxy` 是字符串枚举（transport_sockopt.go:48，
/// Build() :85-93）：`"tproxy"` / `"redirect"`（大小写不敏感）启用透明代理，其余值
/// 静默 Off（与 Go 一致不报错）；Rust 历史上解析 bool——双类型兼容：bool 原样，
/// 字符串按 Go 枚举，其他类型 false。
fn parse_tproxy(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::String(s) => {
            matches!(s.to_ascii_lowercase().as_str(), "tproxy" | "redirect")
        },
        _ => false,
    }
}

/// 把 `network` 值映射到对应 JSON settings 字段名。
///
/// Go `infra/conf/transport_internet.go::transportConfigCreator` 按字符串名注册 creator，
/// JSON 字段名约定为 `<proto>Settings`（Go 侧字段清单见 `transport_internet.go:59-70`：
/// `rawSettings`/`tcpSettings`/`xhttpSettings`/`splithttpSettings`/`kcpSettings`/
/// `grpcSettings`/`wsSettings`/`httpupgradeSettings`/`hysteriaSettings`/
/// `masqueSettings`/`xdriveSettings`）。
///
/// 网络名 → 规范协议名的归一走 [`xray_common::net::transport::canonical_transport_protocol`]
/// （与 xray-conf 的未知名硬错共用同一张表），此处只负责「协议名 → JSON 字段名」。
fn protocol_settings_key(protocol: &str) -> Option<&'static str> {
    use xray_common::net::transport::{TransportProtocol, canonical_transport_protocol};
    match canonical_transport_protocol(protocol)? {
        TransportProtocol::Tcp => Some("tcpSettings"),
        TransportProtocol::Mkcp => Some("kcpSettings"),
        TransportProtocol::Websocket => Some("wsSettings"),
        TransportProtocol::Grpc => Some("grpcSettings"),
        TransportProtocol::HttpUpgrade => Some("httpupgradeSettings"),
        TransportProtocol::SplitHttp => Some("splithttpSettings"),
        TransportProtocol::Quic => Some("quicSettings"),
        TransportProtocol::Hysteria => Some("hysteriaSettings"),
        TransportProtocol::DomainSocket => Some("dsSettings"),
        TransportProtocol::Masque => Some("masqueSettings"),
        TransportProtocol::XDrive => Some("xdriveSettings"),
        // REALITY 在 Go 侧是 security 类型而非网络名（`tls.Config`），无 `<proto>Settings`
        // 字段；Rust 的 reality transport 配置走 `realitySettings`（security 侧）。
        TransportProtocol::Reality => None,
    }
}

/// 检查 `streamSettings` JSON 中已移除的特性，返回 Go 对齐警告文案。
///
/// Go 基准（`infra/conf/transport_internet.go`，均在 conf Build 硬报错）：
/// - `:988-989` `h2`/`h3`/`http` 传输 → HTTP transport（单一文案，三别名同触发）
/// - `:990-991` `quic` 传输 → QUIC transport
/// - `:1824-1827` finalmask `xdns` 的 `domain` 键（注：非 SOCKS 设置， Go 侧属 finalmask tcp 链的
///   Xdns 配置）
/// - `:2048-2049` `security == "xtls"` → Legacy XTLS
///
/// Rust 保留现有宽容行为：`from_json` 仅 warn 不阻断，协议映射/安全层判定不变。
fn removed_feature_warnings(v: &serde_json::Value) -> Vec<String> {
    let mut warnings = Vec::new();
    let protocol =
        v.get("method").or_else(|| v.get("network")).and_then(|n| n.as_str()).unwrap_or("tcp");
    match protocol.to_ascii_lowercase().as_str() {
        "http" | "h2" | "h3" => warnings.push(removed_feature_message(
            "HTTP transport (without header padding, etc.)",
            "XHTTP stream-one H2 & H3",
        )),
        "quic" => warnings.push(removed_feature_message(
            "QUIC transport (without web service, etc.)",
            "XHTTP stream-one H3",
        )),
        _ => {},
    }
    let security = v.get("security").and_then(|s| s.as_str()).unwrap_or("");
    if security.eq_ignore_ascii_case("xtls") {
        warnings
            .push(removed_feature_message("Legacy XTLS", "xtls-rprx-vision with TLS or REALITY"));
    }
    let tcp_masks = v.get("finalmask").and_then(|f| f.get("tcp")).and_then(|t| t.as_array());
    if let Some(entries) = tcp_masks {
        for entry in entries {
            let is_xdns = entry.get("type").and_then(|t| t.as_str()) == Some("xdns");
            let has_domain = entry.get("settings").and_then(|s| s.get("domain")).is_some();
            if is_xdns && has_domain {
                warnings
                    .push(removed_feature_message("domain", "domains(server) & resolvers(client)"));
            }
        }
    }
    warnings
}

/// Transport dialer 全局注册表。对应 Go `transportDialerCache`。
static TRANSPORT_DIALER_CACHE: OnceLock<RwLock<HashMap<String, TransportDialFn>>> = OnceLock::new();

fn cache() -> &'static RwLock<HashMap<String, TransportDialFn>> {
    TRANSPORT_DIALER_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Transport dialer 注册表最大条目数。
const MAX_DIALER_ENTRIES: usize = 256;

/// 注册 transport 协议拨号函数。对应 Go `RegisterTransportDialer`。
///
/// 同名协议重复注册返回错误。协议名大小写敏感（Go 端用 lowercase）。
pub fn register_transport_dialer(protocol: &str, dialer: TransportDialFn) -> io::Result<()> {
    let mut cache = cache().write();
    if cache.contains_key(protocol) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{protocol} dialer already registered"),
        ));
    }
    if cache.len() >= MAX_DIALER_ENTRIES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("transport dialer registry full ({MAX_DIALER_ENTRIES})"),
        ));
    }
    cache.insert(protocol.to_string(), dialer);
    Ok(())
}

/// 按 protocol 名查找 transport dialer。
///
/// 返回 `None` 表示该协议未注册。
#[must_use]
pub fn get_transport_dialer(protocol: &str) -> Option<TransportDialFn> {
    cache().read().get(protocol).cloned()
}

/// 上层 transport 拨号。对应 Go `dialer.go::Dial`。
///
/// 按 `protocol` 查找注册的 dialer，调用它建立连接。
/// TCP 协议（`"tcp"` / `"tls"`）用 `system_dialer::dial_system`。
///
/// # 错误
///
/// - `NotFound`：protocol 未注册
/// - dialer 内部错误透传
///
/// 上层 transport 拨号（旧入口，等价于 `dial_with_settings(dest, &StreamSettings::tcp(),
/// sockopt)`）。
///
/// **新代码应优先使用 [`dial_with_settings`] / [`dial`]。** 本函数保留向后兼容。
pub async fn dial_transport(
    protocol: &str,
    destination: &Destination,
    sockopt: &SocketOptions,
) -> io::Result<Box<dyn Connection>> {
    let settings = StreamSettings { protocol: protocol.to_string(), ..StreamSettings::tcp() };
    dial_with_settings(protocol, destination, sockopt, &settings).await
}

/// 按 protocol 名查 transport dialer 并传入完整 streamSettings 拨号。
///
/// 对应 Go `transportDialerCache[protocol](ctx, dest, streamSettings)`。
/// tcp/raw 默认注册了含 security 包装的 dialer（`xray-transport-tcp`），
/// 故 `network:"tcp", security:"tls"` 等配置会正确包装 TLS。未注册时
/// 仅裸 TCP（security 空/`none`）允许 fallback 到 `system_dialer::dial_system`；
/// 显式要求 TLS/REALITY 必须 fail-closed（typed `NotFound`，开 socket 前拒绝），
/// 不得降级成明文绕过安全层（GH #576）。
pub async fn dial_with_settings(
    protocol: &str,
    destination: &Destination,
    sockopt: &SocketOptions,
    settings: &StreamSettings,
) -> io::Result<Box<dyn Connection>> {
    // 先查注册的 transport dialer（tcp/ws/grpc/... 注册到全局表）。
    if let Some(dialer_fn) = get_transport_dialer(protocol) {
        return dialer_fn(destination, sockopt, settings).await;
    }
    // fallback：未注册协议（如未调用 register_dialer 的测试环境），
    // 仅裸 tcp/raw 走系统拨号；TLS/REALITY 由注册的 tcp dialer 应用安全层，
    // 缺失时拒绝而不是明文降级。
    if protocol == "tcp" || protocol == "raw" {
        settings.validate_security()?;
        if settings.is_tls() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "{protocol} dialer not registered; refusing plaintext fallback for security={}",
                    settings.security
                ),
            ));
        }
        return crate::system_dialer::dial_system(destination, sockopt).await;
    }
    Err(io::Error::new(io::ErrorKind::NotFound, format!("{protocol} dialer not registered")))
}

/// 顶层 transport 入口。对应 Go `transport/internet/dialer.go::Dial`。
///
/// 按 `settings.protocol` 查 transport dialer。`settings = None` 等价 TCP 裸连。
///
/// # 错误
///
/// - `NotFound`：protocol 未注册
/// - dialer 内部错误透传
pub async fn dial(
    destination: &Destination,
    settings: &StreamSettings,
    sockopt: &SocketOptions,
) -> io::Result<Box<dyn Connection>> {
    // 未知/已移除 security 硬错（Go transport_internet.go Build 语义），覆盖全部 transport。
    settings.validate_security()?;
    dial_with_settings(&settings.protocol, destination, sockopt, settings).await
}

#[cfg(test)]
mod transport_cache_tests {
    use std::net::Ipv4Addr;

    use xray_common::net::{address::Address, port::Port};

    use super::*;

    // ===== removed_feature_warnings（Go infra/conf/transport_internet.go 对齐）=====

    fn rfw(json: &str) -> Vec<String> {
        removed_feature_warnings(&serde_json::from_str(json).unwrap())
    }

    #[test]
    fn validate_security_accepts_known_values() {
        for sec in ["", "none", "tls", "reality", "TLS"] {
            let s = StreamSettings { security: sec.to_string(), ..StreamSettings::tcp() };
            assert!(s.validate_security().is_ok(), "security={sec:?} must be accepted");
        }
    }

    #[test]
    fn validate_security_rejects_xtls_and_unknown() {
        let xtls = StreamSettings { security: "xtls".into(), ..StreamSettings::tcp() };
        let err = xtls.validate_security().unwrap_err().to_string();
        assert!(err.contains("Legacy XTLS"), "got: {err}");
        let bogus = StreamSettings { security: "tlss".into(), ..StreamSettings::tcp() };
        let err = bogus.validate_security().unwrap_err().to_string();
        assert!(err.contains("Unknown security"), "got: {err}");
    }

    /// bd vwhnw：`from_json` 是 `security` / `protocol` 的归一化真源。上游 Go
    /// `transport_internet.go:98` 是 `switch strings.ToLower(c.Security)`，
    /// `TransportProtocol.Build` 亦 `strings.ToLower` ⇒ 大写变体是真 TLS/真协议。
    /// 归一后下游全部精确匹配（`== "reality"`、`== "tcp"`、dialer 注册表键）才成立。
    #[test]
    fn from_json_normalizes_protocol_and_security() {
        let s = StreamSettings::from_json(Some(&serde_json::json!({
            "network": "WS",
            "security": "TLS"
        })));
        assert_eq!(s.protocol, "ws", "protocol 须归一小写才能命中注册表键");
        assert_eq!(s.security, "tls");
        assert!(s.is_tls());

        let r = StreamSettings::from_json(Some(&serde_json::json!({
            "network": "TCP",
            "security": "REALITY"
        })));
        assert_eq!(r.protocol, "tcp");
        assert_eq!(r.security, "reality", "`== \"reality\"` 分支（入站/传输）依赖此不变量");
        assert!(r.is_tls());

        // 缺省不变
        let d = StreamSettings::from_json(Some(&serde_json::json!({})));
        assert_eq!((d.protocol.as_str(), d.security.as_str()), ("tcp", ""));
    }

    /// bd hjtlk B0/R1：fronting 缺省 `None`——不含 address/port 的既有 JSON 解析结果
    /// 零变化（其他 transport 不受新字段影响）。
    #[test]
    fn from_json_fronting_defaults_to_none() {
        let s = StreamSettings::from_json(Some(&serde_json::json!({
            "network": "ws", "security": "tls", "wsSettings": {"path": "/x"},
            "tlsSettings": {"serverName": "s.example.com"}
        })));
        assert_eq!(s.protocol, "ws");
        assert_eq!(s.security, "tls");
        assert!(s.transport_json.is_some());
        assert!(s.security_json.is_some());
        assert!(s.fronting.is_none());
        assert!(StreamSettings::from_json(None).fronting.is_none());
        // 仅 port 无 address → Go 侧 Address nil 不建 Destination ⇒ None。
        let p = StreamSettings::from_json(Some(&serde_json::json!({
            "network": "xdrive", "port": 8443
        })));
        assert!(p.fronting.is_none());
    }

    /// fronting 解析：address+port → `Some((addr, port))`；仅 address → port 0
    /// （Go memory_settings.go:39-44：Address 非 nil 即建 Destination，Port 缺省 0）。
    #[test]
    fn from_json_fronting_parses_address_port() {
        let s = StreamSettings::from_json(Some(&serde_json::json!({
            "network": "xdrive", "address": "front.example.com", "port": 8443
        })));
        assert_eq!(s.fronting, Some((Address::new_domain("front.example.com"), 8443)));

        let ip = StreamSettings::from_json(Some(&serde_json::json!({
            "network": "xdrive", "address": "127.0.0.1"
        })));
        assert_eq!(
            ip.fronting.map(|(a, p)| (a.to_string(), p)),
            Some(("127.0.0.1".to_string(), 0))
        );
    }

    #[test]
    fn removed_warnings_http_h2_h3_transport() {
        // Go :988-989（h2/h3/http 同一文案）
        for network in ["http", "h2", "h3", "H2"] {
            let warns = rfw(&format!(r#"{{"network":"{network}"}}"#));
            assert_eq!(
                warns,
                vec![
                    "The feature HTTP transport (without header padding, etc.) has been \
                     removed and migrated to XHTTP stream-one H2 & H3. Please update your \
                     config(s) according to release note and documentation."
                        .to_string()
                ],
                "network={network}"
            );
        }
    }

    #[test]
    fn removed_warnings_quic_transport() {
        // Go :990-991
        assert_eq!(
            rfw(r#"{"network":"quic"}"#),
            vec![
                "The feature QUIC transport (without web service, etc.) has been removed \
                 and migrated to XHTTP stream-one H3. Please update your config(s) \
                 according to release note and documentation."
                    .to_string()
            ]
        );
    }

    #[test]
    fn removed_warnings_legacy_xtls_security() {
        // Go :2048-2049（大小写不敏感，与 Go strings.ToLower 一致）
        assert_eq!(
            rfw(r#"{"security":"xtls"}"#),
            vec![
                "The feature Legacy XTLS has been removed and migrated to \
                 xtls-rprx-vision with TLS or REALITY. Please update your config(s) \
                 according to release note and documentation."
                    .to_string()
            ]
        );
        assert_eq!(rfw(r#"{"security":"XTLS"}"#).len(), 1);
    }

    #[test]
    fn removed_warnings_xdns_domain() {
        // Go :1824-1827（finalmask tcp 链 xdns 的 settings.domain）
        let warns =
            rfw(r#"{"finalmask":{"tcp":[{"type":"xdns","settings":{"domain":"t.example.com"}}]}}"#);
        assert_eq!(
            warns,
            vec![
                "The feature domain has been removed and migrated to domains(server) & \
                 resolvers(client). Please update your config(s) according to release \
                 note and documentation."
                    .to_string()
            ]
        );
        // xdns 无 domain（用 domains/resolvers 新形式）不触发
        assert!(
            rfw(r#"{"finalmask":{"tcp":[{"type":"xdns","settings":{"domains":["a.com"]}}]}}"#)
                .is_empty()
        );
    }

    #[test]
    fn removed_warnings_clean_config_is_empty() {
        // 常规 tcp/tls/ws 配置不触发任何警告
        assert!(
            rfw(r#"{"network":"tcp","security":"tls","tlsSettings":{"alpn":["h2"]}}"#).is_empty()
        );
        assert!(rfw(r#"{"network":"ws","security":"reality"}"#).is_empty());
        assert!(rfw("{}").is_empty());
    }

    #[test]
    fn socket_options_parses_sockopt_json() {
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({
            "mark": 255,
            "tcpFastOpen": true,
            "tcpKeepAliveInterval": 30,
            "tcpKeepAliveIdle": 60,
            "tcpMptcp": true,
            "v6only": true,
            "tcpCongestion": "bbr",
            "tproxy": true,
            "reusePort": true
        }));
        let o = s.socket_options();
        assert_eq!(o.mark, 255);
        assert!(o.tcp_fast_open);
        assert!(o.tcp_mptcp);
        assert_eq!(o.tcp_keepalive_interval, std::time::Duration::from_secs(30));
        assert_eq!(o.tcp_keepalive_idle, std::time::Duration::from_secs(60));
        assert!(o.ipv6_only);
        assert_eq!(o.tcp_congestion.as_deref(), Some("bbr"));
        assert!(o.tproxy);
        assert!(o.reuse_port);
    }
    /// Windows：`sockopt.interface` 在配置解析期解析为 `bind_if_index`
    /// （Go `InterfaceByName` + `IP_UNICAST_IF`）。修复前 Windows 侧
    /// `resolve_interface_index` 恒 `Unsupported` ⇒ 该键 warn 后被静默丢弃。
    #[cfg(windows)]
    #[test]
    fn socket_options_resolves_interface_name_on_windows() {
        let iface = xray_common::net::interface::interfaces()
            .expect("enumerate adapters")
            .into_iter()
            .find(|i| i.index > 0)
            .expect("at least one adapter with an ifindex");
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({ "interface": iface.name }));
        assert_eq!(
            s.socket_options().bind_if_index,
            iface.index,
            "interface={} 应解析为该适配器索引",
            iface.name
        );
        // 不存在的网卡名：`socket_options()` 这一层（programmatic 构造面）仍降级
        // warn + 索引 0；生产装配必经 `validate_sockopt_json` 硬拒（bd fop51，
        // 见 `validate_sockopt_json_rejects_unknown_interface`）。
        s.sockopt_json = Some(serde_json::json!({ "interface": "no-such-adapter-doubj" }));
        assert_eq!(s.socket_options().bind_if_index, 0);
    }

    #[test]
    fn socket_options_defaults_without_json() {
        let s = StreamSettings::tcp();
        assert_eq!(s.socket_options(), SocketOptions::default());
    }

    #[test]
    fn socket_options_tfo_accepts_numeric_one() {
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({ "tcpFastOpen": 1 }));
        assert!(s.socket_options().tcp_fast_open);
    }

    /// uasr⑥：tcpFastOpen 数字=queue 长度语义（Go transport_sockopt.go:71-84）：
    /// 任意正数启用（256 不再被 ==1 误判禁用）、0/负数禁用。
    #[test]
    fn socket_options_tfo_numeric_queue_length() {
        for on in [256, 65_535, 2] {
            let mut s = StreamSettings::tcp();
            s.sockopt_json = Some(serde_json::json!({ "tcpFastOpen": on }));
            assert!(s.socket_options().tcp_fast_open, "tfo={on} must enable");
        }
        for off in [0, -1, -65_535] {
            let mut s = StreamSettings::tcp();
            s.sockopt_json = Some(serde_json::json!({ "tcpFastOpen": off }));
            assert!(!s.socket_options().tcp_fast_open, "tfo={off} must disable");
        }
    }

    /// bd kyy50：Go `tcpKeepAliveIdle/-Interval < 0` = 关闭 keepalive
    /// （system_dialer.go:114-117 `Enable=false`）。此前 `as_u64()` 把 -1 静默吞成
    /// None → 配置变成"什么都不做"，仍按 Chrome 45s 缺省探测。修后两字段归零
    /// （[`set_keepalive_config`] 双零直接 no-op = 不设 SO_KEEPALIVE）。
    #[test]
    fn socket_options_negative_keepalive_disables_keepalive() {
        use super::StreamSettings;
        for json in [
            serde_json::json!({ "tcpKeepAliveIdle": -1 }),
            serde_json::json!({ "tcpKeepAliveInterval": -1 }),
            serde_json::json!({ "tcpKeepAliveIdle": -1, "tcpKeepAliveInterval": 0 }),
            serde_json::json!({ "tcpKeepAliveIdle": -1, "tcpKeepAliveInterval": -1 }),
        ] {
            let mut s = StreamSettings::tcp();
            s.sockopt_json = Some(json.clone());
            // 纯负/零组合不是 Go 的硬错面（idle×interval==0）。
            StreamSettings::validate_sockopt_json(s.sockopt_json.as_ref())
                .expect("negative-or-zero keepalive is legal");
            let o = s.socket_options();
            assert_eq!(o.tcp_keepalive_idle, std::time::Duration::ZERO, "json={json}");
            assert_eq!(o.tcp_keepalive_interval, std::time::Duration::ZERO, "json={json}");
        }
    }

    /// bd kyy50：Go `system_dialer.go:111` idle×interval<0 硬错（一关一开自相矛盾）。
    #[test]
    fn validate_sockopt_json_rejects_mixed_sign_keepalive() {
        use super::StreamSettings;
        for json in [
            serde_json::json!({ "tcpKeepAliveIdle": -1, "tcpKeepAliveInterval": 30 }),
            serde_json::json!({ "tcpKeepAliveIdle": 30, "tcpKeepAliveInterval": -1 }),
        ] {
            let err = StreamSettings::validate_sockopt_json(Some(&json))
                .expect_err("mixed-sign keepalive must reject");
            assert!(err.to_string().contains("TcpKeepAliveIdle"), "json={json} err={err}");
        }
        for json in [
            serde_json::json!({ "tcpKeepAliveIdle": -1, "tcpKeepAliveInterval": 0 }),
            serde_json::json!({ "tcpKeepAliveIdle": -1, "tcpKeepAliveInterval": -1 }),
            serde_json::json!({ "tcpKeepAliveIdle": 60, "tcpKeepAliveInterval": 30 }),
        ] {
            StreamSettings::validate_sockopt_json(Some(&json)).expect("legal keepalive combo");
        }
    }

    /// uasr⑤⑥：sockopt 启动期校验——非法 tfo 类型 / int32 越界硬错，
    /// 合法配置通过（Go 解码期硬错对齐）。
    #[test]
    fn validate_sockopt_json_hard_errors_and_ok() {
        use super::StreamSettings;
        // 字符串 tfo → 拒（Go :82 "only boolean and integer value is acceptable"）。
        let err = StreamSettings::validate_sockopt_json(Some(&serde_json::json!({"tcpFastOpen":
            "yes"})))
        .expect_err("string tfo must reject");
        assert!(err.to_string().contains("tcpFastOpen"), "{err}");
        // int32 越界 → 拒。
        for key in [
            "mark",
            "tcpWindowClamp",
            "tcpMaxSeg",
            "tcpUserTimeout",
            "receiveBufferSize",
            "sendBufferSize",
        ] {
            let obj = serde_json::json!({ key: 9_000_000_000i64 });
            let err = StreamSettings::validate_sockopt_json(Some(&obj)).expect_err("must reject");
            assert!(err.to_string().contains(key), "key={key} err={err}");
        }
        // 合法：边界值 + 全字段。
        let ok = serde_json::json!({
            "mark": 255,
            "tcpWindowClamp": -1,
            "tcpMaxSeg": 536,
            "tcpUserTimeout": 30_000,
            "receiveBufferSize": 1_048_576,
            "sendBufferSize": 2_097_152,
            "tcpKeepAliveInterval": 30,
            "tcpFastOpen": 65_535
        });
        assert!(StreamSettings::validate_sockopt_json(Some(&ok)).is_ok());
        // 缺省/null。
        assert!(StreamSettings::validate_sockopt_json(None).is_ok());
        assert!(StreamSettings::validate_sockopt_json(Some(&serde_json::Value::Null)).is_ok());
    }

    /// bd fop51：`sockopt.interface` 名字解析失败 ⇒ 装配期 Err（Go windows
    /// sockopt_windows.go:36-39 "failed to find the interface"、darwin :136-140
    /// "failed to get interface <name>"、linux :23-27 BindToDevice 失败，全是硬错）。
    /// 消息必须能定位到写错的那个名字。
    #[test]
    fn validate_sockopt_json_rejects_unknown_interface() {
        use super::StreamSettings;
        let obj = serde_json::json!({ "interface": "no-such-nic-xyz" });
        let err = StreamSettings::validate_sockopt_json(Some(&obj))
            .expect_err("unknown interface must reject at assembly");
        assert!(err.to_string().contains("no-such-nic-xyz"), "{err}");
    }

    /// 不回归：`interface` 未配置 / 空串（Go `config.Interface != ""` 门）仍放行。
    #[test]
    fn validate_sockopt_json_accepts_absent_or_empty_interface() {
        use super::StreamSettings;
        assert!(StreamSettings::validate_sockopt_json(Some(&serde_json::json!({}))).is_ok());
        assert!(
            StreamSettings::validate_sockopt_json(Some(&serde_json::json!({ "interface": "" })))
                .is_ok()
        );
        assert!(StreamSettings::validate_sockopt_json(None).is_ok());
    }

    /// 真实存在网卡名放行：windows 取首个枚举适配器，linux `lo`，macOS `lo0`。
    /// freebsd 不在此测：Go `sockopt_freebsd.go` 根本不读 `Interface`，本仓同样不校验。
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn validate_sockopt_json_accepts_existing_interface() {
        use super::StreamSettings;
        #[cfg(windows)]
        let name = xray_common::net::interface::interfaces()
            .expect("enumerate adapters")
            .into_iter()
            .find(|i| i.index > 0)
            .expect("at least one adapter with an ifindex")
            .name;
        #[cfg(target_os = "linux")]
        let name = String::from("lo");
        #[cfg(target_os = "macos")]
        let name = String::from("lo0");
        let obj = serde_json::json!({ "interface": name });
        StreamSettings::validate_sockopt_json(Some(&obj))
            .unwrap_or_else(|e| panic!("interface={name} 应放行：{e}"));
    }

    /// 票 037f：domainStrategy / addressPortStrategy 非法值装配期硬错（对齐 Go
    /// transport_sockopt.go:117/:146 "unsupported ... strategy"）；合法全表 +
    /// 缺省放行；运行时 socket_options 路径对未知值仍宽容回退（不走此门）。
    #[test]
    fn validate_sockopt_json_rejects_unknown_strategies() {
        use super::StreamSettings;
        // 非法值 → 拒，指名键 + 值。
        for (key, bad) in
            [("domainStrategy", "UseIPv4 "), ("addressPortStrategy", "srvPortOnlyTypo")]
        {
            let obj = serde_json::json!({ key: bad });
            let err = StreamSettings::validate_sockopt_json(Some(&obj))
                .expect_err("unknown strategy must reject at assembly");
            let msg = err.to_string();
            assert!(msg.contains(key) && msg.contains(bad), "key={key} err={msg}");
        }
        // 合法全表（Go switch 全集）→ 放行。
        for s in [
            "",
            "asis",
            "UseIP",
            "useipv4",
            "USEIPV6",
            "useipv4v6",
            "useipv6v4",
            "forceip",
            "forceipv4",
            "forceipv6",
            "forceipv4v6",
            "forceipv6v4",
        ] {
            assert!(
                StreamSettings::validate_sockopt_json(Some(&serde_json::json!({
                    "domainStrategy": s
                })))
                .is_ok(),
                "domainStrategy={s:?} must pass"
            );
        }
        for s in [
            "",
            "none",
            "srvPortOnly",
            "srvaddressonly",
            "SRVPORTANDADDRESS",
            "txtportonly",
            "txtaddressonly",
            "txtportandaddress",
        ] {
            assert!(
                StreamSettings::validate_sockopt_json(Some(&serde_json::json!({
                    "addressPortStrategy": s
                })))
                .is_ok(),
                "addressPortStrategy={s:?} must pass"
            );
        }
        // 非字符串类型（如数字）不在字符串门内 → 与既有行为一致放行（运行时忽略）。
        assert!(
            StreamSettings::validate_sockopt_json(Some(&serde_json::json!({
                "domainStrategy": 7
            })))
            .is_ok()
        );
    }

    /// tproxy 双类型解析（Go transport_sockopt.go:48/:85-93 字符串枚举 +
    /// Rust 历史 bool 兼容）。
    #[test]
    fn socket_options_parses_tproxy_string_and_bool() {
        // Go 主形态：字符串枚举，大小写不敏感。
        for s in ["tproxy", "redirect", "TProxy", "REDIRECT"] {
            let mut st = StreamSettings::tcp();
            st.sockopt_json = Some(serde_json::json!({ "tproxy": s }));
            assert!(st.socket_options().tproxy, "tproxy={s} 应启用");
        }
        // 其他字符串 → Off（Go Build() default 分支静默 Off）。
        for s in ["off", "", "on", "tproxyy"] {
            let mut st = StreamSettings::tcp();
            st.sockopt_json = Some(serde_json::json!({ "tproxy": s }));
            assert!(!st.socket_options().tproxy, "tproxy={s} 应 Off");
        }
        // 兼容历史 bool 形态（既有用户配置不能失效）。
        let mut st = StreamSettings::tcp();
        st.sockopt_json = Some(serde_json::json!({ "tproxy": true }));
        assert!(st.socket_options().tproxy);
        let mut st = StreamSettings::tcp();
        st.sockopt_json = Some(serde_json::json!({ "tproxy": false }));
        assert!(!st.socket_options().tproxy);
        // 其他类型（数字）→ false。
        let mut st = StreamSettings::tcp();
        st.sockopt_json = Some(serde_json::json!({ "tproxy": 1 }));
        assert!(!st.socket_options().tproxy);
        // 缺省 false。
        assert!(!StreamSettings::tcp().socket_options().tproxy);
    }

    /// acceptProxyProtocol sockopt 入口解析（Go transport_sockopt.go:49 字段 7）。
    #[test]
    fn socket_options_parses_accept_proxy_protocol() {
        let mut st = StreamSettings::tcp();
        st.sockopt_json = Some(serde_json::json!({ "acceptProxyProtocol": true }));
        assert!(st.socket_options().accept_proxy_protocol);
        let mut st = StreamSettings::tcp();
        st.sockopt_json = Some(serde_json::json!({ "acceptProxyProtocol": false }));
        assert!(!st.socket_options().accept_proxy_protocol);
        // 缺省 false。
        assert!(!StreamSettings::tcp().socket_options().accept_proxy_protocol);
    }

    /// Happy Eyeballs 配置解析（bd 0ko，Go `SocketConfig.HappyEyeballs`）。
    #[test]
    fn socket_options_parses_happy_eyeballs() {
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({
            "happyEyeballs": {
                "prioritizeIPv6": true,
                "tryDelayMs": 250,
                "interleave": 2,
                "maxConcurrentTry": 3
            }
        }));
        let he = s.socket_options().happy_eyeballs.expect("happyEyeballs parsed");
        assert!(he.prioritize_ipv6);
        assert_eq!(he.try_delay_ms, 250);
        assert_eq!(he.interleave, 2);
        assert_eq!(he.max_concurrent_try, 3);

        // 缺省字段取 Go UnmarshalJSON 缺省值（transport_internet.go:1021）。
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({ "happyEyeballs": {} }));
        let he = s.socket_options().happy_eyeballs.expect("happyEyeballs parsed");
        assert_eq!(
            he,
            HappyEyeballsConfig {
                prioritize_ipv6: false,
                interleave: 1,
                try_delay_ms: 0,
                max_concurrent_try: 4,
            }
        );

        // 无 happyEyeballs 字段 → None（默认关闭，对齐 Go TryDelayMs:0）。
        assert!(StreamSettings::tcp().socket_options().happy_eyeballs.is_none());
    }

    /// dialerProxy 解析（bd enk，Go SocketConfig.DialerProxy）。
    #[test]
    fn socket_options_parses_dialer_proxy() {
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({ "dialerProxy": "proxy-out" }));
        assert_eq!(s.socket_options().dialer_proxy, "proxy-out");
        // 缺省为空串。
        assert_eq!(StreamSettings::tcp().socket_options().dialer_proxy, "");
    }

    /// trustedXForwardedFor 解析（Go `SocketConfig.TrustedXForwardedFor`
    /// 字段 23，repeated string，JSON 字符串数组）。
    #[test]
    fn socket_options_parses_trusted_x_forwarded_for() {
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({
            "trustedXForwardedFor": ["X-Real-IP", "CF-Connecting-IP"]
        }));
        assert_eq!(
            s.socket_options().trusted_x_forwarded_for,
            vec!["X-Real-IP".to_string(), "CF-Connecting-IP".to_string()]
        );
        // 缺省为空名单（默认永不采纳 XFF）。
        assert!(StreamSettings::tcp().socket_options().trusted_x_forwarded_for.is_empty());
    }

    /// 末端 5 字段解析（Go infra/conf/transport_sockopt.go:55-62 字段定义：
    /// tcpWindowClamp/tcpMaxSeg/penetrate/tcpUserTimeout 四标量 + customSockopt
    /// 列表 roundtrip；customSockopt 全 string 字段原样透传）。
    #[test]
    fn socket_options_parses_end_fields_and_custom_sockopt() {
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({
            "tcpWindowClamp": 65536,
            "tcpMaxSeg": 1200,
            "tcpUserTimeout": 10000,
            "receiveBufferSize": 1048576,
            "sendBufferSize": 2097152,
            "penetrate": true,
            "customSockopt": [
                { "system": "linux", "network": "tcp", "level": "6",
                  "opt": "5", "value": "1", "type": "int" },
                { "network": "udp", "opt": "123", "value": "hello", "type": "str" }
            ]
        }));
        let o = s.socket_options();
        assert_eq!(o.tcp_window_clamp, 65536);
        assert_eq!(o.tcp_max_seg, 1200);
        assert_eq!(o.tcp_user_timeout, 10000);
        // receiveBufferSize（本仓库 opt-in 扩展）。
        assert_eq!(o.receive_buffer_size, 1048576);
        // sendBufferSize（本仓库 opt-in 扩展，QUIC 系 UDP 端点消费）。
        assert_eq!(o.send_buffer_size, 2097152);
        assert!(o.penetrate);
        // customSockopt 列表逐条 roundtrip（Go CustomSockoptConfig 六字段）。
        assert_eq!(o.custom_sockopt.len(), 2);
        assert_eq!(o.custom_sockopt[0].system, "linux");
        assert_eq!(o.custom_sockopt[0].network, "tcp");
        assert_eq!(o.custom_sockopt[0].level, "6");
        assert_eq!(o.custom_sockopt[0].opt, "5");
        assert_eq!(o.custom_sockopt[0].value, "1");
        assert_eq!(o.custom_sockopt[0].r#type, "int");
        assert_eq!(o.custom_sockopt[1].network, "udp");
        assert_eq!(o.custom_sockopt[1].opt, "123");
        assert_eq!(o.custom_sockopt[1].value, "hello");
        assert_eq!(o.custom_sockopt[1].r#type, "str");

        // 缺省：无字段 → Default（三 TCP 选项 0 / penetrate false / 列表空）。
        let d = StreamSettings::tcp().socket_options();
        assert_eq!(d.tcp_window_clamp, 0);
        assert_eq!(d.tcp_max_seg, 0);
        assert_eq!(d.tcp_user_timeout, 0);
        assert_eq!(d.receive_buffer_size, 0);
        assert!(!d.penetrate);
        assert!(d.custom_sockopt.is_empty());
    }

    /// domainStrategy/addressPortStrategy 解析（bd 5y8，Go
    /// transport_internet.go:1082-1142，大小写不敏感）。
    #[test]
    fn socket_options_parses_strategies() {
        use crate::sockopt::{AddressPortStrategy, DomainStrategy};
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({
            "domainStrategy": "ForceIPv4v6",
            "addressPortStrategy": "TxtPortAndAddress"
        }));
        let opts = s.socket_options();
        assert_eq!(opts.domain_strategy, DomainStrategy::ForceIPv4v6);
        assert_eq!(opts.address_port_strategy, AddressPortStrategy::TxtPortAndAddress);

        // 大小写不敏感。
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({ "domainStrategy": "USEIP" }));
        assert_eq!(s.socket_options().domain_strategy, DomainStrategy::UseIP);

        // 未知值回退默认（Go conf 层硬报错，此层宽容 + warn）。
        let mut s = StreamSettings::tcp();
        s.sockopt_json = Some(serde_json::json!({
            "domainStrategy": "bogus",
            "addressPortStrategy": "bogus"
        }));
        let opts = s.socket_options();
        assert_eq!(opts.domain_strategy, DomainStrategy::AsIs);
        assert_eq!(opts.address_port_strategy, AddressPortStrategy::None);
    }

    #[test]
    fn register_and_get_transport_dialer() {
        let dialer: TransportDialFn =
            Arc::new(|_dest: &Destination, _sockopt: &SocketOptions, _s: &StreamSettings| {
                Box::pin(async { Err(io::Error::other("test")) })
            });
        // 注册（如果之前已注册同名，忽略 AlreadyExists）。
        let _ = register_transport_dialer("test-protocol-cache", dialer.clone());
        assert!(get_transport_dialer("test-protocol-cache").is_some());
    }

    #[test]
    fn duplicate_registration_returns_error() {
        let dialer: TransportDialFn = Arc::new(|_, _, _| Box::pin(async { unreachable!() }));
        let _ = register_transport_dialer("test-dup-protocol", dialer.clone());
        let result = register_transport_dialer("test-dup-protocol", dialer);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn get_unregistered_returns_none() {
        assert!(get_transport_dialer("nonexistent-protocol").is_none());
    }

    #[tokio::test]
    async fn dial_transport_tcp_uses_system_dialer() {
        // TCP 协议走 system_dialer（应能连接本地 listener）。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let dest = Destination::tcp(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(addr.port()));
        let sockopt = SocketOptions::default();
        let result = dial_transport("tcp", &dest, &sockopt).await;
        assert!(result.is_ok());
        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn dial_transport_unregistered_returns_not_found() {
        let dest = Destination::tcp(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(0));
        let sockopt = SocketOptions::default();
        let result = dial_transport("unregistered-proto", &dest, &sockopt).await;
        match result {
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::NotFound),
            other => {
                let _ = other;
                panic!("expected err");
            },
        }
    }

    #[test]
    fn stream_settings_tcp_default() {
        let s = StreamSettings::from_json(None);
        assert_eq!(s.protocol, "tcp");
        assert!(!s.is_tls());
        assert!(s.transport_json.is_none());
    }

    #[test]
    fn stream_settings_parses_ws_tls() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"network":"ws","security":"tls","wsSettings":{"path":"/ray"},"tlsSettings":{"serverName":"x.com"}}"#
        ).unwrap();
        let s = StreamSettings::from_json(Some(&v));
        assert_eq!(s.protocol, "ws");
        assert!(s.is_tls());
        assert_eq!(
            s.transport_json.as_ref().unwrap().get("path").and_then(|p| p.as_str()),
            Some("/ray")
        );
        assert_eq!(
            s.security_json.as_ref().unwrap().get("serverName").and_then(|n| n.as_str()),
            Some("x.com")
        );
    }

    #[test]
    fn stream_settings_grpc_settings_key() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"network":"grpc","grpcSettings":{"serviceName":"gun"}}"#)
                .unwrap();
        let s = StreamSettings::from_json(Some(&v));
        assert_eq!(s.protocol, "grpc");
        assert_eq!(
            s.transport_json.as_ref().unwrap().get("serviceName").and_then(|n| n.as_str()),
            Some("gun")
        );
    }

    #[test]
    fn stream_settings_method_alias_matches_go() {
        // Go 认 "method" 作 "network" 别名（passwall 生成配置用 method；
        // Go 26.10.17 实测走 httpupgrade）。只读 network 会降级裸 TCP → 服务端拒绝。
        let v: serde_json::Value = serde_json::from_str(
            r#"{"method":"httpupgrade","security":"tls","httpupgradeSettings":{"host":"h","path":"/p"},"tlsSettings":{"serverName":"s"}}"#,
        )
        .unwrap();
        let s = StreamSettings::from_json(Some(&v));
        assert_eq!(s.protocol, "httpupgrade");
        assert!(s.is_tls());
        assert_eq!(
            s.transport_json.as_ref().unwrap().get("path").and_then(|p| p.as_str()),
            Some("/p")
        );
    }

    #[test]
    fn stream_settings_raw_settings_config_override() {
        // Go transport_internet.go:135-136：rawSettings 非空直接覆盖 tcpSettings（raw 优先）。
        let v: serde_json::Value = serde_json::from_str(
            r#"{"network":"raw",
                "rawSettings":{"header":{"type":"http","request":{"path":["/rawpath"]}}},
                "tcpSettings":{"header":{"type":"none"}}}"#,
        )
        .unwrap();
        let s = StreamSettings::from_json(Some(&v));
        let tj = s.transport_json.as_ref().unwrap();
        assert_eq!(
            tj.get("header").and_then(|h| h.get("type")).and_then(|t| t.as_str()),
            Some("http"),
            "rawSettings must override tcpSettings"
        );
        assert_eq!(
            tj.get("header")
                .and_then(|h| h.get("request"))
                .and_then(|r| r.get("path"))
                .and_then(|p| p.get(0))
                .and_then(|p| p.as_str()),
            Some("/rawpath")
        );
    }

    #[test]
    fn stream_settings_tcp_settings_config_still_works() {
        // 无 rawSettings 时 tcpSettings 原语义不回归。
        let v: serde_json::Value = serde_json::from_str(
            r#"{"network":"tcp","tcpSettings":{"header":{"type":"http","request":{"version":"1.1"}}}}"#,
        )
        .unwrap();
        let s = StreamSettings::from_json(Some(&v));
        let tj = s.transport_json.as_ref().unwrap();
        assert_eq!(
            tj.get("header").and_then(|h| h.get("type")).and_then(|t| t.as_str()),
            Some("http")
        );
        assert_eq!(
            tj.get("header")
                .and_then(|h| h.get("request"))
                .and_then(|r| r.get("version"))
                .and_then(|x| x.as_str()),
            Some("1.1")
        );
    }

    #[test]
    fn dial_with_settings_tcp_routes_to_system() {
        // 验证新 dial_with_settings 入口 TCP 路径与旧 dial_transport 等价。
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
            let accept_task = tokio::spawn(async move {
                let _ = listener.accept().await;
            });
            let dest = Destination::tcp(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(addr.port()));
            let sockopt = SocketOptions::default();
            let settings = StreamSettings::tcp();
            let result = dial_with_settings("tcp", &dest, &sockopt, &settings).await;
            assert!(result.is_ok());
            accept_task.await.unwrap();
        });
    }

    /// GH #576：TCP dialer 未注册时，显式 TLS/REALITY 必须 fail-closed（typed
    /// NotFound）且在开 socket 前拒绝，不得降级成明文 TCP。
    async fn assert_unregistered_tls_fails_closed(security: &str) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dest = Destination::tcp(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(addr.port()));
        let settings = StreamSettings { security: security.to_string(), ..StreamSettings::tcp() };
        let result = dial_with_settings("tcp", &dest, &SocketOptions::default(), &settings).await;
        match result {
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::NotFound, "must be typed NotFound"),
            Ok(_) => panic!("security={security} must fail closed without registered tcp dialer"),
        }
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "dial must reject before opening any socket"
        );
    }

    #[tokio::test]
    async fn unregistered_tls_dialer_fails_closed() {
        assert_unregistered_tls_fails_closed("tls").await;
    }

    #[tokio::test]
    async fn unregistered_reality_dialer_fails_closed() {
        assert_unregistered_tls_fails_closed("reality").await;
    }

    /// GH #576：未注册 dialer 时 security=none 的裸 TCP 兼容 fallback 仍保留。
    #[tokio::test]
    async fn unregistered_none_security_keeps_bare_tcp_fallback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept 任务")]
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let dest = Destination::tcp(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(addr.port()));
        let settings = StreamSettings { security: "none".into(), ..StreamSettings::tcp() };
        let result = dial_with_settings("tcp", &dest, &SocketOptions::default(), &settings).await;
        assert!(result.is_ok());
        accept_task.await.unwrap();
    }
}
