#![deny(warnings)]
// 治理红线（bd 75rv ②）：任何 rustc warning 即构建失败；豁免一律显式 allow + 理由
#![cfg_attr(test, allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr))]
// 测试目标统一豁免（print 断言便利）；spawn 走 xray_common::testing（L3
// 闸不豁免），生产禁令不受影响
#![warn(clippy::print_stdout, clippy::print_stderr)]
// 库代码禁直写控制台（诊断走 tracing）；豁免面见各文件 allow 与 clippy.toml 注释
//! # xray-proxy-freedom
//!
//! Freedom 出站代理——直接连接目标地址（不走上游代理），Xray 的“直连”出口。
//! 对应 Go `proxy/freedom/`。
//!
//! ## 切片边界（P6-5 切片1）
//!
//! 实现配置层 + FinalRule 纯逻辑匹配 + 默认 CIDR 常量。
//! Handler/Process/dial/retry + IP CIDR 匹配留切片2。

pub mod config;
pub mod dispatcher;
pub mod error;
pub mod fragment;
pub mod handler;
pub mod inbound;
// P2 批次 B 插件化（差异表 §2.2 第 8 行）：L1/L4 面，wire/splice/finalRules 语义零改动。
pub mod plugin;
pub mod udp;

use std::sync::LazyLock;

use xray_frame::LogFacade;

/// freedom 域日志门面（nn8os 2b 同型处置：裸 tracing 宏 → LogFacade，禁令见
/// clippy.toml tracing 五宏条目）。域 = "freedom"，target `xray_frame::freedom`
/// + mask_secrets。
///
/// crate 级单例（域 = 协议名，全 crate 一个 target）：站点分散在 config/
/// dispatcher/handler/inbound/udp 五模块，逐模块各建一份会重复泄漏 target
/// 字符串且 target 相同——crate 级单份即可（同 wireguard/tun 先例）。
pub(crate) static FREEDOM_LOG: LazyLock<LogFacade> =
    LazyLock::new(|| LogFacade::new("freedom", vec![]));

/// `connection opened` 审计行的惰性载荷（Go freedom.go:400：目标 + 本/远端点）。
///
/// [`LogFacade::emit`] 先过级别门再调 `Display`，所以这里传惰性值而不是
/// `format!` 出的 `String`：info 被过滤时（缺省 `loglevel: warning`）拨号路径
/// 零分配。TCP（dispatcher）与 UDP（udp）两个拨号点共用。
pub(crate) struct ConnectionOpened<'a> {
    /// 拨号目标（`destinationOverride` 改写后，即 Go 的 `destination`）。
    pub(crate) dest: &'a xray_common::net::destination::Destination,
    /// 本/远端点按 [`xray_transport::connection::Connection`] 的原样三态带入：
    /// 底层未提供（`Ok(None)`）与读取失败（`Err`）必须分得开，调用点不得
    /// `.ok()` 抹平——审计行里「读端点出错」不能变成「没有端点」。
    pub(crate) local: std::io::Result<Option<std::net::SocketAddr>>,
    pub(crate) remote: std::io::Result<Option<std::net::SocketAddr>>,
}

impl std::fmt::Display for ConnectionOpened<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("freedom: connection opened to ")?;
        write!(f, "{}, local endpoint ", self.dest)?;
        write_endpoint(f, &self.local)?;
        f.write_str(", remote endpoint ")?;
        write_endpoint(f, &self.remote)
    }
}

/// 端点留痕：`Ok(Some)` 打 `ip:port`；`Ok(None)`（底层未提供）打空串，同 Go
/// freedom.go:400 里 `conn.LocalAddr()` 为 nil 时的渲染——`errors.LogInfo` 的文本
/// 经 `serial.Concat` → `serial.ToString(nil)`，得空串而不是 fmt 的 `<nil>`。
/// `Err` 打 `<nil: 原因>`：Go 的 `LocalAddr()` 失败只回 nil、没有错误通道，
/// 本仓不让读取失败静默并入「未提供」。
fn write_endpoint(
    f: &mut std::fmt::Formatter<'_>,
    endpoint: &std::io::Result<Option<std::net::SocketAddr>>,
) -> std::fmt::Result {
    match endpoint {
        Ok(Some(addr)) => write!(f, "{addr}"),
        Ok(None) => Ok(()),
        Err(e) => write!(f, "<nil: {e}>"),
    }
}

#[cfg(test)]
pub(crate) mod test_support;

pub use config::{
    ALL_NETWORKS, Config, DEFAULT_BLOCK_PRIVATE_CIDRS, DefaultRuleType, DestinationOverride,
    DomainStrategy, FinalRule, FinalRuleConfig, Fragment, Noise, Range, ReplyConfig, RuleAction,
    get_default_rule_type, parse_firewall_rules, warn_deprecated_proxy_protocol,
};
pub use dispatcher::{
    FreedomDispatchBridge, make_dial_fn as make_freedom_dial_fn,
    make_dial_fn_with_config as make_freedom_dial_fn_with_config,
    make_dial_fn_with_sockopt as make_freedom_dial_fn_with_sockopt,
};
pub use error::{FreedomError, Result};
pub use handler::FreedomHandler;
pub use inbound::FreedomInboundHandler;
pub use plugin::FreedomPlugin;

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use xray_common::net::{
        address::Address, destination::Destination, network::Network, port::Port,
    };

    use super::*;

    /// 审计行的端点三态：地址原样 / 底层未提供打空串（同 Go `serial.ToString(nil)`）/
    /// 读端点失败显式带原因——第三态不得退化成第二态（静默吞错）。
    #[test]
    fn connection_opened_renders_endpoint_states() {
        let dest = Destination::new(
            Address::from_ipv4_bytes([192, 0, 2, 7]),
            Port::new(8080),
            Network::TCP,
        );
        let addr: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let line = |local: std::io::Result<Option<SocketAddr>>,
                    remote: std::io::Result<Option<SocketAddr>>| {
            ConnectionOpened { dest: &dest, local, remote }.to_string()
        };

        assert_eq!(
            line(Ok(Some(addr)), Ok(Some(addr))),
            "freedom: connection opened to tcp:192.0.2.7:8080, \
             local endpoint 127.0.0.1:40000, remote endpoint 127.0.0.1:40000"
        );
        assert_eq!(
            line(Ok(None), Ok(None)),
            "freedom: connection opened to tcp:192.0.2.7:8080, local endpoint , remote endpoint "
        );
        assert_eq!(
            line(Err(std::io::Error::other("addr unavailable")), Ok(Some(addr))),
            "freedom: connection opened to tcp:192.0.2.7:8080, \
             local endpoint <nil: addr unavailable>, remote endpoint 127.0.0.1:40000"
        );
    }
}
