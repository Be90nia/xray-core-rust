//! # XMC Login Disconnect 原因（对应 Go `xmc/kick.go`）
//!
//! vanilla 在登录阶段发送的原因都是可翻译 component；字面 `{"text":...}`（旧白名单
//! 拒绝）是客户端可读的指纹。本模块固定 vanilla 的 key 与 Java 异常文本，供服务端
//! 在登录期逐字复现。

pub(crate) const DISCONNECT_TRANSFERS_DISABLED: &str =
    r#"{"translate":"multiplayer.disconnect.transfers_disabled"}"#;
pub(crate) const DISCONNECT_UNVERIFIED_USERNAME: &str =
    r#"{"translate":"multiplayer.disconnect.unverified_username"}"#;
pub(crate) const DISCONNECT_AUTH_SERVERS_DOWN: &str =
    r#"{"translate":"multiplayer.disconnect.authservers_down"}"#;
pub(crate) const DISCONNECT_NOT_WHITELISTED: &str =
    r#"{"translate":"multiplayer.disconnect.not_whitelisted"}"#;
pub(crate) const DISCONNECT_SLOW_LOGIN: &str =
    r#"{"translate":"multiplayer.disconnect.slow_login"}"#;

/// vanilla 26.3 实测的 Java 异常文本（`disconnect.genericReason` 参数）。
pub(crate) const EXCEPTION_INVALID_USERNAME: &str =
    "Internal Exception: java.lang.IllegalStateException: Invalid characters in username";
pub(crate) const EXCEPTION_NAME_TOO_LONG: &str = "Internal Exception: io.netty.handler.codec.DecoderException: Failed to decode packet 'serverbound/minecraft:hello'";
pub(crate) const EXCEPTION_UNEXPECTED_HELLO: &str =
    "Internal Exception: java.lang.IllegalStateException: Unexpected hello packet";
pub(crate) const EXCEPTION_UNEXPECTED_KEY: &str =
    "Internal Exception: java.lang.IllegalStateException: Unexpected key packet";
pub(crate) const EXCEPTION_PROTOCOL_ERROR: &str =
    "Internal Exception: java.lang.IllegalStateException: Protocol error";

/// `disconnect.genericReason`（对应 Go `genericReason`）：Login 状态协议错误时 vanilla
/// 由 `Connection.exceptionCaught` 构建的原因。
pub(crate) fn generic_reason(exception: &str) -> String {
    format!(r#"{{"translate":"disconnect.genericReason","with":[{exception:?}]}}"#)
}
