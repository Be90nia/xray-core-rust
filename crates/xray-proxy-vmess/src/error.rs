//! VMess 错误类型。
//!
//! 对应 Go 端散落在 `proxy/vmess/`、`proxy/vmess/aead/`、`proxy/vmess/encoding/` 的多个
//! `errors.New(...)` 调用，集中到一个 enum 方便上层 match 分发。

use xray_crypto::aead::CryptoError;

/// VMess 协议处理错误。
#[derive(Debug, thiserror::Error)]
pub enum VmessError {
    /// IO 错误（读写流）。
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// 加密原语错误。
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// protobuf 解码错误。
    #[error("prost decode error: {0}")]
    ProstDecode(#[from] prost::DecodeError),

    /// UUID 解析失败。
    #[error("failed to parse ID: {0}")]
    InvalidUuid(String),

    /// 用户不存在。
    #[error("user does not exist")]
    UserNotFound,

    /// 用户类型不正确（不是 VMess Account）。
    #[error("account type is incorrect")]
    InvalidAccountType,

    /// 时间戳为负。
    #[error("timestamp is negative")]
    NegativeTime,

    /// 时间戳无效（与服务器相差超过 120 秒）。
    #[error("invalid timestamp, perhaps unsynchronized time")]
    InvalidTime,

    /// 重放攻击。
    #[error("replayed request")]
    Replay,

    /// 重复 session id（可能重放）。
    #[error("duplicated session id, possibly under replay attack")]
    DuplicateSession,

    /// 命令过大（>255 字节）。
    #[error("command too large")]
    CommandTooLarge,

    /// 命令类型不匹配。
    #[error("command type mismatch")]
    CommandTypeMismatch,

    /// 命令认证失败（FNV1a 校验和不匹配）。
    #[error("invalid auth")]
    InvalidAuth,

    /// 长度不足。
    #[error("insufficient length")]
    InsufficientLength,

    /// 未知命令。
    #[error("unknown command")]
    UnknownCommand,

    /// 读取请求头失败。
    #[error("failed to read request header")]
    ReadRequestHeaderFailed,

    /// AEAD header 解密失败（Go server.go:165 `OpenVMessAEADHeader` 失败）。
    ///
    /// `should_drain`/`bytes_read` 透传给 inbound 的 drainer（Go server.go:167-169：
    /// shouldDrain 时按 AEAD 层精确已读字节数 AcknowledgeReceive）。
    #[error("AEAD read failed: {msg} (should_drain: {should_drain}, bytes_read: {bytes_read})")]
    AeadReadFailed {
        /// 错误详情。
        msg: String,
        /// 是否应 drain（Go encrypt.go：解密失败 true，读流失败 false）。
        should_drain: bool,
        /// AEAD 层已读字节数（不含 auth_id 的 16B）。
        bytes_read: usize,
    },

    /// 用户无效。
    #[error("invalid user: {0}")]
    InvalidUser(String),

    /// 用户 email 重复（Go `proxy/vmess/inbound/inbound.go:171`
    /// `User <email> already exists.`，大小写不敏感）。
    #[error("User {0} already exists.")]
    UserAlreadyExists(String),

    /// padding 读取失败。
    #[error("failed to read padding")]
    ReadPaddingFailed,

    /// checksum 读取失败。
    #[error("failed to read checksum")]
    ReadChecksumFailed,

    /// 远程地址无效。
    #[error("invalid remote address")]
    InvalidRemoteAddress,

    /// 域名超过 1 字节线长上限（写侧拒绝，对齐 Go `WriteAddressPort` 的
    /// `isDomainTooLong`；GH #535）。
    #[error("super long domain is not supported: {0} bytes")]
    DomainTooLong(usize),

    /// 安全类型未知。
    #[error("unknown security type: {0}")]
    UnknownSecurityType(i32),

    /// 读取响应头长度失败。
    #[error("unable to read response header length")]
    ReadResponseHeaderLengthFailed,

    /// 响应头长度解密失败。
    #[error("failed to decrypt response header length")]
    DecryptResponseHeaderLengthFailed,

    /// 读取响应头数据失败。
    #[error("unable to read response header data")]
    ReadResponseHeaderDataFailed,

    /// 响应头数据解密失败。
    #[error("failed to decrypt response header payload")]
    DecryptResponseHeaderPayloadFailed,

    /// 响应头读取失败（4 字节固定头）。
    #[error("failed to read response header")]
    ReadResponseHeaderFailed,

    /// 响应头首字节不匹配（期望 vs 实际）。
    #[error("unexpected response header. expecting {expected} but actually {actual}")]
    UnexpectedResponseHeader { expected: u8, actual: u8 },

    /// 响应命令读取失败。
    #[error("failed to read response command")]
    ReadResponseCommandFailed,

    /// 不支持的请求选项组合。
    #[error("invalid option: {0}")]
    InvalidOption(String),

    /// 行为种子初始化失败（drainer）。
    #[error("failed to initialize drainer: {0}")]
    DrainerInitFailed(String),

    /// 通用错误（兜底）。
    #[error("{0}")]
    Other(String),

    /// 当前实现尚未支持（IO 边界 stub）。
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

impl VmessError {
    /// 请求头解码失败的 drain 资格，对齐 Go `proxy/vmess/encoding/server.go:132-186`
    /// `DecodeRequestHeader`：只有 authID 查表失败（Go `default` = invalid user，
    /// 含时间戳/重放）与 AEAD 头读/解密失败走 `drainConnection`；初始 16B 短读
    /// 和解密后校验失败（checksum/地址/重放会话/security）直接返回。
    ///
    /// 返回需额外 acknowledge 的 AEAD 层已读字节（Go `AcknowledgeReceive(bytesRead)`；
    /// 仅 `should_drain` 分支计数，读流失败为 0）。`None` = 不 drain。
    #[must_use]
    pub fn drain_ack_bytes(&self) -> Option<usize> {
        match self {
            Self::UserNotFound
            | Self::NegativeTime
            | Self::InvalidTime
            | Self::Replay
            | Self::InvalidUser(_) => Some(0),
            Self::AeadReadFailed { should_drain, bytes_read, .. } => {
                Some(if *should_drain { *bytes_read } else { 0 })
            },
            _ => None,
        }
    }
}

/// VMess crate 的统一 Result 类型别名。
pub type Result<T> = std::result::Result<T, VmessError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_io_error() {
        let err = VmessError::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
        assert!(err.to_string().contains("io error"));
    }

    #[test]
    fn display_user_not_found() {
        let err = VmessError::UserNotFound;
        assert_eq!(err.to_string(), "user does not exist");
    }

    #[test]
    fn display_replay() {
        let err = VmessError::Replay;
        assert_eq!(err.to_string(), "replayed request");
    }

    #[test]
    fn display_unexpected_response_header() {
        let err = VmessError::UnexpectedResponseHeader { expected: 1, actual: 2 };
        let s = err.to_string();
        assert!(s.contains("expecting 1"));
        assert!(s.contains("actually 2"));
    }

    #[test]
    fn display_unknown_security_type() {
        let err = VmessError::UnknownSecurityType(99);
        assert!(err.to_string().contains("99"));
    }

    #[test]
    fn from_io_error() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        let err: VmessError = io.into();
        assert!(matches!(err, VmessError::Io(_)));
    }

    #[test]
    fn from_crypto_error() {
        let crypto_err = CryptoError::InvalidKeyLength(8);
        let err: VmessError = crypto_err.into();
        assert!(matches!(err, VmessError::Crypto(_)));
    }

    /// GH #554：drain 资格对照 Go `server.go::DecodeRequestHeader` 各失败阶段。
    #[test]
    fn drain_ack_bytes_matches_go_failure_stages() {
        // authID 查表失败（Go `default` invalid user，含时间/重放）→ drain。
        for err in [
            VmessError::UserNotFound,
            VmessError::NegativeTime,
            VmessError::InvalidTime,
            VmessError::Replay,
            VmessError::InvalidUser("x".into()),
        ] {
            assert_eq!(err.drain_ack_bytes(), Some(0), "{err:?}");
        }
        // AEAD 读/解密失败 → drain；should_drain 决定额外 acknowledge 的字节。
        assert_eq!(
            VmessError::AeadReadFailed { msg: "x".into(), should_drain: true, bytes_read: 26 }
                .drain_ack_bytes(),
            Some(26)
        );
        assert_eq!(
            VmessError::AeadReadFailed { msg: "x".into(), should_drain: false, bytes_read: 26 }
                .drain_ack_bytes(),
            Some(0)
        );
        // 初始 16B 短读（Io）与解密后校验失败 → 不 drain。
        for err in [
            VmessError::Io(std::io::Error::other("eof")),
            VmessError::ReadRequestHeaderFailed,
            VmessError::InvalidAuth,
            VmessError::DuplicateSession,
            VmessError::UnknownSecurityType(2),
            VmessError::ReadPaddingFailed,
        ] {
            assert_eq!(err.drain_ack_bytes(), None, "{err:?}");
        }
    }

    #[test]
    fn from_prost_decode_error_roundtrip() {
        use prost::Message;
        use xray_proto::xray::proxy::vmess::Account;
        // 截断的 protobuf：tag=1(string)，len=3 但只随 2 字节
        let buf: &[u8] = &[0x0A, 0x03, b'a', b'b'];
        let result = Account::decode(buf);
        let err: VmessError = result.unwrap_err().into();
        assert!(matches!(err, VmessError::ProstDecode(_)));
    }
}
