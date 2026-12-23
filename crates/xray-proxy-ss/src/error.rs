//! Shadowsocks 错误类型，对应 Go `errors.New(...)` 调用点。

use thiserror::Error;

/// Shadowsocks 协议错误。
#[derive(Debug, Error)]
pub enum SsError {
    #[error("unsupported cipher")]
    UnsupportedCipher,

    #[error("failed to get cipher: {0}")]
    GetCipher(String),

    #[error("unsupported cipher type value: {0}")]
    InvalidCipherType(i32),

    #[error("invalid cipher name: {0}")]
    InvalidCipherName(String),

    #[error("invalid password/PSK: {0}")]
    InvalidPassword(String),

    /// 空口令：Go `infra/conf/shadowsocks.go:71-73`「Shadowsocks password is not
    /// specified.」——空串口令会退化成公开常量 KDF("")，故任何路径都拒。
    #[error("Shadowsocks password is not specified.")]
    EmptyPassword,

    #[error("failed to read 50 bytes: {0}")]
    ReadInitial(String),

    #[error("failed to match an user")]
    UserNotFound,

    #[error("failed iv check")]
    IvNotUnique,

    #[error("unexpected validator error: {0}")]
    Validator(String),

    #[error("failed to initialize decoding stream: {0}")]
    InitDecode(String),

    #[error("failed to write iv")]
    WriteIv,

    #[error("failed to write header: {0}")]
    WriteHeader(String),

    #[error("failed to write address: {0}")]
    WriteAddress(String),

    #[error("failed to read address: {0}")]
    ReadAddress(String),

    #[error("failed to encrypt udp payload: {0}")]
    EncryptUdp(String),

    #[error("failed to decrypt udp payload: {0}")]
    DecryptUdp(String),

    #[error("insufficient data: {0}")]
    InsufficientData(usize),

    #[error("invalid remote address")]
    InvalidRemoteAddress,

    #[error("the cipher is not support single-port multi-user")]
    NoMultiUserForStreamCipher,

    #[error("email must not be empty")]
    EmptyEmail,

    #[error("user {0} not found")]
    UserNotFoundByEmail(String),

    #[error("expected MemoryAccount returned from validator")]
    NotMemoryAccount,

    #[error("user account is not valid")]
    InvalidUserAccount,

    #[error("aes-gcm init: {0}")]
    AesGcmInit(String),

    #[error("chacha20poly1305 init: {0}")]
    ChaChaInit(String),

    #[error("aead seal failed: {0}")]
    AeadSeal(String),

    #[error("aead open failed: {0}")]
    AeadOpen(String),

    #[error("io: {0}")]
    Io(String),

    #[error("ss-2022 missing server key")]
    Ss2022MissingKey,

    #[error("ss-2022 unsupported method: {0}")]
    Ss2022UnsupportedMethod(String),

    #[error("ss-2022 header type invalid: {0}")]
    Ss2022InvalidHeaderType(u8),

    #[error("ss-2022 timestamp check failed: {0}")]
    Ss2022TimestampCheck(String),

    #[error("ss-2022 user key not found: {0}")]
    Ss2022UserKeyNotFound(String),

    #[error("ss-2022 no user matched")]
    Ss2022NoUserMatched,

    #[error("ss-2022 relay destination not found: {0}")]
    Ss2022RelayDestNotFound(usize),

    #[error("ss-2022 padding too large: {0}")]
    Ss2022PaddingTooLarge(usize),

    #[error("ss-2022 packet id not unique (replay?)")]
    Ss2022PacketIdNotUnique,

    #[error("ss-2022 request salt not unique (replay?)")]
    Ss2022SaltNotUnique,

    #[error("ss-2022 server packet clientSessionId mismatch")]
    Ss2022BadClientSessionId,
    #[error("ss-2022 server session changed more than once during the last minute")]
    Ss2022TooManyServerSessions,
    #[error("ss-2022 old server session expired")]
    Ss2022OldServerSessionExpired,
    #[error("ss-2022 request salt mismatch")]
    Ss2022BadRequestSalt,
}

impl From<std::io::Error> for SsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

impl From<xray_crypto::aead::CryptoError> for SsError {
    fn from(e: xray_crypto::aead::CryptoError) -> Self {
        Self::AesGcmInit(e.to_string())
    }
}
/// Shadowsocks Result 别名。
pub type Result<T> = std::result::Result<T, SsError>;
