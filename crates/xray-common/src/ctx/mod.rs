//! 会话上下文类型
//!
//! 对应 Go 版本 `common/ctx` 包，定义会话标识符和键类型。

use crate::uuid::UUID;

/// 会话标识符类型。
pub type SessionID = u32;

/// 请求关联的 32 位会话 ID（Go `ctx.ID`，common/ctx/context.go:7）。
///
/// 与 [`super::session::ID`]（UUID 内部唯一性标识）分离：本类型是 Go 的
/// 错误/日志关联 ID——缺失值为 0，生成值恒非零。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ID(SessionID);

impl ID {
    /// 生成非零随机 ID（Go `session.NewID`，session.go:18-25）。
    ///
    /// 复用本仓 UUID 的 OS CSPRNG，取前 4 字节；不引入第二套随机源。
    #[must_use]
    pub fn new() -> Self {
        loop {
            let bytes = *UUID::new().as_bytes();
            let id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if id != 0 {
                return Self(id);
            }
        }
    }

    /// 原始 `u32` 值。
    #[must_use]
    pub const fn value(self) -> SessionID {
        self.0
    }
}

impl From<SessionID> for ID {
    fn from(id: SessionID) -> Self {
        Self(id)
    }
}

impl From<ID> for SessionID {
    fn from(id: ID) -> Self {
        id.0
    }
}

/// 会话键，用于在上下文中标识和检索会话相关数据。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub id: SessionID,
}

impl SessionKey {
    /// 创建新的会话键。
    pub fn new(id: SessionID) -> Self {
        Self { id }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_key_new() {
        let key = SessionKey::new(42);
        assert_eq!(key.id, 42);
    }

    #[test]
    fn test_session_key_equality() {
        let key1 = SessionKey::new(1);
        let key2 = SessionKey::new(1);
        let key3 = SessionKey::new(2);
        assert_eq!(key1, key2);
        assert_ne!(key1, key3);
    }

    #[test]
    fn test_session_key_clone() {
        let key = SessionKey::new(100);
        let cloned = key.clone();
        assert_eq!(key, cloned);
    }

    #[test]
    fn test_session_key_hash() {
        use std::collections::HashSet;
        let mut set = HashSet::new();
        set.insert(SessionKey::new(1));
        set.insert(SessionKey::new(1));
        set.insert(SessionKey::new(2));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn test_id_missing_is_zero() {
        // Go `IDFromContext` 缺失 → 0。
        assert_eq!(ID::default().value(), 0);
        assert_eq!(SessionID::from(ID::default()), 0);
    }

    #[test]
    fn test_id_new_nonzero() {
        // Go `NewID` 保证恒非零。
        assert_ne!(ID::new().value(), 0);
    }

    #[test]
    fn test_id_roundtrip() {
        let id = ID::from(0xDEAD_BEEF);
        assert_eq!(id.value(), 0xDEAD_BEEF);
        assert_eq!(SessionID::from(id), 0xDEAD_BEEF);
    }
}
