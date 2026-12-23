//! 多错误聚合，对应 Go `common/errors/multi_error.go`。

use std::fmt;

use super::{ErrorCode, is_chain_code};

/// 聚合错误。
///
/// 对应 Go `multiError`（`[]error`）：保序持有任意 `Send + Sync` 错误，
/// 保留各成员的具体类型与 `source()` 链。Display 格式对齐 Go：
/// `multierr: {e} | {e} | `（每个错误后跟 ` | `，含末尾）。
#[derive(Debug)]
pub struct MultiError {
    errors: Vec<Box<dyn std::error::Error + Send + Sync>>,
}

impl MultiError {
    /// 按聚合顺序遍历成员（供逐项 `downcast` / 检查 `source()`）。
    pub fn iter(
        &self,
    ) -> impl Iterator<Item = &(dyn std::error::Error + Send + Sync + 'static)> + '_ {
        self.errors.iter().map(|e| &**e)
    }
}

impl fmt::Display for MultiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("multierr: ")?;
        for err in &self.errors {
            write!(f, "{err} | ")?;
        }
        Ok(())
    }
}

impl std::error::Error for MultiError {}

/// 聚合多个可选错误，过滤 `None`；全部为 `None` 时返回 `None`。
///
/// 对应 Go `errors.Combine(maybeError ...error)` 的 nil 过滤语义；成员保留
/// 具体类型（`Box<dyn Error + Send + Sync>`），不做 Xray `Error` 归一化。
pub fn combine(
    errors: impl IntoIterator<Item = Option<Box<dyn std::error::Error + Send + Sync>>>,
) -> Option<MultiError> {
    let errs: Vec<_> = errors.into_iter().flatten().collect();
    if errs.is_empty() { None } else { Some(MultiError { errors: errs }) }
}

/// 检查 `actual`（或其每个聚合元素）是否都携带 `expected` 哨兵。
///
/// 对应 Go `errors.AllEqual`：基于 typed 身份（[`ErrorCode`]），绝不比较
/// Display 文本。MultiError 仅在非空且每个成员都携带该哨兵时为真。
pub fn all_equal(expected: ErrorCode, actual: &(dyn std::error::Error + 'static)) -> bool {
    if let Some(multi) = actual.downcast_ref::<MultiError>() {
        !multi.errors.is_empty() && multi.errors.iter().all(|e| is_chain_code(e.as_ref(), expected))
    } else {
        is_chain_code(actual, expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::Error;

    type Boxed = Box<dyn std::error::Error + Send + Sync>;

    fn io_error(message: &str) -> Boxed {
        Box::new(std::io::Error::other(message.to_string()))
    }

    #[derive(Debug)]
    struct Custom(u32);

    impl fmt::Display for Custom {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "custom {}", self.0)
        }
    }

    impl std::error::Error for Custom {}

    fn coded(code: ErrorCode, message: &str) -> Boxed {
        Box::new(Error::new(message).with_code(code))
    }

    #[test]
    fn combine_all_none_is_none() {
        assert!(combine([None::<Boxed>, None]).is_none());
    }

    #[test]
    fn combine_filters_none_and_keeps_order() {
        let combined =
            combine([None, Some(io_error("a")), None, Some(io_error("b"))]).expect("non-empty");
        assert_eq!(combined.to_string(), "multierr: a | b | ");
        assert_eq!(combined.iter().count(), 2);
    }

    #[test]
    fn combine_single_error_keeps_prefix() {
        let combined = combine([Some(io_error("only"))]).expect("non-empty");
        assert_eq!(combined.to_string(), "multierr: only | ");
    }

    #[test]
    fn combine_is_std_error() {
        let combined = combine([Some(io_error("x"))]).unwrap();
        let dyn_err: &(dyn std::error::Error + 'static) = &combined;
        assert_eq!(dyn_err.to_string(), "multierr: x | ");
    }

    #[test]
    fn combine_preserves_heterogeneous_types() {
        let combined = combine([
            Some(Box::new(Error::new("xray")) as Boxed),
            Some(Box::new(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe"))),
            Some(Box::new(Custom(7))),
        ])
        .expect("non-empty");
        let members: Vec<_> = combined.iter().collect();
        assert_eq!(members.len(), 3);
        assert!(members[0].downcast_ref::<Error>().is_some());
        assert!(members[1].downcast_ref::<std::io::Error>().is_some());
        assert_eq!(members[2].downcast_ref::<Custom>().map(|c| c.0), Some(7));
    }

    #[test]
    fn combine_preserves_nested_multi_error() {
        let inner = combine([Some(io_error("a"))]).unwrap();
        let outer = combine([Some(Box::new(inner) as Boxed), Some(io_error("b"))]).unwrap();
        assert_eq!(outer.iter().count(), 2);
        assert!(outer.iter().next().unwrap().downcast_ref::<MultiError>().is_some());
    }

    #[test]
    fn all_equal_ignores_display_text() {
        // 同文案的独立错误不是同一哨兵；无身份的普通错误永不匹配。
        assert!(!all_equal(ErrorCode::Eof, &Error::new("EOF")));
        assert!(!all_equal(ErrorCode::Eof, &Error::new("EOF").with_code(ErrorCode::Timeout)));
        assert!(all_equal(ErrorCode::Eof, &Error::new("arbitrary text").with_code(ErrorCode::Eof)));
    }

    #[test]
    fn all_equal_matches_through_wrappers() {
        let sentinel = Error::new("EOF").with_code(ErrorCode::Eof);
        let wrapped = Error::new("outer").with_inner(sentinel);
        assert!(all_equal(ErrorCode::Eof, &wrapped));
        let third_party = std::io::Error::other(Error::new("EOF").with_code(ErrorCode::Eof));
        assert!(all_equal(ErrorCode::Eof, &third_party));
    }

    #[test]
    fn all_equal_multi_all_match() {
        let multi =
            combine([Some(coded(ErrorCode::Eof, "a")), Some(coded(ErrorCode::Eof, "b"))]).unwrap();
        assert!(all_equal(ErrorCode::Eof, &multi));
    }

    #[test]
    fn all_equal_multi_one_mismatch() {
        let multi =
            combine([Some(coded(ErrorCode::Eof, "a")), Some(coded(ErrorCode::Timeout, "b"))])
                .unwrap();
        assert!(!all_equal(ErrorCode::Eof, &multi));
    }

    #[test]
    fn all_equal_multi_plain_members_do_not_match() {
        let multi = combine([Some(io_error("EOF"))]).unwrap();
        assert!(!all_equal(ErrorCode::Eof, &multi));
    }

    #[test]
    fn all_equal_never_formats_display() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static FORMATS: AtomicUsize = AtomicUsize::new(0);

        #[derive(Debug)]
        struct Observed;

        impl fmt::Display for Observed {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                FORMATS.fetch_add(1, Ordering::Relaxed);
                f.write_str("observed")
            }
        }

        impl std::error::Error for Observed {}

        assert!(!all_equal(ErrorCode::Eof, &Observed));
        assert!(!all_equal(ErrorCode::Eof, &std::io::Error::other(Observed)));
        assert!(!all_equal(ErrorCode::Eof, &Error::new("EOF")));
        assert_eq!(FORMATS.load(Ordering::Relaxed), 0, "classification must not call Display");
    }
}
