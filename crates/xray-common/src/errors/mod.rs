//! 错误类型与定义
//!
//! 对应 Go 版本 `common/errors` 包，提供带前缀、消息、调用者信息、
//! 内部错误和严重级别的错误类型，以及日志记录构造器。

use std::fmt;

use crate::log::{self, Severity};

mod feature_errors;
mod multi_error;

pub use feature_errors::{
    print_deprecated_feature_warning, print_non_removal_deprecated_feature_warning,
    print_removed_feature_error, removed_feature_message, warn_removed_feature,
};
pub use multi_error::{MultiError, all_equal, combine};

/// source 链遍历的最大深度（防自引用链）。
const MAX_SOURCE_DEPTH: usize = 32;

/// 规范化哨兵标识（错误分类键）。
///
/// 对应 Go `errors.Is` 的身份语义：分类只比较本值，绝不比较 [`fmt::Display`]
/// 文本——同文案的独立错误不是同一哨兵。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// `io.EOF` 等价哨兵。
    Eof,
    /// `io.ErrClosedPipe` 等价哨兵。
    ClosedPipe,
    /// 超时哨兵（`context.DeadlineExceeded` / `io::ErrorKind::TimedOut`）。
    Timeout,
    /// Go `dns_feature.ErrEmptyResponse` 等价哨兵。
    EmptyResponse,
}

/// `source()` 链上的下一个节点。
///
/// `io::Error::source()` 会跳过被包装的错误本身，先经 `get_ref()` 取回该节点，
/// 否则哨兵身份与根因会在 `io::Error` 处丢失。
fn next_node<'a>(
    node: &'a (dyn std::error::Error + 'static),
) -> Option<&'a (dyn std::error::Error + 'static)> {
    if let Some(io_err) = node.downcast_ref::<std::io::Error>() {
        if let Some(inner) = io_err.get_ref() {
            return Some(inner);
        }
    }
    node.source()
}

/// `node` 自身或其 `source()` 链上是否有错误携带 `expected` 哨兵。
///
/// shortcut: 最多回溯 [`MAX_SOURCE_DEPTH`] 层，正常错误链远短于此。
fn is_chain_code(mut node: &(dyn std::error::Error + 'static), expected: ErrorCode) -> bool {
    for _ in 0..MAX_SOURCE_DEPTH {
        if let Some(err) = node.downcast_ref::<Error>() {
            if err.code == Some(expected) {
                return true;
            }
        }
        match next_node(node) {
            Some(next) => node = next,
            None => return false,
        }
    }
    false
}

/// Xray 错误类型，包含上下文、严重级别、哨兵身份和因果链。
///
/// 对应 Go 版本 `common/errors.Error`，提供丰富的错误信息追踪。
#[derive(Debug)]
pub struct Error {
    prefix: Option<String>,
    message: String,
    caller: Option<&'static std::panic::Location<'static>>,
    code: Option<ErrorCode>,
    inner: Option<Box<dyn std::error::Error + Send + Sync>>,
    severity: Severity,
    /// 32 位会话关联 ID（Go `errors.ExportOptionHolder.SessionID`）。
    session_id: Option<crate::ctx::SessionID>,
}

impl Error {
    /// 创建新的错误（Info 级别）。
    ///
    /// 调用点位置经 `#[track_caller]` 捕获；包装函数也标 `#[track_caller]`
    /// 即可让 `caller()` 指向真正的外部调用点。
    #[track_caller]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            prefix: None,
            message: message.into(),
            caller: Some(std::panic::Location::caller()),
            code: None,
            inner: None,
            severity: Severity::Info,
            session_id: None,
        }
    }

    /// 从标准错误创建（Info 级别）。
    #[track_caller]
    pub fn base(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self {
            prefix: None,
            message: source.to_string(),
            caller: Some(std::panic::Location::caller()),
            code: None,
            inner: Some(Box::new(source)),
            severity: Severity::Info,
            session_id: None,
        }
    }

    /// 创建 Warning 级别的错误。
    #[track_caller]
    pub fn new_warning(message: impl Into<String>) -> Self {
        Self {
            prefix: None,
            message: message.into(),
            caller: Some(std::panic::Location::caller()),
            code: None,
            inner: None,
            severity: Severity::Warning,
            session_id: None,
        }
    }

    /// 创建 Error 级别的错误。
    #[track_caller]
    pub fn new_error(message: impl Into<String>) -> Self {
        Self {
            prefix: None,
            message: message.into(),
            caller: Some(std::panic::Location::caller()),
            code: None,
            inner: None,
            severity: Severity::Error,
            session_id: None,
        }
    }

    /// 设置前缀，用于链式调用。
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// 设置内部错误，用于链式调用。
    #[must_use]
    pub fn with_inner(mut self, inner: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.inner = Some(Box::new(inner));
        self
    }

    /// 设置严重级别，用于链式调用。
    #[must_use]
    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// 附加规范化哨兵标识（分类键，与 Display 文本无关）。
    #[must_use]
    pub fn with_code(mut self, code: ErrorCode) -> Self {
        self.code = Some(code);
        self
    }

    /// 附加 32 位会话关联 ID（Go `errors.ExportOptionHolder.SessionID`）。
    #[must_use]
    pub fn with_session_id(mut self, id: crate::ctx::SessionID) -> Self {
        self.session_id = Some(id);
        self
    }

    /// 返回会话关联 ID（未经 [`super::session::export_id_to_error`] 导出时 `None`）。
    pub fn session_id(&self) -> Option<crate::ctx::SessionID> {
        self.session_id
    }

    /// 返回错误消息。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 返回前缀（如有）。
    pub fn prefix(&self) -> Option<&str> {
        self.prefix.as_deref()
    }

    /// 返回严重级别。
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// 返回调用点位置（如有）。
    pub fn caller(&self) -> Option<&'static std::panic::Location<'static>> {
        self.caller
    }

    /// 本错误自身携带的哨兵标识（不沿 `source()` 链）。
    pub fn code(&self) -> Option<ErrorCode> {
        self.code
    }

    /// 本错误或其 `source()` 链是否携带 `expected` 哨兵（对应 Go `errors.Is`）。
    #[must_use]
    pub fn is(&self, expected: ErrorCode) -> bool {
        is_chain_code(self, expected)
    }

    /// 返回内部错误的引用。
    pub fn inner(&self) -> Option<&(dyn std::error::Error + Send + Sync)> {
        self.inner.as_ref().map(|b| b.as_ref())
    }

    /// 获取根因：沿通用 `source()` 链（含第三方包装错误）走到最内层。
    ///
    /// shortcut: 最多回溯 32 层（`MAX_SOURCE_DEPTH`），正常错误链远短于此。
    pub fn cause(&self) -> &(dyn std::error::Error + 'static) {
        let mut node: &(dyn std::error::Error + 'static) = self;
        for _ in 0..MAX_SOURCE_DEPTH {
            match next_node(node) {
                Some(next) => node = next,
                None => break,
            }
        }
        node
    }

    /// 创建错误并记录到日志（Info 级别）。
    #[track_caller]
    pub fn log_new(message: impl Into<String>) -> Self {
        let msg = message.into();
        let err = Self::new(&msg);
        log::info(msg);
        err
    }

    /// 创建 Warning 级别错误并记录到日志。
    #[track_caller]
    pub fn log_warning(message: impl Into<String>) -> Self {
        let msg = message.into();
        let err = Self::new_warning(&msg);
        log::warning(msg);
        err
    }

    /// 创建 Error 级别错误并记录到日志。
    #[track_caller]
    pub fn log_error(message: impl Into<String>) -> Self {
        let msg = message.into();
        let err = Self::new_error(&msg);
        log::error(msg);
        err
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(prefix) = &self.prefix {
            write!(f, "[{prefix}] ")?;
        }
        if let Some(caller) = self.caller {
            write!(f, "{}:{}: ", caller.file(), caller.line())?;
        }
        f.write_str(&self.message)?;
        if let Some(inner) = &self.inner {
            write!(f, " > {inner}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.inner.as_ref().map(|b| b.as_ref() as &(dyn std::error::Error + 'static))
    }
}

/// 模块级便捷函数：创建新的 Error（Info 级别）。
#[track_caller]
pub fn new(message: impl Into<String>) -> Error {
    Error::new(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_new() {
        let err = Error::new("test error");
        assert_eq!(err.message(), "test error");
        assert_eq!(err.severity(), Severity::Info);
        assert!(err.prefix().is_none());
        assert!(err.inner().is_none());
        assert_eq!(err.code(), None);
    }

    #[test]
    fn test_error_base() {
        let err = Error::base(std::io::Error::new(std::io::ErrorKind::NotFound, "file missing"));
        assert_eq!(err.severity(), Severity::Info);
        assert!(err.inner().is_some());
        assert!(err.caller().is_some());
    }

    #[test]
    fn test_error_new_warning() {
        let err = Error::new_warning("something off");
        assert_eq!(err.severity(), Severity::Warning);
        assert_eq!(err.message(), "something off");
    }

    #[test]
    fn test_error_new_error() {
        let err = Error::new_error("critical failure");
        assert_eq!(err.severity(), Severity::Error);
        assert_eq!(err.message(), "critical failure");
    }

    #[test]
    fn test_with_prefix() {
        let err = Error::new("msg").with_prefix("Module");
        assert_eq!(err.prefix(), Some("Module"));
        let display = format!("{err}");
        assert!(display.starts_with("[Module] "));
        assert!(display.ends_with(": msg"));
    }

    #[test]
    fn test_with_inner() {
        let err = Error::new("outer")
            .with_inner(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe broke"));
        assert!(err.inner().is_some());
        let display = format!("{err}");
        assert!(display.contains("outer"));
        assert!(display.contains("pipe broke"));
    }

    #[test]
    fn test_with_severity() {
        let err = Error::new("msg").with_severity(Severity::Error);
        assert_eq!(err.severity(), Severity::Error);
    }

    #[test]
    fn test_display_no_prefix_no_inner() {
        let err = Error::new("simple error");
        assert!(format!("{err}").ends_with(": simple error"));
    }

    #[test]
    fn test_display_with_prefix_and_inner() {
        let err = Error::new("outer")
            .with_prefix("Layer")
            .with_inner(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"));
        let display = format!("{err}");
        assert!(display.starts_with("[Layer] "));
        assert!(display.contains(" > "));
        assert!(display.contains("timeout"));
    }

    #[test]
    fn display_renders_caller_once() {
        let display = Error::new("msg").with_prefix("P").to_string();
        assert_eq!(display.matches("mod.rs").count(), 1);
        assert!(display.starts_with("[P] "));
    }

    #[test]
    fn caller_captures_construction_site() {
        let expected = line!() + 1;
        let err = Error::new("hi");
        let loc = err.caller().expect("track_caller captures construction site");
        assert_eq!(loc.line(), expected);
        assert!(loc.file().ends_with("mod.rs"));
    }

    #[track_caller]
    fn wrapped_helper() -> Error {
        Error::new("wrapped")
    }

    #[test]
    fn caller_propagates_through_wrapper_helper() {
        let expected = line!() + 1;
        let err = wrapped_helper();
        assert_eq!(err.caller().unwrap().line(), expected);
    }

    #[test]
    fn log_helper_captures_external_caller() {
        let expected = line!() + 1;
        let err = Error::log_new("logged");
        assert_eq!(err.caller().unwrap().line(), expected);
    }

    #[test]
    fn test_source() {
        let err = Error::new("outer")
            .with_inner(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused"));
        let source = std::error::Error::source(&err);
        assert!(source.is_some());
    }

    #[test]
    fn test_cause_no_inner() {
        let err = Error::new("root");
        // 没有内部错误时，cause 返回自身
        let cause = err.cause().downcast_ref::<Error>().expect("self cause");
        assert_eq!(cause.message(), "root");
    }

    #[test]
    fn test_cause_with_inner() {
        let inner = Error::new("inner error");
        let outer = Error::new("outer error").with_inner(inner);
        let cause = outer.cause().downcast_ref::<Error>().expect("xray cause");
        assert_eq!(cause.message(), "inner error");
    }

    #[test]
    fn test_cause_with_non_error_inner() {
        let err = Error::new("wrapper")
            .with_inner(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
        assert!(err.cause().to_string().contains("eof"));
    }

    #[test]
    fn test_cause_chain() {
        let deepest = Error::new("deepest");
        let middle = Error::new("middle").with_inner(deepest);
        let top = Error::new("top").with_inner(middle);
        let cause = top.cause().downcast_ref::<Error>().expect("xray cause");
        assert_eq!(cause.message(), "deepest");
    }

    #[test]
    fn cause_follows_third_party_source_chain() {
        #[derive(Debug)]
        struct Leaf;
        impl fmt::Display for Leaf {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("leaf")
            }
        }
        impl std::error::Error for Leaf {}

        #[derive(Debug)]
        struct Wrapper(Leaf);
        impl fmt::Display for Wrapper {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("wrapper")
            }
        }
        impl std::error::Error for Wrapper {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let err = Error::new("outer").with_inner(std::io::Error::other(Wrapper(Leaf)));
        let cause = err.cause();
        assert_eq!(cause.to_string(), "leaf");
        assert!(cause.downcast_ref::<Leaf>().is_some(), "deepest cause keeps downcast");
    }

    #[test]
    fn cause_walks_through_io_error_wrapper() {
        let sentinel = Error::new("eof").with_code(ErrorCode::Eof);
        let err = Error::new("outer").with_inner(std::io::Error::other(sentinel));
        let cause = err.cause().downcast_ref::<Error>().expect("xray cause");
        assert_eq!(cause.message(), "eof");
    }

    #[test]
    fn plain_error_has_no_sentinel_identity() {
        let err = Error::new("EOF");
        assert_eq!(err.code(), None);
        assert!(!err.is(ErrorCode::Eof));
    }

    #[test]
    fn code_is_independent_of_display() {
        let a = Error::new("EOF").with_code(ErrorCode::Eof);
        let b = Error::new("EOF").with_code(ErrorCode::Timeout);
        assert_eq!(a.code(), Some(ErrorCode::Eof));
        assert!(a.is(ErrorCode::Eof));
        assert!(!a.is(ErrorCode::ClosedPipe));
        assert!(b.is(ErrorCode::Timeout));
        assert!(!b.is(ErrorCode::Eof));
    }

    #[test]
    fn is_follows_source_chain() {
        let sentinel = Error::new("EOF").with_code(ErrorCode::Eof);
        let wrapped = Error::new("outer").with_inner(sentinel);
        assert!(wrapped.is(ErrorCode::Eof));
        let third_party = std::io::Error::other(Error::new("EOF").with_code(ErrorCode::Eof));
        assert!(Error::new("outer").with_inner(third_party).is(ErrorCode::Eof));
    }

    #[test]
    fn test_module_level_new() {
        let err = new("module level");
        assert_eq!(err.message(), "module level");
    }

    #[test]
    fn test_log_new() {
        // 不应 panic
        let err = Error::log_new("logged info");
        assert_eq!(err.severity(), Severity::Info);
    }

    #[test]
    fn test_log_warning() {
        let err = Error::log_warning("logged warning");
        assert_eq!(err.severity(), Severity::Warning);
    }

    #[test]
    fn test_log_error() {
        let err = Error::log_error("logged error");
        assert_eq!(err.severity(), Severity::Error);
    }

    #[test]
    fn test_error_chain_display() {
        let e1 = Error::new("level1");
        let e2 = Error::new("level2").with_inner(e1);
        let e3 = Error::new("level3").with_prefix("P").with_inner(e2);
        let display = format!("{e3}");
        // 应包含前缀、最外层消息和内部错误链（caller 位置在前缀与消息之间）
        assert!(display.starts_with("[P] "));
        assert!(display.contains("level3"));
        assert!(display.contains("level2"));
        assert!(display.contains("level1"));
    }
}
