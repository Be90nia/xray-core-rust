//! xray-app-geodata 错误类型。

use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeodataError {
    #[error("invalid geodata cron expression: {0}")]
    InvalidCron(String),

    #[error("missing dispatcher for geodata downloader")]
    MissingDispatcher,

    #[error("missing outbound tag for geodata downloader")]
    MissingOutbound,

    #[error("tagged dialer not initialized")]
    TaggedDialerMissing,

    #[error("download failed for {url}: {reason}")]
    DownloadFailed { url: String, reason: String },

    #[error("unexpected HTTP status code: {0}")]
    UnexpectedStatus(u16),

    #[error("empty response body from {0}")]
    EmptyResponse(String),

    /// 资产 URL 非法（Go `infra/conf/geodata.go` "invalid geodata asset url"）。
    #[error("invalid geodata asset url: {url} (scheme must be https)")]
    InvalidAssetUrl { url: String },

    /// 下载体超过上限（Go `app/geodata/download.go` "geodata download exceeds 256 MiB"）。
    #[error("geodata download exceeds size limit ({limit} bytes)")]
    DownloadTooLarge { limit: u64 },

    /// 响应头超过上限（Go `http.DefaultMaxHeaderBytes` = 1 MiB，GH #399）。
    #[error("response headers exceed size limit ({limit} bytes)")]
    HeaderTooLarge { limit: usize },

    /// 资产文件扩展名不在白名单（Go `app/geodata/geodata.go` "geodata asset file
    /// extension must be .dat"）。
    #[error("geodata asset file extension must be .dat: {file}")]
    InvalidAssetExtension { file: String },

    #[error("redirected to non-https URL: {0}")]
    InsecureRedirect(String),

    #[error("too many redirects (>=20)")]
    TooManyRedirects,

    #[error("connection idle timeout")]
    IdleTimeout,

    /// 下载被取消（Go `downloader.ctx` 取消：Feature/Instance close 时在途 fetch 中止）。
    #[error("download cancelled")]
    Cancelled,

    #[error("asset file path invalid: {0}")]
    InvalidFilePath(String),

    #[error("temp file create failed for {target}: {reason}")]
    TempFileCreate { target: String, reason: String },

    #[error("backup file create failed for {target}: {reason}")]
    BackupFileCreate { target: String, reason: String },

    #[error("file rename failed from {from} to {to}: {reason}")]
    RenameFailed { from: String, to: String, reason: String },

    #[error("file remove failed for {path}: {reason}")]
    RemoveFailed { path: String, reason: String },

    #[error("file mkdir failed for {path}: {reason}")]
    MkdirFailed { path: String, reason: String },

    #[error("reload failed: {0}")]
    ReloadFailed(String),

    #[error("schedule failed: {0}")]
    ScheduleFailed(String),

    #[error("instance already running")]
    AlreadyRunning,

    #[error("instance not running")]
    NotRunning,

    /// 池任务在发布结果前 panic（GH #412）：worker panic 被隔离后的结构化错误，
    /// 调用线程不崩。
    #[error("geodata worker panicked: {message}")]
    WorkerPanicked { message: String },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Other(#[from] Box<dyn std::error::Error + Send + Sync>),
}

pub fn at_warning(err: &GeodataError) {
    tracing::warn!(target: "xray_app_geodata", "{err}");
}

/// GH #417：下载/暂存类瞬时失败按 Go `errors.LogInfo` 记 Info（不抬成 Error，
/// 也不静默吞）；reload/commit 仍走 [`at_error`]。
pub fn at_info(err: &GeodataError) {
    tracing::info!(target: "xray_app_geodata", "geodata update failed: {err}");
}

/// GH #417：日志/错误里对 URL 去凭证与 query token（保留 scheme/host/path）。
pub fn redact_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            if parsed.query().is_some() {
                parsed.set_query(Some("REDACTED"));
            }
            parsed.to_string()
        },
        Err(_) => raw.to_string(),
    }
}

/// panic 载荷转可读消息（`panic!("…")` 的 `&str` / `String` 两种形态）。
///
/// 加载任务与下载任务的 panic 隔离共用一处实现（GH #412）。
pub(crate) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

pub fn at_error(err: &GeodataError) {
    tracing::error!(target: "xray_app_geodata", "{err}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_invalid_cron() {
        let e = GeodataError::InvalidCron("xxx".into());
        assert!(format!("{e}").contains("xxx"));
    }

    #[test]
    fn display_download_failed() {
        let e = GeodataError::DownloadFailed { url: "http://x".into(), reason: "timeout".into() };
        let s = format!("{e}");
        assert!(s.contains("http://x"));
        assert!(s.contains("timeout"));
    }

    #[test]
    fn display_unexpected_status() {
        let e = GeodataError::UnexpectedStatus(500);
        assert!(format!("{e}").contains("500"));
    }

    #[test]
    fn display_empty_response() {
        let e = GeodataError::EmptyResponse("http://y".into());
        assert!(format!("{e}").contains("http://y"));
    }

    #[test]
    fn display_insecure_redirect() {
        let e = GeodataError::InsecureRedirect("http://insecure".into());
        assert!(format!("{e}").contains("http://insecure"));
    }

    #[test]
    fn display_too_many_redirects() {
        let e = GeodataError::TooManyRedirects;
        assert!(format!("{e}").contains("redirect"));
    }

    #[test]
    fn display_idle_timeout() {
        let e = GeodataError::IdleTimeout;
        assert!(format!("{e}").contains("idle"));
    }

    #[test]
    fn display_header_too_large() {
        let e = GeodataError::HeaderTooLarge { limit: 1024 };
        let s = format!("{e}");
        assert!(s.contains("header"));
        assert!(s.contains("1024"));
    }

    #[test]
    fn display_invalid_file_path() {
        let e = GeodataError::InvalidFilePath("bad/path".into());
        assert!(format!("{e}").contains("bad/path"));
    }

    #[test]
    fn display_temp_file_create() {
        let e = GeodataError::TempFileCreate { target: "x".into(), reason: "denied".into() };
        let s = format!("{e}");
        assert!(s.contains("x"));
        assert!(s.contains("denied"));
    }

    #[test]
    fn display_rename_failed() {
        let e = GeodataError::RenameFailed {
            from: "a".into(),
            to: "b".into(),
            reason: "cross-device".into(),
        };
        let s = format!("{e}");
        assert!(s.contains("a"));
        assert!(s.contains("b"));
    }

    #[test]
    fn display_remove_failed() {
        let e = GeodataError::RemoveFailed { path: "p".into(), reason: "busy".into() };
        let s = format!("{e}");
        assert!(s.contains("p"));
    }

    #[test]
    fn display_already_running() {
        let e = GeodataError::AlreadyRunning;
        assert!(format!("{e}").contains("already"));
    }

    #[test]
    fn display_not_running() {
        let e = GeodataError::NotRunning;
        assert!(format!("{e}").contains("not running"));
    }

    #[test]
    fn io_error_wraps() {
        let inner = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        let e: GeodataError = inner.into();
        assert!(format!("{e}").contains("missing"));
    }

    #[test]
    fn at_warning_and_error_no_panic() {
        at_warning(&GeodataError::NotRunning);
        at_error(&GeodataError::AlreadyRunning);
    }

    /// GH #417：日志/错误 URL 必须去掉 userinfo 与 query token。
    #[test]
    fn redact_url_strips_credentials_and_query() {
        let redacted = redact_url("https://user:secret@example.com/geoip.dat?token=abc123");
        assert!(!redacted.contains("secret"), "{redacted}");
        assert!(!redacted.contains("token"), "{redacted}");
        assert!(!redacted.contains("abc123"), "{redacted}");
        assert!(redacted.contains("example.com/geoip.dat"), "{redacted}");
    }
}
