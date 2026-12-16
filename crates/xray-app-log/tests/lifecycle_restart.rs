//! 公开 API 生命周期探针（GH #723）：同名 Feature 重启可用；旧代 close 不能清掉
//! 新一代的 general sink / DNS 生产者；重复/冲突 creator 注册保持可见失败。

mod common;

use xray_app_log::{DnsLog, LogConfig, LogFeature, LogType, SeverityLevel, record_dns};
use xray_features::Feature as _;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "xray-app-log-lifecycle-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn file_cfg(access: &std::path::Path, error: &std::path::Path) -> LogConfig {
    LogConfig {
        access_log_type: LogType::File,
        access_log_path: access.to_string_lossy().into_owned(),
        error_log_type: LogType::File,
        error_log_path: error.to_string_lossy().into_owned(),
        enable_dns_log: true,
        error_log_level: SeverityLevel::Info,
        ..LogConfig::default()
    }
}

#[test]
fn restart_after_close_delivers_output_again() {
    let _serial = common::serial();
    let dir = temp_dir("restart");
    let access = dir.join("access.log");
    let error = dir.join("error.log");
    let feature = LogFeature::new(file_cfg(&access, &error)).expect("log feature");

    feature.start().expect("first start");
    record_dns(DnsLog {
        domain: "first.io".into(),
        result: "1.1.1.1".into(),
        ..Default::default()
    });
    feature.close().expect("first close");
    record_dns(DnsLog {
        domain: "between.io".into(),
        result: "1.1.1.1".into(),
        ..Default::default()
    });

    feature.start().expect("restart after close must succeed");
    record_dns(DnsLog {
        domain: "second.io".into(),
        result: "2.2.2.2".into(),
        ..Default::default()
    });
    feature.close().expect("second close");

    let text = std::fs::read_to_string(&access).expect("access log exists");
    assert!(text.contains("first.io"), "first generation output missing: {text:?}");
    assert!(text.contains("second.io"), "restarted generation output missing: {text:?}");
    assert!(!text.contains("between.io"), "closed window must stay silent: {text:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stale_close_does_not_clear_newer_sink_or_dns_producer() {
    let _serial = common::serial();
    let dir_a = temp_dir("stale-a");
    let dir_b = temp_dir("fresh-b");
    let a_access = dir_a.join("access.log");
    let a_error = dir_a.join("error.log");
    let b_access = dir_b.join("access.log");
    let b_error = dir_b.join("error.log");

    let a = LogFeature::new(file_cfg(&a_access, &a_error)).expect("feature A");
    let b = LogFeature::new(file_cfg(&b_access, &b_error)).expect("feature B");

    a.start().expect("A start");
    record_dns(DnsLog { domain: "old.io".into(), result: "9.9.9.9".into(), ..Default::default() });
    b.start().expect("B start");
    a.close().expect("A stale close");

    xray_common::log::info("[lifecycle] newer-sink-alive");
    record_dns(DnsLog {
        domain: "newer.io".into(),
        result: "2.2.2.2".into(),
        ..Default::default()
    });

    let b_err = std::fs::read_to_string(&b_error).unwrap_or_default();
    assert!(
        b_err.contains("[lifecycle] newer-sink-alive"),
        "stale close cleared newer general sink: {b_err:?}"
    );
    let b_acc = std::fs::read_to_string(&b_access).unwrap_or_default();
    assert!(
        b_acc.contains("newer.io"),
        "stale close cleared newer DNS producer or sink: {b_acc:?}"
    );
    let a_acc = std::fs::read_to_string(&a_access).expect("A access log exists");
    assert!(a_acc.contains("old.io"), "A first generation output missing: {a_acc:?}");
    assert!(!a_acc.contains("newer.io"), "A closed generation must not receive new output");

    b.close().expect("B close");
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}
