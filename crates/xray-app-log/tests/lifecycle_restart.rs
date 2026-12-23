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

/// GH #364：当前 owner 关闭后不恢复旧 owner（Go replace-only 语义）。
#[test]
fn closing_current_owner_clears_without_restoring_previous() {
    let _serial = common::serial();
    let dir_a = temp_dir("no-restore-a");
    let dir_b = temp_dir("no-restore-b");
    let a_access = dir_a.join("access.log");
    let a_error = dir_a.join("error.log");
    let b_access = dir_b.join("access.log");
    let b_error = dir_b.join("error.log");

    let a = LogFeature::new(file_cfg(&a_access, &a_error)).expect("feature A");
    let b = LogFeature::new(file_cfg(&b_access, &b_error)).expect("feature B");
    a.start().expect("A start");
    b.start().expect("B start");
    b.close().expect("B close");

    xray_common::log::info("[lifecycle] after-b-close");
    record_dns(DnsLog {
        domain: "after-b-close.io".into(),
        result: "1.1.1.1".into(),
        ..Default::default()
    });

    let a_acc = std::fs::read_to_string(&a_access).unwrap_or_default();
    let a_err = std::fs::read_to_string(&a_error).unwrap_or_default();
    let b_acc = std::fs::read_to_string(&b_access).unwrap_or_default();
    let b_err = std::fs::read_to_string(&b_error).unwrap_or_default();
    assert!(!a_acc.contains("after-b-close"), "A must not be restored: {a_acc:?}");
    assert!(!a_err.contains("after-b-close"), "A must not be restored: {a_err:?}");
    assert!(!b_acc.contains("after-b-close"), "B is closed: {b_acc:?}");
    assert!(!b_err.contains("after-b-close"), "B is closed: {b_err:?}");

    a.close().expect("A close");
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

/// GH #370：start 失败（creator 错误）不影响已激活实例的 global sink / DNS 出口。
#[test]
fn failed_start_leaves_existing_sink_intact() {
    let _serial = common::serial();
    let dir = temp_dir("rollback");
    let access = dir.join("access.log");
    let error = dir.join("error.log");
    let live = LogFeature::new(file_cfg(&access, &error)).expect("live feature");
    live.start().expect("live start");

    let failing =
        LogFeature::new(LogConfig { error_log_type: LogType::Event, ..LogConfig::default() })
            .expect("feature construction");
    assert!(failing.start().is_err(), "Event creator missing must fail start");

    xray_common::log::info("[lifecycle] survivor");
    record_dns(DnsLog {
        domain: "survivor.io".into(),
        result: "2.2.2.2".into(),
        ..Default::default()
    });

    let err_text = std::fs::read_to_string(&error).expect("live error log");
    let acc_text = std::fs::read_to_string(&access).expect("live access log");
    assert!(err_text.contains("[lifecycle] survivor"), "live sink lost: {err_text:?}");
    assert!(acc_text.contains("survivor.io"), "live DNS producer lost: {acc_text:?}");

    live.close().expect("live close");
    let _ = std::fs::remove_dir_all(&dir);
}

/// GH #364：close 等待在途 emit 完成（读锁贯穿同步写），之后不再有写入。
#[test]
#[allow(
    clippy::disallowed_methods,
    reason = "阻塞 handler 测试需 OS 线程驱动 close 与在途 emit 的并行边界（非异步运行时面）"
)]
fn close_waits_for_in_flight_general_emit() {
    use std::{
        sync::{Arc, Condvar, Mutex, mpsc},
        time::Duration,
    };

    use xray_app_log::{
        HandlerCreator, HandlerCreatorOptions, HandlerCreatorRegistry, LogConfig, LogHandler,
        LogInstance, LogType, SeverityLevel,
    };

    struct State {
        entered: bool,
        release: bool,
        writes: usize,
    }
    struct BlockingHandler {
        state: Arc<(Mutex<State>, Condvar)>,
    }
    impl LogHandler for BlockingHandler {
        fn write_line(&self, _level: log::Level, _target: &str, _line: &str) {
            let (lock, cv) = &*self.state;
            let mut st = lock.lock().expect("state lock");
            st.writes += 1;
            st.entered = true;
            cv.notify_all();
            while !st.release {
                st = cv.wait(st).expect("state wait");
            }
        }
    }
    struct BlockingCreator {
        state: Arc<(Mutex<State>, Condvar)>,
    }
    impl HandlerCreator for BlockingCreator {
        fn create(
            &self,
            _log_type: LogType,
            _options: &HandlerCreatorOptions,
        ) -> Result<Option<Arc<dyn LogHandler>>, xray_app_log::LogError> {
            Ok(Some(Arc::new(BlockingHandler { state: Arc::clone(&self.state) })))
        }
    }

    let _serial = common::serial();
    let state =
        Arc::new((Mutex::new(State { entered: false, release: false, writes: 0 }), Condvar::new()));
    let registry = HandlerCreatorRegistry::new();
    registry
        .register(LogType::Console, Arc::new(BlockingCreator { state: Arc::clone(&state) }))
        .expect("register blocking creator");
    registry
        .register(LogType::None, Arc::new(xray_app_log::NoneHandlerCreator))
        .expect("register none creator");
    let instance = Arc::new(
        LogInstance::new(LogConfig {
            error_log_type: LogType::Console,
            error_log_level: SeverityLevel::Info,
            ..LogConfig::default()
        })
        .expect("log instance"),
    );
    instance.start(&registry).expect("start");

    let emit = std::thread::spawn(|| {
        xray_common::log::info("[lifecycle] in-flight");
    });
    {
        let (lock, cv) = &*state;
        let mut st = lock.lock().expect("state lock");
        while !st.entered {
            st = cv.wait(st).expect("wait entered");
        }
    }

    let (done_tx, done_rx) = mpsc::channel();
    let closing = Arc::clone(&instance);
    let close_thread = std::thread::spawn(move || {
        closing.close();
        let _ = done_tx.send(());
    });
    assert!(
        matches!(
            done_rx.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ),
        "close must wait for the in-flight emit to finish"
    );

    {
        let (lock, cv) = &*state;
        let mut st = lock.lock().expect("state lock");
        st.release = true;
        cv.notify_all();
    }
    done_rx.recv_timeout(Duration::from_secs(5)).expect("close completes after emit");
    close_thread.join().expect("close thread");
    emit.join().expect("emit thread");

    xray_common::log::info("[lifecycle] after-close");
    let writes = state.0.lock().expect("state lock").writes;
    assert_eq!(writes, 1, "no writes after close completes");
}
