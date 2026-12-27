//! e2e：真实启动 Observer + 本地 HTTP 测试服务器（GH #496/#308/#495）。
//!
//! - #496：并发模式下每个 worker 完成即发布，慢 outbound 不阻塞其它 worker。
//! - #308：顺序模式下每个 outbound 按 probe_interval 间隔探测（Go observer.go:88-95）。
//! - #495：panic worker 带 tag 日志可见，且不残留 alive=true。

use std::{
    collections::HashMap,
    io::{Read as _, Write},
    net::{Shutdown, TcpListener},
    sync::{Arc, LazyLock, Mutex, mpsc},
    time::Duration,
};

use skeleton::clock::{Clock as _, SystemClock};
use tracing_subscriber::fmt;
use xray_app_observatory::{
    ObservatoryConfig, ProbeExecutor, ProbeResult,
    observer::{FixedProbeExecutor, HttpProbeExecutor, NoopOutboundSelector, Observer},
};

#[derive(Clone, Default)]
struct SharedLogs(Arc<Mutex<Vec<u8>>>);

impl SharedLogs {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for SharedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 全局 subscriber：worker 跑在阻塞线程/探测线程，线程局部 `set_default` 捕不到。
static LOGS: LazyLock<SharedLogs> = LazyLock::new(|| {
    let buf = SharedLogs::default();
    let writer = buf.clone();
    let subscriber = fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
    buf
});

fn logs() -> &'static SharedLogs {
    &LOGS
}

/// 本地 mock HTTP 测试服务器：accept 一次，读请求头，可选等待 release，回 204。
fn spawn_http_server(
    listener: TcpListener,
    before_response: Option<mpsc::Receiver<()>>,
    entered: Option<tokio::sync::oneshot::Sender<()>>,
) -> std::thread::JoinHandle<()> {
    #[allow(
        clippy::disallowed_methods,
        reason = "e2e 本地 mock HTTP 服务器 OS 线程；测试脚手架无 PluginContext 可穿"
    )]
    let handle = std::thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else { return };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf);
        if let Some(tx) = entered {
            let _ = tx.send(());
        }
        if let Some(rx) = before_response {
            let _ = rx.recv();
        }
        let _ = sock.write_all(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let _ = sock.flush();
        let _ = sock.shutdown(Shutdown::Write);
    });
    handle
}

type CallLog = Arc<Mutex<Vec<(&'static str, std::time::Instant)>>>;

struct RoutedExecutor {
    by_tag: HashMap<&'static str, HttpProbeExecutor>,
    panic_tag: Option<&'static str>,
    calls: Option<CallLog>,
}

impl ProbeExecutor for RoutedExecutor {
    fn probe(&self, tag: &str) -> ProbeResult {
        if self.panic_tag == Some(tag) {
            panic!("e2e panic for outbound {tag}");
        }
        match self.by_tag.get_key_value(tag) {
            Some((key, exec)) => {
                if let Some(calls) = &self.calls {
                    calls.lock().unwrap().push((*key, SystemClock.now_instant()));
                }
                exec.probe(tag)
            },
            None => ProbeResult {
                alive: false,
                delay: 0,
                last_error_reason: format!("no route for {tag}"),
            },
        }
    }
}

fn http_executor(addr: std::net::SocketAddr) -> HttpProbeExecutor {
    HttpProbeExecutor::new(
        format!("http://{addr}/generate_204"),
        "GET",
        // CI 负载下 worker 线程启动可被调度延迟数秒：slow 的超时发布是
        // 「before slow completes」时序锚点，5s 会在饥饿 runner 上先于 fast
        // 击穿（bd 2lbw2）。30s 只是兜底，正常路径毫秒级返回不触达。
        std::time::Duration::from_millis(30_000),
    )
}

/// GH #496/#495：并发启动观察器——fast 结果在 slow 仍阻塞时即见；panic worker
/// 不残留旧 alive 且日志带 outbound tag。
#[tokio::test]
async fn concurrent_start_publishes_fast_before_slow_and_handles_panic_worker() {
    let logs = logs();

    let fast_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fast_addr = fast_listener.local_addr().unwrap();
    let fast_server = spawn_http_server(fast_listener, None, None);

    let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let (slow_entered_tx, slow_entered_rx) = tokio::sync::oneshot::channel();
    let (slow_release_tx, slow_release_rx) = mpsc::channel();
    let slow_server =
        spawn_http_server(slow_listener, Some(slow_release_rx), Some(slow_entered_tx));

    let routed = RoutedExecutor {
        by_tag: HashMap::from([
            ("fast", http_executor(fast_addr)),
            ("slow", http_executor(slow_addr)),
        ]),
        panic_tag: Some("panic-tag-e2e"),
        calls: None,
    };
    let tags = vec!["fast".to_string(), "slow".to_string(), "panic-tag-e2e".to_string()];
    let cfg = ObservatoryConfig {
        subject_selector: tags.clone(),
        probe_interval: 60_000_000_000,
        enable_concurrency: true,
        ..Default::default()
    };
    let observer = Observer::new(cfg);
    observer.probe_one(
        "panic-tag-e2e",
        &FixedProbeExecutor::new().with_result(
            "panic-tag-e2e",
            ProbeResult { alive: true, delay: 1, last_error_reason: String::new() },
        ),
    );
    assert!(
        observer
            .get_observation()
            .status
            .iter()
            .any(|s| s.outbound_tag == "panic-tag-e2e" && s.alive)
    );
    observer.start(Arc::new(NoopOutboundSelector::new(tags)), Arc::new(routed)).unwrap();

    tokio::time::timeout(Duration::from_secs(30), slow_entered_rx)
        .await
        .expect("slow probe reached test server in time")
        .expect("slow server accepted connection");

    let started = SystemClock.now_instant();
    let mut fast_seen_before_slow = false;
    let mut panic_marked_dead = false;
    loop {
        let obs = observer.get_observation();
        let fast_alive = obs.status.iter().any(|s| s.outbound_tag == "fast" && s.alive);
        let slow_present = obs.status.iter().any(|s| s.outbound_tag == "slow");
        if fast_alive && !slow_present {
            fast_seen_before_slow = true;
        }
        if obs.status.iter().any(|s| s.outbound_tag == "panic-tag-e2e" && !s.alive) {
            panic_marked_dead = true;
        }
        if fast_seen_before_slow && panic_marked_dead {
            break;
        }
        if started.elapsed() >= Duration::from_secs(20) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let _ = slow_release_tx.send(());
    let started = SystemClock.now_instant();
    while !observer.get_observation().status.iter().any(|s| s.outbound_tag == "slow") {
        if started.elapsed() >= Duration::from_secs(5) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    observer.close().unwrap();
    fast_server.join().unwrap();
    slow_server.join().unwrap();

    assert!(
        fast_seen_before_slow,
        "fast result must publish before slow probe completes (GH #496)"
    );
    assert!(panic_marked_dead, "panic worker result must publish before slow completes (GH #495)");
    let obs = observer.get_observation();
    let panicky = obs
        .status
        .iter()
        .find(|s| s.outbound_tag == "panic-tag-e2e")
        .expect("panic tag status must be retained");
    assert!(!panicky.alive, "panic worker must not retain stale alive=true (GH #495)");
    assert!(panicky.last_error_reason.contains("panicked"), "got: {}", panicky.last_error_reason);
    let text = logs.text();
    assert!(
        text.contains("panic-tag-e2e") && text.contains("panicked"),
        "panic log must carry outbound tag + panic context, got: {text}"
    );
}

/// GH #308：顺序启动观察器——相邻 outbound 探测间隔保持 probe_interval，
/// 且按 Go observer.go:88 排序（不是整轮齐发后只 sleep 一次）。
#[tokio::test]
async fn sequential_start_preserves_per_outbound_interval() {
    let a_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let a_addr = a_listener.local_addr().unwrap();
    let a_server = spawn_http_server(a_listener, None, None);
    let b_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let b_addr = b_listener.local_addr().unwrap();
    let b_server = spawn_http_server(b_listener, None, None);

    let calls: CallLog = Arc::new(Mutex::new(Vec::new()));
    let routed = RoutedExecutor {
        by_tag: HashMap::from([("a", http_executor(a_addr)), ("b", http_executor(b_addr))]),
        panic_tag: None,
        calls: Some(Arc::clone(&calls)),
    };
    let cfg = ObservatoryConfig {
        subject_selector: vec!["a".into(), "b".into()],
        probe_interval: 150_000_000,
        enable_concurrency: false,
        ..Default::default()
    };
    let observer = Observer::new(cfg);
    observer
        .start(Arc::new(NoopOutboundSelector::new(vec!["b".into(), "a".into()])), Arc::new(routed))
        .unwrap();

    let started = SystemClock.now_instant();
    loop {
        let called = calls.lock().unwrap().len() >= 2;
        let obs = observer.get_observation();
        let published =
            ["a", "b"].iter().all(|tag| obs.status.iter().any(|s| s.outbound_tag == *tag));
        if called && published {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "sequential probe loop did not produce two probes in time"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    observer.close().unwrap();
    a_server.join().unwrap();
    b_server.join().unwrap();

    let recorded = calls.lock().unwrap().clone();
    let gap = recorded[1].1.checked_duration_since(recorded[0].1).expect("monotonic clock");
    assert!(
        gap >= Duration::from_millis(100),
        "sequential probes must be spaced by probe_interval (GH #308); gap={gap:?}"
    );
    assert_eq!(recorded[0].0, "a", "Go observer.go:88 sorts outbounds in sequential mode");
    assert_eq!(recorded[1].0, "b");
}
