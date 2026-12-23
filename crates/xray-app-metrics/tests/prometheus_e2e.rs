//! Prometheus endpoint E2E 验收测试。
//!
//! 对应任务 5ec 验收标准：「能通过 curl /metrics 获取 Prometheus 格式指标」。
//! 本测试用纯 tokio TCP 客户端模拟 curl 行为，验证：
//! 1. `GET /metrics` 返回 200 + `text/plain; version=0.0.4` Content-Type
//! 2. 响应体含 Prometheus exposition format（# HELP / # TYPE / xray_traffic_bytes{...}）
//! 3. 未知路径返回 404

use std::sync::Arc;

use xray_app_metrics::{
    MetricsHttpServer, ObservationSnapshot, StatsCollector, StatsSnapshot, TokioHttpServer,
    TrafficCount,
};

/// 测试用常量 stats：固定 inbound tag=e2e_in uplink=1234 downlink=5678。
struct ConstStats;
impl StatsCollector for ConstStats {
    fn collect(&self) -> StatsSnapshot {
        let mut snap = StatsSnapshot::default();
        snap.inbound.insert("e2e_in".into(), TrafficCount { uplink: 1234, downlink: 5678 });
        snap
    }
}

/// TOCTOU 加固：bind(:0)→drop→被测 server 再 bind 之间端口可能被并行测试/
/// 其他进程抢占（Windows 10048 / Unix EADDRINUSE）——占用时换端口重试至多 5 次。
async fn start_server_retrying(
    stats: Arc<dyn StatsCollector>,
    obs: Option<Arc<dyn xray_app_metrics::ObservationCollector>>,
) -> (std::net::SocketAddr, TokioHttpServer) {
    for _ in 0..5 {
        let port = xray_common::testing::pick_free_ports(1).await[0];
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let server = TokioHttpServer::new();
        match server.start_http_listen(&addr.to_string(), Arc::clone(&stats), obs.clone()) {
            Ok(()) => return (addr, server),
            Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
            Err(e) => panic!("start_http_listen: {e}"),
        }
    }
    panic!("start_http_listen: EADDRINUSE persisted across 5 port retries");
}

async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    String::from_utf8(buf).expect("utf8")
}

#[tokio::test]
async fn get_metrics_returns_prometheus_exposition_format() {
    let (addr, server) = start_server_retrying(Arc::new(ConstStats), None).await;

    // 给 accept loop 一点时间进入 select!（实际 race window 极小）
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let resp = http_get(addr, "/metrics").await;

    // 状态行
    assert!(
        resp.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 OK, got: {}",
        resp.split("\r\n").next().unwrap_or("")
    );
    // Content-Type 是 Prometheus exposition format 标准 MIME
    assert!(
        resp.contains("Content-Type: text/plain; version=0.0.4"),
        "missing prometheus content-type"
    );
    // HELP / TYPE 头
    assert!(resp.contains("# HELP xray_traffic_bytes"));
    assert!(resp.contains("# TYPE xray_traffic_bytes counter"));
    // 实际指标行（标签顺序与 format_prometheus 实现一致）
    assert!(
        resp.contains(
            "xray_traffic_bytes{type=\"inbound\",tag=\"e2e_in\",direction=\"uplink\"} 1234"
        )
    );
    assert!(resp.contains(
        "xray_traffic_bytes{type=\"inbound\",tag=\"e2e_in\",direction=\"downlink\"} 5678"
    ));

    server.shutdown().await;
}

#[tokio::test]
async fn get_unknown_path_returns_404() {
    let (addr, server) = start_server_retrying(Arc::new(ConstStats), None).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let resp = http_get(addr, "/nope").await;
    assert!(
        resp.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "expected 404, got: {}",
        resp.split("\r\n").next().unwrap_or("")
    );

    server.shutdown().await;
}

#[tokio::test]
async fn get_metrics_includes_observation_when_collector_provided() {
    struct WithObs;
    impl StatsCollector for WithObs {
        fn collect(&self) -> StatsSnapshot {
            StatsSnapshot::default()
        }
    }
    impl xray_app_metrics::ObservationCollector for WithObs {
        fn collect(&self) -> Option<ObservationSnapshot> {
            let mut s = ObservationSnapshot::default();
            s.entries.push(xray_app_metrics::ObservationEntry {
                outbound_tag: "out_e2e".into(),
                alive: true,
                delay: 42,
                last_error_reason: "bad \"word\" \\ \nspaced error".into(),
                last_seen_time: 1000,
                last_try_time: 1001,
                health_ping: Some(xray_app_metrics::ObservationHealthPing {
                    all: 3,
                    fail: 1,
                    deviation: 5,
                    average: 10,
                    max: 20,
                    min: 2,
                }),
            });
            Some(s)
        }
    }

    let (addr, server) = start_server_retrying(Arc::new(WithObs), Some(Arc::new(WithObs))).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let resp = http_get(addr, "/metrics").await;
    assert!(resp.contains("# TYPE xray_observation_alive gauge"));
    assert!(resp.contains("xray_observation_alive{outbound=\"out_e2e\"} 1"));
    assert!(resp.contains("xray_observation_delay_ms{outbound=\"out_e2e\"} 42"));
    assert!(resp.contains("xray_observation_last_seen_time_seconds{outbound=\"out_e2e\"} 1000"));
    assert!(resp.contains("xray_observation_last_try_time_seconds{outbound=\"out_e2e\"} 1001"));
    assert!(resp.contains("xray_observation_health_ping_all{outbound=\"out_e2e\"} 3"));
    assert!(
        resp.contains("xray_observation_health_ping_average_nanoseconds{outbound=\"out_e2e\"} 10")
    );
    // 错误文本只作为转义后的 label，且任何样本值都是合法有限数值。
    assert!(resp.contains(
        r#"xray_observation_last_error_info{outbound="out_e2e",reason="bad \"word\" \\ \nspaced error"} 1"#
    ));
    let body = resp.split("\r\n\r\n").nth(1).expect("response body");
    for line in body.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let value =
            line.rsplit_once(' ').unwrap_or_else(|| panic!("sample missing value: {line}")).1;
        let parsed: f64 = value.parse().unwrap_or_else(|_| panic!("non-numeric sample: {line}"));
        assert!(parsed.is_finite(), "non-finite sample: {line}");
    }

    server.shutdown().await;
}

/// `tokio::time::timeout` 包裹的 connect：close 后应超时/失败。
async fn try_connect(addr: std::net::SocketAddr) -> bool {
    tokio::time::timeout(
        std::time::Duration::from_millis(300),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false)
}

/// 票 #376：停机信号必须是粘性的。current-thread runtime 下 accept-loop 在
/// `start_http_listen` 返回时尚未被 poll；若用 `Notify::notify_waiters`，这次取消会
/// 丢失，任务随后永远阻塞在 accept。粘性取消则首次轮询即返回。
#[tokio::test(flavor = "current_thread")]
async fn shutdown_before_first_poll_cancels_accept_loop() {
    let (addr, server) = start_server_retrying(Arc::new(ConstStats), None).await;
    let report = tokio::time::timeout(std::time::Duration::from_secs(3), server.shutdown())
        .await
        .expect("persistent cancel must wake a task that never polled before shutdown");
    assert_eq!(report.timed_out, 0, "graceful drain should not need forced abort");
    assert!(!try_connect(addr).await, "listener must be closed after shutdown");
}

/// 票 #388：客户端停止读取大响应时，serve_one 阻塞在 write_all；停机取消必须打断
/// 写并让 drain 有界返回（旧实现在写阶段无取消分支，停机只能等满超时）。
#[tokio::test]
async fn shutdown_interrupts_blocked_response_write() {
    struct HugeStats;
    impl StatsCollector for HugeStats {
        fn collect(&self) -> StatsSnapshot {
            let mut snap = StatsSnapshot::default();
            for i in 0..20_000 {
                snap.inbound.insert(format!("tag_{i}"), TrafficCount { uplink: 1, downlink: 1 });
            }
            snap
        }
    }

    let (addr, server) = start_server_retrying(Arc::new(HugeStats), None).await;
    use tokio::io::AsyncWriteExt;
    let mut client = tokio::net::TcpStream::connect(addr).await.expect("connect");
    client
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write request");
    // 不读取响应：请求头读完后 serve_one 阻塞在数 MB 的 write_all。
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let report = tokio::time::timeout(std::time::Duration::from_secs(3), server.shutdown())
        .await
        .expect("shutdown must interrupt a blocked response write within grace");
    assert_eq!(report.timed_out, 0, "cancellation should drain conn tasks cleanly");
}

/// 票 #376：同一实例 close 后 restart 仍能服务——粘性取消不可重置，start 必须换新
/// 取消 pair，否则新 accept-loop 首次轮询即被旧取消信号终止。
#[tokio::test]
async fn restart_after_close_serves_again() {
    let (addr, server) = start_server_retrying(Arc::new(ConstStats), None).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(http_get(addr, "/metrics").await.starts_with("HTTP/1.1 200 OK"));

    server.close_now();
    for _ in 0..200 {
        if !try_connect(addr).await {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    server
        .start_http_listen(&addr.to_string(), Arc::new(ConstStats), None)
        .expect("restart must rebind");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let resp = http_get(addr, "/metrics").await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "restart must serve again: {resp:?}");
    server.shutdown().await;
}
