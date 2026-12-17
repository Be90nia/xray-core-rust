//! Feature::start 真实启动 HTTP listener 验收测试。
//!
//! 对应任务 0sy 验收标准：
//! 1. `MetricsFeature::start` 启动后 `curl /metrics` 能拿到 Prometheus exposition format
//! 2. `close` 关闭后端口不可达
//! 3. `start` 无 listen 配置时不报错、返回 Ok
//! 4. `start` 幂等

use std::sync::Arc;

use xray_app_metrics::{
    MetricsFeature, MetricsHttpServer, ObservationCollector, ObservationSnapshot, StatsCollector,
    StatsSnapshot, TokioHttpServer,
};
use xray_features::Feature;

/// 测试用 stats：固定 inbound tag=test_in uplink=42 downlink=7。
struct FixedStats;
impl StatsCollector for FixedStats {
    fn collect(&self) -> StatsSnapshot {
        let mut s = StatsSnapshot::default();
        s.inbound.insert(
            "test_in".to_string(),
            xray_app_metrics::TrafficCount { uplink: 42, downlink: 7 },
        );
        s
    }
}

/// TOCTOU 加固：bind(:0)→drop→`Feature::start` 之间端口可能被并行测试/其他
/// 进程抢占（Windows 10048 / Unix EADDRINUSE）——占用时换端口重试至多 5 次。
/// decorate 收到本次候选地址构建（含 collector 装饰的）feature。
async fn start_feature_retrying(
    decorate: impl Fn(std::net::SocketAddr) -> MetricsFeature,
) -> (std::net::SocketAddr, MetricsFeature) {
    for _ in 0..5 {
        let port = xray_common::testing::pick_free_ports(1).await[0];
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let feature = decorate(addr);
        match feature.start() {
            Ok(()) => return (addr, feature),
            Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
            Err(e) => panic!("metrics feature start: {e}"),
        }
    }
    panic!("metrics feature start: EADDRINUSE persisted across 5 port retries");
}

/// 微型 HTTP/1.1 GET 客户端：发送请求、读至 EOF，返回完整响应。
async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    String::from_utf8(buf).expect("utf8")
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

/// 等待若干毫秒让 listener task 接到 shutdown 通知并退出。
async fn settle() {
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
}

#[tokio::test]
async fn feature_start_listens_on_configured_addr_and_serves_metrics() {
    let (addr, feature) = start_feature_retrying(|addr| {
        let cfg =
            xray_app_metrics::MetricsConfig { tag: "metrics_out".into(), listen: addr.to_string() };
        MetricsFeature::new(cfg).with_stats_collector(Arc::new(FixedStats))
    })
    .await;

    let resp = http_get(addr, "/metrics").await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "expected 200 OK, got: {resp}");
    assert!(resp.contains("text/plain; version=0.0.4"), "missing Prometheus content-type: {resp}");
    assert!(resp.contains("# HELP xray_traffic_bytes"), "missing HELP line: {resp}");
    assert!(resp.contains("# TYPE xray_traffic_bytes counter"), "missing TYPE line: {resp}");
    assert!(
        resp.contains(r#"xray_traffic_bytes{type="inbound",tag="test_in",direction="uplink"} 42"#),
        "missing uplink sample: {resp}"
    );
    assert!(
        resp.contains(r#"xray_traffic_bytes{type="inbound",tag="test_in",direction="downlink"} 7"#),
        "missing downlink sample: {resp}"
    );

    feature.close().expect("close ok");
}

#[tokio::test]
async fn feature_close_stops_http_listener() {
    let (addr, feature) = start_feature_retrying(|addr| {
        MetricsFeature::new(xray_app_metrics::MetricsConfig {
            tag: "t".into(),
            listen: addr.to_string(),
        })
    })
    .await;
    // 先确认启动后能连。
    assert!(try_connect(addr).await, "should connect before close");

    feature.close().expect("close ok");
    settle().await;

    // close 后端口不再接收连接。
    assert!(!try_connect(addr).await, "should not connect after close");
}

#[tokio::test]
async fn feature_start_without_listen_is_ok() {
    let cfg = xray_app_metrics::MetricsConfig { tag: "t".into(), listen: String::new() };
    let feature = MetricsFeature::new(cfg);
    feature.start().expect("start ok");
    feature.close().expect("close ok");
}

#[tokio::test]
async fn feature_start_is_idempotent() {
    let (_addr, feature) = start_feature_retrying(|addr| {
        MetricsFeature::new(xray_app_metrics::MetricsConfig {
            tag: "idem".into(),
            listen: addr.to_string(),
        })
    })
    .await;
    feature.start().expect("second start ok (no error)");
    feature.close().expect("close ok");
}

#[tokio::test]
async fn feature_serves_metrics_with_injected_obs_collector() {
    use xray_app_metrics::ObservationEntry;
    struct WithObs;
    impl ObservationCollector for WithObs {
        fn collect(&self) -> Option<ObservationSnapshot> {
            let mut s = ObservationSnapshot::default();
            s.entries.push(ObservationEntry {
                outbound_tag: "out_obs".into(),
                alive: true,
                delay: 42,
                last_seen_time: 100,
                last_try_time: 101,
                ..ObservationEntry::default()
            });
            Some(s)
        }
    }

    let (addr, feature) = start_feature_retrying(|addr| {
        MetricsFeature::new(xray_app_metrics::MetricsConfig {
            tag: "t".into(),
            listen: addr.to_string(),
        })
        .with_obs_collector(Arc::new(WithObs))
    })
    .await;

    let resp = http_get(addr, "/metrics").await;
    assert!(resp.contains("# HELP xray_observation_alive"));
    assert!(resp.contains(r#"xray_observation_alive{outbound="out_obs"} 1"#));
    assert!(resp.contains(r#"xray_observation_delay_ms{outbound="out_obs"} 42"#));

    feature.close().expect("close ok");
}

/// bd sex3y 验收：装配面（`&self` 形）注入前后 `/debug/vars` 的 `observatory`
/// 观测差异——未注入 = `null`（当前生产形态），注入后 = 按 outbound_tag 的条目。
#[tokio::test]
async fn set_obs_collector_changes_debug_vars_observatory() {
    use xray_app_metrics::{ObservationCollector, ObservationEntry, ObservationSnapshot};

    struct WithObs;
    impl ObservationCollector for WithObs {
        fn collect(&self) -> Option<ObservationSnapshot> {
            let mut s = ObservationSnapshot::default();
            s.entries.push(ObservationEntry {
                outbound_tag: "out_obs".into(),
                alive: true,
                delay: 42,
                last_seen_time: 100,
                last_try_time: 101,
                ..ObservationEntry::default()
            });
            Some(s)
        }
    }

    // ① 未注入：observatory 恒 null（审计实证的生产形态）。
    let (addr, plain) = start_feature_retrying(|addr| {
        MetricsFeature::new(xray_app_metrics::MetricsConfig {
            tag: "obs-before".into(),
            listen: addr.to_string(),
        })
    })
    .await;
    let resp = http_get(addr, "/debug/vars").await;
    assert!(
        resp.contains("\"observatory\":null"),
        "未注入 obs collector 时 observatory 必须是 null: {resp}"
    );
    plain.close().expect("close ok");

    // ② 注入后（Arc<MetricsFeature> 上的 &self 形，生产装配同款）：条目出现。
    let (addr, injected) = start_feature_retrying(|addr| {
        let feature = MetricsFeature::new(xray_app_metrics::MetricsConfig {
            tag: "obs-after".into(),
            listen: addr.to_string(),
        });
        let as_arc = Arc::new(feature);
        as_arc.set_obs_collector(Arc::new(WithObs));
        Arc::try_unwrap(as_arc).unwrap_or_else(|_| unreachable!("唯一强引用"))
    })
    .await;
    let resp = http_get(addr, "/debug/vars").await;
    assert!(
        resp.contains("\"observatory\":{\"out_obs\":{"),
        "注入后 observatory 必须按 outbound_tag 出现: {resp}"
    );
    assert!(resp.contains("\"alive\":true"), "typed alive 必须带上: {resp}");
    assert!(resp.contains("\"delay\":42"), "typed delay 必须带上: {resp}");
    injected.close().expect("close ok");
}

/// 有界等待端口不再接受连接：abort 是取消请求，任务体在下一个让渡点才析构。
/// 200 次 × 20ms ≈ 4s 预算（不取时钟，禁 `Instant::now`）。
async fn wait_port_closed(addr: std::net::SocketAddr) {
    for _ in 0..200 {
        if !try_connect(addr).await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("port must stop accepting after close: {addr}");
}

/// #725 第 5 步：close 是同步关闭面——返回后端口不再接受连接。
#[tokio::test]
async fn feature_close_releases_port_without_graceful_wait() {
    let (addr, feature) = start_feature_retrying(|addr| {
        MetricsFeature::new(xray_app_metrics::MetricsConfig {
            tag: "sync-close".into(),
            listen: addr.to_string(),
        })
    })
    .await;
    assert!(try_connect(addr).await, "should connect before close");

    feature.close().expect("close ok");

    wait_port_closed(addr).await;
}

/// #725 第 5 步：close 幂等——重复 close 不 panic、不重复 abort 出错。
#[tokio::test]
async fn feature_close_is_idempotent() {
    let (_addr, feature) = start_feature_retrying(|addr| {
        MetricsFeature::new(xray_app_metrics::MetricsConfig {
            tag: "idem-close".into(),
            listen: addr.to_string(),
        })
    })
    .await;
    feature.close().expect("first close ok");
    feature.close().expect("second close ok");
    feature.close().expect("third close ok");
}

/// #725 第 5 步：close 在 runtime 上下文之外调用（`Instance::close` 的同步形态）也必须
/// 释放端口——旧 fire-and-forget 形态在该场景下只 drop 句柄，监听一直开到 runtime 结束。
#[tokio::test]
async fn feature_close_from_non_runtime_thread_releases_port() {
    let (addr, feature) = start_feature_retrying(|addr| {
        MetricsFeature::new(xray_app_metrics::MetricsConfig {
            tag: "off-runtime-close".into(),
            listen: addr.to_string(),
        })
    })
    .await;
    assert!(try_connect(addr).await, "should connect before close");

    // feature 保持存活（Instance 持 Arc 的生产形态）——否则 drop 自身就会 abort
    // 内部 scope，测不出关闭面是否真的释放了端口。
    let feature = Arc::new(feature);
    let closer = Arc::clone(&feature);
    // 裸线程只为构造「无 tokio runtime 上下文」的调用点；join 立即收割，不留长驻线程。
    #[allow(
        clippy::disallowed_methods,
        reason = "测试需要无 runtime 上下文的调用点来验证同步关闭面"
    )]
    std::thread::spawn(move || closer.close().expect("close ok")).join().expect("close thread");

    wait_port_closed(addr).await;
}

/// #725 第 5 步：accept-loop 任务在同步关闭面后终止——簿记 drain + in_flight 归零。
#[tokio::test]
async fn close_now_terminates_accept_loop() {
    let (addr, server) = loop {
        let port = xray_common::testing::pick_free_ports(1).await[0];
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let server = TokioHttpServer::new();
        match server.start_http_listen(&addr.to_string(), Arc::new(FixedStats), None) {
            Ok(()) => break (addr, server),
            Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
            Err(e) => panic!("start_http_listen: {e}"),
        }
    };
    assert!(try_connect(addr).await, "should connect before close_now");

    server.close_now();

    // 幂等重入即收据：abort 生效后 in_flight 归零。
    for _ in 0..200 {
        if server.close_now() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(server.close_now(), 0, "accept-loop task must terminate after close_now");
    assert!(!try_connect(addr).await, "port must not accept after close_now");
}

/// GH #382 回归（fake clock 零 sleep）：uptime 锚点语义 = metrics 服务构造
/// （字段名 `metrics_service_*` 点名 scope）——重启 MetricsFeature（重新构造）
/// **复位**锚点：同一 mock 时钟下，旧 feature 推进 1h 后报 3600，重新构造的
/// feature 立即抓取报 0（锚点重新捕获，不继承旧实例）。
#[tokio::test]
async fn restarting_feature_resets_service_uptime_anchor() {
    use std::time::Duration;

    let clock = Arc::new(skeleton::clock::MockClock::new());
    let (addr, feature) = start_feature_retrying(|addr| {
        let cfg = xray_app_metrics::MetricsConfig { tag: "t".into(), listen: addr.to_string() };
        xray_app_metrics::MetricsFeature::with_clock(cfg, clock.clone())
    })
    .await;

    clock.advance(Duration::from_secs(3600));
    let first: serde_json::Value =
        serde_json::from_str(body_of_vars(&http_get(addr, "/debug/vars").await).as_str())
            .expect("valid json");
    assert_eq!(first["metrics_service_uptime_seconds"], 3600, "首抓必须报构造起算的 1h: {first}");
    feature.close().expect("close ok");
    settle().await;

    // 重启：重新构造 MetricsFeature（同一 mock 时钟）——锚点在本次构造重新捕获
    let (addr2, feature2) = start_feature_retrying(|addr| {
        let cfg = xray_app_metrics::MetricsConfig { tag: "t".into(), listen: addr.to_string() };
        xray_app_metrics::MetricsFeature::with_clock(cfg, clock.clone())
    })
    .await;

    // 构造到首抓之间 mock 未推进 ⇒ uptime 恰为 0（复位，而非从 3600 延续）
    let second: serde_json::Value =
        serde_json::from_str(body_of_vars(&http_get(addr2, "/debug/vars").await).as_str())
            .expect("valid json");
    assert_eq!(
        second["metrics_service_uptime_seconds"], 0,
        "重启 MetricsFeature 必须复位 uptime 锚点（service scope 语义）: {second}"
    );
    feature2.close().expect("close ok");
}

/// `/debug/vars` 响应体 JSON（`http_get` 的 body 段）。
fn body_of_vars(resp: &str) -> String {
    resp.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}
