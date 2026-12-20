//! DoQ 连接复用验收（GH #13 / bd i3jdj）。
//!
//! 真实入口 = `DoqNameServer::send_query`（`CachedNameserver` trait；A/AAAA 并发同入口），
//! 对端为计数型 fake DoQ server（ALPN `doq`，逐流并发应答）：
//! 记录 accepted connections / streams / handshake attempts / closed connections，
//! 并校验 ALPN、2B 长度帧、DNS 报文与响应模式（ID 错配/零长度/截断/挂起）。
//!
//! 复现：
//! `cargo test -p xray-app-dns --test doq_connection_reuse -- --test-threads=1`

#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "DoQ 连接复用验收测试：mock 夹具 unwrap + 真实墙钟等待；生产代码不受此豁免"
)]

mod common;

use std::{
    net::IpAddr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use common::{
    A_IP, AAAA_IP, FakeConfig, ReplyMode, assert_v4_ok, dual, make_ns, spawn_fake_server, v4_only,
    wait_until,
};
use xray_app_dns::nameserver::cached::CachedNameserver;

/// N 并发查询共享 1 条连接、各开独立流；A/AAAA 双栈并发复用同一连接（再开 2 流）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_queries_share_one_connection_and_independent_streams() {
    const N: usize = 16;
    let srv = spawn_fake_server(FakeConfig::default()).await;
    let ns = make_ns(&srv, Duration::from_secs(5));

    let mut handles = Vec::with_capacity(N);
    for i in 0..N {
        let ns = Arc::clone(&ns);
        handles.push(xray_common::testing::spawn("doq-concurrent-query", async move {
            let fqdn = format!("q{i}.example.");
            (i, ns.send_query(&fqdn, v4_only()).await)
        }));
    }
    for h in handles {
        let (i, out) = h.await.unwrap();
        assert_v4_ok(&out, &format!("query#{i}"));
    }
    assert_eq!(
        srv.conns.load(Ordering::SeqCst),
        1,
        "N concurrent queries must share one QUIC connection"
    );
    assert_eq!(srv.streams.load(Ordering::SeqCst), N, "each query must open its own QUIC stream");

    let dual_out = ns.send_query("dual.example.", dual()).await;
    assert!(dual_out.errors.is_empty(), "dual query errors: {:?}", dual_out.errors);
    assert_eq!(dual_out.rec_v4.as_ref().unwrap().ips, vec![IpAddr::V4(A_IP)]);
    assert_eq!(dual_out.rec_v6.as_ref().unwrap().ips, vec![IpAddr::V6(AAAA_IP)]);
    assert_eq!(srv.conns.load(Ordering::SeqCst), 1, "A/AAAA must share the same connection");
    assert_eq!(srv.streams.load(Ordering::SeqCst), N + 2, "A/AAAA open two independent streams");
    srv.assert_no_failures();
}

async fn query_with_reply(
    reply: ReplyMode,
) -> (xray_app_dns::nameserver::cached::QueryOutcome, common::FakeServer) {
    let srv = spawn_fake_server(FakeConfig { reply, ..FakeConfig::default() }).await;
    let ns = make_ns(&srv, Duration::from_secs(5));
    let out = ns.send_query("wire.example.", v4_only()).await;
    (out, srv)
}

/// wire 行为对拍：ALPN `doq`、2B 大端长度帧、DNS ID 校验、零长度/截断响应拒绝。
#[tokio::test]
async fn wire_parity_alpn_framing_and_dns_id_checks() {
    // 正常应答：server 侧校验协商 ALPN == doq、按 2B 前缀精确读帧并解析 DNS 报文。
    let srv = spawn_fake_server(FakeConfig::default()).await;
    let ns = make_ns(&srv, Duration::from_secs(5));
    let ok = ns.send_query("ok.example.", v4_only()).await;
    assert_v4_ok(&ok, "framing ok");
    assert_eq!(srv.conns.load(Ordering::SeqCst), 1);
    srv.assert_no_failures();

    // DNS ID 不匹配必须拒绝（Go parseResponse 同语义）。
    let (out, srv) = query_with_reply(ReplyMode::IdMismatch).await;
    assert!(out.rec_v4.is_none());
    assert_eq!(out.errors.len(), 1);
    assert!(out.errors[0].to_string().contains("req_id mismatch"), "got: {:?}", out.errors);
    srv.assert_no_failures();

    // 零长度帧必须拒绝。
    let (out, srv) = query_with_reply(ReplyMode::ZeroLength).await;
    assert!(out.rec_v4.is_none());
    assert_eq!(out.errors.len(), 1);
    assert!(
        out.errors[0].to_string().contains("invalid doq response length"),
        "got: {:?}",
        out.errors
    );
    srv.assert_no_failures();

    // 截断帧（声明长度 > 实际字节数）必须报错且不 panic。
    let (out, srv) = query_with_reply(ReplyMode::Truncated).await;
    assert!(out.rec_v4.is_none());
    assert_eq!(out.errors.len(), 1);
    assert!(out.errors[0].to_string().contains("doq read payload"), "got: {:?}", out.errors);
    srv.assert_no_failures();
}

/// 握手失败（ALPN 不匹配）：单次查询有界重试 1 次（Go getConnection 两次尝试），
/// 失败连接不入缓存，重复失败仍保持有界。
#[tokio::test]
async fn handshake_failure_is_bounded_and_never_cached() {
    let srv = spawn_fake_server(FakeConfig { alpn: b"h3".to_vec(), ..FakeConfig::default() }).await;
    let ns = make_ns(&srv, Duration::from_secs(2));

    let out = ns.send_query("reject.example.", v4_only()).await;
    assert!(out.rec_v4.is_none());
    assert_eq!(out.errors.len(), 1, "errors: {:?}", out.errors);
    let first_attempts = srv.incoming_attempts.load(Ordering::SeqCst);
    assert_eq!(
        first_attempts, 2,
        "Go getConnection parity: one handshake retry => exactly 2 attempts, got {first_attempts}"
    );
    assert_eq!(srv.conns.load(Ordering::SeqCst), 0, "failed handshake must not be cached");

    let out2 = ns.send_query("reject2.example.", v4_only()).await;
    assert!(out2.rec_v4.is_none());
    assert_eq!(out2.errors.len(), 1);
    let second_attempts = srv.incoming_attempts.load(Ordering::SeqCst);
    assert_eq!(
        second_attempts,
        first_attempts * 2,
        "second failing query must also be bounded to 2 attempts (first={first_attempts}, second={second_attempts})"
    );
    assert_eq!(srv.conns.load(Ordering::SeqCst), 0, "no completed handshakes expected");
}

/// 远端关闭连接后，后续并发查询只触发一次重连（防踩踏）并共享新连接。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_close_rebuilds_once_for_concurrent_queries() {
    const N: usize = 8;
    let srv = spawn_fake_server(FakeConfig {
        close_first_conn_after_streams: Some(1),
        close_first_conn_delay: Duration::from_millis(50),
        ..FakeConfig::default()
    })
    .await;
    let ns = make_ns(&srv, Duration::from_secs(5));

    let first = ns.send_query("first.example.", v4_only()).await;
    assert_v4_ok(&first, "first query");
    assert_eq!(srv.conns.load(Ordering::SeqCst), 1);
    // 等远端 CONNECTION_CLOSE 被客户端观察到（本地回环 200ms 足够）。
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut handles = Vec::with_capacity(N);
    for i in 0..N {
        let ns = Arc::clone(&ns);
        handles.push(xray_common::testing::spawn("doq-reconnect-query", async move {
            let fqdn = format!("r{i}.example.");
            (i, ns.send_query(&fqdn, v4_only()).await)
        }));
    }
    for h in handles {
        let (i, out) = h.await.unwrap();
        assert_v4_ok(&out, &format!("reconnect query#{i}"));
    }
    assert_eq!(
        srv.conns.load(Ordering::SeqCst),
        2,
        "post-close burst must rebuild exactly one connection"
    );
    assert_eq!(
        srv.streams.load(Ordering::SeqCst),
        1 + N,
        "new connection carries one stream per query"
    );
    srv.assert_no_failures();
}

/// 重连不延长调用方 deadline：首次查询成功并触发远端关闭；第二次查询重连后
/// 上游慢响应，必须在入口 400ms 绝对 deadline 上收场（不能因重试翻倍）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_does_not_extend_per_query_deadline() {
    let srv = spawn_fake_server(FakeConfig {
        close_first_conn_after_streams: Some(1),
        close_first_conn_delay: Duration::from_millis(30),
        response_delay_after_first: Some(Duration::from_secs(5)),
        ..FakeConfig::default()
    })
    .await;
    let ns = make_ns(&srv, Duration::from_millis(400));

    let first = ns.send_query("first.example.", v4_only()).await;
    assert_v4_ok(&first, "first query");
    assert_eq!(srv.conns.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(150)).await;

    let started = Instant::now();
    let second = ns.send_query("second.example.", v4_only()).await;
    let elapsed = started.elapsed();
    assert!(second.rec_v4.is_none());
    assert_eq!(second.errors.len(), 1, "errors: {:?}", second.errors);
    let msg = second.errors[0].to_string();
    assert!(msg.contains("timeout"), "expected timeout after reconnect, got: {msg}");
    assert!(
        elapsed >= Duration::from_millis(350) && elapsed < Duration::from_millis(800),
        "query deadline must stay absolute across reconnect (expected ~400ms, got {elapsed:?})"
    );
    assert_eq!(srv.conns.load(Ordering::SeqCst), 2, "reconnect used one new connection");
}

/// 查询在响应等待期被取消：流被丢弃但共享连接保持可用，后续查询同连接新流成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_query_keeps_shared_connection_usable() {
    let srv =
        spawn_fake_server(FakeConfig { hang_first_stream: true, ..FakeConfig::default() }).await;
    let ns = make_ns(&srv, Duration::from_secs(5));

    let ns_hang = Arc::clone(&ns);
    let handle = xray_common::testing::spawn("doq-hang-query", async move {
        ns_hang.send_query("hang.example.", v4_only()).await
    });
    wait_until("server reads first query", Duration::from_secs(2), || {
        srv.requests_read.load(Ordering::SeqCst) >= 1
    })
    .await;
    handle.abort();
    assert!(handle.await.is_err(), "cancelled query task must report JoinError::Cancelled");

    let started = Instant::now();
    let out = ns.send_query("after-cancel.example.", v4_only()).await;
    assert_v4_ok(&out, "post-cancel query");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "post-cancel query must not wait on cancelled stream"
    );
    assert_eq!(
        srv.conns.load(Ordering::SeqCst),
        1,
        "cancelled stream must not tear down shared connection"
    );
    assert_eq!(
        srv.streams.load(Ordering::SeqCst),
        2,
        "second query opens a fresh stream on same connection"
    );
    srv.assert_no_failures();
}

/// 建连握手期被取消：释放 connect_gate + 关闭半成品 endpoint，后续查询可正常建连。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_connect_releases_gate_and_allows_reconnect() {
    let srv = spawn_fake_server(FakeConfig {
        stall_first_handshake: Duration::from_millis(1500),
        ..FakeConfig::default()
    })
    .await;
    let ns = make_ns(&srv, Duration::from_secs(5));

    let ns_first = Arc::clone(&ns);
    let handle = xray_common::testing::spawn("doq-connect-cancel", async move {
        ns_first.send_query("cancel-connect.example.", v4_only()).await
    });
    wait_until("first handshake attempt started", Duration::from_secs(2), || {
        srv.incoming_attempts.load(Ordering::SeqCst) >= 1
    })
    .await;
    handle.abort();
    assert!(handle.await.is_err(), "cancelled connect task must report JoinError::Cancelled");

    let started = Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(2),
        ns.send_query("after-cancel.example.", v4_only()),
    )
    .await
    .expect("post-cancel query must not block on the cancelled connect gate");
    assert_v4_ok(&out, "post-cancel connect");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "post-cancel connect was slow: {:?}",
        started.elapsed()
    );
    assert_eq!(srv.conns.load(Ordering::SeqCst), 1, "only the second query completes a handshake");
    srv.assert_no_failures();
}

/// 关停与在途建连竞态：close 后建连完成的半成品连接不得入缓存，查询按停机拒绝。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_during_inflight_connect_rejects_and_does_not_cache_connection() {
    let srv = spawn_fake_server(FakeConfig {
        stall_first_handshake: Duration::from_millis(300),
        ..FakeConfig::default()
    })
    .await;
    let ns = make_ns(&srv, Duration::from_secs(5));

    let ns_first = Arc::clone(&ns);
    let handle = xray_common::testing::spawn("doq-close-race-query", async move {
        ns_first.send_query("race.example.", v4_only()).await
    });
    wait_until("inflight handshake started", Duration::from_secs(2), || {
        srv.incoming_attempts.load(Ordering::SeqCst) >= 1
    })
    .await;
    ns.close_connection();

    let out = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("inflight query must finish after close")
        .expect("task must not panic");
    assert!(out.rec_v4.is_none(), "query in flight during close must not return a record");
    assert!(
        out.errors.iter().any(|e| e.to_string().contains("doq nameserver closed")),
        "expected closed error after shutdown, got: {:?}",
        out.errors
    );

    let out2 = ns.send_query("after.example.", v4_only()).await;
    assert!(out2.rec_v4.is_none());
    assert_eq!(out2.errors.len(), 1);
    assert!(out2.errors[0].to_string().contains("doq nameserver closed"), "got: {:?}", out2.errors);
    assert_eq!(
        srv.incoming_attempts.load(Ordering::SeqCst),
        1,
        "no new handshake attempt after shutdown"
    );
    // 在途握手可能已完成（服务端 accept 成功）也可能被客户端立即关闭而裁判为失败；
    // 关键契约是：不得留下活动连接（完成了就必须已被关闭），且不缓存。
    tokio::time::sleep(Duration::from_millis(100)).await;
    let completed = srv.conns.load(Ordering::SeqCst);
    assert!(completed <= 1, "at most the inflight handshake may complete, got {completed}");
    if completed > 0 {
        wait_until("inflight connection closed by client", Duration::from_secs(2), || {
            srv.closed_conns.load(Ordering::SeqCst) >= 1
        })
        .await;
    }
    srv.assert_no_failures();
}

/// 停机清理：close 关闭连接（服务端观察到关闭）且不再发起握手/接受后续查询。
#[tokio::test]
async fn shutdown_closes_connection_and_rejects_later_queries() {
    let srv = spawn_fake_server(FakeConfig::default()).await;
    let ns = make_ns(&srv, Duration::from_secs(5));

    let out = ns.send_query("before.example.", v4_only()).await;
    assert_v4_ok(&out, "before shutdown");
    assert_eq!(srv.conns.load(Ordering::SeqCst), 1);

    ns.close_connection();
    wait_until("client close observed by server", Duration::from_secs(2), || {
        srv.closed_conns.load(Ordering::SeqCst) >= 1
    })
    .await;

    let out2 = ns.send_query("after.example.", v4_only()).await;
    assert!(out2.rec_v4.is_none());
    assert_eq!(out2.errors.len(), 1);
    assert!(out2.errors[0].to_string().contains("doq nameserver closed"));
    assert_eq!(srv.conns.load(Ordering::SeqCst), 1, "closed nameserver must not reconnect");
    assert_eq!(
        srv.incoming_attempts.load(Ordering::SeqCst),
        1,
        "no handshake attempt after shutdown"
    );
    srv.assert_no_failures();
}
