//! TUIC UDP 回包关联语义回归测试（GH #27）。
//!
//! TUIC v5 的 wire 层**没有**请求-响应关联号（`PKT_ID` 是分片重组号，server
//! 回包自编号），故客户端不得把回包「配对」给请求——修前用同 assoc 内 FIFO 配对，
//! 导致：
//! 1. 并发请求在乱序回包时互投（A 拿到 B 的回包）；
//! 2. A 超时后迟到的 A 回包投给随后发起的 B（静默返回错包）。
//!
//! 现语义：`send` 与 `recv` 解耦，`recv` 按**到达顺序**交付回包，协议级关联交
//! 调用方。本测试用「快/慢两个 UDP echo 目标」制造确定的乱序与迟到场景。

#![cfg(test)]
#![cfg_attr(test, allow(clippy::disallowed_macros))] // 测试脚手架：直印进度；spawn 走 xray_common::testing（L3 闸不豁免）
use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::net::UdpSocket;
use uuid::Uuid;
use xray_proxy_tuic::{
    TuicError, client::TuicClient, pool::QuinnConnectionPool, protocol::Address,
    server::TuicMockServer, udp::UNI_INBOX_CAP,
};

/// UDP echo server：收到什么回什么，可选延迟（延迟用于制造乱序/迟到回包）。
async fn start_udp_echo_server(delay: Duration) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
    let addr = sock.local_addr().expect("local_addr");
    xray_common::testing::spawn("tuic-udp-order-echo", async move {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if sock.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });
    addr
}

/// 构造 rustls ClientConfig，信任 mock server 自签 cert。
fn make_client_config(cert_der: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(cert_der.to_vec().into()).expect("add cert");
    Arc::new(
        rustls::ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
    )
}

/// 起 mock TUIC server + 建客户端（返回 client 与 server 地址）。
async fn start_client() -> (TuicClient, SocketAddr) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let uuid = Uuid::new_v4();
    let password = "udp-order-test";
    let (server, cert_der) = TuicMockServer::bind(
        "127.0.0.1:0".parse().expect("parse addr"),
        "localhost",
        uuid,
        password.to_string(),
    )
    .await
    .expect("mock server bind");
    let server_addr = server.local_addr();
    xray_common::testing::spawn("tuic-udp-order-server", async move {
        let _ = server.run().await;
    });
    let client = tokio::time::timeout(
        Duration::from_secs(10),
        TuicClient::connect(
            server_addr,
            "localhost",
            uuid,
            password,
            make_client_config(&cert_der),
            QuinnConnectionPool::new(),
        ),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    (client, server_addr)
}

/// GH #27：并发请求 + 乱序回包 → 回包按**到达顺序**交付，不按请求顺序配对。
///
/// 修前（同 assoc FIFO 配对）：先发的 A 会拿到先到的 B 的回包 ⇒ 静默错投。
#[tokio::test]
async fn out_of_order_responses_are_delivered_in_arrival_order() {
    let slow = start_udp_echo_server(Duration::from_millis(800)).await;
    let fast = start_udp_echo_server(Duration::ZERO).await;
    let (client, _addr) = start_client().await;

    let assoc = client.dial_udp(0x0001);
    let slow_target = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, slow.port());
    let fast_target = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, fast.port());

    // A 发往慢目标（回包 ~800ms），B 发往快目标（回包 ~即时）⇒ 回包到达序为 B、A。
    assoc.send(slow_target, b"A-slow").await.expect("send A");
    assoc.send(fast_target, b"B-fast").await.expect("send B");

    let first = tokio::time::timeout(Duration::from_secs(5), assoc.recv(None))
        .await
        .expect("first recv timed out")
        .expect("first recv failed");
    let second = tokio::time::timeout(Duration::from_secs(5), assoc.recv(None))
        .await
        .expect("second recv timed out")
        .expect("second recv failed");

    assert_eq!(first, b"B-fast", "先到的回包先交付（到达序）");
    assert_eq!(second, b"A-slow", "后到的回包后交付（到达序）");
    assert_ne!(first, b"A-slow", "不得把先到的回包当成先发请求的结果（静默错投）");

    client.close(0u32.into(), b"");
}

/// GH #27：A 超时后迟到的 A 回包**不得**被当成 B 的结果。
///
/// 修前：A 超时 → waiter 被逐出；B 随后排队；A 的迟到回包到达 → 投给 B 的
/// waiter ⇒ B 拿到 A 的回包（静默返回错包）。
#[tokio::test]
async fn late_response_after_timeout_is_not_delivered_as_next_request_result() {
    let slow = start_udp_echo_server(Duration::from_millis(800)).await;
    let fast = start_udp_echo_server(Duration::ZERO).await;
    let (client, _addr) = start_client().await;

    let assoc = client.dial_udp(0x0002);
    let slow_target = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, slow.port());
    let fast_target = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, fast.port());

    // A 发往慢目标，随后 recv 超时（回包还没到）。
    assoc.send(slow_target, b"A-late").await.expect("send A");
    let timed_out = assoc.recv(Some(Duration::from_millis(100))).await;
    assert!(
        matches!(timed_out, Err(TuicError::UdpTimeout(_))),
        "A 必须超时（回包未到），得到 {timed_out:?}"
    );

    // B 发往快目标：B 自己的回包先到。
    assoc.send(fast_target, b"B-now").await.expect("send B");
    let first = tokio::time::timeout(Duration::from_secs(5), assoc.recv(None))
        .await
        .expect("recv B timed out")
        .expect("recv B failed");
    assert_eq!(first, b"B-now", "A 的迟到回包不得成为 B 的结果");

    // A 的迟到回包仍会到达，但它是**独立数据报**（调用方可按载荷自行识别）。
    let late = tokio::time::timeout(Duration::from_secs(5), assoc.recv(None))
        .await
        .expect("late recv timed out")
        .expect("late recv failed");
    assert_eq!(late, b"A-late", "迟到回包按到达序独立交付");

    client.close(0u32.into(), b"");
}

/// GH #27：并发请求（类 DNS 不同事务 ID）→ 每个回包恰好交付一次，不丢不重。
#[tokio::test]
async fn concurrent_requests_each_response_delivered_exactly_once() {
    let slow = start_udp_echo_server(Duration::from_millis(300)).await;
    let fast = start_udp_echo_server(Duration::ZERO).await;
    let (client, _addr) = start_client().await;

    let assoc = client.dial_udp(0x0003);
    let slow_target = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, slow.port());
    let fast_target = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, fast.port());

    // 类 DNS：两个不同事务 ID 的查询并发发出（回包乱序到达）。
    assoc.send(slow_target, b"txn-0001").await.expect("send txn1");
    assoc.send(fast_target, b"txn-0002").await.expect("send txn2");

    let mut got: Vec<Vec<u8>> = Vec::new();
    for _ in 0..2 {
        let resp = tokio::time::timeout(Duration::from_secs(5), assoc.recv(None))
            .await
            .expect("recv timed out")
            .expect("recv failed");
        got.push(resp);
    }

    assert_eq!(got.len(), 2);
    assert!(got.contains(&b"txn-0001".to_vec()), "txn1 回包必须送达");
    assert!(got.contains(&b"txn-0002".to_vec()), "txn2 回包必须送达");
    assert_ne!(got[0], got[1], "两个回包不得互投（同一包交付两次）");

    client.close(0u32.into(), b"");
}

/// GH #26：失败/取消路径不残留等待状态；关联句柄释放后路由登记归零。
#[tokio::test]
async fn failed_or_cancelled_udp_operations_leave_no_stale_state() {
    let (client, _addr) = start_client().await;
    let assoc = client.dial_udp(0x0042);
    assert_eq!(client.registered_assocs(), 1, "关联句柄注册一个信箱");

    // 调用方取消：反复在 recv 的 await 点丢弃 future（无回包 ⇒ 每次都停在等待上）。
    for _ in 0..200 {
        assert!(
            tokio::time::timeout(Duration::from_millis(1), assoc.recv(None)).await.is_err(),
            "无回包时 recv 必须被外层取消"
        );
    }
    assert_eq!(client.registered_assocs(), 1, "取消不得新增/残留登记");
    assert_eq!(assoc.queued_responses(), 0, "取消不得残留队列条目");

    // 流错误：连接关闭后每包 open_uni/write 都失败。
    client.close(0u32.into(), b"test close");
    for _ in 0..100 {
        let result = assoc.send(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, 9), b"x").await;
        assert!(result.is_err(), "连接关闭后发送必须失败");
    }
    assert_eq!(client.registered_assocs(), 1, "发送失败不得新增/残留登记");
    assert_eq!(assoc.queued_responses(), 0, "发送失败不得残留队列条目");

    drop(assoc);
    assert_eq!(client.registered_assocs(), 0, "关联句柄释放后路由登记必须归零");
}

/// GH #26：无读方时信箱队列有硬上界（满则丢最旧），不随发送量增长。
#[tokio::test]
async fn inbox_queue_depth_is_bounded_without_reader() {
    let echo = start_udp_echo_server(Duration::ZERO).await;
    let (client, _addr) = start_client().await;
    let assoc = client.dial_udp(0x0043);
    let target = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, echo.port());

    // 灌到上限：队列长度只能到达 UNI_INBOX_CAP。
    let mut filled = false;
    for _ in 0..(UNI_INBOX_CAP * 4) {
        if assoc.queued_responses() >= UNI_INBOX_CAP {
            filled = true;
            break;
        }
        tokio::time::timeout(Duration::from_secs(10), assoc.send(target.clone(), b"fill"))
            .await
            .expect("fill send timed out")
            .expect("fill send failed");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(filled, "回包未填满信箱（上限 {UNI_INBOX_CAP}）");

    // 再灌 50 包（不读）：深度不得增长（丢最旧），登记数不变。
    for _ in 0..50 {
        tokio::time::timeout(Duration::from_secs(10), assoc.send(target.clone(), b"overflow"))
            .await
            .expect("overflow send timed out")
            .expect("overflow send failed");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(assoc.queued_responses(), UNI_INBOX_CAP, "信箱必须是有界的");
    assert_eq!(client.registered_assocs(), 1);

    drop(assoc);
    assert_eq!(client.registered_assocs(), 0);
    client.close(0u32.into(), b"");
}
