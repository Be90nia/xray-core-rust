//! TUIC UDP relay 端到端 loopback 测试（切片2）。
//!
//! 拓扑：
//! ```text
//! TuicClient.dial_udp → QUIC bi-stream → TuicMockServer
//!                                          ↓ UDP send_to
//!                                      UdpEchoServer
//!                                          ↓ UDP recv → echo back
//! TuicClient ← Packet 帧 ← bi-stream ← server recv_from
//! ```

#![cfg(test)]
#![cfg_attr(test, allow(clippy::disallowed_macros))] // 测试脚手架：直印进度；spawn 走 xray_common::testing（L3 闸不豁免）
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::net::UdpSocket;
use uuid::Uuid;
use xray_proxy_tuic::{
    client::TuicClient, pool::QuinnConnectionPool, protocol::Address, server::TuicMockServer,
};

/// 启动简单 UDP echo server：收到什么就回什么。
async fn start_udp_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
    let addr = sock.local_addr().expect("local_addr");
    xray_common::testing::spawn("tuic-udp-echo-server", async move {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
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

#[tokio::test]
async fn udp_loopback_echo_works() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. UDP echo server
    let echo_addr = start_udp_echo_server().await;

    // 2. mock TUIC server
    let uuid = Uuid::new_v4();
    let password = "udp-loopback-test";
    let (server, cert_der) = TuicMockServer::bind(
        "127.0.0.1:0".parse().expect("parse addr"),
        "localhost",
        uuid,
        password.to_string(),
    )
    .await
    .expect("mock server bind");
    let server_addr = server.local_addr();
    xray_common::testing::spawn("tuic-server", async move {
        let _ = server.run().await;
    });

    // 3. client connect
    let client_cfg = make_client_config(&cert_der);
    let client = tokio::time::timeout(
        Duration::from_secs(10),
        TuicClient::connect(
            server_addr,
            "localhost",
            uuid,
            password,
            client_cfg,
            QuinnConnectionPool::new(),
        ),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");

    // 4. dial_udp + send/recv
    let assoc = client.dial_udp(0x0001);
    assert_eq!(assoc.assoc_id(), 0x0001);

    let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), echo_addr.port());
    let payload = b"hello tuic udp!";
    assoc.send(target, payload).await.expect("udp send failed");
    let resp = tokio::time::timeout(Duration::from_secs(15), assoc.recv(None))
        .await
        .expect("udp recv timed out")
        .expect("udp recv failed");

    assert_eq!(resp, payload);

    client.close(0u32.into(), b"");
}

#[tokio::test]
async fn udp_loopback_multiple_packets() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let echo_addr = start_udp_echo_server().await;

    let uuid = Uuid::new_v4();
    let password = "udp-multi-pkt-test";
    let (server, cert_der) = TuicMockServer::bind(
        "127.0.0.1:0".parse().expect("parse addr"),
        "localhost",
        uuid,
        password.to_string(),
    )
    .await
    .expect("mock server bind");
    let server_addr = server.local_addr();
    xray_common::testing::spawn("tuic-server", async move {
        let _ = server.run().await;
    });

    let client_cfg = make_client_config(&cert_der);
    let client = tokio::time::timeout(
        Duration::from_secs(10),
        TuicClient::connect(
            server_addr,
            "localhost",
            uuid,
            password,
            client_cfg,
            QuinnConnectionPool::new(),
        ),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");

    // 同一 assoc 内发多个包，验证 pkt_id 递增 + 每包独立 bi-stream
    let assoc = client.dial_udp(0xABCD);
    let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), echo_addr.port());

    for i in 0..5u8 {
        let payload = vec![i; (i as usize + 1) * 10]; // 10, 20, 30, 40, 50 字节
        assoc.send(target.clone(), &payload).await.expect("udp send failed");
        let resp = tokio::time::timeout(Duration::from_secs(15), assoc.recv(None))
            .await
            .expect("udp recv timed out")
            .expect("udp recv failed");
        assert_eq!(resp, payload);
    }

    client.close(0u32.into(), b"");
}

/// w06sd (e)：server 回包的 `PKT_ID` 由本侧按 assoc 自编号，**不回显**请求的
/// pkt_id（对照 Go sing-quic `tuic/packet.go` `udpPacketConn.WritePacket`：
/// `packetId := uint16(c.packetId.Add(1) % math.MaxUint16)`）。
///
/// 走 DATAGRAM 手工收发：请求带任意 pkt_id，只断言回包 pkt_id 是 server 自己的
/// 递增序号（1、2）——修前回包原样回显请求 id（0xBEEF/0x1111）本用例必红。
#[tokio::test]
async fn server_assigns_own_response_pkt_id() {
    use bytes::{BufMut, Bytes, BytesMut};
    use xray_proxy_tuic::{Packet, VERSION, protocol::command::type_code};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let echo_addr = start_udp_echo_server().await;

    let uuid = Uuid::new_v4();
    let password = "udp-pkt-id-test";
    let (server, cert_der) = TuicMockServer::bind(
        "127.0.0.1:0".parse().expect("parse addr"),
        "localhost",
        uuid,
        password.to_string(),
    )
    .await
    .expect("mock server bind");
    let server_addr = server.local_addr();
    xray_common::testing::spawn("tuic-server", async move {
        let _ = server.run().await;
    });

    let client_cfg = make_client_config(&cert_der);
    let client = tokio::time::timeout(
        Duration::from_secs(10),
        TuicClient::connect(
            server_addr,
            "localhost",
            uuid,
            password,
            client_cfg,
            QuinnConnectionPool::new(),
        ),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let conn = client.quinn_conn();
    let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), echo_addr.port());

    // 同一 assoc 连发两包，回包 pkt_id 必须是 server 自编号 1、2（不随请求走）。
    for (req_pkt_id, expect_pkt_id) in [(0xBEEFu16, 1u16), (0x1111u16, 2u16)] {
        let meta = Packet::new(0x0042, req_pkt_id, target.clone(), Bytes::new());
        let mut frame = BytesMut::new();
        frame.put_u8(VERSION);
        frame.put_u8(type_code::PACKET);
        meta.write_payload_with(&mut frame, b"pkt-id-probe").expect("encode packet");
        conn.send_datagram(frame.freeze()).expect("send datagram");

        let dg = tokio::time::timeout(Duration::from_secs(10), conn.read_datagram())
            .await
            .expect("udp response timed out")
            .expect("read datagram");
        // 帧头：VER(0) TYPE(1) ASSOC_ID(2..4) PKT_ID(4..6)
        let got = u16::from_be_bytes([dg[4], dg[5]]);
        assert_eq!(got, expect_pkt_id, "server must number its own responses");
    }

    client.close(0u32.into(), b"");
}

/// GH #215：native 模式的响应等待用**一次性绝对 deadline**——异己 assoc 的回包
/// 洪泛只消耗剩余预算，不重置整窗。
///
/// 拓扑：本 assoc 请求发往黑洞目标（永不回包）；另一 assoc 持续向 echo 目标
/// 发请求，其回包（assoc 不同）落进本 assoc 的读循环形成洪泛。修前每个异己包
/// 都把 deadline 重置为「现在 + timeout」⇒ 洪泛期间永不超时；修后总耗时收敛
/// 在 timeout 量级。
#[tokio::test]
async fn native_timeout_is_absolute_across_foreign_datagrams() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let echo_addr = start_udp_echo_server().await;
    // 黑洞目标：只 bind 不回包（请求方只能等到 deadline）
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.expect("bind blackhole");
    let blackhole_addr = blackhole.local_addr().expect("blackhole addr");

    let uuid = Uuid::new_v4();
    let password = "udp-native-deadline-test";
    let (server, cert_der) = TuicMockServer::bind(
        "127.0.0.1:0".parse().expect("parse addr"),
        "localhost",
        uuid,
        password.to_string(),
    )
    .await
    .expect("mock server bind");
    let server_addr = server.local_addr();
    xray_common::testing::spawn("tuic-server", async move {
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

    let probe = client.dial_udp(0xAAAA);
    let echo_target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), echo_addr.port());

    // 洪泛 1.5s（远长于下方 200ms 超时窗）：直接用连接发 assoc 0xBBBB 的
    // native 帧（对 0xAAAA 的 probe 恒为异己包），服务端回包写回同连接 ⇒
    // probe 的读循环必然收到异己回包（无人与它抢读）。
    let flood_conn = client.quinn_conn().clone();
    let flood_target = echo_target.clone();
    let flood_task = xray_common::testing::spawn("tuic-native-flood", async move {
        use bytes::{BufMut, Bytes, BytesMut};
        use xray_proxy_tuic::{Packet, VERSION, protocol::command::type_code};

        let window = xray_frame::deadline::Budget::tokio();
        let mut pkt_id = 0u16;
        while window.elapsed() < Duration::from_millis(1500) {
            let meta = Packet::new(0xBBBB, pkt_id, flood_target.clone(), Bytes::new());
            pkt_id = pkt_id.wrapping_add(1);
            let mut frame = BytesMut::new();
            frame.put_u8(VERSION);
            frame.put_u8(type_code::PACKET);
            if meta.write_payload_with(&mut frame, b"flood").is_err() {
                break;
            }
            if flood_conn.send_datagram(frame.freeze()).is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    let timeout = Duration::from_millis(200);
    let started = xray_frame::deadline::Budget::tokio();
    probe
        .send_native(
            Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), blackhole_addr.port()),
            b"black-hole",
        )
        .await
        .expect("native send failed");
    let result = probe.recv_native(Some(timeout)).await;
    let elapsed = started.elapsed();

    assert!(
        matches!(result, Err(xray_proxy_tuic::TuicError::UdpTimeout(_))),
        "黑洞目标必须超时，得到 {result:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1000),
        "deadline 被异己回包重置：{elapsed:?} 远超 {timeout:?}"
    );

    flood_task.abort();
    client.close(0u32.into(), b"");
}
