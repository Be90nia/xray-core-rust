//! DNS inbound round-trip（bd m5nw）。
//!
//! 拓扑：
//! ```text
//! mock UDP DNS server (127.0.0.1:server_port)
//!   ↕ hickory wire format
//! DnsInbound::handle_packet → DnsOutbound → 真实 upstream
//! ```
//!
//! 验证：完整 DNS query → 决策 → 转发到上游 → 收到响应 → 解码验证 A 记录。

#![cfg(test)]
#![cfg_attr(test, allow(clippy::disallowed_macros))] // 测试脚手架：直印进度；spawn 走 xray_common::testing（L3 闸不豁免）
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use hickory_resolver::proto::{
    op::{Message as HickoryMessage, MessageType, OpCode},
    rr::{RData, Record, rdata::A},
};
use tokio::net::UdpSocket;
use xray_proxy_dns::{Config, DnsInbound, DnsOutbound, Handler};

fn make_query_bytes(domain: &str, q_type: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0xABCDu16.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&q_type.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    buf
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_dispatch_round_trip_through_upstream() {
    // 1. 起 mock UDP DNS server — 任何 A 查询返回 1.2.3.4
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let server_port = sock.local_addr().expect("addr").port();
    let server = xray_common::testing::spawn("mock-udp-dns-server", async move {
        let mut buf = [0u8; 1500];
        let (len, client) = sock.recv_from(&mut buf).await.expect("recv");
        let req = HickoryMessage::from_vec(&buf[..len]).expect("parse query");
        let mut resp = HickoryMessage::new(req.id, MessageType::Response, OpCode::Query);
        if let Some(q) = req.queries.first().cloned() {
            let name = q.name().clone();
            resp.add_query(q);
            let record = Record::from_rdata(name, 300, RData::A(A(Ipv4Addr::new(1, 2, 3, 4))));
            resp.add_answer(record);
        }
        let bytes = resp.to_vec().expect("serialize");
        sock.send_to(&bytes, client).await.expect("send");
    });

    // 2. outbound 指向 mock server；inbound 直接处理（无规则 → Direct）
    let outbound = DnsOutbound::new_with_servers(
        "dns-test",
        &[(IpAddr::V4(Ipv4Addr::LOCALHOST), server_port)],
    )
    .expect("build outbound");
    let handler = Handler::init(&Config::default(), Duration::from_secs(5));
    let inbound = DnsInbound::new("dns-in", handler, outbound);

    // 3. 构造 DNS A 查询 example.com
    let query = make_query_bytes("example.com", 1);

    // 4. inbound 接管
    let response = inbound
        .handle_packet(&query)
        .await
        .expect("dispatch should succeed")
        .expect("Direct action returns Some");

    // 5. 验证响应
    let parsed = HickoryMessage::from_vec(&response).expect("parse response");
    let found = parsed.answers.iter().any(|r| match &r.data {
        RData::A(A(ip)) => *ip == Ipv4Addr::new(1, 2, 3, 4),
        _ => false,
    });
    assert!(found, "response should include A 1.2.3.4");

    server.await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_inbound_without_rules_delegates_to_outbound() {
    // 配置一条独立 Drop 规则覆盖 inbound → outbound 转发应被旁路
    // 仍需保留 outbound 路径可在后续测试复用；此测试确认与 mock 通信一次成功。
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let server_port = sock.local_addr().expect("addr").port();
    let server = xray_common::testing::spawn("mock-udp-dns-server", async move {
        let mut buf = [0u8; 1500];
        let (len, client) = sock.recv_from(&mut buf).await.expect("recv");
        let req = HickoryMessage::from_vec(&buf[..len]).expect("parse");
        let mut resp = HickoryMessage::new(req.id, MessageType::Response, OpCode::Query);
        if let Some(q) = req.queries.first().cloned() {
            let name = q.name().clone();
            resp.add_query(q);
            resp.add_answer(Record::from_rdata(name, 300, RData::A(A(Ipv4Addr::new(5, 6, 7, 8)))));
        }
        let bytes = resp.to_vec().expect("serialize");
        sock.send_to(&bytes, client).await.expect("send");
    });

    // 无规则（Direct）——与上一个测试的差异：上游返回 5.6.7.8，
    // 验证响应确实来自 mock 上游而非缓存/预设。
    let cfg = Config::default();
    let handler = Handler::init(&cfg, Duration::from_secs(5));
    let outbound = DnsOutbound::new_with_servers(
        "fallback",
        &[(IpAddr::V4(Ipv4Addr::LOCALHOST), server_port)],
    )
    .expect("build outbound");
    let inbound = DnsInbound::new("dns-in", handler, outbound);

    // example.com 不匹配 → Direct → 上游 → 5.6.7.8
    let query = make_query_bytes("example.com", 1);
    let response =
        inbound.handle_packet(&query).await.expect("dispatch").expect("Direct returns Some");
    let parsed = HickoryMessage::from_vec(&response).expect("parse");
    let found = parsed.answers.iter().any(|r| match &r.data {
        RData::A(A(ip)) => *ip == Ipv4Addr::new(5, 6, 7, 8),
        _ => false,
    });
    assert!(found, "Direct path delegates to upstream");

    server.await.expect("server task");
}

/// GH #288 端到端（TCP 侧）：capability 门选中 DNS outbound（TCP:53）→
/// 客户端 TCP 连接发 2B 长度前缀帧查询 → `DnsInbound::handle_conn` 解帧 →
/// Direct 转发 mock UDP 上游 → 帧化响应 → 客户端解帧得 A 记录。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_tcp_port53_flow_selected_and_round_trips() {
    use std::sync::Arc;

    use tokio::{
        io::AsyncWriteExt as _,
        net::{TcpListener, TcpStream},
    };
    use xray_common::net::{address::Address, destination::Destination, port::Port};
    use xray_features::outbound::OutboundHandler as _;
    use xray_proxy_dns::{decode_tcp_dns_message, encode_tcp_dns_message};

    // mock UDP DNS 上游：A 查询 → 1.2.3.4（拓扑同 UDP 侧）
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let server_port = sock.local_addr().expect("addr").port();
    let server = xray_common::testing::spawn("mock-udp-dns-server-tcp-flow", async move {
        let mut buf = [0u8; 1500];
        let (len, client) = sock.recv_from(&mut buf).await.expect("recv");
        let req = HickoryMessage::from_vec(&buf[..len]).expect("parse");
        let mut resp = HickoryMessage::new(req.id, MessageType::Response, OpCode::Query);
        if let Some(q) = req.queries.first().cloned() {
            let name = q.name().clone();
            resp.add_query(q);
            resp.add_answer(Record::from_rdata(name, 300, RData::A(A(Ipv4Addr::new(1, 2, 3, 4)))));
        }
        let bytes = resp.to_vec().expect("serialize");
        sock.send_to(&bytes, client).await.expect("send");
    });

    let outbound = DnsOutbound::new_with_servers(
        "dns-tcp-flow",
        &[(IpAddr::V4(Ipv4Addr::LOCALHOST), server_port)],
    )
    .expect("build outbound");

    // capability 门（#288）：selector 依 can_handle 选路——TCP:53 未被认可时本流
    // 会被路由到别的 outbound，走不到本插件的 TCP 帧处理。
    let dest = Destination::tcp(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(53));
    assert!(outbound.can_handle(&dest), "TCP:53 必须被 DNS outbound 能力面接受（GH #288）");

    let handler = Handler::init(&Config::default(), Duration::from_secs(5));
    let inbound = Arc::new(DnsInbound::new("dns-tcp-in", handler, outbound));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
    let conn_addr = listener.local_addr().expect("listener addr");
    xray_common::testing::spawn("dns-tcp-accept", async move {
        if let Ok((conn, _)) = listener.accept().await {
            let _ = inbound.handle_conn(conn).await;
        }
    });

    let query = make_query_bytes("tcp.example.com", 1);
    let mut client = TcpStream::connect(conn_addr).await.expect("connect");
    let framed = encode_tcp_dns_message(&query).expect("frame query");
    client.write_all(&framed).await.expect("write query frame");

    let response =
        tokio::time::timeout(Duration::from_secs(3), decode_tcp_dns_message(&mut client))
            .await
            .expect("帧化响应应在 3s 内到达")
            .expect("decode response frame")
            .expect("frame body");
    let parsed = HickoryMessage::from_vec(&response).expect("parse response");
    let found = parsed.answers.iter().any(|r| match &r.data {
        RData::A(A(ip)) => *ip == Ipv4Addr::new(1, 2, 3, 4),
        _ => false,
    });
    assert!(found, "TCP 流响应应包含 A 1.2.3.4");

    drop(client);
    server.await.expect("server task");
}

/// GH #288 端到端（UDP 侧）：capability 门对 UDP:53 的原有接受面保持不变，
/// 与 TCP 侧成对证明扩面不影响既有 UDP 行为。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_udp_port53_flow_selected_and_round_trips() {
    use xray_common::net::{address::Address, destination::Destination, port::Port};
    use xray_features::outbound::OutboundHandler as _;

    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let server_port = sock.local_addr().expect("addr").port();
    let server = xray_common::testing::spawn("mock-udp-dns-server-udp-flow", async move {
        let mut buf = [0u8; 1500];
        let (len, client) = sock.recv_from(&mut buf).await.expect("recv");
        let req = HickoryMessage::from_vec(&buf[..len]).expect("parse");
        let mut resp = HickoryMessage::new(req.id, MessageType::Response, OpCode::Query);
        if let Some(q) = req.queries.first().cloned() {
            let name = q.name().clone();
            resp.add_query(q);
            resp.add_answer(Record::from_rdata(name, 300, RData::A(A(Ipv4Addr::new(1, 2, 3, 4)))));
        }
        let bytes = resp.to_vec().expect("serialize");
        sock.send_to(&bytes, client).await.expect("send");
    });

    let outbound = DnsOutbound::new_with_servers(
        "dns-udp-flow",
        &[(IpAddr::V4(Ipv4Addr::LOCALHOST), server_port)],
    )
    .expect("build outbound");

    let dest = Destination::udp(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(53));
    assert!(outbound.can_handle(&dest), "UDP:53 必须被 DNS outbound 能力面接受");

    let handler = Handler::init(&Config::default(), Duration::from_secs(5));
    let inbound = DnsInbound::new("dns-udp-in", handler, outbound);

    let query = make_query_bytes("udp.example.com", 1);
    let response =
        inbound.handle_packet(&query).await.expect("dispatch").expect("Direct returns Some");
    let parsed = HickoryMessage::from_vec(&response).expect("parse response");
    let found = parsed.answers.iter().any(|r| match &r.data {
        RData::A(A(ip)) => *ip == Ipv4Addr::new(1, 2, 3, 4),
        _ => false,
    });
    assert!(found, "UDP 流响应应包含 A 1.2.3.4");

    server.await.expect("server task");
}
