//! B5 端到端实证（规划 §5 B5.1/B5.3 + 任务书 M2-5/U3）：
//!
//! 1. [`two_seeds_ping_each_other_via_tunnel_forwarding`] — 两 seed 隧道间互 ping （Go
//!    `server.go:428-437` 隧道间转发路径：512 有界队列 → 对端写泵），ICMP 双向
//!    往返逐包校验；并断言转发**不进本机栈/dispatch**（`server.go:405-413` 命中即 continue 语义）。
//! 2. [`masque_inbound_private_target_blocked_without_dialing`] — 私有地址阻断实证： masque 入站 →
//!    freedom 出站（真 `FreedomDispatchBridge` + Go 默认规则表 `get_default_rule_type("masque") =
//!    BlockPrivate`）→ `10.0.0.1` 被黑洞且**零拨号** （计数拨号 canary；正控 = 无默认规则的桥必拨号
//!    1 次，证明观察手段看得见拨号， xray-cli v787x 同款判别力设计）。
//!
//! 链路：Rust 客户端（生产 `make_masque_dial_fn`：隧道 + 栈内 TCP connect）→ Rust
//! 服务端（生产 `serve()`：hub + gate + 包路由 + 栈桥）→ `dispatch_with_access`
//! （`inbound_tag = "masque-in"`）→ freedom 默认规则。
//!
//! 测试基建 spawn 豁免（坑约束 #5）：echo 监听任务为测试基建（spawn 三分类②）。
#![allow(clippy::disallowed_methods)]

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use xray_app_dispatcher::{
    DispatchHandler,
    default::{DialBridge, DialFn, PinFuture},
};
use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_frame::scope::ComponentScope;
use xray_proxy_freedom::FreedomDispatchBridge;
use xray_proxy_masque::{
    client::{make_masque_dial_fn, parse_client_settings},
    server::{MasqueServer, parse_server_settings, serve},
};
use xray_transport::{
    connection::Connection, dialer::StreamSettings, listener_registry::TransportListener,
    sockopt::SocketOptions,
};

const ECHO_USER: &str = "t@example.com";
const ECHO_PASS: &str = "secret";

/// 服务端实例序号（temp 目录唯一化——同用例起双服务端）。
static SERVER_SEQ: AtomicUsize = AtomicUsize::new(0);

// ===== 共享 harness =====

struct MasqueServerGuard {
    listener: Box<dyn TransportListener>,
    server: Arc<MasqueServer>,
    tmp: PathBuf,
    pin: String,
}

impl MasqueServerGuard {
    fn port(&self) -> u16 {
        self.listener.local_addr().expect("local addr").port()
    }
}

impl Drop for MasqueServerGuard {
    fn drop(&mut self) {
        self.server.close();
        let _ = self.listener.close();
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

/// 起 MASQUE 服务端（生产 `serve()` 全链：hub TLS(h2) + gate + 地址池 +
/// 包路由 + 栈桥），dispatch 由用例注入。
async fn masque_server(tag: &str, dispatch: Arc<dyn DispatchHandler>) -> MasqueServerGuard {
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    let key_pair = rcgen::KeyPair::generate().expect("keypair");
    let cert = params.self_signed(&key_pair).expect("self signed");
    let pin = xray_tls::pin::generate_cert_hash_hex(cert.der());

    let tmp = std::env::temp_dir().join(format!(
        "masque-b5-server-{}-{}-{}",
        tag.replace('/', "_"),
        std::process::id(),
        SERVER_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let cert_path = tmp.join("cert.pem");
    let key_path = tmp.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).expect("write cert");
    std::fs::write(&key_path, key_pair.serialize_pem()).expect("write key");

    let settings = parse_server_settings(&serde_json::json!({
        "users": [{ "email": ECHO_USER, "pass": ECHO_PASS }],
        "address": ["198.18.0.1/15"],
    }))
    .expect("server settings");

    let stream = StreamSettings {
        protocol: "masque".into(),
        security: "tls".into(),
        security_json: Some(serde_json::json!({
            "alpn": ["h2"],
            "certificates": [
                {
                    "certificateFile": cert_path.display().to_string(),
                    "keyFile": key_path.display().to_string(),
                },
            ],
        })),
        ..StreamSettings::tcp()
    };
    // probe 端口从 drop(probe) 到 serve 内部 bind 之间可被同进程并行用例抢走（bd omuo5）
    // ⇒ AddrInUse 换端口有界重试；serve 会 move 掉 settings/dispatch/scope，逐轮重建。
    const MAX_PORT_ATTEMPTS: u32 = 8;
    let mut attempt = 0;
    let (listener, server) = loop {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind probe");
        let addr = probe.local_addr().expect("addr");
        drop(probe);
        attempt += 1;
        match serve(
            addr,
            tag,
            settings.clone(),
            Arc::clone(&dispatch),
            ComponentScope::new("b5-e2e"),
            stream.clone(),
            SocketOptions::default(),
            None,
        )
        .await
        {
            Ok(pair) => break pair,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempt < MAX_PORT_ATTEMPTS => {
                continue;
            },
            Err(e) => panic!("serve masque: {e:?}（已尝试 {attempt}/{MAX_PORT_ATTEMPTS} 个端口）"),
        }
    };
    MasqueServerGuard { listener, server, tmp, pin }
}

/// 拨一条隧道到指定端口的服务端（transport 层生产 dial 全链）。
async fn dial_seed(port: u16, pin: &str) -> xray_transport_masque::connect::ConnectIpSession {
    let settings = StreamSettings {
        protocol: "masque".into(),
        security: "tls".into(),
        security_json: Some(serde_json::json!({
            "serverName": "localhost",
            "alpn": ["h2"],
            "pinnedPeerCertSha256": pin,
        })),
        ..StreamSettings::tcp()
    };
    let masque_cfg = xray_transport_masque::Config::from_json(Some(&serde_json::json!({
        "user": ECHO_USER,
        "pass": ECHO_PASS,
    })))
    .expect("masque settings");
    let dest = Destination::tcp(Address::ipv4(Ipv4Addr::LOCALHOST), Port::new(port));
    xray_transport_masque::dialer::dial(&dest, &SocketOptions::default(), &settings, &masque_cfg)
        .await
        .expect("seed tunnel dial")
}

fn seed_v4(session: &xray_transport_masque::connect::ConnectIpSession) -> Ipv4Addr {
    session
        .local_addrs()
        .iter()
        .find_map(|a| if let IpAddr::V4(v) = a { Some(*v) } else { None })
        .expect("server must assign a v4 address")
}

/// ICMP echo request/reply（proto=1；转发链路不校验 ICMP 校验和——
/// 客户端入站验证只查地址归属，校验和语义属栈内路径）。
fn icmp_ping(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16, reply: bool) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8];
    p[0] = 0x45;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 1; // ICMP
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20] = if reply { 0 } else { 8 };
    p[24..26].copy_from_slice(&id.to_be_bytes());
    p[26..28].copy_from_slice(&seq.to_be_bytes());
    p
}

fn is_icmp(pkt: &[u8], dst: Ipv4Addr, icmp_type: u8, id: u16, seq: u16) -> bool {
    pkt.len() == 28
        && pkt[9] == 1
        && pkt[16..20] == dst.octets()
        && pkt[20] == icmp_type
        && pkt[24..26] == id.to_be_bytes()
        && pkt[26..28] == seq.to_be_bytes()
}

/// 等待匹配包（整体 10s / 单次读 5s；不匹配包跳过——两 seed 场景可能有迟到的
/// 迟响应包）。超时 panic（fail-loud）。
async fn recv_matching(
    session: &mut xray_transport_masque::connect::ConnectIpSession,
    want: impl Fn(&[u8]) -> bool,
    what: &str,
) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(5), session.recv_packet()).await {
            Ok(Ok(p)) if want(&p) => return p,
            Ok(Ok(_)) => continue,
            _ => break,
        }
    }
    panic!("timed out waiting for {what}");
}

/// 环回 echo 监听器（被拨号即计数 + 逐字节回显）。
async fn echo_listener() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let addr = listener.local_addr().expect("echo addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    // 测试基建任务（spawn 三分类②）：canary 监听，随用例生命周期。
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            });
        }
    });
    (addr, accepts)
}

/// 计数拨号闭包（canary）：目标恒为本地 echo 监听器——一旦被 freedom 真实拨号
/// 计数必 > 0 且能收到回显；BlockPrivate 命中时计数必须停在 0。
fn counting_dial(target: SocketAddr) -> (Arc<AtomicUsize>, DialFn) {
    let dials = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dials);
    let dial: DialFn = Arc::new(move |_dest: &Destination| {
        counter.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect(target)
                .await
                .map_err(|e| format!("test dial: {e}"))?;
            Ok(Box::new(xray_transport::connection::TcpConnection::new(stream))
                as Box<dyn Connection>)
        }) as PinFuture<Result<Box<dyn Connection>, String>>
    });
    (dials, dial)
}

/// 构造生产客户端 DialFn（`make_masque_dial_fn`：隧道 + 栈内拨号全链）。
fn masque_client(port: u16, pin: &str, ctx: &Arc<xray_frame::PluginContext>) -> DialFn {
    let client = parse_client_settings(&serde_json::json!({
        "address": "127.0.0.1",
        "port": port,
    }))
    .expect("client settings");
    let transport = StreamSettings {
        protocol: "masque".into(),
        security: "tls".into(),
        security_json: Some(serde_json::json!({
            "serverName": "localhost",
            "alpn": ["h2"],
            "pinnedPeerCertSha256": pin,
        })),
        // make_masque_dial_fn 从 transport_json 解析 masqueSettings（user/pass →
        // Basic 认证）；缺失 = gate 401（曾漏配，假过阶段1）。
        transport_json: Some(serde_json::json!({ "user": ECHO_USER, "pass": ECHO_PASS })),
        ..StreamSettings::tcp()
    };
    make_masque_dial_fn(client, transport, SocketOptions::default(), Arc::clone(ctx))
}

// ===== U3：双 seed 隧道间互 ping =====

/// 两 seed（两条隧道）互 ping：ICMP 双向 × 4 包逐包校验（Go `server.go:428-437`
/// 隧道间转发 + `tunnelQueueSize=512` 有界队列语义）；并断言隧道间命中的包
/// **不进本机栈/dispatch**（`server.go:405-413` 命中即 continue）。
#[tokio::test]
async fn two_seeds_ping_each_other_via_tunnel_forwarding() {
    let dispatch_calls = Arc::new(AtomicUsize::new(0));

    #[derive(Debug)]
    struct CountingDispatch(Arc<AtomicUsize>);
    impl DispatchHandler for CountingDispatch {
        fn tag(&self) -> &str {
            "b5-no-dispatch"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
        ) -> PinFuture<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {})
        }
    }

    let srv =
        masque_server("masque-in", Arc::new(CountingDispatch(Arc::clone(&dispatch_calls)))).await;

    let mut s1 = dial_seed(srv.port(), &srv.pin).await;
    let mut s2 = dial_seed(srv.port(), &srv.pin).await;
    let a1 = seed_v4(&s1);
    let a2 = seed_v4(&s2);
    assert_ne!(a1, a2, "two seeds must get distinct addresses");
    // 收敛窗：隧道的注册发生在分配胶囊写出之后（服务端任务内），留确定性余量。
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 方向 1：s1 → a2 四连 ping，s2 逐包回应。
    for seq in 0..4u16 {
        let sent = s1.send_packet(&icmp_ping(a1, a2, 0xB501, seq, false)).await.expect("send ping");
        assert!(sent.is_none(), "ICMP within MTU must not yield ICMP-too-big");
    }
    for seq in 0..4u16 {
        let req = recv_matching(
            &mut s2,
            |p| is_icmp(p, a2, 8, 0xB501, seq),
            &format!("echo request seq={seq} on seed2"),
        )
        .await;
        assert_eq!(&req[12..16], &a1.octets(), "request src must be seed1");
        let _ = s2.send_packet(&icmp_ping(a2, a1, 0xB501, seq, true)).await;
    }
    for seq in 0..4u16 {
        let rep = recv_matching(
            &mut s1,
            |p| is_icmp(p, a1, 0, 0xB501, seq),
            &format!("echo reply seq={seq} on seed1"),
        )
        .await;
        assert_eq!(&rep[12..16], &a2.octets(), "reply src must be seed2");
    }

    // 方向 2：s2 → a1 四连 ping（转发路径对称性）。
    for seq in 0..4u16 {
        let _ = s2.send_packet(&icmp_ping(a2, a1, 0xB502, seq, false)).await;
    }
    for seq in 0..4u16 {
        recv_matching(
            &mut s1,
            |p| is_icmp(p, a1, 8, 0xB502, seq),
            &format!("reverse echo request seq={seq}"),
        )
        .await;
        let _ = s1.send_packet(&icmp_ping(a1, a2, 0xB502, seq, true)).await;
    }
    for seq in 0..4u16 {
        recv_matching(
            &mut s2,
            |p| is_icmp(p, a2, 0, 0xB502, seq),
            &format!("reverse echo reply seq={seq}"),
        )
        .await;
    }

    // 隧道间命中即转发——本机栈/dispatch 必须零消费。
    assert_eq!(
        dispatch_calls.load(Ordering::SeqCst),
        0,
        "tunnel-to-tunnel hits must never reach the local stack/dispatch"
    );
    println!("门 B5 U3 PASS: two seeds pinged each other (8 requests, 8 replies, lossless)");

    s1.close();
    s2.close();
    drop(srv);
}

// ===== B5.3：私有地址阻断实证（黑洞且不拨号） =====

/// masque 入站 → freedom 出站：`10.0.0.1:80` 命中 Go 默认规则
/// `get_default_rule_type("masque") = BlockPrivate` → 黑洞 + **零拨号**。
///
/// 正控（判别力）：无默认规则的 freedom 桥（对齐 Go `inbound == nil`）同链路必
/// 拨号 1 次并回显——证明「0」是真阻断而非观察手段失明（xray-cli v787x 同款设计）。
#[tokio::test]
async fn masque_inbound_private_target_blocked_without_dialing() {
    // 预检：Go 默认规则表确有 masque → BlockPrivate（端到端断言的前提）。
    assert_eq!(
        xray_proxy_freedom::get_default_rule_type("masque"),
        Some(xray_proxy_freedom::DefaultRuleType::BlockPrivate),
        "freedom default rule table must map masque to BlockPrivate"
    );

    let (echo_addr, accepts) = echo_listener().await;
    let (dials_blocked, dial_blocked) = counting_dial(echo_addr);
    let (dials_open, dial_open) = counting_dial(echo_addr);

    let ctx_freedom = Arc::new(xray_frame::PluginContext::for_plugin("masque-e2e-freedom"));
    // 阻断桥：inbound tag "masque-in" → BlockPrivate（生产 `inbound_default_rules`
    // 同形：tag → get_default_rule_type(kind)）。
    let blocked_bridge = FreedomDispatchBridge::from_bridge(
        Arc::clone(&ctx_freedom),
        Arc::new(DialBridge::new("freedom-out", dial_blocked)),
    )
    .with_inbound_default_rules(HashMap::from([(
        "masque-in".to_string(),
        xray_proxy_freedom::DefaultRuleType::BlockPrivate,
    )]));
    // 正控桥：无默认规则（Go `inbound == nil`）。
    let open_bridge = FreedomDispatchBridge::from_bridge(
        Arc::clone(&ctx_freedom),
        Arc::new(DialBridge::new("freedom-out", dial_open)),
    );

    let blocked = masque_server("masque-in", Arc::new(blocked_bridge)).await;
    let open = masque_server("masque-in", Arc::new(open_bridge)).await;
    let ctx_client = Arc::new(xray_frame::PluginContext::for_plugin("masque-e2e-client"));
    let client_blocked = masque_client(blocked.port(), &blocked.pin, &ctx_client);
    let client_open = masque_client(open.port(), &open.pin, &ctx_client);

    // 阶段 1：隧道内目标 10.0.0.1:80（RFC1918 私有）→ BlockPrivate → 黑洞 + 零拨号。
    let dest_private = Destination::tcp(Address::ipv4(Ipv4Addr::new(10, 0, 0, 1)), Port::new(80));
    let dialed = tokio::time::timeout(Duration::from_secs(15), client_blocked(&dest_private))
        .await
        .expect("blocked dial must resolve (tunnel + stack handshake converge)")
        .map_err(|e| format!("tunnel dial: {e}"));
    if let Ok(mut conn) = dialed {
        // 黑洞语义（Go blockedDest :352-366 慢速丢弃防探测，block_delay 缺省
        // 30-90s 后才关链）：不拨号、不回数据；窗口内必须静默（超时/EOF/错误
        // 都是收敛形态，唯独「读到数据」= 未阻断）。
        let _ = conn.write_all(b"b5-blocked-probe").await;
        let mut probe = [0u8; 16];
        match tokio::time::timeout(Duration::from_secs(2), conn.read(&mut probe)).await {
            Err(_) | Ok(Ok(0)) | Ok(Err(_)) => {},
            Ok(Ok(n)) => panic!("blackholed target must not return data, got {n} bytes"),
        }
    }
    assert_eq!(
        dials_blocked.load(Ordering::SeqCst),
        0,
        "10.0.0.1 must be blackholed by freedom default BlockPrivate with ZERO dials"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "echo canary must never see a connection for the blocked target"
    );

    // 阶段 2 正控：无默认规则的桥 + 公网标签目的（TEST-NET-3 203.0.113.1）→
    // 必拨号 + 回显。目的**禁用环回**：bd t8pm `not_forwardable` 在栈入口静默吞
    // dst=loopback 包（隧道对端不应请求本机自身——设计语义），会得到假 Ok 半开
    // 连接；计数拨号 canary 只看「是否拨号」，连接目标恒为本地 echo 监听器
    // （拨号目标被测试内 intercept，零真实外网流量）。
    let dest_echo = Destination::tcp(Address::ipv4(Ipv4Addr::new(203, 0, 113, 1)), Port::new(9999));
    let mut conn = tokio::time::timeout(Duration::from_secs(15), client_open(&dest_echo))
        .await
        .expect("open dial must resolve")
        .map_err(|e| format!("tunnel dial: {e}"))
        .expect("open dial must succeed");
    conn.write_all(b"b5-e2e-ping").await.expect("write through tunnel");
    let mut buf = [0u8; 32];
    let read = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut buf)).await;
    if read.is_err() {
        println!(
            "[diag] dials_open={} accepts={} (read timeout)",
            dials_open.load(Ordering::SeqCst),
            accepts.load(Ordering::SeqCst)
        );
    }
    let n = read.expect("echo read must converge").expect("echo read must not error");
    assert_eq!(
        &buf[..n],
        b"b5-e2e-ping",
        "payload must roundtrip through masque tunnel + freedom bridge"
    );
    assert_eq!(
        dials_open.load(Ordering::SeqCst),
        1,
        "正控: bridge without default rules must dial exactly once (canary discriminative power)"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "echo canary must have accepted the dialed connection"
    );

    println!(
        "门 B5 B5.3 PASS: 10.0.0.1 blackholed with 0 dials; positive control dialed 1 + echoed"
    );

    drop(conn);
    drop(blocked);
    drop(open);
}

// ===== L2 代理线实证（bd anygg）：真实字节 ≥1MiB 往返 + 私有地址阻断 =====

/// L2 真实字节门槛（规划 L2 判据：非 mock 的真实字节往返）。
const L2_BODY_TOTAL: usize = 1 << 20;

/// L2 HTTP origin body 的逐块生成器（确定性 pattern：全文件字节 = 偏移低 8 位），
/// origin 与客户端断言共用——任何中间截断/改写都会在块比对处暴露。
fn l2_body_block(seq: usize) -> [u8; 16384] {
    let base = seq * 16384;
    let mut b = [0u8; 16384];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = (base + i) as u8;
    }
    b
}

/// 本地 HTTP origin（真实 HTTP/1.1：读请求头至 `\r\n\r\n` → 200 + Content-Length
/// 1MiB + Connection: close → 写满 body 后关闭）。
async fn http_origin() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let addr = listener.local_addr().expect("origin addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    // 测试基建任务（spawn 三分类②）：origin 监听，随用例生命周期。
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            head.extend_from_slice(&chunk[..n]);
                            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        },
                    }
                }
                let ok_head =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n";
                if sock.write_all(ok_head).await.is_err() {
                    return;
                }
                let mut seq = 0usize;
                let mut sent = 0usize;
                while sent < L2_BODY_TOTAL {
                    let block = l2_body_block(seq);
                    let take = block.len().min(L2_BODY_TOTAL - sent);
                    if sock.write_all(&block[..take]).await.is_err() {
                        return;
                    }
                    sent += take;
                    seq += 1;
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, accepts)
}

/// 客户端 masque 拨号 → masque hub → dispatcher 桥 → 本地 HTTP origin 的真实
/// 字节 ≥1MiB 往返（逐块比对，防截断/防改写）；同测试内私有地址阻断断言
/// （`10.0.0.1:80` → freedom BlockPrivate 黑洞 + 零拨号，判别力 = origin canary）。
#[tokio::test]
async fn one_mib_http_roundtrip_and_private_block() {
    let (origin_addr, origin_accepts) = http_origin().await;
    let (dials_open, dial_open) = counting_dial(origin_addr);
    let (dials_blocked, dial_blocked) = counting_dial(origin_addr);

    let ctx_client = Arc::new(xray_frame::PluginContext::for_plugin("masque-l2-client"));
    let ctx_bridge = Arc::new(xray_frame::PluginContext::for_plugin("masque-l2-bridge"));
    // 正控桥：无默认规则（Go `inbound == nil`）——origin 目的（TEST-NET-3 公网
    // 标签）被 intercept 拨到本地 origin（零真实外网流量）。
    let open_bridge = FreedomDispatchBridge::from_bridge(
        Arc::clone(&ctx_bridge),
        Arc::new(DialBridge::new("freedom-out", dial_open)),
    );
    // 阻断桥：`masque-in` → BlockPrivate（生产 `inbound_default_rules` 同形）。
    let blocked_bridge = FreedomDispatchBridge::from_bridge(
        Arc::clone(&ctx_bridge),
        Arc::new(DialBridge::new("freedom-out", dial_blocked)),
    )
    .with_inbound_default_rules(HashMap::from([(
        "masque-in".to_string(),
        xray_proxy_freedom::DefaultRuleType::BlockPrivate,
    )]));

    let open_srv = masque_server("masque-in", Arc::new(open_bridge)).await;
    let blocked_srv = masque_server("masque-in", Arc::new(blocked_bridge)).await;
    let client_open = masque_client(open_srv.port(), &open_srv.pin, &ctx_client);
    let client_blocked = masque_client(blocked_srv.port(), &blocked_srv.pin, &ctx_client);

    // A) 真实字节 1MiB：GET → masque 隧道 + dispatcher 桥 → origin → 逐块比对。
    let dest_http = Destination::tcp(Address::ipv4(Ipv4Addr::new(203, 0, 113, 7)), Port::new(80));
    let mut conn = tokio::time::timeout(Duration::from_secs(15), client_open(&dest_http))
        .await
        .expect("open dial must resolve")
        .map_err(|e| format!("tunnel dial: {e}"))
        .expect("open dial must succeed");
    conn.write_all(b"GET /body HTTP/1.1\r\nHost: origin\r\nConnection: close\r\n\r\n")
        .await
        .expect("write GET through tunnel");
    let mut raw = Vec::new();
    let started = Instant::now();
    let mut scratch = [0u8; 16384];
    loop {
        match tokio::time::timeout(Duration::from_secs(30), conn.read(&mut scratch)).await {
            Err(_) => panic!(
                "[diag] read stalled at {} bytes after {}s; dials_open={} origin_accepts={}",
                raw.len(),
                started.elapsed().as_secs(),
                dials_open.load(Ordering::SeqCst),
                origin_accepts.load(Ordering::SeqCst)
            ),
            Ok(Err(e)) => panic!("read error after {} bytes: {e}", raw.len()),
            Ok(Ok(0)) => break, // FIN
            Ok(Ok(n)) => {
                raw.extend_from_slice(&scratch[..n]);
                if raw.len() % 262144 < n {
                    println!("[diag] received {} bytes in {:?}", raw.len(), started.elapsed());
                }
            },
        }
    }
    println!("[diag] total {} bytes in {:?}", raw.len(), started.elapsed());
    let head_end =
        raw.windows(4).position(|w| w == b"\r\n\r\n").expect("HTTP response head terminator");
    let body = &raw[head_end + 4..];
    assert!(
        body.len() >= L2_BODY_TOTAL,
        "roundtrip body must be >= 1MiB real bytes, got {} (raw {})",
        body.len(),
        raw.len()
    );
    for (i, chunk) in body.chunks(16384).enumerate() {
        assert_eq!(chunk, &l2_body_block(i)[..chunk.len()], "body block {i} mismatch");
    }
    assert_eq!(dials_open.load(Ordering::SeqCst), 1, "open path must dial the origin exactly once");

    // B) 私有地址阻断：`10.0.0.1:80` → BlockPrivate → 黑洞 + 零拨号。
    let dest_private = Destination::tcp(Address::ipv4(Ipv4Addr::new(10, 0, 0, 1)), Port::new(80));
    let dialed = tokio::time::timeout(Duration::from_secs(15), client_blocked(&dest_private))
        .await
        .expect("blocked dial must resolve")
        .map_err(|e| format!("tunnel dial: {e}"));
    if let Ok(mut conn) = dialed {
        let _ = conn.write_all(b"l2-blocked-probe").await;
        let mut probe = [0u8; 16];
        match tokio::time::timeout(Duration::from_secs(2), conn.read(&mut probe)).await {
            Err(_) | Ok(Ok(0)) | Ok(Err(_)) => {},
            Ok(Ok(n)) => panic!("blackholed target must not return data, got {n} bytes"),
        }
    }
    assert_eq!(
        dials_blocked.load(Ordering::SeqCst),
        0,
        "10.0.0.1 must be blackholed by freedom default BlockPrivate with ZERO dials"
    );
    assert_eq!(
        origin_accepts.load(Ordering::SeqCst),
        1,
        "origin must accept exactly the one open-path connection (block path never reached it)"
    );

    println!(
        "门 L2 PASS: 1MiB real-byte HTTP roundtrip via masque tunnel + dispatch bridge; \
         private target blackholed with 0 dials"
    );

    drop(conn);
    drop(open_srv);
    drop(blocked_srv);
}

// ===== 诊断探针：裸 TCP 握手过隧道（定位 dispatch 不触发的断点面） =====

/// 裸 IPv4/TCP 包（真实校验和；flags: 0x02=SYN 0x10=ACK 0x12=SYN|ACK 0x18=ACK|PSH）。
#[allow(
    clippy::too_many_arguments,
    reason = "8/7 参：裸 TCP 包构造器逐字段对齐头布局（src/sport/dst/dport/seq/ack/flags/payload），借用结构体无语义收益（server.rs 同款台账）"
)]
#[allow(dead_code)] // 诊断探针基建
fn ipv4_tcp(
    src: Ipv4Addr,
    sport: u16,
    dst: Ipv4Addr,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 20 + payload.len()];
    p[0] = 0x45;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 6; // TCP
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32] = 5 << 4; // data offset = 5 words
    p[33] = flags;
    p[34..36].copy_from_slice(&65535u16.to_be_bytes()); // window
    p[20 + 20..].copy_from_slice(payload);
    // TCP 校验和：伪头（src/dst/zero/proto/len）+ 段（校验和清零）。
    let mut sum: u32 = 0;
    let mut chunks = [
        src.octets().as_slice(),
        dst.octets().as_slice(),
        &[0u8, 6],
        &((p.len() - 20) as u16).to_be_bytes()[..],
        &p[20..],
    ]
    .concat();
    if chunks.len() % 2 == 1 {
        chunks.push(0);
    }
    for c in chunks.chunks_exact(2) {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    while (sum >> 16) > 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    p[20 + 16..20 + 18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    p
}

/// 诊断探针（#[ignore]）：transport 级裸 TCP 握手过隧道 → 观察 freedom 桥是否
/// 拨号。剥离 masque 客户端，二分「server 栈 accept→dispatch」vs「client」。
#[tokio::test]
#[ignore = "诊断探针：裸 TCP 握手定位 dispatch 断点（b5 排障用）"]
async fn probe_raw_tcp_handshake_fires_dispatch() {
    let (echo_addr, accepts) = echo_listener().await;
    let (dials, dial) = counting_dial(echo_addr);
    let ctx = Arc::new(xray_frame::PluginContext::for_plugin("probe-freedom"));
    let bridge =
        FreedomDispatchBridge::from_bridge(ctx, Arc::new(DialBridge::new("freedom-out", dial)));
    let srv = masque_server("masque-in", Arc::new(bridge)).await;
    let mut seed = dial_seed(srv.port(), &srv.pin).await;
    let a = seed_v4(&seed);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // SYN → 10.9.9.9:9999（非环回私有，open 桥无规则 → 应拨号）。
    seed.send_packet(&ipv4_tcp(a, 40000, Ipv4Addr::new(10, 9, 9, 9), 9999, 1000, 0, 0x02, b""))
        .await
        .expect("send SYN");
    // SYN-ACK。
    let mut server_seq = 0u32;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let pkt = match tokio::time::timeout(Duration::from_secs(2), seed.recv_packet()).await {
            Ok(Ok(p)) if p.len() >= 40 && p[9] == 6 => p,
            Ok(Ok(_)) => continue,
            _ => break,
        };
        let flags = pkt[20 + 13];
        if flags & 0x12 == 0x12 {
            server_seq = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
            break;
        }
    }
    assert!(server_seq != 0, "no SYN-ACK from server stack");
    println!("[probe] SYN-ACK ok, server_seq={server_seq}");
    // ACK。
    seed.send_packet(&ipv4_tcp(
        a,
        40000,
        Ipv4Addr::new(10, 9, 9, 9),
        9999,
        1001,
        server_seq + 1,
        0x10,
        b"",
    ))
    .await
    .expect("send ACK");
    // PSH 数据。
    seed.send_packet(&ipv4_tcp(
        a,
        40000,
        Ipv4Addr::new(10, 9, 9, 9),
        9999,
        1001,
        server_seq + 1,
        0x18,
        b"probe-data",
    ))
    .await
    .expect("send PSH");
    tokio::time::sleep(Duration::from_secs(2)).await;
    println!(
        "[probe] dials={} accepts={} (non-loopback dst 10.9.9.9:9999)",
        dials.load(Ordering::SeqCst),
        accepts.load(Ordering::SeqCst)
    );
    assert!(dials.load(Ordering::SeqCst) >= 1, "open bridge must dial on raw TCP data");

    // 对照组：masque 客户端（make_masque_dial_fn）→ 同服务器 → 非环回目的。
    // 计数拨号忽略 dest 直连 target——拨了就计数，回显即数据面通。
    let ctx_client = Arc::new(xray_frame::PluginContext::for_plugin("probe-masque-client"));
    let client = masque_client(srv.port(), &srv.pin, &ctx_client);
    let dest_m = Destination::tcp(Address::ipv4(Ipv4Addr::new(10, 9, 9, 9)), Port::new(9999));
    let dialed = tokio::time::timeout(Duration::from_secs(15), client(&dest_m)).await;
    match dialed {
        Err(_) => println!("[probe] masque client dial TIMEOUT"),
        Ok(Err(e)) => println!("[probe] masque client dial ERR: {e}"),
        Ok(Ok(mut conn)) => {
            if let Err(e) = conn.write_all(b"mprobe").await {
                println!("[probe] masque client write ERR: {e}");
            } else {
                let mut buf = [0u8; 16];
                match tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf)).await {
                    Err(_) => println!("[probe] masque client read TIMEOUT (no echo)"),
                    Ok(Err(e)) => println!("[probe] masque client read ERR: {e}"),
                    Ok(Ok(0)) => println!("[probe] masque client read EOF"),
                    Ok(Ok(n)) => println!("[probe] masque client echo {n} bytes OK"),
                }
            }
        },
    }
    println!(
        "[probe] final dials={} accepts={}",
        dials.load(Ordering::SeqCst),
        accepts.load(Ordering::SeqCst)
    );
}

// ===== GH #205 回归：TCP 背压/取消清理 + 大 UDP 数据报（MTU 满边界 / 60 KB 入站） =====

/// 从客户端请求 IP 包构造 UDP 回包（交换 IP/端口 + 指定载荷；Rust 栈 RX 校验和
/// 不校验，0 校验和即可）。请求须为 IPv4/UDP（header_len=20）。
fn udp_reply_from(request: &[u8], payload: &[u8]) -> Vec<u8> {
    assert!(request.len() >= 28 && request[0] == 0x45 && request[9] == 17, "IPv4/UDP request");
    let total = 20 + 8 + payload.len();
    assert!(total <= u16::MAX as usize, "payload must fit in one IPv4 packet");
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&request[16..20]); // src = request dst（seed）
    p[16..20].copy_from_slice(&request[12..16]); // dst = request src（production client）
    p[20..22].copy_from_slice(&request[22..24]); // sport = request dport
    p[22..24].copy_from_slice(&request[20..22]); // dport = request sport
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

/// GH #205 回归 1：TCP 双向背压 + 取消/清理。
///
/// 客户端 2 MiB 并发写、读侧 1 KiB 慢读（yield 制造 duplex/socket 双向背压）→
/// 全量字节无损回显（中继 `send_to_stack` 等待 tx 空间时同步排空 rx，避免零窗口
/// 互锁）。随后丢弃连接：`TunnelGuard` abort 泵 + 中继 EOF 收尾 → 客户端 scope
/// 在途任务归零（5s 内）。
#[tokio::test]
async fn tcp_backpressure_roundtrip_and_drop_releases_client_tasks() {
    let (echo_addr, _accepts) = echo_listener().await;
    let (_dials, dial) = counting_dial(echo_addr);
    let ctx_freedom = Arc::new(xray_frame::PluginContext::for_plugin("masque-e2e-freedom"));
    let bridge = FreedomDispatchBridge::from_bridge(
        Arc::clone(&ctx_freedom),
        Arc::new(DialBridge::new("freedom-out", dial)),
    );
    let srv = masque_server("masque-in", Arc::new(bridge)).await;
    let ctx_client = Arc::new(xray_frame::PluginContext::for_plugin("masque-e2e-client"));
    assert_eq!(ctx_client.arm_scope().in_flight(), 0, "fresh client scope has no tasks");
    let client = masque_client(srv.port(), &srv.pin, &ctx_client);
    let dest = Destination::tcp(Address::ipv4(Ipv4Addr::new(203, 0, 113, 1)), Port::new(9999));

    let conn = tokio::time::timeout(Duration::from_secs(15), client(&dest))
        .await
        .expect("dial timeout")
        .expect("tcp dial through tunnel");
    assert!(ctx_client.arm_scope().in_flight() > 0, "tunnel must spawn client tasks");

    const TOTAL: usize = 2 * 1024 * 1024;
    let (mut rd, mut wr) = tokio::io::split(conn);
    let writer = tokio::spawn(async move {
        let data: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
        wr.write_all(&data).await.expect("write through tunnel");
        // 保持写半开着直到读侧收完：TunnelConn 的 shutdown 会触发对端 close
        // （既有半关语义，bd 5hqh7），测背压不能提前关写。
        wr
    });
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 1024];
        let mut got = 0usize;
        while got < TOTAL {
            let n = rd.read(&mut buf).await.expect("read through tunnel");
            assert!(n > 0, "unexpected EOF at {got}/{TOTAL}");
            for (i, &b) in buf[..n].iter().enumerate() {
                assert_eq!(b, ((got + i) % 251) as u8, "byte mismatch at {}", got + i);
            }
            got += n;
            tokio::task::yield_now().await; // 慢读制造双向背压
        }
        got
    });
    let wr = tokio::time::timeout(Duration::from_secs(30), async {
        let wr = writer.await.expect("writer task");
        let got = reader.await.expect("reader task");
        assert_eq!(got, TOTAL, "all echoed bytes must arrive");
        wr
    })
    .await
    .expect("2 MiB backpressure roundtrip must complete (possible relay zero-window deadlock)");

    // 取消/清理：丢弃连接 → 客户端 scope 在途任务归零（中继 finish 最多 500 ms 排空）。
    drop(wr);
    let deadline = Instant::now() + Duration::from_secs(5);
    while ctx_client.arm_scope().in_flight() != 0 {
        assert!(
            Instant::now() < deadline,
            "client tasks leaked after tunnel drop: in_flight={}",
            ctx_client.arm_scope().in_flight()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(srv);
}

/// GH #205 回归 2：大 UDP 数据报。
///
/// 生产客户端 UDP 隧道 → 服务端隧道间转发 → 原始 seed 隧道：
/// - 出站 1252 字节 = 客户端栈 mtu(1280) 满边界（IPv4 20 + UDP 8 + 1252），seed 逐字节校验；
/// - 入站 60,000 字节（> 原 65,535 scratch 之外的 jumbo 区间）由 seed 直接注入，客户端 栈 64 KiB rx
///   缓冲 + `recv()` 零拷贝帧化不得截断。
#[tokio::test]
async fn large_udp_datagram_roundtrip_through_production_client() {
    use xray_xudp::packet::{PacketWriter, ParsedFrame, classify_frame};

    #[derive(Debug)]
    struct NoopDispatch;
    impl DispatchHandler for NoopDispatch {
        fn tag(&self) -> &str {
            "netbuf-noop"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
        ) -> PinFuture<()> {
            Box::pin(async {})
        }
    }

    let srv = masque_server("masque-in", Arc::new(NoopDispatch)).await;
    let mut seed = dial_seed(srv.port(), &srv.pin).await;
    let seed_ip = seed_v4(&seed);
    let ctx_client = Arc::new(xray_frame::PluginContext::for_plugin("masque-e2e-client"));
    let client = masque_client(srv.port(), &srv.pin, &ctx_client);
    let dest = Destination::udp(Address::ipv4(seed_ip), Port::new(7777));
    let mut conn = tokio::time::timeout(Duration::from_secs(15), client(&dest))
        .await
        .expect("udp tunnel dial timeout")
        .expect("udp tunnel dial");

    const MTU_BOUND_MAX: usize = 1252; // 20 + 8 + 1252 = 1280 = 客户端栈 mtu 满边界
    const JUMBO_IN: usize = 60_000;
    let request_payload: Vec<u8> = (0..MTU_BOUND_MAX).map(|i| (i % 251) as u8).collect();
    let mut frame = Vec::new();
    {
        let mut w = PacketWriter::new(&mut frame, dest.clone(), [0u8; 8]);
        w.write_packet(&request_payload).expect("encode XUDP frame");
    }
    conn.write_all(&frame).await.expect("write UDP request frame");

    let echo_expect = request_payload.clone();
    let seed_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(10), seed.recv_packet())
            .await
            .expect("seed recv timeout")
            .expect("seed recv request");
        assert_eq!(req[9], 17, "expected IPv4/UDP packet");
        let got = req[28..].to_vec();
        assert_eq!(got.len(), MTU_BOUND_MAX, "出站满 MTU 数据报必须完整到达服务端");
        assert_eq!(got, echo_expect, "出站载荷逐字节一致");
        seed.send_packet(&udp_reply_from(&req, &got)).await.expect("seed send echo");
        let jumbo: Vec<u8> = (0..JUMBO_IN).map(|i| (i % 251) as u8).collect();
        seed.send_packet(&udp_reply_from(&req, &jumbo)).await.expect("seed send jumbo");
        // 会话须存活到写泵把两帧 flush 完（drop = 中止写泵，未 flush 的帧会丢）。
        (seed, jumbo)
    });

    let mut acc: Vec<u8> = Vec::new();
    let mut small: Option<Vec<u8>> = None;
    let mut big: Option<Vec<u8>> = None;
    let deadline = Instant::now() + Duration::from_secs(15);
    while big.is_none() {
        assert!(Instant::now() < deadline, "timed out reading UDP response frames");
        let mut buf = vec![0u8; 65_536];
        let n = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut buf))
            .await
            .expect("response read timeout")
            .expect("response read");
        assert!(n > 0, "unexpected EOF on UDP tunnel connection");
        acc.extend_from_slice(&buf[..n]);
        loop {
            let next = match classify_frame(&acc) {
                ParsedFrame::Frame(pkt) => Some((pkt.consumed, pkt.data.to_vec())),
                ParsedFrame::NeedMore => None,
                ParsedFrame::Ended => panic!("unexpected XUDP End frame"),
                ParsedFrame::Invalid(e, _) => panic!("invalid XUDP frame: {e}"),
            };
            let Some((consumed, data)) = next else { break };
            acc.drain(..consumed);
            if data.len() == MTU_BOUND_MAX {
                small = Some(data);
            } else if data.len() == JUMBO_IN {
                big = Some(data);
            } else {
                panic!("unexpected UDP payload size {}", data.len());
            }
        }
    }
    let (seed, jumbo_expect) = seed_task.await.expect("seed task");
    assert_eq!(small.expect("echo frame"), request_payload, "满 MTU 出站报文原样回显");
    assert_eq!(big.expect("jumbo frame"), jumbo_expect, "60 KB 入站数据报不得截断");
    drop(seed);
    drop(conn);
    drop(srv);
}
