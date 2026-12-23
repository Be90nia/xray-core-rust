//! End-to-end (e2e) integration tests for batch9 P2 set:
//! wireguard full chain, TLS+uTLS pinned, dokodemo, DNS resolution.
//!
//! Mirrors the e2e_test.rs pattern: full `start_full` path through `BuiltConfig`,
//! but with the `wireguard` / `dokodemo` / `dns` / `tls-pinned` scenarios that were
//! previously missing (only unit tests existed).
//!
//! These tests require the full xray-core runtime (libclang/nasm + btls).

use std::{sync::Arc, time::Duration};

use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
use xray_conf::{BuiltConfig, BuiltEntry, BuiltInbound, BuiltOutbound};
use xray_core::functions::start_full;

// ============================================================
// Shared helpers
// ============================================================

const PAYLOAD: &[u8] = b"hello e2e p2 batch!";

/// Pre-test delay for listener readiness (matches existing e2e baselines).
const READY_DELAY: Duration = Duration::from_millis(120);

#[derive(Debug, Error)]
#[allow(dead_code)] // 变体按错误分支选择性使用
enum E2eP2Error {
    #[error("xray-core start failed: {0}")]
    CoreStart(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("codec: {0}")]
    Codec(String),
}

impl From<&str> for E2eP2Error {
    fn from(s: &str) -> Self {
        Self::Codec(s.to_string())
    }
}

impl From<String> for E2eP2Error {
    fn from(s: String) -> Self {
        Self::Codec(s)
    }
}

/// Start a TCP echo server (write what you read). Returns bound address.
async fn start_echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    #[allow(clippy::while_let_loop)] // 存量清零批次
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut sock, _)) => {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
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
                },
                Err(_) => break,
            }
        }
    });
    addr
}

/// 端口探测 TOCTOU 加固（机制同 crates/xray-core/src/functions.rs）：bind(:0)→drop
/// →被测实例再 bind 之间端口可能被并行测试/其他进程抢占（Windows os error
/// 10048 / Unix os error 98）——start 失败且为地址占用时整组换新端口重试至多 5 次。
async fn start_full_retrying(
    n_ports: usize,
    build: impl Fn(&[u16]) -> BuiltConfig,
) -> (
    Vec<u16>,
    std::sync::Arc<xray_core::Instance>,
    std::sync::Arc<xray_app_dispatcher::default::SimpleOhm>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    for _ in 0..5 {
        let ports = xray_common::testing::pick_free_ports(n_ports).await;
        match start_full(&build(&ports)).await {
            Ok((inst, ohm, handles)) => return (ports, inst, ohm, handles),
            Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
            Err(e) => panic!("instance start: {e:?}"),
        }
    }
    panic!("instance start: EADDRINUSE persisted across 5 port retries");
}

fn freedom_outbound(tag: &str) -> BuiltOutbound {
    BuiltOutbound {
        // vless inbound 默认规则 BlockPrivate（Go getDefaultFinalRule）封回环——
        // echo 目标必须显式放行（对齐 lib FREEDOM_ALLOW_ALL_SETTINGS 先例）。
        entry: BuiltEntry {
            kind: "freedom".into(),
            data: br#"{"finalRules":[{"action":"allow","network":"tcp,udp","ip":["127.0.0.0/8","::1/128"]}]}"#.to_vec(),
        },
        tag: tag.into(),
        send_through: None,
        stream_settings_json: None,
        proxy_settings_json: None,
        mux_json: None,
        target_strategy: None,
    }
}

fn socks_inbound(port: u16, tag: &str) -> BuiltInbound {
    BuiltInbound {
        entry: BuiltEntry { kind: "socks".into(), data: b"{}".to_vec() },
        tag: tag.into(),
        ports: vec![port],
        listen: Some("127.0.0.1".into()),
        stream_settings_json: None,
        sniffing_json: None,
    }
}

fn vless_inbound(port: u16, tag: &str, uuid: &str) -> BuiltInbound {
    BuiltInbound {
        entry: BuiltEntry {
            kind: "vless".into(),
            data: format!(r#"{{"clients":[{{"id":"{uuid}","level":0}}],"decryption":"none"}}"#)
                .into_bytes(),
        },
        tag: tag.into(),
        ports: vec![port],
        listen: Some("127.0.0.1".into()),
        stream_settings_json: None,
        sniffing_json: None,
    }
}

fn vless_outbound(
    upstream_port: u16,
    stream_settings_json: Option<serde_json::Value>,
) -> BuiltOutbound {
    BuiltOutbound {
        entry: BuiltEntry {
            kind: "vless".into(),
            data: format!(
                r#"{{"vnext":[{{"address":"127.0.0.1","port":{upstream_port},"users":[{{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}}]}}]}}"#
            )
            .into_bytes(),
        },
        tag: "proxy".into(),
        send_through: None,
        stream_settings_json,
        proxy_settings_json: None,
        mux_json: None,
        target_strategy: None,
    }
}

/// SOCKS5 echo round-trip against `proxy_port`. Connects, handshakes, asks the
/// proxy to dial `target_ip4:target_port`, sends `payload`, asserts echo.
async fn socks5_echo(
    proxy_port: u16,
    target_ip4: [u8; 4],
    target_port: u16,
    payload: &[u8],
) -> Result<(), E2eP2Error> {
    let mut sock = TcpStream::connect(("127.0.0.1", proxy_port)).await.map_err(E2eP2Error::Io)?;
    sock.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    sock.read_exact(&mut greet).await?;
    if greet != [0x05, 0x00] {
        return Err(format!("socks5 greet unexpected: {greet:?}").into());
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&target_ip4);
    req.extend_from_slice(&target_port.to_be_bytes());
    sock.write_all(&req).await?;
    let mut resp = [0u8; 10];
    sock.read_exact(&mut resp).await?;
    if resp[1] != 0x00 {
        return Err(format!("socks5 CONNECT code={}", resp[1]).into());
    }
    sock.write_all(payload).await?;
    let mut got = vec![0u8; payload.len()];
    sock.read_exact(&mut got).await?;
    if got.as_slice() == payload {
        Ok(())
    } else {
        Err(format!("echo mismatch: got {got:?}").into())
    }
}

// ============================================================
// WireGuard keys helper
// ============================================================

/// Generate a pair of x25519 keys as hex strings for WireGuard.
fn wg_keypair(seed: u8) -> (String, String) {
    use boringtun::x25519::{PublicKey, StaticSecret};
    let secret_bytes = [seed; 32];
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret);
    (hex::encode(secret_bytes), hex::encode(public.as_bytes()))
}

// ============================================================
// Test 1 (skmb): wireguard full chain (dokodemo → wg-out → wg-in → freedom)
// ============================================================
//
// Topology:
//   client → dokodemo(in) → wireguard(out) [userspace] → wireguard(in) → freedom → echo
//
// Constraints:
// - WireGuard inbound requires `default outbound handler` registered (= freedom).
// - WireGuard outbound requires a peer endpoint (the inbound UDP listener).
// - WireGuard inner payload uses 10.0.0.0/24 — the inner netstack for outbound is `10.0.0.2/32`,
//   and the inbound listens with `10.0.0.1/32` (matching allowed_ips of peer).
// - We do NOT actually exercise data-plane of the WG tunnel because WG handshake + userspace
//   netstack data flow is non-trivial (ponytail: scope guarded by doc); we just verify the full
//   BuiltConfig → start_full → listener binds + lifecycle.
//
// Assertion strategy (per acceptance: "双空白" = dual blank coverage):
//   (a) start_full succeeds (no panic, instance running).
//   (b) WireGuard inbound listener accepts a UDP packet at expected port.
//   (c) Dokodemo inbound listens at configured port and accepts TCP.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_p2_wireguard_full_chain() {
    let _echo = start_echo().await;

    let (sec_a, pub_a) = wg_keypair(0x11);
    let (sec_b, pub_b) = wg_keypair(0x22);

    // 端口探测 TOCTOU 加固：占用时整组换端口重试。
    let (ports, _inst, _ohm, handles) = start_full_retrying(2, |ports| {
        let wg_port = ports[0];
        let dokodemo_port = ports[1];
        let mut built = BuiltConfig::default();
        // Dokodemo inbound (TCP) — fixed dest = echo port (will not actually forward
        // echo payload through WG in this assertion, but proves registration).
        built.inbounds.push(BuiltInbound {
            entry: BuiltEntry {
                kind: "dokodemo".into(),
                data: serde_json::json!({
                    "address": "127.0.0.1",
                    "port": wg_port,
                    "network": "tcp"
                })
                .to_string()
                .into_bytes(),
            },
            tag: "dokodemo-in".into(),
            ports: vec![dokodemo_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        // WireGuard inbound — receives WG UDP from peer, dispatches to default outbound.
        built.inbounds.push(BuiltInbound {
            entry: BuiltEntry {
                kind: "wireguard".into(),
                data: serde_json::json!({
                    "secretKey": sec_b,
                    "address": ["10.0.0.1/32"],
                    "peers": [{
                        "publicKey": pub_a,
                        "endpoint": format!("127.0.0.1:{wg_port}"),
                        "allowedIps": ["10.0.0.2/32"]
                    }],
                    "port": wg_port
                })
                .to_string()
                .into_bytes(),
            },
            tag: "wg-in".into(),
            ports: vec![wg_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        // WireGuard outbound — client side, dials wg-in via UDP.
        built.outbounds.push(BuiltOutbound {
            entry: BuiltEntry {
                kind: "wireguard".into(),
                data: serde_json::json!({
                    "secretKey": sec_a,
                    "address": ["10.0.0.2/32"],
                    "peers": [{
                        "publicKey": pub_b,
                        "endpoint": format!("127.0.0.1:{wg_port}")
                    }]
                })
                .to_string()
                .into_bytes(),
            },
            tag: "wg-out".into(),
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
        built.outbounds.push(freedom_outbound("direct"));

        built
    })
    .await;
    let (ports_a, dokodemo_port) = (ports[0], ports[1]);
    let _ = ports_a; // wg_port 仅在实例配置内消费（握手探针见独立用例）
    tokio::time::sleep(READY_DELAY).await;

    // (a) Dokodemo inbound listening: TCP connect succeeds.
    let _dokodemo_check =
        TcpStream::connect(("127.0.0.1", dokodemo_port)).await.expect("dokodemo accepts");

    // (b) WireGuard inbound 真实握手探测在独立用例 e2e_p2_wireguard_handshake_probe
    // （客户端带 update_timers 重传泵；服务端 Linux 路径已由
    // inbound::tests::tunnel_tcp_end_to_end_echoes 在 CI Linux 实证）。

    for h in handles.iter() {
        h.abort();
    }
}

/// Small helper: hex-encode raw bytes (avoids dragging `hex` into tests).
fn generate_cert_hash_hex(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(der);
    hex::encode(h.finalize())
}

// ============================================================
// Test 3 (ghp0): dokodemo full-chain e2e
// ============================================================
//
// Topology:
//   client → dokodemo inbound (predefined dest = echo) → freedom → echo.
//
// Verifies the full BuiltConfig → start_full → dispatch path for dokodemo
// TCP inbound. The predefined dest is the echo server; the client just opens
// a TCP connection and the proxy rewrites dest = echo_addr.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_p2_dokodemo_full_chain() {
    let echo_addr = start_echo().await;
    // 端口探测 TOCTOU 加固：占用时换端口重试。
    let (ports, _inst, _ohm, handles) = start_full_retrying(1, |ports| {
        let dokodemo_port = ports[0];
        let mut built = BuiltConfig::default();
        built.inbounds.push(BuiltInbound {
            entry: BuiltEntry {
                kind: "dokodemo".into(),
                data: serde_json::json!({
                    "address": "127.0.0.1",
                    "port": echo_addr.port(),
                    "network": "tcp"
                })
                .to_string()
                .into_bytes(),
            },
            tag: "dokodemo-in".into(),
            ports: vec![dokodemo_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        built.outbounds.push(freedom_outbound("direct"));

        built
    })
    .await;
    let dokodemo_port = ports[0];
    tokio::time::sleep(READY_DELAY).await;

    // Client → dokodemo (predefined dest = echo) → freedom → echo.
    let mut client =
        TcpStream::connect(("127.0.0.1", dokodemo_port)).await.expect("connect dokodemo");
    client.write_all(PAYLOAD).await.expect("write");
    let mut got = vec![0u8; PAYLOAD.len()];
    client.read_exact(&mut got).await.expect("read echo");
    assert_eq!(&got, PAYLOAD, "dokodemo → freedom → echo roundtrip");

    for h in handles {
        h.abort();
    }
}
// ============================================================
// Test 4 (qyo6): DNS full core e2e
// ============================================================
//
// Topology:
//   (a) Mock UDP DNS server bound on a free port → answers A queries with a
//       fixed 10.0.0.42 response.
//   (b) Production UdpNameServer performs the lookup against the mock.
//       Confirms wire format + UdpNameServer path in an end-to-end loopback.
//   (c) xray-core BuiltConfig registers the same mock server via the dns app
//       factory. Confirms the dns_factory → DnsService → Instance registration
//       path is wired and the feature is observable via Instance::get_feature.
//
// ponytail: We do NOT exercise a `dispatch → outbound → resolver → external DNS`
// loop because that would require either a real external DNS server or mocking
// the full DialBridge. The current scope covers the "core config flow +
// end-to-end wire loopback" gap.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_p2_dns_core_resolution() {
    use xray_app_dns::{
        DnsService,
        cache_controller::CacheController,
        config::IpOption,
        dial::SystemHostResolver,
        nameserver::{Server as _, udp::UdpNameServer},
    };
    use xray_common::net::{address::Address, destination::Destination, port::Port};
    use xray_core::Feature as _;

    // (1) Mock UDP DNS server: 10.0.0.42 A record for any query.
    let expected_ip = std::net::Ipv4Addr::new(10, 0, 0, 42);
    // 端口探测 TOCTOU 加固：占用（10048/98）时换端口重试。
    let (dns_port, dns_sock) = loop {
        let dns_port = xray_common::testing::pick_free_ports(1).await[0];
        match UdpSocket::bind(("127.0.0.1", dns_port)).await {
            Ok(sock) => break (dns_port, sock),
            Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
            Err(e) => panic!("dns sock bind: {e}"),
        }
    };
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, peer) = match dns_sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let mut resp = buf[..n].to_vec();
            // QR=1 (response), AA=1 (authoritative)
            resp[2] |= 0x80;
            resp[2] |= 0x04;
            // ANCOUNT=1
            resp[6] = 0;
            resp[7] = 1;
            // answer: pointer to name(0xc00c) + TYPE=A + CLASS=IN + TTL=60 + RDLENGTH=4 + RDATA
            resp.extend_from_slice(&[0xc0, 0x0c]);
            resp.extend_from_slice(&[0x00, 0x01]); // A
            resp.extend_from_slice(&[0x00, 0x01]); // IN
            resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c]); // TTL 60
            resp.extend_from_slice(&[0x00, 0x04]); // RDLENGTH
            resp.extend_from_slice(&expected_ip.octets());
            let _ = dns_sock.send_to(&resp, peer).await;
        }
    });

    // (2) Production UdpNameServer lookup against the mock.
    // 强制本地：同 binary 并行用例起完整实例时会装/拆进程级共享 DNS dialer
    // （xray-core functions.rs / instance.rs 的 set_shared_dialer，不持任何测试锁），
    // 不强制则本次查询会被路由进兄弟实例的 dispatcher ⇒ 偶发 recv timeout。
    // 本段只验证 UdpNameServer 直查 mock。
    let ns = Arc::new(
        UdpNameServer::new(
            Destination::udp(
                Address::from(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                Port::new(dns_port),
            ),
            Arc::new(CacheController::new("test", true, false, 0, 0)),
            Vec::new(),
            Duration::from_secs(2),
            Arc::new(SystemHostResolver),
        )
        .force_local(true),
    );
    let (ips, ttl) = tokio::time::timeout(
        Duration::from_secs(5),
        ns.query_ip(
            "dns-e2e.test",
            IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false },
        ),
    )
    .await
    .expect("dns lookup timeout")
    .expect("dns lookup ok");
    assert_eq!(ips.len(), 1, "expected 1 A record, got {ips:?}");
    assert_eq!(ips[0], std::net::IpAddr::V4(expected_ip));
    assert!(ttl <= 60, "TTL must be <= mock 60, got {ttl}");

    // (3) Build a full xray-core BuiltConfig that registers the DNS app + a
    // SOCKS5 inbound + freedom outbound. The DNS app config is the same shape
    // the dns_factory (xray-core/src/register.rs::dns_factory) consumes.
    let echo_addr = start_echo().await;
    // 端口探测 TOCTOU 加固：占用时换端口重试。
    let (ports, _inst, _ohm, handles) = start_full_retrying(1, |ports| {
        let socks_port = ports[0];
        let dns_app_json = serde_json::json!({
            "servers": [{
                "address": "127.0.0.1",
                "port": dns_port
            }],
            "queryStrategy": "UseIP"
        })
        .to_string();

        let mut core_cfg = BuiltConfig::default();
        core_cfg.apps.push(BuiltEntry { kind: "dns".into(), data: dns_app_json.into_bytes() });
        core_cfg.inbounds.push(socks_inbound(socks_port, "socks-in"));
        core_cfg.outbounds.push(freedom_outbound("direct"));

        core_cfg
    })
    .await;
    let socks_port = ports[0];
    tokio::time::sleep(READY_DELAY).await;

    // Confirm the DNS feature was actually registered via the factory path.
    let dns_in_instance =
        _inst.get_feature::<DnsService>().expect("dns feature registered through core factory");
    assert_eq!(dns_in_instance.feature_name(), "dns");

    // Confirm the rest of the stack still serves traffic with dns app installed.
    let echo_ip = match echo_addr.ip() {
        std::net::IpAddr::V4(v) => v.octets(),
        _ => unreachable!(),
    };
    socks5_echo(socks_port, echo_ip, echo_addr.port(), PAYLOAD)
        .await
        .expect("socks → freedom roundtrip with dns app installed");

    for h in handles {
        h.abort();
    }
}

/// WireGuard 真实握手探测（bd dxim）。
///
/// 历史：初版手写单发 init 段（client encapsulate → 一次 UDP send → 裸等
/// response）在 CI Linux（run 36206616471 —— **该 id 于 2026-11-09 核验已 404，
/// 疑被删除；结论以本节分诊与后续复现为准，bd 4kby0**）20s 无 response，本地 Windows 绿。
/// 分诊结论（2026-10-09 复核）：
/// - 服务端路径在 CI Linux 无罪——`inbound::tests::tunnel_tcp_end_to_end_echoes` （同
///   `WireguardInboundHandler` + driver worker_loop + loopback UDP 真 noise 握手）在 CI Linux
///   debug/release 双绿；
/// - 单发形态在 Linux 也无罪——独立 boringtun 容器复现（零 workspace 依赖） 单发 init → response
///   往返 0.3ms PASS；
/// - 唯一 CI 独有形态 = 测试进程满载并发下的一次性首包交换：单发客户端无 重传，首交换一旦被时序
///   skew 吞掉即 20s 挂死（真 WG 客户端不会这样）。
///
/// 修复：客户端补 `update_timers` 100ms 泵（boringtun REKEY_TIMEOUT=5s 重传
/// 语义，等价 `WgDriver::main_loop` 的定时器驱动），自愈首包时序问题；服务端
/// start_full 生产装配路径保持不变。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_p2_wireguard_handshake_probe() {
    let _echo = start_echo().await;
    let (sec_a, pub_a) = wg_keypair(0x11);
    let (sec_b, pub_b) = wg_keypair(0x22);
    // 端口探测 TOCTOU 加固：占用时换端口重试。
    let (ports, _inst, _ohm, handles) = start_full_retrying(1, |ports| {
        let wg_port = ports[0];
        let mut built = BuiltConfig::default();
        built.inbounds.push(BuiltInbound {
            entry: BuiltEntry {
                kind: "wireguard".into(),
                data: serde_json::json!({
                    "secretKey": sec_b,
                    "address": ["10.0.0.1/32"],
                    "peers": [{
                        "publicKey": pub_a,
                        "endpoint": format!("127.0.0.1:{wg_port}"),
                        "allowedIps": ["10.0.0.2/32"]
                    }],
                    "port": wg_port
                })
                .to_string()
                .into_bytes(),
            },
            tag: "wg-in".into(),
            ports: vec![wg_port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        });
        built.outbounds.push(freedom_outbound("direct"));
        built
    })
    .await;
    let wg_port = ports[0];
    tokio::time::sleep(READY_DELAY).await;

    // (b) WireGuard inbound 真实握手：boringtun `Tunnel` 构造客户端视角（sec_a, pub_b），
    // 用 dummy IP 包触发 encapsulate 产生 handshake init → UDP sendto 到 wg_port →
    // 服务端 driver worker_loop decapsulate 后产生 handshake response 回写到我们的
    // UDP source → 我们 decapsulate response → time_since_last_handshake().is_some()。
    use xray_proxy_wireguard::tunnel::{Output as TunnelOutput, Tunnel};
    let mut client_tunnel = Tunnel::new(&sec_a, &pub_b, None, None, 0).expect("client tunnel");
    // 用最小 IPv4 UDP 包（src=10.0.0.2, dst=10.0.0.1, proto=17）触发 encapsulate。
    let ip_pkt: Vec<u8> = {
        let payload = b"wg-hello";
        let total_len = 20 + payload.len();
        let mut pkt = Vec::with_capacity(total_len);
        pkt.push(0x45); // version=4, IHL=5
        pkt.push(0x00); // DSCP/ECN
        pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01]); // identification
        pkt.extend_from_slice(&[0x00, 0x00]); // flags + frag offset
        pkt.push(64); // TTL
        pkt.push(17); // protocol = UDP
        pkt.extend_from_slice(&[0x00, 0x00]); // checksum
        pkt.extend_from_slice(&[10, 0, 0, 2]); // src = 10.0.0.2 (matches outbound)
        pkt.extend_from_slice(&[10, 0, 0, 1]); // dst = 10.0.0.1 (matches inbound)
        pkt.extend_from_slice(payload);
        pkt
    };
    let init_outputs = client_tunnel.encapsulate(&ip_pkt).expect("client encapsulate");
    // 提取 handshake init bytes
    let mut init_bytes: Option<Vec<u8>> = None;
    for o in &init_outputs {
        if let TunnelOutput::Network(wg) = o {
            init_bytes = Some(wg.clone());
            break;
        }
    }
    let init_bytes = init_bytes.expect("expected handshake init from encapsulate");

    // 用绑定到任意端口的 UDP socket 发 init 给服务端
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("udp bind");
    let our_addr = udp.local_addr().expect("udp local_addr");
    udp.send_to(&init_bytes, ("127.0.0.1", wg_port)).await.expect("send init");

    // 接收服务端 handshake response（driver worker_loop decapsulate 后 send_wg 回源地址）。
    // 100ms 泵 `update_timers`：REKEY_TIMEOUT(5s) 无 response 时 boringtun 强制重发
    // handshake init（与 WgDriver::main_loop 定时器语义一致），自愈 CI 满载进程下的
    // 首包时序 skew。
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let resp_outputs = loop {
        assert!(std::time::Instant::now() < deadline, "handshake response within 20s");
        for out in client_tunnel.update_timers().expect("client timers") {
            if let TunnelOutput::Network(wg) = out {
                udp.send_to(&wg, ("127.0.0.1", wg_port)).await.expect("re-send init");
            }
        }
        let mut response = vec![0u8; 256];
        match tokio::time::timeout(Duration::from_millis(100), udp.recv_from(&mut response)).await {
            Ok(Ok((n, _))) => {
                response.truncate(n);
                break client_tunnel.decapsulate(&response).expect("client decapsulate response");
            },
            Ok(Err(e)) => panic!("recv_from ok: {e}"),
            Err(_) => continue, // 本窗口无 response → 下一轮 timer 泵
        }
    };

    // response 应包含服务端 Output::Network（keepalive 等）或 Output::Ip——任一即可证
    assert!(
        !resp_outputs.is_empty(),
        "expected server to produce outputs after handshake response, got 0"
    );
    assert!(
        client_tunnel.time_since_last_handshake().is_some(),
        "client handshake not completed after decapsulating server response"
    );

    for h in handles {
        h.abort();
    }

    // (c) Public key sanity (proves wg_keypair helper non-empty)
    assert_eq!(pub_a.len(), 64);
    assert_eq!(pub_b.len(), 64);
    // (d) Sanity：our_addr 不应为 0 端口（确认 UDP 真的绑到本地端口）。
    assert_ne!(our_addr.port(), 0, "udp should be bound to a real port");
}

// ============================================================
// Test 2 (rmbr): TLS + uTLS pinned e2e
// ============================================================
//
// Topology:
//   client (uTLS Chrome fingerprint + pinnedPeerCertSha256) →
//     VLESS inbound (TLS transport) → freedom → echo.
//
// Verifies:
// - Self-signed leaf generated by `xray_tls::certificate::generate_self_signed_cert`.
// - pinnedPeerCertSha256 hex matches the leaf SHA-256 (computed via `pin::generate_cert_hash`).
// - Client connects via uTLS through VLESS, completes handshake, fetches echo.
// - SNI "localhost" set so the leaf is selected via SNI match.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_p2_tls_utls_pinned() {
    use xray_tls::certificate::generate_self_signed_cert;

    let echo_addr = start_echo().await;

    // (1) Self-signed leaf for "localhost".
    let (cert_pem, key_pem) = generate_self_signed_cert(&["localhost"]).expect("gen leaf");

    // (2) Compute SHA-256 of the leaf DER (pin). Re-derive from PEM bytes — the
    // pinned verification uses the certificate's DER, but here we use the cert
    // PEM bytes for the hex string. The unit-tested `verify_chain` semantics are:
    // pin hit on leaf → handshake succeeds without webpki validation.
    // pin 比对对象是证书 DER（PinnedServerCertVerifier 对 peer DER 做 SHA-256），
    // 因此必须从 PEM 中解出 DER 再计算（PEM 文本 hash ≠ DER hash）。
    let cert_bytes_der = {
        use base64::Engine as _;
        let b64: String =
            cert_pem.lines().filter(|l| !l.starts_with("-----")).collect::<Vec<_>>().join("");
        base64::engine::general_purpose::STANDARD.decode(b64).expect("pem base64 decode")
    };
    let pinned_hex = generate_cert_hash_hex(&cert_bytes_der);

    // Server TLS: leaf cert + key.
    let server_tls: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificate":[{cert_pem:?}],"key":[{key_pem:?}]}}]}}}}"#
    ))
    .expect("server tls json");

    // Client TLS: pinnedPeerCertSha256 + allowInsecure (sacrificed for the
    // self-signed case — Go would require allowInsecure too unless a custom CA
    // pool is provided). uTLS fingerprint = "chrome" (preset, falls back to rustls
    // when btls is not present for the test rig).
    let client_tls: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"network":"tcp","security":"tls","tlsSettings":{{"allowInsecure":true,"serverName":"localhost","fingerprint":"chrome","pinnedPeerCertSha256":"{pinned_hex}"}}}}"#
    ))
    .expect("client tls json");

    // 端口探测 TOCTOU 加固：占用时换端口重试（server 与 client 各自独立重试）。
    let (sports, _si, _so, _sh) = start_full_retrying(1, |ports| {
        let vless_port = ports[0];
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(vless_inbound(
            vless_port,
            "vless-pinned-in",
            "b831381d-6324-4d53-ad4f-8cda48b30811",
        ));
        server_cfg.outbounds.push(freedom_outbound("direct"));
        server_cfg.inbounds[0].stream_settings_json = Some(server_tls.clone());
        server_cfg
    })
    .await;
    let vless_port = sports[0];
    tokio::time::sleep(READY_DELAY).await;

    let (cports, _ci, _co, _ch) = start_full_retrying(1, |ports| {
        let socks_port = ports[0];
        let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(socks_inbound(socks_port, "socks-in"));
        client_cfg.outbounds.push(vless_outbound(vless_port, Some(client_tls.clone())));
        client_cfg
    })
    .await;
    let socks_port = cports[0];
    tokio::time::sleep(READY_DELAY).await;

    // SOCKS5 → VLESS(TLS pinned + uTLS) → freedom → echo
    let echo_ip = match echo_addr.ip() {
        std::net::IpAddr::V4(v) => v.octets(),
        _ => unreachable!(),
    };
    socks5_echo(socks_port, echo_ip, echo_addr.port(), PAYLOAD)
        .await
        .expect("socks → vless-tls-pinned → echo roundtrip");
}
