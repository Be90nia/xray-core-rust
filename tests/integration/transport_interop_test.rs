//! Transport-layer interop tests: WS / gRPC / KCP / TLS / REALITY.
//!
//! 5 e2e tests, each verifying one transport layer end-to-end through `start_full`.
//! Pattern: SOCKS5 inbound (client side) + protocol outbound (over chosen transport)
//! + protocol inbound (server side) + freedom outbound → echo.

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use xray_conf::{BuiltConfig, BuiltEntry, BuiltInbound, BuiltOutbound};
use xray_core::functions::start_full;

// --- Constants ----------------------------------------------------------------

/// Pre-test delay for listener ready (matches `functions.rs::integration_*` baseline).
const READY_DELAY: std::time::Duration = std::time::Duration::from_millis(100);
/// KCP/REALITY may need a longer warmup (UDP bind + first-conv handshake).
const TRANSPORT_WARMUP: std::time::Duration = std::time::Duration::from_millis(500);

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

/// rustls 默认 ring provider 装一次（REALITY watfaq fallback + uTLS 都要）。
/// 多测试并行场景下 Once 保证只调一次。
fn ensure_crypto_provider() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

async fn start_echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    #[allow(clippy::while_let_loop)] // 存量清零批次
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut sock, _)) => {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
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

async fn socks5_echo_round_trip(proxy_port: u16, echo_port: u16, payload: &[u8]) {
    let mut sock = TcpStream::connect(("127.0.0.1", proxy_port)).await.expect("connect socks");
    sock.write_all(&[0x05, 0x01, 0x00]).await.expect("socks greet");
    let mut greet = [0u8; 2];
    sock.read_exact(&mut greet).await.expect("socks greet resp");
    assert_eq!(greet, [0x05, 0x00], "socks5 no-auth method");
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo_port.to_be_bytes());
    sock.write_all(&req).await.expect("socks connect");
    let mut cr = [0u8; 10];
    sock.read_exact(&mut cr).await.expect("socks connect resp");
    assert_eq!(cr[0], 0x05, "socks5 version");
    assert_eq!(cr[1], 0x00, "socks5 CONNECT succeeded");
    sock.write_all(payload).await.expect("write payload");
    let mut got = vec![0u8; payload.len()];
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), sock.read_exact(&mut got))
        .await
        .unwrap_or_else(|_| panic!("echo timeout"))
        .expect("echo read");
    assert_eq!(read, payload.len(), "echo length");
    assert_eq!(&got, payload, "echo data matches");
}

fn vless_inbound(port: u16, tag: &str) -> BuiltInbound {
    BuiltInbound {
        entry: BuiltEntry {
            kind: "vless".into(),
            data: format!(r#"{{"clients":[{{"id":"{TEST_UUID}"}}],"decryption":"none"}}"#)
                .into_bytes(),
        },
        tag: tag.into(),
        ports: vec![port],
        listen: Some("127.0.0.1".into()),
        stream_settings_json: None,
        sniffing_json: None,
    }
}

fn vless_outbound(upstream_port: u16, stream_settings_json: serde_json::Value) -> BuiltOutbound {
    BuiltOutbound {
        entry: BuiltEntry {
            kind: "vless".into(),
            data: format!(
                r#"{{"vnext":[{{"address":"127.0.0.1","port":{upstream_port},"users":[{{"id":"{TEST_UUID}","encryption":"none"}}]}}]}}"#
            )
            .into_bytes(),
        },
        tag: "proxy".into(),
        send_through: None,
        stream_settings_json: Some(stream_settings_json),
        proxy_settings_json: None,
        mux_json: None,
        target_strategy: None,
    }
}

fn vmess_inbound(port: u16, tag: &str) -> BuiltInbound {
    BuiltInbound {
        entry: BuiltEntry {
            kind: "vmess".into(),
            data: format!(r#"{{"clients":[{{"id":"{TEST_UUID}"}}],"decryption":"none"}}"#)
                .into_bytes(),
        },
        tag: tag.into(),
        ports: vec![port],
        listen: Some("127.0.0.1".into()),
        stream_settings_json: None,
        sniffing_json: None,
    }
}

fn vmess_outbound(upstream_port: u16, stream_settings_json: serde_json::Value) -> BuiltOutbound {
    BuiltOutbound {
        entry: BuiltEntry {
            kind: "vmess".into(),
            data: format!(
                r#"{{"vnext":[{{"address":"127.0.0.1","port":{upstream_port},"users":[{{"id":"{TEST_UUID}","security":"auto"}}]}}]}}"#
            )
            .into_bytes(),
        },
        tag: "proxy".into(),
        send_through: None,
        stream_settings_json: Some(stream_settings_json),
        proxy_settings_json: None,
        mux_json: None,
        target_strategy: None,
    }
}

fn freedom_outbound() -> BuiltOutbound {
    BuiltOutbound {
        // vmess/vless inbound 默认规则 BlockPrivate（Go getDefaultFinalRule）封回环——
        // echo 目标必须显式放行（对齐 lib FREEDOM_ALLOW_ALL_SETTINGS 先例）。
        entry: BuiltEntry {
            kind: "freedom".into(),
            data: br#"{"finalRules":[{"action":"allow","network":"tcp,udp","ip":["127.0.0.0/8","::1/128"]}]}"#.to_vec(),
        },
        tag: "direct".into(),
        send_through: None,
        stream_settings_json: None,
        proxy_settings_json: None,
        mux_json: None,
        target_strategy: None,
    }
}

fn socks_inbound(port: u16) -> BuiltInbound {
    BuiltInbound {
        entry: BuiltEntry { kind: "socks".into(), data: vec![] },
        tag: "socks-in".into(),
        ports: vec![port],
        listen: Some("127.0.0.1".into()),
        stream_settings_json: None,
        sniffing_json: None,
    }
}

// --- Test 1: WebSocket transport (VLESS + WS) --------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_transport_via_vless_e2e() {
    let echo_addr = start_echo().await;

    let ws_settings: serde_json::Value = serde_json::from_str(
        r#"{"network":"ws","security":"none","wsSettings":{"path":"/vmess-ws-transport"}}"#,
    )
    .unwrap();

    // 端口探测 TOCTOU 加固：占用时换端口重试（server/client 各自独立）。
    let (sports, _si, _so, sh) = start_full_retrying(1, |ports| {
        let vless_port = ports[0];
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(vless_inbound(vless_port, "vless-ws-in"));
        server_cfg.outbounds.push(freedom_outbound());
        server_cfg.inbounds[0].stream_settings_json = Some(ws_settings.clone());
        server_cfg
    })
    .await;
    let vless_port = sports[0];
    tokio::time::sleep(READY_DELAY).await;

    let (cports, _ci, _co, ch) = start_full_retrying(1, |ports| {
        let socks_port = ports[0];
        let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(socks_inbound(socks_port));
        client_cfg.outbounds.push(vless_outbound(vless_port, ws_settings.clone()));
        client_cfg
    })
    .await;
    let socks_port = cports[0];
    tokio::time::sleep(READY_DELAY).await;

    socks5_echo_round_trip(socks_port, echo_addr.port(), b"hello ws").await;

    for h in sh.iter().chain(ch.iter()) {
        h.abort();
    }
}

// --- Test 2: gRPC transport (VLESS + gRPC) -----------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_transport_via_vless_e2e() {
    let echo_addr = start_echo().await;

    let grpc_settings: serde_json::Value = serde_json::from_str(
        r#"{"network":"grpc","security":"none","grpcSettings":{"serviceName":"GunService"}}"#,
    )
    .unwrap();

    // 端口探测 TOCTOU 加固：占用时换端口重试（server/client 各自独立）。
    let (sports, _si, _so, sh) = start_full_retrying(1, |ports| {
        let vless_port = ports[0];
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(vless_inbound(vless_port, "vless-grpc-in"));
        server_cfg.outbounds.push(freedom_outbound());
        server_cfg.inbounds[0].stream_settings_json = Some(grpc_settings.clone());
        server_cfg
    })
    .await;
    let vless_port = sports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    let (cports, _ci, _co, ch) = start_full_retrying(1, |ports| {
        let socks_port = ports[0];
        let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(socks_inbound(socks_port));
        client_cfg.outbounds.push(vless_outbound(vless_port, grpc_settings.clone()));
        client_cfg
    })
    .await;
    let socks_port = cports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    socks5_echo_round_trip(socks_port, echo_addr.port(), b"hello grpc").await;

    for h in sh.iter().chain(ch.iter()) {
        h.abort();
    }
}

// --- Test 3: mKCP transport (VLESS + KCP) ------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kcp_transport_via_vless_e2e() {
    let echo_addr = start_echo().await;

    let kcp_settings: serde_json::Value =
        serde_json::from_str(r#"{"network":"kcp","security":"none","kcpSettings":{}}"#).unwrap();

    // 端口探测 TOCTOU 加固：占用时换端口重试（server/client 各自独立）。
    let (sports, _si, _so, sh) = start_full_retrying(1, |ports| {
        let vless_port = ports[0];
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(vless_inbound(vless_port, "vless-kcp-in"));
        server_cfg.outbounds.push(freedom_outbound());
        server_cfg.inbounds[0].stream_settings_json = Some(kcp_settings.clone());
        server_cfg
    })
    .await;
    let vless_port = sports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    let (cports, _ci, _co, ch) = start_full_retrying(1, |ports| {
        let socks_port = ports[0];
        let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(socks_inbound(socks_port));
        client_cfg.outbounds.push(vless_outbound(vless_port, kcp_settings.clone()));
        client_cfg
    })
    .await;
    let socks_port = cports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    socks5_echo_round_trip(socks_port, echo_addr.port(), b"hello kcp").await;

    for h in sh.iter().chain(ch.iter()) {
        h.abort();
    }
}

// --- Test 4: TLS transport (VMess + TLS, self-signed + allowInsecure) -------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_transport_via_vmess_e2e() {
    let echo_addr = start_echo().await;

    let (cert_pem, key_pem) =
        xray_tls::certificate::generate_self_signed_cert(&["localhost"]).expect("gen cert");
    let server_tls: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificate":[{cert_pem:?}],"key":[{key_pem:?}]}}]}}}}"#
    ))
    .unwrap();
    let client_tls: serde_json::Value = serde_json::from_str(
        r#"{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true,"serverName":"localhost"}}"#,
    )
    .unwrap();

    // 端口探测 TOCTOU 加固：占用时换端口重试（server/client 各自独立）。
    let (sports, _si, _so, sh) = start_full_retrying(1, |ports| {
        let vmess_port = ports[0];
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(vmess_inbound(vmess_port, "vmess-tls-in"));
        server_cfg.outbounds.push(freedom_outbound());
        server_cfg.inbounds[0].stream_settings_json = Some(server_tls.clone());
        server_cfg
    })
    .await;
    let vmess_port = sports[0];
    tokio::time::sleep(READY_DELAY).await;

    let (cports, _ci, _co, ch) = start_full_retrying(1, |ports| {
        let socks_port = ports[0];
        let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(socks_inbound(socks_port));
        client_cfg.outbounds.push(vmess_outbound(vmess_port, client_tls.clone()));
        client_cfg
    })
    .await;
    let socks_port = cports[0];
    tokio::time::sleep(READY_DELAY).await;

    socks5_echo_round_trip(socks_port, echo_addr.port(), b"hello tls").await;

    for h in sh.iter().chain(ch.iter()) {
        h.abort();
    }
}

// --- Test 5: REALITY transport (VLESS + REALITY) ----------------------------
// reality_transport_via_vless_e2e：watfaq-rustls fallback fingerprint（`randomizednoalpn`），
// 跳过 btls transcript 已知问题（xray-reality/src/server.rs:1131 aai 遗留），
// 等价验 server_tls + HMAC cert 验证链端到端。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reality_transport_via_vless_e2e() {
    use base64::Engine;
    use x25519_dalek::{PublicKey, StaticSecret};

    let echo_addr = start_echo().await;

    // rustls ring crypto provider（REALITY watfaq fallback 路径必需）。
    ensure_crypto_provider();

    let mut server_priv = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut server_priv);
    let server_secret = StaticSecret::from(server_priv);
    let server_public = PublicKey::from(&server_secret);
    let priv_key_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_secret.to_bytes());
    let pub_key_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_public.to_bytes());

    let short_id_hex = "0123456789abcdef";

    let server_reality: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"network":"tcp","security":"reality","realitySettings":{{"privateKey":"{priv_key_b64}","shortIds":["{short_id_hex}"],"serverNames":["localhost"],"dest":"{}:{}"}}}}"#,
        "127.0.0.1",
        echo_addr.port()
    ))
    .unwrap();

    // 注：fingerprint 走 watfaq-rustls fallback（随机化指纹）；btls 路径有
    // 已知 transcript mismatch（ClientHello session_id 注入晚于 BoringSSL
    // transcript 哈希），见 xray-reality/src/server.rs:1131 注记
    // `reality_fingerprint_matrix_btls`。e2e 验收用 watfaq fallback 等价：
    // server_tls + HMAC cert 验证全链路，链端到端走通。
    let client_reality: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"network":"tcp","security":"reality","realitySettings":{{"serverName":"localhost","publicKey":"{pub_key_b64}","shortId":"{short_id_hex}","fingerprint":"randomizednoalpn"}}}}"#
    ))
    .unwrap();

    // 端口探测 TOCTOU 加固：占用时换端口重试（server/client 各自独立）。
    let (sports, _si, _so, sh) = start_full_retrying(1, |ports| {
        let vless_port = ports[0];
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(vless_inbound(vless_port, "vless-reality-in"));
        server_cfg.outbounds.push(freedom_outbound());
        server_cfg.inbounds[0].stream_settings_json = Some(server_reality.clone());
        server_cfg
    })
    .await;
    let vless_port = sports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    let (cports, _ci, _co, ch) = start_full_retrying(1, |ports| {
        let socks_port = ports[0];
        let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(socks_inbound(socks_port));
        client_cfg.outbounds.push(vless_outbound(vless_port, client_reality.clone()));
        client_cfg
    })
    .await;
    let socks_port = cports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    socks5_echo_round_trip(socks_port, echo_addr.port(), b"hello reality").await;

    for h in sh.iter().chain(ch.iter()) {
        h.abort();
    }
}

// --- Tests 6-8: REALITY + XHTTP mode dispatch（bd jf0f1） --------------------
// 服务端 inbound 的 `xhttpSettings.mode` 钉死，客户端 vless outbound 走
// reality+xhttp。修前 REALITY 拨号固定 `dial_reality_stream_one`（stream-one），
// 显式 mode 被无视：服务端钉 packet-up 时，客户端的无 session GET 命中 hub 的
// 第一道 mode 闸（handler.rs，Go hub.go:152-158）直接 400 ⇒ 场景 a 必失败。
// reality 客户端指纹统一 `randomizednoalpn`（避开 btls transcript 已知问题，同
// Test 5 注记）。

/// 起一对 xhttp+reality 实例（服务端 mode 钉死 + 客户端 mode 可显式可省）跑 socks5 echo。
///
/// `client_mode = None` ⇒ 客户端不写 mode（走 auto 推断）。
async fn reality_xhttp_echo(server_mode: &str, client_mode: Option<&str>, payload: &[u8]) {
    use base64::Engine;
    use x25519_dalek::{PublicKey, StaticSecret};

    let echo_addr = start_echo().await;
    ensure_crypto_provider();

    let mut server_priv = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut server_priv);
    let server_secret = StaticSecret::from(server_priv);
    let server_public = PublicKey::from(&server_secret);
    let priv_key_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_secret.to_bytes());
    let pub_key_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_public.to_bytes());
    let short_id_hex = "0123456789abcdef";

    let server_reality: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"network":"xhttp","security":"reality","realitySettings":{{"privateKey":"{priv_key_b64}","shortIds":["{short_id_hex}"],"serverNames":["localhost"],"dest":"127.0.0.1:{}"}},"xhttpSettings":{{"path":"/xh","mode":"{server_mode}"}}}}"#,
        echo_addr.port()
    ))
    .unwrap();

    let client_mode_field = match client_mode {
        Some(m) => format!(r#","mode":"{m}""#),
        None => String::new(),
    };
    let client_reality: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"network":"xhttp","security":"reality","realitySettings":{{"serverName":"localhost","publicKey":"{pub_key_b64}","shortId":"{short_id_hex}","fingerprint":"randomizednoalpn"}},"xhttpSettings":{{"path":"/xh"{client_mode_field}}}}}"#
    ))
    .unwrap();

    let (sports, _si, _so, sh) = start_full_retrying(1, |ports| {
        let vless_port = ports[0];
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(vless_inbound(vless_port, "vless-xhttp-reality-in"));
        server_cfg.outbounds.push(freedom_outbound());
        server_cfg.inbounds[0].stream_settings_json = Some(server_reality.clone());
        server_cfg
    })
    .await;
    let vless_port = sports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    let (cports, _ci, _co, ch) = start_full_retrying(1, |ports| {
        let socks_port = ports[0];
        let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(socks_inbound(socks_port));
        client_cfg.outbounds.push(vless_outbound(vless_port, client_reality.clone()));
        client_cfg
    })
    .await;
    let socks_port = cports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    socks5_echo_round_trip(socks_port, echo_addr.port(), payload).await;

    for h in sh.iter().chain(ch.iter()) {
        h.abort();
    }
}

/// 显式 mode `packet-up`（两侧同值）——修前 REALITY 无视该 mode 恒走 stream-one，
/// 服务端 mode 闸回 400。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_reality_packet_up_mode_e2e() {
    reality_xhttp_echo("packet-up", Some("packet-up"), b"hello xhttp reality packet-up").await;
}

/// 显式 mode `stream-one`（两侧同值）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_reality_stream_one_mode_e2e() {
    reality_xhttp_echo("stream-one", Some("stream-one"), b"hello xhttp reality stream-one").await;
}

/// 客户端不写 mode（auto）——REALITY 的 auto 语义 = stream-one（Go dialer.go:333-340）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_reality_auto_mode_e2e() {
    reality_xhttp_echo("stream-one", None, b"hello xhttp reality auto").await;
}

/// REALITY + `downloadSettings` + auto：Go 的 auto 语义推到 `stream-up`，下载侧
/// 走自己的 reality 客户端（`downloadSettings.realitySettings`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_reality_download_settings_auto_mode_e2e() {
    use base64::Engine;
    use x25519_dalek::{PublicKey, StaticSecret};

    let echo_addr = start_echo().await;
    ensure_crypto_provider();

    let mut server_priv = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut server_priv);
    let server_secret = StaticSecret::from(server_priv);
    let server_public = PublicKey::from(&server_secret);
    let priv_key_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_secret.to_bytes());
    let pub_key_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_public.to_bytes());
    let short_id_hex = "0123456789abcdef";

    let server_reality: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"network":"xhttp","security":"reality","realitySettings":{{"privateKey":"{priv_key_b64}","shortIds":["{short_id_hex}"],"serverNames":["localhost"],"dest":"127.0.0.1:{}"}},"xhttpSettings":{{"path":"/xh","mode":"stream-up"}}}}"#,
        echo_addr.port()
    ))
    .unwrap();

    let (sports, _si, _so, sh) = start_full_retrying(1, |ports| {
        let vless_port = ports[0];
        let mut server_cfg = BuiltConfig::default();
        server_cfg.inbounds.push(vless_inbound(vless_port, "vless-xhttp-reality-ds-in"));
        server_cfg.outbounds.push(freedom_outbound());
        server_cfg.inbounds[0].stream_settings_json = Some(server_reality.clone());
        server_cfg
    })
    .await;
    let vless_port = sports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    let client_reality: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"network":"xhttp","security":"reality","realitySettings":{{"serverName":"localhost","publicKey":"{pub_key_b64}","shortId":"{short_id_hex}","fingerprint":"randomizednoalpn"}},"xhttpSettings":{{"path":"/xh","downloadSettings":{{"address":"127.0.0.1","port":{vless_port},"network":"xhttp","security":"reality","realitySettings":{{"serverName":"localhost","publicKey":"{pub_key_b64}","shortId":"{short_id_hex}","fingerprint":"randomizednoalpn"}},"splithttpSettings":{{"path":"/xh"}}}}}}}}"#
    ))
    .unwrap();

    let (cports, _ci, _co, ch) = start_full_retrying(1, |ports| {
        let socks_port = ports[0];
        let mut client_cfg = BuiltConfig::default();
        client_cfg.inbounds.push(socks_inbound(socks_port));
        client_cfg.outbounds.push(vless_outbound(vless_port, client_reality.clone()));
        client_cfg
    })
    .await;
    let socks_port = cports[0];
    tokio::time::sleep(TRANSPORT_WARMUP).await;

    socks5_echo_round_trip(
        socks_port,
        echo_addr.port(),
        b"hello xhttp reality downloadSettings stream-up",
    )
    .await;

    for h in sh.iter().chain(ch.iter()) {
        h.abort();
    }
}
