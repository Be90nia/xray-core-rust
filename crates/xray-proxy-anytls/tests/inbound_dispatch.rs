//! AnyTLS inbound → dispatcher/router e2e（bd Xray-core-rust-dax）。
//!
//! 拓扑：
//! ```text
//! AnytlsClient → TLS → AnytlsInboundHandler（with_dispatch = DialBridge(freedom)）
//!                                       ↓ handler.dispatch(dest, link)
//!                                       DialBridge → freedom → echo server
//! ```
//!
//! 关键改动：AnytlsMockServer 的 handle_session 从直连 `TcpStream::connect` 改为
//! 走 `dispatch.dispatch(&dest, link)`，inbound 流量经 router 分发。

#![cfg(test)]
#![cfg_attr(test, allow(clippy::disallowed_macros))] // 测试脚手架：直印进度；spawn 走 xray_common::testing（L3 闸不豁免）
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use rustls::{ClientConfig as RustlsClientConfig, ServerConfig as RustlsServerConfig};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use xray_app_dispatcher::{
    DispatchHandler, OutboundHandlerManager,
    default::{DialBridge, PinFuture, SimpleOhm},
};
use xray_common::net::destination::Destination;
use xray_features::inbound::InboundListener;
use xray_proxy_anytls::{
    DispatchUntilLinkClosed,
    client::{AnytlsClient, ClientConfig},
    inbound::AnytlsInboundHandler,
    socks::SocksAddr,
};
use xray_tls::inbound_acceptor::InboundTlsAcceptor;
use xray_transport::link::Link;
async fn start_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    xray_common::testing::spawn("anytls-echo-accept-loop", async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            xray_common::testing::spawn("anytls-echo-conn", async move {
                let mut buf = vec![0u8; 4096];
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
    addr
}

/// rcgen 自签证书 → rustls server config + cert_der。
fn make_server_config() -> (RustlsServerConfig, Vec<u8>) {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, "localhost");
    let key_pair = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_der = cert.der().clone();
    let rustls_cert = rustls::pki_types::CertificateDer::from(cert_der.to_vec());
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
    let server_config = RustlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![rustls_cert], key_der.into())
        .unwrap();
    (server_config, cert_der.to_vec())
}

fn make_client_config(server_cert_der: &[u8]) -> Arc<RustlsClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(server_cert_der.to_vec().into()).unwrap();
    Arc::new(RustlsClientConfig::builder().with_root_certificates(root_store).with_no_client_auth())
}

/// 模拟生产 `InboundDispatchHandler`：内部 spawn 后立即返回 future（fire-and-forget）。
///
/// GH #602 的缺陷只在 fire-and-forget 下显现——直接等 DialBridge 的 future 会
/// 顺带等完整 bridge，掩盖 `SignalWriter::shutdown_flush` 提前触发的问题。
#[derive(Debug)]
struct SpawnedDispatcher(Arc<dyn DispatchHandler>);

impl DispatchHandler for SpawnedDispatcher {
    fn tag(&self) -> &str {
        self.0.tag()
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        let inner = Arc::clone(&self.0);
        let dest = dest.clone();
        xray_common::testing::spawn("anytls-e2e-fire-and-forget", async move {
            inner.dispatch(&dest, link).await;
        });
        Box::pin(std::future::ready(()))
    }
}

/// 构造生产等价链路：AnyTLS inbound → DispatchUntilLinkClosed → fire-and-forget →
/// DialBridge(freedom)。返回 handler 句柄与自签证书。
async fn start_inbound_with_adapter() -> (AnytlsInboundHandler, Vec<u8>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (server_config, cert_der) = make_server_config();
    let tls_acceptor = Arc::new(InboundTlsAcceptor::Rustls(Arc::new(server_config).into()));
    let freedom: Arc<dyn DispatchHandler> =
        Arc::new(DialBridge::new("freedom", xray_proxy_freedom::make_freedom_dial_fn()));
    let dispatch: Arc<dyn DispatchHandler> =
        Arc::new(DispatchUntilLinkClosed::new(Arc::new(SpawnedDispatcher(freedom))));
    let handler =
        AnytlsInboundHandler::new("anytls-halfclose", "127.0.0.1:0".parse().unwrap(), tls_acceptor)
            .with_dispatch(dispatch)
            .with_password(Some("test-password".to_string()));
    handler.start().await.expect("anytls inbound start");
    (handler, cert_der)
}

fn make_test_client(inbound_port: u16, cert_der: Vec<u8>) -> AnytlsClient {
    AnytlsClient::new(
        ClientConfig::new(
            format!("127.0.0.1:{inbound_port}"),
            "localhost",
            "test-password",
            make_client_config(&cert_der),
        ),
        Arc::new(xray_frame::PluginContext::for_plugin("anytls")),
    )
}

/// GH #602：远端发完响应后半关闭写向，客户端仍可在 uplink_only 宽限窗内上传；
/// 只有双侧都结束才发 session FIN。
#[tokio::test]
async fn remote_half_close_preserves_late_uplink_until_both_sides_finish() {
    const LATE: &[u8] = b"late-upload";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let received: Arc<std::sync::Mutex<Vec<u8>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let received_srv = Arc::clone(&received);
    xray_common::testing::spawn("anytls-halfclose-target", async move {
        let Ok((sock, _)) = listener.accept().await else { return };
        let (mut rd, mut wr) = sock.into_split();
        wr.write_all(b"response").await.expect("target write response");
        wr.shutdown().await.expect("target half-close write");
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    got.extend_from_slice(&buf[..n]);
                    if got.len() >= LATE.len() {
                        break;
                    }
                },
            }
        }
        *received_srv.lock().unwrap() = got;
    });

    let (handler, cert_der) = start_inbound_with_adapter().await;
    let client = make_test_client(handler.port(), cert_der);
    let target = SocksAddr::ipv4(Ipv4Addr::LOCALHOST, target_addr.port());
    let mut conn = tokio::time::timeout(Duration::from_secs(10), client.dial(&target))
        .await
        .expect("dial timeout")
        .expect("dial");

    let mut resp = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut resp))
        .await
        .expect("response timeout")
        .expect("read response");
    assert_eq!(&resp, b"response");

    // 远端已半关闭写向（bridge 下行写腿已 shutdown_flush 对 link.writer）：
    // 此时上行方向仍有效，session 不得提前发 FIN / 关连接。
    let mut probe = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), conn.read(&mut probe)).await.is_err(),
        "session FIN emitted before uplink direction finished"
    );

    conn.write_all(LATE).await.expect("late uplink write");
    conn.flush().await.expect("late uplink flush");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if received.lock().unwrap().as_slice() == LATE {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("late uplink bytes must reach target during half-close grace window");

    // 客户端也结束上行 → 双侧完成 → 服务端发 FIN，客户端读到 EOF。
    conn.shutdown().await.expect("client half close");
    let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut probe))
        .await
        .expect("client must observe EOF after both sides finish")
        .unwrap_or(0);
    assert_eq!(n, 0, "after both directions finish session must close with EOF");

    drop(conn);
    let _ = client.close().await;
    handler.close().await.expect("inbound close");
}

/// GH #602 对称分支：客户端先半关闭上行，远端稍后仍能发完整响应（下行不被提前截断）。
#[tokio::test]
async fn client_half_close_preserves_downlink_until_target_finishes() {
    const RESP: &[u8] = b"late-resp";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let request = Arc::new(std::sync::Mutex::new(Vec::new()));
    let request_srv = Arc::clone(&request);
    xray_common::testing::spawn("anytls-reverse-halfclose-target", async move {
        let Ok((sock, _)) = listener.accept().await else { return };
        let (mut rd, mut wr) = sock.into_split();
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        *request_srv.lock().unwrap() = got;
        tokio::time::sleep(Duration::from_millis(80)).await;
        wr.write_all(RESP).await.expect("target write response after client FIN");
        wr.shutdown().await.expect("target close after response");
    });

    let (handler, cert_der) = start_inbound_with_adapter().await;
    let client = make_test_client(handler.port(), cert_der);
    let target = SocksAddr::ipv4(Ipv4Addr::LOCALHOST, target_addr.port());
    let mut conn = tokio::time::timeout(Duration::from_secs(10), client.dial(&target))
        .await
        .expect("dial timeout")
        .expect("dial");

    conn.write_all(b"request").await.expect("write request");
    conn.flush().await.expect("flush request");
    conn.shutdown().await.expect("client half close");

    let mut resp = vec![0u8; RESP.len()];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut resp))
        .await
        .expect("downlink response timeout")
        .expect("read downlink response after client half close");
    assert_eq!(resp.as_slice(), RESP);
    assert_eq!(request.lock().unwrap().as_slice(), b"request");

    let mut probe = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut probe))
        .await
        .expect("client must observe EOF after remote closes")
        .unwrap_or(0);
    assert_eq!(n, 0, "session must finish after both directions");

    drop(conn);
    let _ = client.close().await;
    handler.close().await.expect("inbound close");
}

/// GH #602 超时面：远端半关闭后客户端静默（无新上传），bridge 的 `uplink_only`
/// 宽限窗（默认 1s）到期仍须正常收尾（session FIN 在数秒内到达，不是挂死）。
#[tokio::test]
async fn remote_half_close_still_finishes_after_uplink_only_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    xray_common::testing::spawn("anytls-halfclose-idle-target", async move {
        let Ok((sock, _)) = listener.accept().await else { return };
        let (mut rd, mut wr) = sock.into_split();
        wr.write_all(b"response").await.expect("target write response");
        wr.shutdown().await.expect("target half-close write");
        let mut buf = [0u8; 64];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {},
            }
        }
    });

    let (handler, cert_der) = start_inbound_with_adapter().await;
    let client = make_test_client(handler.port(), cert_der);
    let target = SocksAddr::ipv4(Ipv4Addr::LOCALHOST, target_addr.port());
    let mut conn = tokio::time::timeout(Duration::from_secs(10), client.dial(&target))
        .await
        .expect("dial timeout")
        .expect("dial");
    let mut resp = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut resp))
        .await
        .expect("response timeout")
        .expect("read response");
    assert_eq!(&resp, b"response");

    // 客户端不上传：uplink_only（1s）到期 → 桥收尾 → 双侧 drop → session FIN。
    let mut probe = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut probe))
        .await
        .expect("session must finish promptly after uplink_only timeout")
        .unwrap_or(0);
    assert_eq!(n, 0);

    drop(conn);
    let _ = client.close().await;
    handler.close().await.expect("inbound close");
}

#[tokio::test]
async fn inbound_dispatches_via_router() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. echo server（远端目标）
    let echo_addr = start_echo_server().await;

    // 2. TLS acceptor（自签证书）
    let (server_config, cert_der) = make_server_config();
    let tls_acceptor = Arc::new(InboundTlsAcceptor::Rustls(Arc::new(server_config).into()));

    // 3. dispatcher + DialBridge(freedom) —— 模拟生产 router
    let ohm = Arc::new(SimpleOhm::new());
    ohm.set_default(Arc::new(DialBridge::new(
        "freedom",
        xray_proxy_freedom::make_freedom_dial_fn(),
    )));
    let dispatch: Arc<dyn xray_app_dispatcher::DispatchHandler> =
        ohm.get_default_handler().unwrap();

    // 4. AnyTLS inbound（with_dispatch）
    //
    // bd bz800（波1，P1 安全票）：无口令 = 零认证，故产品侧对 `settings.password`
    // 缺失/空串**拒启**（`AnytlsInboundHandler::start` → `InboundError::ListenError`）。
    // 本测试因此必须显式灌口令（与 client 侧 `"test-password"` 对齐）——这是产品
    // 校验变严的预期结果，不是测试要绕过的障碍。
    const PASSWORD: &str = "test-password";
    let handler =
        AnytlsInboundHandler::new("anytls-in", "127.0.0.1:0".parse().unwrap(), tls_acceptor)
            .with_dispatch(dispatch)
            .with_password(Some(PASSWORD.to_string()));
    handler.start().await.expect("anytls inbound start");
    let inbound_port = handler.port();
    assert!(inbound_port > 0, "inbound must bind ephemeral port");

    // 5. AnyTLS client → inbound → dispatch → freedom → echo
    let client_config = ClientConfig::new(
        format!("127.0.0.1:{inbound_port}"),
        "localhost",
        PASSWORD,
        make_client_config(&cert_der),
    );
    let client = AnytlsClient::new(
        client_config,
        std::sync::Arc::new(xray_frame::PluginContext::for_plugin("anytls")),
    );

    let target = SocksAddr::ipv4(Ipv4Addr::LOCALHOST, echo_addr.port());
    let mut conn = tokio::time::timeout(Duration::from_secs(10), client.dial(&target))
        .await
        .expect("dial timed out")
        .expect("dial failed");

    let payload = b"hello anytls via inbound dispatcher";
    conn.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    conn.read_exact(&mut got).await.expect("read_exact should succeed via dispatcher→freedom→echo");
    assert_eq!(&got, payload, "inbound must relay via dispatcher/router");

    drop(conn);
    let _ = client.close().await;
    handler.close().await.expect("inbound close");
}
