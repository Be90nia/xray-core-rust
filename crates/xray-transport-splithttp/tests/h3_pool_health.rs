//! GH #41：H3 池条目的**连接健康**——远端 QUIC 关闭必须可见（不必等下一次请求），
//! 且**流级**错误不得毒化共享连接。
//!
//! 修前：`H3Conn::is_closed()` 只看本地 atomic 标志 ⇒ 对端 CONNECTION_CLOSE /
//! idle 超时 / 传输故障后，池条目仍报告健康 ⇒ 请求反复选中死连接。
//!
//! 修后：`is_closed()` = 本地标志 ∨ `quinn_conn.close_reason()`（QUIC 连接状态）。
//!
//! 注：本文件内所有用例**共用一份自签证书**——H3 客户端配置按 server_name
//! 进程级缓存（0-RTT 前置，见 `xray_transport_quic::zero_rtt::shared_client_config`），
//! 同名不同证书会复用旧 verifier ⇒ 握手报 BadSignature。

// 测试编译单元统一豁免（数据面分配纪律见 crate clippy.toml）
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)] // bd g3cr：测试断言便利豁免；生产禁令不受影响

use std::{sync::Arc, time::Duration};

use bytes::{Buf, Bytes};
use http::{Response, StatusCode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::UdpSocket;
use xray_transport_splithttp::{
    Config, XmuxConfig,
    h3_client::{H3Conn, LazyH3Conn},
    mux::{XmuxConn, XmuxManager},
};

fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// 本文件共用的一份自签证书（见文件头注：server_name 维度进程级缓存）。
fn shared_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    static PAIR: std::sync::LazyLock<(CertificateDer<'static>, PrivateKeyDer<'static>)> =
        std::sync::LazyLock::new(|| {
            let params =
                rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("rcgen params");
            let key_pair = rcgen::KeyPair::generate().expect("rcgen keypair");
            let cert = params.self_signed(&key_pair).expect("rcgen self_signed");
            (
                CertificateDer::from(cert.der().to_vec()),
                PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
            )
        });
    let (der, key) = &*PAIR;
    (der.clone(), key.clone_key())
}

fn make_client_tls(cert_der: CertificateDer<'static>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add cert to roots");
    rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
}

fn make_server_crypto(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> quinn::ServerConfig {
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server cert");
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).expect("QuicServerConfig");
    quinn::ServerConfig::with_crypto(Arc::new(quic))
}

/// 起一个 h3 端点（返回 endpoint + 端口）。
async fn start_endpoint(crypto: quinn::ServerConfig) -> (quinn::Endpoint, u16) {
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let endpoint = quinn::Endpoint::server(crypto, addr).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    (endpoint, port)
}

/// 建连（客户端侧）。
async fn connect(port: u16) -> Arc<H3Conn> {
    let (cert_der, _) = shared_cert();
    let config = Arc::new(Config {
        host: format!("127.0.0.1:{port}"),
        path: "/".into(),
        ..Default::default()
    });
    let client_tls = make_client_tls(cert_der);
    H3Conn::connect_with_quic_params(
        config,
        format!("127.0.0.1:{port}").parse().unwrap(),
        "127.0.0.1",
        client_tls,
        None,
        &xray_transport::sockopt::SocketOptions::default(),
    )
    .await
    .expect("H3 connect")
}

/// 等 `is_closed()` 变 true（有限时间内）。
async fn wait_closed(conn: &Arc<H3Conn>) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if conn.is_closed() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("远端关闭后 is_closed 必须在有限时间内变 true");
}

/// 用例 1：服务端主动关连接 ⇒ 池条目必须**自发**变 closed（不需要新请求）。
#[tokio::test]
async fn remote_close_marks_pool_entry_closed_without_new_request() {
    ensure_crypto_provider();
    let (cert_der, key_der) = shared_cert();
    let crypto = make_server_crypto(cert_der, key_der);
    let (endpoint, port) = start_endpoint(crypto).await;

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                // 远端 CONNECTION_CLOSE（模拟对端关闭 / idle 超时后的收口）
                conn.close(quinn::VarInt::from_u32(0), b"server closing");
            });
        }
    });

    let h3 = connect(port).await;
    assert!(!h3.is_closed(), "刚建连不得判死");

    wait_closed(&h3).await;
    // 池判据（XmuxConn::is_closed）必须同步——池据此剪枝。
    assert!(XmuxConn::is_closed(&h3), "池可见判据必须与 QUIC 连接状态同步（GH #41）");
}

/// 用例 2：manager 层——远端关闭后，下一次取用必须**新建**客户端而不是复用死条目
/// （生产池单元 = `LazyH3Conn`）。
#[tokio::test]
async fn manager_prunes_dead_h3_entry_and_creates_new_client() {
    ensure_crypto_provider();
    let (cert_der, key_der) = shared_cert();
    let crypto = make_server_crypto(cert_der, key_der);
    let (endpoint, port) = start_endpoint(crypto).await;

    // 服务端：首条连接立刻关闭；后续连接保持存活（证明新条目可用）。
    let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let first = Arc::clone(&first);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    conn.close(quinn::VarInt::from_u32(0), b"server closing");
                }
                // 保持连接存活（不主动关闭）
                std::future::pending::<()>().await;
            });
        }
    });

    let client_tls = make_client_tls(shared_cert().0);
    let config = Arc::new(Config {
        host: format!("127.0.0.1:{port}"),
        path: "/".into(),
        ..Default::default()
    });
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let sockopt = xray_transport::sockopt::SocketOptions::default();
    let manager = Arc::new(XmuxManager::new(XmuxConfig::default(), {
        let config = Arc::clone(&config);
        let client_tls = client_tls.clone();
        let sockopt = sockopt.clone();
        move || {
            LazyH3Conn::new(
                Arc::clone(&config),
                addr,
                "127.0.0.1".to_string(),
                client_tls.clone(),
                None,
                sockopt.clone(),
            )
        }
    }));

    let first_client = manager.get_xmux_client();
    let h3 = first_client.conn.get().await.expect("首次取用须建连成功");
    wait_closed(&h3).await;

    let second_client = manager.get_xmux_client();
    assert!(
        !std::ptr::eq(&first_client.conn, &second_client.conn),
        "死条目必须被剪枝：下一次取用应新建池单元，而不是复用已关闭的连接"
    );
    assert_eq!(manager.pool_size(), 1, "池内不得残留死条目");
    // 新条目可用（能建出一条活连接）。
    let fresh = second_client.conn.get().await.expect("新池单元须能建连");
    assert!(!fresh.is_closed(), "新池单元必须是活连接");
}

/// 用例 3：**流级**错误（非 200）不得毒化共享连接（GH #41 的另一半）。
#[tokio::test]
async fn stream_local_http_error_does_not_poison_shared_connection() {
    ensure_crypto_provider();
    let (cert_der, key_der) = shared_cert();
    let crypto = make_server_crypto(cert_der, key_der);
    let (endpoint, port) = start_endpoint(crypto).await;

    // 服务端：POST 一律回 404（应用级错误），连接保持健康。
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let quinn_conn = h3_quinn::Connection::new(conn);
                let Ok(mut h3_conn): Result<
                    h3::server::Connection<h3_quinn::Connection, Bytes>,
                    _,
                > = h3::server::Connection::new(quinn_conn).await
                else {
                    return;
                };
                while let Ok(Some(req_resolver)) = h3_conn.accept().await {
                    let Ok((_req, mut stream)) = req_resolver.resolve_request().await else {
                        continue;
                    };
                    tokio::spawn(async move {
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            let len = chunk.remaining();
                            chunk.copy_to_bytes(len);
                        }
                        let resp =
                            Response::builder().status(StatusCode::NOT_FOUND).body(()).unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    let h3 = connect(port).await;
    let base_uri = format!("https://127.0.0.1:{port}/");
    let err = h3
        .post_packet(&base_uri, "sess-404", "0", Bytes::from_static(b"payload"), None)
        .await
        .expect_err("非 200 必须报错");
    assert!(
        matches!(err, xray_transport_splithttp::SplitHttpError::BadStatus(404)),
        "必须是非 200 的应用级错误：{err:?}"
    );
    assert!(!h3.is_closed(), "应用级（非 200）错误不得把共享 QUIC 连接判死（GH #41）");
    // 连接仍可用：GET 仍能建流（不因前一次 404 被剪枝）。
    let (_body, _remote, _local) =
        h3.open_stream(&base_uri, "sess-404", None, None).await.expect("连接仍须可用");
}
