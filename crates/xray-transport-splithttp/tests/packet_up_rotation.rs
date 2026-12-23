//! GH #40：packet-up 的 **POST 侧客户端轮换**（Go `dialer.go:512-515`）。
//!
//! Go 语义：packet-up 泵每发一个 POST 扣一次 `LeftRequests`；扣到 ≤0 或
//! `UnreusableAt` 已过 ⇒ 调 `getHTTPClient` 换一条**POST 侧**客户端（GET 下载流
//! 留在原连接上）。Rust 修前只扣计数、从不换连接 ⇒ `hMaxRequestTimes` /
//! `hMaxReusableSecs` 对长连 packet-up 隧道**形同虚设**。
//!
//! 锚 = 服务端侧的**连接接受次数**（h2 = TCP accept；h3 = QUIC 握手）。
//! 对照组 = 同一负载但预算充足 ⇒ 必须只有一条连接（证明锚对「是否真轮换」敏感）。

// 测试编译单元统一豁免（数据面分配纪律见 crate clippy.toml）
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)] // bd g3cr：测试断言便利豁免；生产禁令不受影响
#![allow(clippy::print_stderr)] // 证据数字落 stderr（cargo test -- --nocapture 可见）

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Incoming, server::conn::http2, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_transport::{
    dialer::{StreamSettings, dial},
    sockopt::SocketOptions,
};

// ===== 公共：自签证书 =====

fn make_self_signed_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("rcgen params");
    let key_pair = rcgen::KeyPair::generate().expect("rcgen keypair");
    let cert = params.self_signed(&key_pair).expect("rcgen self_signed");
    (
        CertificateDer::from(cert.der().to_vec()),
        PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
    )
}

fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

// ===== h2 计数服务端 =====

#[derive(Debug, Default)]
struct H2Stats {
    /// TCP accept 次数（轮换锚）。
    accepts: AtomicU64,
    gets: AtomicU64,
    posts: AtomicU64,
}

/// 计数型 mock h2 splithttp 服务端：GET 返 2 字节下行；POST drain body 后 200。
async fn counting_h2_server(listener: TcpListener, acceptor: TlsAcceptor, stats: Arc<H2Stats>) {
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(c) => c,
            Err(_) => break,
        };
        stats.accepts.fetch_add(1, Ordering::SeqCst);
        let acceptor = acceptor.clone();
        let stats = stats.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else { return };
            let svc = service_fn(move |req: Request<Incoming>| {
                let stats = stats.clone();
                async move {
                    if req.method() == Method::GET {
                        stats.gets.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"dl")))
                                .unwrap(),
                        )
                    } else {
                        let (_, body) = req.into_parts();
                        tokio::spawn(async move {
                            let _ = body.collect().await;
                            stats.posts.fetch_add(1, Ordering::SeqCst);
                        });
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                }
            });
            let _ = http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });
    }
}

async fn start_h2_server() -> (u16, Arc<H2Stats>) {
    ensure_crypto_provider();
    let (cert_der, key_der) = make_self_signed_cert();
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server cert");
    server_tls.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stats = Arc::new(H2Stats::default());
    tokio::spawn(counting_h2_server(
        listener,
        TlsAcceptor::from(Arc::new(server_tls)),
        stats.clone(),
    ));
    (port, stats)
}

// ===== h3 计数服务端 =====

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

#[derive(Debug, Default)]
struct H3Stats {
    /// QUIC 连接接受次数（轮换锚）。
    accepts: AtomicU64,
    gets: AtomicU64,
    posts: AtomicU64,
}

async fn counting_h3_server(endpoint: quinn::Endpoint, stats: Arc<H3Stats>) {
    while let Some(incoming) = endpoint.accept().await {
        stats.accepts.fetch_add(1, Ordering::SeqCst);
        let stats = stats.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            let quinn_conn = h3_quinn::Connection::new(conn);
            let Ok(mut h3_conn) = h3::server::Connection::new(quinn_conn).await else { return };
            while let Ok(Some(req_resolver)) = h3_conn.accept().await {
                let stats = stats.clone();
                let Ok((req, mut stream)) = req_resolver.resolve_request().await else { continue };
                tokio::spawn(async move {
                    if req.method() == Method::GET {
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.send_data(Bytes::from_static(b"dl")).await;
                        let _ = stream.finish().await;
                        stats.gets.fetch_add(1, Ordering::SeqCst);
                    } else {
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            let len = chunk.remaining();
                            chunk.copy_to_bytes(len);
                        }
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                        stats.posts.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
    }
}

async fn start_h3_server() -> (u16, Arc<H3Stats>) {
    ensure_crypto_provider();
    let (cert_der, key_der) = make_self_signed_cert();
    let crypto = make_server_crypto(cert_der.clone(), key_der);
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let endpoint = quinn::Endpoint::server(crypto, addr).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let stats = Arc::new(H3Stats::default());
    tokio::spawn(counting_h3_server(endpoint, stats.clone()));
    (port, stats)
}

// ===== 配置 / 拨号 =====

fn h2_settings(port: u16, xmux: Option<serde_json::Value>) -> StreamSettings {
    let mut inner = serde_json::json!({
        "host": format!("127.0.0.1:{port}"),
        "path": "/",
        "mode": "packet-up",
    });
    if let Some(x) = xmux {
        inner["xmux"] = x;
    }
    StreamSettings::from_json(Some(&serde_json::json!({
        "method": "splithttp",
        "security": "tls",
        "tlsSettings": { "serverName": "127.0.0.1", "allowInsecure": true },
        "splithttpSettings": inner,
    })))
}

fn h3_settings(xmux: Option<serde_json::Value>) -> StreamSettings {
    let mut inner = serde_json::json!({ "host": "127.0.0.1", "path": "/", "mode": "packet-up" });
    if let Some(x) = xmux {
        inner["xmux"] = x;
    }
    StreamSettings::from_json(Some(&serde_json::json!({
        "method": "splithttp",
        "security": "tls",
        "tlsSettings": { "serverName": "127.0.0.1", "allowInsecure": true, "alpn": ["h3"] },
        "splithttpSettings": inner,
    })))
}

fn dest_of(port: u16) -> Destination {
    Destination::tcp("127.0.0.1".parse::<Address>().unwrap(), Port::new(port))
}

/// 走**生产接线路径**拨号一条 packet-up 连接，并发 `chunks` 个独立上行块
/// （每块间隔 150ms ⇒ 每块一个 POST，不会被 pipe 合并）。
async fn dial_and_upload(
    dest: &Destination,
    settings: &StreamSettings,
    chunks: usize,
) -> Box<dyn xray_transport::connection::Connection> {
    xray_transport_splithttp::register::register_dialer().expect("register dialer");
    let mut conn = dial(dest, settings, &SocketOptions::default()).await.expect("dial");
    for i in 0..chunks {
        use tokio::io::AsyncWriteExt;
        conn.write_all(&[b'a' + (i % 26) as u8]).await.expect("write");
        // 拉开间隔 ⇒ 每次 pipe 读只拿到一块 ⇒ 一个 POST
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    // 给在飞 POST 收尾时间
    tokio::time::sleep(Duration::from_millis(500)).await;
    Box::new(conn)
}

/// 读端断言：GET 下载流仍可用（轮换只影响 POST 侧，Go 语义同）。
async fn assert_download_alive(conn: &mut Box<dyn xray_transport::connection::Connection>) {
    use tokio::io::AsyncReadExt;
    let mut dl = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut dl))
        .await
        .expect("GET 下载流必须在轮换后仍可用")
        .expect("read dl");
    assert_eq!(&dl, b"dl", "下载流内容");
}

// ===== 用例 1（h2）：预算耗尽 ⇒ POST 侧连接轮换 =====

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_packet_up_rotates_post_client_when_request_budget_exhausted() {
    const CHUNKS: usize = 3;

    // 对照组：预算充足 ⇒ 一条连接走到底（锚的敏感性证明）。
    let (port_ctrl, stats_ctrl) = start_h2_server().await;
    let budget_big = serde_json::json!({ "hMaxRequestTimes": { "from": 100, "to": 100 } });
    let mut conn_ctrl =
        dial_and_upload(&dest_of(port_ctrl), &h2_settings(port_ctrl, Some(budget_big)), CHUNKS)
            .await;
    assert_download_alive(&mut conn_ctrl).await;
    let accepts_ctrl = stats_ctrl.accepts.load(Ordering::SeqCst);
    let posts_ctrl = stats_ctrl.posts.load(Ordering::SeqCst);

    // 试验组：预算 2 ⇒ POST 侧必须换连接（Go `dialer.go:512-515`）。
    let (port, stats) = start_h2_server().await;
    let budget = serde_json::json!({ "hMaxRequestTimes": { "from": 2, "to": 2 } });
    let mut conn = dial_and_upload(&dest_of(port), &h2_settings(port, Some(budget)), CHUNKS).await;
    assert_download_alive(&mut conn).await;
    let accepts = stats.accepts.load(Ordering::SeqCst);
    let posts = stats.posts.load(Ordering::SeqCst);

    eprintln!(
        "[h2 packet-up rotation] budget=2 accepts={accepts} posts={posts} | \
         budget=100 accepts={accepts_ctrl} posts={posts_ctrl}"
    );

    assert!(posts >= CHUNKS as u64, "上行必须发出 {CHUNKS} 个 POST（负载前提），实际 {posts}");
    assert!(
        accepts > accepts_ctrl,
        "预算耗尽后 POST 侧必须轮换连接：accepts={accepts} vs 对照 {accepts_ctrl}"
    );
    assert!(accepts_ctrl <= 2, "对照组（预算充足）应复用同一条连接：accepts={accepts_ctrl}");
}

// ===== 用例 2（h3）：预算耗尽 ⇒ POST 侧 QUIC 连接轮换 =====

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_packet_up_rotates_post_client_when_request_budget_exhausted() {
    const CHUNKS: usize = 3;

    let (port_ctrl, stats_ctrl) = start_h3_server().await;
    let budget_big = serde_json::json!({ "hMaxRequestTimes": { "from": 100, "to": 100 } });
    let mut conn_ctrl =
        dial_and_upload(&dest_of(port_ctrl), &h3_settings(Some(budget_big)), CHUNKS).await;
    assert_download_alive(&mut conn_ctrl).await;
    let accepts_ctrl = stats_ctrl.accepts.load(Ordering::SeqCst);

    let (port, stats) = start_h3_server().await;
    let budget = serde_json::json!({ "hMaxRequestTimes": { "from": 2, "to": 2 } });
    let mut conn = dial_and_upload(&dest_of(port), &h3_settings(Some(budget)), CHUNKS).await;
    assert_download_alive(&mut conn).await;
    let accepts = stats.accepts.load(Ordering::SeqCst);
    let posts = stats.posts.load(Ordering::SeqCst);

    eprintln!(
        "[h3 packet-up rotation] budget=2 accepts={accepts} posts={posts} | \
         budget=100 accepts={accepts_ctrl}"
    );

    assert!(posts >= CHUNKS as u64, "上行必须发出 {CHUNKS} 个 POST，实际 {posts}");
    assert!(
        accepts > accepts_ctrl,
        "预算耗尽后 POST 侧必须轮换 QUIC 连接：accepts={accepts} vs 对照 {accepts_ctrl}"
    );
    assert!(accepts_ctrl <= 2, "对照组（预算充足）应复用同一条 QUIC 连接：accepts={accepts_ctrl}");
}
