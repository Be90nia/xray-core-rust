//! 切片 G 端到端集成测试：mock H3 server + dial_h3_packet_up。
//!
//! 测试覆盖：
//! 1. quinn + h3 server 启动（自签证书 + ALPN h3）
//! 2. H3Conn::connect → dial_h3_packet_up：GET 下载 + POST 上传
//! 3. server 端验证 POST 收到字节数

// 测试编译单元统一豁免（数据面分配纪律见 crate clippy.toml）
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)] // bd g3cr：测试断言便利豁免（allow-unwrap-in-tests 对 tests/ 目录失效，clippy#13981）；生产禁令不受影响
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use bytes::{Buf, Bytes};
use http::{Method, Response, StatusCode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncReadExt;
use xray_transport_splithttp::{
    config::{Config, RangeConfig},
    dialer::{build_request_url, dial_h3_packet_up},
    h3_client::H3Conn,
};

/// 生成自签证书（SAN = `san`）+ rustls ServerConfig。
///
/// `san`/server_name 每测试不同：`shared_client_config` 以 server_name 为
/// **进程级**缓存键（同 domain 复用同一 `Arc<ClientConfig>`，见
/// xray_transport_quic::zero_rtt 契约「同 domain 必是同一份 TLS 语义」）——
/// 同进程两个测试用同名不同证书会让后连者拿到先连者的根 ⇒ BadSignature。
fn make_self_signed_cert(san: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let params = rcgen::CertificateParams::new(vec![san.to_string()]).expect("rcgen params");
    let key_pair = rcgen::KeyPair::generate().expect("rcgen keypair");
    let cert = params.self_signed(&key_pair).expect("rcgen self_signed");
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());
    (cert_der, key_der)
}

/// rustls CryptoProvider 全局只装一次（bd 65ff7a97 夹具纪律）：函数局部 static 在
/// 并行测试里是各自独立的 `Once`，两个并发 install_default 会让后到者的 builder
/// 在 provider 落位前握手 ⇒ BadSignature。文件级单点安装后两用例共享同一 provider。
fn ensure_rustls_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// 客户端 rustls ClientConfig：信任自签证书。
fn make_client_tls(cert_der: CertificateDer<'static>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add cert to roots");
    rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
}

/// 服务端 quinn endpoint：自签证书 + ALPN h3，**直接绑 0 端口**。
///
/// 不再用「probe socket 占位 → drop → quinn 复绑同端口」：两个并行测试的
/// probe 会让 OS 把刚释放的端口发给对方，quinn 在 Windows 上带 SO_REUSEADDR
/// 可重复绑同端口 ⇒ 握手包落错服务器 ⇒ BadSignature。0 端口直绑 + 读真实地址
/// 无窗口可竞争。
fn make_server_endpoint(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> (quinn::Endpoint, std::net::SocketAddr) {
    let server_crypto = make_server_crypto(cert_der, key_der);
    let endpoint = quinn::Endpoint::server(server_crypto, "127.0.0.1:0".parse().expect("addr"))
        .expect("server endpoint");
    let addr = endpoint.local_addr().expect("local addr");
    (endpoint, addr)
}

/// 服务端 quinn ServerConfig（自签证书 + ALPN h3）。
fn make_server_crypto(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> quinn::ServerConfig {
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server cert");
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tns_config_to_arc(tls))
        .expect("QuicServerConfig");
    quinn::ServerConfig::with_crypto(Arc::new(quic))
}

fn tns_config_to_arc(cfg: rustls::ServerConfig) -> Arc<rustls::ServerConfig> {
    Arc::new(cfg)
}

#[derive(Debug, Default)]
struct ServerStats {
    post_count: AtomicU64,
    bytes_received: AtomicUsize,
    get_count: AtomicU64,
}

/// H3 mock server：接受连接 → 接受请求 → 处理 GET/POST。
async fn mock_h3_server(
    endpoint: quinn::Endpoint,
    stats: Arc<ServerStats>,
    download_payload: Vec<u8>,
) {
    while let Some(incoming) = endpoint.accept().await {
        let stats = stats.clone();
        let dl = download_payload.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(_) => return,
            };
            let quinn_conn = h3_quinn::Connection::new(conn);
            let mut h3_conn = match h3::server::Connection::new(quinn_conn).await {
                Ok(c) => c,
                Err(_) => return,
            };
            while let Ok(Some(req_resolver)) = h3_conn.accept().await {
                let stats = stats.clone();
                let dl = dl.clone();
                let (req, mut stream) = match req_resolver.resolve_request().await {
                    Ok(rs) => rs,
                    Err(_) => continue,
                };
                let method = req.method().clone();
                tokio::spawn(async move {
                    if method == Method::GET {
                        // 下载流：发送 payload + finish
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.send_data(Bytes::from(dl)).await;
                        let _ = stream.finish().await;
                        stats.get_count.fetch_add(1, Ordering::Relaxed);
                    } else if method == Method::POST {
                        // 上传流：读 body 统计字节
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            let len = chunk.remaining();
                            let _ = chunk.copy_to_bytes(len);
                            stats.bytes_received.fetch_add(len, Ordering::Relaxed);
                        }
                        stats.post_count.fetch_add(1, Ordering::Relaxed);
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                    }
                });
            }
        });
    }
}

#[tokio::test]
async fn dial_h3_packet_up_end_to_end() {
    ensure_rustls_provider();

    // 1. 自签证书 + quinn server
    let (cert_der, key_der) = make_self_signed_cert("127.0.0.1");
    let (endpoint, server_addr) = make_server_endpoint(cert_der.clone(), key_der);

    let stats = Arc::new(ServerStats::default());
    let download_payload = b"hello-h3-splithttp".to_vec();
    let server_task =
        tokio::spawn(mock_h3_server(endpoint.clone(), stats.clone(), download_payload.clone()));

    // 2. H3Conn::connect
    let config = Arc::new(Config {
        host: format!("127.0.0.1:{}", server_addr.port()),
        path: "/".into(),
        ..Default::default()
    });
    let client_tls = make_client_tls(cert_der);
    // quic_params=None：CC 走默认 BBR（Go dialer.go:161-164 语义）
    let h3_conn = H3Conn::connect_with_quic_params(
        config.clone(),
        server_addr,
        "127.0.0.1",
        client_tls,
        None,
        &xray_transport::sockopt::SocketOptions::default(),
    )
    .await
    .expect("H3Conn::connect_with_quic_params");

    // 3. dial_h3_packet_up
    let session_id = uuid::Uuid::new_v4().to_string();
    let base_uri = build_request_url(
        "https",
        &format!("127.0.0.1:{}", server_addr.port()),
        &config.normalized_path(),
        &config.normalized_query(),
    );
    let sc_max = 1_000_000usize;
    let mut conn = dial_h3_packet_up(
        xray_transport_splithttp::mux::wrap_xmux_client(h3_conn),
        None,
        None,
        base_uri,
        session_id,
        sc_max,
        RangeConfig::new(0, 0),
    )
    .await
    .expect("dial_h3_packet_up");

    // 4. 验证下载内容
    let mut buf = vec![0u8; download_payload.len()];
    conn.reader.read_exact(&mut buf).await.expect("read download");
    assert_eq!(buf, download_payload);

    // 5. 上传数据
    let upload_data = b"upload-payload-h3";
    {
        use tokio::io::AsyncWriteExt;
        let _ = conn.writer.write_all(upload_data).await;
        // 关 writer 让 server 收到 EOF
    }
    // 给 server 一点时间处理 POST
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    assert!(
        stats.post_count.load(Ordering::Relaxed) >= 1,
        "至少收到 1 个 POST，实际 {}",
        stats.post_count.load(Ordering::Relaxed)
    );
    assert!(
        stats.bytes_received.load(Ordering::Relaxed) >= upload_data.len(),
        "POST 收到字节数应 >= {}, 实际 {}",
        upload_data.len(),
        stats.bytes_received.load(Ordering::Relaxed)
    );

    // 关闭
    drop(conn);
    drop(endpoint);
    server_task.abort();
}

/// bd jixvn：阈值 0 直接调用方守卫——`dial_h3_packet_up` 对绕过 `Config::sampled_
/// sc_max_each_post_bytes` 分发校验的直调传 0，必须回 typed Err（读缓冲为空 ⇒ 首读
/// 0 字节当 EOF、上行泵静默退出）。守卫在一切网络副作用（dec_left_requests / GET）
/// 之前触发；连接仅为满足签名而建。
#[tokio::test]
async fn dial_h3_packet_up_rejects_zero_sc_max_each_post_bytes() {
    ensure_rustls_provider();

    let (cert_der, key_der) = make_self_signed_cert("localhost");
    let (endpoint, server_addr) = make_server_endpoint(cert_der.clone(), key_der);
    let server_task = tokio::spawn(mock_h3_server(
        endpoint.clone(),
        Arc::new(ServerStats::default()),
        Vec::new(),
    ));

    let config = Arc::new(Config {
        host: format!("127.0.0.1:{}", server_addr.port()),
        path: "/".into(),
        ..Default::default()
    });
    let h3_conn = H3Conn::connect_with_quic_params(
        config.clone(),
        server_addr,
        "localhost", // 与 e2e 用例不同 domain ⇒ 不命中 shared_client_config 缓存
        make_client_tls(cert_der),
        None,
        &xray_transport::sockopt::SocketOptions::default(),
    )
    .await
    .expect("H3Conn::connect_with_quic_params");

    let base_uri = build_request_url(
        "https",
        &format!("127.0.0.1:{}", server_addr.port()),
        &config.normalized_path(),
        &config.normalized_query(),
    );
    let err = match dial_h3_packet_up(
        xray_transport_splithttp::mux::wrap_xmux_client(h3_conn),
        None,
        None,
        base_uri,
        uuid::Uuid::new_v4().to_string(),
        0,
        RangeConfig::new(0, 0),
    )
    .await
    {
        Ok(_) => panic!("sc_max_each_post_bytes=0 必须被直接调用方守卫拒绝"),
        Err(e) => e,
    };
    assert!(
        matches!(&err, xray_transport_splithttp::SplitHttpError::InvalidConfig(m)
            if m.contains("scMaxEachPostBytes")),
        "期望 InvalidConfig(scMaxEachPostBytes)，实际 {err}"
    );

    drop(endpoint);
    server_task.abort();
}
