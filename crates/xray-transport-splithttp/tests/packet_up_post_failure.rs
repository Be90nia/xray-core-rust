//! GH #573 / bd vton1：packet-up 在途 POST 失败必须立即中断上传管道
//! （Go `dialer.go:528` `uploadPipeReader.Interrupt()`）。
//!
//! 修前泵只在循环顶端 `try_join_next()` 收割已完成 POST，然后阻塞在
//! `pipe_server.read()`；POST 失败后泵挂到下一次应用写/连接关闭才观察，
//! 导致失败后仍可消费并提交后续 seq（不可恢复的序列缺口）。

// 测试编译单元统一豁免（数据面分配纪律见 crate clippy.toml）
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)] // bd g3cr：测试断言便利豁免；生产禁令不受影响
#![allow(clippy::print_stderr)] // 证据数字落 stderr（cargo test -- --nocapture 可见）

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Incoming, server::conn::http2, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::Notify};
use tokio_rustls::TlsAcceptor;
use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_transport::{
    dialer::{StreamSettings, dial},
    sockopt::SocketOptions,
};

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

#[derive(Default)]
struct PostGate {
    /// 已收到 body EOF 的 POST 序列号（按到达顺序记录）。
    posts: Mutex<Vec<u64>>,
    /// 首个 POST（seq=0）body EOF 已到达服务端。
    first_body_done: Notify,
    /// 放行首个 POST 的失败响应（503）。
    fail_gate: Notify,
}

/// 门控 h2 mock splithttp 服务端：GET 返 2 字节下行；POST0 读完 body 后等
/// `fail_gate` 再回 503；后续 POST 直接 200。seq 取默认 path placement 的末段。
async fn gated_h2_server(listener: TcpListener, acceptor: TlsAcceptor, gate: Arc<PostGate>) {
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(c) => c,
            Err(_) => break,
        };
        let acceptor = acceptor.clone();
        let gate = Arc::clone(&gate);
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else { return };
            let svc = service_fn(move |req: Request<Incoming>| {
                let gate = Arc::clone(&gate);
                async move {
                    if req.method() == Method::GET {
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"dl")))
                                .unwrap(),
                        );
                    }
                    let seq = req
                        .uri()
                        .path()
                        .rsplit('/')
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(u64::MAX);
                    let (_, body) = req.into_parts();
                    let _ = body.collect().await;
                    gate.posts.lock().unwrap().push(seq);
                    if seq == 0 {
                        gate.first_body_done.notify_one();
                        gate.fail_gate.notified().await;
                        return Ok(Response::builder()
                            .status(StatusCode::SERVICE_UNAVAILABLE)
                            .body(Full::new(Bytes::new()))
                            .unwrap());
                    }
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::new()))
                        .unwrap())
                }
            });
            let _ = http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });
    }
}

async fn start_gated_h2_server() -> (u16, Arc<PostGate>) {
    ensure_crypto_provider();
    let (cert_der, key_der) = make_self_signed_cert();
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server cert");
    server_tls.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let gate = Arc::new(PostGate::default());
    tokio::spawn(gated_h2_server(listener, TlsAcceptor::from(Arc::new(server_tls)), gate.clone()));
    (port, gate)
}

fn h2_settings(port: u16, sc_max: u64, min_interval: &str) -> StreamSettings {
    StreamSettings::from_json(Some(&serde_json::json!({
        "method": "splithttp",
        "security": "tls",
        "tlsSettings": { "serverName": "127.0.0.1", "allowInsecure": true },
        "splithttpSettings": {
            "host": format!("127.0.0.1:{port}"),
            "path": "/",
            "mode": "packet-up",
            "scMaxEachPostBytes": sc_max,
            "scMinPostsIntervalMs": min_interval,
        },
    })))
}

async fn dial_packet_up_conn(
    port: u16,
    sc_max: u64,
    min_interval: &str,
) -> Box<dyn xray_transport::connection::Connection> {
    xray_transport_splithttp::register::register_dialer().expect("register dialer");
    let dest = Destination::tcp("127.0.0.1".parse::<Address>().unwrap(), Port::new(port));
    let settings = h2_settings(port, sc_max, min_interval);
    dial(&dest, &settings, &SocketOptions::default()).await.expect("dial")
}

/// 确定性场景 1（挂起写）：POST0 在飞、泵进入下一次投递间隔 sleep；应用写阻塞在
/// 已满的上传 pipe；服务端返回 503 后挂起写必须立即（远早于 sleep 到期）收到 Err。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_packet_up_post_failure_wakes_pending_writer_immediately() {
    let (port, gate) = start_gated_h2_server().await;
    let mut conn = dial_packet_up_conn(port, 1024, "1000-1000").await;

    // chunk0：泵读出后先 sleep 1s 再投 POST0。
    conn.write_all(&[b'a'; 512]).await.expect("write chunk0");
    tokio::time::timeout(Duration::from_secs(5), gate.first_body_done.notified())
        .await
        .expect("POST0 body EOS 未到达服务端");
    assert_eq!(&*gate.posts.lock().unwrap(), &[0]);

    // chunk1：泵读出后进入下一轮 1s 投递间隔 sleep（此时 POST0 在飞）。
    conn.write_all(&[b'b'; 512]).await.expect("write chunk1");
    // 写满 pipe（8 KiB）并溢出：write_all 挂起。
    let mut writer_task = tokio::spawn(async move {
        let data = vec![b'x'; 32 * 1024];
        conn.write_all(&data).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    gate.fail_gate.notify_one();
    let fail_at = Instant::now();
    let result = tokio::time::timeout(Duration::from_millis(500), &mut writer_task)
        .await
        .expect("POST 失败后挂起写必须立即唤醒（不等 1s 投递间隔）")
        .expect("writer task join");
    let err = result.expect_err("上传 pipe 已关闭，挂起写必须返回 Err");
    let elapsed = fail_at.elapsed();
    eprintln!("[post-failure pending writer] fail->writer Err {:?} kind={:?}", elapsed, err.kind());
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe, "unexpected write error: {err}");

    // 失败边界后不再提交后续序列（chunk1 已被泵读过但不得成 POST1）。
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(&*gate.posts.lock().unwrap(), &[0], "POST 失败后不得接受后续 seq");
}

/// 确定性场景 2（阻塞 pipe 读）：应用不再写，泵阻塞在 pipe read；服务端返回 503
/// 后泵自行退出并关闭 pipe 读端——应用下一次写立即失败，且服务端绝不再收到新 seq。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_packet_up_post_failure_interrupts_blocked_pipe_read() {
    let (port, gate) = start_gated_h2_server().await;
    let mut conn = dial_packet_up_conn(port, 1024, "30-30").await;

    conn.write_all(&[b'a'; 512]).await.expect("write chunk0");
    tokio::time::timeout(Duration::from_secs(5), gate.first_body_done.notified())
        .await
        .expect("POST0 body EOS 未到达服务端");
    // 此刻应用不再写，泵阻塞在 pipe read；让服务端回 503。
    gate.fail_gate.notify_one();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let fail_at = Instant::now();
    let err = tokio::time::timeout(Duration::from_secs(1), conn.write_all(b"after-failure"))
        .await
        .expect("POST 失败后写不得挂起")
        .expect_err("POST 失败后写必须报错（上传 pipe 已关闭）");
    eprintln!(
        "[post-failure blocked read] write Err {:?} kind={:?}",
        fail_at.elapsed(),
        err.kind()
    );
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe, "unexpected write error: {err}");

    // 失败边界后不得有后续 seq 被接受。
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(&*gate.posts.lock().unwrap(), &[0], "POST 失败后不得接受后续 seq");
}
