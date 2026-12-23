//! GH #43：H3 stream-one 的**上行失败必须传到下行**——返回给调用方的下载读端
//! 不得无限期 pending（修前：上行 task 自行退出，下行 task 仍挂在
//! `recv_response()` 上，读端永远等不到数据也等不到错误）。
//!
//! 覆盖：
//! 1. 上行 body 读失败 ⇒ 读端在有限时间内收到**错误**；
//! 2. 上行失败**不**毒化共享 QUIC 连接（流级错误，GH #41 同源约束）；
//! 3. 干净 EOF（body 结束 + FIN 成功）⇒ 不取消下行（半关闭语义，响应仍可来）。

// 测试编译单元统一豁免（数据面分配纪律见 crate clippy.toml）
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)] // bd g3cr：测试断言便利豁免；生产禁令不受影响

use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::Stream;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::{io::AsyncReadExt, net::UdpSocket};
use xray_transport_splithttp::{Config, h3_client::H3Conn};

fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// 本文件共用的一份自签证书——H3 客户端配置按 server_name 进程级缓存
/// （0-RTT 前置，见 `xray_transport_quic::zero_rtt::shared_client_config`），
/// 同名不同证书会复用旧 verifier ⇒ 握手报 BadSignature。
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

/// 起一个「收 POST 但**不回响应**」的 h3 服务端（客户端的 `recv_response()`
/// 会一直等 ⇒ 只有上行侧的失败/取消才能把它拉出来）。
async fn start_silent_server() -> (u16, CertificateDer<'static>) {
    ensure_crypto_provider();
    let (cert_der, key_der) = shared_cert();
    let crypto = make_server_crypto(cert_der.clone(), key_der);
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let endpoint = quinn::Endpoint::server(crypto, addr).unwrap();
    let port = endpoint.local_addr().unwrap().port();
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
                        // 读 body 但**不**发响应：客户端必须靠上行失败信号自救。
                        while let Ok(Some(_)) = stream.recv_data().await {}
                    });
                }
            });
        }
    });
    (port, cert_der)
}

async fn connect(port: u16) -> Arc<H3Conn> {
    let cert_der = shared_cert().0;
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

/// 上行 body：先给一块数据，随后**读失败**（模拟本端上游管道断开）。
struct FailingBody {
    sent: bool,
}

impl Stream for FailingBody {
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.sent {
            Poll::Ready(Some(Err(std::io::Error::other("upload body read failed"))))
        } else {
            self.sent = true;
            Poll::Ready(Some(Ok(Bytes::from_static(b"chunk-1"))))
        }
    }
}

/// 上行 body：干净 EOF（一次块后正常结束）。
struct CleanBody {
    sent: bool,
}

impl Stream for CleanBody {
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.sent {
            Poll::Ready(None)
        } else {
            self.sent = true;
            Poll::Ready(Some(Ok(Bytes::from_static(b"chunk-1"))))
        }
    }
}

/// 用例 1：上行 body 读失败 ⇒ 下载读端必须在有限时间内收到**错误**。
#[tokio::test]
async fn upload_failure_reaches_download_reader_as_error() {
    let (port, _cert_der) = start_silent_server().await;
    let h3 = connect(port).await;
    let base_uri = format!("https://127.0.0.1:{port}/");

    let (dl, _remote, _local) = h3
        .open_stream_uploading(&base_uri, "sess-upload-fail", FailingBody { sent: false }, false)
        .await
        .expect("open_stream_uploading");
    let dl = dl.expect("stream-one 必须返回下载流");
    let (mut reader, _frozen) = dl.into_parts();

    let mut buf = [0u8; 32];
    let res = tokio::time::timeout(Duration::from_secs(5), reader.read(&mut buf))
        .await
        .expect("上行失败后读端必须在有限时间内返回（不得无限期 pending）");
    let err = res.expect_err("上行失败必须以错误呈现给读端（读到 Ok = 伪装成正常数据/EOF）");
    let text = err.to_string();
    assert!(
        text.contains("upload body read failed"),
        "读端必须收到**原始上行错误**（不是流复位的次生错误）：{text}"
    );
    assert!(!h3.is_closed(), "上行 body 读失败是**流级**错误，不得毒化共享 QUIC 连接（GH #41）");
}

/// 用例 2：干净 EOF（body 结束 + FIN 成功）**不**取消下行——响应仍可继续来。
///
/// 服务端此例回一个非 200（应用级）⇒ 读端拿到错误而不是挂死；关键是读端
/// **有界返回**（若半关闭被误当成失败取消，下行会被提前中止）。
#[tokio::test]
async fn clean_upload_eof_does_not_abort_download_half() {
    ensure_crypto_provider();
    let (cert_der, key_der) = shared_cert();
    let crypto = make_server_crypto(cert_der.clone(), key_der);
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let endpoint = quinn::Endpoint::server(crypto, addr).unwrap();
    let port = endpoint.local_addr().unwrap().port();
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
                        while let Ok(Some(_)) = stream.recv_data().await {}
                        // 回 200 + 一块数据 + FIN：下行必须能完整读到。
                        let resp = http::Response::builder().status(200).body(()).expect("resp");
                        let _ = stream.send_response(resp).await;
                        let _ = stream.send_data(Bytes::from_static(b"payload")).await;
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    let h3 = connect(port).await;
    let base_uri = format!("https://127.0.0.1:{port}/");
    let (dl, _remote, _local) = h3
        .open_stream_uploading(&base_uri, "sess-clean-eof", CleanBody { sent: false }, false)
        .await
        .expect("open_stream_uploading");
    let dl = dl.expect("stream-one 必须返回下载流");
    let (mut reader, _frozen) = dl.into_parts();

    let mut buf = vec![0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read(&mut buf))
        .await
        .expect("干净 EOF 后下行仍须有界返回")
        .expect("读端不得报错（半关闭不得被误判为失败）");
    assert_eq!(&buf[..n], b"payload", "下行数据必须完整到达");
}
