//! Real AssetDownloader 真下载测试。
//!
//! 传输面 = HTTP/2 over TLS + Chrome uTLS 指纹（GH #408），socket 经注入的
//! `GeodataDialer`（GH #409）。测试环境：loopback TLS + h2 server。
//!
//! Go v26.11.9 `app/geodata/download.go` 唯一客户端 = `x/net/http2.Transport`
//! + `utls.HelloChrome_Auto`；本文件同口径（不再构造 HTTP/1.1 响应）。

// 集成测试夹具不在 `#[test]` 函数体内，根 clippy.toml 的 allow-unwrap-in-tests 覆盖不到。
#![allow(clippy::unwrap_used, reason = "集成测试夹具不在 #[test] 函数体内")]

use std::{
    future::Future,
    net::TcpListener,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use bytes::Bytes;
use http::{Request, StatusCode};
use tokio_rustls::TlsAcceptor;
use xray_app_geodata::{
    GeodataError,
    downloader::{AssetDownloader, GeodataDialer, RealAssetDownloader},
};
use xray_transport::connection::{Connection, TcpConnection};

/// 起一对 CA/叶子证书（叶子 SAN = 127.0.0.1），返回 (叶子证书, 叶子私钥, CA DER)。
fn ca_signed() -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
    rustls::pki_types::CertificateDer<'static>,
) {
    xray_common::ensure_default_crypto_provider();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();

    let key_der = rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();
    (leaf.der().clone(), key_der, ca.der().clone())
}

fn server_config(
    cert: &rustls::pki_types::CertificateDer<'static>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> Arc<rustls::ServerConfig> {
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key_der)
        .unwrap();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

/// 一跳 h2 响应。
struct Reply {
    status: StatusCode,
    location: Option<String>,
    body: Option<Vec<u8>>,
}

impl Reply {
    fn ok(body: &[u8]) -> Self {
        Self { status: StatusCode::OK, location: None, body: Some(body.to_vec()) }
    }

    fn redirect(location: String) -> Self {
        Self { status: StatusCode::FOUND, location: Some(location), body: None }
    }

    fn status(status: u16) -> Self {
        Self { status: StatusCode::from_u16(status).unwrap(), location: None, body: None }
    }
}

type Responder = dyn Fn(&Request<()>, usize) -> Reply + Send + Sync;

/// 本地 h2 测试服务器：每条连接处理一个请求（客户端每跳重新建连）。
///
/// 返回 `(addr, CA DER, 收到的请求)`；`responder` 的第二个参数是连接序号。
fn spawn_h2_server(
    alpn: &[&[u8]],
    connections: usize,
    responder: impl Fn(&Request<()>, usize) -> Reply + Send + Sync + 'static,
) -> (std::net::SocketAddr, rustls::pki_types::CertificateDer<'static>, Arc<Mutex<Vec<Request<()>>>>)
{
    let (cert, key_der, ca) = ca_signed();
    let cfg = server_config(&cert, key_der, alpn);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let requests: Arc<Mutex<Vec<Request<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    let responder: Arc<Responder> = Arc::new(responder);

    #[allow(clippy::disallowed_methods, reason = "测试：本地 h2 stub 服务器线程，随进程退出回收")]
    thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
            return;
        };
        runtime.block_on(async move {
            let Ok(listener) = tokio::net::TcpListener::from_std(listener) else { return };
            for index in 0..connections {
                let Ok((tcp, _)) = listener.accept().await else { break };
                let acceptor = TlsAcceptor::from(Arc::clone(&cfg));
                let Ok(tls) = acceptor.accept(tcp).await else { continue };
                let Ok(mut conn) = h2::server::handshake(tls).await else { continue };
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    let (parts, _) = request.into_parts();
                    let request = Request::from_parts(parts, ());
                    log.lock().unwrap().push(request.clone());
                    let reply = responder(&request, index);
                    let mut builder = http::Response::builder().status(reply.status);
                    if let Some(location) = reply.location {
                        builder = builder.header(http::header::LOCATION, location);
                    }
                    let Ok(response) = builder.body(()) else { continue };
                    let Ok(mut send) = respond.send_response(response, reply.body.is_none()) else {
                        continue;
                    };
                    if let Some(body) = reply.body {
                        let _ = send.send_data(Bytes::from(body), true);
                    }
                }
            }
        });
    });
    (addr, ca, requests)
}

/// 测试 dialer：直连 TCP（记为“经 dialer 拨号”），并记录 outbound 入参。
struct TcpDialer {
    seen: Mutex<Vec<Option<String>>>,
}

impl TcpDialer {
    fn new() -> Arc<Self> {
        Arc::new(Self { seen: Mutex::new(Vec::new()) })
    }

    fn seen(&self) -> Vec<Option<String>> {
        self.seen.lock().unwrap().clone()
    }
}

impl GeodataDialer for TcpDialer {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        outbound: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn Connection>, GeodataError>> + Send + 'a>> {
        self.seen.lock().unwrap().push(outbound.map(str::to_string));
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect((host, port)).await.map_err(|e| {
                GeodataError::DownloadFailed {
                    url: format!("{host}:{port}"),
                    reason: format!("dial: {e}"),
                }
            })?;
            Ok(Box::new(TcpConnection::new(stream)) as Box<dyn Connection>)
        })
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "713x6：测试 unique_dir 取时保持原语义（测试计时不得改语义）"
)]
fn unique_dir(name: &str) -> PathBuf {
    let mut base = std::env::temp_dir();
    base.push(format!(
        "xray-app-geodata-real-{}-{}-{name}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&base).unwrap();
    base
}

/// 取一个已释放的本地端口（连接必被拒，确定性地测失败路径）。
fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn downloader_with(
    dialer: &Arc<TcpDialer>,
    ca: &rustls::pki_types::CertificateDer<'static>,
) -> RealAssetDownloader {
    let dl = RealAssetDownloader::new(PathBuf::from("/var/geo")).with_extra_root_cert(ca.clone());
    dl.install_geodata_dialer(Arc::clone(dialer) as Arc<dyn GeodataDialer>, "");
    dl
}

#[test]
fn real_downloader_fetches_over_h2() {
    let (addr, ca, requests) = spawn_h2_server(&[b"h2"], 1, |_req, _i| Reply::ok(b"PAYLOAD-123"));
    let dir = unique_dir("h2_ok");
    let dialer = TcpDialer::new();
    let dl = downloader_with(&dialer, &ca);
    let temp = dir.join("downloaded.tmp");
    let url = format!("https://{addr}/geoip.dat");
    dl.download_to(&url, &temp).expect("h2 download ok");

    assert_eq!(std::fs::read(&temp).unwrap(), b"PAYLOAD-123");
    let seen = requests.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method(), http::Method::GET);
    assert_eq!(seen[0].uri().path(), "/geoip.dat");
    assert!(seen[0].headers().contains_key(http::header::USER_AGENT));
    drop(seen);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Go v26.11.9 `48f62b80` 删除非 TLS 客户端后：http:// URL 一律拒收。
#[test]
fn real_downloader_rejects_plain_http_url() {
    let dir = unique_dir("plain_http_rejected");
    let dl = RealAssetDownloader::new(dir.clone());
    let url = "http://127.0.0.1:1/x.dat".to_string();
    let temp = dir.join("x.tmp");
    let err = dl.download_to(&url, &temp).unwrap_err();
    assert!(err.to_string().contains("https"), "错误信息应指明 https 约束: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn real_downloader_errors_on_non_2xx() {
    let (addr, ca, _) = spawn_h2_server(&[b"h2"], 1, |_req, _i| Reply::status(404));
    let dir = unique_dir("h2_404");
    let dialer = TcpDialer::new();
    let dl = downloader_with(&dialer, &ca);
    let temp = dir.join("x.tmp");
    let err = dl.download_to(&format!("https://{addr}/x.dat"), &temp).unwrap_err();
    assert!(matches!(err, GeodataError::UnexpectedStatus(404)), "got {err:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn real_downloader_errors_on_connection_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let dir = unique_dir("refused");
    let dialer = TcpDialer::new();
    let dl = downloader_with(&dialer, &rustls::pki_types::CertificateDer::from(Vec::new()));
    let temp = dir.join("x.tmp");
    let err = dl.download_to(&format!("https://{addr}/x.dat"), &temp).unwrap_err();
    let msg = err.to_string();
    assert!(msg.to_lowercase().contains("dial") || msg.to_lowercase().contains("refused"), "{msg}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn real_downloader_resolve_target_under_dir() {
    let dir = unique_dir("resolve");
    let dl = RealAssetDownloader::new(dir.clone());
    let target = dl.resolve_target("geoip.dat").unwrap();
    assert!(target.starts_with(&dir));
    assert!(target.ends_with("geoip.dat"));
}

#[test]
fn real_downloader_resolve_rejects_empty() {
    let dir = unique_dir("resolve_empty");
    let dl = RealAssetDownloader::new(dir);
    assert!(dl.resolve_target("").is_err());
}

#[test]
fn real_downloader_follows_redirect_over_h2() {
    // 302 → 已关闭端口：第二跳经 dialer 重新拨号，失败信息必须指向该目标。
    let closed = closed_port();
    let (addr, ca, _) = spawn_h2_server(&[b"h2"], 1, move |_req, _i| {
        Reply::redirect(format!("https://127.0.0.1:{closed}/f.dat"))
    });
    let dir = unique_dir("redirect_follow");
    let dialer = TcpDialer::new();
    let dl = downloader_with(&dialer, &ca).with_timeout(Duration::from_secs(10));
    let temp = dir.join("x.tmp");
    let err = dl.download_to(&format!("https://{addr}/x.dat"), &temp).unwrap_err();
    assert!(
        err.to_string().contains(&format!("127.0.0.1:{closed}")),
        "expected second-hop dial, got: {err}"
    );
    assert!(!temp.exists(), "redirect must not write temp file");
    assert_eq!(dialer.seen().len(), 2, "first hop + redirect hop both go through the dialer");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn real_downloader_rejects_insecure_redirect() {
    let (addr, ca, _) = spawn_h2_server(&[b"h2"], 1, |_req, _i| {
        Reply::redirect("http://127.0.0.1:1/plain.dat".to_string())
    });
    let dir = unique_dir("redirect_insecure");
    let dialer = TcpDialer::new();
    let dl = downloader_with(&dialer, &ca);
    let temp = dir.join("x.tmp");
    let err = dl.download_to(&format!("https://{addr}/x.dat"), &temp).unwrap_err();
    assert!(matches!(err, GeodataError::InsecureRedirect(_)), "got {err:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn real_downloader_rejects_redirect_without_location() {
    let (addr, ca, _) = spawn_h2_server(&[b"h2"], 1, |_req, _i| Reply::status(304));
    let dir = unique_dir("redirect_no_location");
    let dialer = TcpDialer::new();
    let dl = downloader_with(&dialer, &ca);
    let temp = dir.join("x.tmp");
    let err = dl.download_to(&format!("https://{addr}/x.dat"), &temp).unwrap_err();
    assert!(matches!(err, GeodataError::UnexpectedStatus(304)), "got {err:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Go `CheckRedirect`：第 20 个请求仍 3xx → `TooManyRedirects`（19 跳放行）。
#[test]
fn redirect_limit_matches_go_checkredirect() {
    // Location 指回自身端口：客户端每跳新建连接。
    let port = Arc::new(std::sync::OnceLock::new());
    let reply_port = Arc::clone(&port);
    let (addr, ca, requests) = spawn_h2_server(&[b"h2"], 20, move |_req, _i| {
        Reply::redirect(format!(
            "https://127.0.0.1:{}/geoip.dat",
            reply_port.get().expect("port set before download")
        ))
    });
    port.set(addr.port()).ok();
    let dir = unique_dir("redirect_limit");
    let dialer = TcpDialer::new();
    let dl = downloader_with(&dialer, &ca);
    let temp = dir.join("x.tmp");
    let err = dl.download_to(&format!("https://{addr}/geoip.dat"), &temp).unwrap_err();
    assert!(matches!(err, GeodataError::TooManyRedirects), "got {err:?}");
    assert_eq!(requests.lock().unwrap().len(), 20, "20 requests max");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 服务端接受 TLS 但永不响应：整体 deadline 到点 → IdleTimeout。
#[test]
fn real_downloader_respects_request_timeout() {
    let (cert, key_der, ca) = ca_signed();
    let cfg = server_config(&cert, key_der, &[b"h2"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    #[allow(clippy::disallowed_methods, reason = "测试：本地 stall 服务器线程，随进程退出回收")]
    let _h = thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
            return;
        };
        runtime.block_on(async move {
            let Ok(listener) = tokio::net::TcpListener::from_std(listener) else { return };
            let Ok((tcp, _)) = listener.accept().await else { return };
            let Ok(tls) = TlsAcceptor::from(cfg).accept(tcp).await else { return };
            // 不发任何 h2 帧；客户端在 handshake/ready 上耗到 deadline。
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(tls);
        });
    });

    let dir = unique_dir("timeout");
    let dialer = TcpDialer::new();
    let dl = downloader_with(&dialer, &ca).with_timeout(Duration::from_millis(300));
    let temp = dir.join("x.tmp");
    #[allow(clippy::disallowed_methods, reason = "测试：timeout 断言计时起点")]
    let start = std::time::Instant::now();
    let res = dl.download_to(&format!("https://{addr}/x.dat"), &temp);
    let elapsed = start.elapsed();
    assert!(matches!(res, Err(GeodataError::IdleTimeout)), "got {res:?}");
    assert!(elapsed < Duration::from_secs(3), "timeout should fire promptly, took {elapsed:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// GH #409：outbound tag 原样交给 dialer（空 = 正常路由，None）。
#[test]
fn downloader_forwards_configured_outbound_to_dialer() {
    let (addr, ca, _) = spawn_h2_server(&[b"h2"], 2, |_req, _i| Reply::ok(b"x"));
    let dir = unique_dir("outbound_tag");
    let dialer = TcpDialer::new();
    let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(ca);
    dl.install_geodata_dialer(Arc::clone(&dialer) as Arc<dyn GeodataDialer>, "proxy");
    dl.download_to(&format!("https://{addr}/a.dat"), &dir.join("a.tmp")).unwrap();
    dl.install_geodata_dialer(Arc::clone(&dialer) as Arc<dyn GeodataDialer>, "");
    dl.download_to(&format!("https://{addr}/b.dat"), &dir.join("b.tmp")).unwrap();

    assert_eq!(dialer.seen(), vec![Some("proxy".to_string()), None]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ALPN 只有 h2 才放行（Go `http2.Transport` 语义）：服务端只报 http/1.1 → 握手失败。
#[test]
fn downloader_requires_h2_alpn() {
    let (addr, ca, _) = spawn_h2_server(&[b"http/1.1"], 1, |_req, _i| Reply::ok(b"x"));
    let dir = unique_dir("alpn_negative");
    let dialer = TcpDialer::new();
    let dl = downloader_with(&dialer, &ca);
    let err = dl.download_to(&format!("https://{addr}/x.dat"), &dir.join("x.tmp")).unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("alpn")
            || msg.contains("application protocol")
            || msg.contains("application_protocol"),
        "got {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// GH #408：ClientHello 的 ALPN 扩展必须 advertise `h2`（Chrome 指纹模板 +
/// Go `http2.Transport` 的 `NextProtos=["h2"]`）。
#[test]
fn client_hello_advertises_h2() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_clone = Arc::clone(&captured);
    #[allow(clippy::disallowed_methods, reason = "测试：ClientHello 抓包线程，随进程退出回收")]
    thread::spawn(move || {
        use std::io::Read;
        let Ok((mut stream, _)) = listener.accept() else { return };
        // 客户端发完 ClientHello 会等 ServerHello；读超时即视为抓包完成。
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        let mut record = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => record.extend_from_slice(&buf[..n]),
                // 读超时只代表「这段暂无数据」：CI 高负载下 ClientHello 可能晚到、
                // ClientHello 也可能跨多次 read 才完整，故不据此结束。
                Err(_) => {},
            }
            if record.len() > 64 * 1024 || client_hello_alpn(&record).is_some() {
                break;
            }
        }
        *captured_clone.lock().unwrap() = record;
    });

    let dir = unique_dir("client_hello");
    let (_leaf, _key, ca) = ca_signed();
    let dialer = TcpDialer::new();
    // 服务端不响应 → 下载以超时收场；断言只看 ClientHello 的 ALPN 扩展。
    let dl = downloader_with(&dialer, &ca).with_timeout(Duration::from_secs(2));
    let _ = dl.download_to(&format!("https://{addr}/x.dat"), &dir.join("x.tmp"));

    let record = captured.lock().unwrap().clone();
    let alpn = client_hello_alpn(&record).expect("ClientHello with ALPN extension");
    assert!(alpn.iter().any(|p| p == b"h2"), "ALPN must advertise h2, got {alpn:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 从 TLS ClientHello 记录里取出 ALPN 列表（测试探针，不参与生产）。
fn client_hello_alpn(record: &[u8]) -> Option<Vec<Vec<u8>>> {
    // 先按 TLS record 头重组成 handshake 字节流（ClientHello 可能跨 record）。
    let mut handshake = Vec::new();
    let mut offset = 0;
    while offset + 5 <= record.len() {
        let len = u16::from_be_bytes([record[offset + 3], record[offset + 4]]) as usize;
        let start = offset + 5;
        handshake.extend_from_slice(record.get(start..start + len)?);
        offset = start + len;
    }
    let body = handshake.as_slice();
    if *body.first()? != 0x01 {
        return None;
    }
    let mut p = 4; // handshake header
    p += 2; // legacy_version
    p += 32; // random
    let session_len = *body.get(p)? as usize;
    p += 1 + session_len;
    let ciphers_len = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
    p += 2 + ciphers_len;
    let compression_len = *body.get(p)? as usize;
    p += 1 + compression_len;
    let ext_len = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
    p += 2;
    let end = p.checked_add(ext_len)?;
    while p + 4 <= end {
        let ext_type = u16::from_be_bytes([body[p], body[p + 1]]);
        let len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        if ext_type == 16 {
            let data = body.get(p..p + len)?;
            let mut q = 2; // protocol_name_list length
            let mut out = Vec::new();
            while q < data.len() {
                let n = *data.get(q)? as usize;
                q += 1;
                out.push(data.get(q..q + n)?.to_vec());
                q += n;
            }
            return Some(out);
        }
        p += len;
    }
    None
}

/// 防止「测试通过但没经 dialer」：计数 dialer 的调用次数与真实 socket 数量同源。
#[test]
fn downloader_dials_exactly_once_per_hop() {
    let (addr, ca, requests) = spawn_h2_server(&[b"h2"], 1, |_req, _i| Reply::ok(b"ok"));
    let dir = unique_dir("dial_once");
    let dialer = TcpDialer::new();
    let calls = Arc::new(AtomicUsize::new(0));
    struct Counting {
        inner: Arc<TcpDialer>,
        calls: Arc<AtomicUsize>,
    }
    impl GeodataDialer for Counting {
        fn dial<'a>(
            &'a self,
            host: &'a str,
            port: u16,
            outbound: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<Box<dyn Connection>, GeodataError>> + Send + 'a>>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.dial(host, port, outbound)
        }
    }
    let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(ca);
    dl.install_geodata_dialer(
        Arc::new(Counting { inner: Arc::clone(&dialer), calls: Arc::clone(&calls) }),
        "",
    );
    dl.download_to(&format!("https://{addr}/x.dat"), &dir.join("x.tmp")).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(requests.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
