//! GH #47：SplitHTTP stream-one 泵语义的**生产入口**端到端测试（H2 + H3 双传输）。
//!
//! 链路与生产同源：`listen_splithttp`（TCP+TLS → `serve_http_conn`（hyper h2），或
//! QUIC+h3 → `serve_h3_request`）→ hub handler → `handle_stream_down` 的 stream-one
//! 分支 → `add_conn`；客户端走 `dial_stream_one` / `dial_h3_stream_one`。dispatcher
//! 用测试替身（`ConnHandler`），观测点在 dispatcher 侧（上行读端）与客户端侧。
//!
//! 三场景（前两个 H2 + H3 双传输，第三个仅 H3）：
//!
//! | 场景 | 断言 | 修复前 |
//! |---|---|---|
//! | 上行写端关闭（半关闭）后下行仍读满 | 方向性 EOF 不是整连接终结（Go hub.go:375-379 读端即 `request.Body`；hub.go:396-402 handler 只在 dispatcher 收尾后才 `conn.Close()`） | 绿（回归锚） |
//! | 下行先终结（自然 EOF）后上行仍送达 | 反向同理：dispatcher 收尾下行不得掐掉仍在进行的上传 | 绿（回归锚） |
//! | 客户端只取消响应接收方向（仅 H3） | 上传泵随响应取消停下，且取消发生在流级（连接未被关闭、仍可拨下一条流） | 红 |
//!
//! 「只取消响应接收方向」只对 H3 成立：QUIC 的 STOP_SENDING 只停服务端的响应发送
//! 方向，服务端在下一次 `send_data` 出错时 drop 响应 body。H2 没有对应信号——客户端
//! 单独 drop 响应读端时 h2 只清接收缓冲、不发任何帧（发送半仍开着时推迟
//! RST_STREAM；见 `h2` 的 `Drop for RecvStream`），服务端无从感知，请求方向只能由
//! 请求体 EOF / 出错或整流复位终结。
//!
//! hub 层的确定性单测见 `src/hub/handler.rs`（`stream_one_*`）；本文件补真实传输层
//! drop 响应 body 的路径（H2：响应发完后 hyper 丢弃该流；H3：`send_data` 出错或
//! `finish` 之后）。

// 测试编译单元统一豁免（数据面分配纪律见 crate clippy.toml）
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)] // bd g3cr：测试断言便利豁免（allow-unwrap-in-tests 对 tests/ 目录失效，clippy#13981）；生产禁令不受影响

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
    sync::Notify,
};
use xray_transport::{
    connection::Connection,
    dialer::StreamSettings,
    listener_registry::{ConnHandler, TransportListener},
    sockopt::SocketOptions,
};
use xray_transport_splithttp::{
    client::{DefaultDialerClient, DialTarget},
    config::Config,
    connection::MutexReader,
    dialer::{PacketUpConn, dial_h3_stream_one, dial_stream_one},
    h3_client::H3Conn,
    mux::wrap_xmux_client,
    transport::listen_splithttp,
};

/// 上行载荷（32 KiB）。
const UPLOAD_BYTES: usize = 32 * 1024;
/// 场景一的下行载荷（256 KiB）：非重复字节样式，截断/错序都会被逐字节比对检出。
const DOWNLOAD_BYTES: usize = 256 * 1024;
/// 场景一的下行分块（多帧）。
const DOWNLOAD_CHUNK: usize = 8 * 1024;
/// 场景二先于请求方向终结的响应体。
const EARLY_RESPONSE: &[u8] = b"early-response";
/// 场景三周期下发的下行块。
const DOWNLINK_TICK: &[u8] = b"downlink-tick";
/// 单次方向操作的超时上限。
const OP_TIMEOUT: Duration = Duration::from_secs(15);
/// 「响应终结 ⇒ 上传泵停下」的有界时限。
const PUMP_STOP_TIMEOUT: Duration = Duration::from_secs(5);

fn ensure_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// 非重复字节样式（`i % 251`，251 为质数 ⇒ 不与任何块大小对齐）。
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// rcgen 自签证书（SAN = `name`）→ (cert PEM, key PEM, cert DER 供客户端信任)。
fn self_signed(name: &str) -> (String, String, rustls::pki_types::CertificateDer<'static>) {
    let params = rcgen::CertificateParams::new(vec![name.to_string()]).expect("rcgen params");
    let key_pair = rcgen::KeyPair::generate().expect("rcgen keypair");
    let cert = params.self_signed(&key_pair).expect("rcgen self_signed");
    let der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    (cert.pem(), key_pair.serialize_pem(), der)
}

/// 客户端 rustls 配置（信任自签证书）。
fn client_tls(cert_der: rustls::pki_types::CertificateDer<'static>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add cert to roots");
    rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
}

#[derive(Clone, Copy)]
enum Transport {
    H2,
    H3,
}

/// 客户端拨号句柄（两次 `dial_stream_one` 走同一句柄 ⇒ H3 即同一 QUIC 连接）。
enum Client {
    H2 { client: Arc<DefaultDialerClient>, base_uri: String },
    H3 { conn: Arc<H3Conn>, base_uri: String },
}

impl Client {
    async fn dial_stream_one(&self) -> xray_transport_splithttp::Result<PacketUpConn> {
        match self {
            Self::H2 { client, base_uri } => {
                dial_stream_one(
                    wrap_xmux_client(Arc::clone(client)),
                    base_uri.clone(),
                    String::new(),
                )
                .await
            },
            Self::H3 { conn, base_uri } => {
                dial_h3_stream_one(
                    wrap_xmux_client(Arc::clone(conn)),
                    base_uri.clone(),
                    String::new(),
                )
                .await
            },
        }
    }

    /// 连接级是否已关闭；H2 拨号器不暴露 h2 连接状态 ⇒ `None`。
    fn connection_closed(&self) -> Option<bool> {
        match self {
            Self::H2 { .. } => None,
            Self::H3 { conn, .. } => Some(conn.is_closed()),
        }
    }
}

/// dispatcher 侧观测点。
#[derive(Default)]
struct Obs {
    /// dispatcher 已从上行读到的字节数。
    uploaded: AtomicUsize,
    /// dispatcher 上行读端已终结（EOF 或错误）。
    read_ended: AtomicBool,
    read_end: Notify,
}

/// 测试替身 dispatcher 的行为。
#[derive(Clone, Copy)]
enum Dispatcher {
    /// 读满上行到 EOF 后才下发下行载荷并关下行（请求读完后才写响应）。
    RespondAfterUploadEof,
    /// 读满上行载荷即关下行方向，但继续读上行（响应方向先于请求方向终结）。
    CloseDownlinkThenKeepReading,
    /// 持续读上行并周期写下行（让传输层有机会观测到对端取消响应）。
    KeepWritingWhileReading,
}

struct Session {
    client: Client,
    obs: Arc<Obs>,
    listener: Box<dyn TransportListener>,
}

/// 读上行并累计到 `obs.uploaded`。读端终结（EOF / 错误）返回 `true`；读满 `until`
/// 字节返回 `false`。`read` 可取消安全（`join!` 下无数据丢失）。
async fn read_uplink<R: AsyncRead + Unpin>(uplink: &mut R, obs: &Obs, until: usize) -> bool {
    let mut buf = vec![0u8; 8192];
    while obs.uploaded.load(Ordering::SeqCst) < until {
        match uplink.read(&mut buf).await {
            Ok(0) | Err(_) => return true,
            Ok(n) => {
                obs.uploaded.fetch_add(n, Ordering::SeqCst);
            },
        }
    }
    false
}

/// 测试替身 dispatcher：行为由 `dispatcher` 决定，读端终结时发布 `read_ended`。
fn spawn_dispatcher(conn: Box<dyn Connection>, dispatcher: Dispatcher, obs: Arc<Obs>) {
    tokio::spawn(async move {
        let mut conn = conn;
        match dispatcher {
            Dispatcher::RespondAfterUploadEof => {
                read_uplink(&mut conn, &obs, usize::MAX).await;
                for chunk in pattern(DOWNLOAD_BYTES).chunks(DOWNLOAD_CHUNK) {
                    if conn.write_all(chunk).await.is_err() {
                        break;
                    }
                }
                let _ = conn.shutdown().await;
            },
            Dispatcher::CloseDownlinkThenKeepReading => {
                read_uplink(&mut conn, &obs, UPLOAD_BYTES).await;
                let _ = conn.write_all(EARLY_RESPONSE).await;
                let _ = conn.shutdown().await;
                read_uplink(&mut conn, &obs, usize::MAX).await;
            },
            Dispatcher::KeepWritingWhileReading => {
                // 收发拆半：下行写出错/被背压时，上行读照常被 poll。
                let (mut uplink, mut downlink) = tokio::io::split(conn);
                let ticks = async {
                    let mut tick = tokio::time::interval(Duration::from_millis(20));
                    while downlink.write_all(DOWNLINK_TICK).await.is_ok() {
                        tick.tick().await;
                    }
                };
                tokio::join!(ticks, read_uplink(&mut uplink, &obs, usize::MAX));
            },
        }
        obs.read_ended.store(true, Ordering::SeqCst);
        obs.read_end.notify_one();
    });
}

/// 起一套生产入口服务端（`mode = stream-one`）+ 对应客户端。
///
/// `tag` 进证书 SAN，**每个用例必须唯一**：H3 客户端 TLS 配置按 server name 进程级
/// 复用（`H3Conn::connect_with_quic_params` ⇒ `zero_rtt::shared_client_config`），同名
/// 会复用上一个用例的证书 ⇒ `BadSignature`。
async fn start(transport: Transport, dispatcher: Dispatcher, tag: &str) -> Session {
    ensure_crypto_provider();
    // H2 客户端以 IP 连接（SNI = 127.0.0.1），证书 SAN 同值。
    let server_name = match transport {
        Transport::H2 => "127.0.0.1",
        Transport::H3 => tag,
    };
    let (cert_pem, key_pem, cert_der) = self_signed(server_name);
    let settings = StreamSettings {
        protocol: "splithttp".into(),
        security: "tls".into(),
        transport_json: Some(serde_json::json!({ "path": "/", "mode": "stream-one" })),
        security_json: Some(match transport {
            Transport::H2 => serde_json::json!({ "cert": cert_pem, "key": key_pem }),
            Transport::H3 => serde_json::json!({
                "alpn": ["h3"],
                "certificates": [{ "certificate": cert_pem, "key": key_pem }],
            }),
        }),
        ..Default::default()
    };
    let obs = Arc::new(Obs::default());
    let handler: ConnHandler = {
        let obs = Arc::clone(&obs);
        Arc::new(move |conn| spawn_dispatcher(conn, dispatcher, Arc::clone(&obs)))
    };
    let listener = listen_splithttp(
        "127.0.0.1:0".parse().expect("loopback addr"),
        &settings,
        &SocketOptions::default(),
        handler,
    )
    .await
    .expect("listen_splithttp");
    let addr = listener.local_addr().expect("listener local_addr");

    let config = Arc::new(Config {
        host: format!("127.0.0.1:{}", addr.port()),
        path: "/".into(),
        ..Default::default()
    });
    let base_uri = format!("https://127.0.0.1:{}/", addr.port());
    let client = match transport {
        Transport::H2 => Client::H2 {
            client: Arc::new(DefaultDialerClient::new(
                config,
                client_tls(cert_der),
                DialTarget {
                    host: "127.0.0.1".into(),
                    port: addr.port(),
                    sni: "127.0.0.1".into(),
                    sockopt: Default::default(),
                },
                None,
                None,
                None,
            )),
            base_uri,
        },
        Transport::H3 => Client::H3 {
            conn: H3Conn::connect_with_quic_params(
                config,
                addr,
                server_name,
                client_tls(cert_der),
                None,
                &SocketOptions::default(),
            )
            .await
            .expect("H3Conn::connect_with_quic_params"),
            base_uri,
        },
    };
    Session { client, obs, listener }
}

impl Session {
    /// 拨一条 stream-one（响应头返回才算建连完成）。
    async fn dial(&self) -> PacketUpConn {
        tokio::time::timeout(OP_TIMEOUT, self.client.dial_stream_one())
            .await
            .expect("dial timeout (stream-one response never established)")
            .expect("dial stream-one")
    }

    /// 等 dispatcher 读满 `target` 字节上行（返回实际读到的字节数）。
    async fn wait_uploaded(&self, target: usize) -> usize {
        let deadline = tokio::time::Instant::now() + OP_TIMEOUT;
        while self.obs.uploaded.load(Ordering::SeqCst) < target {
            assert!(
                tokio::time::Instant::now() < deadline,
                "dispatcher 未在 {OP_TIMEOUT:?} 内读满上行（target={target}）"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.obs.uploaded.load(Ordering::SeqCst)
    }

    /// 等 dispatcher 上行读端终结；返回是否在 `within` 内观察到。
    async fn wait_read_ended(&self, within: Duration) -> bool {
        if self.obs.read_ended.load(Ordering::SeqCst) {
            return true;
        }
        tokio::time::timeout(within, self.obs.read_end.notified()).await.is_ok()
    }
}

/// 场景一：上行写端关闭（客户端半关闭）只是**方向性 EOF**——下行必须仍能读满。
async fn uplink_half_close_then_full_download(transport: Transport, tag: &str) {
    let session = start(transport, Dispatcher::RespondAfterUploadEof, tag).await;
    let mut conn = session.dial().await;

    conn.write_all(&pattern(UPLOAD_BYTES)).await.expect("upload write");
    conn.writer.shutdown().await.expect("uplink half-close");

    let mut got = Vec::new();
    tokio::time::timeout(OP_TIMEOUT, conn.reader.read_to_end(&mut got))
        .await
        .expect("downlink must complete after uplink half-close")
        .expect("downlink read");
    assert_eq!(got, pattern(DOWNLOAD_BYTES), "上行半关闭后下行必须完整");
    assert_eq!(
        session.obs.uploaded.load(Ordering::SeqCst),
        UPLOAD_BYTES,
        "dispatcher 必须先读满上行再写响应"
    );
    let _ = session.listener.close();
}

/// 场景二（反向对称）：下行方向先终结（dispatcher 收尾下行、响应读到自然 EOF）只是
/// **方向性半关闭**——上行写端不关、继续上传，dispatcher 必须照常收到，不得被当成
/// 「响应取消」而掐掉。
async fn downlink_closed_first_keeps_uplink_delivering(transport: Transport, tag: &str) {
    let session = start(transport, Dispatcher::CloseDownlinkThenKeepReading, tag).await;
    let mut conn = session.dial().await;

    conn.write_all(&pattern(UPLOAD_BYTES)).await.expect("upload write");
    let mut got = Vec::new();
    tokio::time::timeout(OP_TIMEOUT, conn.reader.read_to_end(&mut got))
        .await
        .expect("downlink must end")
        .expect("downlink read");
    assert_eq!(got, EARLY_RESPONSE, "先终结的响应体必须原样送达");

    // 上行写端保持打开（不 shutdown）：响应已 EOF，后续上行照常送达。
    conn.write_all(&pattern(UPLOAD_BYTES)).await.expect("upload after response EOF");
    assert_eq!(
        session.wait_uploaded(2 * UPLOAD_BYTES).await,
        2 * UPLOAD_BYTES,
        "响应 EOF 后上行必须照常送达 dispatcher（方向性半关闭，不是整连接终结）"
    );
    assert!(session.client.connection_closed().is_none_or(|closed| !closed), "半关闭不得关闭连接");
    drop(conn);
    let _ = session.listener.close();
}

/// 场景三（仅 H3）：客户端只取消响应接收方向（丢弃下行读端、上行写端保持打开）
/// ⇒ 上传泵停下；取消发生在流级——连接未被关闭，且仍可拨下一条 stream-one。
async fn response_cancel_stops_upload_pump(tag: &str) {
    let session = start(Transport::H3, Dispatcher::KeepWritingWhileReading, tag).await;
    let mut conn = session.dial().await;

    conn.write_all(&pattern(UPLOAD_BYTES)).await.expect("upload write");
    assert_eq!(
        session.wait_uploaded(UPLOAD_BYTES).await,
        UPLOAD_BYTES,
        "取消之前服务端必须已在消费上行（上传泵在跑）"
    );

    // 下行读端有两个视图（拷贝视图 + 零拷贝视图）共同持有响应体所有权，两者都
    // 丢弃才会 drop 响应流。上行写端 `conn.writer` 保持打开。
    let mut conn = conn.into_sync_reader();
    drop(Connection::frozen_reader(&mut conn));
    let copy_view = std::mem::replace(
        &mut conn.reader,
        MutexReader::new(Box::new(tokio::io::empty()) as Box<dyn AsyncRead + Send + Unpin>),
    );
    drop(copy_view);

    assert!(
        session.wait_read_ended(PUMP_STOP_TIMEOUT).await,
        "响应接收方向已取消而上传泵仍滞留：dispatcher 读端未在 {PUMP_STOP_TIMEOUT:?} 内收到 EOF"
    );
    let closed = session.client.connection_closed().expect("H3 客户端必须暴露 QUIC 连接状态");
    assert!(!closed, "只取消了响应方向：QUIC 连接不得被关闭（流级取消）");
    drop(conn);
    drop(session.dial().await);
    let _ = session.listener.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_stream_one_uplink_half_close_then_full_download() {
    uplink_half_close_then_full_download(Transport::H2, "h2-half-close").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_stream_one_uplink_half_close_then_full_download() {
    uplink_half_close_then_full_download(Transport::H3, "h3-half-close").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_stream_one_downlink_closed_first_keeps_uplink_delivering() {
    downlink_closed_first_keeps_uplink_delivering(Transport::H2, "h2-downlink-first").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_stream_one_downlink_closed_first_keeps_uplink_delivering() {
    downlink_closed_first_keeps_uplink_delivering(Transport::H3, "h3-downlink-first").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_stream_one_response_cancel_stops_upload_pump() {
    response_cancel_stops_upload_pump("h3-response-cancel").await;
}
