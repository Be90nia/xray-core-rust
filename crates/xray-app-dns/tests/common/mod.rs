//! DoQ 连接复用测试/benchmark 共用夹具：计数型 fake DoQ server（ALPN doq + 逐流并发）。
//!
//! 记录 accepted connections / streams / handshake attempts / closed connections，
//! 并校验 ALPN、2B 大端长度帧与 DNS 报文；可按配置注入握手/应答延迟、远端关闭、
//! ID 错配/零长度/截断响应、首流挂起等行为。

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "测试夹具：mock 服务端 unwrap + 测试专用 spawn；各测试目标只消费所需子集"
)]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{RData, Record, RecordType, rdata},
};
use quinn::{
    Endpoint, RecvStream, SendStream, ServerConfig as QuinnServerConfig,
    crypto::rustls::{HandshakeData, QuicServerConfig},
};
use tokio_rustls::rustls::{
    ClientConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use xray_app_dns::{
    cache_controller::CacheController,
    config::IpOption,
    dial::SystemHostResolver,
    nameserver::{cached::QueryOutcome, quic::DoqNameServer},
};
use xray_common::net::{address::Address, destination::Destination, port::Port};

pub const DOQ_ALPN: &[u8] = b"doq";
pub const A_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 7);
pub const AAAA_IP: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);

pub fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn v4_only() -> IpOption {
    IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false }
}

pub fn dual() -> IpOption {
    IpOption { ipv4_enable: true, ipv6_enable: true, fake_enable: false }
}

pub fn udp_dest(addr: SocketAddr) -> Destination {
    Destination::udp(Address::from(addr.ip()), Port::new(addr.port()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyMode {
    Normal,
    IdMismatch,
    ZeroLength,
    Truncated,
}

#[derive(Clone)]
pub struct FakeConfig {
    pub alpn: Vec<u8>,
    pub reply: ReplyMode,
    pub handshake_delay: Duration,
    pub stall_first_handshake: Duration,
    pub response_delay: Duration,
    pub response_delay_after_first: Option<Duration>,
    pub close_first_conn_after_streams: Option<usize>,
    pub close_first_conn_delay: Duration,
    pub hang_first_stream: bool,
}

impl Default for FakeConfig {
    fn default() -> Self {
        Self {
            alpn: DOQ_ALPN.to_vec(),
            reply: ReplyMode::Normal,
            handshake_delay: Duration::ZERO,
            stall_first_handshake: Duration::ZERO,
            response_delay: Duration::ZERO,
            response_delay_after_first: None,
            close_first_conn_after_streams: None,
            close_first_conn_delay: Duration::ZERO,
            hang_first_stream: false,
        }
    }
}

pub struct FakeServer {
    pub addr: SocketAddr,
    pub tls: Arc<ClientConfig>,
    pub conns: Arc<AtomicUsize>,
    pub streams: Arc<AtomicUsize>,
    pub incoming_attempts: Arc<AtomicUsize>,
    pub requests_read: Arc<AtomicUsize>,
    pub closed_conns: Arc<AtomicUsize>,
    failures: Arc<Mutex<Vec<String>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl FakeServer {
    pub fn assert_no_failures(&self) {
        let failures = self.failures.lock().unwrap();
        assert!(failures.is_empty(), "fake DoQ server validation failures: {:?}", *failures);
    }
}

pub fn make_ns(server: &FakeServer, timeout: Duration) -> Arc<DoqNameServer> {
    Arc::new(DoqNameServer::new(
        udp_dest(server.addr),
        "localhost".to_string(),
        Arc::clone(&server.tls),
        Arc::new(CacheController::new("doq-reuse-test", true, false, 0, 0)),
        Vec::new(),
        timeout,
        Arc::new(SystemHostResolver),
    ))
}

pub fn assert_v4_ok(outcome: &QueryOutcome, label: &str) {
    assert!(outcome.errors.is_empty(), "{label}: unexpected errors: {:?}", outcome.errors);
    let rec = outcome.rec_v4.as_ref().unwrap_or_else(|| panic!("{label}: missing A record"));
    assert_eq!(rec.ips, vec![IpAddr::V4(A_IP)], "{label}: wrong A record");
}

pub async fn wait_until(label: &str, timeout: Duration, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// 启动计数型 fake DoQ server。
pub async fn spawn_fake_server(cfg: FakeConfig) -> FakeServer {
    ensure_crypto_provider();
    let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = cert_params.self_signed(&key_pair).unwrap();
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();
    let key = PrivateKeyDer::try_from(key_der).unwrap();

    let mut server_config = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
        .unwrap();
    server_config.alpn_protocols = vec![cfg.alpn.clone()];
    let quic = QuicServerConfig::try_from(Arc::new(server_config)).unwrap();
    let endpoint = Endpoint::server(
        QuinnServerConfig::with_crypto(Arc::new(quic)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();

    let conns = Arc::new(AtomicUsize::new(0));
    let streams = Arc::new(AtomicUsize::new(0));
    let incoming_attempts = Arc::new(AtomicUsize::new(0));
    let requests_read = Arc::new(AtomicUsize::new(0));
    let closed_conns = Arc::new(AtomicUsize::new(0));
    let failures = Arc::new(Mutex::new(Vec::new()));

    let cfg_srv = cfg.clone();
    let conns_srv = Arc::clone(&conns);
    let streams_srv = Arc::clone(&streams);
    let incoming_srv = Arc::clone(&incoming_attempts);
    let requests_srv = Arc::clone(&requests_read);
    let closed_srv = Arc::clone(&closed_conns);
    let failures_srv = Arc::clone(&failures);

    let handle = xray_common::testing::spawn("fake-doq-server", async move {
        let mut conn_idx = 0usize;
        while let Some(incoming) = endpoint.accept().await {
            let idx = conn_idx;
            conn_idx += 1;
            incoming_srv.fetch_add(1, Ordering::SeqCst);

            let cfg = cfg_srv.clone();
            let conns = Arc::clone(&conns_srv);
            let streams = Arc::clone(&streams_srv);
            let requests_read = Arc::clone(&requests_srv);
            let closed_conns = Arc::clone(&closed_srv);
            let failures = Arc::clone(&failures_srv);

            xray_common::testing::spawn("fake-doq-conn", async move {
                if idx == 0 && !cfg.stall_first_handshake.is_zero() {
                    tokio::time::sleep(cfg.stall_first_handshake).await;
                }
                if !cfg.handshake_delay.is_zero() {
                    tokio::time::sleep(cfg.handshake_delay).await;
                }
                let Ok(conn) = incoming.await else {
                    return;
                };
                if cfg.alpn.as_slice() == DOQ_ALPN {
                    let proto = conn
                        .handshake_data()
                        .and_then(|d| d.downcast::<HandshakeData>().ok())
                        .and_then(|d| d.protocol);
                    if proto.as_deref() != Some(DOQ_ALPN) {
                        failures
                            .lock()
                            .unwrap()
                            .push(format!("negotiated ALPN {proto:?}, want doq"));
                    }
                }
                conns.fetch_add(1, Ordering::SeqCst);

                {
                    let conn_watch = conn.clone();
                    let closed = Arc::clone(&closed_conns);
                    xray_common::testing::spawn("fake-doq-conn-closed", async move {
                        let _ = conn_watch.closed().await;
                        closed.fetch_add(1, Ordering::SeqCst);
                    });
                }

                let mut stream_idx = 0usize;
                while let Ok((send, recv)) = conn.accept_bi().await {
                    stream_idx += 1;
                    streams.fetch_add(1, Ordering::SeqCst);
                    let close_after = cfg
                        .close_first_conn_after_streams
                        .is_some_and(|n| idx == 0 && stream_idx >= n);
                    let hang = cfg.hang_first_stream && idx == 0 && stream_idx == 1;
                    let ctx = StreamCtx {
                        cfg: cfg.clone(),
                        conn_idx: idx,
                        close_after,
                        hang,
                        conn: conn.clone(),
                        requests_read: Arc::clone(&requests_read),
                    };
                    let failures = Arc::clone(&failures);
                    xray_common::testing::spawn("fake-doq-stream", async move {
                        if let Err(e) = handle_stream(send, recv, ctx).await {
                            failures.lock().unwrap().push(e);
                        }
                    });
                }
            });
        }
    });

    let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
    root_store.add(CertificateDer::from(cert_der)).unwrap();
    let tls =
        Arc::new(ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth());

    FakeServer {
        addr,
        tls,
        conns,
        streams,
        incoming_attempts,
        requests_read,
        closed_conns,
        failures,
        handle,
    }
}

struct StreamCtx {
    cfg: FakeConfig,
    conn_idx: usize,
    close_after: bool,
    hang: bool,
    conn: quinn::Connection,
    requests_read: Arc<AtomicUsize>,
}

fn make_response(id: u16, query: &Message) -> Vec<u8> {
    let q = query.queries.first().unwrap();
    let name = q.name().clone();
    let qtype = q.query_type();
    let mut msg = Message::new(id, MessageType::Response, OpCode::Query);
    msg.add_query(Query::query(name.clone(), qtype));
    let answer = match qtype {
        RecordType::AAAA => Record::from_rdata(name, 60, RData::AAAA(rdata::AAAA(AAAA_IP))),
        _ => Record::from_rdata(name, 60, RData::A(rdata::A(A_IP))),
    };
    msg.add_answer(answer);
    msg.to_vec().unwrap()
}

async fn write_frame(send: &mut SendStream, payload: &[u8]) -> Result<(), String> {
    let len = u16::try_from(payload.len()).map_err(|e| e.to_string())?.to_be_bytes();
    send.write_all(&len).await.map_err(|e| e.to_string())?;
    send.write_all(payload).await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn handle_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    ctx: StreamCtx,
) -> Result<(), String> {
    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf).await.map_err(|e| format!("read 2B length prefix: {e}"))?;
    let frame_len = usize::from(u16::from_be_bytes(len_buf));
    let mut query_buf = vec![0u8; frame_len];
    recv.read_exact(&mut query_buf)
        .await
        .map_err(|e| format!("read query payload ({frame_len}B): {e}"))?;
    let query = Message::from_vec(&query_buf).map_err(|e| format!("query not DNS wire: {e}"))?;
    if query.queries.is_empty() {
        return Err("query has no question".to_string());
    }
    ctx.requests_read.fetch_add(1, Ordering::SeqCst);

    if ctx.hang {
        let _ = ctx.conn.closed().await;
        return Ok(());
    }

    let delay = if ctx.conn_idx == 0 {
        ctx.cfg.response_delay
    } else {
        ctx.cfg.response_delay_after_first.unwrap_or(ctx.cfg.response_delay)
    };
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }

    match ctx.cfg.reply {
        ReplyMode::ZeroLength => {
            let _ = send.write_all(&[0u8, 0u8]).await;
            let _ = send.finish();
        },
        ReplyMode::IdMismatch => {
            let resp = make_response(query.metadata.id.wrapping_add(1), &query);
            let _ = write_frame(&mut send, &resp).await;
            let _ = send.finish();
        },
        ReplyMode::Truncated => {
            let resp = make_response(query.metadata.id, &query);
            let declared = u16::try_from(resp.len()).unwrap().to_be_bytes();
            let _ = send.write_all(&declared).await;
            let _ = send.write_all(&resp[..resp.len() / 2]).await;
            let _ = send.finish();
        },
        ReplyMode::Normal => {
            let resp = make_response(query.metadata.id, &query);
            let _ = write_frame(&mut send, &resp).await;
            let _ = send.finish();
        },
    }

    if ctx.close_after {
        tokio::time::sleep(ctx.cfg.close_first_conn_delay).await;
        ctx.conn.close(0u32.into(), b"fake-server-close-first-conn");
    }
    Ok(())
}
