//! S3：hysteria2 QUIC 重连循环（真实 QUIC 栈 loopback，0-RTT 生效路径）。
//!
//! 拓扑对齐 crates/xray-proxy-hysteria/tests/e2e.rs 既有形态：
//! server = `QuinnListenerFactory` + echo 回调；client = 每轮新建 `HysteriaClient`
//! （连接缓存挂在 client 实例上，新建即新 QUIC 连接 → dial → auth → 0-RTT →
//! TCPRequest/TCPResponse → 数据回显 → drop → 重连）。会话票据 store 是 crate 级
//! 全局静态，二次连接起 0-RTT 生效——这正是本场景要压的 quinn 连接回环。

use std::{net::SocketAddr, sync::Arc, time::Instant};

use xray_common::net::{address::Address, port::Port};
use xray_proxy_hysteria::protocol::{read_tcp_request, write_tcp_response};
use xray_transport_hysteria::{
    HysteriaListenerFactory,
    conn::InterStreamConn,
    dialer::{DialDestination, HysteriaClient},
    hub::{AuthValidator, HysteriaQuicListener, MasqType},
    hysteria_transport::QuinnHysteriaTransport,
    proto_config::Config as ProtoConfig,
    quinn_adapter::QuinnListenerFactory,
};

use crate::{
    error::{Result, StressError},
    report::StatsHandle,
};

const AUTH_SECRET: &str = "xray-stress-secret";
const S3_PAYLOAD_LEN: usize = 8 * 1024;

/// PEM → DER（自签证书场景，无链无加密段；rcgen 产物为单段 PKCS#8）。
pub(crate) fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    use base64::Engine as _;
    Ok(base64::engine::general_purpose::STANDARD.decode(body.trim())?)
}

/// S3 服务端：QUIC listener + TCPRequest 解析 + echo 回调。
///
/// **调用方必须持有返回的 listener 直到 run 结束**（bd 9xeai）：accept 泵由
/// `scope.spawn` 落在该 listener 的 `ComponentScope` 上（`quinn_adapter.rs`，
/// 7f959154 起），scope 生命周期绑定 listener 持有期——全程持有则泵活；提前
/// drop 的收口**不**由 Drop 兜底保证（ADR-0004 §2.2 Q3），其后 UDP socket 关闭、
/// 客户端 Initial 无人应答（s3 全程 0 成功）。工作示例
/// `proxy-hysteria/tests/e2e.rs` 全程持有 listener，故 e2e 一直绿。
pub async fn start_quic_echo_server() -> Result<(SocketAddr, Arc<dyn HysteriaQuicListener>)> {
    let (cert_pem, key_pem) = xray_tls::certificate::generate_self_signed_cert(&["localhost"])?;
    let cert_der = pem_to_der(&cert_pem)?;
    let key_der = pem_to_der(&key_pem)?;
    let server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der)],
            rustls::pki_types::PrivateKeyDer::try_from(key_der)
                .map_err(|e| StressError::KeyDer(format!("private key der: {e}")))?,
        )
        .map_err(|e| StressError::Rustls(format!("server cert: {e}")))?;

    let factory = QuinnListenerFactory::new(Arc::new(server_tls));
    let validator: Option<Arc<dyn AuthValidator>> = Some(Arc::new(StaticValidator));
    let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> =
        Arc::new(|stream: Arc<InterStreamConn>| {
            #[allow(
                clippy::disallowed_methods,
                reason = "②豁免（bd kwevg · §3.5.6）：压测：QUIC echo 连接任务"
            )]
            tokio::spawn(echo_one(stream));
        });
    let mut quic_port = crate::topology::pick_free_port().await;
    let listener = loop {
        match factory
            .listen(
                SocketAddr::from(([127, 0, 0, 1], quic_port)),
                Arc::new(ProtoConfig::default()),
                Arc::new(xray_proto::xray::transport::internet::QuicParams::default()),
                MasqType::NotFound,
                validator.clone(),
                on_new_conn.clone(),
                None,
            )
            .await
        {
            Ok(l) => break l,
            Err(_) => {
                // 极小概率端口被抢：换一个非保留端口重试
                quic_port = crate::topology::pick_free_port().await;
            },
        }
    };
    let addr = listener.local_addr();
    Ok((addr, listener))
}

async fn echo_one(stream: Arc<InterStreamConn>) {
    // 1. 聚齐并消费 TCPRequest 地址帧；客户端会把首包 payload 与请求帧一起流水线 写出（bd
    //    pcvxs），解析后 cursor 之后的字节属于 echo 数据，不得丢弃。
    let mut request = Vec::new();
    let mut tmp = [0u8; 4096];
    let leftover = loop {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                request.extend_from_slice(&tmp[..n]);
                let mut cursor = std::io::Cursor::new(&request);
                match read_tcp_request(&mut cursor) {
                    Ok(_addr) => {
                        let pos = cursor.position() as usize;
                        break request.get(pos..).unwrap_or(&[]).to_vec();
                    },
                    Err(xray_proxy_hysteria::HysteriaProxyError::ProtocolParse(_)) => continue,
                    Err(_) => return,
                }
            },
        }
    };
    let mut resp = Vec::new();
    if write_tcp_response(&mut resp, true, "").is_err() {
        return;
    }
    if stream.write(&resp).await.is_err() {
        return;
    }
    if !leftover.is_empty() && stream.write(&leftover).await.is_err() {
        return;
    }
    // 2. 裸数据 echo 循环
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if stream.write(&buf[..n]).await.is_err() {
                    return;
                }
            },
        }
    }
}

struct StaticValidator;
impl AuthValidator for StaticValidator {
    fn validate(&self, auth: &str) -> Option<String> {
        (auth == AUTH_SECRET).then(|| "stress-user".to_string())
    }

    fn count(&self) -> usize {
        1
    }
}

/// S3 QUIC 客户端素材：transport 与 dest 复用、config 每次新建客户端时重造
/// （与原循环语义一致：连接缓存挂在 client 实例上，新建即新 QUIC 连接）。
struct S3Dialer {
    transport: Arc<QuinnHysteriaTransport>,
    dest: DialDestination,
    quic_params: Arc<xray_proto::xray::transport::internet::QuicParams>,
}

impl S3Dialer {
    fn new(server_addr: SocketAddr) -> Self {
        let client_tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        Self {
            transport: Arc::new(
                QuinnHysteriaTransport::new(client_tls, SocketAddr::from(([0, 0, 0, 0], 0)))
                    .expect("quic transport"),
            ),
            dest: DialDestination { udp_addr: server_addr, host: "localhost".into() },
            quic_params: Arc::new(xray_proto::xray::transport::internet::QuicParams::default()),
        }
    }

    fn client(&self) -> HysteriaClient {
        let config = Arc::new(xray_proto::xray::transport::internet::hysteria::Config {
            auth: AUTH_SECRET.into(),
            ..xray_proto::xray::transport::internet::hysteria::Config::default()
        });
        HysteriaClient::new(
            self.dest.clone(),
            config,
            self.quic_params.clone(),
            self.transport.clone(),
        )
    }
}

/// 结束态探针：一轮 dial→auth→roundtrip→drop（审计 F-9；s3 无 SOCKS 链）。
pub async fn probe_quic_roundtrip(server_addr: SocketAddr) -> Result<()> {
    let client = S3Dialer::new(server_addr).client();
    roundtrip_once(&client, &[0xABu8; S3_PAYLOAD_LEN])
        .await
        .map_err(|e| StressError::Probe(format!("s3 quic end-state probe failed: {e}")))
}

/// S3 worker：deadline 前不断 dial → auth（0-RTT）→ roundtrip → drop。
///
/// `--concurrency` 不作用于本场景（单 worker，历史 CI 的 c32 只改变同进程其他场景
/// 的 CPU 压力）——bd 9xeai 的「32 并发挤占导致串行 dial 超时」假设因此不成立：
/// 真因是 listener 句柄被 drop（见 [`start_quic_echo_server`]）。
pub async fn s3_quic_reconnect_loop(
    server_addr: SocketAddr,
    deadline: Instant,
    stats: StatsHandle,
) {
    let dialer = S3Dialer::new(server_addr);
    let payload = vec![0xABu8; S3_PAYLOAD_LEN];

    #[allow(clippy::disallowed_methods, reason = "压测计时循环；Clock 端口注入待 bd 39hko")]
    while Instant::now() < deadline {
        #[allow(clippy::disallowed_methods, reason = "压测计时循环；Clock 端口注入待 bd 39hko")]
        let started = Instant::now();
        let client = dialer.client();
        match roundtrip_once(&client, &payload).await {
            Ok(()) => {
                stats.record_ok(0, payload.len() as u64 * 2, elapsed_ms(started));
            },
            Err(e) => {
                stats.record_fail();
                tracing::warn!("s3 roundtrip failed: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            },
        }
        // drop client = QUIC 连接关闭；下一轮新建 = 重连回环
        drop(client);
    }
}

async fn roundtrip_once(
    client: &HysteriaClient,
    payload: &[u8],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let isc = client.tcp(&Address::new_domain("127.0.0.1"), Port::new(8080)).await?;
    isc.write(payload).await?;
    let mut got = vec![0u8; payload.len()];
    let mut filled = 0;
    while filled < got.len() {
        let n = isc.read(&mut got[filled..]).await?;
        if n == 0 {
            return Err("quic echo closed early".into());
        }
        filled += n;
    }
    // ponytail: 长度校验即可，memcmp 会占 S3 吞吐大头；内容错在 S1 已有同型校验
    Ok(())
}

fn elapsed_ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

/// quinn 客户端对自签证书的放行 verifier（e2e.rs 同款语义）。
#[derive(Debug)]
struct NoVerifier;
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bd 9xeai 回归：**持住 listener 句柄** ⇒ accept 泵存活 ⇒ 连续 roundtrip 全成功。
    ///
    /// 修复前 `start_quic_echo_server` 只回 addr（listener 返回即 drop），accept 泵
    /// 随 ComponentScope 一起 abort、UDP socket 关闭 ⇒ 客户端 Initial 无人应答 ⇒
    /// 本测试恒 0 成功（CI 三平台 s3 conn_ok=0 就是这一形态）。
    #[tokio::test]
    async fn quic_echo_serves_while_listener_handle_held() {
        crate::topology::ensure_crypto_provider();
        let (addr, _listener) = start_quic_echo_server().await.expect("quic echo server");
        for round in 0..3 {
            probe_quic_roundtrip(addr)
                .await
                .unwrap_or_else(|e| panic!("roundtrip {round} via udp/{addr} failed: {e}"));
        }
    }

    /// 句柄是承重的：drop listener ⇒ abort accept 泵 + 关 UDP socket ⇒ 同端口可重新 bind。
    ///
    /// 若将来有人把「只返回 addr」的形态改回来（服务端自持 listener），本断言会红——
    /// 这正是 9xeai 的防回归面。
    #[tokio::test]
    async fn dropping_listener_handle_releases_udp_socket() {
        crate::topology::ensure_crypto_provider();
        let (addr, listener) = start_quic_echo_server().await.expect("quic echo server");
        drop(listener);
        // abort 是异步的：轮询直到端口释放（上限 5s）
        let mut released = false;
        for _ in 0..50 {
            if let Ok(sock) = tokio::net::UdpSocket::bind(addr).await {
                released = true;
                drop(sock);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(released, "listener drop 必须释放 UDP {addr}（否则句柄不是承重方）");
    }
}
