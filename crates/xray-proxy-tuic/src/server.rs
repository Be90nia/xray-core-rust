//! TUIC v5 mock server（切片1：TCP relay + 切片2：UDP relay）。
//!
//! Mock 行为：
//! 1. 自签 TLS 证书（rcgen）
//! 2. quinn Endpoint::server 监听，ALPN 协商 h3 + tuic
//! 3. accept_uni → Authenticate 校验 token（export_keying_material）
//! 4. accept_bi → Connect → tokio TCP dial 目标 → 双向 copy（true relay）
//! 5. UDP Packet：quic 模式经 uni stream（spec 同模 open_uni 回包）、 native 模式经 QUIC DATAGRAM →
//!    per-assoc UDP 会话表（bd 1ur/7ry）， Dissociate 销毁会话

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use skeleton_infra::fx::FxScope;
use tokio::io::AsyncWriteExt as _;
use uuid::Uuid;
use xray_app_dispatcher::{DispatchHandler, UdpDispatchSession};
use xray_common::net::{address::Address as XAddress, destination::Destination, port::Port};
use xray_frame::LogFacade;

use crate::{
    error::{Result, TuicError},
    protocol::{
        Address, Command, Packet,
        command::{TOKEN_LEN, type_code},
    },
    udp::{quinn_read_exact_err, read_packet_payload},
};

/// mock server 诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目
/// 工具链上 `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶
/// 三形态实测无效），迁移为唯一关红路径。域 = "tuic"，target 为
/// `xray_frame::tuic`，emit 过 mask_secrets。只在连接/relay/解析错误与 UDP
/// 丢包分支发射（mock 面，非生产 server；udp_assoc 泵循环外取一次引用，
/// 坑约束⑫热路径零每包开销）。
static SERVER_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("tuic", vec![]));

/// 自签证书产物（仅 mock 用）。
struct TlsCert {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
}

fn gen_self_signed(server_name: &str) -> std::result::Result<TlsCert, rcgen::Error> {
    let mut params = CertificateParams::new(vec![server_name.to_string()])?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, server_name);
    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    Ok(TlsCert { cert_der: cert.der().to_vec(), key_der: key_pair.serialize_der() })
}

/// TUIC mock server。用于 loopback 测试，**不是生产 server**。
///
/// 支持切片1（TCP relay）与切片2（UDP relay，bi-stream 模式）。
pub struct TuicMockServer {
    endpoint: quinn::Endpoint,
    /// 可接受的身份集合（UUID + 口令）——多身份场景用（GH #24）。
    identities: Vec<(Uuid, String)>,
    cert_der: Vec<u8>,
    /// 已 accept 的 QUIC 连接数（复用断言用：`run()` 消费 self 后仍可读）。
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    /// 收到的 `Authenticate` 帧计数（**含二次认证**——协议误用须可观测，GH #24）。
    auth_count: Arc<std::sync::atomic::AtomicUsize>,
    /// 组件内自持托管 scope（B6，bd t975）：accept/per-conn/per-flow/UDP 会话
    /// 任务统一经此 spawn；scope 随 server 释放兜底 abort，不接 close。
    fx: Arc<FxScope>,
    /// UDP assoc 会话准入预算（bd y7z1v）：跨本 server 全部连接共享一本账。
    assoc_budget: Arc<UdpAssocBudget>,
}

impl TuicMockServer {
    /// 绑定 + 配置 TLS。返回 `(server, cert_der)`，cert_der 用于客户端 trust store。
    pub async fn bind(
        listen: SocketAddr,
        server_name: &str,
        uuid: Uuid,
        password: String,
    ) -> Result<(Self, Vec<u8>)> {
        Self::bind_multi(listen, server_name, vec![(uuid, password)]).await
    }

    /// 同 [`Self::bind`]，但接受**多个**身份（GH #24：不同 UUID/口令必须是
    /// 独立的已认证连接）。
    pub async fn bind_multi(
        listen: SocketAddr,
        server_name: &str,
        identities: Vec<(Uuid, String)>,
    ) -> Result<(Self, Vec<u8>)> {
        xray_common::ensure_default_crypto_provider();

        let tls = gen_self_signed(server_name).map_err(|e| {
            TuicError::Io(std::io::Error::other(format!("rcgen self-signed failed: {e}")))
        })?;

        let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(tls.key_der.clone()),
        );
        let cert_chain = vec![rustls::pki_types::CertificateDer::from(tls.cert_der.clone())];

        let mut server_crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)?;
        server_crypto.alpn_protocols = vec![b"h3".to_vec(), b"tuic".to_vec()];

        let quic_server_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)
            .map_err(|e| {
                TuicError::Io(std::io::Error::other(format!("quinn rustls convert: {e}")))
            })?;
        let server_crypto_arc = Arc::new(quic_server_cfg);

        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(crate::client::TUIC_DATAGRAM_RECV_BUFFER));
        let mut server_cfg = quinn::ServerConfig::with_crypto(server_crypto_arc);
        server_cfg.transport_config(Arc::new(transport));

        let std_sock = xray_transport::sockopt::bind_udp_endpoint(listen, &Default::default())?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )?;

        Ok((
            Self {
                endpoint,
                identities,
                cert_der: tls.cert_der.clone(),
                accepted: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                auth_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                fx: Arc::new(FxScope::new()),
                assoc_budget: Arc::new(UdpAssocBudget::for_component()),
            },
            tls.cert_der,
        ))
    }

    /// 监听地址。
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr().expect("local_addr")
    }

    /// 自签证书 DER（客户端 trust store 用）。
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// 关闭 endpoint。
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"");
    }

    /// 已 accept 的 QUIC 连接数句柄（`run()` 消费 self 后仍可读）。
    #[must_use]
    pub fn accepted_connections(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        Arc::clone(&self.accepted)
    }

    /// 收到的 `Authenticate` 帧计数句柄（`run()` 消费 self 后仍可读）。
    ///
    /// 计数含**二次认证**——复用已认证连接时再发 `Authenticate` 是协议误用
    /// （GH #24），该计数让「不得二次认证」可断言。
    #[must_use]
    pub fn auth_count(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        Arc::clone(&self.auth_count)
    }

    /// 运行 accept loop（TCP + UDP relay）。
    pub async fn run(self) -> Result<()> {
        let identities = self.identities.clone();
        let accepted = Arc::clone(&self.accepted);
        let auth_count = Arc::clone(&self.auth_count);
        // B6（bd t975）：per-conn 任务经组件自持 scope 托管（接收者与被捕获
        // 绑定分离，规避 E0505；scope 随 server 释放兜底 abort）。
        let fx = Arc::clone(&self.fx);
        let budget = Arc::clone(&self.assoc_budget);
        loop {
            let incoming = self.endpoint.accept().await;
            let Some(incoming) = incoming else {
                break;
            };
            accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let ids = identities.clone();
            let auth_count = Arc::clone(&auth_count);
            let fx_task = Arc::clone(&fx);
            let budget = Arc::clone(&budget);
            // 每连接 spawn 前先收割（bd 86i4h 阶段2）：条目不随累计连接数增长。
            // 拒发（bd 4l6c6）：计数 + 留痕；连接随 future 丢弃回收。
            if xray_frame::compat::spawn_reaping_graceful(
                &fx,
                &SERVER_LOG,
                "tuic mock conn",
                async move {
                    if let Err(e) =
                        handle_connection(incoming, &ids, &auth_count, &fx_task, &budget).await
                    {
                        SERVER_LOG.warn(format!("tuic mock server connection error: {e:?}"));
                    }
                },
            )
            .is_none()
            {
                continue;
            }
        }
        Ok(())
    }
}

async fn handle_connection(
    incoming: quinn::Incoming,
    identities: &[(Uuid, String)],
    auth_count: &std::sync::atomic::AtomicUsize,
    fx: &Arc<FxScope>,
    assoc_budget: &Arc<UdpAssocBudget>,
) -> Result<()> {
    let conn = incoming.await?;

    // 生成各身份的 expected_token (对齐官方 tuic v5: label=UUID 16字节)
    let mut expected: Vec<([u8; 16], [u8; TOKEN_LEN])> = Vec::with_capacity(identities.len());
    for (uuid, password) in identities {
        let mut token = [0u8; TOKEN_LEN];
        conn.export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
            .map_err(|_| TuicError::KeyingMaterialExport)?;
        expected.push((*uuid.as_bytes(), token));
    }
    // accept_uni 读 Authenticate
    let mut uni = conn.accept_uni().await?;
    let cmd = read_authenticate(&mut uni).await?;
    auth_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    match cmd {
        crate::protocol::Command::Authenticate { uuid_bytes, token } => {
            let ok = expected
                .iter()
                .any(|(uuid, expected_token)| *uuid == uuid_bytes && *expected_token == token);
            if !ok {
                conn.close(1u32.into(), b"auth failed");
                return Err(TuicError::Io(std::io::Error::other("auth failed")));
            }
        },
        _ => {
            return Err(TuicError::Io(std::io::Error::other(
                "first uni stream must be Authenticate",
            )));
        },
    }

    // accept_bi + accept_uni + read_datagram 三路循环（bd 8hb + 7ry/1ur）：
    // Heartbeat/Dissociate 走 uni stream；UDP 包可走 bi-stream（quic 模式）
    // 或 QUIC DATAGRAM（native 模式，spec：datagram 承载完整 Packet 命令帧）。
    let mut udp_table = UdpAssocTable::new(None, Arc::clone(fx), Arc::clone(assoc_budget));
    loop {
        tokio::select! {
            bi = conn.accept_bi() => {
                let (send_bi, recv_bi) = match bi {
                    Ok(p) => p,
                    Err(quinn::ConnectionError::ApplicationClosed(_)) => break,
                    Err(e) => return Err(e.into()),
                };
                handle_bi_frame(send_bi, recv_bi, fx).await;
            }
            uni = conn.accept_uni() => {
                let uni = match uni {
                    Ok(u) => u,
                    Err(quinn::ConnectionError::ApplicationClosed(_)) => break,
                    Err(e) => return Err(e.into()),
                };
                handle_incoming_uni(uni, &conn, &mut udp_table, "tuic server", Some(auth_count)).await;
            }
            dg = conn.read_datagram() => {
                match dg {
                    Ok(dg) => handle_datagram(&dg, &conn, &mut udp_table),
                    Err(e) => {
                        SERVER_LOG.debug(format!("tuic server: datagram read: {e:?}"));
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

/// 处理一个 QUIC DATAGRAM（native UDP 模式，bd 7ry）。
///
/// spec：datagram 承载完整命令帧（VER + TYPE + 负载）；Packet 路由到
/// assoc 会话并以 datagram 模式回写，Heartbeat 等保活命令忽略。
fn handle_datagram(dg: &bytes::Bytes, conn: &quinn::Connection, table: &mut UdpAssocTable) {
    let log = &*SERVER_LOG;
    let mut cursor = &dg[..];
    match crate::protocol::parse_header(&mut cursor) {
        Ok(t) if t == type_code::PACKET => match Packet::read_payload(&mut cursor) {
            // 容量的 typed 拒绝已在表内限频 WARN + 计数（bd y7z1v），此处无额外动作
            Ok(pkt) => {
                let _ = table.handle_packet(pkt, ReplySink::Dgram(conn.clone()));
            },
            Err(e) => log.debug(format!("tuic server: datagram packet parse: {e:?}")),
        },
        Ok(_) => {}, // Heartbeat 可走 datagram（spec），保活语义无需处理
        Err(e) => log.debug(format!("tuic server: datagram header: {e:?}")),
    }
}

/// 处理一条 bi stream：读 Connect 帧并 spawn relay。
///
/// spec：bi stream 只承载 Connect（Packet 走 uni/datagram，票 d1zr）。
async fn handle_bi_frame(
    send_bi: quinn::SendStream,
    recv_bi: quinn::RecvStream,
    fx: &Arc<FxScope>,
) {
    // bd irtg9：同 [`handle_incoming_uni`]——本函数在 connection 级 select! 的 arm body
    // 内联 await，Connect 帧读必须有硬超时，否则半开 bi 流冻结整连接。
    let frame = match tokio::time::timeout(FRAME_READ_TIMEOUT, read_frame_from_recv(recv_bi, 256))
        .await
    {
        Ok(r) => r,
        Err(_) => {
            SERVER_LOG.debug(format!(
                "tuic server: bi Connect frame read timeout ({FRAME_READ_TIMEOUT:?}), dropping stream"
            ));
            return;
        },
    };
    match frame {
        Ok((Command::Connect(addr), recv_bi, initial_bytes)) => {
            let Some(target) = addr_to_socket_addr(&addr) else {
                SERVER_LOG.warn(format!("tuic server: addr not ip literal: {addr:?}"));
                return;
            };
            // B6（bd t975）：per-flow relay 任务经组件自持 scope 托管。
            // 每 relay spawn 前先收割（bd 86i4h 阶段2）：条目不随流数增长。
            let fx_relay = Arc::clone(fx);
            // 拒发（bd 4l6c6）：计数 + 留痕；流随 future 丢弃回收。
            let _ = xray_frame::compat::spawn_reaping_graceful(
                &fx_relay,
                &SERVER_LOG,
                "tuic mock relay",
                async move {
                    if let Err(e) = relay_to_tcp(target, send_bi, recv_bi, initial_bytes).await {
                        SERVER_LOG.debug(format!("tuic relay {target}: {e:?}"));
                    }
                },
            );
        },
        Ok((_, _, _)) => {},
        Err(e) => {
            // bi 收到 Packet（TYPE 0x02）等非 Connect 帧落此路径，忽略（spec，票 d1zr）
            SERVER_LOG.debug(format!("tuic server: bi frame skipped/invalid: {e:?}"));
        },
    }
}

/// uni stream 中收到的帧：Command（Authenticate/Heartbeat/Dissociate）或 Packet。
pub(crate) enum UniFrame {
    Command(Command),
    Packet(Packet),
}

/// 从 uni stream 流式读出一帧（`VER + TYPE` 后按类型分段 `read_exact`）。
///
/// QUIC 流单次 read 可能分片（票 ieik：Authenticate 半帧被旧单 read 解析
/// 即 auth failed），故 PACKET 帧走 [`read_packet_payload`] 布局消费；
/// 命令帧（Authenticate 50B / Dissociate 4B / Heartbeat 2B，均为固定短帧，
/// 变长 Connect 只走 bi）循环累积到 [`Command::read_payload`] 可解析为止。
pub(crate) async fn read_uni_frame(stream: &mut quinn::RecvStream) -> Result<UniFrame> {
    let mut vt = [0u8; 2];
    stream.read_exact(&mut vt).await.map_err(quinn_read_exact_err)?;
    let mut vh: &[u8] = &vt;
    let type_byte = crate::protocol::parse_header(&mut vh)?;
    if type_byte == type_code::PACKET {
        return read_packet_payload(stream).await.map(UniFrame::Packet);
    }
    let mut buf: Vec<u8> = Vec::with_capacity(64);
    loop {
        let mut cursor: &[u8] = &buf;
        match Command::read_payload(type_byte, &mut cursor) {
            Ok(cmd) => return Ok(UniFrame::Command(cmd)),
            Err(TuicError::UnexpectedEof(_)) => {},
            Err(e) => return Err(e),
        }
        let mut chunk = [0u8; 64];
        let n = stream
            .read(&mut chunk)
            .await?
            .ok_or_else(|| TuicError::UnexpectedEof("command stream closed"))?;
        if n == 0 {
            return Err(TuicError::UnexpectedEof("command stream closed"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 1024 {
            return Err(TuicError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "uni command too long",
            )));
        }
    }
}

/// 读首条 uni stream 的 Authenticate 帧（流式分段读，QUIC 分片安全）。
pub(crate) async fn read_authenticate(stream: &mut quinn::RecvStream) -> Result<Command> {
    match read_uni_frame(stream).await? {
        UniFrame::Command(cmd) => Ok(cmd),
        UniFrame::Packet(_) => {
            Err(TuicError::Io(std::io::Error::other("first uni stream must be Authenticate")))
        },
    }
}

/// 处理一条入向 uni stream：认证后的 Heartbeat/Dissociate 命令或
/// quic 模式 Packet（spec：Packet 只经 uni stream，server 同模 open_uni 回包）。
pub(crate) async fn handle_incoming_uni(
    mut uni: quinn::RecvStream,
    conn: &quinn::Connection,
    udp_table: &mut UdpAssocTable,
    ctx: &str,
    auth_count: Option<&std::sync::atomic::AtomicUsize>,
) {
    // bd irtg9：本函数在 connection 级 `select!` 的 arm body 里**内联 await**（未 spawn），
    // 而 `read_uni_frame` 的首个 `read_exact` 原无超时 ⇒ 认证后的客户端只要开一条 uni
    // stream 发 1 字节就停，读永久 park，整条 QUIC 连接的 TCP 中继与 datagram 一起冻结。
    // 给帧读套硬超时：半开流最多占住连接 [`FRAME_READ_TIMEOUT`]。
    let frame = match tokio::time::timeout(FRAME_READ_TIMEOUT, read_uni_frame(&mut uni)).await {
        Ok(r) => r,
        Err(_) => {
            SERVER_LOG.debug(format!(
                "{ctx}: uni stream frame read timeout ({FRAME_READ_TIMEOUT:?}), dropping stream"
            ));
            return;
        },
    };
    match frame {
        Ok(UniFrame::Command(Command::Heartbeat)) => {},
        Ok(UniFrame::Command(Command::Dissociate { assoc_id })) => {
            udp_table.dissociate(assoc_id);
        },
        Ok(UniFrame::Command(Command::Authenticate { .. })) => {
            // **二次认证**：TUIC 认证是连接作用域的一次性握手——已认证连接上再发
            // `Authenticate` 属协议误用（客户端复用连接时不得重发，GH #24）。
            // 计数留痕（mock server 的 auth_count 可断言）。
            if let Some(counter) = auth_count {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            SERVER_LOG
                .warn(format!("{ctx}: duplicate Authenticate on an authenticated connection"));
        },
        Ok(UniFrame::Command(_)) => {},
        Ok(UniFrame::Packet(pkt)) => {
            // 路由进 assoc 会话，响应由会话 task open_uni 回写（票 d1zr）。
            // 容量的 typed 拒绝已在表内限频 WARN + 计数（bd y7z1v）。
            let _ = udp_table.handle_packet(pkt, ReplySink::Uni(conn.clone()));
        },
        Err(e) => SERVER_LOG.debug(format!("{ctx}: uni stream read: {e:?}")),
    }
}

/// 真正的双向 relay：client ↔ (quinn bi) ↔ server ↔ (tcp) ↔ 目标。
///
/// `initial_bytes` 是客户端随 Connect header 一并发的 TCP payload 前缀。
pub(crate) async fn relay_to_tcp(
    target: SocketAddr,
    mut send_bi: quinn::SendStream,
    mut recv_bi: quinn::RecvStream,
    initial_bytes: Vec<u8>,
) -> std::io::Result<()> {
    let mut tcp = tokio::net::TcpStream::connect(target).await?;
    let (mut tcp_read, mut tcp_write) = tcp.split();

    // 先把 header 后客户端已发送的 payload 转给 TCP
    if !initial_bytes.is_empty() {
        tcp_write.write_all(&initial_bytes).await?;
    }

    let c2s = async {
        tokio::io::copy(&mut recv_bi, &mut tcp_write).await?;
        tcp_write.shutdown().await
    };
    let s2c = async {
        tokio::io::copy(&mut tcp_read, &mut send_bi).await?;
        let _ = send_bi.finish();
        Ok::<(), std::io::Error>(())
    };

    let _ = tokio::try_join!(c2s, s2c)?;
    Ok(())
}

/// 从 quinn RecvStream 读出 bi-stream Connect 帧，
/// 返回 (命令, 已消费的 RecvStream, header 之后的剩余字节)。
///
/// 剩余字节留给 relay，避免 quinn 一次 read 把 header 和后续 payload 都读出。
///
/// spec：bi stream 只承载 Connect；Packet（TYPE 0x02）不经 bi（票 d1zr），
/// 落入 [`Command::read_payload`] 的 UnknownCommandType 错误路径由调用方忽略。
pub(crate) async fn read_frame_from_recv(
    mut stream: quinn::RecvStream,
    max_len: usize,
) -> Result<(Command, quinn::RecvStream, Vec<u8>)> {
    let mut buf = vec![0u8; max_len];
    let n = stream.read(&mut buf).await?.ok_or_else(|| {
        TuicError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "stream closed before command",
        ))
    })?;
    let mut cursor = &buf[..n];
    let type_byte = crate::protocol::parse_header(&mut cursor)?;
    let cmd = Command::read_payload(type_byte, &mut cursor)?;
    Ok((cmd, stream, cursor.to_vec()))
}

/// UDP assoc 会话空闲淘汰（对齐 Go `CancelAfterInactivity(1min)` 与 SS inbound 样板）。
const UDP_ASSOC_IDLE: Duration = Duration::from_secs(60);

/// 分片重组表上限（assoc 数，bd 039nq）。
///
/// 每 assoc 最坏 ≈ `MAX_FRAG_TOTAL(16) × 32B` 槽位 + struct ≈ 1KB ⇒ 1024 assoc ≈ 1MiB
/// 上界（旧实现无上限：65536 assoc × 255 槽 ≈ 510MiB，单连接即可按住）。
const MAX_FRAG_ASSOCS: usize = 1024;
/// 分片缓存的静默期（bd 039nq）：超过即被 [`UdpAssocTable::sweep_frags`] 清掉。
const FRAG_IDLE: Duration = Duration::from_secs(60);

/// 帧读硬超时（bd irtg9）：uni/bi 流的首帧（Heartbeat/Dissociate/Packet/Connect）
/// 在一个 `read_exact` 内读取，而这两条路径都在 connection 级 `select!` 的 arm body
/// 里内联 await（未 spawn）⇒ 无超时则一条半开流冻结整连接的 TCP 中继与 datagram。
/// 取 10s：正常客户端开流即写帧（毫秒级），留足慢链路余量。
pub(crate) const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// 会话上行项：(目标, 负载, 回写目标)。
///
/// 请求的 pkt_id 不随之上行：TUIC v5 SPEC 里 `PKT_ID` 只标记「同一 UDP 包的分片」，
/// 客户端按 `assoc_id` 配对响应（见 `crate::udp::UniRespRouter`），回包由 server
/// 按 assoc 自编号（对照 Go sing-quic `tuic/packet.go` `udpPacketConn.WritePacket`
/// 的 per-assoc `packetId` 自增）。
type UdpAssocItem = (Destination, Bytes, ReplySink);

/// UDP 响应回写目标：与请求到达通道同模式（spec：server 按首包模式回写）。
///
/// bi 模式下每请求独占一个 stream，响应写回最近一个请求的 stream
/// （ponytail: 逐个请求-响应的客户端精确正确；同 assoc 流水线并发时最佳努力）。
pub(crate) enum ReplySink {
    Dgram(quinn::Connection),
    /// quic 模式：响应经 server 新开的 uni stream 回写（票 d1zr，spec 同模回包）。
    Uni(quinn::Connection),
}

impl ReplySink {
    /// 回写目标连接的客户端地址（建链失败留痕用，bd 8yx63）。
    fn remote_address(&self) -> SocketAddr {
        match self {
            Self::Dgram(c) | Self::Uni(c) => c.remote_address(),
        }
    }

    /// 以 Packet 帧格式（VER + TYPE + 负载）回写一个响应。
    ///
    /// native（DATAGRAM）模式：单 datagram 有容量上限（~1200B），响应超过即
    /// 必须按 TUIC v5 spec 分片（同 pkt_id、FRAG_TOTAL、FRAG_ID 0-based、仅首片
    /// 带地址），否则 `send_datagram` 直接报错 → 响应静默丢（bd j7de2 F4：
    /// ≥1190B 起丢）。quic（uni stream）模式：流可靠有序，整包直发。
    async fn write_packet(&mut self, pkt: &Packet) -> Result<()> {
        match self {
            ReplySink::Dgram(c) => {
                let Some(max) = c.max_datagram_size() else {
                    return Err(TuicError::QuinnSendDatagram(
                        quinn::SendDatagramError::UnsupportedByPeer,
                    ));
                };
                // 帧头开销：VER+TYPE(2) + ASSOC(2)+PKT(2)+FRAG_TOTAL(1)+FRAG_ID(1)+SIZE(2)
                let frag_payload = max.saturating_sub(10 + pkt.addr.encoded_len()).max(1);
                let frags = if pkt.data.len() <= frag_payload {
                    vec![pkt.clone()]
                } else {
                    crate::udp::build_native_fragments(
                        pkt.assoc_id,
                        pkt.pkt_id,
                        &pkt.addr,
                        pkt.data.clone(),
                        frag_payload,
                    )?
                };
                for frag in frags {
                    let out = crate::udp::encode_packet_frame(&frag)?;
                    c.send_datagram(out.freeze()).map_err(TuicError::QuinnSendDatagram)?;
                }
            },
            ReplySink::Uni(c) => {
                let mut out = BytesMut::with_capacity(pkt.encoded_len());
                out.put_u8(crate::protocol::VERSION);
                out.put_u8(type_code::PACKET);
                pkt.write_payload(&mut out)?;
                let mut uni = c.open_uni().await?;
                uni.write_all(&out).await?;
                let _ = uni.finish();
            },
        }
        Ok(())
    }
}

/// 单连接 UDP assoc 会话上限（bd y7z1v）。
///
/// `assoc_id` 是**对端可控**的 u16：旧实现无准入 ⇒ 单连接可造 65536 条会话
/// （每条 = 1 个任务 + 1 个 16 槽通道，首次有效包后再占一条 dispatch 会话），
/// 多条连接再相乘。触顶**拒新**、不驱逐活跃会话（TUIC 无 assoc 级错误帧）——
/// 拒绝走 typed [`UdpAssocReject`] + 限频 WARN + 计数，不静默。
///
/// 取值与分片表同档（`MAX_FRAG_ASSOCS`）：正常客户端每条 UDP 关联一个 assoc，
/// 1024 远高于真实用量。
const MAX_UDP_ASSOC_SESSIONS: usize = 1024;

/// assoc 会话准入拒绝（bd y7z1v）：容量触顶不静默（限频 WARN + 计数 + typed 返回）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpAssocReject {
    /// 本连接会话数触顶。
    PerConnection {
        /// 触顶值。
        limit: usize,
    },
    /// 组件聚合在途会话触顶（跨全部连接）。
    Aggregate {
        /// 触顶值。
        limit: usize,
    },
    /// 会话任务 spawn 被拒（scope 关闸 / 无 runtime；已按 bd 4l6c6 计数+留痕）。
    SpawnRejected,
}

/// assoc 会话准入预算（bd y7z1v）：单连接上限由表检查，**聚合在途数跨本组件
/// 全部连接共享**（同一 inbound 的多条 QUIC 连接各自建表，但只有一本账）。
///
/// 聚合上限复用 UDP dispatch 会话预算（`effective_max_udp_sessions`；预算门未写入
/// 时回落 dispatcher 的实现上界）：生产路径每个 assoc 会话首次有效包即建一条
/// dispatch 会话，两者 1:1 ⇒ 同一份预算，不另造第二套账本（§3.5.2）。
pub(crate) struct UdpAssocBudget {
    /// 单连接上限。
    per_connection: usize,
    /// 聚合上限（`None` = 跟随运行期 UDP dispatch 会话预算）。
    aggregate: Option<usize>,
    /// 聚合在途 assoc 会话数（许可 Drop 归还）。
    live: AtomicUsize,
    /// 准入拒绝计数（兼作限频 WARN 的闸）。
    rejects: AtomicU64,
}

impl UdpAssocBudget {
    /// 生产缺省：单连接 [`MAX_UDP_ASSOC_SESSIONS`]，聚合跟随 dispatch 会话预算。
    pub(crate) fn for_component() -> Self {
        Self {
            per_connection: MAX_UDP_ASSOC_SESSIONS,
            aggregate: None,
            live: AtomicUsize::new(0),
            rejects: AtomicU64::new(0),
        }
    }

    /// 显式上限（单测/定制）。
    #[cfg(test)]
    fn new(per_connection: usize, aggregate: usize) -> Self {
        Self { per_connection, aggregate: Some(aggregate), ..Self::for_component() }
    }

    /// 聚合上限（运行期预算门写入值优先）。
    fn aggregate_limit(&self) -> usize {
        self.aggregate.unwrap_or_else(|| {
            xray_frame::budget::plan::effective_max_udp_sessions()
                .unwrap_or(xray_app_dispatcher::udp_session::MAX_UDP_SESSIONS)
        })
    }

    /// 当前聚合在途会话数（诊断/测试）。
    #[cfg(test)]
    fn live(&self) -> usize {
        self.live.load(Ordering::Relaxed)
    }

    /// 记一次准入拒绝（限频 WARN + 计数），回 typed 原因。
    ///
    /// 限频复用建链失败口径（首条 + 每 1024 条）：拒绝由对端发包速率驱动、
    /// 无上界，逐包 warn 即洪泛。
    fn reject(&self, reason: UdpAssocReject) -> UdpAssocReject {
        if establish_failure_logged(&self.rejects) {
            SERVER_LOG.warn(format!("tuic udp relay: association admission rejected: {reason:?}"));
        }
        reason
    }

    /// 取一个聚合许可；触顶回 `None`（调用方转 typed 拒绝）。
    fn try_acquire(self: &Arc<Self>) -> Option<UdpAssocPermit> {
        let limit = self.aggregate_limit();
        let live = self.live.fetch_add(1, Ordering::Relaxed) + 1;
        if live > limit {
            self.live.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(UdpAssocPermit { budget: Arc::clone(self) })
    }
}

/// 聚合在途会话许可：由 assoc 会话任务持有，任务终局即 Drop 归还。
struct UdpAssocPermit {
    budget: Arc<UdpAssocBudget>,
}

impl Drop for UdpAssocPermit {
    fn drop(&mut self) {
        self.budget.live.fetch_sub(1, Ordering::Relaxed);
    }
}

/// per-connection UDP 会话表（bd 1ur/7ry）：assoc_id → 会话 task sender。
///
/// 对应 TUIC v5 spec UDP relaying：客户端为每个 UDP 关联分配 assoc_id，
/// server 维护 assoc_id → 长生命周期出口的映射；Dissociate 销毁。
/// - dispatch 模式（Some）：走 [`UdpDispatchSession`] 路由，域名目标原样透传
/// - 直连模式（None，mock）：长生命周期 UdpSocket + 本地 DNS 解析
///
/// bi-stream Packet 与 native datagram 共享本表（spec：同一 assoc 混用两种
/// 到达模式时共用一个出口）。
pub(crate) struct UdpAssocTable {
    dispatcher: Option<Arc<dyn DispatchHandler>>,
    sessions: HashMap<u16, tokio::sync::mpsc::Sender<UdpAssocItem>>,
    /// per-assoc 分片重组器 + 最近活动时刻（bd 2x5 分片实装；bd 039nq 加上界 + TTL）。
    frags: HashMap<u16, (crate::protocol::FragmentAssembler, std::time::Instant)>,
    /// 组件自持托管 scope（B6，bd t975）：per-assoc 会话任务经此 spawn。
    fx: Arc<FxScope>,
    /// 会话准入预算（bd y7z1v）：单连接上限 + 跨连接聚合在途数。
    budget: Arc<UdpAssocBudget>,
    /// 建派发会话失败计数（bd 8yx63）：跨**本连接**全部 assoc 任务共享——建链
    /// 失败后任务即退、sender 被 `retain` 清掉，下一个包重建任务再失败；每任务
    /// 自持计数器等于每个都是「首条」，逐包 warn 即洪泛。
    establish_failures: Arc<AtomicU64>,
}

impl UdpAssocTable {
    pub(crate) fn new(
        dispatcher: Option<Arc<dyn DispatchHandler>>,
        fx: Arc<FxScope>,
        budget: Arc<UdpAssocBudget>,
    ) -> Self {
        Self {
            dispatcher,
            sessions: HashMap::new(),
            frags: HashMap::new(),
            fx,
            budget,
            establish_failures: Arc::new(AtomicU64::new(0)),
        }
    }

    /// 路由一个客户端 Packet 到其 assoc 会话；无则新建。
    ///
    /// 分片包走 per-assoc [`FragmentAssembler`] 重组：
    /// 全部到齐后才路由；中间片静默缓存；非法 frag_total/frag_id 警告丢包。
    /// 通道满时丢包（UDP 有损语义）；会话准入触顶回 typed [`UdpAssocReject`]。
    #[allow(
        clippy::disallowed_methods,
        reason = "分片表老化计时是 relay 内部实现细节，不走业务 Clock 注入（TTL 由 FRAG_IDLE 常量决定，可测性不受影响）"
    )]
    pub(crate) fn handle_packet(
        &mut self,
        pkt: Packet,
        sink: ReplySink,
    ) -> std::result::Result<(), UdpAssocReject> {
        // ponytail: 收包时顺带清扫已退出（空闲淘汰/出错）会话的残留 sender
        self.sessions.retain(|_, tx| !tx.is_closed());
        // bd 039nq：分片表同样必须自清——原实现只有 Dissociate 一处移除，且
        // `frag_total` 上界 255 ⇒ 65536 个 assoc_id × 8KB ≈ 510MiB 可被单连接常驻。
        self.sweep_frags();
        // 分片路径：喂给该 assoc 的 assembler，未到齐则缓存
        if pkt.frag_total > 1 {
            let assoc = pkt.assoc_id;
            if !self.frags.contains_key(&assoc) && self.frags.len() >= MAX_FRAG_ASSOCS {
                SERVER_LOG.debug(format!(
                    "tuic udp relay: fragment assoc table full (max {MAX_FRAG_ASSOCS}), dropping assoc={assoc}"
                ));
                return Ok(());
            }
            let now = std::time::Instant::now();
            let (assembler, last_seen) = self
                .frags
                .entry(assoc)
                .or_insert_with(|| (crate::protocol::FragmentAssembler::new(), now));
            *last_seen = now;
            match assembler.feed(pkt) {
                Ok(Some(complete)) => {
                    // 重组成功 → 走常规路由
                    return self.route_packet(complete, sink);
                },
                Ok(None) => {
                    // 等待其他片
                },
                Err(e) => {
                    SERVER_LOG.debug(format!(
                        "tuic udp relay: fragment assemble error assoc={assoc}: {e:?}"
                    ));
                },
            }
            return Ok(());
        }
        self.route_packet(pkt, sink)
    }

    /// 清掉静默超过 [`FRAG_IDLE`] 的分片缓存（bd 039nq：无 GC 时单连接可常驻 ~510MiB）。
    #[allow(
        clippy::disallowed_methods,
        reason = "分片表老化计时是 relay 内部实现细节，不走业务 Clock 注入（见 handle_packet 同款理由）"
    )]
    fn sweep_frags(&mut self) {
        let now = std::time::Instant::now();
        self.frags.retain(|_, (_, last_seen)| now.duration_since(*last_seen) < FRAG_IDLE);
    }

    /// 内部：把（完整）Packet 投递到 assoc 会话。
    ///
    /// 会话不存在时先准入（bd y7z1v）——单连接上限 + 聚合预算，任一触顶回 typed
    /// 拒绝且**不驱逐**活跃会话（UDP 有损语义：该包丢弃，会话表原样）。
    fn route_packet(
        &mut self,
        pkt: Packet,
        sink: ReplySink,
    ) -> std::result::Result<(), UdpAssocReject> {
        let Some(dest) = tuic_addr_to_udp_dest(&pkt.addr) else {
            SERVER_LOG.warn("tuic udp relay: packet without target addr");
            return Ok(());
        };
        let assoc_id = pkt.assoc_id;
        let tx = self.admit_session(assoc_id)?;
        if tx.try_send((dest, pkt.data, sink)).is_err() {
            SERVER_LOG.debug(format!("tuic udp assoc {assoc_id} backlogged, dropping packet"));
        }
        Ok(())
    }

    /// 会话准入：已有 ⇒ 复用；否则（单连接上限 → 聚合预算 → 建通道 + spawn）。
    ///
    /// 准入在 spawn **之前**同步完成（超额既不建通道也不建任务）：单连接触顶回
    /// [`UdpAssocReject::PerConnection`]，聚合在途触顶回
    /// [`UdpAssocReject::Aggregate`]；两者都走 [`UdpAssocBudget::reject`] 留痕。
    /// 回收口径：任务终局（sender 关闭 / 空闲淘汰 / 建链失败）即经 `retain` 从表
    /// 移除并归还聚合许可；任务自身**从不**动表 ⇒ 旧任务不可能摘掉同 id 的替身会话。
    fn admit_session(
        &mut self,
        assoc_id: u16,
    ) -> std::result::Result<&mut tokio::sync::mpsc::Sender<UdpAssocItem>, UdpAssocReject> {
        if !self.sessions.contains_key(&assoc_id) {
            if self.sessions.len() >= self.budget.per_connection {
                return Err(self
                    .budget
                    .reject(UdpAssocReject::PerConnection { limit: self.budget.per_connection }));
            }
            let Some(permit) = self.budget.try_acquire() else {
                return Err(self
                    .budget
                    .reject(UdpAssocReject::Aggregate { limit: self.budget.aggregate_limit() }));
            };
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let dispatcher = self.dispatcher.clone();
            let failures = Arc::clone(&self.establish_failures);
            // B6（bd t975）：per-assoc 会话任务经组件自持 scope 托管。
            // 每 assoc spawn 前先收割（bd 86i4h 阶段2）：条目不随 assoc 数增长。
            // bd y7z1v：聚合许可随任务存续（future 终局即 Drop 归还）。
            let task = udp_assoc_task(assoc_id, dispatcher, rx, failures);
            // 拒发（bd 4l6c6）：计数 + 留痕；许可/任务随 future 丢弃回收，不入表。
            if xray_frame::compat::spawn_reaping_graceful(
                &self.fx,
                &SERVER_LOG,
                "tuic udp assoc",
                async move {
                    let _permit = permit;
                    task.await;
                },
            )
            .is_none()
            {
                return Err(UdpAssocReject::SpawnRejected);
            }
            self.sessions.insert(assoc_id, tx);
        }
        Ok(self.sessions.get_mut(&assoc_id).expect("admitted above"))
    }

    /// Dissociate（spec 0x03）：销毁会话，释放出口资源。
    pub(crate) fn dissociate(&mut self, assoc_id: u16) {
        self.sessions.remove(&assoc_id);
        // 清掉对应 assoc 的分片缓存（避免 GC）
        self.frags.remove(&assoc_id);
    }
}

/// 建派发会话失败留痕限频：首条 + 每 1024 条（同 SS/VMess 口径，bd xahsj）。
///
/// 首条必须放行——只判 `% 1024` 会让第一个失败静默，正是本票要修的形态。
fn establish_failure_logged(failures: &AtomicU64) -> bool {
    let n = failures.fetch_add(1, Ordering::Relaxed) + 1;
    n == 1 || n % 1024 == 0
}

/// 单 assoc 会话 task：上行（客户端包 → outbound）+ 下行（outbound 响应 → 客户端）。
///
/// 发送端（表 entry）drop 或 60s 双向无活动时退出。
async fn udp_assoc_task(
    assoc_id: u16,
    dispatcher: Option<Arc<dyn DispatchHandler>>,
    rx: tokio::sync::mpsc::Receiver<UdpAssocItem>,
    establish_failures: Arc<AtomicU64>,
) {
    match dispatcher {
        Some(d) => udp_assoc_dispatch(assoc_id, d, rx, establish_failures).await,
        None => udp_assoc_direct(assoc_id, rx).await,
    }
}

/// 直连模式（mock）：assoc 生命周期内单个 UdpSocket（cone 出口）。
/// direct 模式（mock server / 直连）：每包直接 `udp.send_to`。
async fn udp_assoc_direct(assoc_id: u16, mut rx: tokio::sync::mpsc::Receiver<UdpAssocItem>) {
    let log = &*SERVER_LOG;
    let udp = match xray_transport::udp::bind_udp_no_connreset("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            log.debug(format!("tuic udp assoc {assoc_id} bind: {e:?}"));
            return;
        },
    };
    let mut sink: Option<ReplySink> = None;
    // 响应帧 PKT_ID 由 server 按 assoc 自编号（Go sing-quic `WritePacket` 同款）：
    // 请求的 pkt_id 只标记「同一 UDP 包的分片」，回包是另一个 UDP 包，不能复用。
    let mut resp_pkt_id: u16 = 0;
    let mut resp_buf = vec![0u8; 65_536];
    let mut idle = xray_frame::deadline::Budget::tokio().arm_timer(UDP_ASSOC_IDLE);
    loop {
        tokio::select! {
            item = rx.recv() => {
                match item {
                    Some((dest, payload, s)) => {
                        sink = Some(s);
                        if let Some(target) = resolve_udp_dest(&dest).await {
                            if let Err(e) = udp.send_to(&payload, target).await {
                                log.debug(format!("tuic udp assoc {assoc_id} send: {e:?}"));
                            }
                        } else {
                            log.debug(format!("tuic udp assoc {assoc_id} resolve failed: {dest:?}"));
                        }
                        idle.reset(UDP_ASSOC_IDLE);
                    }
                    None => break, // Dissociate 或表清理
                }
            }
            r = udp.recv_from(&mut resp_buf) => {
                match r {
                    Ok((n, peer)) => {
                        if let Some(s) = sink.as_mut() {
                            resp_pkt_id = resp_pkt_id.wrapping_add(1);
                            let pkt = Packet::new(
                                assoc_id,
                                resp_pkt_id,
                                socket_addr_to_tuic(peer),
                                Bytes::copy_from_slice(&resp_buf[..n]),
                            );
                            if let Err(e) = s.write_packet(&pkt).await {
                                log.debug(format!("tuic udp assoc {assoc_id} reply: {e:?}"));
                            }
                        }
                        idle.reset(UDP_ASSOC_IDLE);
                    }
                    Err(e) => {
                        log.debug(format!("tuic udp assoc {assoc_id} recv: {e:?}"));
                        break;
                    }
                }
            }
            _ = idle.expired() => break, // 60s 空闲淘汰
        }
    }
}

/// dispatch 模式（生产）：[`UdpDispatchSession`] 路由，域名透传由 outbound 解析。
async fn udp_assoc_dispatch(
    assoc_id: u16,
    dispatcher: Arc<dyn DispatchHandler>,
    mut rx: tokio::sync::mpsc::Receiver<UdpAssocItem>,
    establish_failures: Arc<AtomicU64>,
) {
    let log = &*SERVER_LOG;
    let mut session = UdpDispatchSession::new(dispatcher);
    let mut sink: Option<ReplySink> = None;
    // 同 direct 模式：响应 PKT_ID 由 server 按 assoc 自编号，不回显请求的。
    let mut resp_pkt_id: u16 = 0;
    let mut idle = xray_frame::deadline::Budget::tokio().arm_timer(UDP_ASSOC_IDLE);
    loop {
        tokio::select! {
            item = rx.recv() => {
                match item {
                    Some((dest, payload, s)) => {
                        sink = Some(s);
                        // bd 8yx63：建派发会话失败（典型：进程级 UDP 会话上限）必须默认
                        // 可见——旧实现 debug 级且文案无 failed，warn 门与留痕门 (a) 都扫
                        // 不到。任务失败即退、sender 被表 retain 清掉 ⇒ 同 assoc 下一包重
                        // 建任务再失败，逐包 warn 即洪泛；计数器跨本连接全部 assoc 共享。
                        if let Err(e) = session.send_packet(&dest, &payload).await {
                            if establish_failure_logged(&establish_failures) {
                                let client = sink.as_ref().map_or_else(
                                    || "unknown".to_owned(),
                                    |s| s.remote_address().to_string(),
                                );
                                log.warn(format!(
                                    "tuic udp assoc {assoc_id} dispatch session failed \
                                     protocol=tuic client={client} dest={dest} error={e}"
                                ));
                            }
                            break;
                        }
                        idle.reset(UDP_ASSOC_IDLE);
                    }
                    None => break, // Dissociate 或表清理
                }
            }
            r = session.recv_packet() => {
                match r {
                    Ok(Some((source, payload))) => {
                        if let Some(s) = sink.as_mut() {
                            // Vec → Bytes 零拷贝（recv_packet 的 owned 载荷）
                            resp_pkt_id = resp_pkt_id.wrapping_add(1);
                            let pkt = Packet::new(
                                assoc_id,
                                resp_pkt_id,
                                dest_to_tuic_addr(&source),
                                Bytes::from(payload),
                            );
                            if let Err(e) = s.write_packet(&pkt).await {
                                log.debug(format!("tuic udp assoc {assoc_id} reply: {e:?}"));
                            }
                        }
                        idle.reset(UDP_ASSOC_IDLE);
                    }
                    Ok(None) => break, // outbound 关闭
                    Err(e) => {
                        // qyn8：recv 错误结束会话（Go read 错误语义），
                        // continue 与滞留坏帧构成忙旋
                        log.debug(format!("tuic udp assoc {assoc_id} dispatch recv: {e:?}"));
                        break;
                    }
                }
            }
            _ = idle.expired() => break, // 60s 空闲淘汰
        }
    }
}

/// TUIC Address → UDP Destination（域名原样保留，由 outbound 解析）。
pub(crate) fn tuic_addr_to_udp_dest(addr: &Address) -> Option<Destination> {
    match addr {
        Address::Domain(d, p) => Some(Destination::udp(XAddress::Domain(d.clone()), Port::new(*p))),
        Address::Ipv4(ip, p) => Some(Destination::udp(XAddress::IPv4(*ip), Port::new(*p))),
        Address::Ipv6(ip, p) => Some(Destination::udp(XAddress::IPv6(*ip), Port::new(*p))),
        Address::None => None,
    }
}

/// xray Destination 来源 → TUIC Address（响应帧 ADDR 字段）。
fn dest_to_tuic_addr(source: &Destination) -> Address {
    let port = source.port().value();
    match source.address() {
        XAddress::Domain(d) => Address::Domain(d.clone(), port),
        XAddress::IPv4(ip) => Address::Ipv4(*ip, port),
        XAddress::IPv6(ip) => Address::Ipv6(*ip, port),
    }
}

/// SocketAddr 来源 → TUIC Address（直连模式响应帧 ADDR 字段）。
fn socket_addr_to_tuic(addr: SocketAddr) -> Address {
    match addr.ip() {
        IpAddr::V4(ip) => Address::Ipv4(ip, addr.port()),
        IpAddr::V6(ip) => Address::Ipv6(ip, addr.port()),
    }
}

/// 直连模式目标解析：IP 直用，域名走系统 DNS（dispatch 模式不经过本函数）。
async fn resolve_udp_dest(dest: &Destination) -> Option<SocketAddr> {
    let port = dest.port().value();
    match dest.address() {
        XAddress::IPv4(ip) => Some(SocketAddr::new(IpAddr::V4(*ip), port)),
        XAddress::IPv6(ip) => Some(SocketAddr::new(IpAddr::V6(*ip), port)),
        XAddress::Domain(d) => {
            tokio::net::lookup_host((d.as_str(), port)).await.ok().and_then(|mut i| i.next())
        },
    }
}

pub(crate) fn addr_to_socket_addr(addr: &crate::protocol::Address) -> Option<SocketAddr> {
    match addr {
        crate::protocol::Address::Ipv4(ip, port) => Some(SocketAddr::new(IpAddr::V4(*ip), *port)),
        crate::protocol::Address::Ipv6(ip, port) => Some(SocketAddr::new(IpAddr::V6(*ip), *port)),
        crate::protocol::Address::Domain(_, _) | crate::protocol::Address::None => None,
    }
}

#[cfg(test)]
mod udp_assoc_tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    use bytes::BufMut;
    use tokio::net::UdpSocket;
    use uuid::Uuid;
    use xray_app_dispatcher::{DispatchHandler, default::PinFuture};
    use xray_common::net::{
        address::Address as XAddress, destination::Destination, network::Network, port::Port,
    };
    use xray_features::inbound::InboundHandler;
    use xray_transport::link::Link;

    use crate::{
        client::{CongestionControl, TuicClient},
        inbound::{TuicInboundConfig, TuicInboundHandler},
        pool::QuinnConnectionPool,
        protocol::{Address, Command, Packet, command::type_code},
        server::TuicMockServer,
    };

    /// 普通 UDP echo server。
    async fn start_udp_echo() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
        let addr = sock.local_addr().expect("local_addr");
        xray_common::testing::spawn("start-udp-echo-udp", async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else { break };
                if sock.send_to(&buf[..n], peer).await.is_err() {
                    break;
                }
            }
        });
        addr
    }

    /// 元信息 echo：回 `{对端端口}|{payload}`，用于观测服务端出口端口。
    async fn start_udp_meta_echo() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind meta echo");
        let addr = sock.local_addr().expect("local_addr");
        xray_common::testing::spawn("start-udp-meta-echo-udp", async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else { break };
                let resp = format!("{}|{}", peer.port(), String::from_utf8_lossy(&buf[..n]));
                if sock.send_to(resp.as_bytes(), peer).await.is_err() {
                    break;
                }
            }
        });
        addr
    }

    /// bd 8yx63：建链失败留痕限频口径——首条必留痕（只判 `% 1024` 则首个失败
    /// 静默），其后每 1024 条一条；计数器跨 assoc 任务共享。
    #[test]
    fn establish_failure_logs_first_and_every_1024th() {
        let failures = std::sync::atomic::AtomicU64::new(0);
        let logged: Vec<u64> = (0..2048u64)
            .filter(|_| super::establish_failure_logged(&failures))
            .map(|_| failures.load(std::sync::atomic::Ordering::Relaxed))
            .collect();
        assert_eq!(logged, vec![1, 1024, 2048]);
    }

    fn make_client_config(cert_der: &[u8]) -> Arc<rustls::ClientConfig> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der.to_vec().into()).expect("add cert");
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        )
    }

    async fn connect_mock(password: &str) -> (TuicClient, tokio::task::JoinHandle<()>) {
        let uuid = Uuid::new_v4();
        let (server, cert_der) = TuicMockServer::bind(
            "127.0.0.1:0".parse().expect("parse addr"),
            "localhost",
            uuid,
            password.to_string(),
        )
        .await
        .expect("mock server bind");
        let server_addr = server.local_addr();
        let task = xray_common::testing::spawn("connect-mock", async move {
            let _ = server.run().await;
        });
        let client = tokio::time::timeout(
            Duration::from_secs(10),
            TuicClient::connect(
                server_addr,
                "localhost",
                uuid,
                password,
                make_client_config(&cert_der),
                QuinnConnectionPool::new(),
            ),
        )
        .await
        .expect("connect timed out")
        .expect("connect failed");
        (client, task)
    }

    /// 捕获 dispatch 收到的 dest 并持续 drain link（不回包）的 handler。
    #[derive(Debug)]
    struct CaptureHandler(std::sync::Arc<parking_lot::Mutex<Vec<Destination>>>);

    impl DispatchHandler for CaptureHandler {
        fn tag(&self) -> &str {
            "capture"
        }

        fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
            self.0.lock().push(dest.clone());
            Box::pin(async move {
                use xray_buf::io::Reader;
                let mut reader = link.reader;
                while reader.read_multi_buffer().await.is_ok() {}
            })
        }
    }

    /// relay echo：link 数据原样写回（iq1o⑦：bi-stream relay 双向通路观测）。
    #[derive(Debug)]
    struct EchoHandler;

    impl DispatchHandler for EchoHandler {
        fn tag(&self) -> &str {
            "echo"
        }

        fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
            Box::pin(async move {
                use xray_buf::io::{Reader, Writer};
                let mut reader = link.reader;
                let mut writer = link.writer;
                while let Ok(mb) = reader.read_multi_buffer().await {
                    if mb.is_empty() {
                        // EOF（空 MultiBuffer 约定）——continue 会自旋（bd 8cry 同类）
                        break;
                    }
                    if writer.write_multi_buffer(mb).await.is_err() {
                        break;
                    }
                }
            })
        }
    }

    async fn connect_inbound(
        handler: Arc<dyn DispatchHandler>,
        password: &str,
        congestion_control: Option<CongestionControl>,
    ) -> TuicClient {
        let uuid = Uuid::new_v4();
        let inbound = TuicInboundHandler::new(
            "tuic-in-test",
            TuicInboundConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                server_name: "localhost".to_string(),
                uuid,
                password: password.to_string(),
                cert_der: None,
                key_der: None,
                congestion_control,
                brutal_up_bps: 0,
                sockopt: Default::default(),
            },
        )
        .unwrap()
        .with_dispatch(handler);
        inbound.start().await.expect("inbound start");
        let server_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), inbound.port());
        let cert_der = inbound.cert_der().expect("cert after start");
        tokio::time::timeout(
            Duration::from_secs(10),
            TuicClient::connect(
                server_addr,
                "localhost",
                uuid,
                password,
                make_client_config(&cert_der),
                QuinnConnectionPool::new(),
            ),
        )
        .await
        .expect("connect timed out")
        .expect("connect failed")
    }

    /// ① 同一 assoc_id 的第二个包必须复用会话（不重建 outbound socket）。
    #[tokio::test]
    async fn udp_assoc_reuses_session_across_packets() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let echo_addr = start_udp_meta_echo().await;
        let (client, _server) = connect_mock("assoc-reuse").await;

        let assoc = client.dial_udp(0x0007);
        let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), echo_addr.port());
        let mut ports = Vec::new();
        for payload in ["first", "second"] {
            assoc.send(target.clone(), payload.as_bytes()).await.expect("send failed");
            let resp = tokio::time::timeout(Duration::from_secs(10), assoc.recv(None))
                .await
                .expect("recv timed out")
                .expect("recv failed");
            let resp = String::from_utf8(resp).expect("utf8");
            let (port, echo_payload) = resp.split_once('|').expect("meta echo format");
            assert_eq!(echo_payload, payload);
            ports.push(port.to_string());
        }
        assert_eq!(ports[0], ports[1], "same assoc must reuse one outbound socket");
        client.close(0u32.into(), b"");
    }

    /// ③ native datagram：服务端处理 QUIC DATAGRAM 并按同模式回写。
    #[tokio::test]
    async fn native_datagram_server_path() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let echo_addr = start_udp_echo().await;
        let (client, _server) = connect_mock("native-dgram").await;

        let assoc = client.dial_udp(0x0D11);
        let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), echo_addr.port());
        let payload = b"native dgram ping";
        assoc.send_native(target, payload).await.expect("native send failed");
        let resp = tokio::time::timeout(Duration::from_secs(10), assoc.recv_native(None))
            .await
            .expect("native recv timed out")
            .expect("native recv failed");
        assert_eq!(resp, payload);
        client.close(0u32.into(), b"");
    }

    /// bd j7de2 F4：native 模式大报必须完整往返（server 响应侧按 TUIC v5 spec
    /// 分片：同 pkt_id、FRAG_TOTAL、FRAG_ID 0-based、仅首片带地址）。
    /// 修前：响应整包塞进单个 QUIC DATAGRAM → 超过单 datagram 容量（约 1183B）
    /// → `send_datagram` 报错 → 静默丢 → 客户端超时。
    #[tokio::test]
    async fn native_datagram_large_payload_roundtrips() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let echo_addr = start_udp_echo().await;
        let (client, _server) = connect_mock("native-large").await;

        let assoc = client.dial_udp(0x0D22);
        let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), echo_addr.port());
        // ⚠️ 平台上限：macOS 的 `net.inet.udp.maxdgram` 默认 **9216** ⇒ 单 UDP datagram
        // 超过它会被内核 `EMSGSIZE` 拒（该上限是内核策略，调 SO_SNDBUF/SO_RCVBUF 无效）。
        // 本测试的 echo 层收发的是**单条** datagram，故 macOS 用 9000 覆盖「大报分片」路径，
        // 其余平台保留 20000 覆盖更极端的分片数（Linux/Windows 单 datagram 上限 65507）。
        let sizes: &[usize] = if cfg!(target_os = "macos") {
            &[1200, 1500, 4000, 9_000]
        } else {
            &[1200, 1500, 4000, 20_000]
        };
        for &size in sizes {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            assoc.send_native(target.clone(), &payload).await.expect("native send failed");
            let resp = tokio::time::timeout(Duration::from_secs(10), assoc.recv_native(None))
                .await
                .unwrap_or_else(|_| panic!("native {size}B recv timed out"))
                .unwrap_or_else(|e| panic!("native {size}B recv failed: {e:?}"));
            assert_eq!(resp.len(), size, "native {size}B 响应长度必须一致");
            assert_eq!(resp, payload, "native {size}B 响应必须逐字节一致");
        }
        client.close(0u32.into(), b"");
    }

    /// ② 域名目标不丢弃：dispatch 收到的 dest 域名原样（Network::UDP）。
    #[tokio::test]
    async fn udp_domain_dest_reaches_dispatch_verbatim() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let store = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let client = connect_inbound(
            Arc::new(CaptureHandler(std::sync::Arc::clone(&store))),
            "domain-dest",
            None,
        )
        .await;

        let assoc = client.dial_udp(0x0DD0);
        let target = Address::Domain("example.invalid".to_string(), 53);
        // 无 echo handler：预期超时，仅验证 dest 送达 dispatch
        let _ = assoc.send(target, b"dns-q").await;
        let _ = assoc.recv(Some(Duration::from_millis(500))).await;

        for _ in 0..50 {
            #[allow(clippy::len_zero)] // 存量清零批次
            if store.lock().len() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let got = store.lock().clone();
        assert_eq!(got.len(), 1, "domain packet must reach dispatch exactly once");
        assert_eq!(
            got[0],
            Destination::new(
                XAddress::Domain("example.invalid".to_string()),
                Port::new(53),
                Network::UDP,
            ),
            "dispatch dest must carry verbatim domain over UDP"
        );
        client.close(0u32.into(), b"");
    }

    /// ④ Dissociate 销毁会话：同 assoc 再发包 → 新会话（dispatch 二次建立）。
    #[tokio::test]
    async fn dissociate_destroys_session() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let store = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let client = connect_inbound(
            Arc::new(CaptureHandler(std::sync::Arc::clone(&store))),
            "dissociate",
            None,
        )
        .await;

        let assoc_id = 0x0D55;
        let assoc = client.dial_udp(assoc_id);
        let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), 9);
        let _ = assoc.send(target.clone(), b"a").await;
        let _ = assoc.recv(Some(Duration::from_millis(500))).await;
        for _ in 0..50 {
            #[allow(clippy::len_zero)] // 存量清零批次
            if store.lock().len() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(store.lock().len(), 1, "first packet establishes session");

        // 客户端 Dissociate（uni stream，spec 0x03）
        let mut uni = client.quinn_conn().open_uni().await.expect("open uni");
        let cmd = Command::Dissociate { assoc_id };
        let mut buf = bytes::BytesMut::with_capacity(cmd.encoded_len());
        cmd.write_to(&mut buf);
        uni.write_all(&buf).await.expect("write dissociate");
        let _ = uni.finish();

        // 同 assoc 再发包 → 新会话
        let _ = assoc.send(target, b"b").await;
        let _ = assoc.recv(Some(Duration::from_millis(500))).await;
        for _ in 0..50 {
            if store.lock().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            store.lock().len(),
            2,
            "dissociate must destroy session; next packet re-establishes"
        );
        client.close(0u32.into(), b"");
    }

    /// 票 d1zr：quic 模式 Packet 走 uni stream（spec uni-stream 模型）。
    /// ① send/recv echo 成功 = 客户端 open_uni 发送 + server 同模 open_uni 回包；
    /// ② 手动 bi-stream Packet 不再被 server 处理（bi 只承载 Connect）。
    #[tokio::test]
    async fn quic_mode_packet_goes_uni_stream() {
        use crate::protocol::VERSION;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let echo_addr = start_udp_echo().await;
        let (client, _server) = connect_mock("uni-packet").await;

        // ① quic 模式 echo
        let assoc = client.dial_udp(0x0A11);
        let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1), echo_addr.port());
        assoc.send(target.clone(), b"uni ping").await.expect("send failed");
        let resp = tokio::time::timeout(Duration::from_secs(10), assoc.recv(None))
            .await
            .expect("recv timed out")
            .expect("recv failed");
        assert_eq!(resp, b"uni ping");

        // ② bi-stream Packet 被忽略（无响应 → 读端超时）
        let pkt = Packet::new(0x0A11, 999, target, bytes::Bytes::from_static(b"bi ping"));
        let (mut send, mut recv) = client.quinn_conn().open_bi().await.expect("open bi");
        let mut buf = bytes::BytesMut::with_capacity(pkt.encoded_len() + 2);
        buf.put_u8(VERSION);
        buf.put_u8(type_code::PACKET);
        pkt.write_payload(&mut buf).expect("encode packet");
        send.write_all(&buf.freeze()).await.expect("write bi packet");
        let _ = send.finish();
        let r = tokio::time::timeout(
            Duration::from_millis(800),
            crate::udp::read_response_packet(&mut recv),
        )
        .await;
        // 不被 relay 的观测 = 无合法响应：要么超时无数据，要么 server 忽略帧后
        // 流被关闭（FinishedEarly）——两者都不是 UDP relay 回包
        assert!(
            matches!(r, Err(_) | Ok(Err(_))),
            "bi-stream Packet must NOT be relayed (spec: bi carries Connect only), got {r:?}"
        );
        client.close(0u32.into(), b"");
    }

    /// 票 ieik②：Heartbeat 经 QUIC datagram 承载（spec），连接保持不挂。
    #[tokio::test]
    async fn heartbeat_goes_datagram() {
        let (client, _server) = connect_mock("hb-dgram").await;
        client.heartbeat().await.expect("heartbeat datagram send");
        client.close(0u32.into(), b"");
    }

    /// 票 7ykg + iq1o⑦：服务端带 hysteria_bbr CC 配置真建链——CC 预装经共享槽
    /// [`HysteriaCCSlot`]，不得破坏 QUIC 握手 / Authenticate / bi-stream relay。
    /// 原"名为 relays 实则零 relay 断言"（store 建而未读）→ EchoHandler 原样
    /// 回写 + 客户端读回断言（对齐 928-935 的 timeout+expect+assert 形态）。
    #[tokio::test]
    async fn inbound_with_hysteria_bbr_cc_connects_and_relays() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client =
            connect_inbound(Arc::new(EchoHandler), "cc-e2e", Some(CongestionControl::HysteriaBbr))
                .await;

        // bi stream Connect → 写数据 → dispatch echo 回来 = relay 双向活
        let mut conn = client
            .dial(Address::Domain("cc-e2e.invalid".to_string(), 443))
            .await
            .expect("dial over hysteria_bbr server");
        conn.send.write_all(b"ping").await.expect("write over relay");
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(10), conn.recv.read_exact(&mut echoed))
            .await
            .expect("relay echo timed out")
            .expect("read relay echo failed");
        assert_eq!(echoed, *b"ping", "relay must carry payload back over bi stream");
        client.close(0u32.into(), b"");
    }
}

/// TLS 证书验证 + 连接选项 e2e（bd 7p0）。
#[cfg(test)]
mod tls_connect_tests {
    use std::{sync::Arc, time::Duration};

    use uuid::Uuid;

    use crate::{
        client::{CongestionControl, TuicClient, TuicConnectOptions},
        error::TuicError,
        pool::QuinnConnectionPool,
        server::TuicMockServer,
    };

    /// 验证路径必须拒绝自签证书：空 trust store 的客户端握手失败
    /// （等效 webpki-only 根对自签的行为——默认路径不再是 NoVerifier）。
    #[tokio::test]
    async fn verifying_client_rejects_self_signed() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let uuid = Uuid::new_v4();
        let (server, _cert) = TuicMockServer::bind(
            "127.0.0.1:0".parse().expect("parse addr"),
            "localhost",
            uuid,
            "tls-reject".to_string(),
        )
        .await
        .expect("mock server bind");
        let addr = server.local_addr();
        xray_common::testing::spawn("verifying-client-rejects-self-signed", async move {
            let _ = server.run().await;
        });

        let cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        // quinn 客户端验证失败经 ~30s idle timeout 才浮现错误（实测 31s），
        // 故超时预算 45s；断言最终以 UnknownIssuer 类 TLS 错误拒绝
        let res = tokio::time::timeout(
            Duration::from_secs(45),
            TuicClient::connect(
                addr,
                "localhost",
                uuid,
                "tls-reject",
                cfg,
                QuinnConnectionPool::new(),
            ),
        )
        .await;
        assert!(
            matches!(res, Ok(Err(TuicError::Quinn(_)))),
            "verifying client must reject self-signed cert"
        );
    }
    /// connect_with：BBR 拥塞控制生效 + 用户 ALPN 不被默认 [h3, tuic] 覆盖。
    ///
    /// ① 用户 ALPN=["tuic"] + BBR → 握手成功（CC factory 与非空 ALPN 路径可用）；
    /// ② 用户 ALPN=["h3x"]（服务端不认识）→ 握手失败——若被默认覆盖则会成功。
    #[tokio::test]
    async fn connect_with_bbr_and_custom_alpn_ok() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let uuid = Uuid::new_v4();
        let (server, cert_der) = TuicMockServer::bind(
            "127.0.0.1:0".parse().expect("parse addr"),
            "localhost",
            uuid,
            "bbr-alpn".to_string(),
        )
        .await
        .expect("mock server bind");
        let addr = server.local_addr();
        xray_common::testing::spawn("connect-with-bbr-and-custom-alpn-ok", async move {
            let _ = server.run().await;
        });

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der.to_vec().into()).expect("add cert");

        // ① 用户 ALPN=["tuic"]：connect_with（BBR）握手成功——CC factory + 非空 ALPN 路径可用
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store.clone())
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"tuic".to_vec()];
        let options = TuicConnectOptions {
            congestion_control: CongestionControl::Bbr,
            ..TuicConnectOptions::default()
        };
        let client = tokio::time::timeout(
            Duration::from_secs(10),
            TuicClient::connect_with(
                addr,
                "localhost",
                uuid,
                "bbr-alpn",
                Arc::new(cfg),
                options,
                QuinnConnectionPool::new(),
            ),
        )
        .await
        .expect("connect timed out")
        .expect("connect failed");
        client.close(0u32.into(), b"");

        // ② 用户 ALPN=["h3x"]（服务端不认识）：必须握手失败——
        // 若 create_quic_connection 仍用默认 [h3, tuic] 覆盖用户列表，这里会连接成功
        let mut bogus = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        bogus.alpn_protocols = vec![b"h3x".to_vec()];
        let res = tokio::time::timeout(
            // ALPN 协商失败与证书验证失败同样经 ~30s idle timeout 浮现
            Duration::from_secs(45),
            TuicClient::connect(
                addr,
                "localhost",
                uuid,
                "bbr-alpn",
                Arc::new(bogus),
                QuinnConnectionPool::new(),
            ),
        )
        .await
        .expect("connect timed out");
        assert!(res.is_err(), "user-supplied ALPN must be honored, not clobbered by default");
    }
}

#[cfg(test)]
mod udp_assoc_budget_tests {
    use std::{sync::Arc, time::Duration};

    use skeleton_infra::fx::FxScope;

    use super::{UdpAssocBudget, UdpAssocReject, UdpAssocTable};

    fn table(budget: &Arc<UdpAssocBudget>) -> (UdpAssocTable, Arc<FxScope>) {
        let fx = Arc::new(FxScope::new());
        (UdpAssocTable::new(None, Arc::clone(&fx), Arc::clone(budget)), fx)
    }

    /// 准入一个 assoc（等价 `route_packet` 的成功分支，含发布进表）。
    fn admit(t: &mut UdpAssocTable, assoc_id: u16) -> std::result::Result<(), UdpAssocReject> {
        t.admit_session(assoc_id).map(|_| ())
    }

    /// 轮询等待条件成立（上限 2s）：任务退出/许可归还是异步的。
    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..100 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("condition not met within 2s");
    }

    /// bd 4l6c6：自持 scope 已关闭时 assoc 任务拒发回 typed 拒绝，不 panic、不入表。
    #[tokio::test]
    async fn closed_scope_spawn_rejection_is_typed_and_does_not_panic() {
        let budget = Arc::new(UdpAssocBudget::new(4, 16));
        let fx = Arc::new(FxScope::new());
        fx.close();
        let mut t = UdpAssocTable::new(None, fx, budget);
        assert_eq!(admit(&mut t, 1), Err(UdpAssocReject::SpawnRejected));
        assert!(t.sessions.is_empty(), "拒发不得发布会话");
    }

    /// 单连接上限：第 N+1 个 assoc 回 typed 拒绝，活跃会话不被驱逐、不占聚合许可。
    #[tokio::test]
    async fn per_connection_cap_boundary_rejects_new_assoc() {
        let budget = Arc::new(UdpAssocBudget::new(3, 64));
        let (mut t, _fx) = table(&budget);
        for id in 0..3u16 {
            admit(&mut t, id).unwrap_or_else(|e| panic!("assoc {id} under cap must admit: {e:?}"));
        }
        assert_eq!(budget.live(), 3);
        assert_eq!(admit(&mut t, 3), Err(UdpAssocReject::PerConnection { limit: 3 }));
        assert_eq!(t.sessions.len(), 3, "拒绝不驱逐活跃会话");
        assert_eq!(budget.live(), 3, "拒绝不占聚合许可");
    }

    /// 同一 assoc_id 的重复包复用同一条会话（不重复建通道/任务）。
    #[tokio::test]
    async fn duplicate_assoc_id_reuses_single_session() {
        let budget = Arc::new(UdpAssocBudget::new(8, 64));
        let (mut t, _fx) = table(&budget);
        admit(&mut t, 7).expect("first packet admits");
        assert!(t.sessions.get(&7).is_some_and(|tx| !tx.is_closed()));
        admit(&mut t, 7).expect("same assoc reuses session");
        assert_eq!(t.sessions.len(), 1);
        assert_eq!(budget.live(), 1);
    }

    /// 旧会话退出不得摘掉同 id 的替身；许可只归还自己那一份。
    #[tokio::test]
    async fn released_session_allows_same_id_replacement() {
        let budget = Arc::new(UdpAssocBudget::new(2, 64));
        let (mut t, _fx) = table(&budget);
        admit(&mut t, 1).expect("first generation");
        assert_eq!(budget.live(), 1);
        t.dissociate(1);
        wait_until(|| budget.live() == 0).await;
        admit(&mut t, 1).expect("replacement after release");
        assert_eq!(t.sessions.len(), 1);
        assert!(t.sessions.get(&1).is_some_and(|tx| !tx.is_closed()));
        // 任务终局窗口：旧任务的退出不触碰表 ⇒ 替身仍在、许可仍为 1
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            t.sessions.get(&1).is_some_and(|tx| !tx.is_closed()),
            "stale exit must not remove replacement"
        );
        assert_eq!(budget.live(), 1, "stale task releases only its own permit");
    }

    /// 聚合预算跨连接：两条连接共用一本账，触顶的连接被拒而另一条不受牵连。
    #[tokio::test]
    async fn aggregate_budget_spans_connections() {
        let budget = Arc::new(UdpAssocBudget::new(4, 3));
        let (mut a, _fa) = table(&budget);
        let (mut b, _fb) = table(&budget);
        admit(&mut a, 10).expect("a/1");
        admit(&mut a, 11).expect("a/2");
        admit(&mut b, 20).expect("b/1");
        assert_eq!(budget.live(), 3);
        assert_eq!(
            admit(&mut b, 21).map_err(Some),
            Err(Some(UdpAssocReject::Aggregate { limit: 3 })),
            "聚合在途触顶：本连接新 assoc 必须被拒"
        );
        assert_eq!(b.sessions.len(), 1, "拒绝不驱逐本连接已有会话");
        assert_eq!(budget.live(), 3);
    }

    /// 连接关闭（表 drop ⇒ sender 全量关闭）：会话任务退出、聚合许可归零。
    #[tokio::test]
    async fn dropped_table_releases_permits_and_tasks() {
        let budget = Arc::new(UdpAssocBudget::new(8, 16));
        let fx = Arc::new(FxScope::new());
        {
            let mut t = UdpAssocTable::new(None, Arc::clone(&fx), Arc::clone(&budget));
            for id in 0..4u16 {
                admit(&mut t, id).expect("under cap");
            }
            assert_eq!(budget.live(), 4);
            assert!(fx.in_flight() >= 4, "每个会话必须有一条托管任务");
        }
        wait_until(|| budget.live() == 0 && fx.in_flight() == 0).await;
    }
}
