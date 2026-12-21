//! HTTP/3（QUIC）载具：手工 HTTP/3 帧 + QPACK 最小头块（见 [`qpack`]）+ 与 h2
//! 共享的 CONNECT-IP 会话状态机（[`crate::connect::ConnectIpSession`]）。
//!
//! 语义锚：Go `transport/internet/masque/{hub.go,dialer.go}`（v26.11.9 @ 676eaf66）
//! 的 h3 分支 + `connectip/{conn.go,client.go}`（H3 数据包走 QUIC DATAGRAM：wire =
//! varint(quarter-stream-id) || (varint(0 contextID) + IP 包；WARP 非 bare 同 Go H3
//! `NewCloudflareClientConn`）。循环/失败处理对齐 `connectip`：H3 只把 QUIC DATAGRAM
//! 作为数据面，流上的 DATAGRAM 胶囊丢弃（Go `readFromStream` 同语义）。

pub(crate) mod qpack;
mod udp;

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use http::{HeaderMap, Method, StatusCode};
use quinn::{Connection as QuinnConnection, Endpoint, RecvStream, SendStream, TransportConfig};
use rustls::{ClientConfig as RustlsClientConfig, ServerConfig as RustlsServerConfig};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::mpsc,
    time::timeout,
};
use xray_common::net::{address::Address, destination::Destination};
use xray_frame::scope::{ComponentScope, ConnScope};
use xray_transport::{
    dialer::StreamSettings,
    finalmask::build_udpmask_manager_from_json,
    memory_settings::{QuicParamsConfig, parse_quic_params_config},
    sockopt::SocketOptions,
};

use crate::{
    config::Config,
    connect::{ConnectIpSession, OnDrop},
    error::{MasqueError, Result},
    h2::build_request_headers,
};

// ===== HTTP/3 帧常量（RFC 9114 / RFC 9220 / RFC 9297） =====

const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;
const STREAM_CONTROL: u64 = 0x00;
const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const SETTING_H3_DATAGRAM: u64 = 0x33;
const MAX_HEADER_BLOCK: usize = 1 << 20;
const MAX_H3_FRAME: usize = 4 << 20;
const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(16);
const QUIC_HANDSHAKE_IDLE: Duration = Duration::from_secs(30);

/// 构造一条控制流初始字节：stream type 0x00 + SETTINGS。
fn control_stream_bytes() -> Vec<u8> {
    let mut payload = Vec::with_capacity(32);
    for (id, value) in [
        (SETTING_QPACK_MAX_TABLE_CAPACITY, 0u64),
        (SETTING_MAX_FIELD_SECTION_SIZE, MAX_HEADER_BLOCK as u64),
        (SETTING_QPACK_BLOCKED_STREAMS, 0u64),
        (SETTING_ENABLE_CONNECT_PROTOCOL, 1u64),
        (SETTING_H3_DATAGRAM, 1u64),
    ] {
        qpack::write_varint(&mut payload, id);
        qpack::write_varint(&mut payload, value);
    }
    let mut out = Vec::with_capacity(payload.len() + 16);
    qpack::write_varint(&mut out, STREAM_CONTROL);
    qpack::write_varint(&mut out, FRAME_SETTINGS);
    qpack::write_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

fn encode_frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 16);
    qpack::write_varint(&mut out, ty);
    qpack::write_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

async fn read_varint_async(rd: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let mut first = [0u8; 1];
    rd.read_exact(&mut first).await?;
    let total = 1usize << usize::from(first[0] >> 6);
    let mut buf = [0u8; 8];
    buf[0] = first[0];
    rd.read_exact(&mut buf[1..total]).await?;
    let mut cur = &buf[..total];
    qpack::read_varint(&mut cur)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "masque h3: bad varint"))
}

async fn read_frame(rd: &mut (impl AsyncRead + Unpin), max: usize) -> io::Result<(u64, Vec<u8>)> {
    let ty = read_varint_async(rd).await?;
    let len = read_varint_async(rd).await?;
    let len = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "masque h3: frame too large"))?;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("masque h3: frame payload {len} exceeds limit {max}"),
        ));
    }
    let mut payload = vec![0u8; len];
    rd.read_exact(&mut payload).await?;
    Ok((ty, payload))
}

// ===== 请求/响应头 =====

/// 服务端解析后的 CONNECT-IP 请求头。
#[derive(Debug, Clone)]
pub(crate) struct H3RequestHead {
    pub method: Method,
    pub path: String,
    pub query: Option<String>,
    pub authority: String,
    pub protocol: String,
    pub headers: HeaderMap,
}

/// 客户端请求头块编码：伪头在前（`:method`/`:protocol`/`:scheme`/`:authority`/`:path`），
/// 业务头来自 [`build_request_headers`]（WARP 形态改写同 h2）。
pub(crate) fn encode_request_block(
    config: &Config,
    authority: &str,
    warp_protocol: bool,
) -> Result<Vec<u8>> {
    let headers = build_request_headers(config)?;
    let protocol = if warp_protocol { crate::warp::CLOUDFLARE_PROTOCOL } else { "connect-ip" };
    let mut owned: Vec<(String, String)> = vec![
        (":method".into(), "CONNECT".into()),
        (":protocol".into(), protocol.into()),
        (":scheme".into(), "https".into()),
        (":authority".into(), authority.to_string()),
        (":path".into(), config.path.clone()),
    ];
    for (name, value) in headers.iter() {
        let value = value
            .to_str()
            .map_err(|e| MasqueError::Protocol(format!("masque h3: invalid header value: {e}")))?;
        owned.push((name.as_str().to_ascii_lowercase(), value.to_string()));
    }
    let fields: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    Ok(qpack::encode_header_block(&fields))
}

/// 服务端读请求头块：请求流首帧必须是 HEADERS；解码失败 = io InvalidData。
pub(crate) async fn read_request_head(recv: &mut RecvStream) -> io::Result<H3RequestHead> {
    let (ty, payload) = read_frame(recv, MAX_H3_FRAME).await?;
    if ty != FRAME_HEADERS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("masque h3: first request frame is type {ty}, expected HEADERS"),
        ));
    }
    let fields = qpack::decode_header_block(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let mut method_raw = None;
    let mut path_raw = None;
    let mut authority = String::new();
    let mut protocol = String::new();
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        match name.as_str() {
            ":method" => method_raw = Some(value),
            ":path" => path_raw = Some(value),
            ":authority" => authority = value,
            ":protocol" => protocol = value,
            ":scheme" => {},
            _ => {
                let name = http::HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("masque h3: header name: {e}"),
                    )
                })?;
                let value = http::HeaderValue::from_str(&value).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("masque h3: header value: {e}"),
                    )
                })?;
                headers.append(name, value);
            },
        }
    }
    let method_raw = method_raw
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "masque h3: missing :method"))?;
    let method = Method::from_bytes(method_raw.as_bytes()).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("masque h3: :method: {e}"))
    })?;
    let path_full = path_raw.unwrap_or_default();
    let (path, query) = match path_full.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (path_full, None),
    };
    Ok(H3RequestHead { method, path, query, authority, protocol, headers })
}

/// 写 HEADERS 响应帧（状态码 + 可选附加头）。
pub(crate) async fn write_response_headers(
    send: &mut SendStream,
    status: StatusCode,
    extra: &[(&str, &str)],
) -> io::Result<()> {
    let status_s = status.as_u16().to_string();
    let mut owned: Vec<(String, String)> = vec![(":status".to_string(), status_s)];
    for (k, v) in extra {
        owned.push(((*k).to_string(), (*v).to_string()));
    }
    let fields: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let block = qpack::encode_header_block(&fields);
    let frame = encode_frame(FRAME_HEADERS, &block);
    send.write_all(&frame).await?;
    send.flush().await
}

// ===== 双工流适配（DATA 帧 ↔ duplex 字节流） =====

/// 在 `scope` 账本里起一对泵：app↔quinn bidi 流（DATA 帧封装/解封）。
///
/// - 上行：app 读 → DATA 帧写 send；app EOF → FIN（半关闭）。
/// - 下行：recv 读 H3 帧 → DATA 载荷写 app；EOF/错 → 关闭 app 写端（session 读 侧见 EOF 退出）。
pub(crate) fn spawn_bidi_pump(
    scope: &ConnScope,
    app: DuplexStream,
    mut send: SendStream,
    mut recv: RecvStream,
) -> io::Result<()> {
    let (mut app_rd, mut app_wr) = tokio::io::split(app);
    scope
        .spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let frame = encode_frame(FRAME_DATA, &buf[..n]);
                        if send.write_all(&frame).await.is_err() {
                            break;
                        }
                        let _ = send.flush().await;
                    },
                }
            }
            let _ = send.finish();
        })
        .map_err(|e| io::Error::other(format!("masque h3: uplink pump spawn rejected: {e}")))?;
    scope
        .spawn(async move {
            while let Ok((ty, payload)) = read_frame(&mut recv, MAX_H3_FRAME).await {
                if ty == FRAME_DATA
                    && !payload.is_empty()
                    && app_wr.write_all(&payload).await.is_err()
                {
                    break;
                }
                // HEADERS trailer / 其他帧忽略（CONNECT-IP 不使用 trailer）
            }
        })
        .map_err(|e| io::Error::other(format!("masque h3: downlink pump spawn rejected: {e}")))?;
    Ok(())
}

// ===== QUIC 参数 / 拥塞控制 / 传输配置 =====

fn quic_params(settings: &StreamSettings) -> io::Result<Option<QuicParamsConfig>> {
    parse_quic_params_config(settings.finalmask_json.as_ref().and_then(|f| f.get("quicParams")))
}

fn build_transport_config(qp: Option<&QuicParamsConfig>, client: bool) -> Result<TransportConfig> {
    let mut tc = TransportConfig::default();
    // Go `InitialPacketSize: 1350`（quic-go Config；保证初始路径可载 1280 字节
    // CONNECT-IP 载荷 + QUIC/HTTP3 开销）。
    tc.initial_mtu(1350);
    // EnableDatagrams: true（双向开启；quinn 以缓冲区 Some 宣告支持）。
    tc.datagram_receive_buffer_size(Some(128 * 1024));
    tc.datagram_send_buffer_size(128 * 1024);
    let idle_secs = qp.map_or(0, |q| q.max_idle_timeout);
    let idle = if idle_secs > 0 {
        Duration::from_secs(u64::try_from(idle_secs).unwrap_or(u64::MAX))
    } else {
        QUIC_HANDSHAKE_IDLE
    };
    tc.max_idle_timeout(Some(
        idle.try_into().map_err(|e| {
            MasqueError::Protocol(format!("masque h3: maxIdleTimeout invalid: {e}"))
        })?,
    ));
    let keep_alive = match qp.map(|q| q.keep_alive_period) {
        Some(v) if v > 0 => Some(Duration::from_secs(u64::try_from(v).unwrap_or(10))),
        Some(v) if v < 0 => None,
        _ if client => Some(Duration::from_secs(10)), // Go net.QuicgoH3KeepAlivePeriod
        _ => None,
    };
    tc.keep_alive_interval(keep_alive);
    if let Some(q) = qp {
        let stream_win = if q.max_stream_receive_window > 0 {
            Some(q.max_stream_receive_window)
        } else if q.init_stream_receive_window > 0 {
            Some(q.init_stream_receive_window)
        } else {
            None
        };
        if let Some(w) = stream_win {
            let v = quinn::VarInt::from_u64(w).map_err(|e| {
                MasqueError::Protocol(format!("masque h3: stream window VarInt: {e}"))
            })?;
            tc.stream_receive_window(v);
        }
        let conn_win = if q.max_connection_receive_window > 0 {
            Some(q.max_connection_receive_window)
        } else if q.init_connection_receive_window > 0 {
            Some(q.init_connection_receive_window)
        } else {
            None
        };
        if let Some(w) = conn_win {
            let v = quinn::VarInt::from_u64(w).map_err(|e| {
                MasqueError::Protocol(format!("masque h3: connection window VarInt: {e}"))
            })?;
            tc.receive_window(v);
        }
        if q.max_incoming_streams > 0 {
            let v = quinn::VarInt::from_u64(q.max_incoming_streams as u64).map_err(|e| {
                MasqueError::Protocol(format!("masque h3: maxIncomingStreams VarInt: {e}"))
            })?;
            tc.max_concurrent_bidi_streams(v);
        } else if q.max_incoming_streams < 0 {
            // Go dialer 传 -1：quic-go populateConfig 归一为 0（对端不得开 bidi）。
            tc.max_concurrent_bidi_streams(quinn::VarInt::from_u32(0));
        }
        if q.disable_path_mtu_discovery {
            tc.mtu_discovery_config(None);
        }
        if q.disable_gso {
            tc.enable_segmentation_offload(false);
        }
    }
    if client && qp.is_none() {
        // Go dialer h3 恒 MaxIncomingStreams=-1；保持对端不可开 bidi（CONNECT-IP 只用
        // 客户端发起的请求流 + 服务端单向控制流）。
        tc.max_concurrent_bidi_streams(quinn::VarInt::from_u32(0));
    }
    let slot = xray_transport_quic::congestion_swappable::install_swappable_cc(&mut tc);
    xray_transport_quic::congestion_swappable::apply_quic_params_cc(
        &slot,
        qp,
        xray_transport_quic::congestion_swappable::CcSemantics::MasqueH3,
    )
    .map_err(|e| MasqueError::Protocol(format!("masque h3: quicParams congestion: {e}")))?;
    Ok(tc)
}

// ===== 客户端连接 =====

/// WARP（Cloudflare）QUIC 连接 ID 长度（Go `dialer.go:110` `ConnectionIDLength = 20`）。
struct WarpCidGenerator;

impl quinn::ConnectionIdGenerator for WarpCidGenerator {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let mut bytes = [0u8; crate::warp::CONNECTION_ID_LENGTH];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
        quinn::ConnectionId::new(&bytes)
    }

    fn cid_len(&self) -> usize {
        crate::warp::CONNECTION_ID_LENGTH
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

async fn resolve_dest(dest: &Destination) -> io::Result<SocketAddr> {
    let port = dest.port().value();
    match dest.address() {
        Address::IPv4(v4) => Ok(SocketAddr::new((*v4).into(), port)),
        Address::IPv6(v6) => Ok(SocketAddr::new((*v6).into(), port)),
        Address::Domain(d) => {
            tokio::net::lookup_host((d.as_str(), port)).await?.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "masque h3: DNS resolve failed")
            })
        },
    }
}

/// H3 客户端拨号：QUIC endpoint/UDP+finalmask → TLS(ALPN=h3) → 控制流 SETTINGS →
/// extended CONNECT(HEADERS) → 2xx 检查 → 共享 CONNECT-IP 会话（数据报走 QUIC）。
#[allow(
    clippy::too_many_arguments,
    reason = "客户端拨号上下文（dest/sockopt/settings/config/tls/SNI/authority）与 Go dialer.go Dial 参数面一一对应"
)]
pub(crate) async fn connect_h3(
    dest: &Destination,
    sockopt: &SocketOptions,
    settings: &StreamSettings,
    config: &Config,
    tls: RustlsClientConfig,
    server_name: &str,
    authority: &str,
) -> Result<ConnectIpSession> {
    let dest_addr = resolve_dest(dest).await?;
    let qp = quic_params(settings)?;
    let udpmask = build_udpmask_manager_from_json(settings.finalmask_json.as_ref())?;
    let mut tls = tls;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| MasqueError::Protocol(format!("masque h3: QuicClientConfig: {e}")))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(crypto));
    client_cfg.transport_config(Arc::new(build_transport_config(qp.as_ref(), true)?));
    let bind_addr: SocketAddr = if dest_addr.is_ipv6() {
        "[::]:0".parse().expect("valid ipv6 unspecified")
    } else {
        "0.0.0.0:0".parse().expect("valid ipv4 unspecified")
    };
    let bound =
        udp::BoundUdp::bind(bind_addr, sockopt, Some(&udpmask), true).map_err(MasqueError::Io)?;
    let mut endpoint_config = quinn::EndpointConfig::default();
    if config.warp.is_some() {
        endpoint_config.cid_generator(|| Box::new(WarpCidGenerator));
    }
    let mut endpoint = bound.into_endpoint(endpoint_config, None).map_err(MasqueError::Io)?;
    endpoint.set_default_client_config(client_cfg);
    let connecting = endpoint
        .connect(dest_addr, server_name)
        .map_err(|e| MasqueError::Protocol(format!("masque h3: connect: {e}")))?;
    let conn = timeout(QUIC_HANDSHAKE_TIMEOUT, connecting)
        .await
        .map_err(|_| {
            MasqueError::Io(io::Error::new(io::ErrorKind::TimedOut, "masque h3: handshake timeout"))
        })?
        .map_err(|e| MasqueError::Protocol(format!("masque h3: QUIC handshake: {e}")))?;

    let conn_scope = ComponentScope::new("masque-h3-conn");
    // 控制流（SETTINGS）必须先于 extended CONNECT 发出（Go/HTTP3 SETTINGS 协商）。
    let mut control = conn
        .open_uni()
        .await
        .map_err(|e| MasqueError::Protocol(format!("masque h3: open control stream: {e}")))?;
    control
        .write_all(&control_stream_bytes())
        .await
        .map_err(|e| MasqueError::Protocol(format!("masque h3: write SETTINGS: {e}")))?;
    let _ = control.flush().await;

    // 连接驱动（ComponentScope-owned）：保活控制流 + 吸干对端 uni 流（服务端控制流）。
    let conn_ctrl = conn.clone();
    let _ = conn_scope.spawn(async move {
        let _control = control; // 保持控制流打开到 QUIC 连接结束
        loop {
            tokio::select! {
                _ = conn_ctrl.closed() => break,
                res = conn_ctrl.accept_uni() => match res {
                    Ok(mut uni) => {
                        let mut scratch = vec![0u8; 4096];
                        loop {
                            match AsyncReadExt::read(&mut uni, &mut scratch).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {},
                            }
                        }
                    },
                    Err(_) => break,
                },
            }
        }
    });

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| MasqueError::Protocol(format!("masque h3: open request stream: {e}")))?;
    let qsid = u64::from(send.id()) / 4;
    let (dgram_tx, dgram_rx) = mpsc::channel::<Vec<u8>>(128);
    let conn_dg = conn.clone();
    let _ = conn_scope.spawn(async move {
        while let Ok(data) = conn_dg.read_datagram().await {
            let mut cur = &data[..];
            let Some(qs) = qpack::read_varint(&mut cur) else {
                continue;
            };
            if qs != qsid {
                continue;
            }
            if dgram_tx.send(cur.to_vec()).await.is_err() {
                break;
            }
        }
    });

    let warp = config.warp.is_some();
    let head_block = encode_request_block(config, authority, warp)?;
    let head_frame = encode_frame(FRAME_HEADERS, &head_block);
    send.write_all(&head_frame)
        .await
        .map_err(|e| MasqueError::Protocol(format!("masque h3: write request HEADERS: {e}")))?;
    send.flush()
        .await
        .map_err(|e| MasqueError::Protocol(format!("masque h3: flush request HEADERS: {e}")))?;

    // 读响应 HEADERS（跳过其他帧）。
    let status = loop {
        let (ty, payload) = read_frame(&mut recv, MAX_H3_FRAME)
            .await
            .map_err(|e| MasqueError::Protocol(format!("masque h3: read response: {e}")))?;
        if ty != FRAME_HEADERS {
            continue;
        }
        let fields = qpack::decode_header_block(&payload)?;
        let status = fields
            .iter()
            .find_map(|(k, v)| (k == ":status").then(|| v.parse::<u16>().ok()).flatten())
            .ok_or_else(|| MasqueError::Protocol("masque h3: response missing :status".into()))?;
        break StatusCode::from_u16(status)
            .map_err(|e| MasqueError::Protocol(format!("masque h3: invalid :status: {e}")))?;
    };
    if !status.is_success() {
        let _ = send.finish();
        conn.close(quinn::VarInt::from_u32(0), b"masque request rejected");
        return Err(MasqueError::Rejected(status));
    }

    // 共享 CONNECT-IP 会话：流适配经 duplex 泵（DATA 帧 ↔ 胶囊字节流），IP 包
    // 走 QUIC DATAGRAM（bare=false：Go H3 connectip 恒 contextID=0 前缀）。
    let (app_io, pump_io) = tokio::io::duplex(128 * 1024);
    let stream_scope = ConnScope::new();
    spawn_bidi_pump(&stream_scope, pump_io, send, recv).map_err(MasqueError::Io)?;
    Ok(ConnectIpSession::new_h3_client(
        app_io,
        conn,
        qsid,
        false,
        dgram_rx,
        conn_scope,
        stream_scope,
    ))
}

// ===== 服务端 endpoint / 连接驱动 =====

/// 创建 H3 服务端 QUIC endpoint（UDP bind + sockopt + finalmask + TLS ALPN=h3）。
pub(crate) fn build_server_endpoint(
    addr: SocketAddr,
    settings: &StreamSettings,
    sockopt: &SocketOptions,
    tls: Arc<RustlsServerConfig>,
) -> io::Result<(Endpoint, SocketAddr)> {
    let qp = quic_params(settings).map_err(io::Error::other)?;
    let udpmask = build_udpmask_manager_from_json(settings.finalmask_json.as_ref())?;
    let tc = build_transport_config(qp.as_ref(), false).map_err(io::Error::other)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from((*tls).clone())
        .map_err(|e| io::Error::other(format!("masque h3: QuicServerConfig: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_cfg.transport_config(Arc::new(tc));
    let bound = udp::BoundUdp::bind(addr, sockopt, Some(&udpmask), false)?;
    let endpoint = bound.into_endpoint(quinn::EndpointConfig::default(), Some(server_cfg))?;
    let local = endpoint.local_addr()?;
    Ok((endpoint, local))
}

/// 写服务端控制流 SETTINGS（在连接级 ComponentScope 任务里保活到连接结束）。
pub(crate) async fn start_server_control(
    conn: &QuinnConnection,
    scope: &ComponentScope,
) -> io::Result<()> {
    let mut control = conn
        .open_uni()
        .await
        .map_err(|e| io::Error::other(format!("masque h3: open server control: {e}")))?;
    control
        .write_all(&control_stream_bytes())
        .await
        .map_err(|e| io::Error::other(format!("masque h3: server SETTINGS: {e}")))?;
    let _ = control.flush().await;
    let conn_ctrl = conn.clone();
    scope
        .spawn(async move {
            let _control = control;
            let _ = conn_ctrl.closed().await;
        })
        .map_err(|e| io::Error::other(format!("masque h3: control keepalive spawn: {e}")))?;
    Ok(())
}

/// 吸干对端单向流（客户端控制流 / QPACK 流），避免接收缓冲滞留。
pub(crate) fn spawn_uni_drain(conn: QuinnConnection, scope: &ComponentScope) -> io::Result<()> {
    scope
        .spawn(async move {
            while let Ok(mut uni) = conn.accept_uni().await {
                let mut scratch = vec![0u8; 4096];
                loop {
                    match AsyncReadExt::read(&mut uni, &mut scratch).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {},
                    }
                }
            }
        })
        .map_err(|e| io::Error::other(format!("masque h3: uni drain spawn: {e}")))?;
    Ok(())
}

/// H3 服务端 DATAGRAM 路由表（按 quarter stream ID 分发到各 CONNECT 流）。
pub(crate) struct H3DatagramRouter {
    routes: Mutex<HashMap<u64, mpsc::Sender<Vec<u8>>>>,
}

impl H3DatagramRouter {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self { routes: Mutex::new(HashMap::new()) })
    }

    /// 为一条 CONNECT 流登记数据报通道；返回 (接收端, 注销钩子)。
    pub(crate) fn register(self: &Arc<Self>, qsid: u64) -> (mpsc::Receiver<Vec<u8>>, OnDrop) {
        let (tx, rx) = mpsc::channel(128);
        self.routes.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(qsid, tx);
        let router = Arc::clone(self);
        let guard = OnDrop(Some(Box::new(move || {
            router.routes.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&qsid);
        })));
        (rx, guard)
    }

    /// 连接级 DATAGRAM 解复用任务（ComponentScope-owned）。
    pub(crate) fn spawn_demux(
        self: &Arc<Self>,
        conn: QuinnConnection,
        scope: &ComponentScope,
    ) -> io::Result<()> {
        let router = Arc::clone(self);
        scope
            .spawn(async move {
                loop {
                    let Ok(data) = conn.read_datagram().await else { break };
                    let mut cur = &data[..];
                    let Some(qsid) = qpack::read_varint(&mut cur) else {
                        continue;
                    };
                    let tx = router
                        .routes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&qsid)
                        .cloned();
                    if let Some(tx) = tx {
                        // 有界信道满 => 丢弃该数据报（UDP 语义，不阻塞其它流）。
                        let _ = tx.try_send(cur.to_vec());
                    }
                }
            })
            .map_err(|e| io::Error::other(format!("masque h3: datagram demux spawn: {e}")))?;
        Ok(())
    }
}

/// 发送 200 + Capsule-Protocol 响应头（accept 路径）。
pub(crate) async fn send_ok_headers(send: &mut SendStream) -> io::Result<()> {
    write_response_headers(send, StatusCode::OK, &[("capsule-protocol", "?1")]).await
}

/// 发送错误状态响应并结束响应流。
pub(crate) async fn send_error_response(
    send: &mut SendStream,
    status: StatusCode,
    www_authenticate: Option<&str>,
) -> io::Result<()> {
    let mut extra = Vec::new();
    if let Some(v) = www_authenticate {
        extra.push(("www-authenticate", v));
    }
    write_response_headers(send, status, &extra).await?;
    finish_send_after(send).await;
    Ok(())
}

async fn finish_send_after(send: &mut SendStream) {
    let _ = send.finish();
    let _ = send.flush().await;
}

/// 把 QUIC 流 + 数据报路由封装为服务端会话（proxy/transport acceptor 消费）。
pub(crate) struct H3ServerTunnel {
    pub app_io: DuplexStream,
    pub conn: QuinnConnection,
    pub qsid: u64,
    pub dgram_rx: mpsc::Receiver<Vec<u8>>,
    pub route_guard: OnDrop,
    pub stream_scope: ConnScope,
}

impl H3ServerTunnel {
    pub(crate) fn into_session(self) -> ConnectIpSession {
        ConnectIpSession::new_h3_server(
            self.app_io,
            self.conn,
            self.qsid,
            false,
            self.dgram_rx,
            self.route_guard,
            self.stream_scope,
        )
    }
}
