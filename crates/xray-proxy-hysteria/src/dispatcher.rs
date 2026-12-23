//! Hysteria outbound → DialBridge 适配器。
//!
//! 把 `HysteriaClient`（QUIC stream）接入 dispatcher 的 `DialBridge`：
//! `make_dial_fn` 闭包内部 dial → `HysteriaClient::tcp()` → `HysteriaConn`
//! （poll 式适配器，无中转缓冲/无 pump 任务）；UDP 走 XUDP 帧语义桥。

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
};

use skeleton_infra::fx::Spawned;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::OnceCell,
};
use xray_app_dispatcher::default::DialFn;
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_frame::{LogFacade, PluginContext};
use xray_transport::connection::Connection;
use xray_transport_hysteria::{
    conn::{HysteriaConn, InterConn},
    dialer::{ClientManager, DialDestination, HysteriaTransport},
    proto_config::Config as ProtoConfig,
};
use xray_xudp::packet::{PacketWriter, ParsedFrame, classify_frame};

use crate::{
    config::HysteriaConfig,
    protocol::{Defragger, UdpMessage, parse_body},
    resolver::ServerResolver,
};

/// 出站泵诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "hysteria"，target `xray_frame::hysteria` +
/// mask_secrets。只在拨号失败/pump 错误分支发射；pump 循环外取一次引用
/// （坑约束⑫热路径零每包开销）。
static DISPATCH_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("hysteria", vec![]));

/// Hysteria duplex 缓冲（与 tuic 一致：64 KiB）。
const DUPLEX_BUF_SIZE: usize = 64 * 1024;

/// XUDP GlobalID 长度（与 Go `xudp` 一致）。
const GLOBAL_ID_LEN: usize = 8;

/// 单个 UDP datagram 读缓冲上限。
const RECV_BUF_SIZE: usize = 65535;

/// Hysteria UDP 连接包装：内部用 `tokio::io::duplex` 桥接 `InterConn`。
///
/// duplex 内的 XUDP 帧流 ↔ `InterConn`（QUIC datagram session）——这是**语义**
/// 桥（XUDP 拆帧/组帧 + defrag + 分片），不是纯中转，故保留 pump。
/// TCP 路径不经这里：`InterStreamConn` 直接由 `HysteriaConn` 包装（零中转）。
///
/// `_pump` 字段保证桥接 task 生命周期与连接一致——drop 时自动 abort。
pub struct HysteriaUdpConnection {
    inner: DuplexStream,
    _pump: Spawned<Option<()>>,
}

impl AsyncRead for HysteriaUdpConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HysteriaUdpConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Connection for HysteriaUdpConnection {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }
}

impl HysteriaUdpConnection {
    /// 从 InterConn（UDP session）构造：spawn XUDP↔UdpMessage 桥接 pump。
    fn from_udp(
        ctx: &PluginContext,
        conn: Arc<InterConn>,
        default_dest: Destination,
    ) -> std::io::Result<Self> {
        let (client_io, server_io) = tokio::io::duplex(DUPLEX_BUF_SIZE);
        // 拒发（闸关停机 / 容量触顶）typed 上抛：桥接泵缺位 = 连接不可用，禁 panic。
        let pump =
            ctx.spawn_conn(pump_hysteria_udp(conn, server_io, default_dest)).map_err(|err| {
                std::io::Error::other(format!("hysteria udp bridge pump spawn rejected: {err}"))
            })?;
        Ok(Self { inner: client_io, _pump: pump })
    }
}

/// XUDP 帧 ↔ hysteria UdpMessage 双向桥（对应 Go `Client.Process` UDP 分支）。
///
/// - up：duplex 字节流内的 XUDP 帧 → `classify_frame` 拆帧 → [`UdpMessage`] （frag 0/1，per-packet
///   target 或 default dest）→ [`InterConn::write`]。
/// - down：[`InterConn::read`] → [`UdpMessage::parse`] → [`Defragger`] → 回包来源 addr → XUDP
///   帧写回 duplex。
async fn pump_hysteria_udp(
    conn: Arc<InterConn>,
    server_io: DuplexStream,
    default_dest: Destination,
) {
    let log = &*DISPATCH_LOG;
    let (mut rd, mut wr) = tokio::io::split(server_io);
    let default_addr = dest_net_addr(&default_dest);
    let up_conn = Arc::clone(&conn);

    // up: duplex rd → XUDP 帧解析 → UdpMessage → InterConn write
    let up = async move {
        let mut accum: Vec<u8> = Vec::new();
        // 解析游标（GH #229）：逐帧 `drain(..consumed)` 在一次 8 KiB 读含 N 个小帧时
        // 会做 N 次前端 memmove；改为只推进 offset，读入新字节前一次压实。
        let mut off = 0usize;
        let mut buf = vec![0u8; 8 * 1024];
        // wire 帧缓冲随 pump 持久化（clear + 复用容量），消每包一次堆分配
        let mut wire: Vec<u8> = Vec::new();
        loop {
            // 先把 accum 里能切的帧消费完；流结束帧（End）与 link EOF 同路径收尾
            loop {
                match parse_and_forward(&up_conn, &accum, off, &default_addr, &mut wire).await {
                    Ok(UplinkStep::Frame(next)) => off = next,
                    Ok(UplinkStep::NeedMore) => break,
                    Ok(UplinkStep::Ended) => return,
                    Err(e) => {
                        log.debug(format!("hysteria udp up forward error: {e}"));
                        return;
                    },
                }
            }
            // 整轮解析后的唯一一次压实：残尾（不完整帧）字节原样保留。
            if off > 0 {
                accum.drain(..off);
                off = 0;
            }
            match rd.read(&mut buf).await {
                Ok(0) => return, // link EOF
                Ok(n) => accum.extend_from_slice(&buf[..n]),
                Err(e) => {
                    log.debug(format!("hysteria udp up read error: {e}"));
                    return;
                },
            }
        }
    };

    // down: InterConn read → UdpMessage → Defragger → XUDP 帧 → duplex wr
    let close_conn = Arc::clone(&conn);
    let down = async move {
        let mut df = Defragger::new();
        let global_id: [u8; GLOBAL_ID_LEN] = rand::random();
        let mut buf = vec![0u8; RECV_BUF_SIZE];
        // 帧缓冲随 pump 持久化（clear + 复用容量），消每包一次堆分配
        let mut frame = Vec::with_capacity(RECV_BUF_SIZE + 64);
        loop {
            let n = match conn.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    log.debug(format!("hysteria udp down read error: {e}"));
                    break;
                },
            };
            if n == 0 {
                break;
            }
            // UdpSessionManager 投递时已剥除 4B session id 信封（Go 由
            // ParseUDPMessage 读出、本桥不消费）→ 直接就地解析消息体，
            // 不再经「补 4B 哑元 + 拥有化 UdpMessage」中转（每包省 2 遍 memcpy）。
            // Go UDPReader.ReadFrom：解析/重组失败 continue 跳过
            let Ok(body) = parse_body(&buf[..n]) else {
                continue;
            };
            if body.frag_count <= 1 {
                // 非分片快路：载荷借用 buf，直接写回 XUDP 帧
                // （Defragger::feed 对 frag_count<=1 是原样返回、不动状态 →
                //  与走 feed 等价；分片路才需拥有化持有分片）。
                let Some(source) = parse_udp_source(body.addr) else {
                    continue;
                };
                // 回包帧来源 = UdpMessage.addr（与 freedom pump_response 同款 per-packet 帧）
                frame.clear();
                {
                    let mut pw = PacketWriter::new(&mut frame, source, global_id);
                    if pw.write_packet(body.data).is_err() {
                        break;
                    }
                }
                if wr.write_all(&frame).await.is_err() {
                    break; // client 侧已关闭
                }
                continue;
            }
            // 分片路：重组需跨包持有分片 → 拥有化后进 Defragger
            let msg = UdpMessage {
                session_id: 0,
                packet_id: body.packet_id,
                frag_id: body.frag_id,
                frag_count: body.frag_count,
                addr: body.addr.to_string(),
                data: body.data.to_vec(),
            };
            let Some(msg) = df.feed(msg) else {
                continue;
            };
            let Some(source) = parse_udp_source(&msg.addr) else {
                continue;
            };
            frame.clear();
            {
                let mut pw = PacketWriter::new(&mut frame, source, global_id);
                if pw.write_packet(&msg.data).is_err() {
                    break;
                }
            }
            if wr.write_all(&frame).await.is_err() {
                break; // client 侧已关闭
            }
        }
        let _ = wr.shutdown().await;
    };

    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
    let _ = close_conn.close().await;
}

/// 上行拆帧结论（parse_and_forward 的返回值）。
#[derive(Debug, PartialEq, Eq)]
enum UplinkStep {
    /// 消费了一帧；值为下一帧起点的绝对 offset（`accum` 里可能还有完整帧）
    Frame(usize),
    /// `accum` 为空或帧不完整：等更多字节
    NeedMore,
    /// 读到流结束帧（XUDP End）：上行 EOF 收尾，不再等承载
    Ended,
}

/// 从 accum 前端解析一个 XUDP 帧 → `UdpMessage` → 写 InterConn。
///
/// 致命错误返回 `Err`。
async fn parse_and_forward(
    conn: &Arc<InterConn>,
    accum: &[u8],
    off: usize,
    default_addr: &str,
    wire: &mut Vec<u8>,
) -> io::Result<UplinkStep> {
    if accum[off..].is_empty() {
        return Ok(UplinkStep::NeedMore);
    }
    let pkt = match classify_frame(&accum[off..]) {
        ParsedFrame::Frame(pkt) => pkt,
        // 流结束帧（XUDP End）：与 link EOF 同路径收尾，不得继续等更多字节
        ParsedFrame::Ended => return Ok(UplinkStep::Ended),
        // 半帧：等更多字节
        ParsedFrame::NeedMore => return Ok(UplinkStep::NeedMore),
        ParsedFrame::Invalid(e, _) => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
        },
    };
    let consumed = pkt.consumed;
    let addr = pkt.target.as_ref().map(dest_net_addr).unwrap_or_else(|| default_addr.to_string());
    // 载荷借用 accum；UdpMessage 要拥有型载荷（与旧路径的载荷 Vec 同成本）
    let msg = UdpMessage {
        session_id: 0, // 真实 id 由 InterConn::write 信封注入
        packet_id: 0,
        frag_id: 0,
        frag_count: 1,
        addr,
        data: pkt.data.to_vec(),
    };
    if let Err(e) = write_udp_message(conn, &msg, wire).await {
        // 对齐 Go UDPWriter（client.go:209-223）：DatagramTooLarge 属可恢复
        // 错误——丢弃本包继续（UDP 语义），不杀 relay 会话。
        DISPATCH_LOG.debug(format!("hysteria udp up forward error: {e}"));
    }
    Ok(UplinkStep::Frame(off + consumed))
}

/// QUIC datagram 单帧 payload 上限：1200（Go `hysteria.MaxDatagramFrameSize`）
/// − 4（InterConn session id 信封）− 9（quinn `Datagram::SIZE_BOUND` 帧界）=
/// 1187，保证加信封后的 datagram 不超对端上限。超限消息按 Go `UDPWriter`
/// （client.go:209-219 DatagramTooLarge→FragUDPMessage）同款语义分片；对端
/// UDPReader+Defragger 天然重组。
pub(crate) const MAX_DATAGRAM_PAYLOAD: usize = 1200 - 4 - 9;

/// 序列化 UdpMessage 并经 InterConn 写出；超 MTU 时自动分片。
/// 写入 body 已剥 4B session_id 字段（InterConn::write 注入真实 id 信封）。
///
/// `wire` 由调用方在 pump 循环外持久持有（clear + 复用容量）——非 frag 快路
/// 直接就地序列化 `msg`，不再 `to_vec()` 克隆整个 UdpMessage。
pub(crate) async fn write_udp_message(
    conn: &Arc<InterConn>,
    msg: &UdpMessage,
    wire: &mut Vec<u8>,
) -> io::Result<()> {
    if msg.size() > MAX_DATAGRAM_PAYLOAD {
        for frag in crate::protocol::frag_udp_message(msg, MAX_DATAGRAM_PAYLOAD) {
            write_one_frame(conn, &frag, wire).await?;
        }
        return Ok(());
    }
    write_one_frame(conn, msg, wire).await
}

/// 单个 UdpMessage 帧 → `InterConn::write`。
async fn write_one_frame(
    conn: &Arc<InterConn>,
    msg: &UdpMessage,
    wire: &mut Vec<u8>,
) -> io::Result<()> {
    wire.clear();
    wire.resize(msg.size(), 0);
    let n = msg.serialize(wire);
    if n == 0 {
        return Ok(()); // 序列化超上限（不应发生）
    }
    conn.write(&wire[4..n]).await?;
    Ok(())
}

/// Destination → `"host:port"`（Address Display 对 IPv6 已加方括号，与 Go `NetAddr` 一致）。
pub(crate) fn dest_net_addr(dest: &Destination) -> String {
    format!("{}:{}", dest.address(), dest.port().value())
}

/// `"host:port"` → UDP Destination（对应 Go `net.ParseDestination("udp:"+addr)`）。
///
/// 解析失败返回 `None`（调用方跳过该消息，对齐 Go `ReadFrom` 的 continue）。
pub(crate) fn parse_udp_source(addr: &str) -> Option<Destination> {
    let (host, port) = addr.rsplit_once(':')?;
    let port = Port::new(port.parse::<u16>().ok()?);
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let address = host
        .parse::<std::net::IpAddr>()
        .map(Address::from)
        .unwrap_or_else(|_| Address::new_domain(host));
    Some(Destination::udp(address, port))
}

/// 构造 DialBridge 用的 DialFn 闭包（lazy init 模式）。
///
/// 闭包捕获 `HysteriaConfig` + `Arc<dyn HysteriaTransport>`。
/// 首次 dial 时通过 `OnceCell` lazy init `ClientManager`，
/// 然后 `client_manager.get_or_create` → 按 dest.network 走 `client.tcp()`（QUIC stream
/// → `HysteriaConn` 直连）或 `client.udp()`（QUIC datagram session → XUDP 语义桥）。
///
/// # Panics
/// 不会 panic；任何错误以 `Err(String)` 返回。
pub fn make_hysteria_dial_fn(
    config: HysteriaConfig,
    transport: Arc<dyn HysteriaTransport>,
    ctx: Arc<PluginContext>,
) -> DialFn {
    let client_manager: Arc<OnceCell<ClientManager>> = Arc::new(OnceCell::new());
    // TTL 有界的服务器地址解析（GH #241）：同一答案在 TTL 内复用，避免每次拨号
    // 都换一个 client 身份把旧 QUIC endpoint 永久留在缓存里。
    let resolver = Arc::new(ServerResolver::new(ServerResolver::DEFAULT_TTL));
    // 闭包外 clone，避免 move 闭包内重复 clone 导致 Copy trait 缺失
    let config_clone = config.clone();
    let transport_clone = Arc::clone(&transport);

    Arc::new(move |dest: &Destination| {
        // clone dest 以获得 'static 所有权，满足 PinFuture 要求
        let dest = dest.clone();
        let config = config_clone.clone();
        let transport = Arc::clone(&transport_clone);
        let client_manager = Arc::clone(&client_manager);
        let resolver = Arc::clone(&resolver);
        let ctx = Arc::clone(&ctx);

        Box::pin(async move {
            // lazy init ClientManager（首次 dial 时构造）
            let manager =
                client_manager.get_or_init(|| async { ClientManager::new(transport) }).await;

            // resolve server address from config
            let server_addr_str = &config.server_addr;
            let server_name = &config.server_name;
            // server_addr 可为 IP:port 或域名：IP 直接命中，域名经解析器（TTL 内复用，
            // 失败沿用上次成功答案）。地址变化由 ClientManager 退役旧 client。
            let udp_addr = resolver.resolve(server_addr_str).await?;
            let dial_dest = DialDestination { udp_addr, host: server_name.clone() };

            let proto_config = Arc::new(ProtoConfig {
                // 配置语法 `base64:` 只属入站配置面，不上 wire（GH #255）：header 值
                // 走 `auth_header_value` 规范化一次，连接池之前定值。
                auth: config.auth_header_value().to_string(),
                udp_idle_timeout: config.udp_idle_timeout_secs as i64,
                ..ProtoConfig::default()
            });
            let quic_params = Arc::clone(&config.quic_params);

            let client = manager.get_or_create(dial_dest, proto_config, quic_params);

            // TCP 走 QUIC stream 中继；UDP 走 QUIC datagram session（InterConn）
            // 失败路径统一 warn（真实节点排障：错误静默曾导致 curl 只见连接断开）
            match dest.network() {
                Network::TCP => {
                    let result = client.tcp(dest.address(), dest.port()).await;
                    match result {
                        // QUIC stream 直连 `HysteriaConn`（poll 式适配器）：无 duplex、
                        // 无 pump 任务，每方向省掉两跳 memcpy 与一次调度往返。
                        Ok(stream) => {
                            Ok(Box::new(HysteriaConn::new(stream)) as Box<dyn Connection>)
                        },
                        Err(e) => {
                            DISPATCH_LOG.warn(format!(
                                "hysteria tcp dial failed: {e} server={server_addr_str} \
                                 target={:?}",
                                dest.address()
                            ));
                            Err(format!("hysteria tcp dial: {e}"))
                        },
                    }
                },
                Network::UDP => {
                    let result = client.udp().await;
                    match result {
                        Ok(conn) => HysteriaUdpConnection::from_udp(&ctx, conn, dest)
                            .map(|c| Box::new(c) as Box<dyn Connection>)
                            .map_err(|e| format!("hysteria udp dial: {e}")),
                        Err(e) => {
                            DISPATCH_LOG.warn(format!(
                                "hysteria udp dial failed: {e} server={server_addr_str}"
                            ));
                            Err(format!("hysteria udp dial: {e}"))
                        },
                    }
                },
                Network::Unix => {
                    Err("hysteria outbound does not support unix network in dial_fn".to_string())
                },
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use std::{pin::Pin, sync::Arc};

    use bytes::Bytes;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::mpsc,
    };
    use xray_common::net::{
        address::Address, destination::Destination, network::Network, port::Port,
    };
    use xray_transport_hysteria::{
        conn::{QuicConn, QuicStream},
        dialer::{DialDestination, HysteriaTransport, QuicConfig},
    };
    use xray_xudp::packet::{PacketReader, PacketWriter};

    use super::*;
    use crate::protocol::UdpMessage;

    /// 回声 mock QUIC conn——扮演 hysteria server。
    ///
    /// `send_datagram` 收到 wire 格式 `[session_id(4)][UdpMessage body]`：
    /// 解析后记录，并回投一条 `UdpMessage`（addr = 请求 addr）到 `receive_datagram` 侧。
    #[derive(Clone)]
    struct MockEchoConn {
        tx: mpsc::UnboundedSender<Vec<u8>>,
        rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>>,
        seen: Arc<parking_lot::Mutex<Vec<(u32, UdpMessage)>>>,
    }

    impl MockEchoConn {
        #[allow(clippy::type_complexity)] // 测试返回类型形态固定
        fn new() -> (Arc<Self>, Arc<parking_lot::Mutex<Vec<(u32, UdpMessage)>>>) {
            let (tx, rx) = mpsc::unbounded_channel();
            let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
            (
                Arc::new(Self {
                    tx,
                    rx: Arc::new(tokio::sync::Mutex::new(rx)),
                    seen: Arc::clone(&seen),
                }),
                seen,
            )
        }

        /// server 侧处理一个 client datagram：解析 + 记录 + 回投。
        fn echo(
            seen: &Arc<parking_lot::Mutex<Vec<(u32, UdpMessage)>>>,
            tx: &mpsc::UnboundedSender<Vec<u8>>,
            wire: &[u8],
        ) {
            if wire.len() < 4 {
                return;
            }
            let id = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]);
            // datagram body 不含 session id（client InterConn 信封已注入并占位 0..4）
            // → 前补 4 字节哑元对齐 UdpMessage::parse 的 8 字节头布局
            let mut full = Vec::with_capacity(wire.len());
            full.extend_from_slice(&[0u8; 4]);
            full.extend_from_slice(&wire[4..]);
            let Ok(msg) = UdpMessage::parse(&full) else {
                return;
            };
            seen.lock().push((id, msg.clone()));
            // 回包：真实 server 的回包来源 = 请求目标
            let resp = UdpMessage {
                session_id: 0,
                packet_id: 0,
                frag_id: 0,
                frag_count: 1,
                addr: msg.addr,
                data: msg.data,
            };
            let mut buf = vec![0u8; resp.size()];
            let n = resp.serialize(&mut buf);
            let mut wire_resp = Vec::with_capacity(n);
            // server 侧 InterConn 同 flow 复用同一 session id
            wire_resp.extend_from_slice(&id.to_be_bytes());
            wire_resp.extend_from_slice(&buf[4..n]);
            let _ = tx.send(wire_resp);
        }
    }

    impl QuicConn for MockEchoConn {
        fn send_datagram(
            &self,
            data: Bytes,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>> {
            let seen = Arc::clone(&self.seen);
            let tx = self.tx.clone();
            Box::pin(async move {
                Self::echo(&seen, &tx, &data);
                Ok(())
            })
        }

        fn receive_datagram(&self) -> Pin<Box<dyn Future<Output = std::io::Result<Bytes>> + Send>> {
            let rx = Arc::clone(&self.rx);
            Box::pin(async move {
                rx.lock().await.recv().await.map(Bytes::from).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "mock closed")
                })
            })
        }

        fn close_with_error(&self, _code: u64, _reason: &str) {}

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:12345".parse().unwrap()
        }

        fn remote_addr(&self) -> SocketAddr {
            "127.0.0.1:443".parse().unwrap()
        }
    }

    struct MockTransport {
        conn: Arc<MockEchoConn>,
    }

    impl HysteriaTransport for MockTransport {
        fn dial_and_authenticate(
            &self,
            _dest: &DialDestination,
            _quic_config: &QuicConfig,
            _auth_token: &str,
            _brutal_down_bps: u64,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Arc<dyn QuicConn>>> + Send>> {
            let conn = Arc::clone(&self.conn) as Arc<dyn QuicConn>;
            Box::pin(async move { Ok(conn) })
        }

        fn open_stream(
            &self,
            _conn: &Arc<dyn QuicConn>,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = std::io::Result<
                            Arc<dyn xray_transport_hysteria::conn::QuicStream>,
                        >,
                    > + Send,
            >,
        > {
            Box::pin(async { Err(std::io::Error::other("mock: udp-only transport")) })
        }
    }

    /// e2e：XUDP 帧流 → hysteria dial_fn（UDP dest）→ 桥 → InterConn → echo → 回包帧。
    #[tokio::test]
    async fn udp_dial_fn_relays_xudp_frames_through_interconn() {
        let (mock_conn, seen) = MockEchoConn::new();
        let transport = MockTransport { conn: mock_conn };
        let dial = make_hysteria_dial_fn(
            HysteriaConfig::new("127.0.0.1:443", "secret"),
            Arc::new(transport),
            std::sync::Arc::new(xray_frame::PluginContext::for_plugin("hysteria")),
        );

        let target =
            Destination::new(Address::new_domain("dns.example.com"), Port::new(53), Network::UDP);
        let alt =
            Destination::new(Address::new_domain("alt.example.com"), Port::new(5353), Network::UDP);

        let mut conn = dial(&target).await.expect("udp dial should succeed");

        // request 方向：两帧 XUDP（首帧 New + Keep 带 per-packet target）写入 Connection
        let mut frames = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frames, target.clone(), [9u8; 8]);
            pw.write_packet(b"query-1").unwrap();
            pw.write_packet_with_udp_target(b"query-2", &alt).unwrap();
        }
        conn.write_all(&frames).await.unwrap();

        // response 方向：读回 echo 帧，凑齐两帧为止
        let (p1, p2) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut acc = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = conn.read(&mut buf).await.expect("read from bridge");
                assert!(n > 0, "unexpected EOF before both echo frames");
                acc.extend_from_slice(&buf[..n]);
                let mut pr = PacketReader::new(std::io::Cursor::new(&acc));
                match (pr.read_packet(), pr.read_packet()) {
                    (Ok(Some(a)), Ok(Some(b))) => break (a, b),
                    _ => continue,
                }
            }
        })
        .await
        .expect("timed out waiting for echo frames");

        assert_eq!(p1.data(), b"query-1".as_slice());
        assert_eq!(p1.udp_target(), Some(&target));
        assert_eq!(p2.data(), b"query-2".as_slice());
        assert_eq!(p2.udp_target(), Some(&alt));

        // server 侧收到两条 hysteria UdpMessage；wire session id = InterConn 分配的首个 id
        let seen = seen.lock();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].0, 1);
        assert_eq!(seen[0].1.addr, "dns.example.com:53");
        assert_eq!(seen[0].1.data, b"query-1".as_slice());
        assert_eq!(seen[1].0, 1);
        assert_eq!(seen[1].1.addr, "alt.example.com:5353");
        assert_eq!(seen[1].1.data, b"query-2".as_slice());
    }

    /// 从 UDP 桥接连接读出一个 XUDP 帧（回包方向）。
    async fn read_one_xudp_frame<R: tokio::io::AsyncRead + Unpin>(
        conn: &mut R,
    ) -> xray_xudp::packet::PacketData {
        let mut acc = Vec::new();
        let mut buf = [0u8; 4096];
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let n = conn.read(&mut buf).await.expect("read from bridge");
                assert!(n > 0, "unexpected EOF before echo frame");
                acc.extend_from_slice(&buf[..n]);
                let mut pr = PacketReader::new(std::io::Cursor::new(&acc));
                if let Ok(Some(p)) = pr.read_packet() {
                    break p;
                }
            }
        })
        .await
        .expect("timed out waiting for echo frame")
    }

    /// 多完整帧 + 残尾：游标只推进已消费字节、NeedMore 不推进，残尾字节原样留待
    /// 下一次读入（GH #229：一次读含 N 小帧不再 N 次前端 memmove）。
    #[tokio::test]
    async fn parse_and_forward_multi_frame_keeps_partial_tail() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn = Arc::new(InterConn::new(local, remote, 1, 8));
        let sent = Arc::new(parking_lot::Mutex::new(Vec::<Bytes>::new()));
        {
            let sent = Arc::clone(&sent);
            conn.set_write_fn(move |payload| {
                let sent = Arc::clone(&sent);
                async move {
                    sent.lock().push(payload);
                    Ok(())
                }
            });
        }

        let dest =
            Destination::new(Address::new_domain("d.example.com"), Port::new(53), Network::UDP);
        let mut frames = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frames, dest, [9u8; 8]);
            pw.write_packet(b"one").unwrap();
            pw.write_packet(b"two").unwrap();
        }
        let two_frames_len = frames.len();
        // 第三帧只到 3 字节（残尾）
        let mut third = Vec::new();
        {
            let alt =
                Destination::new(Address::new_domain("e.example.com"), Port::new(53), Network::UDP);
            let mut pw = PacketWriter::new(&mut third, alt, [9u8; 8]);
            pw.write_packet(b"three").unwrap();
        }
        frames.extend_from_slice(&third[..3]);

        let mut accum = frames;
        let mut off = 0usize;
        let mut wire = Vec::new();
        for index in 0..2 {
            let step =
                parse_and_forward(&conn, &accum, off, "d.example.com:53", &mut wire).await.unwrap();
            let UplinkStep::Frame(next) = step else {
                panic!("第 {index} 帧应被消费，got {step:?}");
            };
            assert!(next > off, "游标必须前进");
            off = next;
        }
        assert_eq!(off, two_frames_len, "两帧消费后游标 = 两帧总长");
        let step =
            parse_and_forward(&conn, &accum, off, "d.example.com:53", &mut wire).await.unwrap();
        assert_eq!(step, UplinkStep::NeedMore, "残尾不足一帧 → 等更多字节");
        accum.drain(..off);
        assert_eq!(accum.as_slice(), &third[..3], "压实后残尾字节原样保留");
        assert_eq!(sent.lock().len(), 2, "恰好写出两帧");
    }

    /// 多会话并发：两次 UDP dial 得到两条独立 session，回包不串台。
    #[tokio::test]
    async fn udp_two_concurrent_sessions_relay_independently() {
        let (mock_conn, seen) = MockEchoConn::new();
        let transport = MockTransport { conn: mock_conn };
        let dial = make_hysteria_dial_fn(
            HysteriaConfig::new("127.0.0.1:443", "secret"),
            Arc::new(transport),
            std::sync::Arc::new(xray_frame::PluginContext::for_plugin("hysteria")),
        );
        let a = Destination::new(Address::new_domain("a.example.com"), Port::new(53), Network::UDP);
        let b = Destination::new(Address::new_domain("b.example.com"), Port::new(53), Network::UDP);
        let mut conn_a = dial(&a).await.expect("udp dial a");
        let mut conn_b = dial(&b).await.expect("udp dial b");

        for (conn, dest, gid, payload) in [
            (&mut conn_a, &a, [1u8; 8], b"aaa".as_slice()),
            (&mut conn_b, &b, [2u8; 8], b"bbb".as_slice()),
        ] {
            let mut frames = Vec::new();
            {
                let mut pw = PacketWriter::new(&mut frames, dest.clone(), gid);
                pw.write_packet(payload).unwrap();
            }
            conn.write_all(&frames).await.unwrap();
        }

        let fa = read_one_xudp_frame(&mut conn_a).await;
        assert_eq!(fa.data(), b"aaa".as_slice(), "session A 只收回自己的帧");
        assert_eq!(fa.udp_target(), Some(&a));
        let fb = read_one_xudp_frame(&mut conn_b).await;
        assert_eq!(fb.data(), b"bbb".as_slice(), "session B 只收回自己的帧");
        assert_eq!(fb.udp_target(), Some(&b));

        let seen = seen.lock();
        assert_eq!(seen.len(), 2, "两条 session 各投递一个 datagram");
        assert_eq!(seen[0].0, 1);
        assert_eq!(seen[1].0, 2, "第二次 udp() 分配新 session id");
    }

    /// 空闲回收：会话超时 → InterConn 关闭 → 桥接 pump 收到 EOF/错误 → 调用方读端 EOF。
    ///
    /// 空闲清理 tick 1s，Go 允许的最小超时 2s → 最多 ~3s 回收。
    #[tokio::test]
    async fn udp_idle_timeout_reclaims_session_and_ends_bridge() {
        let (mock_conn, _seen) = MockEchoConn::new();
        let transport = MockTransport { conn: mock_conn };
        let dial = make_hysteria_dial_fn(
            HysteriaConfig::new("127.0.0.1:443", "secret").with_udp_idle_timeout(2),
            Arc::new(transport),
            std::sync::Arc::new(xray_frame::PluginContext::for_plugin("hysteria")),
        );
        let target =
            Destination::new(Address::new_domain("dns.example.com"), Port::new(53), Network::UDP);
        let mut conn = dial(&target).await.expect("udp dial");

        let mut frames = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frames, target.clone(), [7u8; 8]);
            pw.write_packet(b"ping").unwrap();
        }
        conn.write_all(&frames).await.unwrap();
        assert_eq!(read_one_xudp_frame(&mut conn).await.data(), b"ping".as_slice());

        // 空闲 → 会话被回收 → 桥接结束 → 读端 EOF（Ok(0)，不是挂死）
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(15), conn.read(&mut buf))
            .await
            .expect("idle reclaim must surface within 15s")
            .expect("bridge should end with EOF, not error");
        assert_eq!(n, 0, "回收后调用方必须读到 EOF");
    }

    /// 捕获 dial_and_authenticate 收到的 DialDestination（域名解析断言用）。
    struct CaptureTransport {
        conn: Arc<MockEchoConn>,
        captured: Arc<parking_lot::Mutex<Option<DialDestination>>>,
    }

    impl HysteriaTransport for CaptureTransport {
        fn dial_and_authenticate(
            &self,
            dest: &DialDestination,
            _quic_config: &QuicConfig,
            _auth_token: &str,
            _brutal_down_bps: u64,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Arc<dyn QuicConn>>> + Send>> {
            *self.captured.lock() =
                Some(DialDestination { udp_addr: dest.udp_addr, host: dest.host.clone() });
            let conn = Arc::clone(&self.conn) as Arc<dyn QuicConn>;
            Box::pin(async move { Ok(conn) })
        }

        fn open_stream(
            &self,
            _conn: &Arc<dyn QuicConn>,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = std::io::Result<
                            Arc<dyn xray_transport_hysteria::conn::QuicStream>,
                        >,
                    > + Send,
            >,
        > {
            Box::pin(async { Err(std::io::Error::other("mock: udp-only transport")) })
        }
    }

    /// 域名 server_addr 应在拨号时经系统 DNS 解析为 IP（bd #30：
    /// "sg.yzswgroup.top:443".parse::<SocketAddr>() 失败导致直连 FAIL）。
    #[tokio::test]
    async fn domain_server_addr_resolved_before_dial() {
        let (mock_conn, _seen) = MockEchoConn::new();
        let captured: Arc<parking_lot::Mutex<Option<DialDestination>>> = Arc::default();
        let transport = CaptureTransport { conn: mock_conn, captured: Arc::clone(&captured) };
        // 生产路径 outbound.rs: HysteriaConfig::new(addr, auth).with_server_name(sni)
        let dial = make_hysteria_dial_fn(
            HysteriaConfig::new("localhost:443", "auth-token").with_server_name("sg.example.top"),
            Arc::new(transport),
            std::sync::Arc::new(xray_frame::PluginContext::for_plugin("hysteria")),
        );

        let dest =
            Destination::new(Address::new_domain("dns.example.com"), Port::new(53), Network::UDP);
        dial(&dest).await.expect("dial with domain server_addr should succeed");

        let d = captured.lock().take().expect("transport should have been dialed");
        // localhost 在 Windows hosts 先解析 ::1，Linux/部分环境为 127.0.0.1——
        // 断言"解析为 loopback IP:443"而非特定 v4 地址
        assert!(
            d.udp_addr.ip().is_loopback(),
            "localhost should resolve to loopback, got {}",
            d.udp_addr
        );
        assert_eq!(d.udp_addr.port(), 443);
        assert_eq!(d.host, "sg.example.top");
    }

    #[test]
    fn parse_udp_source_handles_domain_ip_and_ipv6() {
        let d = parse_udp_source("dns.example.com:53").unwrap();
        assert_eq!(d.address(), &Address::new_domain("dns.example.com"));
        assert_eq!(d.port().value(), 53);
        assert_eq!(d.network(), Network::UDP);

        let d = parse_udp_source("8.8.8.8:53").unwrap();
        assert_eq!(d.address(), &Address::IPv4("8.8.8.8".parse().unwrap()));

        // Go NetAddr 格式的 IPv6（带方括号）
        let d = parse_udp_source("[2001:db8::1]:443").unwrap();
        assert_eq!(d.address(), &Address::IPv6("2001:db8::1".parse().unwrap()));
        assert_eq!(d.port().value(), 443);

        assert!(parse_udp_source("no-port").is_none());
        assert!(parse_udp_source("host:notaport").is_none());
        assert!(parse_udp_source("").is_none());
    }

    // ===== NF-2 判别器：hysteria2 UDP relay 非 frag 快路每包分配预算 =====

    /// 线程局部分配计数探针（与 vmess body_chunk 判别器同款）：只计当前线程，
    /// libtest 并发下其他测试线程不计数。分配器内必须 try_with——TLS 析构期
    /// with 会 panic，而分配器内 panic = abort。
    mod alloc_probe {
        use std::{
            alloc::{GlobalAlloc, Layout, System},
            cell::Cell,
        };

        thread_local! {
            static COUNT: Cell<u64> = const { Cell::new(0) };
            static ARMED: Cell<bool> = const { Cell::new(false) };
        }

        fn bump() {
            let _ = ARMED.try_with(|a| {
                if a.get() {
                    let _ = COUNT.try_with(|c| c.set(c.get() + 1));
                }
            });
        }

        pub struct CountingAlloc;
        unsafe impl GlobalAlloc for CountingAlloc {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                bump();
                unsafe { System.alloc(layout) }
            }

            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                unsafe { System.dealloc(ptr, layout) }
            }

            unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
                bump();
                unsafe { System.realloc(ptr, layout, new_size) }
            }
        }

        #[global_allocator]
        static GLOBAL: CountingAlloc = CountingAlloc;

        /// 开窗：开始计数并清零（Drop 复位，panic 安全）。
        pub fn arm() -> Guard {
            ARMED.with(|a| a.set(true));
            COUNT.with(|c| c.set(0));
            Guard
        }

        pub struct Guard;

        impl Guard {
            #[must_use]
            pub fn count(&self) -> u64 {
                COUNT.with(|c| c.get())
            }
        }

        impl Drop for Guard {
            fn drop(&mut self) {
                ARMED.with(|a| a.set(false));
            }
        }
    }

    fn no_alloc_write_conn() -> Arc<InterConn> {
        let conn = Arc::new(InterConn::new(
            "127.0.0.1:1000".parse().expect("local"),
            "127.0.0.1:2000".parse().expect("remote"),
            7,
            8,
        ));
        conn.set_write_fn(|_payload: Bytes| async { Ok::<(), std::io::Error>(()) });
        conn
    }

    fn sample_udp_msg() -> UdpMessage {
        UdpMessage {
            session_id: 0,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            addr: "8.8.8.8:53".into(),
            data: vec![0x5Au8; 900],
        }
    }

    /// 判别器（NF-2 上行）：非 frag 快路每包堆分配数。
    ///
    /// 分两段度量，避免把未改动的 transport 信封混进 A/B 差值：
    /// - 消息侧（本条被改的组成）：改前 = 整包 clone `from_ref(msg).to_vec()` （Vec 外壳 + data Vec
    ///   + addr String）+ 每包 `vec![0u8; size]` wire； 改后 = 借用 `msg` 就地序列化 + pump 持久
    ///   `wire` → 0 alloc/包。
    /// - 生产路径（真实 `write_udp_message`）：改后应只剩 `InterConn::write` 的 BytesMut 信封。
    #[tokio::test]
    async fn udp_non_frag_write_alloc_budget() {
        const PACKETS: u64 = 8;
        let conn = no_alloc_write_conn();
        let msg = sample_udp_msg();

        // 改前消息侧：整包 clone + 每包新 wire（预热一次，让一次性缓冲分配落在窗外）
        let before_frame = || {
            let frags = std::slice::from_ref(&msg).to_vec();
            for frag in &frags {
                let mut wire = vec![0u8; frag.size()];
                std::hint::black_box(frag.serialize(&mut wire));
            }
        };
        before_frame();
        let before = {
            let g = alloc_probe::arm();
            for _ in 0..PACKETS {
                before_frame();
            }
            g.count()
        };

        // 改后消息侧：借用 + 持久 wire（与 write_one_frame 的帧构造逐行等价）
        let mut wire = Vec::new();
        let after_frame = |wire: &mut Vec<u8>| {
            wire.clear();
            wire.resize(msg.size(), 0);
            std::hint::black_box(msg.serialize(wire));
        };
        after_frame(&mut wire);
        let after = {
            let g = alloc_probe::arm();
            for _ in 0..PACKETS {
                after_frame(&mut wire);
            }
            g.count()
        };

        // 生产路径：首包在窗外预热后，只剩 transport 信封
        write_udp_message(&conn, &msg, &mut wire).await.expect("warm");
        let prod = {
            let g = alloc_probe::arm();
            for _ in 0..PACKETS {
                write_udp_message(&conn, &msg, &mut wire).await.expect("改后 write");
            }
            g.count()
        };

        assert!(
            before == PACKETS * 4 && after == 0 && prod == PACKETS * 2,
            "NF-2 分配预算：before={before} after={after} prod={prod}（PACKETS={PACKETS}）"
        );
    }

    /// 判别器（NF-2 下行）：`Defragger::feed` 非 frag 快路零分配。
    ///
    /// 改前 `Some(m.clone())`（data Vec + addr String = 2 alloc/包）；改后按值
    /// 交还原消息 = 0（frag 路径也不再 clone，分片直接收进重组表）。
    #[test]
    fn defragger_non_frag_feed_alloc_budget() {
        const PACKETS: u64 = 8;
        let msg = sample_udp_msg();
        let before = {
            let g = alloc_probe::arm();
            for _ in 0..PACKETS {
                std::hint::black_box(msg.clone());
            }
            g.count()
        };

        // 入参在计数窗外预先备好（按值传入，clone 成本不计入 feed 本身）
        let owned: Vec<UdpMessage> = (0..PACKETS).map(|_| msg.clone()).collect();
        let mut df = Defragger::new();
        let after = {
            let g = alloc_probe::arm();
            for m in owned {
                let out = df.feed(m).expect("non-frag 直通");
                assert_eq!(out.frag_count, 1);
                std::hint::black_box(out);
            }
            g.count()
        };

        assert_eq!(before, PACKETS * 2, "改前 clone = data Vec + addr String; got {before}");
        assert_eq!(after, 0, "改后按值直通 0 alloc; got {after}");
    }

    /// 测试用 QUIC stream：下行字节排队 + 上行写记录。
    ///
    /// 构造时预置 TCPResponse 帧；`client.tcp()` 的首包（TCPRequest 帧）只记录
    /// 不回声，之后的写按序回灌下行队列（模拟 hysteria server 的 echo）。
    #[derive(Debug)]
    struct TcpEchoStream {
        down: parking_lot::Mutex<std::collections::VecDeque<u8>>,
        up: parking_lot::Mutex<Vec<Vec<u8>>>,
        request_done: std::sync::atomic::AtomicBool,
        notify: tokio::sync::Notify,
        local: SocketAddr,
        remote: SocketAddr,
    }

    impl TcpEchoStream {
        fn new(resp_frame: Vec<u8>) -> Arc<Self> {
            let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
            Arc::new(Self {
                down: parking_lot::Mutex::new(resp_frame.into()),
                up: parking_lot::Mutex::new(Vec::new()),
                request_done: std::sync::atomic::AtomicBool::new(false),
                notify: tokio::sync::Notify::new(),
                local,
                remote: local,
            })
        }

        /// 记录一次上行写；非首包（非 TCPRequest 帧）按字节回灌下行队列。
        fn record_up(&self, buf: &[u8]) -> usize {
            let is_request = !self.request_done.swap(true, std::sync::atomic::Ordering::SeqCst);
            self.up.lock().push(buf.to_vec());
            if !is_request {
                self.down.lock().extend(buf.iter().copied());
                // notify_one 存一个 permit：读侧未注册时也不丢唤醒
                self.notify.notify_one();
            }
            buf.len()
        }
    }

    impl QuicStream for TcpEchoStream {
        fn read<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
            Box::pin(async move {
                loop {
                    {
                        let mut down = self.down.lock();
                        if !down.is_empty() {
                            let n = buf.len().min(down.len());
                            for (i, slot) in buf[..n].iter_mut().enumerate() {
                                *slot = down[i];
                            }
                            down.drain(..n);
                            return Ok(n);
                        }
                    }
                    self.notify.notified().await;
                }
            })
        }

        fn write<'a>(
            &'a self,
            buf: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>> {
            Box::pin(async move { Ok(self.record_up(buf)) })
        }

        fn poll_write(
            &self,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(self.record_up(buf)))
        }

        fn cancel_read(&self, _code: u64) {}

        fn close(&self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>> {
            Box::pin(async { Ok(()) })
        }

        fn local_addr(&self) -> SocketAddr {
            self.local
        }

        fn remote_addr(&self) -> SocketAddr {
            self.remote
        }
    }

    struct TcpMockTransport {
        stream: Arc<TcpEchoStream>,
        conn: Arc<MockEchoConn>,
    }

    impl HysteriaTransport for TcpMockTransport {
        fn dial_and_authenticate(
            &self,
            _dest: &DialDestination,
            _quic_config: &QuicConfig,
            _auth_token: &str,
            _brutal_down_bps: u64,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Arc<dyn QuicConn>>> + Send>> {
            let conn = Arc::clone(&self.conn) as Arc<dyn QuicConn>;
            Box::pin(async move { Ok(conn) })
        }

        fn open_stream(
            &self,
            _conn: &Arc<dyn QuicConn>,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Arc<dyn QuicStream>>> + Send>> {
            let stream = Arc::clone(&self.stream) as Arc<dyn QuicStream>;
            Box::pin(async move { Ok(stream) })
        }
    }

    /// TCP 路径去掉 duplex+pump 后：Connection 直接落在 QUIC stream 上，
    /// 1 MiB 双向 echo 字节一致，且 TCPRequest 帧前缀只出现在首包。
    #[tokio::test]
    async fn tcp_dial_fn_relays_echo_without_pump() {
        // TCPResponse：status=0(ok) + msg_len=0 + pad_len=0
        let stream = TcpEchoStream::new(vec![0, 0, 0]);
        let (udp_conn, _seen) = MockEchoConn::new();
        let transport = TcpMockTransport { stream: Arc::clone(&stream), conn: udp_conn };
        let dial = make_hysteria_dial_fn(
            HysteriaConfig::new("127.0.0.1:443", "secret"),
            Arc::new(transport),
            Arc::new(xray_frame::PluginContext::for_plugin("hysteria")),
        );
        let target =
            Destination::new(Address::new_domain("echo.example.com"), Port::new(80), Network::TCP);

        const PAYLOAD: usize = 1024 * 1024;
        let expected: Vec<u8> = (0..PAYLOAD).map(|i| (i % 251) as u8).collect();

        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            let mut conn = dial(&target).await.expect("tcp dial should succeed");
            conn.write_all(&expected).await.expect("write 1 MiB");
            let mut got = vec![0u8; PAYLOAD];
            conn.read_exact(&mut got).await.expect("read 1 MiB back");
            assert_eq!(got, expected, "1 MiB round trip must be byte-identical");
        })
        .await
        .expect("timed out: de-duplex 路径不应需要额外调度往返");

        let ups = stream.up.lock();
        assert_eq!(ups.len(), 2, "首包 TCPRequest + 一个 1 MiB 载荷写");
        assert_eq!(ups[0][..2], [0x44, 0x01], "首包必须带 FrameTypeTCPRequest varint(0x401)");
        assert!(
            ups[0].windows(b"echo.example.com".len()).any(|w| w == b"echo.example.com"),
            "TCPRequest body 必须带目标地址: {:?}",
            &ups[0][..ups[0].len().min(80)]
        );
        assert_eq!(ups[1], expected, "后续写必须是裸字节（无第二次前缀）");
    }

    /// Go 9576662b `UDPReader.ReadFrom` 对拍（TestUDPReaderFragments +
    /// TestUDPReaderDestinations）：
    /// - 分片报文经复用读缓冲跨 5+ 次 `InterConn::read` 后仍重组为原字节 （Go 为此对 `FragCount>1`
    ///   的 Data 做 clone；Rust frag 路拥有化 copy）；
    /// - 回复地址按包解析：同地址连发两包、再换地址一包，XUDP 帧 target 不串。
    #[tokio::test]
    async fn hysteria_udp_down_reassembles_fragments_and_tracks_destinations() {
        use xray_transport_hysteria::conn::InterConn;
        use xray_xudp::packet::{PacketError, parse_packet_slice_at};

        let local: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn = Arc::new(InterConn::new(local, remote, 7, 64));
        let (mut client_io, server_io) = tokio::io::duplex(DUPLEX_BUF_SIZE);
        let default_dest =
            Destination::new(Address::new_domain("default.example"), Port::new(53), Network::UDP);
        let pump = xray_common::testing::spawn(
            "hysteria-udp-down-fragments-destinations-test",
            pump_hysteria_udp(Arc::clone(&conn), server_io, default_dest),
        );

        // 分片数据：每片字节模式不同，若分片借用复用读缓冲会被后续分片覆盖。
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let frag_msg = UdpMessage {
            session_id: 0,
            packet_id: 7,
            frag_id: 0,
            frag_count: 1,
            addr: "203.0.113.1:53".into(),
            data: payload.clone(),
        };
        let frags = crate::protocol::frag_udp_message(&frag_msg, 1200);
        assert!(frags.len() > 1, "payload must be fragmented");
        let feed = |msg: &UdpMessage| {
            let mut buf = vec![0u8; msg.size()];
            let n = msg.serialize(&mut buf);
            // InterConn::feed 收的是已剥 4B session id 的 body（与生产同）。
            conn.feed(Bytes::copy_from_slice(&buf[4..n]));
        };
        for frag in &frags {
            feed(frag);
        }
        // 同地址两包 + 换地址一包（Go TestUDPReaderDestinations 场景）。
        for (addr, data) in [
            ("203.0.113.1:53", b"first".as_slice()),
            ("203.0.113.1:53", b"second"),
            ("203.0.113.2:5353", b"third"),
        ] {
            feed(&UdpMessage {
                session_id: 0,
                packet_id: 0,
                frag_id: 0,
                frag_count: 1,
                addr: addr.into(),
                data: data.to_vec(),
            });
        }

        // 从 XUDP 输出侧读 4 帧（分片重组 1 + 3 个普通包）。
        let mut acc = Vec::new();
        let mut frames: Vec<(Vec<u8>, Destination)> = Vec::new();
        let mut buf = [0u8; 4096];
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while frames.len() < 4 {
                let parsed = {
                    let (res, consumed) = parse_packet_slice_at(&acc);
                    match res {
                        Ok(Some(f)) => Some((
                            f.data.to_vec(),
                            f.target.clone().expect("xudp frame target"),
                            consumed,
                        )),
                        Ok(None) => panic!("unexpected xudp End frame"),
                        Err(PacketError::Io(e))
                            if e.kind() == std::io::ErrorKind::UnexpectedEof =>
                        {
                            None
                        },
                        Err(e) => panic!("xudp parse failed: {e}"),
                    }
                };
                if let Some((data, target, consumed)) = parsed {
                    acc.drain(..consumed);
                    frames.push((data, target));
                    continue;
                }
                let n = client_io.read(&mut buf).await.expect("read xudp output");
                assert!(n > 0, "pump ended before all xudp frames");
                acc.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .expect("timed out reading xudp frames from hysteria udp pump");

        assert_eq!(frames[0].0, payload, "fragments must reassemble into original payload");
        assert_eq!(
            Some(&frames[0].1),
            parse_udp_source("203.0.113.1:53").as_ref(),
            "reassembled source addr"
        );
        assert_eq!(frames[1].0, b"first");
        assert_eq!(frames[2].0, b"second");
        assert_eq!(frames[3].0, b"third");
        assert_eq!(Some(&frames[3].1), parse_udp_source("203.0.113.2:5353").as_ref());
        for (data, target) in &frames[1..3] {
            assert_eq!(Some(target), parse_udp_source("203.0.113.1:53").as_ref(), "data {data:?}");
        }

        drop(client_io);
        drop(conn);
        tokio::time::timeout(std::time::Duration::from_secs(5), pump)
            .await
            .expect("pump should stop when bridge input closes")
            .unwrap();
    }
}
